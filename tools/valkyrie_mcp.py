#!/usr/bin/env python3
"""ValkyrieDbg MCP server — live agentic debugging over stdio (HANDOFF §7).

Supports FastMCP (`mcp>=1.2`) when installed, and includes a built-in pure-stdlib
JSON-RPC 2.0 MCP stdio server fallback so it runs out of the box with zero extra
dependencies on any Python 3.10+ machine.

Usage:
    python tools/valkyrie_mcp.py [--adapter <path>] [--source-root <dir>]...
                                 [--profiles <path>] [--issues-dir <dir>]
                                 [--log-dir <dir>] [--android-triage]
                                 [--stdlib-stdio]
"""
from __future__ import annotations

import argparse
import atexit
import base64
import collections
import csv
import datetime as _dt
import glob
import inspect
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

_TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.abspath(os.path.join(_TOOLS_DIR, ".."))
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from e2e_test import DapClient  # noqa: E402

try:
    import anyio  # type: ignore
    from mcp.server.fastmcp import FastMCP  # type: ignore
    _HAS_FASTMCP = True
except Exception:
    _HAS_FASTMCP = False

# Well-known NTSTATUS names for readable exit summaries (§7.7)
_NTSTATUS_NAMES: Dict[int, str] = {
    0: "STATUS_SUCCESS",
    0xC0000005: "STATUS_ACCESS_VIOLATION",
    0xC000001D: "STATUS_ILLEGAL_INSTRUCTION",
    0xC0000094: "STATUS_INTEGER_DIVIDE_BY_ZERO",
    0xC00000FD: "STATUS_STACK_OVERFLOW",
    0xC0000135: "STATUS_DLL_NOT_FOUND",
    0xC000013A: "STATUS_CONTROL_C_EXIT",
    0x80000003: "STATUS_BREAKPOINT",
    0xE06D7363: "MSVC_CPP_EXCEPTION",
}

_SUSPECT_CODE_MAP = [
    ("step", "adapter/dap_server.inl (StartLineStep) / agent/debug_session.inl (ArmSingleStep)"),
    ("evaluate", "adapter/dia_symbols.cpp (EvaluateExpression)"),
    ("breakpoint", "adapter/dia_symbols.cpp (ResolveSourceLineAll / FindPdbCandidates)"),
    ("pdb", "adapter/dia_symbols.cpp (FindPdbCandidates / OnModuleLoad)"),
    ("stack", "adapter/dia_symbols.cpp (UnwindOneFrame) / adapter/arm64_unwind.hpp"),
    ("unwind", "adapter/dia_symbols.cpp (UnwindOneFrame) / adapter/arm64_unwind.hpp"),
    ("memory", "adapter/dap_server.inl (HandleReadMemory) / agent/debug_session.inl (ReadMemory)"),
    ("connection", "adapter/tcp_client.cpp (ReaderLoop) / adapter/dap_server.inl (HandleAgentConnectionLost)"),
]


def _default_local_appdata_dir() -> str:
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "ValkyrieDbg")


def _resolve_adapter_path(explicit: str = "") -> str:
    if explicit:
        return os.path.abspath(explicit)
    env_root = os.environ.get("VALKYRIEDBG_ROOT", "").strip()
    if env_root:
        cand = os.path.join(env_root, "build", "bin", "Release", "dbg_adapter.exe")
        if os.path.isfile(cand):
            return cand
    cand = os.path.join(_REPO_ROOT, "build", "bin", "Release", "dbg_adapter.exe")
    return cand


def _resolve_profiler_path(adapter_path: str = "", explicit: str = "") -> str:
    if explicit:
        return os.path.abspath(explicit)
    if adapter_path:
        sib = os.path.join(os.path.dirname(os.path.abspath(adapter_path)), "ValkProf.exe")
        if os.path.isfile(sib):
            return sib
    env_root = os.environ.get("VALKYRIEDBG_ROOT", "").strip()
    if env_root:
        cand = os.path.join(env_root, "build", "bin", "Release", "ValkProf.exe")
        if os.path.isfile(cand):
            return cand
    return os.path.join(_REPO_ROOT, "build", "bin", "Release", "ValkProf.exe")


def _resolve_agent_path(adapter_path: str = "") -> str:
    if adapter_path:
        sib = os.path.join(os.path.dirname(os.path.abspath(adapter_path)), "ValkAgent.exe")
        if os.path.isfile(sib):
            return sib
    env_root = os.environ.get("VALKYRIEDBG_ROOT", "").strip()
    if env_root:
        cand = os.path.join(env_root, "build", "bin", "Release", "ValkAgent.exe")
        if os.path.isfile(cand):
            return cand
    return os.path.join(_REPO_ROOT, "build", "bin", "Release", "ValkAgent.exe")


def _classify_profiler_error(msg: str) -> Tuple[str, str]:
    low = msg.lower()
    if any(k in low for k in (
        "connect", "refused", "timed out", "timeout", "unreachable", "hello", "handshake",
        "protocol", "auto-start", "valkagent", "not found", "cannot find", "no such file",
        "adb", "simpleperf", "device", "offline", "unauthorized", "permission denied", "root",
        "createprocess", "openprocess", "pid",
    )):
        hint = "Check that ValkAgent.exe is running/reachable (or pass auto_start_agent=True) and target/adb paths exist."
        if "adb" in low or "simpleperf" in low or "root" in low:
            hint = "Check adb device connectivity (`adb devices`), root access (`adb root`), and simpleperf on device."
        elif "protocol" in low:
            hint = "ValkAgent.exe on target is an older protocol version; redeploy matching Protocol v5 ValkAgent.exe."
        return "environment", hint
    return "usage", ""


def _summarize_valkprof_doc(
    doc: Dict[str, Any],
    profile_path: str,
    top_n: int = 15,
    filter_str: str = "",
    bucket: str = "",
    include_call_edges: bool = True,
    include_threads: bool = True,
    include_waits: bool = True,
) -> Dict[str, Any]:
    cap = max(1, min(int(top_n), 50))
    flt = (filter_str or "").strip().lower()
    bkt = (bucket or "").strip().lower()

    raw_hotspots = doc.get("hotspots") or []
    filtered_hs: List[Dict[str, Any]] = []
    for h in raw_hotspots:
        if not isinstance(h, dict):
            continue
        if bkt:
            bid = str(h.get("bucketId") or "").lower()
            bnm = str(h.get("bucket") or "").lower()
            if bkt != bid and bkt not in bnm:
                continue
        if flt:
            hay = " ".join(str(h.get(k) or "") for k in ("function", "module", "key", "sourceFile")).lower()
            if flt not in hay:
                continue
        item: Dict[str, Any] = {
            "function": h.get("function", ""),
            "module": h.get("module", ""),
            "file": h.get("sourceFile", ""),
            "line": int(h.get("line") or 0),
            "bucket": h.get("bucketId", ""),
            "self_pct": h.get("selfPct", 0.0),
            "total_pct": h.get("totalPct", 0.0),
            "self_samples": int(h.get("selfSamples") or 0),
            "total_samples": int(h.get("totalSamples") or 0),
        }
        if h.get("pmu"):
            item["pmu"] = h["pmu"]
        filtered_hs.append(item)

    ec_rows = [
        {
            "id": b.get("id", ""),
            "name": b.get("name", ""),
            "pct": b.get("pct", 0.0),
            "samples": int(b.get("samples") or 0),
        }
        for b in (doc.get("ecBreakdown") or [])
        if isinstance(b, dict)
    ]

    res: Dict[str, Any] = {
        "profile_path": profile_path,
        "schema": doc.get("schema", ""),
        "meta": doc.get("meta") or {},
        "ec_breakdown": ec_rows,
        "top_hotspots": filtered_hs[:cap],
        "total_hotspots": len(filtered_hs),
    }
    if doc.get("globalPmu"):
        res["global_pmu"] = doc["globalPmu"]

    if include_call_edges:
        edges: List[Dict[str, Any]] = []
        for e in (doc.get("callEdges") or []):
            if not isinstance(e, dict):
                continue
            if flt:
                hay = f"{e.get('caller', '')} {e.get('callee', '')}".lower()
                if flt not in hay:
                    continue
            edges.append({
                "caller": e.get("caller", ""),
                "callee": e.get("callee", ""),
                "pct": e.get("pct", 0.0),
                "samples": int(e.get("samples") or 0),
            })
        res["top_call_edges"] = edges[:cap]

    if include_waits:
        waits = [
            {
                "reason": w.get("reason", ""),
                "pct": w.get("pct", 0.0),
                "samples": int(w.get("samples") or 0),
            }
            for w in (doc.get("topWaits") or [])
            if isinstance(w, dict)
        ]
        res["top_waits"] = waits[:cap]

    if include_threads:
        threads: List[Dict[str, Any]] = []
        for t in (doc.get("threads") or [])[:32]:
            if not isinstance(t, dict):
                continue
            ti: Dict[str, Any] = {
                "pid": int(t.get("pid") or 0),
                "tid": int(t.get("tid") or 0),
                "name": t.get("name", ""),
                "on_cpu_samples": int(t.get("onCpuSamples") or 0),
                "off_cpu_samples": int(t.get("offCpuSamples") or 0),
                "off_cpu_pct": t.get("offCpuPct", 0.0),
            }
            if t.get("waitMsByReason"):
                ti["wait_ms_by_reason"] = t["waitMsByReason"]
            threads.append(ti)
        res["threads"] = threads

    return res


def _resolve_text_anchor(file_path: str, text: str, occurrence: int = 1) -> Tuple[Optional[int], Optional[str]]:
    if not os.path.isfile(file_path):
        return None, f"source file not found: {file_path}"
    occ = max(1, int(occurrence or 1))
    seen = 0
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f, 1):
                if text in line:
                    seen += 1
                    if seen == occ:
                        return idx, None
    except OSError as ex:
        return None, f"could not read {file_path}: {ex}"
    return None, f"anchor text {text!r} (occurrence {occ}) not found in {file_path}"


def _format_exit_status(exit_code: Optional[int]) -> str:
    if exit_code is None:
        return "UNKNOWN"
    u32 = exit_code & 0xFFFFFFFF
    if u32 in _NTSTATUS_NAMES:
        return _NTSTATUS_NAMES[u32]
    if u32 == 0:
        return "0"
    return f"0x{u32:08X} ({exit_code})"


def _format_hex_dump(addr: int, data: bytes) -> str:
    lines: List[str] = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(16 * 3 - 1)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"0x{addr + off:016x}  {hex_part}  |{asc_part}|")
    return "\n".join(lines)


def _norm_path(p: str) -> str:
    return os.path.normcase(os.path.abspath(p)) if p else ""


def _path_under_any(file_path: str, roots: List[str]) -> bool:
    if not file_path or not roots:
        return False
    nf = _norm_path(file_path)
    for r in roots:
        if not r:
            continue
        nr = _norm_path(r)
        try:
            if os.path.commonpath([nf, nr]) == nr:
                return True
        except ValueError:
            continue
    return False


def _truncate_str(s: str, limit: int = 200) -> Tuple[str, bool]:
    if len(s) <= limit:
        return s, False
    return s[:limit] + "...", True


class _AdapterFaultError(RuntimeError):
    """Raised when dbg_adapter.exe crashes or times out and an auto issue bundle has been filed."""

    def __init__(self, message: str, issue: Optional[Dict[str, Any]]) -> None:
        super().__init__(message)
        self.issue = issue  # None while the server shuts down (nothing is filed then)


class _DapUsageError(RuntimeError):
    """A DAP error response that is a usage mistake or a known limitation, not a debugger bug (no issue bundle)."""

    def __init__(self, message: str, error_class: str, hint: str) -> None:
        super().__init__(message)
        self.error_class = error_class
        self.hint = hint


def _fault_result(state: str, ex: "_AdapterFaultError") -> Dict[str, Any]:
    res: Dict[str, Any] = {"state": state, "error": str(ex)}
    if ex.issue is not None:
        res["debugger_issue"] = ex.issue
    return res


# DAP error messages from dbg_adapter.exe that are not debugger bugs: (substring, class, hint for the caller).
_DAP_NON_BUG_ERRORS: Tuple[Tuple[str, str, str], ...] = (
    ("GetRegs failed", "usage",
     "the thread is not stopped or the thread id is wrong (use list_threads, or wait_for_stop/pause first)"),
    ("Cannot determine caller return address", "limitation",
     "no caller frame to return to here (outermost frame, or a native ARM64 frame the unwinder can't walk)"),
    ("No active process", "usage", "no process is being debugged"),
)

# §7.8 flight-recorder records that indicate a debugger fault. Everything else is routine or environment:
# rpc_failed / rpc_slow (an agent RPC the adapter handles), line_step_budget_exhausted (the normal --step-timeout
# stop), agent_connection_lost (reported by the B47 exit check), agent_connect_failed / auto_start_agent_failed /
# agent_hello_failed / protocol_version_mismatch (launch errors, returned to the caller as environment), dap
# `response` warnings (DAP error responses, classified in _dap_request), pdb_guid_mismatch (a stale PDB),
# exception_break / debugger_only_exception (target exceptions) and launch_failed / attach_failed.
_FLIGHT_FAULT_MSGS = frozenset({
    "step_rpc_failed", "filtered_bp_step_lost", "bp_patch_failed", "soft_step_arm_failed", "soft_step_undecodable",
})


class ValkyrieMcpSession:
    """Thread-safe single live debug session backed by dbg_adapter.exe over stdio DAP."""

    def __init__(
        self,
        adapter_path: str = "",
        source_roots: Optional[List[str]] = None,
        profiles_path: str = "",
        issues_dir: str = "",
        log_dir: str = "",
        android_triage: bool = False,
        profiler_path: str = "",
        profiles_dir: str = "",
    ) -> None:
        self._lock = threading.Lock()
        self.adapter_path = _resolve_adapter_path(adapter_path)
        self.profiler_path = _resolve_profiler_path(self.adapter_path, profiler_path)
        self.extra_source_roots = [os.path.abspath(r) for r in (source_roots or []) if r]
        self.profiles_path = profiles_path
        self.issues_dir = issues_dir or os.path.join(_default_local_appdata_dir(), "issues")
        self.log_dir = log_dir or os.path.join(_default_local_appdata_dir(), "logs")
        self.profiles_dir = profiles_dir or os.path.join(_default_local_appdata_dir(), "profiles")
        self.android_triage = android_triage
        self._last_profile_path: str = ""

        self._dap: Optional[DapClient] = None
        self._state: str = "idle"  # idle | starting | stopped | running | exited
        self._launch_time: float = 0.0
        self._launch_args: Dict[str, Any] = {}
        self._session_roots: List[str] = []
        self._agent_info_line: str = ""
        self._last_stop_body: Optional[Dict[str, Any]] = None
        self._last_thread_id: Optional[int] = None
        self._last_frames: List[Dict[str, Any]] = []
        self._last_exception: Optional[Dict[str, Any]] = None
        self._last_exit_code: Optional[int] = None
        self._saw_exited_event: bool = False
        self._saw_connection_lost: bool = False
        self._last_exit_summary: Optional[Dict[str, Any]] = None

        # Per-file breakpoint tracking: norm_path -> {"file": str, "specs": [...], "bound": [...]}
        self._bp_map: Dict[str, Dict[str, Any]] = {}
        self._func_bps: List[Dict[str, Any]] = []

        # Output ring (capped at 2000 lines with monotonic sequence)
        self._output_ring: collections.deque[Tuple[int, str, str]] = collections.deque(maxlen=2000)
        self._output_seq: int = 0
        self._output_cursor_for_stop: int = 0

        # §7.8 telemetry: DAP ring (last 5000 msgs), tool call history, filed issues
        self._dap_ring: collections.deque[Dict[str, Any]] = collections.deque(maxlen=5000)
        self._tool_calls: List[Dict[str, Any]] = []
        self._tool_seq: int = 0
        self._session_issues: List[Dict[str, Any]] = []
        self._adapter_pid: Optional[int] = None
        self._session_mode: str = ""  # "launch" | "attach" | ""
        self._flight_scan_offset: int = 0
        self._seen_flight_warnings: set[str] = set()
        self._auto_issue_keys: Dict[str, Dict[str, Any]] = {}  # per-session dedup of auto-filed issues
        self._last_stop_summary: Optional[Dict[str, Any]] = None
        self._shutting_down: bool = False

    # ------------------------------------------------------------------
    # Internal helpers (caller holds self._lock)
    # ------------------------------------------------------------------

    def _elapsed_ms(self) -> float:
        if self._launch_time <= 0:
            return 0.0
        return round((time.monotonic() - self._launch_time) * 1000.0, 2)

    def _record_dap(self, direction: str, msg: Dict[str, Any]) -> None:
        self._dap_ring.append({
            "t_ms": self._elapsed_ms(),
            "dir": direction,
            "msg": msg,
        })

    def _record_tool_call(self, name: str, args: Dict[str, Any], result: Dict[str, Any]) -> int:
        self._tool_seq += 1
        entry = {
            "seq": self._tool_seq,
            "t_ms": self._elapsed_ms(),
            "tool": name,
            "args": args,
            "result_keys": list(result.keys()) if isinstance(result, dict) else [],
            "state": result.get("state") if isinstance(result, dict) else None,
            "error": result.get("error") if isinstance(result, dict) else None,
        }
        self._tool_calls.append(entry)
        if len(self._tool_calls) > 2000:
            self._tool_calls = self._tool_calls[-2000:]
        return self._tool_seq

    def _append_output(self, category: str, text: str) -> None:
        for line in text.splitlines():
            self._output_seq += 1
            self._output_ring.append((self._output_seq, category, line))
            if "connected to ValkAgent" in line:
                self._agent_info_line = line.strip()
            if "Lost connection to the agent" in line:
                self._saw_connection_lost = True

    def _drain_buffered_events(self) -> List[Dict[str, Any]]:
        """Process non-control events sitting in DapClient.events; return stop/exit/term events in order."""
        if not self._dap:
            return []
        control: List[Dict[str, Any]] = []
        remaining: List[Dict[str, Any]] = []
        for ev in self._dap.events:
            name = ev.get("event")
            body = ev.get("body") or {}
            if name == "output":
                self._append_output(body.get("category", "console"), body.get("output", ""))
            elif name == "breakpoint":
                self._apply_bp_changed_event(body)
            elif name in ("stopped", "exited", "terminated"):
                control.append(ev)
            else:
                remaining.append(ev)
        self._dap.events = remaining
        return control

    def _apply_bp_changed_event(self, body: Dict[str, Any]) -> None:
        bp = body.get("breakpoint") or {}
        bp_id = bp.get("id")
        if bp_id is None:
            return
        for rec in self._bp_map.values():
            for b in rec.get("bound", []):
                if b.get("id") == bp_id:
                    if "verified" in bp:
                        b["verified"] = bp["verified"]
                    if "line" in bp:
                        b["line"] = bp["line"]
                    if "message" in bp:
                        b["message"] = bp["message"]
        for fb in self._func_bps:
            if fb.get("id") == bp_id:
                if "verified" in bp:
                    fb["verified"] = bp["verified"]

    def _clear_stop_cache(self) -> None:
        self._last_stop_body = None
        self._last_frames = []
        self._last_stop_summary = None

    def _dap_request(self, command: str, arguments: Optional[Dict[str, Any]] = None, timeout: float = 15.0) -> Dict[str, Any]:
        if not self._dap:
            raise RuntimeError("No active debug session")
        try:
            resp = self._dap.request(command, arguments, timeout=timeout)
        except TimeoutError as ex:
            issue = self._auto_fault(
                summary=f"DAP request '{command}' timed out after {timeout}s",
                expected=f"DAP response for {command}",
                observed=str(ex),
                suspect_hint=command,
            )
            raise _AdapterFaultError(str(ex), issue) from ex
        except (OSError, BrokenPipeError) as ex:
            if self._state in ("stopped", "running", "starting"):
                self._state = "exited"
                issue = self._auto_fault(
                    summary=f"dbg_adapter.exe exited unexpectedly during '{command}'",
                    expected=f"DAP response for {command}",
                    observed=f"{type(ex).__name__}: {ex}",
                    suspect_hint="connection",
                )
                raise _AdapterFaultError(str(ex), issue) from ex
            raise
        except RuntimeError as ex:
            msg = str(ex)
            if "EOF from dbg_adapter.exe" in msg and self._state in ("stopped", "running", "starting"):
                self._state = "exited"
                issue = self._auto_fault(
                    summary=f"dbg_adapter.exe exited unexpectedly during '{command}'",
                    expected=f"DAP response for {command}",
                    observed=msg,
                    suspect_hint="connection",
                )
                raise _AdapterFaultError(msg, issue) from ex
            # §7.8: auto-file DAP error responses for server-built requests (not user-typed evaluate or launch/attach env errors)
            _server_built = {
                "configurationDone", "setBreakpoints", "setFunctionBreakpoints",
                "stackTrace", "scopes", "variables", "threads", "modules",
                "continue", "next", "stepIn", "stepOut", "pause",
            }
            for needle, err_class, hint in _DAP_NON_BUG_ERRORS:
                if needle in msg:
                    raise _DapUsageError(msg, err_class, hint) from ex
            if command in _server_built and self._state in ("stopped", "running", "starting"):
                issue = self._auto_fault(
                    summary=f"DAP request '{command}' returned error response",
                    expected=f"successful DAP response for {command}",
                    observed=msg,
                    suspect_hint=command,
                )
                raise _AdapterFaultError(msg, issue) from ex
            raise
        return resp

    def _query_modules_raw(self) -> List[Dict[str, Any]]:
        if not self._dap or self._state in ("idle", "exited"):
            return []
        try:
            resp = self._dap.request("modules", {}, timeout=5.0)
            return resp.get("body", {}).get("modules", [])
        except Exception:
            return []

    def _diagnose_unbound_reason(self, file_path: str, bp_resp: Dict[str, Any], modules: List[Dict[str, Any]]) -> str:
        msg = (bp_resp.get("message") or "").strip()
        target_mods = [m for m in modules if m.get("isUserCode")]
        has_target_filter = bool((self._launch_args.get("targetDlls") or "").strip())
        if not target_mods:
            # When target_dlls is set and none of those target modules are loaded yet, do not fall back to system DLLs (ntdll/kernel32).
            if has_target_filter or not modules:
                return "module not loaded yet"
            target_mods = modules
        mismatched = [m for m in target_mods if "mismatch" in (m.get("symbolStatus") or "").lower()]
        if mismatched:
            names = ", ".join(m.get("name", "?") for m in mismatched)
            return f"module loaded, PDB mismatch (GUID/age) for {names}"
        no_pdb = [m for m in target_mods if (m.get("symbolStatus") or "").lower() == "no pdb"]
        matched = [m for m in target_mods if (m.get("symbolStatus") or "").lower() == "matched"]
        if not matched and no_pdb:
            names = ", ".join(m.get("name", "?") for m in no_pdb)
            return f"module loaded, no matching PDB in symbol_paths ({names})"
        if msg and "Pending" not in msg:
            return msg
        return "PDB has no line for this file or no code at line"

    def _collect_unbound_breakpoints(self, modules: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
        unbound: List[Dict[str, Any]] = []
        mods = modules if modules is not None else self._query_modules_raw()
        for rec in self._bp_map.values():
            f = rec.get("file", "")
            for b in rec.get("bound", []):
                if not b.get("verified", False):
                    unbound.append({
                        "file": f,
                        "line": b.get("requested_line") or b.get("line"),
                        "reason": self._diagnose_unbound_reason(f, b, mods),
                    })
        for fb in self._func_bps:
            if not fb.get("verified", False):
                unbound.append({
                    "function": fb.get("name", ""),
                    "reason": self._diagnose_unbound_reason("", fb, mods),
                })
        return unbound

    def _read_source_excerpt(self, file_path: str, line: int, radius: int = 3) -> List[str]:
        if not file_path or line <= 0:
            return []
        roots = list(self._session_roots) + list(self.extra_source_roots)
        if roots and not _path_under_any(file_path, roots):
            return []
        if not os.path.isfile(file_path):
            return []
        out: List[str] = []
        lo = max(1, line - radius)
        hi = line + radius
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                for idx, txt in enumerate(f, 1):
                    if idx < lo:
                        continue
                    if idx > hi:
                        break
                    marker = ">" if idx == line else " "
                    out.append(f"{idx}:{marker} {txt.rstrip()}")
        except OSError:
            return []
        return out

    def _new_output_since_last_stop(self, cap: int = 20) -> Tuple[List[str], bool]:
        lines = [txt for (seq, _cat, txt) in self._output_ring if seq > self._output_cursor_for_stop]
        if self._output_ring:
            self._output_cursor_for_stop = self._output_ring[-1][0]
        truncated = len(lines) > cap
        return lines[:cap], truncated

    def _populate_stop_summary(self, stop_body: Dict[str, Any]) -> Dict[str, Any]:
        self._state = "stopped"
        self._last_stop_body = stop_body
        tid = stop_body.get("threadId")
        if tid is not None:
            self._last_thread_id = int(tid)
        reason = stop_body.get("reason", "stopped")

        frames: List[Dict[str, Any]] = []
        auto_issues: List[Dict[str, Any]] = []
        if self._last_thread_id is not None and self._dap:
            try:
                st = self._dap_request("stackTrace", {"threadId": self._last_thread_id, "levels": 20}, timeout=10.0)
                frames = st.get("body", {}).get("stackFrames", [])
            except _AdapterFaultError as ex:
                if ex.issue is not None:
                    auto_issues.append(ex.issue)
            except Exception:
                frames = []
        self._last_frames = frames

        top = frames[0] if frames else {}
        top_src = (top.get("source") or {}).get("path", "")
        top_line = int(top.get("line") or 0)
        top_frame = {
            "function": top.get("name", ""),
            "file": top_src,
            "line": top_line,
            "ip": top.get("instructionPointerReference", ""),
        }
        callers: List[str] = []
        for fr in frames[1:4]:
            fsrc = (fr.get("source") or {}).get("path", "")
            fbase = os.path.basename(fsrc) if fsrc else ""
            fln = int(fr.get("line") or 0)
            loc_str = f"{fbase}:{fln}" if fbase and fln else (fr.get("instructionPointerReference") or "")
            callers.append(f"{fr.get('name', '?')} ({loc_str})")

        if reason == "exception":
            self._last_exception = {
                "description": stop_body.get("description", ""),
                "text": stop_body.get("text", ""),
                "function": top_frame["function"],
                "file": top_frame["file"],
                "line": top_frame["line"],
            }

        new_out, out_trunc = self._new_output_since_last_stop(cap=20)
        summary: Dict[str, Any] = {
            "state": "stopped",
            "reason": reason,
            "thread_id": self._last_thread_id,
            "t_ms": self._elapsed_ms(),
            "frame": top_frame,
            "callers": callers,
            "source": self._read_source_excerpt(top_src, top_line),
            "new_output": new_out,
        }
        if out_trunc:
            summary["output_truncated"] = True
        if stop_body.get("description"):
            summary["description"] = stop_body["description"]
        if stop_body.get("text"):
            summary["text"] = stop_body["text"]

        unbound = self._collect_unbound_breakpoints()
        if unbound:
            summary["unbound_breakpoints"] = unbound

        # §7.8 cheap post-stop invariant checks + flight-recorder fault scan. Each auto issue is filed once per session.
        bp_issue = self._check_bp_stop_line(reason, top_src, top_line)
        if bp_issue is not None:
            auto_issues.append(bp_issue)
        ip_issue = self._check_ip_in_modules(reason, top_frame.get("ip", ""))
        if ip_issue is not None:
            auto_issues.append(ip_issue)
        auto_issues.extend(self._scan_flight_log_warnings())
        if auto_issues:
            summary["debugger_issue"] = auto_issues[0]
            if len(auto_issues) > 1:
                summary["debugger_issues"] = auto_issues

        self._last_stop_summary = summary
        return summary

    def _check_bp_stop_line(self, reason: str, top_src: str, top_line: int) -> Optional[Dict[str, Any]]:
        """A `breakpoint` stop must be on a bound BP line. The requested path and the PDB's source path can differ
        (filename/path-suffix binding: worktrees, a DLL built on another machine), so match the file by name."""
        if reason != "breakpoint" or top_line <= 0 or not top_src or not self._bp_map or self._func_bps:
            return None
        bound_lines = {
            (os.path.basename(rec["file"]).lower(), int(b.get("line") or 0))
            for rec in self._bp_map.values()
            for b in rec.get("bound", [])
            if b.get("verified")
        }
        if not bound_lines or (os.path.basename(top_src).lower(), top_line) in bound_lines:
            return None
        # A hard-coded __debugbreak()/DebugBreak() also stops with reason "breakpoint". Only flag the stop when the
        # source line is readable and has none.
        excerpt = self._read_source_excerpt(top_src, top_line, radius=0)
        if not excerpt or "debugbreak" in excerpt[0].lower() or "int 3" in excerpt[0].lower():
            return None
        return self._auto_file_issue(
            summary=f"Breakpoint stop at {os.path.basename(top_src)}:{top_line} did not match any bound BP line",
            expected=f"Stop on one of {sorted(bound_lines)}",
            observed=f"Stopped at {top_src}:{top_line}",
            suspect_hint="breakpoint",
            dedup_key=f"bp_line:{os.path.basename(top_src).lower()}:{top_line}",
        )

    def _check_ip_in_modules(self, reason: str, ip_ref: str) -> Optional[Dict[str, Any]]:
        """After a breakpoint or step stop, frame 0 must be inside a loaded image. Not checked for exceptions or
        pauses, where a wild IP, Wine's unix side or FEX-translated code are legitimate."""
        if reason not in ("breakpoint", "step") or not ip_ref.startswith("0x"):
            return None
        try:
            ip_val = int(ip_ref, 16)
        except ValueError:
            return None
        if ip_val == 0:
            return None
        ranges: List[Tuple[int, int]] = []
        for m in self._query_modules_raw():
            try:
                base = int(str(m.get("baseAddress") or m.get("addressRange") or "0"), 16)
                size = int(m.get("imageSize") or 0)
            except ValueError:
                return None
            if base == 0 or size <= 0:
                return None  # an image of unknown size: can't tell
            ranges.append((base, base + size))
        if not ranges or any(lo <= ip_val < hi for lo, hi in ranges):
            return None
        return self._auto_file_issue(
            summary=f"Frame 0 IP {ip_ref} is outside every loaded module after a {reason} stop",
            expected="Frame 0 IP inside a loaded module image range",
            observed=f"IP={ip_ref} across {len(ranges)} loaded modules",
            suspect_hint="stack",
            dedup_key=f"ip_outside:{reason}",
        )

    def _build_exit_summary(self, file_b47: bool = True) -> Dict[str, Any]:
        if self._state == "exited" and self._last_exit_summary is not None:
            return dict(self._last_exit_summary)  # already ended: don't re-file the same auto issue
        self._state = "exited"
        self._clear_stop_cache()
        new_out, _ = self._new_output_since_last_stop(cap=20)
        res: Dict[str, Any] = {
            "state": "exited",
            "t_ms": self._elapsed_ms(),
            "exit_code": self._last_exit_code,
            "exit_status": _format_exit_status(self._last_exit_code),
            "last_exception": self._last_exception,
            "new_output": new_out,
        }
        unbound = self._collect_unbound_breakpoints([])
        if unbound:
            res["unbound_breakpoints"] = unbound
        if file_b47 and (self._saw_connection_lost or not self._saw_exited_event):
            issue = self._auto_fault(
                summary="Lost connection to ValkAgent while session was live (B47)",
                expected="Target runs to normal exit or user debug_stop",
                observed="Received terminated without exited (agent connection lost)",
                suspect_hint="connection",
            )
            res["connection_lost"] = True
            if issue is not None:
                res["debugger_issue"] = issue
        self._last_exit_summary = res
        return res

    def _wait_control_event(self, timeout_s: float) -> Dict[str, Any]:
        """Wait for the next stopped / exited / terminated event, returning StopSummary, exit summary, or running."""
        if not self._dap:
            return {"state": self._state, "error": "No active debug session"}
        if self._state == "exited" and self._last_exit_summary is not None:
            # The session already ended (exit, adapter EOF, lost agent): answer at once instead of waiting out the
            # timeout and reporting a dead target as "running".
            return dict(self._last_exit_summary)
        timeout_s = max(0.1, min(float(timeout_s), 600.0))
        deadline = time.monotonic() + timeout_s

        def _handle_control_list(evts: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
            for idx, ev in enumerate(evts):
                ename = ev.get("event")
                ebody = ev.get("body") or {}
                if ename == "stopped":
                    # Put any subsequent control events back for the next wait
                    self._dap.events = evts[idx + 1:] + self._dap.events
                    return self._populate_stop_summary(ebody)
                if ename == "exited":
                    self._saw_exited_event = True
                    self._last_exit_code = ebody.get("exitCode")
                    # Wait briefly for matching `terminated` if not already in list
                    continue
                if ename == "terminated":
                    return self._build_exit_summary()
            return None

        # First scan buffered events (crucial per CLAUDE.md: stopped may arrive before response!)
        ctrl = self._drain_buffered_events()
        done = _handle_control_list(ctrl)
        if done is not None:
            return done
        if self._saw_exited_event:
            # Drain short window for terminated
            end_grace = min(deadline, time.monotonic() + 2.0)
            while time.monotonic() < end_grace:
                try:
                    msg = self._dap.read_message(timeout=max(0.05, end_grace - time.monotonic()))
                except TimeoutError:
                    break
                except RuntimeError:
                    break
                if msg.get("type") == "event":
                    self._dap.events.append(msg)
                    done = _handle_control_list(self._drain_buffered_events())
                    if done is not None:
                        return done
            return self._build_exit_summary()

        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            try:
                msg = self._dap.read_message(timeout=rem)
            except TimeoutError:
                break
            except RuntimeError as ex:
                if "EOF from dbg_adapter.exe" in str(ex):
                    issue = self._auto_fault(
                        summary="dbg_adapter.exe stdout closed unexpectedly while waiting for target",
                        expected="stopped, exited, or terminated DAP event",
                        observed=str(ex),
                        suspect_hint="connection",
                    )
                    res = self._build_exit_summary(file_b47=False)
                    if issue is not None:
                        res["debugger_issue"] = issue
                    self._last_exit_summary = res
                    return res
                raise
            if msg.get("type") == "event":
                self._dap.events.append(msg)
                done = _handle_control_list(self._drain_buffered_events())
                if done is not None:
                    return done
                if self._saw_exited_event:
                    return self._build_exit_summary()

        if self._state != "stopped":  # a timed-out wait on a stopped target must not report it as running
            self._state = "running"
        return {"state": self._state, "t_ms": self._elapsed_ms()}

    def _apply_breakpoints_for_file(self, file_path: str, specs: List[Dict[str, Any]]) -> Dict[str, Any]:
        dap_bps: List[Dict[str, Any]] = []
        resolved_meta: List[Dict[str, Any]] = []
        errors: List[str] = []

        for sp in specs:
            line = sp.get("line")
            text = sp.get("text")
            if line is None and text:
                line, err = _resolve_text_anchor(file_path, str(text), int(sp.get("occurrence", 1) or 1))
                if err:
                    errors.append(err)
                    continue
            if not line or int(line) <= 0:
                errors.append(f"invalid breakpoint spec (need line or text): {sp}")
                continue
            item: Dict[str, Any] = {"line": int(line)}
            if sp.get("condition"):
                item["condition"] = str(sp["condition"])
            if sp.get("hit_condition"):
                item["hitCondition"] = str(sp["hit_condition"])
            elif sp.get("hitCondition"):
                item["hitCondition"] = str(sp["hitCondition"])
            if sp.get("log_message"):
                item["logMessage"] = str(sp["log_message"])
            elif sp.get("logMessage"):
                item["logMessage"] = str(sp["logMessage"])
            dap_bps.append(item)
            resolved_meta.append({"requested_line": int(line), "text": text})

        resp = self._dap_request(
            "setBreakpoints",
            {"source": {"path": file_path}, "breakpoints": dap_bps},
            timeout=15.0,
        )
        bound = resp.get("body", {}).get("breakpoints", [])
        mods = self._query_modules_raw()
        out_list: List[Dict[str, Any]] = []
        for idx, b in enumerate(bound):
            req_ln = resolved_meta[idx]["requested_line"] if idx < len(resolved_meta) else b.get("line")
            entry = {
                "id": b.get("id"),
                "verified": bool(b.get("verified")),
                "requested_line": req_ln,
                "line": b.get("line"),
                "message": b.get("message", ""),
            }
            if not entry["verified"]:
                entry["unbound_reason"] = self._diagnose_unbound_reason(file_path, b, mods)
            out_list.append(entry)

        key = _norm_path(file_path)
        if out_list:
            self._bp_map[key] = {"file": file_path, "specs": specs, "bound": out_list}
        else:
            self._bp_map.pop(key, None)

        res: Dict[str, Any] = {"file": file_path, "breakpoints": out_list}
        if errors:
            res["anchor_errors"] = errors
        return res

    def _load_profile(self, profile_name: str, worktree: str = "") -> Dict[str, Any]:
        wt = os.path.abspath(worktree or os.getcwd())
        candidates: List[str] = []
        if self.profiles_path:
            candidates.append(self.profiles_path)
        candidates.append(os.path.join(wt, ".valkyrie", "profiles.json"))
        for p in candidates:
            if p and os.path.isfile(p):
                with open(p, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if profile_name in data:
                    raw = json.dumps(data[profile_name]).replace("${worktree}", wt.replace("\\", "\\\\"))
                    return json.loads(raw)
        raise FileNotFoundError(f"Profile {profile_name!r} not found in {candidates}")

    def _expand_var_recursive(self, var: Dict[str, Any], depth: int, max_children: int) -> Dict[str, Any]:
        val_str, trunc = _truncate_str(str(var.get("value", "")), 200)
        node: Dict[str, Any] = {
            "name": var.get("name", ""),
            "type": var.get("type", ""),
            "value": val_str,
        }
        if trunc:
            node["truncated"] = True
        vref = int(var.get("variablesReference") or 0)
        if depth > 0 and vref > 0 and self._dap:
            try:
                resp = self._dap_request("variables", {"variablesReference": vref}, timeout=10.0)
                kids = resp.get("body", {}).get("variables", [])
                capped = kids[:max_children]
                node["children"] = [self._expand_var_recursive(k, depth - 1, max_children) for k in capped]
                if len(kids) > max_children:
                    node["children_truncated"] = True
            except Exception:
                pass
        return node

    # ------------------------------------------------------------------
    # §7.8 Debugger fault reporting & bundle writer
    # ------------------------------------------------------------------

    def _next_issue_id(self) -> str:
        os.makedirs(self.issues_dir, exist_ok=True)
        day = _dt.datetime.now().strftime("%Y%m%d")
        prefix = f"VDI-{day}-"
        existing = [d for d in os.listdir(self.issues_dir) if d.startswith(prefix)]
        seq = 1
        for d in existing:
            tail = d[len(prefix):]
            if tail.isdigit():
                seq = max(seq, int(tail) + 1)
        return f"{prefix}{seq:03d}"

    def _guess_suspect_code(self, hint: str) -> str:
        h = (hint or "").lower()
        for key, code in _SUSPECT_CODE_MAP:
            if key in h:
                return code
        return "adapter/dap_server.inl / agent/debug_session.inl"

    def _write_issue_bundle(
        self,
        summary: str,
        expected: str,
        observed: str,
        issue_class: str = "debugger_bug",
        confidence: str = "suspected",
        auto: bool = False,
        reproduced: Optional[str] = None,
        related_calls: Optional[List[int]] = None,
        suspect_hint: str = "",
    ) -> Dict[str, Any]:
        issue_id = self._next_issue_id()
        bdir = os.path.join(self.issues_dir, issue_id)
        os.makedirs(bdir, exist_ok=True)

        # Write status file
        with open(os.path.join(bdir, "status"), "w", encoding="utf-8") as f:
            f.write("open\n")

        # Write tool_calls.jsonl & dap.jsonl
        with open(os.path.join(bdir, "tool_calls.jsonl"), "w", encoding="utf-8") as f:
            for tc in list(self._tool_calls):
                f.write(json.dumps(tc) + "\n")
        with open(os.path.join(bdir, "dap.jsonl"), "w", encoding="utf-8") as f:
            for dm in list(self._dap_ring):  # snapshot: the DapClient reader thread appends concurrently
                f.write(json.dumps(dm) + "\n")

        # Write launch.json, breakpoints.json, modules.json, stop.json
        with open(os.path.join(bdir, "launch.json"), "w", encoding="utf-8") as f:
            json.dump(self._launch_args, f, indent=2)
        with open(os.path.join(bdir, "breakpoints.json"), "w", encoding="utf-8") as f:
            json.dump({"source": list(self._bp_map.values()), "function": self._func_bps}, f, indent=2)
        mods = self._query_modules_raw() if self._state == "stopped" else []
        with open(os.path.join(bdir, "modules.json"), "w", encoding="utf-8") as f:
            json.dump(mods, f, indent=2)
        if self._last_stop_body:
            stop_snap: Dict[str, Any] = {
                "stop": self._last_stop_body,
                "thread_id": self._last_thread_id,
                "frames": self._last_frames[:10],
            }
            # Best-effort top-frame locals & registers snapshot when adapter is still live (§7.8)
            if self._state == "stopped" and self._dap is not None and self._last_frames:
                try:
                    top_fid = self._last_frames[0]["id"]
                    sc_resp = self._dap.request("scopes", {"frameId": top_fid}, timeout=3.0)
                    scopes = sc_resp.get("body", {}).get("scopes", [])
                    if scopes:
                        lv = self._dap.request("variables", {"variablesReference": scopes[0]["variablesReference"]}, timeout=3.0)
                        stop_snap["locals"] = [
                            {"name": v.get("name", ""), "type": v.get("type", ""), "value": v.get("value", "")}
                            for v in lv.get("body", {}).get("variables", [])[:50]
                        ]
                    if len(scopes) >= 2:
                        rv = self._dap.request("variables", {"variablesReference": scopes[1]["variablesReference"]}, timeout=3.0)
                        stop_snap["registers"] = {
                            r.get("name", ""): r.get("value", "")
                            for r in rv.get("body", {}).get("variables", [])
                        }
                except Exception:
                    pass
            with open(os.path.join(bdir, "stop.json"), "w", encoding="utf-8") as f:
                json.dump(stop_snap, f, indent=2)

        # Copy flight-recorder session log matching THIS adapter's PID (never steal an unrelated VS session log)
        flight_dir = os.path.join(bdir, "flight")
        os.makedirs(flight_dir, exist_ok=True)
        if os.path.isdir(self.log_dir) and self._adapter_pid:
            pattern = f"session_*_{self._adapter_pid}.jsonl"
            matches = sorted(glob.glob(os.path.join(self.log_dir, pattern)), key=os.path.getmtime, reverse=True)
            if matches:
                try:
                    shutil.copy2(matches[0], os.path.join(flight_dir, os.path.basename(matches[0])))
                except OSError:
                    pass

        # Optional --android-triage snapshot (ps + /proc/<pid>/task/*/{wchan,syscall})
        if self.android_triage and shutil.which("adb"):
            adir = os.path.join(bdir, "android")
            os.makedirs(adir, exist_ok=True)
            try:
                r = subprocess.run(["adb", "shell", "ps -A -o PID,STAT,NAME"], capture_output=True, text=True, timeout=5,
                                   stdin=subprocess.DEVNULL)  # never let a child read the MCP stdin
                with open(os.path.join(adir, "ps.txt"), "w", encoding="utf-8") as f:
                    f.write(r.stdout)
                wchan_cmd = (
                    "for p in $(pgrep -if 'wine|ValkAgent' 2>/dev/null); do "
                    "echo \"=== PID $p ===\"; "
                    "for t in /proc/$p/task/*; do "
                    "echo \"tid=$(basename $t) wchan=$(cat $t/wchan 2>/dev/null) syscall=$(cat $t/syscall 2>/dev/null)\"; "
                    "done; done"
                )
                rw = subprocess.run(["adb", "shell", wchan_cmd], capture_output=True, text=True, timeout=5,
                                    stdin=subprocess.DEVNULL)
                with open(os.path.join(adir, "wchan_syscall.txt"), "w", encoding="utf-8") as f:
                    f.write(rw.stdout)
            except Exception:
                pass

        # Write issue.md for the fixing agent
        steps_lines = [
            f"- #{tc['seq']} (`t={tc['t_ms']}ms`): `{tc['tool']}` -> state={tc.get('state')} err={tc.get('error')}"
            for tc in self._tool_calls[-25:]
        ]
        issue_md = "\n".join([
            f"# {issue_id}: {summary}",
            "",
            f"- **Class:** `{issue_class}`",
            f"- **Confidence:** `{confidence}`",
            f"- **Auto-detected:** `{auto}`",
            f"- **Reproduced:** `{reproduced or '1/1'}`",
            f"- **Created:** `{_dt.datetime.now().isoformat(timespec='seconds')}`",
            f"- **Related calls:** `{related_calls or []}`",
            "",
            "## Expected vs Observed",
            f"- **Expected:** {expected}",
            f"- **Observed:** {observed}",
            "",
            "## Scenario",
            f"- **Host / Port:** `{self._launch_args.get('host', '127.0.0.1')}:{self._launch_args.get('port', 47110)}` (autoStart={self._launch_args.get('autoStartAgent')})",
            f"- **Program:** `{self._launch_args.get('program', '')}`",
            f"- **Target DLLs:** `{self._launch_args.get('targetDlls', '')}`",
            f"- **Follow children:** `{self._launch_args.get('followChildren')}`",
            "",
            "## Versions",
            f"- **Adapter:** `{self.adapter_path}`",
            f"- **Agent:** `{self._agent_info_line or 'unknown'}`",
            "",
            "## Suspect Code",
            f"- `{self._guess_suspect_code(suspect_hint or summary)}`",
            "",
            "## Recent Steps",
            *(steps_lines or ["- (none)"]),
            "",
        ])
        with open(os.path.join(bdir, "issue.md"), "w", encoding="utf-8") as f:
            f.write(issue_md)

        record = {
            "id": issue_id,
            "class": issue_class,
            "confidence": confidence,
            "auto": auto,
            "summary": summary,
            "report": bdir,
        }
        self._session_issues.append(record)
        return record

    def _auto_file_issue(
        self, summary: str, expected: str, observed: str, suspect_hint: str = "", dedup_key: str = ""
    ) -> Optional[Dict[str, Any]]:
        """File an auto-detected debugger_bug bundle. Returns None when the same issue was already filed this session
        or the MCP server is shutting down (closing the adapter under a pending wait is not a debugger bug)."""
        if self._shutting_down:
            return None
        key = dedup_key or summary
        if key in self._auto_issue_keys:
            return None
        record = self._write_issue_bundle(
            summary=summary,
            expected=expected,
            observed=observed,
            issue_class="debugger_bug",
            confidence="suspected",
            auto=True,
            suspect_hint=suspect_hint,
        )
        self._auto_issue_keys[key] = record
        return record

    def _auto_fault(self, summary: str, expected: str, observed: str, suspect_hint: str = "") -> Optional[Dict[str, Any]]:
        """Like _auto_file_issue, but returns the earlier record for a repeat (a fault error always names its bundle)."""
        rec = self._auto_file_issue(summary, expected, observed, suspect_hint)
        return rec if rec is not None else self._auto_issue_keys.get(summary)

    def _scan_flight_log_warnings(self) -> List[Dict[str, Any]]:
        """§7.8: Scan new records in this adapter's flight-recorder log for debugger faults (_FLIGHT_FAULT_MSGS)
        and file one bundle per new fault kind."""
        if not self._adapter_pid or not os.path.isdir(self.log_dir):
            return []
        matches = sorted(
            glob.glob(os.path.join(self.log_dir, f"session_*_{self._adapter_pid}.jsonl")),
            key=os.path.getmtime,
            reverse=True,
        )
        if not matches:
            return []
        found: List[Dict[str, Any]] = []
        try:
            with open(matches[0], "rb") as f:
                f.seek(self._flight_scan_offset)
                data = f.read()
        except OSError:
            return []
        # Only consume complete lines: the adapter may be mid-write of the last record.
        end = data.rfind(b"\n") + 1
        self._flight_scan_offset += end
        for raw in data[:end].splitlines():
            try:
                rec = json.loads(raw.decode("utf-8", errors="replace"))
            except (json.JSONDecodeError, ValueError):
                continue
            if not isinstance(rec, dict) or (rec.get("msg") or "") not in _FLIGHT_FAULT_MSGS:
                continue
            if (rec.get("lvl") or "").lower() not in ("warn", "err"):
                continue
            key = f"{(rec.get('comp') or '').lower()}:{rec.get('msg')}"
            if key in self._seen_flight_warnings:
                continue
            self._seen_flight_warnings.add(key)
            found.append(rec)
        issues: List[Dict[str, Any]] = []
        for rec in found:
            comp = rec.get("comp") or ""
            msg = rec.get("msg") or ""
            issue = self._auto_file_issue(
                summary=f"Flight recorder {rec.get('lvl')} in {comp}: {msg}",
                expected="No debugger-fault records in the flight recorder during the session",
                observed=json.dumps(rec.get("data") or rec)[:300],
                suspect_hint=comp if comp != "agent" else msg,
                dedup_key=f"flight:{comp}:{msg}",
            )
            if issue is not None:
                issues.append(issue)
        return issues

    # ------------------------------------------------------------------
    # Public tool implementations
    # ------------------------------------------------------------------

    def debug_launch(
        self,
        program: str = "",
        args: Optional[List[str]] = None,
        cwd: str = "",
        target_dlls: str = "",
        symbol_paths: Optional[List[str]] = None,
        host: str = "127.0.0.1",
        port: int = 47110,
        auto_start_agent: bool = True,
        follow_children: bool = True,
        stop_on_entry: bool = False,
        breakpoints: Optional[List[Dict[str, Any]]] = None,
        function_breakpoints: Optional[List[str]] = None,
        timeout_s: float = 60.0,
        profile: Optional[str] = None,
        worktree: str = "",
    ) -> Dict[str, Any]:
        with self._lock:
            if self._dap is not None:
                self._stop_locked(mode="terminate")

            # Merge launch profile if requested
            if profile:
                prof = self._load_profile(profile, worktree=worktree)
                if not program:
                    program = prof.get("program", "")
                if args is None and "args" in prof:
                    args = list(prof["args"])
                if not cwd:
                    cwd = prof.get("cwd", "")
                if not target_dlls:
                    target_dlls = prof.get("target_dlls", "")
                if symbol_paths is None and "symbol_paths" in prof:
                    symbol_paths = list(prof["symbol_paths"])
                if host == "127.0.0.1" and "host" in prof:
                    host = prof["host"]
                if port == 47110 and "port" in prof:
                    port = int(prof["port"])
                if auto_start_agent and "auto_start_agent" in prof:
                    auto_start_agent = bool(prof["auto_start_agent"])
                if follow_children and "follow_children" in prof:
                    follow_children = bool(prof["follow_children"])

            if not program:
                return {"state": "idle", "class": "environment", "error": "Missing 'program' argument (or launch profile)"}
            if not os.path.isfile(self.adapter_path):
                return {"state": "idle", "class": "environment", "error": f"dbg_adapter.exe not found at {self.adapter_path}"}

            os.makedirs(self.log_dir, exist_ok=True)
            self._state = "starting"
            self._session_mode = "launch"
            self._flight_scan_offset = 0
            self._seen_flight_warnings.clear()
            self._auto_issue_keys.clear()
            self._launch_time = time.monotonic()
            self._agent_info_line = ""
            self._last_exception = None
            self._last_exit_code = None
            self._saw_exited_event = False
            self._saw_connection_lost = False
            self._last_exit_summary: Optional[Dict[str, Any]] = None
            self._bp_map.clear()
            self._func_bps.clear()
            self._clear_stop_cache()
            self._dap_ring.clear()

            sym_list = list(symbol_paths or [])
            self._session_roots = [os.path.abspath(p) for p in sym_list if p and os.path.exists(p)]
            if cwd and os.path.exists(cwd):
                self._session_roots.append(os.path.abspath(cwd))
            if worktree and os.path.exists(worktree):
                self._session_roots.append(os.path.abspath(worktree))
            if os.path.exists(_REPO_ROOT):
                self._session_roots.append(_REPO_ROOT)

            agent_path = os.path.join(os.path.dirname(self.adapter_path), "ValkAgent.exe")
            launch_payload = {
                "autoStartAgent": bool(auto_start_agent),
                "agentPath": agent_path,
                "followChildren": bool(follow_children),
                "host": host,
                "port": int(port),
                "program": program,
                "args": list(args or []),
                "cwd": cwd or (os.path.dirname(program) if os.path.exists(program) else ""),
                "targetDlls": target_dlls,
                "symbolPaths": sym_list,
                "stopOnEntry": bool(stop_on_entry),
            }
            self._launch_args = launch_payload

            self._dap = DapClient(
                self.adapter_path,
                extra_args=["--log-dir", self.log_dir],
                on_send=lambda m: self._record_dap("out", m),
                on_recv=lambda m: self._record_dap("in", m),
            )
            self._adapter_pid = self._dap.proc.pid

            try:
                self._dap_request("initialize", {"adapterID": "wine-dll-dbg"}, timeout=10.0)
                self._dap_request("launch", launch_payload, timeout=20.0)
            except (RuntimeError, TimeoutError) as ex:
                err_txt = str(ex)
                self._stop_locked(mode="terminate")
                # Classify connection/environment errors cleanly (§7.8: no bug bundle for environment errors)
                if "Could not connect to ValkAgent" in err_txt:
                    hint = (
                        f"Agent not reachable at {host}:{port}. Start ValkAgent.exe on the target "
                        "(or pass auto_start_agent=true for a local one). For Winlator, start it inside Winlator "
                        "and run `adb forward tcp:{p} tcp:{p}`."
                    ).format(p=port)
                    return {"state": "idle", "class": "environment", "error": hint, "raw": err_txt}
                if "Hello handshake failed" in err_txt:
                    return {
                        "state": "idle",
                        "class": "environment",
                        "error": f"Agent busy (another client connected) or non-Valkyrie listener on {host}:{port}",
                        "raw": err_txt,
                    }
                return {"state": "idle", "class": "environment", "error": err_txt}

            try:
                self._dap.wait_event("initialized", timeout=15.0)
                self._drain_buffered_events()

                # Group initial breakpoints by file and set BEFORE configurationDone!
                bound_summary: List[Dict[str, Any]] = []
                by_file: Dict[str, List[Dict[str, Any]]] = {}
                for sp in (breakpoints or []):
                    fp = sp.get("file", "")
                    if fp:
                        by_file.setdefault(fp, []).append(sp)
                for fp, specs in by_file.items():
                    bound_summary.append(self._apply_breakpoints_for_file(fp, specs))

                if function_breakpoints:
                    fb_resp = self._dap_request(
                        "setFunctionBreakpoints",
                        {"breakpoints": [{"name": n} for n in function_breakpoints]},
                        timeout=10.0,
                    )
                    self._func_bps = [
                        {"name": function_breakpoints[i], **b}
                        for i, b in enumerate(fb_resp.get("body", {}).get("breakpoints", []))
                    ]

                self._dap_request("configurationDone", {}, timeout=15.0)
            except Exception as ex:  # noqa: BLE001 - never leave the adapter/agent running on a failed start
                self._stop_locked(mode="terminate")
                return {"state": "idle", "class": "debugger_bug",
                        "error": f"Session start failed after launch: {ex}"}
            self._state = "running"
            res = self._wait_control_event(timeout_s)
            res["bound_breakpoints"] = bound_summary
            self._record_tool_call("debug_launch", {"program": program, "port": port}, res)
            return res

    def debug_attach(
        self,
        process_id: int,
        host: str = "127.0.0.1",
        port: int = 47110,
        auto_start_agent: bool = True,
        target_dlls: str = "",
        symbol_paths: Optional[List[str]] = None,
        breakpoints: Optional[List[Dict[str, Any]]] = None,
        function_breakpoints: Optional[List[str]] = None,
        timeout_s: float = 30.0,
    ) -> Dict[str, Any]:
        with self._lock:
            if self._dap is not None:
                # Terminate a previous launch session so we don't leave its launched target running!
                prev_mode = "terminate" if self._session_mode == "launch" else "detach"
                self._stop_locked(mode=prev_mode)
            os.makedirs(self.log_dir, exist_ok=True)
            self._state = "starting"
            self._session_mode = "attach"
            self._flight_scan_offset = 0
            self._seen_flight_warnings.clear()
            self._auto_issue_keys.clear()
            self._launch_time = time.monotonic()
            self._agent_info_line = ""
            self._last_exception = None
            self._last_exit_code = None
            self._saw_exited_event = False
            self._saw_connection_lost = False
            self._last_exit_summary: Optional[Dict[str, Any]] = None
            self._bp_map.clear()
            self._func_bps.clear()
            self._clear_stop_cache()
            self._dap_ring.clear()

            sym_list = list(symbol_paths or [])
            self._session_roots = [os.path.abspath(p) for p in sym_list if p and os.path.exists(p)]
            if os.path.exists(_REPO_ROOT):
                self._session_roots.append(_REPO_ROOT)

            agent_path = os.path.join(os.path.dirname(self.adapter_path), "ValkAgent.exe")
            attach_payload = {
                "autoStartAgent": bool(auto_start_agent),
                "agentPath": agent_path,
                "host": host,
                "port": int(port),
                "processId": int(process_id),
                "targetDlls": target_dlls,
                "symbolPaths": sym_list,
            }
            self._launch_args = attach_payload

            self._dap = DapClient(
                self.adapter_path,
                extra_args=["--log-dir", self.log_dir],
                on_send=lambda m: self._record_dap("out", m),
                on_recv=lambda m: self._record_dap("in", m),
            )
            self._adapter_pid = self._dap.proc.pid

            try:
                self._dap_request("initialize", {"adapterID": "wine-dll-dbg"}, timeout=10.0)
                self._dap_request("attach", attach_payload, timeout=20.0)
            except (RuntimeError, TimeoutError) as ex:
                err_txt = str(ex)
                self._stop_locked(mode="detach")
                return {"state": "idle", "class": "environment", "error": err_txt}

            try:
                self._dap.wait_event("initialized", timeout=15.0)
                self._drain_buffered_events()

                bound_summary: List[Dict[str, Any]] = []
                by_file: Dict[str, List[Dict[str, Any]]] = {}
                for sp in (breakpoints or []):
                    fp = sp.get("file", "")
                    if fp:
                        by_file.setdefault(fp, []).append(sp)
                for fp, specs in by_file.items():
                    bound_summary.append(self._apply_breakpoints_for_file(fp, specs))

                if function_breakpoints:
                    fb_resp = self._dap_request(
                        "setFunctionBreakpoints",
                        {"breakpoints": [{"name": n} for n in function_breakpoints]},
                        timeout=10.0,
                    )
                    self._func_bps = [
                        {"name": function_breakpoints[i], **b}
                        for i, b in enumerate(fb_resp.get("body", {}).get("breakpoints", []))
                    ]

                self._dap_request("configurationDone", {}, timeout=15.0)
            except Exception as ex:  # noqa: BLE001 - never leave the adapter attached on a failed start
                self._stop_locked(mode="detach")
                return {"state": "idle", "class": "debugger_bug",
                        "error": f"Session start failed after attach: {ex}"}
            self._state = "running"
            res = self._wait_control_event(timeout_s)
            res["bound_breakpoints"] = bound_summary
            self._record_tool_call("debug_attach", {"process_id": process_id, "port": port}, res)
            return res

    def list_processes(
        self,
        host: str = "127.0.0.1",
        port: int = 47110,
        local: bool = False,
        name_filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        procs: List[Dict[str, Any]] = []
        if local:
            r = subprocess.run(["tasklist", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=10,
                               stdin=subprocess.DEVNULL)
            if r.returncode != 0:
                return {"error": r.stderr.strip() or "tasklist failed", "processes": []}
            for row in csv.reader(io.StringIO(r.stdout)):
                if len(row) >= 2 and row[1].strip().isdigit():
                    procs.append({"name": row[0].strip(), "pid": int(row[1].strip())})
        else:
            r = subprocess.run(
                [self.adapter_path, "--list-processes", "--host", host, "--port", str(port)],
                capture_output=True,
                stdin=subprocess.DEVNULL,
                text=True,
                timeout=10,
            )
            if r.returncode != 0:
                return {"class": "environment", "error": r.stderr.strip() or f"exit {r.returncode}", "processes": []}
            procs = json.loads(r.stdout)

        if name_filter:
            nf = name_filter.lower()
            procs = [p for p in procs if nf in p.get("name", "").lower()]
        truncated = len(procs) > 200
        res: Dict[str, Any] = {"processes": procs[:200], "total": len(procs)}
        if truncated:
            res["truncated"] = True
        return res

    def set_breakpoints(self, file: str, specs: List[Dict[str, Any]]) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            res = self._apply_breakpoints_for_file(file, specs)
            self._record_tool_call("set_breakpoints", {"file": file, "count": len(specs)}, res)
            return res

    def set_function_breakpoints(self, names: List[str]) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            resp = self._dap_request(
                "setFunctionBreakpoints",
                {"breakpoints": [{"name": n} for n in names]},
                timeout=10.0,
            )
            bound = resp.get("body", {}).get("breakpoints", [])
            self._func_bps = [
                {"name": names[i] if i < len(names) else "", **b} for i, b in enumerate(bound)
            ]
            res = {"breakpoints": self._func_bps}
            self._record_tool_call("set_function_breakpoints", {"names": names}, res)
            return res

    def run_and_collect(
        self,
        probes: List[Dict[str, Any]],
        stop_after_hits: Optional[int] = None,
        timeout_s: float = 60.0,
        then: str = "continue",
    ) -> Dict[str, Any]:
        """§7.7: Set probes, collect evaluated expressions & callers across hits in one call."""
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            if not probes:
                return {"error": "probes list must not be empty"}

            # Resolve all probe breakpoints and register them
            probe_states: List[Dict[str, Any]] = []
            by_file: Dict[str, List[Tuple[int, Dict[str, Any]]]] = {}
            for idx, pr in enumerate(probes):
                bp = pr.get("bp") or {}
                fp = bp.get("file", "")
                line = bp.get("line")
                text = bp.get("text")
                if line is None and text:
                    line, err = _resolve_text_anchor(fp, str(text), int(bp.get("occurrence", 1) or 1))
                    if err:
                        return {"error": f"probe[{idx}]: {err}"}
                if not fp or not line:
                    return {"error": f"probe[{idx}]: bp requires file and line|text"}
                pstate = {
                    "index": idx,
                    "file": fp,
                    "norm_file": _norm_path(fp),
                    "line": int(line),
                    "actual_line": int(line),
                    "spec": {**bp, "line": int(line)},
                    "evaluate": list(pr.get("evaluate") or []),
                    "max_hits": max(1, int(pr.get("max_hits", 20) or 20)),
                    "callers": max(0, int(3 if pr.get("callers") is None else pr.get("callers"))),
                    "hits": 0,
                    "rows": [],
                    "active": True,
                }
                probe_states.append(pstate)
                by_file.setdefault(fp, []).append((idx, pstate["spec"]))

            # setBreakpoints replaces a file's whole set, so keep the user's own breakpoints in each probed file
            # alongside the probes, and put back exactly the user's set when we return.
            user_specs: Dict[str, List[Dict[str, Any]]] = {
                fp: list((self._bp_map.get(_norm_path(fp)) or {}).get("specs", [])) for fp in by_file
            }

            def _apply_with_probes(fp: str) -> Dict[str, Any]:
                active = [ps["spec"] for ps in probe_states if ps["active"] and ps["file"] == fp]
                return self._apply_breakpoints_for_file(fp, user_specs[fp] + active)

            for fp, items in by_file.items():
                applied = _apply_with_probes(fp)
                probe_bound = applied.get("breakpoints", [])[len(user_specs[fp]):]
                for (pidx, _), binfo in zip(items, probe_bound):
                    if binfo.get("line"):
                        probe_states[pidx]["actual_line"] = int(binfo["line"])

            deadline = time.monotonic() + max(1.0, min(float(timeout_s), 600.0))
            total_hits = 0
            exit_summary: Optional[Dict[str, Any]] = None
            last_stop: Optional[Dict[str, Any]] = None

            while time.monotonic() < deadline:
                if self._state == "stopped":
                    tid = self._last_thread_id or 0
                    self._clear_stop_cache()
                    self._dap_request("continue", {"threadId": tid}, timeout=10.0)
                    self._state = "running"

                rem = max(0.2, deadline - time.monotonic())
                ev = self._wait_control_event(rem)
                if ev.get("state") == "exited":
                    exit_summary = ev
                    break
                if ev.get("state") == "running":
                    break

                # Stopped!
                last_stop = ev
                fr = ev.get("frame") or {}
                # The stop reports the PDB's source path, which differs from the probe's path when it bound by file
                # name or path suffix (worktrees, a DLL built elsewhere): match on the file name and the line.
                hit_base = os.path.basename(fr.get("file", "")).lower()
                hit_line = int(fr.get("line") or 0)

                matched_probe = None
                for ps in probe_states:
                    if (ps["active"] and os.path.basename(ps["file"]).lower() == hit_base
                            and hit_line in (ps["line"], ps["actual_line"])):
                        matched_probe = ps
                        break

                if matched_probe is None:
                    # Non-probe stop (e.g. exception or another user BP)
                    if ev.get("reason") == "exception":
                        break
                    continue

                matched_probe["hits"] += 1
                total_hits += 1
                vals: Dict[str, Any] = {}
                top_fid = self._last_frames[0]["id"] if self._last_frames else 0
                for expr in matched_probe["evaluate"]:
                    try:
                        er = self._dap_request("evaluate", {"frameId": top_fid, "expression": expr}, timeout=5.0)
                        b = er.get("body") or {}
                        vals[expr], _ = _truncate_str(str(b.get("result", "")), 160)
                    except Exception as ex:
                        vals[expr] = f"<error: {ex}>"

                row = {
                    "t_ms": ev.get("t_ms"),
                    "thread_id": ev.get("thread_id"),
                    "values": vals,
                    "callers": (ev.get("callers") or [])[: matched_probe["callers"]],
                }
                if len(matched_probe["rows"]) < 50:
                    matched_probe["rows"].append(row)

                # If this probe hit its cap, deactivate it and update that file's breakpoints
                if matched_probe["hits"] >= matched_probe["max_hits"]:
                    matched_probe["active"] = False
                    _apply_with_probes(matched_probe["file"])

                all_capped = all(not ps["active"] for ps in probe_states)
                if stop_after_hits is not None and total_hits >= int(stop_after_hits):
                    break
                if all_capped and then == "stop":
                    break

            # Remove the probes (restore the user's breakpoints) unless the session is gone.
            if self._dap is not None and self._state != "exited":
                for fp in by_file:
                    try:
                        self._apply_breakpoints_for_file(fp, user_specs[fp])
                    except Exception:  # noqa: BLE001 - best effort; the result below still reports the hits
                        pass

            res: Dict[str, Any] = {
                "state": self._state,
                "total_hits": total_hits,
                "probes": [
                    {
                        "index": ps["index"],
                        "file": ps["file"],
                        "line": ps["actual_line"],
                        "hits": ps["hits"],
                        "rows": ps["rows"],
                    }
                    for ps in probe_states
                ],
            }
            if exit_summary is not None:
                res["exit"] = exit_summary
            elif last_stop is not None and self._state == "stopped":
                res["last_stop"] = last_stop
            self._record_tool_call("run_and_collect", {"probes": len(probes), "total_hits": total_hits}, res)
            return res

    def list_modules(self, name_filter: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session", "modules": []}
            mods = self._query_modules_raw()
            if name_filter:
                nf = name_filter.lower()
                mods = [m for m in mods if nf in (m.get("name") or "").lower()]
            truncated = len(mods) > 200
            res: Dict[str, Any] = {"modules": mods[:200], "total": len(mods)}
            if truncated:
                res["truncated"] = True
            self._record_tool_call("list_modules", {"name_filter": name_filter}, res)
            return res

    def read_memory(
        self,
        address: Optional[str] = None,
        expression: Optional[str] = None,
        count: int = 64,
        frame_index: int = 0,
    ) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            count = max(1, min(int(count), 4096))
            mem_ref = (address or "").strip()
            if not mem_ref and expression:
                if not self._last_frames or frame_index >= len(self._last_frames):
                    return {"error": f"Invalid frame_index {frame_index}"}
                fid = self._last_frames[frame_index]["id"]
                er = self._dap_request("evaluate", {"frameId": fid, "expression": expression}, timeout=10.0)
                body = er.get("body") or {}
                # Prefer pointer value if result starts with 0x, else memoryReference (address of variable)
                res_txt = str(body.get("result", "")).strip()
                first_tok = res_txt.split()[0] if res_txt else ""
                if first_tok.startswith("0x") or first_tok.startswith("0X"):
                    mem_ref = first_tok
                elif body.get("memoryReference"):
                    mem_ref = str(body["memoryReference"])
                else:
                    return {"error": f"Expression {expression!r} did not resolve to an address ({res_txt})"}
            if not mem_ref:
                return {"error": "Provide either address (e.g. '0x140001000') or expression"}

            resp = self._dap_request("readMemory", {"memoryReference": mem_ref, "count": count}, timeout=10.0)
            body = resp.get("body") or {}
            raw = base64.b64decode(body.get("data", ""))
            addr_int = int(body.get("address", mem_ref), 0)
            res = {
                "address": body.get("address", mem_ref),
                "bytes_read": len(raw),
                "unreadable_bytes": int(body.get("unreadableBytes") or 0),
                "hex": raw.hex(),
                "dump": _format_hex_dump(addr_int, raw),
            }
            self._record_tool_call("read_memory", {"address": mem_ref, "count": count}, res)
            return res

    def _run_control(self, cmd: str, thread_id: Optional[int], timeout_s: float) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            if cmd in ("next", "stepIn", "stepOut") and self._state != "stopped":
                return {"state": self._state, "error_class": "usage",
                        "error": f"{cmd}: the target is not stopped (state={self._state}); call wait_for_stop or pause first"}
            tid = int(thread_id) if thread_id is not None else (self._last_thread_id or 0)
            try:
                self._dap_request(cmd, {"threadId": tid}, timeout=15.0)
            except _DapUsageError as ex:
                res = {"state": self._state, "error": str(ex), "error_class": ex.error_class, "hint": ex.hint}
                self._record_tool_call(cmd, {"thread_id": tid, "timeout_s": timeout_s}, res)
                return res  # the target did not move: keep the stop cache
            self._clear_stop_cache()
            self._state = "running"
            res = self._wait_control_event(timeout_s)
            self._record_tool_call(cmd, {"thread_id": tid, "timeout_s": timeout_s}, res)
            return res

    def continue_execution(self, thread_id: Optional[int] = None, timeout_s: float = 30.0) -> Dict[str, Any]:
        return self._run_control("continue", thread_id, timeout_s)

    def run_to_line(
        self,
        file: str,
        line: Optional[int] = None,
        text: Optional[str] = None,
        occurrence: int = 1,
        timeout_s: float = 30.0,
    ) -> Dict[str, Any]:
        """§7.7 P2: Run to a source line (or text anchor) via a temporary breakpoint, restoring prior file BPs."""
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            target_line = line
            if target_line is None and text:
                target_line, err = _resolve_text_anchor(file, str(text), int(occurrence or 1))
                if err:
                    return {"error": err}
            if not target_line or int(target_line) <= 0:
                return {"error": "run_to_line requires line or text"}
            target_line = int(target_line)

            if self._state not in ("stopped", "running"):
                return {"state": self._state, "error": f"run_to_line: no live target (state={self._state})"}

            key = _norm_path(file)
            prev_rec = self._bp_map.get(key)
            prev_specs: List[Dict[str, Any]] = list(prev_rec["specs"]) if prev_rec else []
            # Always add our own unconditional BP, even when the line already holds one: a user BP there may be
            # conditional, hit-counted or a logpoint, and then the run would go past the line.
            applied = self._apply_breakpoints_for_file(file, prev_specs + [{"line": target_line}])
            temp = (applied.get("breakpoints") or [{}])[-1]

            def _restore() -> None:
                if self._dap is not None and self._state != "exited":
                    try:
                        self._apply_breakpoints_for_file(file, prev_specs)
                    except Exception:  # noqa: BLE001 - best effort
                        pass

            # The adapter reports every unbound BP as pending (a DLL that loads later may bind it), so an unverified
            # temporary BP is not an error, but say so: the run then stops only if such a module loads.
            pending_warning = ""
            if not temp.get("verified"):
                pending_warning = (f"run_to_line: {os.path.basename(file)}:{target_line} is not bound in any loaded "
                                   f"module ({temp.get('unbound_reason') or temp.get('message') or 'pending'}); "
                                   "the run stops there only if a module containing it loads")
            try:
                if self._state == "stopped":
                    tid = self._last_thread_id or 0
                    self._dap_request("continue", {"threadId": tid}, timeout=15.0)
                    self._clear_stop_cache()
                    self._state = "running"
                res = self._wait_control_event(timeout_s)
            finally:
                _restore()
            if pending_warning and isinstance(res, dict):
                res["warning"] = pending_warning

            self._record_tool_call("run_to_line", {"file": file, "line": target_line}, res)
            return res

    def step_over(self, thread_id: Optional[int] = None, timeout_s: float = 30.0) -> Dict[str, Any]:
        return self._run_control("next", thread_id, timeout_s)

    def step_in(self, thread_id: Optional[int] = None, timeout_s: float = 30.0) -> Dict[str, Any]:
        return self._run_control("stepIn", thread_id, timeout_s)

    def step_out(self, thread_id: Optional[int] = None, timeout_s: float = 30.0) -> Dict[str, Any]:
        return self._run_control("stepOut", thread_id, timeout_s)

    def pause(self, timeout_s: float = 30.0) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            self._dap_request("pause", {"threadId": self._last_thread_id or 0}, timeout=10.0)
            res = self._wait_control_event(timeout_s)
            self._record_tool_call("pause", {"timeout_s": timeout_s}, res)
            return res

    def wait_for_stop(self, timeout_s: float = 30.0) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            if self._state == "stopped" and self._last_stop_summary is not None:
                # Already stopped: answer with the same stop. Don't re-run the post-stop checks (they'd re-file).
                return dict(self._last_stop_summary)
            res = self._wait_control_event(timeout_s)
            self._record_tool_call("wait_for_stop", {"timeout_s": timeout_s}, res)
            return res

    def get_stack(self, thread_id: Optional[int] = None, max_frames: int = 20) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            tid = int(thread_id) if thread_id is not None else (self._last_thread_id or 0)
            max_frames = max(1, min(int(max_frames), 100))
            st = self._dap_request("stackTrace", {"threadId": tid, "levels": max_frames}, timeout=10.0)
            frames = st.get("body", {}).get("stackFrames", [])
            self._last_thread_id = tid
            self._last_frames = frames
            out = [
                {
                    "index": idx,
                    "function": fr.get("name", ""),
                    "file": (fr.get("source") or {}).get("path", ""),
                    "line": int(fr.get("line") or 0),
                    "ip": fr.get("instructionPointerReference", ""),
                }
                for idx, fr in enumerate(frames)
            ]
            res = {"thread_id": tid, "frames": out}
            self._record_tool_call("get_stack", {"thread_id": tid, "max_frames": max_frames}, res)
            return res

    def get_locals(
        self,
        frame_index: int = 0,
        depth: int = 1,
        max_children: int = 50,
        filter: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            if not self._last_frames or frame_index < 0 or frame_index >= len(self._last_frames):
                return {"error": f"Invalid frame_index {frame_index} (have {len(self._last_frames)} frames)"}
            fid = self._last_frames[frame_index]["id"]
            scopes = self._dap_request("scopes", {"frameId": fid}, timeout=10.0).get("body", {}).get("scopes", [])
            if not scopes:
                return {"locals": []}
            loc_ref = scopes[0]["variablesReference"]
            raw_vars = self._dap_request("variables", {"variablesReference": loc_ref}, timeout=10.0).get("body", {}).get("variables", [])
            if filter:
                fl = filter.lower()
                raw_vars = [v for v in raw_vars if fl in (v.get("name") or "").lower()]
            depth = max(0, min(int(depth), 4))
            max_children = max(1, min(int(max_children), 100))
            truncated = len(raw_vars) > max_children
            out = [self._expand_var_recursive(v, depth, max_children) for v in raw_vars[:max_children]]
            res: Dict[str, Any] = {"frame_index": frame_index, "locals": out}
            if truncated:
                res["truncated"] = True
            self._record_tool_call("get_locals", {"frame_index": frame_index, "depth": depth}, res)
            return res

    def get_registers(self, frame_index: int = 0) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            if not self._last_frames or frame_index < 0 or frame_index >= len(self._last_frames):
                return {"error": f"Invalid frame_index {frame_index}"}
            fid = self._last_frames[frame_index]["id"]
            scopes = self._dap_request("scopes", {"frameId": fid}, timeout=10.0).get("body", {}).get("scopes", [])
            if len(scopes) < 2:
                return {"registers": {}}
            reg_scope = scopes[1]
            raw_regs = self._dap_request("variables", {"variablesReference": reg_scope["variablesReference"]}, timeout=10.0).get("body", {}).get("variables", [])
            res = {
                "frame_index": frame_index,
                "scope": reg_scope.get("name", "Registers"),
                "registers": {r.get("name", ""): r.get("value", "") for r in raw_regs},
            }
            self._record_tool_call("get_registers", {"frame_index": frame_index}, res)
            return res

    def evaluate(self, expression: str, frame_index: int = 0, depth: int = 0) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            if not self._last_frames or frame_index < 0 or frame_index >= len(self._last_frames):
                return {"error": f"Invalid frame_index {frame_index}"}
            fid = self._last_frames[frame_index]["id"]
            try:
                resp = self._dap_request("evaluate", {"frameId": fid, "expression": expression}, timeout=10.0)
            except _AdapterFaultError as ex:
                return _fault_result(self._state, ex)
            except RuntimeError as ex:
                return {"error": str(ex)}
            body = resp.get("body") or {}
            node = self._expand_var_recursive(
                {
                    "name": expression,
                    "type": body.get("type", ""),
                    "value": body.get("result", ""),
                    "variablesReference": body.get("variablesReference", 0),
                },
                max(0, min(int(depth), 4)),
                50,
            )
            if body.get("memoryReference"):
                node["memory_reference"] = body["memoryReference"]
            self._record_tool_call("evaluate", {"expression": expression, "frame_index": frame_index}, node)
            return node

    def list_threads(self) -> Dict[str, Any]:
        with self._lock:
            if not self._dap:
                return {"error": "No active debug session"}
            resp = self._dap_request("threads", {}, timeout=10.0)
            threads = resp.get("body", {}).get("threads", [])
            res = {"threads": threads}
            self._record_tool_call("list_threads", {}, res)
            return res

    def get_output(self, since_seq: int = 0, max_lines: int = 200) -> Dict[str, Any]:
        with self._lock:
            self._drain_buffered_events()
            max_lines = max(1, min(int(max_lines), 500))
            matched = [{"seq": seq, "category": cat, "text": txt} for (seq, cat, txt) in self._output_ring if seq > since_seq]
            truncated = len(matched) > max_lines
            res: Dict[str, Any] = {
                "lines": matched[:max_lines],
                "next_seq": self._output_seq,
            }
            if truncated:
                res["truncated"] = True
            return res

    def session_status(self) -> Dict[str, Any]:
        with self._lock:
            self._drain_buffered_events()
            res: Dict[str, Any] = {
                "state": self._state,
                "adapter_path": self.adapter_path,
                "adapter_pid": self._adapter_pid,
                "profiler_path": self.profiler_path,
                "profiles_dir": self.profiles_dir,
                "last_profile_path": self._last_profile_path,
                "agent_info": self._agent_info_line,
                "log_dir": self.log_dir,
                "issues_dir": self.issues_dir,
                "last_thread_id": self._last_thread_id,
                "last_stop": self._last_stop_body,
                "issues": list(self._session_issues),
            }
            return res

    def _stop_locked(self, mode: str = "terminate") -> Dict[str, Any]:
        terminate = (mode != "detach")
        if self._dap is not None:
            try:
                if terminate:
                    self._dap.send("terminate")
                self._dap.send("disconnect", {"terminateDebuggee": terminate})
                # Close stdin cleanly so the adapter flushes its flight-recorder log before exiting (§7.8)
                try:
                    if self._dap.proc.stdin:
                        self._dap.proc.stdin.close()
                except Exception:
                    pass
                try:
                    self._dap.proc.wait(timeout=3.0)
                except Exception:
                    pass
            except Exception:
                pass
            try:
                self._dap.close()
            except Exception:
                pass
            self._dap = None
        self._adapter_pid = None
        self._session_mode = ""
        self._flight_scan_offset = 0
        self._seen_flight_warnings.clear()
        self._state = "idle"
        self._clear_stop_cache()
        return {"state": "idle", "mode": mode, "issues": list(self._session_issues)}

    def debug_stop(self, mode: str = "terminate") -> Dict[str, Any]:
        with self._lock:
            res = self._stop_locked(mode=mode)
            self._record_tool_call("debug_stop", {"mode": mode}, res)
            return res

    def report_debugger_issue(
        self,
        summary: str,
        expected: str,
        observed: str,
        issue_class: str = "debugger_bug",
        confidence: str = "suspected",
        reproduced: Optional[str] = None,
        related_calls: Optional[List[int]] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            return self._write_issue_bundle(
                summary=summary,
                expected=expected,
                observed=observed,
                issue_class=issue_class,
                confidence=confidence,
                auto=False,
                reproduced=reproduced,
                related_calls=related_calls,
            )

    def list_debugger_issues(self, status: Optional[str] = None, since: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if not os.path.isdir(self.issues_dir):
                return {"issues": []}
            items: List[Dict[str, Any]] = []
            for entry in sorted(os.listdir(self.issues_dir), reverse=True):
                bdir = os.path.join(self.issues_dir, entry)
                if not os.path.isdir(bdir) or not entry.startswith("VDI-"):
                    continue
                st_path = os.path.join(bdir, "status")
                st_val = "open"
                if os.path.isfile(st_path):
                    with open(st_path, "r", encoding="utf-8", errors="replace") as f:
                        st_val = f.read().strip() or "open"
                if status and not st_val.startswith(status):
                    continue
                if since and entry < f"VDI-{since.replace('-', '')}":
                    continue
                summary = ""
                cls = ""
                md_path = os.path.join(bdir, "issue.md")
                if os.path.isfile(md_path):
                    with open(md_path, "r", encoding="utf-8", errors="replace") as f:
                        for ln in f:
                            if ln.startswith("# ") and not summary:
                                summary = ln[2:].strip()
                            elif ln.startswith("- **Class:**"):
                                cls = ln.split("`")[1] if "`" in ln else ""
                items.append({
                    "id": entry,
                    "class": cls,
                    "summary": summary,
                    "status": st_val,
                    "path": bdir,
                })
            return {"issues": items[:100]}

    # ------------------------------------------------------------------
    # ValkyrieProf MCP tools (§8.6)
    # ------------------------------------------------------------------

    def _add_session_roots(self, paths: List[str]) -> None:
        seen = {_norm_path(p) for p in self._session_roots}
        for p in paths:
            if not p or not os.path.exists(p):
                continue
            ap = os.path.abspath(p)
            np = _norm_path(ap)
            if np not in seen:
                self._session_roots.append(ap)
                seen.add(np)

    def _make_profile_out_path(self, stem: str, out_path: str = "") -> str:
        if out_path:
            ap = os.path.abspath(out_path)
            parent = os.path.dirname(ap)
            if parent:
                os.makedirs(parent, exist_ok=True)
            return ap
        os.makedirs(self.profiles_dir, exist_ok=True)
        safe = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in (stem or "profile")).strip("._") or "profile"
        ts = _dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:19]
        return os.path.join(self.profiles_dir, f"{safe}_{ts}.valkprof.json")

    def _load_valkprof_file(self, profile_path: str = "") -> Tuple[Optional[Dict[str, Any]], str, Optional[Dict[str, Any]]]:
        with self._lock:
            target = (profile_path or "").strip() or self._last_profile_path
        if not target:
            return None, "", {"class": "usage", "error": "No profile_path specified and no profile recorded in this session yet"}
        ap = os.path.abspath(target)
        if not os.path.isfile(ap):
            return None, ap, {"class": "environment", "error": f"Profile file not found: {ap}"}
        try:
            with open(ap, "r", encoding="utf-8") as f:
                doc = json.load(f)
        except Exception as ex:
            return None, ap, {"class": "usage", "error": f"Failed to parse profile JSON {ap}: {ex}"}
        if not isinstance(doc, dict) or doc.get("schema") != "valkprof-v1":
            return None, ap, {"class": "usage", "error": f"Not a valkprof-v1 JSON file: {ap}"}
        return doc, ap, None

    def profile_record(
        self,
        program: str = "",
        args: Optional[List[str]] = None,
        cwd: str = "",
        pid: Optional[int] = None,
        symbol_paths: Optional[List[str]] = None,
        host: str = "127.0.0.1",
        port: int = 47110,
        auto_start_agent: bool = True,
        rate_hz: int = 1000,
        duration_ms: int = 0,
        stack_bytes: int = 4096,
        arm64ec: bool = False,
        android_pmu: bool = False,
        adb_serial: str = "",
        pmu_events: str = "",
        no_pmu: bool = False,
        no_offcpu: bool = False,
        out_path: str = "",
        top_n: int = 15,
        timeout_s: float = 120.0,
        profile: Optional[str] = None,
        worktree: str = "",
    ) -> Dict[str, Any]:
        if profile:
            prof = self._load_profile(profile, worktree=worktree)
            if not program and pid is None:
                program = prof.get("program", "")
            if args is None and "args" in prof:
                args = list(prof["args"])
            if not cwd:
                cwd = prof.get("cwd", "")
            if symbol_paths is None and "symbol_paths" in prof:
                symbol_paths = list(prof["symbol_paths"])
            if host == "127.0.0.1" and "host" in prof:
                host = prof["host"]
            if port == 47110 and "port" in prof:
                port = int(prof["port"])
            if auto_start_agent and "auto_start_agent" in prof:
                auto_start_agent = bool(prof["auto_start_agent"])

        if not program and (pid is None or int(pid) <= 0):
            return {"class": "usage", "error": "Provide either 'program' (launch) or 'pid' (attach), or a launch 'profile'"}
        if not os.path.isfile(self.profiler_path):
            return {"class": "environment", "error": f"ValkProf.exe not found at {self.profiler_path}"}

        stem = os.path.splitext(os.path.basename(program))[0] if program else f"pid_{int(pid or 0)}"
        final_out = self._make_profile_out_path(stem, out_path)

        cmd: List[str] = [self.profiler_path, "record"]
        if auto_start_agent:
            cmd.append("--auto-start-agent")
            agent_exe = _resolve_agent_path(self.adapter_path)
            if os.path.isfile(agent_exe):
                cmd.extend(["--agent-path", agent_exe])
            # Avoid colliding with an existing listener on default port 47110 when auto-starting
            eff_port = 0 if int(port) == 47110 else int(port)
            cmd.extend(["--port", str(eff_port)])
        else:
            cmd.extend(["--host", host, "--port", str(int(port))])

        if program:
            cmd.extend(["--program", program])
            if args:
                cmd.extend(["--args", subprocess.list2cmdline([str(a) for a in args])])
            if cwd:
                cmd.extend(["--cwd", cwd])
        else:
            cmd.extend(["--pid", str(int(pid or 0))])

        eff_duration = int(duration_ms)
        if not program and eff_duration <= 0:
            eff_duration = 5000  # Prevent an unbounded attach capture when duration_ms is omitted
        if eff_duration > 0:
            cmd.extend(["--duration", str(eff_duration)])

        cmd.extend(["--rate", str(max(50, min(int(rate_hz), 10000)))])
        cmd.extend(["--stack-bytes", str(max(512, min(int(stack_bytes), 65536)))])

        sym_list = [str(s) for s in (symbol_paths or []) if s]
        for sp in sym_list:
            cmd.extend(["--symbol-path", sp])
        if arm64ec:
            cmd.append("--arm64ec")
        if android_pmu:
            cmd.append("--android")
            if adb_serial:
                cmd.extend(["--adb-serial", adb_serial])
            if pmu_events:
                cmd.extend(["--pmu-events", pmu_events])
            if no_pmu:
                cmd.append("--no-pmu")
            if no_offcpu:
                cmd.append("--no-offcpu")

        cmd.extend(["--out", final_out, "--quiet"])

        run_timeout = max(float(timeout_s), (eff_duration / 1000.0) + 30.0)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=run_timeout)
        except subprocess.TimeoutExpired:
            return {
                "class": "environment",
                "error": f"ValkProf.exe record timed out after {run_timeout:.1f}s",
                "hint": "Increase duration_ms/timeout_s or check whether the target process exited cleanly.",
            }
        except OSError as ex:
            return {"class": "environment", "error": f"Failed to execute ValkProf.exe: {ex}"}

        if proc.returncode != 0 or not os.path.isfile(final_out):
            err_txt = (proc.stderr or proc.stdout or f"ValkProf.exe exited with code {proc.returncode}").strip()
            cls, hint = _classify_profiler_error(err_txt)
            res_err: Dict[str, Any] = {"class": cls, "error": err_txt[:800]}
            if hint:
                res_err["hint"] = hint
            return res_err

        doc, ap, load_err = self._load_valkprof_file(final_out)
        if load_err or doc is None:
            return load_err or {"error": "Failed to load recorded profile"}

        roots_to_add = list(sym_list)
        if cwd:
            roots_to_add.append(cwd)
        if worktree:
            roots_to_add.append(worktree)
        if program and os.path.exists(os.path.dirname(program)):
            roots_to_add.append(os.path.dirname(program))
        roots_to_add.append(_REPO_ROOT)

        summary = _summarize_valkprof_doc(doc, ap, top_n=top_n)
        with self._lock:
            self._last_profile_path = ap
            self._add_session_roots(roots_to_add)
            self._record_tool_call("profile_record", {"program": program, "pid": pid, "out_path": ap}, summary)
        return summary

    def profile_import_perf(
        self,
        perf_data_path: str,
        kallsyms_path: str = "",
        so_dirs: Optional[List[str]] = None,
        symbol_paths: Optional[List[str]] = None,
        cluster_map: str = "",
        target_name: str = "",
        pid: Optional[int] = None,
        arm64ec: bool = True,
        out_path: str = "",
        top_n: int = 15,
        timeout_s: float = 60.0,
    ) -> Dict[str, Any]:
        if not perf_data_path or not os.path.isfile(perf_data_path):
            return {"class": "environment", "error": f"perf.data file not found: {perf_data_path}"}
        if not os.path.isfile(self.profiler_path):
            return {"class": "environment", "error": f"ValkProf.exe not found at {self.profiler_path}"}

        stem = os.path.splitext(os.path.basename(target_name or perf_data_path))[0]
        final_out = self._make_profile_out_path(stem, out_path)

        cmd: List[str] = [self.profiler_path, "import-perf", "--perf-data", os.path.abspath(perf_data_path)]
        if kallsyms_path:
            cmd.extend(["--kallsyms", os.path.abspath(kallsyms_path)])
        for sd in (so_dirs or []):
            if sd:
                cmd.extend(["--so-dir", sd])
        for sp in (symbol_paths or []):
            if sp:
                cmd.extend(["--symbol-path", sp])
        if cluster_map:
            cmd.extend(["--cluster-map", cluster_map])
        if target_name:
            cmd.extend(["--target", target_name])
        if pid is not None and int(pid) > 0:
            cmd.extend(["--pid", str(int(pid))])
        if arm64ec:
            cmd.append("--arm64ec")
        cmd.extend(["--out", final_out, "--quiet"])

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(5.0, float(timeout_s)))
        except subprocess.TimeoutExpired:
            return {"class": "environment", "error": f"ValkProf.exe import-perf timed out after {timeout_s:.1f}s"}
        except OSError as ex:
            return {"class": "environment", "error": f"Failed to execute ValkProf.exe: {ex}"}

        if proc.returncode != 0 or not os.path.isfile(final_out):
            err_txt = (proc.stderr or proc.stdout or f"ValkProf.exe exited with code {proc.returncode}").strip()
            cls, hint = _classify_profiler_error(err_txt)
            res_err: Dict[str, Any] = {"class": cls, "error": err_txt[:800]}
            if hint:
                res_err["hint"] = hint
            return res_err

        doc, ap, load_err = self._load_valkprof_file(final_out)
        if load_err or doc is None:
            return load_err or {"error": "Failed to load imported profile"}

        summary = _summarize_valkprof_doc(doc, ap, top_n=top_n)
        with self._lock:
            self._last_profile_path = ap
            self._add_session_roots(list(symbol_paths or []) + list(so_dirs or []) + [_REPO_ROOT])
            self._record_tool_call("profile_import_perf", {"perf_data_path": perf_data_path, "out_path": ap}, summary)
        return summary

    def profile_inspect(
        self,
        profile_path: str = "",
        filter: str = "",
        bucket: str = "",
        top_n: int = 20,
        include_call_edges: bool = True,
        include_threads: bool = True,
        include_waits: bool = True,
    ) -> Dict[str, Any]:
        doc, ap, err = self._load_valkprof_file(profile_path)
        if err or doc is None:
            return err or {"error": "Failed to load profile"}
        summary = _summarize_valkprof_doc(
            doc,
            ap,
            top_n=top_n,
            filter_str=filter,
            bucket=bucket,
            include_call_edges=include_call_edges,
            include_threads=include_threads,
            include_waits=include_waits,
        )
        with self._lock:
            self._last_profile_path = ap
            self._record_tool_call("profile_inspect", {"profile_path": ap, "filter": filter, "bucket": bucket}, summary)
        return summary

    def profile_line_heat(
        self,
        profile_path: str = "",
        file_filter: str = "",
        min_pct: float = 0.0,
        top_lines: int = 25,
        include_source: bool = True,
        context_lines: int = 2,
    ) -> Dict[str, Any]:
        doc, ap, err = self._load_valkprof_file(profile_path)
        if err or doc is None:
            return err or {"error": "Failed to load profile"}

        flt = (file_filter or "").strip().lower()
        cap = max(1, min(int(top_lines), 100))
        radius = max(0, min(int(context_lines), 5))
        min_p = float(min_pct or 0.0)

        matched_files: List[str] = []
        rows: List[Dict[str, Any]] = []
        for fentry in (doc.get("lineHeat") or []):
            if not isinstance(fentry, dict):
                continue
            fpath = str(fentry.get("file") or "")
            if flt and flt not in fpath.lower():
                continue
            matched_files.append(fpath)
            for lentry in (fentry.get("lines") or []):
                if not isinstance(lentry, dict):
                    continue
                spct = float(lentry.get("selfPct") or 0.0)
                if spct < min_p:
                    continue
                rows.append({
                    "file": fpath,
                    "line": int(lentry.get("line") or 0),
                    "self_pct": spct,
                    "self_samples": int(lentry.get("selfSamples") or 0),
                })

        rows.sort(key=lambda r: (-r["self_pct"], -r["self_samples"], r["file"], r["line"]))
        total_matching = len(rows)
        top_rows = rows[:cap]

        if include_source:
            with self._lock:
                for r in top_rows:
                    excerpt = self._read_source_excerpt(r["file"], r["line"], radius=radius)
                    if excerpt:
                        r["excerpt"] = excerpt

        res: Dict[str, Any] = {
            "profile_path": ap,
            "matched_files": matched_files[:50],
            "total_matching_lines": total_matching,
            "lines": top_rows,
        }
        with self._lock:
            self._last_profile_path = ap
            self._record_tool_call("profile_line_heat", {"profile_path": ap, "file_filter": file_filter}, res)
        return res

    def cleanup_on_exit(self) -> None:
        # Never block up to 600s behind an in-flight FastMCP worker wait when stdin closes (§7 review). Closing the
        # adapter under that wait makes it see EOF: that is our shutdown, not a debugger fault, so file nothing.
        self._shutting_down = True
        acquired = self._lock.acquire(timeout=2.0)
        try:
            if acquired:
                if self._dap is not None:
                    self._stop_locked(mode="terminate")
            else:
                dap = self._dap
                if dap is not None:
                    try:
                        dap.close()
                    except Exception:
                        pass
        finally:
            if acquired:
                self._lock.release()


# ----------------------------------------------------------------------
# Tool registry metadata (shared by FastMCP and built-in stdlib MCP server)
# ----------------------------------------------------------------------

def _build_tool_specs(sess: ValkyrieMcpSession) -> List[Tuple[str, str, Callable[..., Dict[str, Any]], Dict[str, Any]]]:
    return [
        (
            "debug_launch",
            "Launch a Windows/Wine/Winlator target under ValkyrieDbg, bind breakpoints before configurationDone, and wait for first stop or exit. Supports launch profiles (.valkyrie/profiles.json) and text-anchored BpSpecs.",
            sess.debug_launch,
            {
                "type": "object",
                "properties": {
                    "profile": {"type": ["string", "null"]},
                    "worktree": {"type": "string"},
                    "program": {"type": "string"},
                    "args": {"type": "array", "items": {"type": "string"}},
                    "cwd": {"type": "string"},
                    "target_dlls": {"type": "string"},
                    "symbol_paths": {"type": "array", "items": {"type": "string"}},
                    "host": {"type": "string"},
                    "port": {"type": "integer"},
                    "auto_start_agent": {"type": "boolean"},
                    "follow_children": {"type": "boolean"},
                    "stop_on_entry": {"type": "boolean"},
                    "breakpoints": {"type": "array", "items": {"type": "object"}},
                    "function_breakpoints": {"type": "array", "items": {"type": "string"}},
                    "timeout_s": {"type": "number"},
                },
            },
        ),
        (
            "debug_attach",
            "Attach to a running local, WSL2 Wine, or Android Winlator process by PID and wait for stop.",
            sess.debug_attach,
            {
                "type": "object",
                "required": ["process_id"],
                "properties": {
                    "process_id": {"type": "integer"},
                    "host": {"type": "string"},
                    "port": {"type": "integer"},
                    "auto_start_agent": {"type": "boolean"},
                    "target_dlls": {"type": "string"},
                    "symbol_paths": {"type": "array", "items": {"type": "string"}},
                    "breakpoints": {"type": "array", "items": {"type": "object"}},
                    "function_breakpoints": {"type": "array", "items": {"type": "string"}},
                    "timeout_s": {"type": "number"},
                },
            },
        ),
        (
            "list_processes",
            "List running processes via remote ValkAgent ListProcesses RPC or local tasklist.",
            sess.list_processes,
            {
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "port": {"type": "integer"},
                    "local": {"type": "boolean"},
                    "name_filter": {"type": ["string", "null"]},
                },
            },
        ),
        (
            "set_breakpoints",
            "Replace breakpoints for a source file. Each spec accepts line or text+occurrence plus optional condition, hit_condition, log_message. Reports unbound reasons.",
            sess.set_breakpoints,
            {
                "type": "object",
                "required": ["file", "specs"],
                "properties": {
                    "file": {"type": "string"},
                    "specs": {"type": "array", "items": {"type": "object"}},
                },
            },
        ),
        (
            "set_function_breakpoints",
            "Replace function breakpoints by symbol name.",
            sess.set_function_breakpoints,
            {
                "type": "object",
                "required": ["names"],
                "properties": {"names": {"type": "array", "items": {"type": "string"}}},
            },
        ),
        (
            "run_and_collect",
            "Blocking: install probe breakpoints, automatically evaluate expressions and capture callers on each hit up to max_hits, and return compact per-probe rows plus exit summary.",
            sess.run_and_collect,
            {
                "type": "object",
                "required": ["probes"],
                "properties": {
                    "probes": {"type": "array", "items": {"type": "object"}},
                    "stop_after_hits": {"type": ["integer", "null"]},
                    "timeout_s": {"type": "number"},
                    "then": {"type": "string", "enum": ["continue", "stop"]},
                },
            },
        ),
        (
            "list_modules",
            "List loaded modules with base address, size, target flag, and PDB match status (matched, no pdb, pdb mismatch).",
            sess.list_modules,
            {"type": "object", "properties": {"name_filter": {"type": ["string", "null"]}}},
        ),
        (
            "read_memory",
            "Read target memory at an address or expression and return hex + ASCII dump.",
            sess.read_memory,
            {
                "type": "object",
                "properties": {
                    "address": {"type": ["string", "null"]},
                    "expression": {"type": ["string", "null"]},
                    "count": {"type": "integer"},
                    "frame_index": {"type": "integer"},
                },
            },
        ),
        (
            "continue_execution",
            "Blocking: resume target execution and wait for next stop or exit (returns state='running' on timeout).",
            sess.continue_execution,
            {"type": "object", "properties": {"thread_id": {"type": ["integer", "null"]}, "timeout_s": {"type": "number"}}},
        ),
        (
            "run_to_line",
            "Blocking: run to a specific source line (or text anchor) using a temporary breakpoint, restoring prior breakpoints for that file.",
            sess.run_to_line,
            {
                "type": "object",
                "required": ["file"],
                "properties": {
                    "file": {"type": "string"},
                    "line": {"type": ["integer", "null"]},
                    "text": {"type": ["string", "null"]},
                    "occurrence": {"type": "integer"},
                    "timeout_s": {"type": "number"},
                },
            },
        ),
        (
            "step_over",
            "Blocking: F10 source-level step over and wait for next stop.",
            sess.step_over,
            {"type": "object", "properties": {"thread_id": {"type": ["integer", "null"]}, "timeout_s": {"type": "number"}}},
        ),
        (
            "step_in",
            "Blocking: F11 source-level step into and wait for next stop.",
            sess.step_in,
            {"type": "object", "properties": {"thread_id": {"type": ["integer", "null"]}, "timeout_s": {"type": "number"}}},
        ),
        (
            "step_out",
            "Blocking: Shift+F11 step out of current function and wait for next stop.",
            sess.step_out,
            {"type": "object", "properties": {"thread_id": {"type": ["integer", "null"]}, "timeout_s": {"type": "number"}}},
        ),
        (
            "pause",
            "Blocking: break into running target. Warning: on Winlator x64 (FEX), Break All on a spinning emulated thread can kill the target.",
            sess.pause,
            {"type": "object", "properties": {"timeout_s": {"type": "number"}}},
        ),
        (
            "wait_for_stop",
            "Blocking: wait for next stopped or exited event on a running target.",
            sess.wait_for_stop,
            {"type": "object", "properties": {"timeout_s": {"type": "number"}}},
        ),
        (
            "get_stack",
            "Return call stack frames [{index, function, file, line, ip}] for thread_id (defaults to last stopped thread).",
            sess.get_stack,
            {"type": "object", "properties": {"thread_id": {"type": ["integer", "null"]}, "max_frames": {"type": "integer"}}},
        ),
        (
            "get_locals",
            "Inspect local variables for frame_index (0 = top), expanding up to depth.",
            sess.get_locals,
            {
                "type": "object",
                "properties": {
                    "frame_index": {"type": "integer"},
                    "depth": {"type": "integer"},
                    "max_children": {"type": "integer"},
                    "filter": {"type": ["string", "null"]},
                },
            },
        ),
        (
            "get_registers",
            "Return flattened register map for frame_index.",
            sess.get_registers,
            {"type": "object", "properties": {"frame_index": {"type": "integer"}}},
        ),
        (
            "evaluate",
            "Evaluate C++ expression (supports ., ->, [i], unary *, &, pointer casts, constants, enumerators, #defines) in frame_index.",
            sess.evaluate,
            {
                "type": "object",
                "required": ["expression"],
                "properties": {
                    "expression": {"type": "string"},
                    "frame_index": {"type": "integer"},
                    "depth": {"type": "integer"},
                },
            },
        ),
        (
            "list_threads",
            "List active threads in the debugged process tree.",
            sess.list_threads,
            {"type": "object", "properties": {}},
        ),
        (
            "get_output",
            "Read lines from the capped output ring since since_seq.",
            sess.get_output,
            {"type": "object", "properties": {"since_seq": {"type": "integer"}, "max_lines": {"type": "integer"}}},
        ),
        (
            "session_status",
            "Return current session state, adapter path, connected agent info, flight-recorder log dir, and any recorded debugger issues.",
            sess.session_status,
            {"type": "object", "properties": {}},
        ),
        (
            "debug_stop",
            "Destructive: end the debug session by terminating or detaching the debuggee and closing dbg_adapter.exe.",
            sess.debug_stop,
            {"type": "object", "properties": {"mode": {"type": "string", "enum": ["terminate", "detach"]}}},
        ),
        (
            "report_debugger_issue",
            "Record a self-contained ValkyrieDbg issue bundle (issue.md, dap.jsonl, tool_calls.jsonl, flight log, stop snapshot) for a suspected debugger bug or limitation.",
            sess.report_debugger_issue,
            {
                "type": "object",
                "required": ["summary", "expected", "observed"],
                "properties": {
                    "summary": {"type": "string"},
                    "expected": {"type": "string"},
                    "observed": {"type": "string"},
                    "issue_class": {"type": "string", "enum": ["debugger_bug", "limitation"]},
                    "confidence": {"type": "string", "enum": ["confirmed", "suspected"]},
                    "reproduced": {"type": ["string", "null"]},
                    "related_calls": {"type": ["array", "null"], "items": {"type": "integer"}},
                },
            },
        ),
        (
            "list_debugger_issues",
            "List recorded ValkyrieDbg issue bundles from the local issues directory.",
            sess.list_debugger_issues,
            {
                "type": "object",
                "properties": {
                    "status": {"type": ["string", "null"]},
                    "since": {"type": ["string", "null"]},
                },
            },
        ),
        (
            "profile_record",
            "Capture a live monitor-mode CPU/wait/PMU profile via ValkProf.exe (Protocol v5, optional Android simpleperf --android) and return a compact summary (EC buckets, per-cluster PMU, top hotspots, call edges, waits, threads) plus the saved .valkprof.json path.",
            sess.profile_record,
            {
                "type": "object",
                "properties": {
                    "profile": {"type": ["string", "null"]},
                    "worktree": {"type": "string"},
                    "program": {"type": "string"},
                    "args": {"type": "array", "items": {"type": "string"}},
                    "cwd": {"type": "string"},
                    "pid": {"type": ["integer", "null"]},
                    "symbol_paths": {"type": "array", "items": {"type": "string"}},
                    "host": {"type": "string"},
                    "port": {"type": "integer"},
                    "auto_start_agent": {"type": "boolean"},
                    "rate_hz": {"type": "integer"},
                    "duration_ms": {"type": "integer"},
                    "stack_bytes": {"type": "integer"},
                    "arm64ec": {"type": "boolean"},
                    "android_pmu": {"type": "boolean"},
                    "adb_serial": {"type": "string"},
                    "pmu_events": {"type": "string"},
                    "no_pmu": {"type": "boolean"},
                    "no_offcpu": {"type": "boolean"},
                    "out_path": {"type": "string"},
                    "top_n": {"type": "integer"},
                    "timeout_s": {"type": "number"},
                },
            },
        ),
        (
            "profile_import_perf",
            "Convert an offline Android simpleperf / Linux perf.data (PERFILE2) plus optional kallsyms and .so directories into a valkprof-v1 JSON file and return its compact summary.",
            sess.profile_import_perf,
            {
                "type": "object",
                "required": ["perf_data_path"],
                "properties": {
                    "perf_data_path": {"type": "string"},
                    "kallsyms_path": {"type": "string"},
                    "so_dirs": {"type": "array", "items": {"type": "string"}},
                    "symbol_paths": {"type": "array", "items": {"type": "string"}},
                    "cluster_map": {"type": "string"},
                    "target_name": {"type": "string"},
                    "pid": {"type": ["integer", "null"]},
                    "arm64ec": {"type": "boolean"},
                    "out_path": {"type": "string"},
                    "top_n": {"type": "integer"},
                    "timeout_s": {"type": "number"},
                },
            },
        ),
        (
            "profile_inspect",
            "Query a recorded valkprof-v1 JSON profile (defaults to the last profile recorded/imported in this session) with optional function/module/file filter and EC bucket filter.",
            sess.profile_inspect,
            {
                "type": "object",
                "properties": {
                    "profile_path": {"type": "string"},
                    "filter": {"type": "string"},
                    "bucket": {"type": "string"},
                    "top_n": {"type": "integer"},
                    "include_call_edges": {"type": "boolean"},
                    "include_threads": {"type": "boolean"},
                    "include_waits": {"type": "boolean"},
                },
            },
        ),
        (
            "profile_line_heat",
            "Return the hottest source lines from a valkprof-v1 JSON profile (defaults to the last recorded/imported profile), optionally filtered by filename and enriched with source code excerpts from allowed roots.",
            sess.profile_line_heat,
            {
                "type": "object",
                "properties": {
                    "profile_path": {"type": "string"},
                    "file_filter": {"type": "string"},
                    "min_pct": {"type": "number"},
                    "top_lines": {"type": "integer"},
                    "include_source": {"type": "boolean"},
                    "context_lines": {"type": "integer"},
                },
            },
        ),
    ]


# ----------------------------------------------------------------------
# Stdlib JSON-RPC 2.0 MCP stdio fallback (works with zero pip packages!)
# ----------------------------------------------------------------------

def _run_stdlib_mcp_stdio(sess: ValkyrieMcpSession) -> None:
    specs = _build_tool_specs(sess)
    tool_map = {name: fn for (name, _desc, fn, _schema) in specs}
    tool_defs = [
        {"name": name, "description": desc, "inputSchema": schema}
        for (name, desc, _fn, schema) in specs
    ]

    # MCP stdio is UTF-8. Piped stdin/stdout default to the ANSI code page (cp1252) on Windows, which garbles
    # non-ASCII paths and raises UnicodeDecodeError (killing the server) on bytes such as 0x9D in "❌".
    for stream in (sys.stdin, sys.stdout):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace", newline="\n")  # type: ignore[attr-defined]
        except Exception:
            pass

    def write_msg(obj: Dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
        sys.stdout.flush()

    for raw_line in sys.stdin:
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        try:
            req = json.loads(raw_line)
        except json.JSONDecodeError:
            write_msg({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue
        if not isinstance(req, dict):  # JSON-RPC batches are not used by MCP clients
            write_msg({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
            continue
        req_id = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "notifications/initialized" or req_id is None:
            continue
        if method == "initialize":
            write_msg({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "valkyrie-dbg", "version": "1.0.15"},
                },
            })
        elif method == "ping":
            write_msg({"jsonrpc": "2.0", "id": req_id, "result": {}})
        elif method == "tools/list":
            write_msg({"jsonrpc": "2.0", "id": req_id, "result": {"tools": tool_defs}})
        elif method == "tools/call":
            tname = params.get("name", "")
            targs = params.get("arguments") or {}
            fn = tool_map.get(tname)
            if fn is None:
                write_msg({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown tool: {tname}"},
                })
                continue
            try:
                sig = inspect.signature(fn)
                filtered_args = {k: v for k, v in targs.items() if k in sig.parameters}
                result = fn(**filtered_args)
                is_err = isinstance(result, dict) and bool(result.get("error"))
                write_msg({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result)}],
                        "isError": is_err,
                    },
                })
            except _AdapterFaultError as ex:
                write_msg({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(_fault_result(sess._state, ex))}],
                        "isError": True,
                    },
                })
            except Exception as ex:
                write_msg({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(ex)})}],
                        "isError": True,
                    },
                })
        else:
            write_msg({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            })


def _run_fastmcp(sess: ValkyrieMcpSession) -> None:
    mcp = FastMCP("valkyrie-dbg")

    # Wrap every sync session method in an async worker-thread call so long waits never stall stdio (§7.6 #1).
    try:
        from mcp.server.fastmcp.exceptions import ToolError  # type: ignore
    except Exception:  # older mcp: any exception becomes an isError result
        ToolError = RuntimeError  # type: ignore[misc,assignment]

    def _wrap(fn: Callable[..., Dict[str, Any]]):
        # `from __future__ import annotations` leaves the annotations as strings, and FastMCP does not re-evaluate a
        # supplied __signature__, so resolve them here (else pydantic: "debug_launchArguments is not fully defined").
        # The tools return a JSON string, so declare `str`: a Dict return annotation turns on structured output and
        # every call then fails output validation.
        sig = inspect.signature(fn, eval_str=True).replace(return_annotation=str)

        async def _async_tool(*args: Any, **kwargs: Any) -> str:
            def _invoke() -> Dict[str, Any]:
                try:
                    return fn(*args, **kwargs)
                except _AdapterFaultError as ex:
                    return _fault_result(sess._state, ex)

            res = await anyio.to_thread.run_sync(_invoke)
            text = json.dumps(res)
            if isinstance(res, dict) and res.get("error"):
                raise ToolError(text)  # surfaces as isError=true, like the stdlib server
            return text

        _async_tool.__name__ = fn.__name__
        _async_tool.__signature__ = sig  # type: ignore[attr-defined]
        return _async_tool

    for name, desc, fn, _schema in _build_tool_specs(sess):
        mcp.tool(name=name, description=desc)(_wrap(fn))

    mcp.run(transport="stdio")


def main() -> int:
    ap = argparse.ArgumentParser(description="ValkyrieDbg MCP Server (stdio)")
    ap.add_argument("--adapter", default="", help="Path to dbg_adapter.exe")
    ap.add_argument("--profiler", default="", help="Path to ValkProf.exe")
    ap.add_argument("--source-root", action="append", default=[], help="Allowed root for source excerpts")
    ap.add_argument("--profiles", default="", help="Optional user-level launch profiles JSON")
    ap.add_argument("--profiles-dir", default="", help="Override %%LocalAppData%%\\ValkyrieDbg\\profiles directory")
    ap.add_argument("--issues-dir", default="", help="Override %%LocalAppData%%\\ValkyrieDbg\\issues directory")
    ap.add_argument("--log-dir", default="", help="Override %%LocalAppData%%\\ValkyrieDbg\\logs directory")
    ap.add_argument("--android-triage", action="store_true", help="Capture adb ps snapshot on issue bundles")
    ap.add_argument("--stdlib-stdio", action="store_true", help="Force built-in stdlib JSON-RPC MCP server")
    args = ap.parse_args()

    sess = ValkyrieMcpSession(
        adapter_path=args.adapter,
        source_roots=args.source_root,
        profiles_path=args.profiles,
        issues_dir=args.issues_dir,
        log_dir=args.log_dir,
        android_triage=args.android_triage,
        profiler_path=args.profiler,
        profiles_dir=args.profiles_dir,
    )
    atexit.register(sess.cleanup_on_exit)

    try:
        if _HAS_FASTMCP and not args.stdlib_stdio:
            _run_fastmcp(sess)
        else:
            _run_stdlib_mcp_stdio(sess)
    finally:
        sess.cleanup_on_exit()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
