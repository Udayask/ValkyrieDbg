#!/usr/bin/env python3
"""
ValkyrieDbg Flight-Recorder Log Triage Analyzer.

Usage:
    python tools/analyze_log.py <path-to-session.jsonl | logs-dir | ValkyrieDbg_Diagnostics_*.zip>
    python tools/analyze_log.py --tail 40 session.jsonl
    python tools/analyze_log.py --json session.jsonl
"""

import argparse
import glob
import json
import os
import sys
import zipfile
from typing import Any, Dict, List, Optional, Tuple


def load_records(target: str) -> Tuple[str, Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    env_info = None
    lines: List[str] = []
    source_label = target

    if os.path.isdir(target):
        search_dirs = [target]
        flight_sub = os.path.join(target, "flight")
        if os.path.isdir(flight_sub):
            search_dirs.insert(0, flight_sub)
        candidates: List[str] = []
        for sd in search_dirs:
            found = sorted(
                glob.glob(os.path.join(sd, "*.jsonl")),
                key=os.path.getmtime,
                reverse=True,
            )
            # Prefer flight-recorder session_*.jsonl over tool_calls.jsonl / dap.jsonl in issue bundles
            preferred = [p for p in found if os.path.basename(p).startswith("session_")]
            if preferred:
                candidates = preferred
                break
            if found and not candidates:
                candidates = found
        if not candidates:
            raise FileNotFoundError(f"No .jsonl logs found in directory: {target}")
        source_label = candidates[0]
        if os.path.isfile(os.path.join(target, "issue.md")):
            env_info = {"issueBundle": os.path.abspath(target), "issueId": os.path.basename(os.path.abspath(target))}
        with open(source_label, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    elif target.lower().endswith(".zip"):
        with zipfile.ZipFile(target, "r") as zf:
            if "environment.json" in zf.namelist():
                env_info = json.loads(zf.read("environment.json").decode("utf-8", errors="replace"))
            log_entries = sorted(
                [n for n in zf.namelist() if n.endswith(".jsonl")],
                reverse=True,
            )
            if not log_entries:
                raise FileNotFoundError(f"No .jsonl logs inside archive: {target}")
            chosen = log_entries[0]
            source_label = f"{target}::{chosen}"
            lines = zf.read(chosen).decode("utf-8", errors="replace").splitlines()
    else:
        with open(target, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()

    records: List[Dict[str, Any]] = []
    bad_lines = 0
    for ln in lines:
        ln = ln.strip()
        if not ln:
            continue
        try:
            records.append(json.loads(ln))
        except json.JSONDecodeError:
            bad_lines += 1
    if bad_lines:
        records.append({
            "ts": "",
            "t_ms": 0.0,
            "comp": "analyzer",
            "lvl": "warn",
            "msg": f"skipped_{bad_lines}_malformed_lines",
        })
    return source_label, env_info, records


def summarize(source_label: str, env_info: Optional[Dict[str, Any]], records: List[Dict[str, Any]]) -> Dict[str, Any]:
    session_hdr: Dict[str, Any] = {}
    agent_conn: Dict[str, Any] = {}
    exit_info: Dict[str, Any] = {}
    pdbs: List[Dict[str, Any]] = []
    bps: List[Dict[str, Any]] = []
    exceptions: List[Dict[str, Any]] = []
    suppressed_exc = 0
    slow_rpcs: List[Dict[str, Any]] = []
    failed_rpcs: List[Dict[str, Any]] = []
    failed_dap: List[Dict[str, Any]] = []
    warnings_and_errors: List[Dict[str, Any]] = []
    agent_events = 0
    comp_counts: Dict[str, int] = {}

    for r in records:
        comp = r.get("comp", "unknown")
        lvl = r.get("lvl", "info")
        msg = r.get("msg", "")
        data = r.get("data") or {}

        comp_counts[comp] = comp_counts.get(comp, 0) + 1
        if comp == "agent":
            agent_events += 1

        if lvl in ("warn", "err"):
            warnings_and_errors.append(r)

        if comp == "session" and msg == "session_start":
            session_hdr = data
        elif comp == "session" and msg == "agent_connected":
            agent_conn = data
        elif comp == "session" and msg == "exit":
            exit_info = data
        elif comp == "pdb":
            pdbs.append({"msg": msg, "lvl": lvl, **data})
        elif comp == "bp":
            bps.append({"msg": msg, **data})
        elif comp == "agent" and msg == "exception_break":
            exceptions.append(data)
        elif comp == "agent" and msg == "benign_exception_suppressed":
            suppressed_exc += 1
        elif comp == "rpc" and msg == "rpc_slow":
            slow_rpcs.append(data)
        elif comp == "rpc" and msg == "rpc_failed":
            failed_rpcs.append(data)
        elif comp == "dap" and msg == "response" and data.get("success") is False:
            failed_dap.append(data)

    duration_ms = records[-1].get("t_ms", 0.0) if records else 0.0

    return {
        "source": source_label,
        "environment": env_info,
        "totalRecords": len(records),
        "agentEventCount": agent_events,
        "durationMs": duration_ms,
        "componentCounts": comp_counts,
        "session": session_hdr,
        "connection": agent_conn,
        "exit": exit_info,
        "pdbs": pdbs,
        "breakpoints": bps,
        "exceptions": exceptions,
        "suppressedBenignExceptions": suppressed_exc,
        "slowRpcs": slow_rpcs,
        "failedRpcs": failed_rpcs,
        "failedDapResponses": failed_dap,
        "warningsAndErrors": warnings_and_errors,
    }


def print_report(summary: Dict[str, Any], records: List[Dict[str, Any]], tail_n: int) -> None:
    print("=" * 78)
    print("  VALKYRIEDBG FLIGHT-RECORDER DIAGNOSTIC REPORT")
    print("=" * 78)
    print(f"Source        : {summary['source']}")
    print(f"Total Events  : {summary['totalRecords']} (agent={summary['agentEventCount']})  |  Duration: {summary['durationMs']:.1f} ms")
    print(f"Components    : {summary['componentCounts']}")

    sess = summary["session"]
    conn = summary["connection"]
    if sess:
        print(f"Version       : ValkyrieDbg v{sess.get('version', '?')} (proto v{sess.get('protocolVersion', '?')})")
        print(f"DIA SDK       : ok={sess.get('diaOk')}  path={sess.get('msdiaPath', '')}")
    if conn:
        print(f"Target        : {conn.get('mode', '?')} -> {conn.get('program', '<attach>')}")
        print(f"Agent         : {conn.get('host')}:{conn.get('port')} (autoStart={conn.get('autoStart')}, followChildren={conn.get('followChildren')}, stopOnEntry={conn.get('stopOnEntry')})")
        print(f"Target DLLs   : {conn.get('targetDlls', '')}")
        print(f"Symbol Paths  : {conn.get('symbolPaths', [])}")
    if summary["exit"]:
        print(f"Process Exit  : code={summary['exit'].get('exitCode')}")

    print("\n--- MODULES & PDB HEALTH ---")
    if not summary["pdbs"]:
        print("  (none logged)")
    for p in summary["pdbs"]:
        status = "OK" if p.get("pdbLoaded") else "MISSING PDB"
        if p.get("msg") == "pdb_guid_mismatch":
            status = "PDB REJECTED (GUID/AGE)" if not p.get("pdbLoaded") else "GUID/AGE MISMATCH!"
        print(f"  [{status:18s}] pid={p.get('pid')} {p.get('dll')} @ {p.get('base')}  pdata={p.get('pdataCount', 0)}")
        if p.get("pdbPath"):
            print(f"      pdb: {p['pdbPath']}")
        if p.get("searchedPaths"):
            print(f"      searched: {p['searchedPaths']}")
        if p.get("msg") == "pdb_guid_mismatch":
            print(f"      expected GUID={p.get('expectedGuid')} age={p.get('expectedAge')}  vs  actual GUID={p.get('actualGuid')} age={p.get('actualAge')}")

    print("\n--- BREAKPOINTS ---")
    if not summary["breakpoints"]:
        print("  (none)")
    for b in summary["breakpoints"]:
        kind = b.get("msg", "")
        if "file" in b:
            snap = f" (snapped {b['snappedDelta']:+d})" if b.get("snappedDelta") else ""
            print(f"  {kind:24s} id={b.get('id')} {b.get('file')}:{b.get('reqLine')}->{b.get('actualLine')}{snap} va={b.get('va', '-')} reason={b.get('reason', 'ok')}")
        elif "func" in b:
            print(f"  {kind:24s} id={b.get('id')} func={b.get('func')} va={b.get('va', '-')}")
        else:
            print(f"  {kind:24s} pid={b.get('pid')} va={b.get('va', '-')} isTargetExe={b.get('isTargetExe')}")

    print("\n--- EXCEPTIONS & LATENCY ---")
    print(f"  Suppressed benign first-chance exceptions : {summary['suppressedBenignExceptions']}")
    print(f"  Exception breaks                          : {len(summary['exceptions'])}")
    for ex in summary["exceptions"]:
        print(f"    code={ex.get('code')} pid={ex.get('pid')} tid={ex.get('tid')} addr={ex.get('addr')} firstChance={ex.get('firstChance')} p0={ex.get('param0')} p1={ex.get('param1')}")
    print(f"  Slow RPCs (>50ms) : {len(summary['slowRpcs'])}  |  Failed RPCs : {len(summary['failedRpcs'])}  |  Failed DAP : {len(summary['failedDapResponses'])}")
    for sr in summary["slowRpcs"][:10]:
        print(f"    [SLOW RPC] {sr.get('rpc')} took {sr.get('elapsed_ms')} ms")
    for fr in summary["failedRpcs"][:10]:
        print(f"    [FAIL RPC] {fr.get('rpc')} ({fr.get('elapsed_ms')} ms)")
    for fd in summary["failedDapResponses"][:10]:
        print(f"    [FAIL DAP] {fd.get('cmd')}: {fd.get('message', '')}")

    print(f"\n--- WARNINGS & ERRORS ({len(summary['warningsAndErrors'])}) ---")
    for w in summary["warningsAndErrors"][:25]:
        print(f"  +{w.get('t_ms', 0):8.2f}ms [{w.get('lvl', '').upper():4s}] [{w.get('comp', ''):7s}] {w.get('msg')} {json.dumps(w.get('data', {}))}")

    print(f"\n--- LAST {tail_n} TIMELINE EVENTS ---")
    for r in records[-tail_n:]:
        data_str = json.dumps(r.get("data")) if "data" in r else ""
        if len(data_str) > 140:
            data_str = data_str[:137] + "..."
        print(f"  +{r.get('t_ms', 0):8.2f}ms (+{r.get('dt_ms', 0):6.2f}ms) [{r.get('lvl', ''):4s}] [{r.get('comp', ''):7s}] {r.get('msg'):26s} {data_str}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze ValkyrieDbg JSONL flight-recorder logs or diagnostic zips.")
    parser.add_argument("target", help="Path to .jsonl file, logs directory, or ValkyrieDbg_Diagnostics_*.zip")
    parser.add_argument("--tail", type=int, default=25, help="Number of trailing timeline events to show")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON summary")
    args = parser.parse_args()

    source_label, env_info, records = load_records(args.target)
    summary = summarize(source_label, env_info, records)
    if args.as_json:
        print(json.dumps(summary, indent=2))
    else:
        print_report(summary, records, args.tail)
    return 0


if __name__ == "__main__":
    sys.exit(main())
