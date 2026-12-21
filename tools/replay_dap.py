#!/usr/bin/env python3
"""Replay a recorded DAP session from a §7.8 issue bundle's dap.jsonl against dbg_adapter.exe.

Remaps per-run dynamic IDs (threadId, frameId, variablesReference) from live replayed responses
so multi-stop inspection sessions replay cleanly across runs without aborting on non-fatal errors.

Usage:
    python tools/replay_dap.py <path-to-dap.jsonl> [--adapter <path-to-dbg_adapter.exe>] [--port <port>] [--timeout 15]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional

_TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.abspath(os.path.join(_TOOLS_DIR, ".."))
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from e2e_test import DapClient  # noqa: E402


def replay_dap_log(
    dap_jsonl_path: str,
    adapter_exe: str,
    timeout_s: float = 15.0,
    port_override: Optional[int] = None,
) -> Dict[str, Any]:
    records: List[Dict[str, Any]] = []
    with open(dap_jsonl_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))

    # Build a lookup of recorded responses by request_seq so we can pair recorded IDs with live IDs
    rec_resp_by_seq: Dict[int, Dict[str, Any]] = {}
    for rec in records:
        if rec.get("dir") == "in":
            msg = rec.get("msg") or {}
            if msg.get("type") == "response" and msg.get("request_seq") is not None:
                rec_resp_by_seq[int(msg["request_seq"])] = msg

    dap = DapClient(adapter_exe)
    sent_cmds: List[str] = []
    observed_stops: List[Dict[str, Any]] = []
    errors: List[Dict[str, Any]] = []
    pending_wait_events: List[str] = []
    last_stopped_tid: Optional[int] = None
    frame_id_map: Dict[int, int] = {}
    var_ref_map: Dict[int, int] = {}

    try:
        for rec in records:
            direction = rec.get("dir")
            msg = rec.get("msg") or {}
            mtype = msg.get("type")
            if direction == "in" and mtype == "event":
                ename = msg.get("event")
                if ename in ("initialized", "stopped", "exited", "terminated"):
                    pending_wait_events.append(ename)
            elif direction == "out" and mtype == "request":
                for ename in pending_wait_events:
                    ev = dap.wait_event(ename, timeout=timeout_s)
                    if ename == "stopped":
                        body = ev.get("body") or {}
                        observed_stops.append(body)
                        if body.get("threadId") is not None:
                            last_stopped_tid = int(body["threadId"])
                        frame_id_map.clear()
                        var_ref_map.clear()
                pending_wait_events.clear()

                cmd = msg.get("command", "")
                req_seq = msg.get("seq")
                args = dict(msg.get("arguments") or {})
                if cmd in ("launch", "attach") and port_override is not None:
                    args["port"] = int(port_override)
                if cmd in ("stackTrace", "continue", "next", "stepIn", "stepOut", "pause"):
                    if last_stopped_tid is not None and "threadId" in args:
                        args["threadId"] = last_stopped_tid
                if "frameId" in args and isinstance(args["frameId"], int) and args["frameId"] in frame_id_map:
                    args["frameId"] = frame_id_map[args["frameId"]]
                if "variablesReference" in args and isinstance(args["variablesReference"], int) and args["variablesReference"] in var_ref_map:
                    args["variablesReference"] = var_ref_map[args["variablesReference"]]

                sent_cmds.append(cmd)
                if cmd == "disconnect":
                    dap.send(cmd, args)
                    break

                try:
                    live_resp = dap.request(cmd, args, timeout=timeout_s)
                except RuntimeError as ex:
                    errors.append({"command": cmd, "seq": req_seq, "error": str(ex)})
                    if cmd in ("initialize", "launch", "attach"):
                        break
                    continue

                # Pair recorded IDs -> live IDs for subsequent scopes / variables / evaluate calls
                rec_resp = rec_resp_by_seq.get(int(req_seq)) if req_seq is not None else None
                if rec_resp and rec_resp.get("success"):
                    rbody = rec_resp.get("body") or {}
                    lbody = live_resp.get("body") or {}
                    if cmd == "stackTrace":
                        for rf, lf in zip(rbody.get("stackFrames", []), lbody.get("stackFrames", [])):
                            if rf.get("id") is not None and lf.get("id") is not None:
                                frame_id_map[int(rf["id"])] = int(lf["id"])
                    elif cmd == "scopes":
                        for rs, ls in zip(rbody.get("scopes", []), lbody.get("scopes", [])):
                            if rs.get("variablesReference") and ls.get("variablesReference"):
                                var_ref_map[int(rs["variablesReference"])] = int(ls["variablesReference"])
                    elif cmd == "variables":
                        for rv, lv in zip(rbody.get("variables", []), lbody.get("variables", [])):
                            if rv.get("variablesReference") and lv.get("variablesReference"):
                                var_ref_map[int(rv["variablesReference"])] = int(lv["variablesReference"])
                    elif cmd == "evaluate":
                        if rbody.get("variablesReference") and lbody.get("variablesReference"):
                            var_ref_map[int(rbody["variablesReference"])] = int(lbody["variablesReference"])

        for ename in pending_wait_events:
            try:
                ev = dap.wait_event(ename, timeout=timeout_s)
                if ename == "stopped":
                    observed_stops.append(ev.get("body") or {})
            except Exception:
                break
    finally:
        dap.close()

    return {
        "replayed_requests": len(sent_cmds),
        "commands": sent_cmds,
        "stops": observed_stops,
        "errors": errors,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Replay recorded dap.jsonl against dbg_adapter.exe")
    ap.add_argument("dap_jsonl", help="Path to dap.jsonl (from %LocalAppData%\\ValkyrieDbg\\issues\\<id>\\)")
    ap.add_argument(
        "--adapter",
        default=os.path.join(_REPO_ROOT, "build", "bin", "Release", "dbg_adapter.exe"),
        help="Path to dbg_adapter.exe",
    )
    ap.add_argument("--port", type=int, default=None, help="Override launch/attach TCP port during replay")
    ap.add_argument("--timeout", type=float, default=15.0)
    args = ap.parse_args()

    res = replay_dap_log(args.dap_jsonl, args.adapter, timeout_s=args.timeout, port_override=args.port)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
