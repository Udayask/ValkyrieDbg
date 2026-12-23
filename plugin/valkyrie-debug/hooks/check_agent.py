#!/usr/bin/env python3
"""PreToolUse hook for mcp__valkyrie__debug_launch / debug_attach.

When the call won't start a local agent (auto_start_agent=false) and targets this machine, check that something
listens on the agent port. `adb forward` accepts connections on the PC side, so a Winlator phone counts as listening
once it is forwarded. If nothing listens, add a note for Claude (stdout JSON `additionalContext`; with exit code 0 a
hook's stderr reaches neither Claude nor the user). Never blocks the call.
"""
import json
import shutil
import socket
import subprocess
import sys

_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", ""}


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return 0
    args = payload.get("tool_input") or {}
    if args.get("auto_start_agent", True) or args.get("profile"):
        return 0  # a local agent is started for the call, or a launch profile decides (unknown here)
    host = str(args.get("host") or "127.0.0.1").strip().lower()
    if host not in _LOCAL_HOSTS:
        return 0  # a remote agent (another PC, WSL2 address): adb forwarding does not apply
    try:
        port = int(args.get("port") or 47110)
    except (TypeError, ValueError):
        return 0
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
        return 0
    except OSError:
        pass

    note = (f"Nothing is listening on 127.0.0.1:{port}, and auto_start_agent is false, so this launch will fail "
            f"with 'Agent not reachable'. Start ValkAgent.exe --port {port} on the target first.")
    adb = shutil.which("adb")
    if adb:
        try:
            fwd = subprocess.run([adb, "forward", "--list"], capture_output=True, text=True, timeout=5,
                                 stdin=subprocess.DEVNULL).stdout
        except (OSError, subprocess.SubprocessError):
            fwd = ""
        if f"tcp:{port} " not in fwd:
            note += (f" For a Winlator phone: start the agent inside Winlator, then run "
                     f"`adb forward tcp:{port} tcp:{port}`.")
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": note}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
