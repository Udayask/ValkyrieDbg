#!/usr/bin/env python3
"""Start the ValkyrieDbg MCP server (tools/valkyrie_mcp.py) from a ValkyrieDbg checkout.

An installed plugin runs from a versioned copy, so the server is not found relative to the plugin. The checkout is
taken from, in order:
  1. the VALKYRIEDBG_ROOT environment variable;
  2. the plugin's own location, when it is loaded in place (`claude --plugin-dir <repo>/plugin/valkyrie-debug`);
  3. the current directory or one of its parents (Claude Code started inside the checkout).
Extra arguments are passed to valkyrie_mcp.py.
"""
import os
import subprocess
import sys

_SERVER = os.path.join("tools", "valkyrie_mcp.py")


def _candidates():
    env_root = os.environ.get("VALKYRIEDBG_ROOT", "").strip()
    if env_root:
        yield os.path.abspath(env_root)
    here = os.path.dirname(os.path.abspath(__file__))
    yield os.path.abspath(os.path.join(here, "..", "..", ".."))  # <repo>/plugin/valkyrie-debug/scripts
    d = os.path.abspath(os.getcwd())
    while True:
        yield d
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent


def main() -> int:
    for root in _candidates():
        server = os.path.join(root, _SERVER)
        if os.path.isfile(server):
            # stdio is the MCP transport: hand it straight to the server.
            return subprocess.call([sys.executable, server] + sys.argv[1:])
    sys.stderr.write(
        "valkyrie-debug: could not find tools/valkyrie_mcp.py. Set VALKYRIEDBG_ROOT to your ValkyrieDbg checkout "
        "(the folder that contains tools/ and build/), or start Claude Code inside it.\n"
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
