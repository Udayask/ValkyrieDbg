#!/usr/bin/env python3
"""Start the ValkyrieDbg MCP server (tools/valkyrie_mcp.py).

The server root is taken from, in order:
  1. the VALKYRIEDBG_ROOT environment variable (a ValkyrieDbg checkout; developer override);
  2. the server bundled inside the plugin (<plugin>/server, present in a plugin built by plugin/build_plugin.py);
  3. the plugin's own location, when it is loaded in place (`claude --plugin-dir <repo>/plugin/valkyrie-debug`);
  4. the current directory or one of its parents (Claude Code started inside the checkout).

The server needs the `mcp` Python package. If the interpreter on PATH lacks it, a private virtual environment is
created once under ${CLAUDE_PLUGIN_DATA} (or %LOCALAPPDATA%\\ValkyrieDbg\\plugin) and the package installed there. If
that fails, the server still starts, in its built-in stdlib mode.

Extra arguments are passed to valkyrie_mcp.py. Own switches (not passed on):
  --bootstrap-only      set up the Python environment, then exit (run once after install to avoid a slow first start)
Environment:
  VALKYRIEDBG_NO_BOOTSTRAP=1   never create the environment
  VALKYRIEDBG_VERBOSE=1        say on stderr which server root was chosen
stdout is the MCP transport, so everything here that talks goes to stderr.
"""
import hashlib
import os
import subprocess
import sys

_SERVER = os.path.join("tools", "valkyrie_mcp.py")
_REQS = os.path.join("tools", "requirements-mcp.txt")


def _log(msg: str) -> None:
    sys.stderr.write("valkyrie-debug: " + msg + "\n")
    sys.stderr.flush()


def _candidates():
    env_root = os.environ.get("VALKYRIEDBG_ROOT", "").strip()
    if env_root:
        yield os.path.abspath(env_root), "VALKYRIEDBG_ROOT"
    here = os.path.dirname(os.path.abspath(__file__))
    yield os.path.abspath(os.path.join(here, "..", "server")), "server bundled in the plugin"
    yield os.path.abspath(os.path.join(here, "..", "..", "..")), "plugin loaded in place"  # <repo>/plugin/valkyrie-debug/scripts
    d = os.path.abspath(os.getcwd())
    while True:
        yield d, "current directory"
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent


def _has_mcp(python: str) -> bool:
    try:
        return subprocess.call([python, "-c", "import mcp.server.fastmcp"],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
    except OSError:
        return False


def _data_dir() -> str:
    d = os.environ.get("CLAUDE_PLUGIN_DATA", "").strip()
    if d:
        return d
    return os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "ValkyrieDbg", "plugin")


def _sha256(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _python_for(root: str) -> str:
    """The interpreter to run the server with: PATH's python if it has `mcp`, else a private venv that does."""
    reqs = os.path.join(root, _REQS)
    if os.environ.get("VALKYRIEDBG_NO_BOOTSTRAP") or not os.path.isfile(reqs):
        return sys.executable
    if _has_mcp(sys.executable):
        return sys.executable
    venv = os.path.join(_data_dir(), "venv")
    py = os.path.join(venv, "Scripts", "python.exe") if os.name == "nt" else os.path.join(venv, "bin", "python")
    stamp = os.path.join(venv, ".requirements.sha256")
    want = _sha256(reqs)
    try:
        if not os.path.isfile(py):
            _log(f"creating a Python environment in {venv}")
            subprocess.check_call([sys.executable, "-m", "venv", venv], stdin=subprocess.DEVNULL, stdout=sys.stderr)
        have = ""
        if os.path.isfile(stamp):
            with open(stamp, "r", encoding="ascii") as f:
                have = f.read().strip()
        if have != want or not _has_mcp(py):
            _log("installing the MCP package (first run only; needs network access)")
            subprocess.check_call([py, "-m", "pip", "install", "--disable-pip-version-check", "-r", reqs],
                                  stdin=subprocess.DEVNULL, stdout=sys.stderr)
            with open(stamp, "w", encoding="ascii") as f:
                f.write(want)
        return py
    except (OSError, subprocess.CalledProcessError) as ex:
        _log(f"could not set up the MCP package ({ex}); starting the built-in stdlib MCP server instead. "
             f"Install it yourself with: {sys.executable} -m pip install -r \"{reqs}\"")
        return sys.executable


def main() -> int:
    argv = sys.argv[1:]
    bootstrap_only = "--bootstrap-only" in argv
    argv = [a for a in argv if a != "--bootstrap-only"]
    for root, why in _candidates():
        server = os.path.join(root, _SERVER)
        if not os.path.isfile(server):
            continue
        if os.environ.get("VALKYRIEDBG_VERBOSE"):
            _log(f"using {root} ({why})")
        py = _python_for(root)
        if bootstrap_only:
            _log(f"ready: {py}")
            return 0
        # stdio is the MCP transport: hand it straight to the server.
        return subprocess.call([py, server] + argv)
    sys.stderr.write(
        "valkyrie-debug: could not find tools/valkyrie_mcp.py. This plugin was not built with its server bundled; "
        "set VALKYRIEDBG_ROOT to your ValkyrieDbg checkout (the folder that contains tools/ and build/), "
        "or start Claude Code inside it.\n"
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
