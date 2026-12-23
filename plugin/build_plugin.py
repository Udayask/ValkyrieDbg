#!/usr/bin/env python3
"""Build a self-contained Claude Code marketplace holding the valkyrie-debug plugin.

    python plugin/build_plugin.py [--checkout <ValkyrieDbg checkout>] [--out <dir>] [--version X.Y.Z]
                                  [--include-triage] [--zip] [--no-validate]

The plugin in the checkout is a thin launcher over the checkout itself. This script packs everything it needs so
the result installs on a machine that has no checkout:

    <out>/
      .claude-plugin/marketplace.json
      README.md
      valkyrie-debug/
        .claude-plugin/plugin.json      version stamped
        .mcp.json  hooks/  skills/  scripts/run_mcp.py
        server/tools/                   valkyrie_mcp.py, e2e_test.py, requirements-mcp.txt
        server/build/bin/Release/       dbg_adapter.exe, ValkAgent.exe, msdia140.dll
        agents/arm64ec/ValkAgent.exe    for the device (only when built)
        BUILD.json                      commit, dirty flag, UTC time, sha256 of every binary

The server computes its root from its own location, so that layout makes it run unmodified.

It packs what is already built; it does not run CMake. Build the Release binaries first. Only the standard library is
needed. The output directory is only ever deleted if this script made it (it carries a marker file).
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

PLUGIN = "valkyrie-debug"
MARKETPLACE = "valkyriedbg"
MARKER = ".valkyrie-plugin-build"

TOOLS = ["valkyrie_mcp.py", "e2e_test.py", "requirements-mcp.txt"]  # e2e_test.py supplies DapClient
BINARIES = ["dbg_adapter.exe", "ValkAgent.exe", "msdia140.dll"]
ARM64EC_AGENT = Path("build-arm64ec/bin/Release/ValkAgent.exe")
SOURCE_DIRS = ["adapter", "agent", "protocol"]  # staleness check only


def die(msg: str) -> "None":
    sys.stderr.write(f"build_plugin: ERROR: {msg}\n")
    raise SystemExit(1)


def warn(msg: str) -> None:
    sys.stderr.write(f"build_plugin: warning: {msg}\n")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git(checkout: Path, *args: str) -> str:
    try:
        r = subprocess.run(["git", "-C", str(checkout), *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def rmtree(path: Path) -> None:
    def _onerror(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    shutil.rmtree(path, onerror=_onerror)


def put(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def newest_mtime(root: Path) -> float:
    best = 0.0
    for p in root.rglob("*"):
        if p.is_file() and p.suffix.lower() in (".cpp", ".hpp", ".h", ".inl", ".c", ".txt", ".cmake"):
            best = max(best, p.stat().st_mtime)
    return best


def main() -> int:
    # the validator prints non-ASCII (a check mark); a cp1252 console would crash on it
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    here = Path(__file__).resolve().parent  # <checkout>/plugin
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--checkout", default=str(here.parent), help="ValkyrieDbg checkout (default: this script's repo)")
    ap.add_argument("--out", default="", help="output marketplace directory (default: <checkout>/dist/valkyriedbg-marketplace)")
    ap.add_argument("--version", default="", help="plugin version to stamp (default: the version in plugin.json)")
    ap.add_argument("--include-triage", action="store_true",
                    help="also ship the valkyrie-triage skill (it only makes sense inside a ValkyrieDbg checkout)")
    ap.add_argument("--zip", action="store_true", help="also write <out>.zip")
    ap.add_argument("--no-validate", action="store_true", help="skip `claude plugin validate` and the smoke test")
    args = ap.parse_args()

    checkout = Path(args.checkout).resolve()
    src_plugin = checkout / "plugin" / PLUGIN
    out = Path(args.out).resolve() if args.out else checkout / "dist" / "valkyriedbg-marketplace"

    # ---- preflight: say everything that is missing at once --------------------------------------------------
    need = [src_plugin / ".claude-plugin" / "plugin.json", src_plugin / "scripts" / "run_mcp.py",
            src_plugin / ".mcp.json", src_plugin / "hooks" / "hooks.json", src_plugin / "skills" / PLUGIN / "SKILL.md"]
    need += [checkout / "tools" / t for t in TOOLS]
    need += [checkout / "build" / "bin" / "Release" / b for b in BINARIES]
    missing = [str(p) for p in need if not p.is_file()]
    if missing:
        die("missing inputs (build the Release binaries first: they are not committed):\n  " + "\n  ".join(missing))
    if out == checkout or checkout in out.parents and (checkout / "plugin") in (out, *out.parents):
        die(f"--out {out} is inside the plugin sources")
    if out.exists() and not (out / MARKER).is_file():
        die(f"{out} exists and was not created by this script (no {MARKER}); refusing to delete it. Pick another --out.")

    manifest = json.loads((src_plugin / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    version = args.version or manifest.get("version")
    if not version:
        die("no version: plugin.json has none and --version was not given")

    # a binary older than the sources it was built from is the classic silent mistake
    adapter = checkout / "build" / "bin" / "Release" / "dbg_adapter.exe"
    newest_src = max((newest_mtime(checkout / d) for d in SOURCE_DIRS if (checkout / d).is_dir()), default=0.0)
    if newest_src > adapter.stat().st_mtime:
        warn("sources under adapter/ agent/ protocol/ are newer than build/bin/Release/dbg_adapter.exe; "
             "the bundled binaries may be stale. Rebuild first if that is not intended.")

    commit = git(checkout, "rev-parse", "--short", "HEAD")
    dirty = bool(git(checkout, "status", "--porcelain", "--untracked-files=no"))
    if dirty:
        warn("the checkout has uncommitted changes to tracked files; BUILD.json records dirty=true.")

    # ---- stage ----------------------------------------------------------------------------------------------
    if out.exists():
        rmtree(out)
    pdir = out / PLUGIN
    pdir.mkdir(parents=True)
    (out / MARKER).write_text("created by plugin/build_plugin.py; safe to delete and rebuild\n", encoding="ascii")

    skip = {"__pycache__"}
    if not args.include_triage:
        skip.add("valkyrie-triage")
    for p in sorted(src_plugin.rglob("*")):
        rel = p.relative_to(src_plugin)
        if p.is_file() and not (set(rel.parts) & skip) and p.suffix != ".pyc":
            put(p, pdir / rel)

    for t in TOOLS:
        put(checkout / "tools" / t, pdir / "server" / "tools" / t)
    for b in BINARIES:
        put(checkout / "build" / "bin" / "Release" / b, pdir / "server" / "build" / "bin" / "Release" / b)
    if (checkout / ARM64EC_AGENT).is_file():
        put(checkout / ARM64EC_AGENT, pdir / "agents" / "arm64ec" / "ValkAgent.exe")
    else:
        warn(f"{ARM64EC_AGENT} not built: the ARM64EC device agent is not bundled.")
    if (checkout / "LICENSE").is_file():
        put(checkout / "LICENSE", pdir / "LICENSE")

    manifest["version"] = version
    (pdir / ".claude-plugin" / "plugin.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    binaries = {}
    for p in sorted(pdir.rglob("*")):
        if p.is_file() and p.suffix.lower() in (".exe", ".dll"):
            binaries[p.relative_to(pdir).as_posix()] = {"bytes": p.stat().st_size, "sha256": sha256(p)}
    (pdir / "BUILD.json").write_text(json.dumps({
        "plugin": PLUGIN, "version": version, "commit": commit or None, "dirty": dirty,
        "builtUtc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "binaries": binaries,
    }, indent=2) + "\n", encoding="utf-8")

    (out / ".claude-plugin").mkdir()
    (out / ".claude-plugin" / "marketplace.json").write_text(json.dumps({
        "name": MARKETPLACE,
        "description": "ValkyrieDbg: live agentic C++ debugging for Windows, WSL2 Wine and Android Winlator.",
        "owner": manifest.get("author") or {"name": "ValkyrieDbg"},
        "plugins": [{"name": PLUGIN, "source": f"./{PLUGIN}", "version": version,
                     "description": manifest.get("description", "")}],
    }, indent=2) + "\n", encoding="utf-8")

    (out / "README.md").write_text(
        f"# ValkyrieDbg plugin marketplace\n\nPlugin `{PLUGIN}` {version} (commit {commit or 'unknown'}).\n\n"
        f"Install, in Claude Code:\n\n```\n/plugin marketplace add <path to this folder>\n"
        f"/plugin install {PLUGIN}@{MARKETPLACE}\n```\n\n"
        "Needs Python 3 on PATH. The `mcp` package is installed into a private environment on first start;\n"
        "run `python <plugin>/scripts/run_mcp.py --bootstrap-only` once to do that ahead of time.\n"
        "Claude Code caches a plugin by version: bump the version when you rebuild, or reinstall.\n",
        encoding="utf-8")

    # ---- verify ---------------------------------------------------------------------------------------------
    problems = []
    if not args.no_validate:
        # 1. the server must start from the bundle alone: no checkout, no env override, a neutral cwd
        env = {k: v for k, v in os.environ.items() if k != "VALKYRIEDBG_ROOT"}
        env.update(VALKYRIEDBG_NO_BOOTSTRAP="1", VALKYRIEDBG_VERBOSE="1")
        with tempfile.TemporaryDirectory() as neutral:
            r = subprocess.run([sys.executable, str(pdir / "scripts" / "run_mcp.py"), "--help"], cwd=neutral, env=env,
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        used = str(pdir / "server")
        err = (r.stderr or "").strip()[:300]
        if r.returncode != 0 or "ValkyrieDbg MCP Server" not in (r.stdout or ""):
            problems.append(f"smoke test: server did not start from the bundle (exit {r.returncode}): {err}")
        elif used.lower() not in err.lower() and used.lower() not in (r.stderr or "").lower():
            problems.append(f"smoke test: the server ran, but not from the bundle: {err}")
        else:
            print("smoke test:  server starts from the bundle alone")
        # 2. Claude Code's own validator, when the CLI is on PATH
        claude = shutil.which("claude")
        if claude:
            r = subprocess.run([claude, "plugin", "validate", str(out)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
            txt = ((r.stdout or "") + (r.stderr or "")).strip()
            print(f"claude plugin validate (marketplace): exit {r.returncode}\n  " + txt.replace("\n", "\n  "))
            if r.returncode != 0:
                problems.append("claude plugin validate failed on the marketplace")
            r = subprocess.run([claude, "plugin", "validate", str(pdir)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
            print(f"claude plugin validate (plugin): exit {r.returncode}\n  " + ((r.stdout or "") + (r.stderr or "")).strip().replace("\n", "\n  "))
            if r.returncode != 0:
                problems.append("claude plugin validate failed on the plugin")
        else:
            warn("`claude` not on PATH: skipped `claude plugin validate`.")

    zip_path = None
    if args.zip and not problems:
        zip_path = shutil.make_archive(str(out), "zip", root_dir=str(out))

    total = sum(p.stat().st_size for p in out.rglob("*") if p.is_file())
    print(f"\nplugin       {PLUGIN} {version}  commit {commit or 'unknown'}{' (dirty)' if dirty else ''}")
    print(f"marketplace  {out}  ({total / 1e6:.1f} MB)")
    for name, info in binaries.items():
        print(f"  {name:48s} {info['bytes']:>9,d} B  {info['sha256'][:12]}")
    if zip_path:
        print(f"zip          {zip_path}")
    if problems:
        print("\nFAILED:\n  " + "\n  ".join(problems))
        return 1
    print(f"\nInstall:  /plugin marketplace add {out}\n          /plugin install {PLUGIN}@{MARKETPLACE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
