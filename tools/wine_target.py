"""Where the Wine-backed test cases run.

    VALK_WINE_TARGET=wsl       (default) WSL2 `wine`; binaries are read straight from the Windows
                               checkout via Z:\\mnt\\<drive>\\...
    VALK_WINE_TARGET=android   Winlator on an adb-connected Android device. x64 binaries are copied
                               into the container's C:\\valkyrie and run under its x64 emulation.

Android needs one *bootstrap* agent that you start yourself inside Winlator:

    python tools\\wine_target.py deploy        # copy binaries to C:\\valkyrie inside the container
    (in Winlator)  C:\\valkyrie\\Release\\dbg_agent.exe --port 47110
    python tools\\run_all_tests.py --tier wine # with VALK_WINE_TARGET=android

Why the bootstrap: processes started from `adb shell`/`run-as` land in a different SELinux
domain (runas_app) than Winlator's own (untrusted_app), and Wine crashes there because it can't
map ntdll executable. The bootstrap agent already runs in the right domain, so this module asks it
to launch `cmd.exe /c start "" <exe> ...` with followChildren=false: only cmd.exe is debugged, and
the started process (an extra agent, or an attach target) runs free inside Winlator.

Optional Android settings:
    VALK_ANDROID_BOOTSTRAP_PORT  bootstrap agent port (default 47110)
    VALK_WINE_HARNESS            x64 (default) | arm64ec: debuggee DLLs built for ARM64EC (C:\\valkyrie\\DebugEC)
    VALK_BOOTSTRAP_ADAPTER       dbg_adapter.exe to talk to the bootstrap with (default: this build's). Only
                                 needed while the bootstrap still runs an agent of an older protocol version.
    VALK_ANDROID_PKG             Winlator package (default: auto-detect via com.winlator.* activities)
    VALK_ANDROID_DRIVE_C         container drive_c path (default: <app data>/files/imagefs/home/xuser/.wine/drive_c)
    ANDROID_SERIAL               standard adb device selector
"""
import atexit
import os
import shlex
import subprocess
import sys
import threading
import time

from e2e_test import DapClient, to_wine_z_path, to_wsl_path

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DBG_DIR = os.path.join(ROOT, "build", "bin", "Debug")
REL_DIR = os.path.join(ROOT, "build", "bin", "Release")
OPT_DIR = os.path.join(ROOT, "build", "bin", "RelWithDebInfo")
ADAPTER_EXE = os.path.join(REL_DIR, "dbg_adapter.exe")

TARGET = os.environ.get("VALK_WINE_TARGET", "wsl").strip().lower()
if TARGET not in ("wsl", "android"):
    raise ValueError(f"VALK_WINE_TARGET must be 'wsl' or 'android', got {TARGET!r}")
IS_ANDROID = TARGET == "android"

# Windows-style paths of the build outputs *as seen by the Wine process*.
if IS_ANDROID:
    WINE_REL_WIN = r"C:\valkyrie\Release"
    WINE_DBG_WIN = r"C:\valkyrie\Debug"
    WINE_OPT_WIN = r"C:\valkyrie\RelWithDebInfo"
else:
    WINE_REL_WIN = to_wine_z_path(REL_DIR)
    WINE_DBG_WIN = to_wine_z_path(DBG_DIR)
    WINE_OPT_WIN = to_wine_z_path(OPT_DIR)

# WSL-only: the same directories as seen from a WSL bash shell.
WINE_REL_LINUX = to_wsl_path(REL_DIR)
WINE_DBG_LINUX = to_wsl_path(DBG_DIR)

BOOTSTRAP_PORT = int(os.environ.get("VALK_ANDROID_BOOTSTRAP_PORT", "47110"))
BOOTSTRAP_ADAPTER = os.environ.get("VALK_BOOTSTRAP_ADAPTER") or ADAPTER_EXE

# Which dbg_agent build the tests spawn on the phone: the x64 build (runs emulated under FEX) or the
# native ARM64EC build from build-arm64ec\ (see CLAUDE.md). The bootstrap agent can be either.
ANDROID_AGENT = os.environ.get("VALK_ANDROID_AGENT", "x64").strip().lower()
if ANDROID_AGENT not in ("x64", "arm64ec"):
    raise ValueError(f"VALK_ANDROID_AGENT must be 'x64' or 'arm64ec', got {ANDROID_AGENT!r}")
ARM64EC_REL_DIR = os.path.join(ROOT, "build-arm64ec", "bin", "Release")
ARM64EC_DBG_DIR = os.path.join(ROOT, "build-arm64ec", "bin", "Debug")
ARM64EC_OPT_DIR = os.path.join(ROOT, "build-arm64ec", "bin", "RelWithDebInfo")
WINE_DBG_EC_WIN = r"C:\valkyrie\DebugEC"  # Android only: x64 test_host + ARM64EC fake_d3d12/fake_dxgi
WINE_AGENT_DIR_WIN = r"C:\valkyrie\ARM64EC" if (IS_ANDROID and ANDROID_AGENT == "arm64ec") else WINE_REL_WIN

# Which debuggee DLLs the Wine cases load on the phone: the x64 build (default) or the ARM64EC build of
# fake_d3d12/fake_dxgi (native code inside an x64 host process). The PDBs are found through the CodeView path.
WINE_HARNESS = os.environ.get("VALK_WINE_HARNESS", "x64").strip().lower()
if WINE_HARNESS not in ("x64", "arm64ec"):
    raise ValueError(f"VALK_WINE_HARNESS must be 'x64' or 'arm64ec', got {WINE_HARNESS!r}")
if IS_ANDROID and WINE_HARNESS == "arm64ec":
    WINE_DBG_WIN = WINE_DBG_EC_WIN
    WINE_OPT_WIN = r"C:\valkyrie\RelWithDebInfoEC"

# (local dir, device sub-dir, files, required)
_DEPLOY_FILES = [
    (REL_DIR, "Release", ["dbg_agent.exe"], True),
    (DBG_DIR, "Debug", ["test_host.exe", "test_launcher.exe", "fake_d3d12.dll", "fake_dxgi.dll",
                        "fake_noexp.dll", "fake_d3d12_opt.dll"], True),
    (OPT_DIR, "RelWithDebInfo", ["test_host.exe", "test_launcher.exe", "fake_d3d12.dll", "fake_dxgi.dll",
                                 "fake_noexp.dll", "fake_d3d12_opt.dll"], True),
    (ARM64EC_REL_DIR, "ARM64EC", ["dbg_agent.exe"], False),
    # x64 host EXEs + ARM64EC-compiled target DLLs: native ARM64EC code inside an emulated x64 process
    (ARM64EC_DBG_DIR, "DebugEC", [os.path.join(DBG_DIR, "test_host.exe"), os.path.join(DBG_DIR, "test_launcher.exe"),
                                  "fake_d3d12.dll", "fake_dxgi.dll", os.path.join(DBG_DIR, "fake_noexp.dll")], False),
    (ARM64EC_OPT_DIR, "RelWithDebInfoEC", [os.path.join(OPT_DIR, "test_host.exe"), os.path.join(OPT_DIR, "test_launcher.exe"),
                                           "fake_d3d12_opt.dll", os.path.join(ARM64EC_DBG_DIR, "fake_d3d12.dll"),
                                           os.path.join(ARM64EC_DBG_DIR, "fake_dxgi.dll"),
                                           os.path.join(OPT_DIR, "fake_noexp.dll")], False),
]


# ------------------------------------------------------------------------------------------------
# adb helpers
# ------------------------------------------------------------------------------------------------

def adb(*args, timeout=30, check=True):
    res = subprocess.run(["adb", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(f"adb {' '.join(args)} failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}")
    return res.stdout


def adb_shell(cmd, timeout=30, check=True):
    return adb("shell", cmd, timeout=timeout, check=check)


_PKG = None
_DRIVE_C = None
_INFO_LOCK = threading.Lock()


def android_package():
    global _PKG
    with _INFO_LOCK:
        if _PKG is None:
            pkg = os.environ.get("VALK_ANDROID_PKG", "").strip()
            if not pkg:
                # Winlator forks may be installed under a different package name, so key off the activity class.
                out = adb_shell("dumpsys package | grep -m1 -E '/com\\.winlator\\.[A-Za-z0-9_.]*MainActivity'", check=False)
                tok = next((t for t in out.split() if "/com.winlator." in t), "")
                pkg = tok.split("/", 1)[0]
            if not pkg:
                raise RuntimeError("Could not find a Winlator package on the device (set VALK_ANDROID_PKG)")
            _PKG = pkg
        return _PKG


def android_drive_c():
    global _DRIVE_C
    if _DRIVE_C is None:
        _DRIVE_C = os.environ.get("VALK_ANDROID_DRIVE_C", "").strip() or \
            f"/data/user/0/{android_package()}/files/imagefs/home/xuser/.wine/drive_c"
    return _DRIVE_C


def _device_path(win_path):
    r"""C:\valkyrie\Debug\x -> <drive_c>/valkyrie/Debug/x"""
    assert win_path[:3].upper() == "C:\\", win_path
    return android_drive_c() + "/" + win_path[3:].replace("\\", "/")


def device_listening(port):
    """True if something on the device is LISTENing on `port` (checked on the device itself, since adb forward accepts local connects even when nothing listens)."""
    hexport = f":{port:04X}"
    out = adb_shell("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null", check=False)
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) > 3 and parts[1].upper().endswith(hexport) and parts[3] == "0A":
            return True
    return False


def _pkill(pattern):
    # Bracket the first char so the pattern can't match the `sh -c` running pkill itself.
    pat = "[" + pattern[0] + "]" + pattern[1:]
    adb_shell(f"pkill -f {shlex.quote(pat)}", check=False, timeout=10)


# ------------------------------------------------------------------------------------------------
# Android: deploy + launching processes inside Winlator through the bootstrap agent
# ------------------------------------------------------------------------------------------------

_DEPLOY_LOCK = threading.Lock()
_DEPLOYED = False


def deploy_android(force=False):
    """Copy agent + test harness into the container's C:\\valkyrie (once per test run)."""
    global _DEPLOYED
    with _DEPLOY_LOCK:
        if _DEPLOYED and not force:
            return
        stage = "/data/local/tmp/valkyrie_stage"
        adb_shell(f"rm -rf {stage} && mkdir -p {stage}")
        cfgs = []
        for local_dir, cfg, files, required in _DEPLOY_FILES:
            srcs = [os.path.join(local_dir, f) for f in files]
            missing = [x for x in srcs if not os.path.exists(x)]
            if missing:
                if required:
                    raise RuntimeError(f"Missing build output {missing[0]} (build Debug, Release and RelWithDebInfo first)")
                if cfg == "ARM64EC" and ANDROID_AGENT == "arm64ec":
                    raise RuntimeError(f"VALK_ANDROID_AGENT=arm64ec but {missing[0]} is missing (build build-arm64ec)")
                continue
            adb_shell(f"mkdir -p {stage}/{cfg}")
            for src in srcs:
                adb("push", src, f"{stage}/{cfg}/{os.path.basename(src)}", timeout=120)
            cfgs.append(cfg)
        dc = android_drive_c()
        # Copy into the app's private prefix and give it the app's uid and full SELinux label
        # (restorecon would drop the MCS categories and Wine could no longer open the files).
        adb_shell(
            f"set -e; D={dc}/valkyrie; U=$(stat -c %u {dc}); L=$(ls -Zd {dc} | awk '{{print $1}}'); "
            f"for c in {' '.join(cfgs)}; do rm -rf $D/$c; mkdir -p $D/$c; cp {stage}/$c/* $D/$c/; done; "
            f"chown -R $U:$U $D; chmod -R u+rwX,go-rwx $D; chcon -R $L $D; rm -rf {stage}",
            timeout=120)
        _DEPLOYED = True


_BOOT_LOCK = threading.Lock()
_FWD_LOCK = threading.Lock()
_CREATED_FORWARDS = set()


def _add_forward(port):
    adb("forward", f"tcp:{port}", f"tcp:{port}")
    with _FWD_LOCK:
        _CREATED_FORWARDS.add(port)


def _remove_forward(port):
    adb("forward", "--remove", f"tcp:{port}", check=False)
    with _FWD_LOCK:
        _CREATED_FORWARDS.discard(port)


def _cleanup_created_forwards():
    with _FWD_LOCK:
        ports = list(_CREATED_FORWARDS)
        _CREATED_FORWARDS.clear()
    for p in ports:
        try:
            adb("forward", "--remove", f"tcp:{p}", check=False, timeout=5)
        except Exception:  # noqa: BLE001
            pass


atexit.register(_cleanup_created_forwards)


def _require_bootstrap():
    # Only record BOOTSTRAP_PORT for atexit cleanup if this run created the forward.
    existing = adb("forward", "--list", check=False)
    had_fwd = f"tcp:{BOOTSTRAP_PORT}" in existing
    adb("forward", f"tcp:{BOOTSTRAP_PORT}", f"tcp:{BOOTSTRAP_PORT}")
    if not had_fwd:
        with _FWD_LOCK:
            _CREATED_FORWARDS.add(BOOTSTRAP_PORT)
    if not device_listening(BOOTSTRAP_PORT):
        raise RuntimeError(
            f"No bootstrap agent listening on the device port {BOOTSTRAP_PORT}. In Winlator run: "
            f"C:\\valkyrie\\Release\\dbg_agent.exe --port {BOOTSTRAP_PORT}  "
            f"(run `python tools\\wine_target.py deploy` first if C:\\valkyrie is missing)")


def android_spawn(program, args):
    """Start `program args` detached inside Winlator (via the bootstrap agent + cmd /c start)."""
    deploy_android()
    with _BOOT_LOCK:  # the bootstrap agent serves one debug session at a time
        _require_bootstrap()
        dap = DapClient(BOOTSTRAP_ADAPTER, "")
        try:
            dap.request("initialize", {"adapterID": "wine-dll-dbg"})
            dap.request("launch", {
                "autoStartAgent": False, "followChildren": False,
                "host": "127.0.0.1", "port": BOOTSTRAP_PORT,
                "program": r"C:\windows\system32\cmd.exe",
                "args": ["/c", "start", "", program, *args],
                "cwd": program.rsplit("\\", 1)[0],
                "targetDlls": "", "symbolPaths": [], "stopOnEntry": False,
            })
            dap.wait_event("initialized", timeout=15.0)
            dap.request("configurationDone")
            dap.wait_event("exited", timeout=30.0)
            try:
                dap.request("disconnect", {"terminateDebuggee": False})
            except Exception:  # noqa: BLE001 - session is over either way
                pass
        finally:
            dap.close()


# ------------------------------------------------------------------------------------------------
# Popen-like handles (callers use poll/terminate/kill/wait/stop)
# ------------------------------------------------------------------------------------------------

class _Handle:
    def poll(self):
        raise NotImplementedError

    def stop(self):
        raise NotImplementedError

    def terminate(self):
        self.stop()

    def kill(self):
        self.stop()

    def wait(self, timeout=None):
        return 0


class _WslProc(_Handle):
    def __init__(self, cmd, kill_pattern):
        self.proc = subprocess.Popen(["wsl", "--", "bash", "-lc", cmd],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._kill_pattern = kill_pattern

    def poll(self):
        return self.proc.poll()

    def stop(self):
        # Killing wsl.exe alone leaves the Linux-side wine process running.
        try:
            subprocess.run(["wsl", "--", "pkill", "-f", self._kill_pattern],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        except Exception:  # noqa: BLE001
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:  # noqa: BLE001
            self.proc.kill()


class _AndroidAgent(_Handle):
    def __init__(self, port, ready_timeout=20.0):
        self.port = port
        self._stopped = False
        _add_forward(port)
        try:
            android_spawn(WINE_AGENT_DIR_WIN + r"\dbg_agent.exe", ["--console", "--port", str(port)])
            deadline = time.time() + ready_timeout
            while time.time() < deadline:
                if device_listening(port):
                    return
                time.sleep(0.2)
            # Triage: is the agent running at all (bind failed / still starting), and who holds the port?
            procs = adb_shell(f"ps -A -o PID,STAT,ARGS | grep -i 'dbg_agent' | grep -v grep", check=False).strip()
            socks = adb_shell(f"ss -tanp 2>/dev/null | grep ':{port} '", check=False).strip()
            raise RuntimeError(f"Android Winlator agent failed to listen on port {port}; "
                               f"agents: [{procs or 'none'}]; sockets on port: [{socks or 'none'}]")
        except BaseException:
            self.stop()
            raise

    def poll(self):
        if self._stopped:
            return 0
        return None if device_listening(self.port) else 1

    def stop(self):
        if self._stopped:
            return
        self._stopped = True
        _pkill(rf"dbg_agent[.]exe.* --port {self.port}$")
        _remove_forward(self.port)


class _AndroidHost(_Handle):
    def __init__(self, program, args, tag):
        self._tag = tag
        self._stopped = False
        android_spawn(program, args)

    def poll(self):
        return 0 if self._stopped else None

    def stop(self):
        if self._stopped:
            return
        self._stopped = True
        _pkill(rf"test_host[.]exe.*{self._tag}")


def start_agent(port):
    """Start a dbg_agent.exe listening on `port`, reachable at 127.0.0.1:`port` from this PC."""
    if IS_ANDROID:
        return _AndroidAgent(port)
    return _WslProc(f"cd {shlex.quote(WINE_REL_LINUX)} && WINEDEBUG=-all wine dbg_agent.exe --console --port {port}",
                    f"dbg_agent.exe --console --port {port}")


def start_attach_target(tag, args, timeout=15.0):
    """Start the Debug test_host.exe free-running (not under a debugger). Returns (handle, win32_pid)."""
    if IS_ANDROID:
        pid_win = WINE_DBG_WIN + rf"\host_{tag}.pid"
        pid_dev = _device_path(pid_win)
        adb_shell(f"rm -f {shlex.quote(pid_dev)}", check=False)
        h = _AndroidHost(WINE_DBG_WIN + r"\test_host.exe", [*args, "--pid-file", pid_win], f"host_{tag}")
        deadline = time.time() + timeout
        while time.time() < deadline:
            txt = adb_shell(f"cat {shlex.quote(pid_dev)} 2>/dev/null", check=False).strip()
            if txt.isdigit():
                adb_shell(f"rm -f {shlex.quote(pid_dev)}", check=False)
                return h, int(txt)
            time.sleep(0.2)
        h.stop()
        raise RuntimeError("test_host.exe did not write its PID file inside Winlator")

    import re
    proc = subprocess.Popen(
        ["wsl", "--", "bash", "-lc",
         f"cd {shlex.quote(WINE_DBG_LINUX)} && WINEDEBUG=-all wine test_host.exe {' '.join(map(shlex.quote, args))}"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    class _WslHost(_Handle):
        def poll(self):
            return proc.poll()

        def stop(self):
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:  # noqa: BLE001
                proc.kill()

    deadline = time.time() + timeout
    while time.time() < deadline:
        ln = proc.stdout.readline()
        m = re.search(r"pid=(\d+)", ln or "")
        if m:
            return _WslHost(), int(m.group(1))
        if not ln and proc.poll() is not None:
            break
    _WslHost().stop()
    raise RuntimeError("Could not parse Wine Win32 PID from test_host output")


def describe():
    if IS_ANDROID:
        return f"android (Winlator pkg={android_package()}, {ANDROID_AGENT} agent, {WINE_HARNESS} harness, bootstrap port {BOOTSTRAP_PORT})"
    return "wsl (WSL2 wine)"


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "deploy":
        IS_ANDROID = True  # deploying only makes sense for Android
        deploy_android(force=True)
        print(f"Deployed to {android_drive_c()}/valkyrie (C:\\valkyrie inside Winlator, package {android_package()}).")
        print(f"Now, in Winlator, start:  C:\\valkyrie\\Release\\dbg_agent.exe --port {BOOTSTRAP_PORT}  (it opens the agent window)")
    elif cmd == "status":
        print("target:", TARGET)
        if TARGET == "android" or "--android" in sys.argv:
            print("package:", android_package())
            print("drive_c:", android_drive_c())
            print(f"bootstrap agent on device port {BOOTSTRAP_PORT}:",
                  "listening" if device_listening(BOOTSTRAP_PORT) else "NOT running")
    else:
        sys.exit(f"usage: {sys.argv[0]} [status [--android] | deploy]")
