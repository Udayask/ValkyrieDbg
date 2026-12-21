import collections
import json
import os
import queue
import subprocess
import sys
import threading
import time


class DapClient:
    """Minimal DAP client for driving dbg_adapter.exe over stdio.

    stdout/stderr are drained continuously on background threads, like a real IDE host.
    Reading only on demand lets the adapter's ~4 KB stdout pipe fill up during a test's
    time.sleep() (e.g. one `output` event per DLL in unfiltered mode). SendEvent() then
    blocks the adapter's event thread, it never continues the agent's TargetDllLoaded
    micro-pause, and the debuggee freezes inside NtMapViewOfSection.
    """

    _EOF = object()

    def __init__(self, adapter_exe, log_path="", extra_args=None, on_send=None, on_recv=None):
        cmd = [adapter_exe]
        if log_path:
            cmd.extend(["--log", log_path])
        if extra_args:
            cmd.extend(extra_args)
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.seq = 1
        self.events = []
        self.stderr_tail = collections.deque(maxlen=200)
        self._inbox = queue.Queue()
        self._on_send = on_send
        self._on_recv = on_recv
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()

    def _pump_stdout(self):
        out = self.proc.stdout
        try:
            while True:
                headers = {}
                while True:
                    line = out.readline()
                    if not line:
                        return
                    line = line.decode("ascii").strip()
                    if not line:
                        if headers:
                            break
                        continue
                    k, v = line.split(":", 1)
                    headers[k.lower().strip()] = v.strip()
                body = out.read(int(headers["content-length"]))
                msg = json.loads(body.decode("utf-8"))
                if self._on_recv:
                    try:
                        self._on_recv(msg)
                    except Exception:
                        pass
                self._inbox.put(msg)
        except Exception:  # noqa: BLE001 - pipe closed / malformed frame: surface as EOF
            pass
        finally:
            self._inbox.put(self._EOF)

    def _pump_stderr(self):
        for line in iter(self.proc.stderr.readline, b""):
            self.stderr_tail.append(line.decode("utf-8", errors="replace").rstrip())

    def send(self, command, arguments=None):
        req_seq = self.seq
        self.seq += 1
        msg = {
            "seq": req_seq,
            "type": "request",
            "command": command,
            "arguments": arguments or {},
        }
        body = json.dumps(msg).encode("utf-8")
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        if self._on_send:
            try:
                self._on_send(msg)
            except Exception:
                pass
        self.proc.stdin.write(header + body)
        self.proc.stdin.flush()
        return req_seq

    def read_message(self, timeout=None):
        """Next DAP message from the adapter. Raises TimeoutError if `timeout` elapses."""
        try:
            msg = self._inbox.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError(f"No DAP message from dbg_adapter.exe within {timeout}s") from None
        if msg is self._EOF:
            self._inbox.put(self._EOF)  # keep reporting EOF to later callers
            raise RuntimeError("EOF from dbg_adapter.exe")
        return msg

    def request(self, command, arguments=None, timeout=None):
        req_seq = self.send(command, arguments)
        deadline = (time.time() + timeout) if timeout is not None else None
        while True:
            rem = max(0.0, deadline - time.time()) if deadline is not None else None
            msg = self.read_message(timeout=rem)
            if msg.get("type") == "event":
                self.events.append(msg)
                continue
            if msg.get("type") == "response" and msg.get("request_seq") == req_seq:
                if not msg.get("success", False):
                    raise RuntimeError(f"DAP {command} failed: {msg}")
                return msg

    def wait_event(self, event_name, timeout=15.0):
        # Check buffered events first
        for i, ev in enumerate(self.events):
            if ev.get("event") == event_name:
                return self.events.pop(i)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                msg = self.read_message(timeout=max(0.0, deadline - time.time()))
            except TimeoutError:
                break
            if msg.get("type") == "event":
                if msg.get("event") == event_name:
                    return msg
                self.events.append(msg)
                if msg.get("event") == "terminated" and event_name not in ("terminated", "exited"):
                    raise RuntimeError(f"Target terminated before expected event '{event_name}'")
        raise TimeoutError(f"Timed out waiting for event '{event_name}'")

    def close(self):
        try:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()


def find_line(file_path, needle):
    with open(file_path, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, 1):
            if needle in line:
                return idx
    raise RuntimeError(f"Could not find '{needle}' in {file_path}")


def to_wsl_path(win_path):
    r"""C:\foo\bar -> /mnt/c/foo/bar (path as seen from a WSL2 bash shell)."""
    p = os.path.abspath(win_path)
    drive, rest = os.path.splitdrive(p)
    if not drive or drive[1:] != ":":
        raise ValueError(f"Expected a drive-letter path, got {win_path!r}")
    return f"/mnt/{drive[0].lower()}" + rest.replace("\\", "/")


def to_wine_z_path(win_path):
    r"""C:\foo\bar -> Z:\mnt\c\foo\bar (path as seen by a Wine process running in WSL2)."""
    return "Z:" + to_wsl_path(win_path).replace("/", "\\")


def main():
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    bin_dir = os.path.join(root, "build", "bin", "Debug")
    adapter_exe = os.path.join(bin_dir, "dbg_adapter.exe")
    test_host_exe = os.path.join(bin_dir, "test_host.exe")
    fake_d3d12_cpp = os.path.join(root, "test_harness", "fake_d3d12.cpp")
    log_path = os.path.join(root, "build", "e2e_dap.log")

    bp_line = find_line(fake_d3d12_cpp, "rec.vertexCount = vertexCountPerInstance;")
    call_line = find_line(fake_d3d12_cpp, "ValidateAndAppendDraw(rec, totalInstances);")
    print(f"[e2e] target source: {fake_d3d12_cpp} (bp line={bp_line}, call line={call_line})")

    dap = DapClient(adapter_exe, log_path)
    try:
        init_resp = dap.request("initialize", {"adapterID": "wine-dll-dbg"})
        print("[e2e] initialize OK:", init_resp["body"])

        dap.request(
            "launch",
            {
                "autoStartAgent": True,
                "host": "127.0.0.1",
                "port": 47119,
                "program": test_host_exe,
                "args": ["--loops", "3", "--workers", "2"],
                "cwd": bin_dir,
                "targetDlls": "fake_d3d12.dll",
                "symbolPaths": [bin_dir],
                "stopOnEntry": False,
            },
        )
        dap.wait_event("initialized")
        print("[e2e] launch + initialized OK")

        # Set deferred breakpoint BEFORE fake_d3d12.dll is even loaded!
        bp_resp = dap.request(
            "setBreakpoints",
            {
                "source": {"path": fake_d3d12_cpp},
                "breakpoints": [{"line": bp_line}, {"line": call_line}],
            },
        )
        print("[e2e] deferred setBreakpoints:", bp_resp["body"])

        dap.request("configurationDone")

        # Wait for breakpoint verification event on dynamic LoadLibrary
        bp_evt = dap.wait_event("breakpoint")
        assert bp_evt["body"]["breakpoint"]["verified"] is True, f"BP not verified: {bp_evt}"
        print("[e2e] deferred BP auto-verified on LoadLibrary:", bp_evt["body"])

        # Wait for first breakpoint hit inside DrawInstanced
        stop_evt = dap.wait_event("stopped")
        assert stop_evt["body"]["reason"] == "breakpoint", f"Unexpected stop: {stop_evt}"
        tid = stop_evt["body"]["threadId"]
        print(f"[e2e] hit breakpoint on thread {tid}!")

        # Check threads
        threads_resp = dap.request("threads")
        print(f"[e2e] active threads: {len(threads_resp['body']['threads'])}")
        assert len(threads_resp["body"]["threads"]) >= 2

        # Check stackTrace
        st_resp = dap.request("stackTrace", {"threadId": tid, "levels": 10})
        frames = st_resp["body"]["stackFrames"]
        print("[e2e] stack frames:")
        for f in frames[:5]:
            print(f"       #{f['id']} {f['name']} @ line {f.get('line')} ({f.get('instructionPointerReference')})")
        assert "DrawInstanced" in frames[0]["name"], f"Expected DrawInstanced, got {frames[0]['name']}"
        assert frames[0]["line"] == bp_line, f"Expected line {bp_line}, got {frames[0]['line']}"
        assert len(frames) >= 2, "Expected stack unwinding past top frame!"

        # Check scopes & locals
        top_fid = frames[0]["id"]
        scopes = dap.request("scopes", {"frameId": top_fid})["body"]["scopes"]
        locals_ref = scopes[0]["variablesReference"]
        locals_vars = dap.request("variables", {"variablesReference": locals_ref})["body"]["variables"]
        print("[e2e] locals:", [(v["name"], v["type"], v["value"]) for v in locals_vars])
        local_map = {v["name"]: v for v in locals_vars}
        assert "vertexCountPerInstance" in local_map
        assert "this" in local_map

        # Expand `this` -> `m_activePso` -> `debugName` and `defaultViewport`
        this_fields = dap.request("variables", {"variablesReference": local_map["this"]["variablesReference"]})[
            "body"
        ]["variables"]
        this_map = {v["name"]: v for v in this_fields}
        assert "m_activePso" in this_map
        pso_fields = dap.request("variables", {"variablesReference": this_map["m_activePso"]["variablesReference"]})[
            "body"
        ]["variables"]
        pso_map = {v["name"]: v for v in pso_fields}
        print("[e2e] this->m_activePso:", [(v["name"], v["value"]) for v in pso_fields])
        assert "PSO" in pso_map["debugName"]["value"], f"Unexpected PSO name: {pso_map['debugName']}"

        # Test hover/watch evaluate
        eval_resp = dap.request("evaluate", {"frameId": top_fid, "expression": "this->m_activePso.sampleCount"})
        print("[e2e] evaluate(this->m_activePso.sampleCount) =", eval_resp["body"]["result"])
        assert eval_resp["body"]["result"].startswith("4")

        eval_enum = dap.request("evaluate", {"frameId": top_fid, "expression": "m_activePso.rtvFormats[0]"})
        print("[e2e] evaluate(m_activePso.rtvFormats[0]) =", eval_enum["body"]["result"])
        assert "R8G8B8A8_UNORM" in eval_enum["body"]["result"]

        # Test Step Over (`next`)
        dap.request("next", {"threadId": tid})
        step_evt = dap.wait_event("stopped")
        assert step_evt["body"]["reason"] == "step", f"Expected step stop, got {step_evt}"
        st2 = dap.request("stackTrace", {"threadId": tid, "levels": 5})["body"]["stackFrames"]
        print(f"[e2e] after next: {st2[0]['name']} @ line {st2[0]['line']}")
        assert st2[0]["line"] > bp_line

        # Continue to the ValidateAndAppendDraw call line breakpoint
        dap.request("continue", {"threadId": tid})
        stop2 = dap.wait_event("stopped")
        tid2 = stop2["body"]["threadId"]
        st_call = dap.request("stackTrace", {"threadId": tid2, "levels": 5})["body"]["stackFrames"]
        print(f"[e2e] stopped at: {st_call[0]['name']} @ line {st_call[0]['line']}")

        if st_call[0]["line"] == call_line:
            # Test Step In into ValidateAndAppendDraw
            dap.request("stepIn", {"threadId": tid2})
            si_evt = dap.wait_event("stopped")
            assert si_evt["body"]["reason"] == "step"
            st_in = dap.request("stackTrace", {"threadId": tid2, "levels": 5})["body"]["stackFrames"]
            print("[e2e] after stepIn:", [(f["name"], f["line"]) for f in st_in[:3]])
            assert "ValidateAndAppendDraw" in st_in[0]["name"]
            assert "DrawInstanced" in st_in[1]["name"]

            # Clear user breakpoints before stepOut so sibling worker thread doesn't interrupt stepOut
            dap.request("setBreakpoints", {"source": {"path": fake_d3d12_cpp}, "breakpoints": []})

            # Test Step Out back to DrawInstanced
            dap.request("stepOut", {"threadId": tid2})
            so_evt = dap.wait_event("stopped")
            assert so_evt["body"]["reason"] == "step", f"Expected step stop, got {so_evt}"
            st_out = dap.request("stackTrace", {"threadId": tid2, "levels": 5})["body"]["stackFrames"]
            print("[e2e] after stepOut:", [(f["name"], f["line"]) for f in st_out[:3]])
            assert "DrawInstanced" in st_out[0]["name"]

        # Clear breakpoints (if not already cleared) and let test_host.exe finish cleanly
        dap.request("setBreakpoints", {"source": {"path": fake_d3d12_cpp}, "breakpoints": []})
        dap.request("continue", {"threadId": tid2})
        exit_evt = dap.wait_event("exited")
        print("[e2e] target exited cleanly:", exit_evt["body"])
        assert exit_evt["body"]["exitCode"] == 0

        dap.request("disconnect", {"terminateDebuggee": False})
        print("[e2e] ALL TESTS PASSED!")
    finally:
        dap.close()


if __name__ == "__main__":
    main()
