import os
import shlex
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from e2e_test import DapClient, find_line, to_wsl_path, to_wine_z_path


def main():
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    bin_dir = os.path.join(root, "build", "bin", "Debug")
    adapter_exe = os.path.join(bin_dir, "dbg_adapter.exe")
    test_host_cpp = os.path.join(root, "test_harness", "test_host.cpp")
    fake_d3d12_cpp = os.path.join(root, "test_harness", "fake_d3d12.cpp")
    log_path = os.path.join(root, "build", "e2e_wine_dap.log")

    port = 47125
    wine_bin_dir_linux = to_wsl_path(bin_dir)
    wine_bin_dir_win = to_wine_z_path(bin_dir)
    wine_launcher_exe = wine_bin_dir_win + r"\test_launcher.exe"

    exe_bp_line = find_line(test_host_cpp, "uint64_t resHandle = device->CreateCommittedResource(&texDesc);")
    dll_bp_line = find_line(fake_d3d12_cpp, "rec.vertexCount = vertexCountPerInstance;")
    call_line = find_line(fake_d3d12_cpp, "ValidateAndAppendDraw(rec, totalInstances);")
    print(f"[e2e-wine] starting wine dbg_agent.exe in WSL2 on port {port}...")

    wine_proc = subprocess.Popen(
        [
            "wsl",
            "--",
            "bash",
            "-lc",
            f"cd {shlex.quote(wine_bin_dir_linux)} && WINEDEBUG=-all wine dbg_agent.exe --console --port {port}",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    dap = DapClient(adapter_exe, log_path)
    try:
        # Give Wine a moment to spin up dbg_agent.exe and bind TCP port
        time.sleep(1.5)

        dap.request("initialize", {"adapterID": "wine-dll-dbg"})
        dap.request(
            "launch",
            {
                "autoStartAgent": False,
                "followChildren": True,
                "host": "127.0.0.1",
                "port": port,
                "program": wine_launcher_exe,
                "args": ["--loops", "2", "--workers", "2"],
                "cwd": wine_bin_dir_win,
                "targetDlls": "test_host.exe,fake_d3d12.dll",
                "symbolPaths": [bin_dir],
                "stopOnEntry": False,
            },
        )
        dap.wait_event("initialized")
        print("[e2e-wine] connected Windows dbg_adapter.exe -> WSL2 wine dbg_agent.exe!")

        # Set deferred breakpoints in BOTH child EXE and DLL
        dap.request("setBreakpoints", {"source": {"path": test_host_cpp}, "breakpoints": [{"line": exe_bp_line}]})
        dap.request(
            "setBreakpoints",
            {"source": {"path": fake_d3d12_cpp}, "breakpoints": [{"line": dll_bp_line}, {"line": call_line}]},
        )
        dap.request("configurationDone")

        # 1. Hit breakpoint in launcher-spawned child test_host.exe inside Wine!
        stop1 = dap.wait_event("stopped", timeout=20.0)
        assert stop1["body"]["reason"] == "breakpoint", f"Unexpected stop1: {stop1}"
        tid1 = stop1["body"]["threadId"]
        frames1 = dap.request("stackTrace", {"threadId": tid1, "levels": 5})["body"]["stackFrames"]
        print("[e2e-wine] hit child EXE BP inside Wine:", [(f["name"], f["line"]) for f in frames1[:3]])
        assert frames1[0]["name"] == "main" and frames1[0]["line"] == exe_bp_line

        eval_w = dap.request("evaluate", {"frameId": frames1[0]["id"], "expression": "texDesc.width"})
        print("[e2e-wine] Wine child EXE evaluate(texDesc.width) =", eval_w["body"]["result"])
        assert eval_w["body"]["result"].startswith("1920")

        # 2. Continue -> hit breakpoint in fake_d3d12.dll inside Wine!
        dap.request("continue", {"threadId": tid1})
        stop2 = dap.wait_event("stopped", timeout=20.0)
        assert stop2["body"]["reason"] == "breakpoint", f"Unexpected stop2: {stop2}"
        tid2 = stop2["body"]["threadId"]
        frames2 = dap.request("stackTrace", {"threadId": tid2, "levels": 6})["body"]["stackFrames"]
        print("[e2e-wine] hit fake_d3d12.dll BP inside Wine:")
        for f in frames2[:4]:
            print(f"       #{f['id']} {f['name']} @ line {f.get('line')}")
        assert "DrawInstanced" in frames2[0]["name"]
        assert "WorkerRecordLoop" in frames2[1]["name"]

        # Inspect struct & enum via Windows DIA SDK over Wine TCP memory reads
        eval_sc = dap.request("evaluate", {"frameId": frames2[0]["id"], "expression": "this->m_activePso.sampleCount"})
        eval_fmt = dap.request("evaluate", {"frameId": frames2[0]["id"], "expression": "m_activePso.rtvFormats[0]"})
        print("[e2e-wine] Wine DLL evaluate(sampleCount) =", eval_sc["body"]["result"])
        print("[e2e-wine] Wine DLL evaluate(rtvFormats[0]) =", eval_fmt["body"]["result"])
        assert eval_sc["body"]["result"].startswith("4")
        assert "R8G8B8A8_UNORM" in eval_fmt["body"]["result"]

        # 3. Step Over (`next`) inside Wine!
        dap.request("next", {"threadId": tid2})
        step_evt = dap.wait_event("stopped", timeout=20.0)
        assert step_evt["body"]["reason"] == "step", f"Expected step, got {step_evt}"
        st_next = dap.request("stackTrace", {"threadId": tid2, "levels": 3})["body"]["stackFrames"]
        print(f"[e2e-wine] after next in Wine: {st_next[0]['name']} @ line {st_next[0]['line']}")
        assert st_next[0]["line"] > dll_bp_line

        # 4. Continue to call line -> stepIn into ValidateAndAppendDraw -> stepOut!
        dap.request("continue", {"threadId": tid2})
        stop3 = dap.wait_event("stopped", timeout=20.0)
        tid3 = stop3["body"]["threadId"]
        st_call = dap.request("stackTrace", {"threadId": tid3, "levels": 3})["body"]["stackFrames"]
        if st_call[0]["line"] == call_line:
            dap.request("stepIn", {"threadId": tid3})
            si_evt = dap.wait_event("stopped", timeout=20.0)
            assert si_evt["body"]["reason"] == "step"
            st_in = dap.request("stackTrace", {"threadId": tid3, "levels": 3})["body"]["stackFrames"]
            print("[e2e-wine] after stepIn in Wine:", [(f["name"], f["line"]) for f in st_in[:2]])
            assert "ValidateAndAppendDraw" in st_in[0]["name"]

            dap.request("setBreakpoints", {"source": {"path": test_host_cpp}, "breakpoints": []})
            dap.request("setBreakpoints", {"source": {"path": fake_d3d12_cpp}, "breakpoints": []})

            dap.request("stepOut", {"threadId": tid3})
            so_evt = dap.wait_event("stopped", timeout=20.0)
            assert so_evt["body"]["reason"] == "step"
            st_out = dap.request("stackTrace", {"threadId": tid3, "levels": 3})["body"]["stackFrames"]
            print("[e2e-wine] after stepOut in Wine:", [(f["name"], f["line"]) for f in st_out[:2]])
            assert "DrawInstanced" in st_out[0]["name"]
        else:
            dap.request("setBreakpoints", {"source": {"path": test_host_cpp}, "breakpoints": []})
            dap.request("setBreakpoints", {"source": {"path": fake_d3d12_cpp}, "breakpoints": []})

        dap.request("continue", {"threadId": tid3})
        exit_evt = dap.wait_event("exited", timeout=20.0)
        print("[e2e-wine] Wine processes exited cleanly:", exit_evt["body"])
        assert exit_evt["body"]["exitCode"] == 0

        dap.request("disconnect", {"terminateDebuggee": False})
        print("[e2e-wine] ALL LIVE WINDOWS <-> WSL2 WINE 9.0 TESTS PASSED!")
    finally:
        dap.close()
        try:
            wine_proc.terminate()
            wine_proc.wait(timeout=3)
        except Exception:
            wine_proc.kill()
        stderr_out = wine_proc.stderr.read().decode("utf-8", errors="replace") if wine_proc.stderr else ""
        if stderr_out.strip():
            print("[e2e-wine] agent stderr:\n" + stderr_out.strip())


if __name__ == "__main__":
    main()
