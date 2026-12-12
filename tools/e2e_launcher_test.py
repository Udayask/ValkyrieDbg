import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from e2e_test import DapClient, find_line


def main():
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    bin_dir = os.path.join(root, "build", "bin", "Debug")
    adapter_exe = os.path.join(bin_dir, "dbg_adapter.exe")
    launcher_exe = os.path.join(bin_dir, "test_launcher.exe")
    test_host_cpp = os.path.join(root, "test_harness", "test_host.cpp")
    fake_d3d12_cpp = os.path.join(root, "test_harness", "fake_d3d12.cpp")
    log_path = os.path.join(root, "build", "e2e_launcher_dap.log")

    exe_bp_line = find_line(test_host_cpp, "uint64_t resHandle = device->CreateCommittedResource(&texDesc);")
    dll_bp_line = find_line(fake_d3d12_cpp, "rec.vertexCount = vertexCountPerInstance;")
    print(f"[e2e-launcher] child EXE BP line={exe_bp_line}, DLL BP line={dll_bp_line}")

    dap = DapClient(adapter_exe, log_path)
    try:
        dap.request("initialize", {"adapterID": "wine-dll-dbg"})
        dap.request(
            "launch",
            {
                "autoStartAgent": True,
                "followChildren": True,
                "host": "127.0.0.1",
                "port": 47120,
                "program": launcher_exe,
                "args": ["--loops", "2", "--workers", "2"],
                "cwd": bin_dir,
                "targetDlls": "test_host.exe,fake_d3d12.dll",
                "symbolPaths": [bin_dir],
                "stopOnEntry": False,
            },
        )
        dap.wait_event("initialized")

        # Set deferred breakpoints in BOTH the child EXE (not spawned yet!) and its DLL (not loaded yet!)
        dap.request("setBreakpoints", {"source": {"path": test_host_cpp}, "breakpoints": [{"line": exe_bp_line}]})
        dap.request("setBreakpoints", {"source": {"path": fake_d3d12_cpp}, "breakpoints": [{"line": dll_bp_line}]})
        dap.request("configurationDone")

        # 1. Should stop inside child test_host.exe's main()!
        stop1 = dap.wait_event("stopped")
        assert stop1["body"]["reason"] == "breakpoint", f"Unexpected stop1: {stop1}"
        tid1 = stop1["body"]["threadId"]
        frames1 = dap.request("stackTrace", {"threadId": tid1, "levels": 5})["body"]["stackFrames"]
        print("[e2e-launcher] hit child EXE BP:", [(f["name"], f["line"]) for f in frames1[:3]])
        assert frames1[0]["name"] == "main" and frames1[0]["line"] == exe_bp_line

        # Evaluate local struct in child EXE
        eval_w = dap.request("evaluate", {"frameId": frames1[0]["id"], "expression": "texDesc.width"})
        print("[e2e-launcher] child EXE evaluate(texDesc.width) =", eval_w["body"]["result"])
        assert eval_w["body"]["result"].startswith("1920")

        # 2. Continue -> should hit DLL BP inside fake_d3d12.cpp with FULL stack across DLL -> child EXE!
        dap.request("continue", {"threadId": tid1})
        stop2 = dap.wait_event("stopped")
        assert stop2["body"]["reason"] == "breakpoint", f"Unexpected stop2: {stop2}"
        tid2 = stop2["body"]["threadId"]
        frames2 = dap.request("stackTrace", {"threadId": tid2, "levels": 6})["body"]["stackFrames"]
        print("[e2e-launcher] hit DLL BP stack:")
        for f in frames2[:4]:
            print(f"       #{f['id']} {f['name']} @ line {f.get('line')}")
        assert "DrawInstanced" in frames2[0]["name"]
        assert "WorkerRecordLoop" in frames2[1]["name"], f"Expected child EXE symbol WorkerRecordLoop, got {frames2[1]}"

        # 3. Clear all breakpoints and let child finish cleanly
        dap.request("setBreakpoints", {"source": {"path": test_host_cpp}, "breakpoints": []})
        dap.request("setBreakpoints", {"source": {"path": fake_d3d12_cpp}, "breakpoints": []})
        dap.request("continue", {"threadId": tid2})

        exit_evt = dap.wait_event("exited")
        print("[e2e-launcher] all processes exited cleanly:", exit_evt["body"])
        assert exit_evt["body"]["exitCode"] == 0

        dap.request("disconnect", {"terminateDebuggee": False})
        print("[e2e-launcher] ALL LAUNCHER -> CHILD EXE -> DLL TESTS PASSED!")
    finally:
        dap.close()


if __name__ == "__main__":
    main()
