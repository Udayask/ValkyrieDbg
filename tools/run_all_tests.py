import json
import os
import subprocess
import sys
import time
import traceback
import zipfile

sys.path.insert(0, os.path.dirname(__file__))
from e2e_test import DapClient, find_line

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DBG_DIR = os.path.join(ROOT, "build", "bin", "Debug")
REL_DIR = os.path.join(ROOT, "build", "bin", "Release")
ADAPTER_EXE = os.path.join(REL_DIR, "dbg_adapter.exe")
AGENT_EXE = os.path.join(REL_DIR, "dbg_agent.exe")
TEST_HOST_EXE = os.path.join(DBG_DIR, "test_host.exe")
TEST_LAUNCHER_EXE = os.path.join(DBG_DIR, "test_launcher.exe")
TEST_HOST_CPP = os.path.join(ROOT, "test_harness", "test_host.cpp")
FAKE_D3D12_CPP = os.path.join(ROOT, "test_harness", "fake_d3d12.cpp")
VSIX_PATH = os.path.join(ROOT, "vsix", "bin", "Release", "ValkyrieDbg.vsix")

WINE_REL_LINUX = "/mnt/c/Learning/wine-dll-debugger/build/bin/Release"
WINE_DBG_WIN = r"Z:\mnt\c\Learning\wine-dll-debugger\build\bin\Debug"

NEXT_PORT = 47200


def alloc_port():
    global NEXT_PORT
    p = NEXT_PORT
    NEXT_PORT += 1
    return p


def start_session(port, program, args=None, target_dlls="test_host.exe,fake_d3d12.dll",
                  stop_on_entry=False, follow_children=True, wine=False, log_name=""):
    log_path = os.path.join(ROOT, "build", log_name) if log_name else ""
    wine_proc = None
    if wine:
        wine_proc = subprocess.Popen(
            ["wsl", "--", "bash", "-lc", f"cd {WINE_REL_LINUX} && WINEDEBUG=-all wine dbg_agent.exe --port {port}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        time.sleep(1.2)
    dap = DapClient(ADAPTER_EXE, log_path)
    dap.request("initialize", {"adapterID": "wine-dll-dbg"})
    dap.request(
        "launch",
        {
            "autoStartAgent": not wine,
            "agentPath": AGENT_EXE,
            "followChildren": follow_children,
            "host": "127.0.0.1",
            "port": port,
            "program": program,
            "args": args or [],
            "cwd": WINE_DBG_WIN if wine else DBG_DIR,
            "targetDlls": target_dlls,
            "symbolPaths": [DBG_DIR],
            "stopOnEntry": stop_on_entry,
        },
    )
    dap.wait_event("initialized")
    return dap, wine_proc


def cleanup_session(dap, wine_proc=None, terminate=True):
    try:
        if terminate:
            dap.send("terminate")
        dap.send("disconnect", {"terminateDebuggee": terminate})
        time.sleep(0.05)
    except Exception:
        pass
    dap.close()
    if wine_proc:
        try:
            wine_proc.terminate()
            wine_proc.wait(timeout=3)
        except Exception:
            wine_proc.kill()


def top_frame(dap, tid, levels=5):
    frames = dap.request("stackTrace", {"threadId": tid, "levels": levels})["body"]["stackFrames"]
    assert len(frames) >= 1, "Empty stackTrace"
    return frames


# ===================== TEST CASES =====================

def tc01_direct_stop_on_entry():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], stop_on_entry=True)
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        frames = top_frame(dap, tid)
        assert frames[0]["name"] == "main" and frames[0]["line"] == 68, f"Got {frames[0]}"
        dap.request("continue", {"threadId": tid})
        ex = dap.wait_event("exited")
        assert ex["body"]["exitCode"] == 0
    finally:
        cleanup_session(dap, wp, terminate=False)


def tc02_prolog_f10_sequence():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], stop_on_entry=True)
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        seen = [top_frame(dap, tid)[0]["line"]]
        for _ in range(6):
            dap.request("next", {"threadId": tid})
            sev = dap.wait_event("stopped")
            assert sev["body"]["reason"] == "step", f"Expected step, got {sev}"
            seen.append(top_frame(dap, tid)[0]["line"])
        assert seen == [68, 69, 70, 71, 72, 73, 75], f"Unexpected F10 sequence: {seen}"
    finally:
        cleanup_session(dap, wp)


def tc03_launcher_stop_on_entry():
    dap, wp = start_session(alloc_port(), TEST_LAUNCHER_EXE, ["--loops", "1", "--workers", "1"], stop_on_entry=True)
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        frames = top_frame(dap, tid)
        assert frames[0]["name"] == "main" and frames[0]["line"] == 68, f"Got {frames[0]}"
        dap.request("continue", {"threadId": tid})
        assert dap.wait_event("exited")["body"]["exitCode"] == 0
    finally:
        cleanup_session(dap, wp, terminate=False)


def tc04_launcher_child_exe_and_dll_bps():
    exe_line = find_line(TEST_HOST_CPP, "uint64_t resHandle = device->CreateCommittedResource(&texDesc);")
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_LAUNCHER_EXE, ["--loops", "2", "--workers", "2"])
    try:
        dap.request("setBreakpoints", {"source": {"path": TEST_HOST_CPP}, "breakpoints": [{"line": exe_line}]})
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")

        ev1 = dap.wait_event("stopped")
        f1 = top_frame(dap, ev1["body"]["threadId"])
        assert f1[0]["name"] == "main" and f1[0]["line"] == exe_line
        dap.request("continue", {"threadId": ev1["body"]["threadId"]})

        ev2 = dap.wait_event("stopped")
        f2 = top_frame(dap, ev2["body"]["threadId"])
        assert "DrawInstanced" in f2[0]["name"] and f2[0]["line"] == dll_line
        assert "WorkerRecordLoop" in f2[1]["name"]

        dap.request("setBreakpoints", {"source": {"path": TEST_HOST_CPP}, "breakpoints": []})
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("continue", {"threadId": ev2["body"]["threadId"]})
        assert dap.wait_event("exited")["body"]["exitCode"] == 0
    finally:
        cleanup_session(dap, wp, terminate=False)


def tc05_attach_to_running_pid():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    target_proc = subprocess.Popen([TEST_HOST_EXE, "--infinite", "--workers", "2"], cwd=DBG_DIR,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    port = alloc_port()
    dap = DapClient(ADAPTER_EXE, "")
    try:
        time.sleep(0.4)  # Let test_host load fake_d3d12.dll and spin worker loops
        dap.request("initialize", {"adapterID": "wine-dll-dbg"})
        dap.request(
            "attach",
            {
                "autoStartAgent": True,
                "agentPath": AGENT_EXE,
                "host": "127.0.0.1",
                "port": port,
                "processId": target_proc.pid,
                "targetDlls": "test_host.exe,fake_d3d12.dll",
                "symbolPaths": [DBG_DIR],
                "stopOnEntry": False,
            },
        )
        dap.wait_event("initialized")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")

        ev = dap.wait_event("stopped", timeout=10.0)
        assert ev["body"]["reason"] == "breakpoint", f"Unexpected attach stop: {ev}"
        f = top_frame(dap, ev["body"]["threadId"])
        assert "DrawInstanced" in f[0]["name"] and f[0]["line"] == dll_line
    finally:
        cleanup_session(dap, None, terminate=True)
        try:
            target_proc.terminate()
            target_proc.wait(timeout=3)
        except Exception:
            target_proc.kill()


def tc06_nonexistent_exe_clean_error():
    port = alloc_port()
    dap = DapClient(ADAPTER_EXE, "")
    try:
        dap.request("initialize", {"adapterID": "wine-dll-dbg"})
        req_seq = dap.send(
            "launch",
            {
                "autoStartAgent": True,
                "agentPath": AGENT_EXE,
                "host": "127.0.0.1",
                "port": port,
                "program": r"C:\DoesNotExist\fake_missing_app.exe",
                "targetDlls": "fake_d3d12.dll",
            },
        )
        while True:
            msg = dap.read_message()
            if msg.get("type") == "response" and msg.get("request_seq") == req_seq:
                assert msg.get("success") is False, f"Expected failure, got {msg}"
                assert "CreateProcessA failed" in msg.get("message", "")
                break
    finally:
        cleanup_session(dap, None, terminate=False)


def tc07_deferred_bp_auto_verify():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        bp_resp = dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        assert bp_resp["body"]["breakpoints"][0]["verified"] is False
        dap.request("configurationDone")
        bp_evt = dap.wait_event("breakpoint")
        assert bp_evt["body"]["breakpoint"]["verified"] is True
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"
    finally:
        cleanup_session(dap, wp)


def tc08_breakpoint_in_dllmain():
    dllmain_line = find_line(FAKE_D3D12_CPP, "DisableThreadLibraryCalls(hModule);")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dllmain_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        f = top_frame(dap, ev["body"]["threadId"])
        assert f[0]["name"] == "DllMain" and f[0]["line"] == dllmain_line, f"Got {f[0]}"
    finally:
        cleanup_session(dap, wp)


def tc09_function_breakpoints():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setFunctionBreakpoints", {"breakpoints": [{"name": "FakeD3D12CreateDevice"}, {"name": "DrawInstanced"}]})
        dap.request("configurationDone")

        ev1 = dap.wait_event("stopped")
        f1 = top_frame(dap, ev1["body"]["threadId"])
        assert "FakeD3D12CreateDevice" in f1[0]["name"], f"Got {f1[0]}"
        dap.request("continue", {"threadId": ev1["body"]["threadId"]})

        ev2 = dap.wait_event("stopped")
        f2 = top_frame(dap, ev2["body"]["threadId"])
        assert "DrawInstanced" in f2[0]["name"], f"Got {f2[0]}"
    finally:
        cleanup_session(dap, wp)


def tc10_add_bp_while_paused_at_main():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], stop_on_entry=True)
    try:
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        tid = ev1["body"]["threadId"]
        assert top_frame(dap, tid)[0]["name"] == "main"

        # Add deferred DLL breakpoint AFTER pausing at main()
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("continue", {"threadId": tid})

        ev2 = dap.wait_event("stopped")
        assert ev2["body"]["reason"] == "breakpoint"
        assert "DrawInstanced" in top_frame(dap, ev2["body"]["threadId"])[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc11_multithread_stale_bp_removal_stress():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "5", "--workers", "4"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")

        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        # Clear breakpoints while 3 sibling worker threads are racing on the same line
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("continue", {"threadId": tid})

        # Should run cleanly to exit with ZERO spurious stops
        ex = dap.wait_event("exited", timeout=15.0)
        assert ex["body"]["exitCode"] == 0
    finally:
        cleanup_session(dap, wp, terminate=False)


def tc12_bp_rearm_multiple_hits():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "4", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")

        hits = 0
        for _ in range(4):
            ev = dap.wait_event("stopped")
            assert ev["body"]["reason"] == "breakpoint"
            f = top_frame(dap, ev["body"]["threadId"])
            assert f[0]["line"] == dll_line
            hits += 1
            dap.request("continue", {"threadId": ev["body"]["threadId"]})

        assert hits == 4
        assert dap.wait_event("exited")["body"]["exitCode"] == 0
    finally:
        cleanup_session(dap, wp, terminate=False)


def tc13_bp_snap_comment_line():
    # Line right above LoadLibraryA is a comment line!
    load_line = find_line(TEST_HOST_CPP, 'HMODULE dll = LoadLibraryA("fake_d3d12.dll");')
    comment_line = load_line - 1
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": TEST_HOST_CPP}, "breakpoints": [{"line": comment_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        f = top_frame(dap, ev["body"]["threadId"])
        assert f[0]["line"] >= comment_line and f[0]["line"] <= load_line + 1, f"Got {f[0]}"
    finally:
        cleanup_session(dap, wp)


def tc14_step_over_direct_call():
    call_line = find_line(FAKE_D3D12_CPP, "m_activeHash = ComputePipelineHash(m_activePso);")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": call_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        assert "SetPipelineState" in top_frame(dap, tid)[0]["name"]

        dap.request("next", {"threadId": tid})
        sev = dap.wait_event("stopped")
        assert sev["body"]["reason"] == "step"
        f2 = top_frame(dap, tid)
        assert "ComputePipelineHash" not in f2[0]["name"], f"F10 stepped into callee! {f2[0]}"
    finally:
        cleanup_session(dap, wp)


def tc15_step_over_com_virtual_call():
    vcall_line = find_line(TEST_HOST_CPP, "uint64_t resHandle = device->CreateCommittedResource(&texDesc);")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": TEST_HOST_CPP}, "breakpoints": [{"line": vcall_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]

        dap.request("next", {"threadId": tid})
        sev = dap.wait_event("stopped")
        assert sev["body"]["reason"] == "step"
        f2 = top_frame(dap, tid)
        assert f2[0]["name"] == "main" and f2[0]["line"] > vcall_line, f"Got {f2[0]}"
        res = dap.request("evaluate", {"frameId": f2[0]["id"], "expression": "resHandle"})["body"]["result"]
        assert res.startswith("1000"), f"Expected resHandle=1000 after COM call, got {res}"
    finally:
        cleanup_session(dap, wp)


def tc16_step_in_and_out_member_func():
    call_line = find_line(FAKE_D3D12_CPP, "ValidateAndAppendDraw(rec, totalInstances);")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": call_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]

        dap.request("stepIn", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        f_in = top_frame(dap, tid)
        assert "ValidateAndAppendDraw" in f_in[0]["name"] and "DrawInstanced" in f_in[1]["name"]

        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("stepOut", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        f_out = top_frame(dap, tid)
        assert "DrawInstanced" in f_out[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc17_step_in_across_exe_to_dll_com_vtable():
    vcall_line = find_line(TEST_HOST_CPP, "cmdList->SetPipelineState(&pso);")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": TEST_HOST_CPP}, "breakpoints": [{"line": vcall_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]

        dap.request("stepIn", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        f = top_frame(dap, tid)
        assert "SetPipelineState" in f[0]["name"], f"Expected stepIn into DLL COM SetPipelineState, got {f[0]}"
        assert "WorkerRecordLoop" in f[1]["name"], f"Expected caller WorkerRecordLoop, got {f[1]}"
    finally:
        cleanup_session(dap, wp)


def tc18_multithread_stepping_isolation():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "3", "--workers", "4"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]

        prev_line = dll_line
        for _ in range(4):
            dap.request("next", {"threadId": tid})
            sev = dap.wait_event("stopped")
            assert sev["body"]["reason"] == "step" and sev["body"]["threadId"] == tid, f"Thread hijacked! {sev}"
            cur_line = top_frame(dap, tid)[0]["line"]
            assert cur_line > prev_line, f"Line did not advance: {prev_line} -> {cur_line}"
            prev_line = cur_line
    finally:
        cleanup_session(dap, wp)


def tc19_deep_unwind_and_caller_frame_locals():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        frames = top_frame(dap, tid, levels=10)
        assert len(frames) >= 4
        assert "DrawInstanced" in frames[0]["name"]
        assert "WorkerRecordLoop" in frames[1]["name"]

        # Inspect caller frame (#1: WorkerRecordLoop in test_host.exe) locals!
        caller_fid = frames[1]["id"]
        eval_pso = dap.request("evaluate", {"frameId": caller_fid, "expression": "pso.sampleCount"})["body"]["result"]
        assert eval_pso.startswith("4"), f"Caller frame local failed: {eval_pso}"
    finally:
        cleanup_session(dap, wp)


def tc20_nested_types_float_bool_enum_string():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        fid = top_frame(dap, ev["body"]["threadId"])[0]["id"]

        assert "MainOpaquePSO" in dap.request("evaluate", {"frameId": fid, "expression": "m_activePso.debugName"})["body"]["result"]
        assert dap.request("evaluate", {"frameId": fid, "expression": "m_activePso.defaultViewport.width"})["body"]["result"] == "1920"
        assert dap.request("evaluate", {"frameId": fid, "expression": "m_activePso.depthEnable"})["body"]["result"] == "true"
        assert "R8G8B8A8_UNORM" in dap.request("evaluate", {"frameId": fid, "expression": "m_activePso.rtvFormats[0]"})["body"]["result"]
        assert "R32G32B32A32_FLOAT" in dap.request("evaluate", {"frameId": fid, "expression": "m_activePso.rtvFormats[1]"})["body"]["result"]

        # Invalid expression returns clean success:false without breaking session
        bad_seq = dap.send("evaluate", {"frameId": fid, "expression": "doesNotExist->foo.bar"})
        while True:
            m = dap.read_message()
            if m.get("type") == "response" and m.get("request_seq") == bad_seq:
                assert m.get("success") is False
                break
    finally:
        cleanup_session(dap, wp)


def tc21_registers_scope():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], stop_on_entry=True)
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = top_frame(dap, ev["body"]["threadId"])
        scopes = dap.request("scopes", {"frameId": frames[0]["id"]})["body"]["scopes"]
        reg_scope = [s for s in scopes if "Register" in s["name"]][0]
        regs = {v["name"]: v["value"] for v in dap.request("variables", {"variablesReference": reg_scope["variablesReference"]})["body"]["variables"]}
        assert regs["RIP"] == frames[0]["instructionPointerReference"]
        assert int(regs["RSP"], 16) != 0 and "EFLAGS" in regs
    finally:
        cleanup_session(dap, wp)


def tc22_access_violation_crash_auto_break():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--crash"])
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "exception"
        assert ev["body"]["description"] == "Access Violation"
        assert "writing location 0x0000000000000028" in ev["body"]["text"]
        f = top_frame(dap, ev["body"]["threadId"])
        assert "SimulateNullDescriptorCrash" in f[0]["name"]
        assert dap.request("evaluate", {"frameId": f[0]["id"], "expression": "slotIndex"})["body"]["result"].startswith("5")
    finally:
        cleanup_session(dap, wp)


def tc23_benign_seh_silently_ignored():
    # test_host triggers 3x SetThreadName SEH exceptions (main + 2 workers); with no BPs, should never stop
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "2"])
    try:
        dap.request("configurationDone")
        ex = dap.wait_event("exited", timeout=10.0)
        assert ex["body"]["exitCode"] == 0
        stopped_evts = [e for e in dap.events if e.get("event") == "stopped"]
        assert len(stopped_evts) == 0, f"Unexpected SEH stop: {stopped_evts}"
    finally:
        cleanup_session(dap, wp, terminate=False)


def wait_target_dll_loaded(dap, dll_name="fake_d3d12.dll", timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        ev = dap.wait_event("output", timeout=max(0.5, deadline - time.time()))
        if dll_name.lower() in ev.get("body", {}).get("output", "").lower():
            return
    raise TimeoutError(f"Timed out waiting for {dll_name} load output")


def tc24_infinite_loop_break_all_and_step():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--hang"])
    try:
        dap.request("configurationDone")
        wait_target_dll_loaded(dap, "fake_d3d12.dll")
        time.sleep(0.25)
        dap.request("pause", {"threadId": 0})
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "pause"
        tid = ev["body"]["threadId"]
        f = top_frame(dap, tid)
        assert "SimulateFenceWaitHang" in f[0]["name"], f"Landed in wrong thread: {f[0]}"
        assert dap.request("evaluate", {"frameId": f[0]["id"], "expression": "expectedFenceValue"})["body"]["result"].startswith("999")

        dap.request("next", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        assert "SimulateFenceWaitHang" in top_frame(dap, tid)[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc25_wine_launcher_prolog_f10_and_dll():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), WINE_DBG_WIN + r"\test_launcher.exe",
                            ["--loops", "2", "--workers", "2"], stop_on_entry=True, wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")

        # 1. Entry stop at child main() line 68 inside Wine
        ev = dap.wait_event("stopped", timeout=20.0)
        tid = ev["body"]["threadId"]
        assert top_frame(dap, tid)[0]["line"] == 68

        # 2. Prolog F10 steps cleanly 68 -> 69 -> 70 inside Wine!
        for expected in (69, 70):
            dap.request("next", {"threadId": tid})
            assert dap.wait_event("stopped")["body"]["reason"] == "step"
            assert top_frame(dap, tid)[0]["line"] == expected

        # 3. Continue into fake_d3d12.dll inside Wine + check latency budgets!
        dap.request("continue", {"threadId": tid})
        ev2 = dap.wait_event("stopped", timeout=20.0)
        tid2 = ev2["body"]["threadId"]
        assert "DrawInstanced" in top_frame(dap, tid2)[0]["name"]

        # Warm stack + measure steady-state step + stack + locals latency in Wine
        t0 = time.perf_counter()
        dap.request("next", {"threadId": tid2})
        dap.wait_event("stopped")
        next_ms = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        st = top_frame(dap, tid2, levels=10)
        stack_ms = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        sc = dap.request("scopes", {"frameId": st[0]["id"]})["body"]["scopes"]
        dap.request("variables", {"variablesReference": sc[0]["variablesReference"]})
        locals_ms = (time.perf_counter() - t0) * 1000.0

        print(f"    [wine perf] next={next_ms:.2f}ms  stackTrace={stack_ms:.2f}ms  locals={locals_ms:.2f}ms")
        assert next_ms < 40.0 and stack_ms < 30.0 and locals_ms < 25.0, "Wine latency regression!"
    finally:
        cleanup_session(dap, wp)


def tc26_wine_access_violation_crash():
    dap, wp = start_session(alloc_port(), WINE_DBG_WIN + r"\test_host.exe", ["--crash"], wine=True)
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped", timeout=20.0)
        assert ev["body"]["reason"] == "exception"
        assert ev["body"]["description"] == "Access Violation"
        assert "0x0000000000000028" in ev["body"]["text"]
        f = top_frame(dap, ev["body"]["threadId"])
        assert "SimulateNullDescriptorCrash" in f[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc27_wine_infinite_loop_break_all():
    dap, wp = start_session(alloc_port(), WINE_DBG_WIN + r"\test_host.exe", ["--hang"], wine=True)
    try:
        dap.request("configurationDone")
        wait_target_dll_loaded(dap, "fake_d3d12.dll", timeout=20.0)
        time.sleep(0.35)
        dap.request("pause", {"threadId": 0})
        ev = dap.wait_event("stopped", timeout=20.0)
        assert ev["body"]["reason"] == "pause"
        tid = ev["body"]["threadId"]
        f = top_frame(dap, tid)
        assert "SimulateFenceWaitHang" in f[0]["name"], f"Wine Pause landed in {f[0]}"
        assert dap.request("evaluate", {"frameId": f[0]["id"], "expression": "expectedFenceValue"})["body"]["result"].startswith("999")
    finally:
        cleanup_session(dap, wp)


def tc28_vsix_bundle_integrity():
    assert os.path.isfile(VSIX_PATH), f"Missing VSIX: {VSIX_PATH}"
    required = {
        "extension.vsixmanifest",
        "ValkyrieDbg.dll",
        "ValkyrieDbg.pkgdef",
        "Resources/SkunkworksLogo.png",
        "Resources/SkunkworksLogo128.png",
        "Resources/SkunkworksIcon16.png",
        "Native/dbg_adapter.exe",
        "Native/msdia140.dll",
        "Native/dbg_agent.exe",
    }
    with zipfile.ZipFile(VSIX_PATH, "r") as zf:
        names = set(zf.namelist())
        missing = required - names
        assert not missing, f"Missing VSIX entries: {missing}"
        manifest = zf.read("extension.vsixmanifest").decode("utf-8")
        assert "ValkyrieDbg" in manifest and "[17.0,19.0)" in manifest
        # Verify bundled native binaries match latest Release build byte-for-byte
        assert zf.read("Native/dbg_adapter.exe") == open(ADAPTER_EXE, "rb").read()
        assert zf.read("Native/dbg_agent.exe") == open(AGENT_EXE, "rb").read()


ALL_TESTS = [
    ("01. Direct launch + stopOnEntry at main()", tc01_direct_stop_on_entry),
    ("02. Prolog F10 step sequence from main() line 68", tc02_prolog_f10_sequence),
    ("03. Launcher -> child EXE stopOnEntry", tc03_launcher_stop_on_entry),
    ("04. Launcher -> child EXE -> dynamic DLL breakpoints", tc04_launcher_child_exe_and_dll_bps),
    ("05. Attach to running process by PID", tc05_attach_to_running_pid),
    ("06. Non-existent EXE clean error handling", tc06_nonexistent_exe_clean_error),
    ("07. Deferred BP auto-verified on LoadLibrary", tc07_deferred_bp_auto_verify),
    ("08. Breakpoint in DllMain (before DLL_PROCESS_ATTACH)", tc08_breakpoint_in_dllmain),
    ("09. Function breakpoints (C export & C++ method)", tc09_function_breakpoints),
    ("10. Add DLL breakpoint while paused at main()", tc10_add_bp_while_paused_at_main),
    ("11. 4-thread stale breakpoint removal stress test", tc11_multithread_stale_bp_removal_stress),
    ("12. Breakpoint re-arming across 4 consecutive hits", tc12_bp_rearm_multiple_hits),
    ("13. Breakpoint on comment line snaps to code line", tc13_bp_snap_comment_line),
    ("14. F10 Step Over direct function call", tc14_step_over_direct_call),
    ("15. F10 Step Over COM virtual call", tc15_step_over_com_virtual_call),
    ("16. F11 Step In & Shift+F11 Step Out member func", tc16_step_in_and_out_member_func),
    ("17. F11 Step In across EXE -> DLL COM vtable", tc17_step_in_across_exe_to_dll_com_vtable),
    ("18. 4-thread stepping isolation (no thread hijack)", tc18_multithread_stepping_isolation),
    ("19. Deep .pdata unwind + caller frame locals", tc19_deep_unwind_and_caller_frame_locals),
    ("20. Nested UDT/float/bool/enum/string + bad eval", tc20_nested_types_float_bool_enum_string),
    ("21. x64 Registers scope matches RIP/RSP", tc21_registers_scope),
    ("22. Access Violation crash auto-break + fault addr", tc22_access_violation_crash_auto_break),
    ("23. Benign SetThreadName SEH silently suppressed", tc23_benign_seh_silently_ignored),
    ("24. Infinite loop Break All + F10 mid-hang", tc24_infinite_loop_break_all_and_step),
    ("25. [WSL2 Wine 9.0] Launcher + prolog F10 + DLL + perf", tc25_wine_launcher_prolog_f10_and_dll),
    ("26. [WSL2 Wine 9.0] Access Violation auto-break", tc26_wine_access_violation_crash),
    ("27. [WSL2 Wine 9.0] Infinite loop Break All", tc27_wine_infinite_loop_break_all),
    ("28. VSIX archive integrity + binary parity check", tc28_vsix_bundle_integrity),
]


def main():
    passed = 0
    failed = []
    t_all = time.perf_counter()

    for name, fn in ALL_TESTS:
        t0 = time.perf_counter()
        try:
            fn()
            dt = (time.perf_counter() - t0) * 1000.0
            print(f"[PASS] {name} ({dt:.0f} ms)")
            passed += 1
        except Exception as e:
            dt = (time.perf_counter() - t0) * 1000.0
            print(f"[FAIL] {name} ({dt:.0f} ms): {e}")
            traceback.print_exc(limit=3)
            failed.append((name, str(e)))

    total_s = time.perf_counter() - t_all
    print(f"\n=== SUMMARY: {passed}/{len(ALL_TESTS)} passed in {total_s:.2f}s ===")
    if failed:
        for n, err in failed:
            print(f"  FAILED: {n} -> {err}")
        sys.exit(1)


if __name__ == "__main__":
    main()
