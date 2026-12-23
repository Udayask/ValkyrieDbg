import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import socket
import subprocess
import sys
import threading
import time
import traceback
import zipfile

sys.path.insert(0, os.path.dirname(__file__))
from e2e_test import DapClient, find_line
import tests_extended
import tests_matrix
import wine_target

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DBG_DIR = os.path.join(ROOT, "build", "bin", "Debug")
REL_DIR = os.path.join(ROOT, "build", "bin", "Release")
ADAPTER_EXE = os.path.join(REL_DIR, "dbg_adapter.exe")
AGENT_EXE = os.path.join(REL_DIR, "ValkAgent.exe")
UNIT_TESTS_EXE = os.path.join(REL_DIR, "unit_tests.exe")
TEST_HOST_EXE = os.path.join(DBG_DIR, "test_host.exe")
TEST_LAUNCHER_EXE = os.path.join(DBG_DIR, "test_launcher.exe")
TEST_HOST_CPP = os.path.join(ROOT, "test_harness", "test_host.cpp")
FAKE_D3D12_CPP = os.path.join(ROOT, "test_harness", "fake_d3d12.cpp")
VSIX_PATH = os.path.join(ROOT, "vsix", "bin", "Release", "ValkyrieDbg.vsix")

# Wine-side paths depend on VALK_WINE_TARGET (wsl | android), see tools/wine_target.py
WINE_DBG_WIN = wine_target.WINE_DBG_WIN

NEXT_PORT = 47250
_PORT_LOCK = threading.Lock()
_WINE_SEM = threading.Semaphore(3)


def _is_local_port_free(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        # On Windows, SO_EXCLUSIVEADDRUSE ensures bind fails if adb.exe or another process holds the port.
        excl = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if excl is not None:
            s.setsockopt(socket.SOL_SOCKET, excl, 1)
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def alloc_port():
    global NEXT_PORT
    with _PORT_LOCK:
        for _ in range(500):
            p = NEXT_PORT
            NEXT_PORT += 1
            if NEXT_PORT > 60000:
                NEXT_PORT = 47250
            if _is_local_port_free(p):
                return p
        raise RuntimeError("Could not find a free local TCP port in 47250..60000")


def _wait_tcp_ready(port, timeout_s=12.0):
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.25)
        try:
            s.connect(("127.0.0.1", port))
            s.close()
            return True
        except OSError:
            s.close()
            time.sleep(0.1)
    return False


def start_session(port, program, args=None, target_dlls="test_host.exe,fake_d3d12.dll",
                  stop_on_entry=False, follow_children=True, wine=False, log_name=""):
    log_path = os.path.join(ROOT, "build", log_name) if log_name else ""
    wine_proc = None
    if wine:
        wine_proc = wine_target.start_agent(port)
        _wait_tcp_ready(port, timeout_s=12.0)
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
            wine_proc.stop()  # wine_target handle: also kills the Linux/Android-side process
        except Exception:
            pass


def top_frame(dap, tid, levels=8):
    frames = dap.request("stackTrace", {"threadId": tid, "levels": levels})["body"]["stackFrames"]
    assert len(frames) >= 1, "Empty stackTrace"
    return frames


def get_locals_map(dap, fid):
    scopes = dap.request("scopes", {"frameId": fid})["body"]["scopes"]
    loc_ref = scopes[0]["variablesReference"]
    vars_list = dap.request("variables", {"variablesReference": loc_ref})["body"]["variables"]
    return {v["name"]: v for v in vars_list}


def eval_ok(dap, fid, expr):
    return dap.request("evaluate", {"frameId": fid, "expression": expr})["body"]


def eval_expect_fail(dap, fid, expr):
    seq = dap.send("evaluate", {"frameId": fid, "expression": expr})
    while True:
        m = dap.read_message()
        if m.get("type") == "event":
            dap.events.append(m)
            continue
        if m.get("type") == "response" and m.get("request_seq") == seq:
            assert m.get("success") is False, f"Expected evaluate({expr!r}) to fail, got {m}"
            return


def wait_target_dll_loaded(dap, dll_name="fake_d3d12.dll", timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        ev = dap.wait_event("output", timeout=max(0.5, deadline - time.time()))
        if dll_name.lower() in ev.get("body", {}).get("output", "").lower():
            return
    raise TimeoutError(f"Timed out waiting for {dll_name} load output")


# ==============================================================================
# CATEGORY 1: LAUNCH, ENTRY, MULTI-PROCESS & ATTACH (01 - 06)
# ==============================================================================

def tc01_direct_stop_on_entry():
    main_line = find_line(TEST_HOST_CPP, "int main(int argc, char** argv)")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], stop_on_entry=True)
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        frames = top_frame(dap, tid)
        assert frames[0]["name"] == "main" and frames[0]["line"] == main_line, f"Got {frames[0]}"
        dap.request("continue", {"threadId": tid})
        assert dap.wait_event("exited")["body"]["exitCode"] == 0
    finally:
        cleanup_session(dap, wp, terminate=False)


def tc02_prolog_f10_sequence():
    main_line = find_line(TEST_HOST_CPP, "int main(int argc, char** argv)")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], stop_on_entry=True)
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        seen = [top_frame(dap, tid)[0]["line"]]
        assert seen[0] == main_line
        for _ in range(6):
            dap.request("next", {"threadId": tid})
            sev = dap.wait_event("stopped")
            assert sev["body"]["reason"] == "step", f"Expected step, got {sev}"
            cur = top_frame(dap, tid)[0]["line"]
            assert cur > seen[-1], f"F10 did not advance monotonically: {seen} -> {cur}"
            seen.append(cur)
    finally:
        cleanup_session(dap, wp)


def tc03_launcher_stop_on_entry():
    main_line = find_line(TEST_HOST_CPP, "int main(int argc, char** argv)")
    dap, wp = start_session(alloc_port(), TEST_LAUNCHER_EXE, ["--loops", "1", "--workers", "1"], stop_on_entry=True)
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        frames = top_frame(dap, tid)
        assert frames[0]["name"] == "main" and frames[0]["line"] == main_line, f"Got {frames[0]}"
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
        time.sleep(0.4)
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
        assert ev["body"]["reason"] == "breakpoint"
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
                assert msg.get("success") is False and "CreateProcessA failed" in msg.get("message", "")
                break
    finally:
        cleanup_session(dap, None, terminate=False)


# ==============================================================================
# CATEGORY 2: BREAKPOINTS & DYNAMIC MODULE LIFECYCLE (07 - 18)
# ==============================================================================

def tc07_deferred_bp_auto_verify():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        bp_resp = dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        assert bp_resp["body"]["breakpoints"][0]["verified"] is False
        dap.request("configurationDone")
        assert dap.wait_event("breakpoint")["body"]["breakpoint"]["verified"] is True
        assert dap.wait_event("stopped")["body"]["reason"] == "breakpoint"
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
        assert f[0]["name"] == "DllMain" and f[0]["line"] == dllmain_line
    finally:
        cleanup_session(dap, wp)


def tc09_function_breakpoints():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setFunctionBreakpoints", {"breakpoints": [{"name": "FakeD3D12CreateDevice"}, {"name": "DrawInstanced"}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        assert "FakeD3D12CreateDevice" in top_frame(dap, ev1["body"]["threadId"])[0]["name"]
        dap.request("continue", {"threadId": ev1["body"]["threadId"]})
        ev2 = dap.wait_event("stopped")
        assert "DrawInstanced" in top_frame(dap, ev2["body"]["threadId"])[0]["name"]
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
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("continue", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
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
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("continue", {"threadId": ev["body"]["threadId"]})
        assert dap.wait_event("exited", timeout=15.0)["body"]["exitCode"] == 0
    finally:
        cleanup_session(dap, wp, terminate=False)


def tc12_bp_rearm_multiple_hits():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "4", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        for _ in range(4):
            ev = dap.wait_event("stopped")
            assert top_frame(dap, ev["body"]["threadId"])[0]["line"] == dll_line
            dap.request("continue", {"threadId": ev["body"]["threadId"]})
        assert dap.wait_event("exited")["body"]["exitCode"] == 0
    finally:
        cleanup_session(dap, wp, terminate=False)


def tc13_bp_snap_comment_line_forward():
    load_line = find_line(TEST_HOST_CPP, 'HMODULE dll = LoadLibraryA("fake_d3d12.dll");')
    comment_line = load_line - 1
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": TEST_HOST_CPP}, "breakpoints": [{"line": comment_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        f = top_frame(dap, ev["body"]["threadId"])
        assert f[0]["line"] == load_line, f"Expected forward snap to {load_line}, got {f[0]}"
    finally:
        cleanup_session(dap, wp)


def tc14_keep_one_remove_one_bp_same_func():
    l1 = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    l2 = find_line(FAKE_D3D12_CPP, "ValidateAndAppendDraw(rec, totalInstances);")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "2", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": l1}, {"line": l2}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        assert top_frame(dap, ev1["body"]["threadId"])[0]["line"] == l1
        # Remove l1, keep l2
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": l2}]})
        dap.request("continue", {"threadId": ev1["body"]["threadId"]})
        ev2 = dap.wait_event("stopped")
        assert top_frame(dap, ev2["body"]["threadId"])[0]["line"] == l2
        # Continue to iteration 2 -> should skip l1 and hit l2 again!
        dap.request("continue", {"threadId": ev2["body"]["threadId"]})
        ev3 = dap.wait_event("stopped")
        assert top_frame(dap, ev3["body"]["threadId"])[0]["line"] == l2
    finally:
        cleanup_session(dap, wp)


def tc15_remove_and_readd_same_bp():
    l1 = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    l2 = find_line(FAKE_D3D12_CPP, "ValidateAndAppendDraw(rec, totalInstances);")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "3", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": l1}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        assert top_frame(dap, ev1["body"]["threadId"])[0]["line"] == l1
        # Remove l1, set l2
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": l2}]})
        dap.request("continue", {"threadId": ev1["body"]["threadId"]})
        ev2 = dap.wait_event("stopped")
        assert top_frame(dap, ev2["body"]["threadId"])[0]["line"] == l2
        # Re-add l1 and remove l2 -> should hit l1 on next iteration!
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": l1}]})
        dap.request("continue", {"threadId": ev2["body"]["threadId"]})
        ev3 = dap.wait_event("stopped")
        assert top_frame(dap, ev3["body"]["threadId"])[0]["line"] == l1
    finally:
        cleanup_session(dap, wp)


def tc16_freelibrary_and_reload_dll():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--reload-dll", "--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        # test_host loads fake_d3d12.dll, frees it, reloads it, THEN spawns worker calling DrawInstanced!
        ev = dap.wait_event("stopped", timeout=15.0)
        assert ev["body"]["reason"] == "breakpoint"
        f = top_frame(dap, ev["body"]["threadId"])
        assert "DrawInstanced" in f[0]["name"] and f[0]["line"] == dll_line
    finally:
        cleanup_session(dap, wp)


def tc17_output_debug_string_ansi_and_wide():
    after_line = find_line(FAKE_D3D12_CPP, "EDGE_AFTER_CATCH_BP")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "3"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": after_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        all_out = "".join(e.get("body", {}).get("output", "") for e in dap.events if e.get("event") == "output")
        assert "ValkyrieDbg_ANSI_Output_123" in all_out, f"Missing ANSI output in: {all_out!r}"
        assert "ValkyrieDbg_WIDE_Output_456" in all_out, f"Missing WIDE output in: {all_out!r}"
        # Also verify caught C++ exception didn't cause false break and set caught=42
        fid = top_frame(dap, ev["body"]["threadId"])[0]["id"]
        assert eval_ok(dap, fid, "caught")["result"].startswith("42")
    finally:
        cleanup_session(dap, wp)


def tc18_unfiltered_empty_target_dlls():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], target_dlls="")
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        f = top_frame(dap, ev["body"]["threadId"])
        assert "DrawInstanced" in f[0]["name"] and "WorkerRecordLoop" in f[1]["name"]
    finally:
        cleanup_session(dap, wp)


# ==============================================================================
# CATEGORY 3: C++ TYPE SYSTEM & DIA EXPRESSION EVALUATION (19 - 33)
# ==============================================================================

def _run_edge1_session():
    inner_line = find_line(FAKE_D3D12_CPP, "EDGE_TYPES_INNER_BP")
    outer_line = find_line(FAKE_D3D12_CPP, "EDGE_TYPES_OUTER_BP")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "1"])
    dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": inner_line}, {"line": outer_line}]})
    dap.request("configurationDone")
    ev = dap.wait_event("stopped")
    tid = ev["body"]["threadId"]
    fid = top_frame(dap, tid)[0]["id"]
    return dap, wp, tid, fid, inner_line, outer_line


def tc19_signed_negative_integers():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        assert eval_ok(dap, fid, "neg8")["result"] == "-42"
        assert eval_ok(dap, fid, "neg16")["result"] == "-1234"
        assert eval_ok(dap, fid, "neg32")["result"] == "-987654"
        assert eval_ok(dap, fid, "neg64")["result"] == "-1234567890123"
    finally:
        cleanup_session(dap, wp)


def tc20_unsigned_highbit_integers():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        assert eval_ok(dap, fid, "max8")["result"].startswith("255")
        assert eval_ok(dap, fid, "max16")["result"].startswith("65535")
        big = eval_ok(dap, fid, "bigU64")["result"]
        assert "0xcafebabe12345678" in big.lower(), f"Got {big}"
    finally:
        cleanup_session(dap, wp)


def tc21_float_and_double_precision():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        pf = eval_ok(dap, fid, "piF")["result"]
        ed = eval_ok(dap, fid, "eD")["result"]
        assert pf.startswith("-3.1415"), f"Got {pf}"
        assert ed.startswith("2.718281828"), f"Got {ed}"
    finally:
        cleanup_session(dap, wp)


def tc22_char_printable_and_null():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        ca = eval_ok(dap, fid, "chA")["result"]
        cn = eval_ok(dap, fid, "chNull")["result"]
        assert "'A'" in ca and "65" in ca, f"Got {ca}"
        assert "0 " in cn, f"Got {cn}"
    finally:
        cleanup_session(dap, wp)


def tc23_nullptr_safety():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        np = eval_ok(dap, fid, "nullPso")
        ns = eval_ok(dap, fid, "nullStr")
        assert np["result"] == "0x0" and np["variablesReference"] == 0
        assert ns["result"] == "0x0" and ns["variablesReference"] == 0
        eval_expect_fail(dap, fid, "nullPso->sampleCount")
    finally:
        cleanup_session(dap, wp)


def tc24_double_pointer_indirection():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        lmap = get_locals_map(dap, fid)
        pp = lmap["ppInt"]
        assert pp["variablesReference"] != 0
        lvl1 = dap.request("variables", {"variablesReference": pp["variablesReference"]})["body"]["variables"]
        assert len(lvl1) == 1 and lvl1[0]["name"] == "*" and lvl1[0]["variablesReference"] != 0
        lvl2 = dap.request("variables", {"variablesReference": lvl1[0]["variablesReference"]})["body"]["variables"]
        assert len(lvl2) == 1 and lvl2[0]["value"] == "777", f"Got {lvl2}"
    finally:
        cleanup_session(dap, wp)


def tc25_cpp_reference_inspection():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        assert eval_ok(dap, fid, "vpRef.width")["result"] == "1280"
        assert eval_ok(dap, fid, "vpRef.height")["result"] == "720"
    finally:
        cleanup_session(dap, wp)


def tc26_union_d3d12_clear_value():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        assert "D32_FLOAT" in eval_ok(dap, fid, "derived.clearVal.format")["result"]
        assert eval_ok(dap, fid, "derived.clearVal.value.depthStencil.depth")["result"] == "0.75"
        assert eval_ok(dap, fid, "derived.clearVal.value.depthStencil.stencil")["result"].startswith("128")
    finally:
        cleanup_session(dap, wp)


def tc27_cpp_inheritance_base_and_derived():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        lmap = get_locals_map(dap, fid)
        dvar = lmap["derived"]
        children = {v["name"]: v for v in dap.request("variables", {"variablesReference": dvar["variablesReference"]})["body"]["variables"]}
        assert children["derivedSlot"]["value"].startswith("42")
        base_entry = [v for k, v in children.items() if "BaseGpuObject" in k][0]
        base_fields = {v["name"]: v for v in dap.request("variables", {"variablesReference": base_entry["variablesReference"]})["body"]["variables"]}
        assert "0xb007cafe" in base_fields["baseMagic"]["value"].lower()
        assert base_fields["baseGeneration"]["value"].startswith("7")
    finally:
        cleanup_session(dap, wp)


def tc28_three_level_nested_struct_and_array():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        assert eval_ok(dap, fid, "rootSig.params[0].range.baseShaderRegister")["result"].startswith("3")
        assert eval_ok(dap, fid, "rootSig.params[1].range.baseShaderRegister")["result"].startswith("7")
        assert eval_ok(dap, fid, "rootSig.params[1].range.numDescriptors")["result"].startswith("32")
    finally:
        cleanup_session(dap, wp)


def tc29_inner_lexical_block_scoping():
    dap, wp, tid, fid, inner_line, outer_line = _run_edge1_session()
    try:
        # Inside `if (acc != 0) { ... }`: innerScopedVar MUST be visible
        assert eval_ok(dap, fid, "innerScopedVar")["result"] == "54321"
        # Continue to outer line after closing brace: innerScopedVar MUST be out of scope
        dap.request("continue", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        fid2 = top_frame(dap, ev2["body"]["threadId"])[0]["id"]
        eval_expect_fail(dap, fid2, "innerScopedVar")
    finally:
        cleanup_session(dap, wp)


def tc30_long_cstring_truncation_safety():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        res = eval_ok(dap, fid, "longCStr")["result"]
        assert '"ZZZZZZZZ' in res and len(res) < 200, f"Unexpected long string format (len={len(res)}): {res[:80]}"
    finally:
        cleanup_session(dap, wp)


def tc31_enum_unknown_value_fallback():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        assert eval_ok(dap, fid, "badEnum")["result"] == "9999"
    finally:
        cleanup_session(dap, wp)


def tc32_malformed_and_oob_evaluate_safety():
    dap, wp, tid, fid, _, _ = _run_edge1_session()
    try:
        for bad in ("", "   ", "->", "rootSig.params[99]", "rootSig.nonexistent", "vpRef[0]", "rootSig.params[abc"):
            eval_expect_fail(dap, fid, bad)
    finally:
        cleanup_session(dap, wp)


def tc33_nested_pso_fields_and_registers_scope():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = top_frame(dap, ev["body"]["threadId"])
        fid = frames[0]["id"]
        assert "MainOpaquePSO" in eval_ok(dap, fid, "m_activePso.debugName")["result"]
        assert eval_ok(dap, fid, "m_activePso.defaultViewport.width")["result"] == "1920"
        assert eval_ok(dap, fid, "m_activePso.depthEnable")["result"] == "true"
        assert "R8G8B8A8_UNORM" in eval_ok(dap, fid, "m_activePso.rtvFormats[0]")["result"]
        assert "R32G32B32A32_FLOAT" in eval_ok(dap, fid, "m_activePso.rtvFormats[1]")["result"]

        scopes = dap.request("scopes", {"frameId": fid})["body"]["scopes"]
        reg_scope = [s for s in scopes if "Register" in s["name"]][0]
        regs = {v["name"]: v["value"] for v in dap.request("variables", {"variablesReference": reg_scope["variablesReference"]})["body"]["variables"]}
        assert regs["RIP"] == frames[0]["instructionPointerReference"] and int(regs["RSP"], 16) != 0
    finally:
        cleanup_session(dap, wp)


# ==============================================================================
# CATEGORY 4: HARD CONTROL FLOW, STEPPING & UNWINDING (34 - 47)
# ==============================================================================

def tc34_step_over_direct_call():
    call_line = find_line(FAKE_D3D12_CPP, "m_activeHash = ComputePipelineHash(m_activePso);")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": call_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("next", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        assert "ComputePipelineHash" not in top_frame(dap, tid)[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc35_step_over_com_virtual_call():
    vcall_line = find_line(TEST_HOST_CPP, "uint64_t resHandle = device->CreateCommittedResource(&texDesc);")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": TEST_HOST_CPP}, "breakpoints": [{"line": vcall_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("next", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        f2 = top_frame(dap, tid)
        assert f2[0]["name"] == "main" and f2[0]["line"] > vcall_line
        assert eval_ok(dap, f2[0]["id"], "resHandle")["result"].startswith("1000")
    finally:
        cleanup_session(dap, wp)


def tc36_step_in_and_out_member_func():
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
        assert "DrawInstanced" in top_frame(dap, tid)[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc37_step_in_across_exe_to_dll_com_vtable():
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
        assert "SetPipelineState" in f[0]["name"] and "WorkerRecordLoop" in f[1]["name"]
    finally:
        cleanup_session(dap, wp)


def tc38_deep_unwind_and_caller_frame_locals():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = top_frame(dap, ev["body"]["threadId"], levels=10)
        assert "DrawInstanced" in frames[0]["name"] and "WorkerRecordLoop" in frames[1]["name"]
        assert eval_ok(dap, frames[1]["id"], "pso.sampleCount")["result"].startswith("4")
    finally:
        cleanup_session(dap, wp)


def tc39_recursion_5deep_unwind_and_per_frame_locals():
    leaf_call = find_line(FAKE_D3D12_CPP, "return localTag + LeafAdd(depth, 7);")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "2"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": leaf_call}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = top_frame(dap, ev["body"]["threadId"], levels=12)
        rec_frames = [f for f in frames if "RecursiveDescriptorWalk" in f["name"]]
        assert len(rec_frames) == 5, f"Expected 5 recursive frames, got {len(rec_frames)}: {[f['name'] for f in frames]}"
        depths = [eval_ok(dap, rf["id"], "depth")["result"].split()[0] for rf in rec_frames]
        assert depths == ["1", "2", "3", "4", "5"], f"Wrong per-frame depths: {depths}"
    finally:
        cleanup_session(dap, wp)


def tc40_step_over_recursive_call():
    rec_call = find_line(FAKE_D3D12_CPP, "uint32_t childResult = RecursiveDescriptorWalk(depth - 1, acc + depth);")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "2"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": rec_call}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        fid0 = top_frame(dap, tid)[0]["id"]
        assert eval_ok(dap, fid0, "depth")["result"].startswith("5")

        # Remove BP so inner recursive calls don't trigger user BP, then F10 over the recursive call!
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("next", {"threadId": tid})
        sev = dap.wait_event("stopped")
        assert sev["body"]["reason"] == "step", f"Got {sev}"
        f_after = top_frame(dap, tid)
        assert "RecursiveDescriptorWalk" in f_after[0]["name"] and f_after[0]["line"] == rec_call + 1
        # MUST have returned to depth == 5, NOT stopped inside depth == 4/3/2/1!
        depth_after = eval_ok(dap, f_after[0]["id"], "depth")["result"]
        assert depth_after.startswith("5"), f"F10 over recursion stopped at wrong depth: {depth_after}"
    finally:
        cleanup_session(dap, wp)


def tc41_large_8kb_stack_frame_chkstk_unwind_and_f10():
    call_line = find_line(FAKE_D3D12_CPP, "EDGE_LARGE_STACK_CALL_BP")
    sum_line = find_line(FAKE_D3D12_CPP, "uint32_t sum = bigScratch[0] + bigScratch[4095] + bigScratch[8191];")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "2"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": call_line}, {"line": sum_line}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        tid = ev1["body"]["threadId"]
        # Step INTO LargeStackFrameFunc (runs __chkstk + 8KB stack alloc!)
        dap.request("stepIn", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        assert "LargeStackFrameFunc" in top_frame(dap, tid)[0]["name"]
        # F10 across prolog / __chkstk should stay in LargeStackFrameFunc!
        dap.request("next", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        assert "LargeStackFrameFunc" in top_frame(dap, tid)[0]["name"]
        # Continue to sum_line and verify .pdata unwind across the 8 KB frame back to RunTypeAndFlowEdgeCases!
        dap.request("continue", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        frames = top_frame(dap, ev2["body"]["threadId"], levels=6)
        assert "LargeStackFrameFunc" in frames[0]["name"] and "RunTypeAndFlowEdgeCases" in frames[1]["name"]
        assert eval_ok(dap, frames[0]["id"], "seed")["result"].startswith("11")
    finally:
        cleanup_session(dap, wp)


def tc42_leaf_function_unwind():
    leaf_body = find_line(FAKE_D3D12_CPP, "return a + b;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "2"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": leaf_body}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = top_frame(dap, ev["body"]["threadId"], levels=8)
        assert "LeafAdd" in frames[0]["name"]
        assert "RecursiveDescriptorWalk" in frames[1]["name"], f"Leaf unwind failed: {[f['name'] for f in frames[:3]]}"
    finally:
        cleanup_session(dap, wp)


def tc43_multi_call_single_line_f10():
    mc_line = find_line(FAKE_D3D12_CPP, "EDGE_MULTICALL_LINE_BP")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "2"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": mc_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("next", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        f = top_frame(dap, tid)
        assert "RunTypeAndFlowEdgeCases" in f[0]["name"] and f[0]["line"] > mc_line
        # HelperA(2)=21 + HelperB(3)=62 => multiOut == 83
        assert eval_ok(dap, f[0]["id"], "multiOut")["result"].startswith("83")
    finally:
        cleanup_session(dap, wp)


def tc44_indirect_function_pointer_step_in_and_over():
    fp_line = find_line(FAKE_D3D12_CPP, "EDGE_FN_PTR_CALL_BP")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "2"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": fp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("stepIn", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        f = top_frame(dap, tid)
        assert "HelperA" in f[0]["name"], f"Expected stepIn through fnPtr into HelperA, got {f[0]}"
        dap.request("stepOut", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        assert "RunTypeAndFlowEdgeCases" in top_frame(dap, tid)[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc45_for_loop_backward_jump_f10():
    loop_line = find_line(FAKE_D3D12_CPP, "EDGE_LOOP_BODY_BP")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "2"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": loop_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        # Step through loop iterations (backward jump in for-loop) until loopSum == 15
        hit_15 = False
        for _ in range(12):
            dap.request("next", {"threadId": tid})
            assert dap.wait_event("stopped")["body"]["reason"] == "step"
            fid = top_frame(dap, tid)[0]["id"]
            if eval_ok(dap, fid, "loopSum")["result"].startswith("15"):
                hit_15 = True
                break
        assert hit_15, "Did not reach loopSum == 15 via F10 stepping through loop"
    finally:
        cleanup_session(dap, wp)


def tc46_deep_4level_step_out_chain():
    l4_line = find_line(FAKE_D3D12_CPP, "uint32_t l4 = v + 40;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "2"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": l4_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        frames = top_frame(dap, tid, levels=8)
        assert [f["name"].split("::")[-1] for f in frames[:4]] == ["Level4Func", "Level3Func", "Level2Func", "Level1Func"]

        dap.request("stepOut", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        assert "Level3Func" in top_frame(dap, tid)[0]["name"]

        dap.request("stepOut", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        assert "Level2Func" in top_frame(dap, tid)[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc47_step_over_caught_cpp_exception():
    throw_line = find_line(FAKE_D3D12_CPP, 'throw std::runtime_error("benign_d3d12_internal_error");')
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "3"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": throw_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        # Continue past caught throw -> should hit breakpoint after catch cleanly without breaking on C++ EH
        after_line = find_line(FAKE_D3D12_CPP, "EDGE_AFTER_CATCH_BP")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": after_line}]})
        dap.request("continue", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        assert ev2["body"]["reason"] == "breakpoint"
        assert top_frame(dap, ev2["body"]["threadId"])[0]["line"] == after_line
    finally:
        cleanup_session(dap, wp)


# ==============================================================================
# CATEGORY 5: EXCEPTIONS, CRASHES, HANGS, CONCURRENCY & PAGE CACHE (48 - 57)
# ==============================================================================

def tc48_write_access_violation_auto_break():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--crash"])
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "exception" and ev["body"]["description"] == "Access Violation"
        assert "writing location 0x0000000000000028" in ev["body"]["text"]
        f = top_frame(dap, ev["body"]["threadId"])
        assert "SimulateNullDescriptorCrash" in f[0]["name"]
        assert eval_ok(dap, f[0]["id"], "slotIndex")["result"].startswith("5")
    finally:
        cleanup_session(dap, wp)


def tc49_read_access_violation_auto_break():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "4"])
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "exception" and ev["body"]["description"] == "Access Violation"
        assert "reading location 0x0000000000000010" in ev["body"]["text"], f"Got {ev['body']}"
        assert "RunTypeAndFlowEdgeCases" in top_frame(dap, ev["body"]["threadId"])[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc50_integer_divide_by_zero_auto_break():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "5"])
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "exception" and ev["body"]["description"] == "Integer Divide by Zero"
        f = top_frame(dap, ev["body"]["threadId"])
        assert "RunTypeAndFlowEdgeCases" in f[0]["name"]
        assert eval_ok(dap, f[0]["id"], "denominator")["result"] == "0"
    finally:
        cleanup_session(dap, wp)


def tc51_explicit_debugbreak_and_resume():
    after_line = find_line(FAKE_D3D12_CPP, "EDGE_AFTER_DEBUGBREAK_BP")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "6"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": after_line}]})
        dap.request("configurationDone")
        # 1. Explicit __debugbreak() should stop cleanly
        ev1 = dap.wait_event("stopped")
        assert ev1["body"]["reason"] == "breakpoint"
        tid = ev1["body"]["threadId"]
        assert "RunTypeAndFlowEdgeCases" in top_frame(dap, tid)[0]["name"]
        # 2. Continue past __debugbreak() must NOT re-trigger __debugbreak(), should reach after_line!
        dap.request("continue", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        f2 = top_frame(dap, ev2["body"]["threadId"])
        assert f2[0]["line"] == after_line
        assert eval_ok(dap, f2[0]["id"], "afterBreak")["result"].startswith("333")
    finally:
        cleanup_session(dap, wp)


def tc52_benign_seh_silently_suppressed():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "2"])
    try:
        dap.request("configurationDone")
        assert dap.wait_event("exited", timeout=10.0)["body"]["exitCode"] == 0
        assert not [e for e in dap.events if e.get("event") == "stopped"]
    finally:
        cleanup_session(dap, wp, terminate=False)


def tc53_infinite_loop_break_all_and_step():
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
        assert "SimulateFenceWaitHang" in f[0]["name"]
        assert eval_ok(dap, f[0]["id"], "expectedFenceValue")["result"].startswith("999")
        dap.request("next", {"threadId": tid})
        assert dap.wait_event("stopped")["body"]["reason"] == "step"
        assert "SimulateFenceWaitHang" in top_frame(dap, tid)[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc54_repeated_pause_continue_pause_cycle():
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--hang"])
    try:
        dap.request("configurationDone")
        wait_target_dll_loaded(dap, "fake_d3d12.dll")
        time.sleep(0.2)
        prev_spins = 0
        for cycle in range(3):
            dap.request("pause", {"threadId": 0})
            ev = dap.wait_event("stopped")
            assert ev["body"]["reason"] == "pause"
            tid = ev["body"]["threadId"]
            f = top_frame(dap, tid)
            assert "SimulateFenceWaitHang" in f[0]["name"], f"Cycle {cycle} landed in {f[0]}"
            spins = int(eval_ok(dap, f[0]["id"], "spinIterations")["result"].split()[0])
            assert spins >= prev_spins, f"Spin counter did not advance: {prev_spins} -> {spins}"
            prev_spins = spins
            dap.request("continue", {"threadId": tid})
            time.sleep(0.12)
    finally:
        cleanup_session(dap, wp)


def tc55_4thread_stepping_isolation():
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
            assert sev["body"]["reason"] == "step" and sev["body"]["threadId"] == tid
            cur_line = top_frame(dap, tid)[0]["line"]
            assert cur_line > prev_line
            prev_line = cur_line
    finally:
        cleanup_session(dap, wp)


def tc56_8thread_high_contention_torture():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--loops", "4", "--workers", "8"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        tid1 = ev1["body"]["threadId"]
        for _ in range(3):
            dap.request("next", {"threadId": tid1})
            sev = dap.wait_event("stopped")
            assert sev["body"]["reason"] == "step" and sev["body"]["threadId"] == tid1
        dap.request("continue", {"threadId": tid1})
        ev2 = dap.wait_event("stopped")
        assert ev2["body"]["reason"] == "breakpoint"
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("continue", {"threadId": ev2["body"]["threadId"]})
        assert dap.wait_event("exited", timeout=15.0)["body"]["exitCode"] == 0
    finally:
        cleanup_session(dap, wp, terminate=False)


def tc57_cross_4kb_page_struct_read():
    cp_line = find_line(FAKE_D3D12_CPP, "EDGE_CROSS_PAGE_BP")
    dap, wp = start_session(alloc_port(), TEST_HOST_EXE, ["--edge", "7"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": cp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        fid = top_frame(dap, ev["body"]["threadId"])[0]["id"]
        assert "0x11223344" in eval_ok(dap, fid, "blob.headMagic")["result"].lower()
        assert "0x55667788" in eval_ok(dap, fid, "blob.tailMagic")["result"].lower()
    finally:
        cleanup_session(dap, wp)


# ==============================================================================
# CATEGORY 6: LIVE WSL2 WINE 9.0 MATRIX (58 - 64)
# ==============================================================================

def tc58_wine_launcher_prolog_f10_dll_and_perf():
    main_line = find_line(TEST_HOST_CPP, "int main(int argc, char** argv)")
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), WINE_DBG_WIN + r"\test_launcher.exe",
                            ["--loops", "2", "--workers", "2"], stop_on_entry=True, wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")

        ev = dap.wait_event("stopped", timeout=20.0)
        tid = ev["body"]["threadId"]
        assert top_frame(dap, tid)[0]["line"] == main_line

        prev = main_line
        for _ in range(3):
            dap.request("next", {"threadId": tid})
            assert dap.wait_event("stopped")["body"]["reason"] == "step"
            cur = top_frame(dap, tid)[0]["line"]
            assert cur > prev
            prev = cur

        dap.request("continue", {"threadId": tid})
        ev2 = dap.wait_event("stopped", timeout=20.0)
        tid2 = ev2["body"]["threadId"]
        assert "DrawInstanced" in top_frame(dap, tid2)[0]["name"]

        t0 = time.perf_counter()
        dap.request("next", {"threadId": tid2})
        dap.wait_event("stopped")
        next_ms = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        st = top_frame(dap, tid2, levels=10)
        stack_ms = (time.perf_counter() - t0) * 1000.0

        t0 = time.perf_counter()
        get_locals_map(dap, st[0]["id"])
        locals_ms = (time.perf_counter() - t0) * 1000.0

        print(f"    [wine perf] next={next_ms:.2f}ms  stackTrace={stack_ms:.2f}ms  locals={locals_ms:.2f}ms")
        assert next_ms < 40.0 and stack_ms < 30.0 and locals_ms < 25.0
    finally:
        cleanup_session(dap, wp)


def tc59_wine_dllmain_and_function_breakpoints():
    dllmain_line = find_line(FAKE_D3D12_CPP, "DisableThreadLibraryCalls(hModule);")
    dap, wp = start_session(alloc_port(), WINE_DBG_WIN + r"\test_host.exe", ["--loops", "1", "--workers", "1"], wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dllmain_line}]})
        dap.request("setFunctionBreakpoints", {"breakpoints": [{"name": "FakeD3D12CreateDevice"}]})
        dap.request("configurationDone")

        ev1 = dap.wait_event("stopped", timeout=20.0)
        assert top_frame(dap, ev1["body"]["threadId"])[0]["name"] == "DllMain"
        dap.request("continue", {"threadId": ev1["body"]["threadId"]})

        ev2 = dap.wait_event("stopped", timeout=20.0)
        assert "FakeD3D12CreateDevice" in top_frame(dap, ev2["body"]["threadId"])[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc60_wine_recursion_and_step_over_recursive():
    rec_call = find_line(FAKE_D3D12_CPP, "uint32_t childResult = RecursiveDescriptorWalk(depth - 1, acc + depth);")
    dap, wp = start_session(alloc_port(), WINE_DBG_WIN + r"\test_host.exe", ["--edge", "2"], wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": rec_call}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped", timeout=20.0)
        tid = ev["body"]["threadId"]
        assert eval_ok(dap, top_frame(dap, tid)[0]["id"], "depth")["result"].startswith("5")

        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("next", {"threadId": tid})
        sev = dap.wait_event("stopped", timeout=20.0)
        assert sev["body"]["reason"] == "step"
        f_after = top_frame(dap, tid)
        assert eval_ok(dap, f_after[0]["id"], "depth")["result"].startswith("5")
    finally:
        cleanup_session(dap, wp)


def tc61_wine_freelibrary_and_reload_dll():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), WINE_DBG_WIN + r"\test_host.exe",
                            ["--reload-dll", "--loops", "1", "--workers", "1"], wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped", timeout=20.0)
        assert ev["body"]["reason"] == "breakpoint"
        assert "DrawInstanced" in top_frame(dap, ev["body"]["threadId"])[0]["name"]
    finally:
        cleanup_session(dap, wp)


def tc62_wine_write_av_and_div_by_zero():
    # Sub-test A: Write Access Violation in Wine
    dap, wp = start_session(alloc_port(), WINE_DBG_WIN + r"\test_host.exe", ["--crash"], wine=True)
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped", timeout=20.0)
        assert ev["body"]["reason"] == "exception" and ev["body"]["description"] == "Access Violation"
        assert "0x0000000000000028" in ev["body"]["text"]
        assert "SimulateNullDescriptorCrash" in top_frame(dap, ev["body"]["threadId"])[0]["name"]
    finally:
        cleanup_session(dap, wp)

    # Sub-test B: Integer Divide-by-Zero in Wine
    dap2, wp2 = start_session(alloc_port(), WINE_DBG_WIN + r"\test_host.exe", ["--edge", "5"], wine=True)
    try:
        dap2.request("configurationDone")
        ev2 = dap2.wait_event("stopped", timeout=20.0)
        assert ev2["body"]["reason"] == "exception" and ev2["body"]["description"] == "Integer Divide by Zero"
        assert "RunTypeAndFlowEdgeCases" in top_frame(dap2, ev2["body"]["threadId"])[0]["name"]
    finally:
        cleanup_session(dap2, wp2)


def tc63_wine_infinite_loop_break_all():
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
        assert "SimulateFenceWaitHang" in f[0]["name"]
        assert eval_ok(dap, f[0]["id"], "expectedFenceValue")["result"].startswith("999")
    finally:
        cleanup_session(dap, wp)


def tc64_wine_8thread_contention_stress():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = start_session(alloc_port(), WINE_DBG_WIN + r"\test_host.exe",
                            ["--loops", "3", "--workers", "8"], wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped", timeout=20.0)
        tid = ev["body"]["threadId"]
        dap.request("next", {"threadId": tid})
        sev = dap.wait_event("stopped", timeout=20.0)
        assert sev["body"]["reason"] == "step" and sev["body"]["threadId"] == tid
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("continue", {"threadId": tid})
        assert dap.wait_event("exited", timeout=20.0)["body"]["exitCode"] == 0
    finally:
        cleanup_session(dap, wp, terminate=False)


# ==============================================================================
# CATEGORY 7: VSIX PACKAGING & BINARY PARITY (65)
# ==============================================================================

def tc65_vsix_bundle_integrity():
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
        "Native/ValkAgent.exe",
        "Native/valk_prof.exe",
    }
    with zipfile.ZipFile(VSIX_PATH, "r") as zf:
        missing = required - set(zf.namelist())
        assert not missing, f"Missing VSIX entries: {missing}"
        manifest = zf.read("extension.vsixmanifest").decode("utf-8")
        assert "ValkyrieDbg" in manifest and "[17.0,19.0)" in manifest
        assert zf.read("Native/dbg_adapter.exe") == open(ADAPTER_EXE, "rb").read()
        assert zf.read("Native/ValkAgent.exe") == open(AGENT_EXE, "rb").read()
        prof_exe = os.path.join(REL_DIR, "valk_prof.exe")
        assert zf.read("Native/valk_prof.exe") == open(prof_exe, "rb").read()
        # Native ARM64EC agent (tools\build_arm64ec.bat). The VSIX build only warns when it's missing, so check
        # it whenever the ARM64EC build exists here.
        ec_agent = os.path.join(ROOT, "build-arm64ec", "bin", "Release", "ValkAgent.exe")
        if os.path.isfile(ec_agent):
            assert "Native/ARM64EC/ValkAgent.exe" in zf.namelist(), "VSIX is missing Native/ARM64EC/ValkAgent.exe"
            ec = zf.read("Native/ARM64EC/ValkAgent.exe")
            assert ec == open(ec_agent, "rb").read(), "Native/ARM64EC/ValkAgent.exe differs from build-arm64ec"
            assert ec != zf.read("Native/ValkAgent.exe")


# ==============================================================================
# CATEGORY 8: FLIGHT RECORDER & STRUCTURED DIAGNOSTICS (66 - 70)
# ==============================================================================

def tc66_jsonl_flight_recorder_and_interleaved_agent_logs():
    import tempfile
    log_path = os.path.join(tempfile.gettempdir(), f"valkyrie_tc66_{os.getpid()}.jsonl")
    if os.path.exists(log_path):
        os.remove(log_path)

    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap = DapClient(ADAPTER_EXE, log_path)
    try:
        dap.request("initialize", {"adapterID": "wine-dll-dbg"})
        dap.request("launch", {
            "autoStartAgent": True,
            "agentPath": AGENT_EXE,
            "followChildren": True,
            "host": "127.0.0.1",
            "port": alloc_port(),
            "program": TEST_HOST_EXE,
            "args": ["--loops", "1", "--workers", "1"],
            "cwd": DBG_DIR,
            "targetDlls": "test_host.exe,fake_d3d12.dll",
            "symbolPaths": [DBG_DIR],
            "stopOnEntry": False,
        })
        dap.wait_event("initialized")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("next", {"threadId": tid})
        dap.wait_event("stopped")
        dap.request("continue", {"threadId": tid})
        dap.wait_event("terminated")
    finally:
        cleanup_session(dap, None, terminate=False)

    assert os.path.isfile(log_path), "Flight recorder log file was not created"
    with open(log_path, "r", encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip()]
    assert len(lines) >= 15, f"Expected >= 15 JSONL records, got {len(lines)}"

    records = [json.loads(ln) for ln in lines]
    for r in records:
        for k in ("ts", "t_ms", "dt_ms", "seq", "comp", "lvl", "msg"):
            assert k in r, f"Missing required JSONL field {k!r} in {r}"

    comps = {r["comp"] for r in records}
    for required_comp in ("session", "dap", "pdb", "bp", "step", "agent"):
        assert required_comp in comps, f"Missing component {required_comp!r} in {comps}"

    hdrs = [r for r in records if r["comp"] == "session" and r["msg"] == "session_start"]
    assert hdrs and hdrs[0]["data"]["diaOk"] is True and hdrs[0]["data"]["version"] == "1.0.14"

    pdb_recs = [r for r in records if r["comp"] == "pdb" and r["data"].get("dll", "").lower() == "fake_d3d12.dll"]
    assert pdb_recs and pdb_recs[0]["data"]["pdbLoaded"] is True and pdb_recs[0]["data"]["guidMatched"] is True

    agent_msgs = {r["msg"] for r in records if r["comp"] == "agent"}
    assert "process_created" in agent_msgs and "target_dll_loaded" in agent_msgs, f"Agent msgs: {agent_msgs}"
    os.remove(log_path)


def tc67_rotating_log_dir_creation_and_pruning():
    import shutil
    import tempfile
    tmp_dir = tempfile.mkdtemp(prefix="valkyrie_rot_")
    try:
        # Pre-seed 12 old dummy logs so pruning (>10) triggers
        for i in range(12):
            p = os.path.join(tmp_dir, f"session_20250101_0000{i:02d}_{i}.jsonl")
            with open(p, "w", encoding="utf-8") as f:
                f.write('{"msg":"dummy"}\n')
            os.utime(p, (1700000000 + i, 1700000000 + i))

        proc = subprocess.Popen(
            [ADAPTER_EXE, "--log-dir", tmp_dir],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # Send initialize + disconnect via raw DAP framing
        def send_msg(obj):
            body = json.dumps(obj).encode("utf-8")
            proc.stdin.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
            proc.stdin.flush()

        send_msg({"seq": 1, "type": "request", "command": "initialize", "arguments": {"adapterID": "wine-dll-dbg"}})
        send_msg({"seq": 2, "type": "request", "command": "disconnect", "arguments": {"terminateDebuggee": False}})
        proc.communicate(timeout=10)

        remaining = [f for f in os.listdir(tmp_dir) if f.startswith("session_") and f.endswith(".jsonl")]
        assert len(remaining) <= 10, f"Expected pruning to <= 10 logs, got {len(remaining)}: {remaining}"
        newest = max((os.path.join(tmp_dir, f) for f in remaining), key=os.path.getmtime)
        with open(newest, "r", encoding="utf-8") as f:
            first = json.loads(f.readline())
        assert first["comp"] == "session" and first["msg"] == "session_start"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def tc68_crash_exception_diagnostics_in_log():
    import tempfile
    log_path = os.path.join(tempfile.gettempdir(), f"valkyrie_tc68_{os.getpid()}.jsonl")
    if os.path.exists(log_path):
        os.remove(log_path)

    dap = DapClient(ADAPTER_EXE, log_path)
    try:
        dap.request("initialize", {"adapterID": "wine-dll-dbg"})
        dap.request("launch", {
            "autoStartAgent": True,
            "agentPath": AGENT_EXE,
            "followChildren": True,
            "host": "127.0.0.1",
            "port": alloc_port(),
            "program": TEST_HOST_EXE,
            "args": ["--crash"],
            "cwd": DBG_DIR,
            "targetDlls": "test_host.exe,fake_d3d12.dll",
            "symbolPaths": [DBG_DIR],
            "stopOnEntry": False,
        })
        dap.wait_event("initialized")
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "exception"
    finally:
        cleanup_session(dap, None)

    with open(log_path, "r", encoding="utf-8") as f:
        records = [json.loads(ln) for ln in f if ln.strip()]
    exc_recs = [r for r in records if r["comp"] == "agent" and r["msg"] == "exception_break"]
    assert exc_recs, "Missing agent exception_break record"
    assert exc_recs[0]["lvl"] == "warn"
    assert exc_recs[0]["data"]["code"].lower() == "0xc0000005"
    assert exc_recs[0]["data"]["param0"].lower() == "0x1"
    assert exc_recs[0]["data"]["param1"].lower() == "0x28"
    os.remove(log_path)


def tc69_launch_failure_diagnostics_in_log():
    import tempfile
    log_path = os.path.join(tempfile.gettempdir(), f"valkyrie_tc69_{os.getpid()}.jsonl")
    if os.path.exists(log_path):
        os.remove(log_path)

    dap = DapClient(ADAPTER_EXE, log_path)
    try:
        dap.request("initialize", {"adapterID": "wine-dll-dbg"})
        seq = dap.send("launch", {
            "autoStartAgent": True,
            "agentPath": AGENT_EXE,
            "host": "127.0.0.1",
            "port": alloc_port(),
            "program": r"C:\does_not_exist\missing_game.exe",
            "targetDlls": "fake_d3d12.dll",
            "symbolPaths": [DBG_DIR],
        })
        while True:
            m = dap.read_message()
            if m.get("type") == "response" and m.get("request_seq") == seq:
                assert m.get("success") is False
                break
        time.sleep(0.1)
    finally:
        cleanup_session(dap, None, terminate=False)

    with open(log_path, "r", encoding="utf-8") as f:
        records = [json.loads(ln) for ln in f if ln.strip()]
    agent_err = [r for r in records if r["comp"] == "agent" and r["msg"] == "launch_failed"]
    dap_fail = [r for r in records if r["comp"] == "dap" and r["msg"] == "response" and r["data"].get("success") is False]
    assert agent_err and agent_err[0]["lvl"] == "err" and agent_err[0]["data"]["winErr"] != 0
    assert dap_fail, "Missing failed DAP launch response in log"
    os.remove(log_path)


def tc70_analyze_log_cli_jsonl_and_zip():
    import tempfile
    log_path = os.path.join(tempfile.gettempdir(), f"valkyrie_tc70_{os.getpid()}.jsonl")
    zip_path = os.path.join(tempfile.gettempdir(), f"valkyrie_tc70_{os.getpid()}.zip")
    for p in (log_path, zip_path):
        if os.path.exists(p):
            os.remove(p)

    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap = DapClient(ADAPTER_EXE, log_path)
    try:
        dap.request("initialize", {"adapterID": "wine-dll-dbg"})
        dap.request("launch", {
            "autoStartAgent": True,
            "agentPath": AGENT_EXE,
            "host": "127.0.0.1",
            "port": alloc_port(),
            "program": TEST_HOST_EXE,
            "args": ["--loops", "1", "--workers", "1"],
            "cwd": DBG_DIR,
            "targetDlls": "test_host.exe,fake_d3d12.dll",
            "symbolPaths": [DBG_DIR],
        })
        dap.wait_event("initialized")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        dap.request("continue", {"threadId": ev["body"]["threadId"]})
        dap.wait_event("terminated")
    finally:
        cleanup_session(dap, None, terminate=False)

    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(log_path, "logs/session_20261212_230000_1.jsonl")
        zf.writestr("environment.json", json.dumps({"vsixVersion": "1.0.6", "includedLogFiles": 1}))

    analyzer = os.path.join(ROOT, "tools", "analyze_log.py")
    res_jsonl = subprocess.run([sys.executable, analyzer, "--json", log_path], capture_output=True, text=True, check=True)
    summary_jsonl = json.loads(res_jsonl.stdout)
    assert summary_jsonl["agentEventCount"] >= 2
    assert any(p.get("dll", "").lower() == "fake_d3d12.dll" and p.get("pdbLoaded") for p in summary_jsonl["pdbs"])

    res_zip = subprocess.run([sys.executable, analyzer, zip_path], capture_output=True, text=True, check=True)
    assert "VALKYRIEDBG FLIGHT-RECORDER DIAGNOSTIC REPORT" in res_zip.stdout
    assert "fake_d3d12.dll" in res_zip.stdout

    for p in (log_path, zip_path):
        os.remove(p)


ALL_TESTS = [
    # Category 1: Launch, Entry, Multi-Process & Attach
    ("01. Direct launch + stopOnEntry at main()", tc01_direct_stop_on_entry),
    ("02. Prolog F10 step sequence from main()", tc02_prolog_f10_sequence),
    ("03. Launcher -> child EXE stopOnEntry", tc03_launcher_stop_on_entry),
    ("04. Launcher -> child EXE -> dynamic DLL breakpoints", tc04_launcher_child_exe_and_dll_bps),
    ("05. Attach to running process by PID", tc05_attach_to_running_pid),
    ("06. Non-existent EXE clean error handling", tc06_nonexistent_exe_clean_error),
    # Category 2: Breakpoints & Module Lifecycle
    ("07. Deferred BP auto-verified on LoadLibrary", tc07_deferred_bp_auto_verify),
    ("08. Breakpoint in DllMain (DLL_PROCESS_ATTACH)", tc08_breakpoint_in_dllmain),
    ("09. Function breakpoints (C export & C++ method)", tc09_function_breakpoints),
    ("10. Add DLL breakpoint while paused at main()", tc10_add_bp_while_paused_at_main),
    ("11. 4-thread stale breakpoint removal stress", tc11_multithread_stale_bp_removal_stress),
    ("12. Breakpoint re-arming across 4 consecutive hits", tc12_bp_rearm_multiple_hits),
    ("13. Breakpoint on comment line snaps forward", tc13_bp_snap_comment_line_forward),
    ("14. Remove one BP while keeping sibling BP active", tc14_keep_one_remove_one_bp_same_func),
    ("15. Remove and re-add BP at identical source line", tc15_remove_and_readd_same_bp),
    ("16. FreeLibrary + second LoadLibrary DLL reload", tc16_freelibrary_and_reload_dll),
    ("17. OutputDebugStringA & OutputDebugStringW capture", tc17_output_debug_string_ansi_and_wide),
    ("18. Unfiltered targetDlls='' loads all PDBs", tc18_unfiltered_empty_target_dlls),
    # Category 3: C++ Type System & DIA Expression Evaluation
    ("19. Signed negative ints (int8/16/32/64)", tc19_signed_negative_integers),
    ("20. Unsigned high-bit ints (uint8/16/64)", tc20_unsigned_highbit_integers),
    ("21. Float and double precision formatting", tc21_float_and_double_precision),
    ("22. Char printable ('A') & NUL ('\\0') formatting", tc22_char_printable_and_null),
    ("23. Null pointer safety (nullptr & null C-string)", tc23_nullptr_safety),
    ("24. Double pointer indirection (int32_t**)", tc24_double_pointer_indirection),
    ("25. C++ reference inspection (FakeViewport&)", tc25_cpp_reference_inspection),
    ("26. Union inspection (D3D12_CLEAR_VALUE style)", tc26_union_d3d12_clear_value),
    ("27. C++ inheritance (base + derived members)", tc27_cpp_inheritance_base_and_derived),
    ("28. 3-level nested struct & struct array access", tc28_three_level_nested_struct_and_array),
    ("29. Inner lexical block scoping (SymTagBlock)", tc29_inner_lexical_block_scoping),
    ("30. Long C-string (>200 chars) truncation safety", tc30_long_cstring_truncation_safety),
    ("31. Out-of-range enum fallback formatting", tc31_enum_unknown_value_fallback),
    ("32. Malformed & OOB evaluate expressions safety", tc32_malformed_and_oob_evaluate_safety),
    ("33. Nested PSO fields & x64 Registers scope", tc33_nested_pso_fields_and_registers_scope),
    # Category 4: Hard Control Flow, Stepping & Unwinding
    ("34. F10 Step Over direct function call", tc34_step_over_direct_call),
    ("35. F10 Step Over COM virtual call", tc35_step_over_com_virtual_call),
    ("36. F11 Step In & Shift+F11 Step Out member func", tc36_step_in_and_out_member_func),
    ("37. F11 Step In across EXE -> DLL COM vtable", tc37_step_in_across_exe_to_dll_com_vtable),
    ("38. Deep .pdata unwind + caller frame locals", tc38_deep_unwind_and_caller_frame_locals),
    ("39. 5-deep recursion unwind + per-frame locals", tc39_recursion_5deep_unwind_and_per_frame_locals),
    ("40. F10 Step Over recursive call (returns to outer)", tc40_step_over_recursive_call),
    ("41. Large 8 KB stack frame (__chkstk) unwind + F10", tc41_large_8kb_stack_frame_chkstk_unwind_and_f10),
    ("42. Leaf function (no .pdata) stack unwinding", tc42_leaf_function_unwind),
    ("43. Multi-call single line (HelperA + HelperB) F10", tc43_multi_call_single_line_f10),
    ("44. Indirect function pointer F11 StepIn + StepOut", tc44_indirect_function_pointer_step_in_and_over),
    ("45. For-loop backward jump F10 iteration stepping", tc45_for_loop_backward_jump_f10),
    ("46. Deep 4-level chain Shift+F11 StepOut x2", tc46_deep_4level_step_out_chain),
    ("47. Caught C++ exception (try/catch) continuation", tc47_step_over_caught_cpp_exception),
    # Category 5: Exceptions, Crashes, Hangs, Concurrency & Page Cache
    ("48. Write Access Violation auto-break + fault addr", tc48_write_access_violation_auto_break),
    ("49. Read Access Violation auto-break + fault addr", tc49_read_access_violation_auto_break),
    ("50. Integer Divide-by-Zero (0xC0000094) auto-break", tc50_integer_divide_by_zero_auto_break),
    ("51. Explicit __debugbreak() + F5 resume past it", tc51_explicit_debugbreak_and_resume),
    ("52. Benign SetThreadName SEH silently suppressed", tc52_benign_seh_silently_suppressed),
    ("53. Infinite loop Break All + F10 mid-hang", tc53_infinite_loop_break_all_and_step),
    ("54. Repeated Pause -> Continue -> Pause x3 cycle", tc54_repeated_pause_continue_pause_cycle),
    ("55. 4-thread stepping isolation (no thread hijack)", tc55_4thread_stepping_isolation),
    ("56. 8-thread high-contention BP + step torture", tc56_8thread_high_contention_torture),
    ("57. Cross-4KB-page struct read (page cache slice)", tc57_cross_4kb_page_struct_read),
    # Category 6: Live WSL2 Wine 9.0 Matrix
    ("58. [Wine 9.0] Launcher + prolog F10 + DLL + perf", tc58_wine_launcher_prolog_f10_dll_and_perf),
    ("59. [Wine 9.0] DllMain + Function breakpoints", tc59_wine_dllmain_and_function_breakpoints),
    ("60. [Wine 9.0] Recursion + F10 over recursive call", tc60_wine_recursion_and_step_over_recursive),
    ("61. [Wine 9.0] FreeLibrary + LoadLibrary DLL reload", tc61_wine_freelibrary_and_reload_dll),
    ("62. [Wine 9.0] Write Access Violation + Div-by-Zero", tc62_wine_write_av_and_div_by_zero),
    ("63. [Wine 9.0] Infinite loop Break All", tc63_wine_infinite_loop_break_all),
    ("64. [Wine 9.0] 8-thread contention BP + step stress", tc64_wine_8thread_contention_stress),
    # Category 7: VSIX Integrity
    ("65. VSIX archive integrity + binary parity check", tc65_vsix_bundle_integrity),
    # Category 8: Flight Recorder & Structured Diagnostics
    ("66. JSONL flight recorder + interleaved agent logs", tc66_jsonl_flight_recorder_and_interleaved_agent_logs),
    ("67. Rotating --log-dir creation & pruning (>10)", tc67_rotating_log_dir_creation_and_pruning),
    ("68. Crash exception diagnostics in JSONL log", tc68_crash_exception_diagnostics_in_log),
    ("69. Launch failure diagnostics in JSONL log", tc69_launch_failure_diagnostics_in_log),
    ("70. analyze_log.py JSONL & Zip triage report", tc70_analyze_log_cli_jsonl_and_zip),
]

tests_extended.bind_helpers(
    alloc_port, start_session, cleanup_session, top_frame, get_locals_map, eval_ok, eval_expect_fail
)

def tc00_cpp20_traits_unit_tests():
    exe = UNIT_TESTS_EXE if os.path.exists(UNIT_TESTS_EXE) else os.path.join(DBG_DIR, "unit_tests.exe")
    assert os.path.exists(exe), f"Missing C++20 unit_tests.exe at {exe}"
    res = subprocess.run([exe], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, f"unit_tests.exe failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}"
    assert "passed" in res.stdout, f"Unexpected unit_tests.exe output:\n{res.stdout}"


CORE_TESTS = [("00. [C++20 Traits] Native in-memory unit tests (13 cases)", tc00_cpp20_traits_unit_tests)] + ALL_TESTS + tests_extended.EXTENDED_TESTS

SMOKE_NUMS = {
    "00.", "01.", "02.", "04.", "07.", "09.", "16.", "25.", "35.", "40.", "48.", "53.",
    "58.", "60.", "65.", "66.", "71.", "73.", "80.", "81.", "83.", "86.",
    "95.", "99.", "113.", "123.", "131.", "134.", "135.", "146.", "153.",
}

SOAK_NUMS = {"56.", "64.", "124.", "134.", "135.", "140.", "146.", "160."}


def select_tests(tier, filter_arg):
    if tier == "unit":
        base = [CORE_TESTS[0]]
    elif tier == "smoke":
        base = [(n, fn) for n, fn in CORE_TESTS if any(n.startswith(p) for p in SMOKE_NUMS)]
    elif tier == "core":
        base = list(CORE_TESTS)
    elif tier == "wine":
        base = [(n, fn) for n, fn in CORE_TESTS if "[wine" in n.lower()]
    elif tier == "prof":
        base = [CORE_TESTS[0]] + [(n, fn) for n, fn in CORE_TESTS if "[prof]" in n.lower()]
    elif tier == "soak":
        base = [(n, fn) for n, fn in CORE_TESTS if any(n.startswith(p) for p in SOAK_NUMS)]
    elif tier == "matrix":
        base = tests_matrix.build_combinatorial_matrix()
    elif tier == "full":
        base = list(CORE_TESTS) + tests_matrix.build_combinatorial_matrix()
    else:
        raise ValueError(f"Unknown tier: {tier}")

    if filter_arg:
        fl = filter_arg.lower()
        base = [(n, fn) for n, fn in base if fl in n.lower()]
    return base


# Cases that fail on VALK_WINE_TARGET=android because of the Winlator platform (Proton ARM64EC + FEX
# x64 emulation), not because of a debugger bug. They still run: a failure is reported as XFAIL (doesn't
# fail the run), a pass as XPASS (the platform improved, or the entry is stale -- remove it).
ANDROID_KNOWN_FAILURES = {
    "58.": "a breakpoint on a function's first instruction corrupts RDX (2nd arg) in the Wine ARM64EC/FEX trap path; stopOnEntry at main() then crashes on argv",
    "59.": "hardware exceptions in emulated code skip the first-chance debug event; int3 in DllMain is caught by the loader's SEH, so LoadLibrary fails",
    "149.": "same as 59: breakpoint inside DllMain is swallowed by the loader's SEH (no first-chance event)",
    "62.": "FEX does not fault on integer divide-by-zero (the access-violation half works, second-chance only)",
    "157.": "FEX raises no debug event for stack overflow / ud2 (the uncaught C++ throw half works)",
    "63.": "DebugBreakProcess while a thread spins in emulated x64 code terminates the target (exit 0, no debug event); pausing a thread that sits in a syscall works",
    "64.": "flaky (~50%): freezing siblings for the step-over-BP deadlocks when a sibling is mid-dispatch of its own int3 (2nd-chance): "
           "NtSuspendThread blocks the agent, or the stepper blocks in ntdll on a lock the frozen sibling holds",
}


# FEX behaviors of *emulated x64 debuggee code*. With VALK_WINE_HARNESS=arm64ec the debuggee DLLs are ARM64EC and
# run natively, so these cases are expected to pass (the remaining ones involve the x64 test_host/launcher/noexp).
EMULATED_DEBUGGEE_ONLY = {"59.", "62.", "63.", "157."}


def known_failure_reason(name):
    if not wine_target.IS_ANDROID:
        return None
    key = name.split()[0]
    if wine_target.WINE_HARNESS == "arm64ec" and key in EMULATED_DEBUGGEE_ONLY:
        return None
    return ANDROID_KNOWN_FAILURES.get(key)


# --tier wine-ec: the wine tier on the phone in every agent/harness combination that matters for ARM64EC
# (wine_target reads its env at import time, so each combination is a child run of this script).
WINE_EC_COMBOS = [("x64", "x64"), ("arm64ec", "x64"), ("arm64ec", "arm64ec")]  # (VALK_ANDROID_AGENT, VALK_WINE_HARNESS)


def run_wine_ec(args):
    # The children's output is relayed line by line; a console/file in cp1252 must not abort the run on a
    # character it can't encode (e.g. U+FFFD from a debuggee line).
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    results = []
    t0 = time.perf_counter()
    for agent, harness in WINE_EC_COMBOS:
        env = dict(os.environ, VALK_WINE_TARGET="android", VALK_ANDROID_AGENT=agent, VALK_WINE_HARNESS=harness,
                   PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
        cmd = [sys.executable, os.path.abspath(__file__), "--tier", "wine", "--jobs", str(args.jobs)]
        if args.fail_fast:
            cmd.append("--fail-fast")
        if args.filter:
            cmd.append(args.filter)
        print(f"\n##### wine-ec: agent={agent} harness={harness} #####", flush=True)
        summary = ""
        with subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              encoding="utf-8", errors="replace") as p:
            for line in p.stdout:
                print(line, end="", flush=True)
                if line.startswith("=== SUMMARY"):
                    summary = line.strip()
            rc = p.wait()
        results.append((agent, harness, rc, summary))
        if rc != 0 and args.fail_fast:
            break
    print(f"\n=== WINE-EC SUMMARY ({time.perf_counter() - t0:.0f}s) ===")
    for agent, harness, rc, summary in results:
        print(f"  agent={agent:8s} harness={harness:8s} {'OK  ' if rc == 0 else 'FAIL'} {summary}")
    if any(rc != 0 for *_, rc, _ in results) or len(results) != len(WINE_EC_COMBOS):
        sys.exit(1)


def _run_one(name, fn):
    is_wine_core = ("[wine 9.0]" in name.lower())
    t0 = time.perf_counter()
    try:
        if is_wine_core:
            with _WINE_SEM:
                fn()
        else:
            fn()
        dt = (time.perf_counter() - t0) * 1000.0
        return name, True, dt, ""
    except Exception as e:
        dt = (time.perf_counter() - t0) * 1000.0
        tb = traceback.format_exc(limit=3)
        return name, False, dt, f"{e}\n{tb}"


def main():
    parser = argparse.ArgumentParser(description="ValkyrieDbg Automated Test Suite (Smoke / Core 160 / Wine / Soak / Full ~2000+ Matrix)")
    parser.add_argument("filter", nargs="?", default="", help="Optional case-insensitive substring filter")
    parser.add_argument("--tier", choices=["unit", "smoke", "core", "wine", "wine-ec", "prof", "soak", "matrix", "full"],
                        default="core",
                        help="Test tier to execute (default: core = 161 handcrafted + unit tests; wine-ec = the wine "
                             "tier on Android for agent/harness x64/x64, arm64ec/x64, arm64ec/arm64ec)")
    parser.add_argument("--jobs", type=int, default=8, help="Parallel worker threads (default: 8)")
    parser.add_argument("--list-counts", action="store_true", help="Print test counts per tier and exit")
    parser.add_argument("--fail-fast", action="store_true", help="Stop submitting/reporting after first failure")
    args = parser.parse_args()

    if args.list_counts:
        for t in ("unit", "smoke", "core", "wine", "prof", "soak", "matrix", "full"):
            print(f"  tier={t:8s}: {len(select_tests(t, args.filter)):5d} cases")
        print(f"  tier={'wine-ec':8s}: {len(WINE_EC_COMBOS) * len(select_tests('wine', args.filter)):5d} cases "
              f"({len(WINE_EC_COMBOS)} x wine, Android)")
        return

    if args.tier == "wine-ec":
        run_wine_ec(args)
        return

    selected = select_tests(args.tier, args.filter)
    jobs = max(1, min(args.jobs, len(selected) or 1))
    print(f"=== ValkyrieDbg Suite: tier={args.tier} | cases={len(selected)} | jobs={jobs} ===", flush=True)

    passed = 0
    failed = []
    xfailed = []
    xpassed = []
    t_all = time.perf_counter()
    print_lock = threading.Lock()
    quiet_matrix = (len(selected) > 200)

    def report(idx, n, ok, dt, err):
        """Print + tally one result. Returns True if it counts as a real failure."""
        nonlocal passed
        reason = known_failure_reason(n)
        progress = f"({idx}/{len(selected)})"
        if ok:
            passed += 1
            if reason is not None:
                xpassed.append(n)
                print(f"[XPASS] {progress} {n} ({dt:.0f} ms) -- listed as a known Android failure; remove it from ANDROID_KNOWN_FAILURES?", flush=True)
            elif not quiet_matrix or idx % 50 == 0 or idx == len(selected):
                print(f"[PASS] {progress} {n} ({dt:.0f} ms)", flush=True)
            return False
        if reason is not None:
            xfailed.append((n, reason))
            print(f"[XFAIL] {progress} {n} ({dt:.0f} ms): known Android platform issue: {reason}", flush=True)
            return False
        print(f"[FAIL] {progress} {n} ({dt:.0f} ms): {err}", flush=True)
        failed.append((n, err.splitlines()[0] if err else ""))
        return True

    try:
        if jobs == 1:
            for idx, (name, fn) in enumerate(selected, 1):
                if report(idx, *_run_one(name, fn)) and args.fail_fast:
                    break
        else:
            done_cnt = 0
            with ThreadPoolExecutor(max_workers=jobs) as ex:
                futs = [ex.submit(_run_one, name, fn) for name, fn in selected]
                for fut in as_completed(futs):
                    done_cnt += 1
                    with print_lock:
                        report(done_cnt, *fut.result())
    finally:
        tests_matrix.shutdown_pools()

    total_s = time.perf_counter() - t_all
    extra = ""
    if xfailed or xpassed:
        extra = f" | {len(xfailed)} known Android failures (XFAIL), {len(xpassed)} XPASS"
    print(f"\n=== SUMMARY ({args.tier}, wine={wine_target.TARGET}): {passed}/{len(selected)} passed{extra} in {total_s:.2f}s ===")
    for n, reason in xfailed:
        print(f"  XFAIL: {n} -> {reason}")
    for n in xpassed:
        print(f"  XPASS: {n}")
    if failed:
        for n, err in failed[:30]:
            print(f"  FAILED: {n} -> {err}")
        if len(failed) > 30:
            print(f"  ... and {len(failed) - 30} more failures")
        sys.exit(1)


if __name__ == "__main__":
    main()
