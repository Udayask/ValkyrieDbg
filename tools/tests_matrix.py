"""
Declarative Combinatorial Matrix Generator for ValkyrieDbg (`--tier full`).

Crosses 6 orthogonal axes while filtering out physically invalid combinations:
  Runtime (2) x BuildMode (2) x Topology (5) x FilterMode (4) x SessionOpt (3) x Workload (14)
-> ~2,000+ valid, concrete, non-duplicate debugger test cases!

Uses warm persistent `dbg_agent.exe` worker pools (both Windows & WSL2 Wine 9.0)
so the entire ~2,000-case matrix runs smoothly in parallel without cold-boot overhead,
while simultaneously stress-testing persistent agent session reuse across thousands of runs.
"""

import json
import os
import shlex
import queue
import socket
import subprocess
import tempfile
import threading
import time

from e2e_test import DapClient, find_line
import tests_extended as ext

_POOL_LOCK = threading.Lock()
_WIN_POOL = queue.Queue()
_WINE_POOL = queue.Queue()
_ALL_AGENTS = []
_POOL_INITIALIZED = False
_WINE_POOL_INITIALIZED = False
_WINE_POOL_ERROR = ""

_LINES = {
    "draw": find_line(ext.FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;"),
    "dllmain_attach": find_line(ext.FAKE_D3D12_CPP, "DisableThreadLibraryCalls(hModule);"),
    "rec_call": find_line(ext.FAKE_D3D12_CPP, "uint32_t childResult = RecursiveDescriptorWalk(depth - 1, acc + depth);"),
    "multi_dll_call": find_line(ext.FAKE_D3D12_CPP, "EDGE_MULTI_DLL_CALL_BP"),
    "dxgi_flip": find_line(ext.FAKE_DXGI_CPP, "DXGI_INTERNAL_FLIP_BP"),
    "after_dxgi": find_line(ext.FAKE_D3D12_CPP, "EDGE_AFTER_DXGI_UNLOAD_BP"),
    "after_dxgi_util": find_line(ext.FAKE_D3D12_CPP, "uint32_t d3dUtil = D3D12SharedUtilCompute(5u);"),
    "adv_inner": find_line(ext.FAKE_D3D12_CPP, "EDGE_ADV_SHADOW_INNER_BP"),
    "avx_bp": find_line(ext.FAKE_D3D12_CPP, "EDGE_AVX_ALLOCA_BP"),
    "qsort_bp": find_line(ext.FAKE_D3D12_CPP, "EDGE_QSORT_CALLBACK_BP"),
    "ud2_bp": find_line(ext.FAKE_D3D12_CPP, "EDGE_UD2_BP"),
    "opt_xmm": find_line(ext.FAKE_OPT_CPP, "OPT_XMM_PARAMS_BP"),
    "opt_inner": find_line(ext.FAKE_OPT_CPP, "OPT_INNER_FRAME_BP"),
}


class _PooledAgent:
    def __init__(self, port, wine):
        self.port = port
        self.wine = wine
        self.proc = None
        self.start()

    def start(self):
        self.stop()
        if self.wine:
            self.proc = subprocess.Popen(
                ["wsl", "--", "bash", "-lc",
                 f"cd {shlex.quote(ext.WINE_REL_LINUX)} && WINEDEBUG=-all wine dbg_agent.exe --port {self.port}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            timeout = 8.0
        else:
            self.proc = subprocess.Popen(
                [ext.AGENT_EXE, "--port", str(self.port)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            timeout = 4.0

        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    time.sleep(0.06)
                    return
            except OSError:
                time.sleep(0.05)
        self.stop()  # don't leak the half-started agent (or its wsl/wine process)
        raise RuntimeError(f"Pooled {'wine' if self.wine else 'win'} agent failed to listen on port {self.port}")

    def ensure_alive(self):
        if self.proc is None or self.proc.poll() is not None:
            self.port = ext._CTX["alloc_port"]()
            self.start()

    def recycle(self):
        self.stop()
        self.port = ext._CTX["alloc_port"]()
        self.start()

    def stop(self):
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=2)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None
        if self.wine:
            try:
                subprocess.run(["wsl", "--", "pkill", "-f", f"dbg_agent.exe --port {self.port}"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
            except Exception:
                pass


def init_pools(alloc_port, win_workers=8, wine_workers=3, need_wine=False):
    """Start each agent pool at most once.

    The Windows and Wine pools are independent: if WSL/Wine is unavailable, the failure is
    remembered in _WINE_POOL_ERROR and every Wine case fails fast with it, while Windows cases
    keep running. (Previously one Wine failure left the pools uninitialized, so *every* case,
    Windows included, re-spawned 8 Windows agents and re-waited on Wine.)
    """
    global _POOL_INITIALIZED, _WINE_POOL_INITIALIZED, _WINE_POOL_ERROR
    with _POOL_LOCK:
        if not _POOL_INITIALIZED:
            for _ in range(win_workers):
                ag = _PooledAgent(alloc_port(), wine=False)
                _ALL_AGENTS.append(ag)
                _WIN_POOL.put(ag)
            _POOL_INITIALIZED = True
        if need_wine and not _WINE_POOL_INITIALIZED:
            _WINE_POOL_INITIALIZED = True
            try:
                for _ in range(wine_workers):
                    ag = _PooledAgent(alloc_port(), wine=True)
                    _ALL_AGENTS.append(ag)
                    _WINE_POOL.put(ag)
            except Exception as e:  # noqa: BLE001
                _WINE_POOL_ERROR = f"Wine agent pool unavailable (is wine installed in WSL?): {e}"
        if need_wine and _WINE_POOL_ERROR:
            raise RuntimeError(_WINE_POOL_ERROR)


def shutdown_pools():
    global _POOL_INITIALIZED, _WINE_POOL_INITIALIZED, _WINE_POOL_ERROR
    with _POOL_LOCK:
        for ag in _ALL_AGENTS:
            ag.stop()
        _ALL_AGENTS.clear()
        while not _WIN_POOL.empty():
            _WIN_POOL.get_nowait()
        while not _WINE_POOL.empty():
            _WINE_POOL.get_nowait()
        _POOL_INITIALIZED = False
        _WINE_POOL_INITIALIZED = False
        _WINE_POOL_ERROR = ""


def _filter_csv(filter_mode):
    if filter_mode == "std":
        return "test_host.exe,fake_d3d12.dll,fake_dxgi.dll,fake_d3d12_opt.dll"
    if filter_mode == "case_padded":
        return " TEST_HOST.EXE , FAKE_D3D12.DLL , FAKE_DXGI.DLL , FAKE_D3D12_OPT.DLL "
    if filter_mode == "dll_only":
        return "fake_d3d12.dll,fake_dxgi.dll,fake_d3d12_opt.dll"
    if filter_mode == "unfiltered":
        return ""
    raise ValueError(filter_mode)


def _run_matrix_case(runtime, build_mode, topology, filter_mode, session_opt, workload):
    is_wine = (runtime == "wine")
    is_opt = (build_mode == "opt")

    # Ensure agent pools are up
    init_pools(ext._CTX["alloc_port"], need_wine=is_wine)
    pool = _WINE_POOL if is_wine else _WIN_POOL
    agent = pool.get()
    log_path = ""
    if session_opt == "flight_rec":
        log_path = os.path.join(tempfile.gettempdir(), f"valkyrie_mat_{os.getpid()}_{threading.get_ident()}_{agent.port}.jsonl")

    dap = None
    attach_proc = None
    try:
        agent.ensure_alive()

        bin_dir = ext.OPT_DIR if is_opt else ext.DBG_DIR
        run_dir = (ext.WINE_OPT_WIN if is_opt else ext.WINE_DBG_WIN) if is_wine else bin_dir
        sep = "\\" if is_wine else os.sep

        # Workload CLI arguments for test_host.exe
        host_args = ["--loops", "1", "--workers", "1"]
        if workload == "dll_reload":
            host_args = ["--reload-dll", "--loops", "1", "--workers", "1"]
        elif workload in ("recursion_f10", "recursion_stepout"):
            host_args = ["--edge", "2"]
        elif workload == "multi_dll_step":
            host_args = ["--edge", "9"]
        elif workload == "adv_cpp_types":
            host_args = ["--edge", "8"]
        elif workload == "avx_qsort_unwind":
            host_args = ["--edge", "10"]
        elif workload == "crash_av":
            host_args = ["--crash"]
        elif workload == "crash_div0":
            host_args = ["--edge", "5"]
        elif workload == "exc_ud2":
            host_args = ["--edge", "13"]
        elif workload == "pause_sleep":
            host_args = ["--edge", "15"]
        elif workload == "opt_o2_xmm":
            host_args = ["--opt"]
        elif workload == "clean_detach":
            host_args = ["--loops", "2", "--workers", "1"]

        if topology == "attach":
            attach_proc = subprocess.Popen(
                [os.path.join(bin_dir, "test_host.exe"), "--loops", "200", "--workers", "2"],
                cwd=bin_dir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            time.sleep(0.2)
            dap = DapClient(ext.ADAPTER_EXE, log_path)
            dap.request("initialize", {"adapterID": "wine-dll-dbg"})
            dap.request("attach", {
                "autoStartAgent": False,
                "host": "127.0.0.1",
                "port": agent.port,
                "processId": attach_proc.pid,
                "targetDlls": _filter_csv(filter_mode),
                "symbolPaths": [bin_dir],
            })
            dap.wait_event("initialized")
        else:
            if topology == "direct":
                program = run_dir + sep + "test_host.exe"
                args = host_args
            elif topology == "launcher":
                program = run_dir + sep + "test_launcher.exe"
                args = host_args
            elif topology == "grandchild3":
                program = run_dir + sep + "test_launcher.exe"
                args = ["--grandchild"] + host_args
            elif topology == "dual":
                program = run_dir + sep + "test_launcher.exe"
                args = ["--dual"] + host_args
            else:
                raise ValueError(topology)

            dap = DapClient(ext.ADAPTER_EXE, log_path)
            dap.request("initialize", {"adapterID": "wine-dll-dbg"})
            dap.request("launch", {
                "autoStartAgent": False,
                "followChildren": True,
                "host": "127.0.0.1",
                "port": agent.port,
                "program": program,
                "args": args,
                "cwd": run_dir,
                "targetDlls": _filter_csv(filter_mode),
                "symbolPaths": [bin_dir],
                "stopOnEntry": (session_opt == "stop_on_entry"),
            })
            dap.wait_event("initialized")

        # Arm workload-specific breakpoints before configurationDone
        if workload in ("dll_bp_step", "dll_reload", "clean_detach"):
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": [{"line": _LINES["draw"]}]})
        elif workload == "func_bp_unwind":
            dap.request("setFunctionBreakpoints", {"breakpoints": [{"name": "FakeD3D12CreateDevice"}]})
        elif workload == "dllmain_attach":
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": [{"line": _LINES["dllmain_attach"]}]})
        elif workload in ("recursion_f10", "recursion_stepout"):
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": [{"line": _LINES["rec_call"]}]})
        elif workload == "multi_dll_step":
            if is_opt:
                dap.request("setBreakpoints", {"source": {"path": ext.FAKE_DXGI_CPP}, "breakpoints": [{"line": _LINES["dxgi_flip"]}]})
                dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": [{"line": _LINES["after_dxgi_util"]}]})
            else:
                dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": [{"line": _LINES["multi_dll_call"]}, {"line": _LINES["after_dxgi"]}]})
        elif workload == "adv_cpp_types":
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": [{"line": _LINES["adv_inner"]}]})
        elif workload == "avx_qsort_unwind":
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": [{"line": _LINES["avx_bp"]}, {"line": _LINES["qsort_bp"]}]})
        elif workload == "opt_o2_xmm":
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_OPT_CPP}, "breakpoints": [{"line": _LINES["opt_xmm"]}, {"line": _LINES["opt_inner"]}]})

        dap.request("configurationDone")

        # Handle stopOnEntry first if requested
        if session_opt == "stop_on_entry":
            ev_ent = dap.wait_event("stopped")
            assert ev_ent["body"]["reason"] == "step", f"Expected stopOnEntry step, got {ev_ent}"
            f_ent = ext._frames(dap, ev_ent["body"]["threadId"])
            assert "main" in f_ent[0]["name"], f"Expected main() at stopOnEntry, got {f_ent[0]}"
            dap.request("continue", {"threadId": ev_ent["body"]["threadId"]})

        # Verify workload assertions
        if workload == "dll_bp_step":
            ev = dap.wait_event("stopped")
            tid = ev["body"]["threadId"]
            assert "DrawInstanced" in ext._frames(dap, tid)[0]["name"]
            # Clear BPs before F10 so in dual-child mode Child 2 doesn't preempt Child 1's step event
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": []})
            dap.request("next", {"threadId": tid})
            assert dap.wait_event("stopped")["body"]["reason"] == "step"
            if topology == "attach":
                dap.request("disconnect", {"terminateDebuggee": False})
                dap.close(); dap = None
            else:
                dap.request("continue", {"threadId": tid})
                dap.wait_event("terminated")

        elif workload == "func_bp_unwind":
            ev = dap.wait_event("stopped")
            tid = ev["body"]["threadId"]
            frames = ext._frames(dap, tid, levels=8)
            assert "FakeD3D12CreateDevice" in frames[0]["name"]
            if filter_mode == "dll_only":
                assert any(("main" in fr["name"] or "test_host.exe" in fr["name"].lower()) for fr in frames), frames
            else:
                assert any("main" in fr["name"] for fr in frames), frames
            dap.request("setFunctionBreakpoints", {"breakpoints": []})
            dap.request("continue", {"threadId": tid})
            dap.wait_event("terminated")

        elif workload == "dllmain_attach":
            ev = dap.wait_event("stopped")
            tid = ev["body"]["threadId"]
            assert "DllMain" in ext._frames(dap, tid)[0]["name"]
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": []})
            dap.request("continue", {"threadId": tid})
            dap.wait_event("terminated")

        elif workload == "dll_reload":
            ev = dap.wait_event("stopped")
            tid = ev["body"]["threadId"]
            assert "DrawInstanced" in ext._frames(dap, tid)[0]["name"]
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": []})
            dap.request("continue", {"threadId": tid})
            dap.wait_event("terminated")

        elif workload == "recursion_f10":
            ev = dap.wait_event("stopped")
            tid = ev["body"]["threadId"]
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": []})
            dap.request("next", {"threadId": tid})
            assert dap.wait_event("stopped")["body"]["reason"] == "step"
            f_after = ext._frames(dap, tid)
            assert "RecursiveDescriptorWalk" in f_after[0]["name"]
            if not is_opt:
                assert ext._eval(dap, f_after[0]["id"], "depth")["result"].startswith("5")
            dap.request("continue", {"threadId": tid})
            dap.wait_event("terminated")

        elif workload == "recursion_stepout":
            ev1 = dap.wait_event("stopped")
            tid = ev1["body"]["threadId"]
            dap.request("continue", {"threadId": tid})
            dap.wait_event("stopped")  # depth == 4
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": []})
            dap.request("stepOut", {"threadId": tid})
            assert dap.wait_event("stopped")["body"]["reason"] == "step"
            f_out = ext._frames(dap, tid)
            assert "RecursiveDescriptorWalk" in f_out[0]["name"]
            if not is_opt:
                assert ext._eval(dap, f_out[0]["id"], "depth")["result"].startswith("5")
            dap.request("continue", {"threadId": tid})
            dap.wait_event("terminated")

        elif workload == "multi_dll_step":
            if is_opt:
                ev1 = dap.wait_event("stopped")
                tid = ev1["body"]["threadId"]
                frames = ext._frames(dap, tid, levels=8)
                assert any(("DxgiInternalFlip" in fr["name"] or "FakeDxgiPresent" in fr["name"]) for fr in frames), frames
                assert any("RunTypeAndFlowEdgeCases" in fr["name"] for fr in frames), frames
                dap.request("setBreakpoints", {"source": {"path": ext.FAKE_DXGI_CPP}, "breakpoints": []})
                dap.request("continue", {"threadId": tid})
                ev2 = dap.wait_event("stopped")
                assert "RunTypeAndFlowEdgeCases" in ext._frames(dap, ev2["body"]["threadId"])[0]["name"]
                dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": []})
                dap.request("continue", {"threadId": ev2["body"]["threadId"]})
                dap.wait_event("terminated")
            else:
                ev1 = dap.wait_event("stopped")
                tid = ev1["body"]["threadId"]
                dap.request("stepIn", {"threadId": tid})
                dap.wait_event("stopped")
                assert "FakeDxgiPresent" in ext._frames(dap, tid)[0]["name"]
                dap.request("stepOut", {"threadId": tid})
                dap.wait_event("stopped")
                dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": []})
                dap.request("continue", {"threadId": tid})
                dap.wait_event("terminated")

        elif workload == "adv_cpp_types":
            ev = dap.wait_event("stopped")
            tid = ev["body"]["threadId"]
            fid = ext._frames(dap, tid)[0]["id"]
            assert ext._eval(dap, fid, "hdr.width")["result"].startswith("4096")
            assert 'L"D3D12_SwapChain_BackBuffer_0"' in ext._eval(dap, fid, "wideName")["result"]
            assert ext._eval(dap, fid, "shadowVar")["result"] == "999"
            assert ext._eval(dap, fid, "pRecords[2].vertexCount")["result"].startswith("36")
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": []})
            dap.request("continue", {"threadId": tid})
            dap.wait_event("terminated")

        elif workload == "avx_qsort_unwind":
            ev1 = dap.wait_event("stopped")
            tid = ev1["body"]["threadId"]
            assert "AvxAlignedAllocaFunc" in ext._frames(dap, tid)[0]["name"]
            dap.request("continue", {"threadId": tid})
            ev2 = dap.wait_event("stopped")
            frames = ext._frames(dap, ev2["body"]["threadId"], levels=12)
            assert any("CompareDescriptorIds" in fr["name"] for fr in frames)
            assert any("RunTypeAndFlowEdgeCases" in fr["name"] for fr in frames)
            dap.request("setBreakpoints", {"source": {"path": ext.FAKE_D3D12_CPP}, "breakpoints": []})
            dap.request("continue", {"threadId": ev2["body"]["threadId"]})
            dap.wait_event("terminated")

        elif workload == "crash_av":
            ev = dap.wait_event("stopped")
            assert ev["body"]["reason"] == "exception" and ev["body"]["description"] == "Access Violation"
            dap.request("terminate")

        elif workload == "crash_div0":
            ev = dap.wait_event("stopped")
            assert ev["body"]["reason"] == "exception" and "c0000094" in ev["body"]["text"].lower()
            dap.request("terminate")

        elif workload == "exc_ud2":
            ev = dap.wait_event("stopped")
            assert ev["body"]["reason"] == "exception"
            assert "c000001d" in ev["body"]["text"].lower() or "illegal" in ev["body"]["description"].lower()
            dap.request("terminate")

        elif workload == "pause_sleep":
            time.sleep(0.45 if is_wine else 0.35)
            dap.request("pause", {"threadId": 0})
            ev = dap.wait_event("stopped")
            assert ev["body"]["reason"] == "pause"
            frames = ext._frames(dap, ev["body"]["threadId"], levels=10)
            assert any("RunTypeAndFlowEdgeCases" in fr["name"] for fr in frames)
            dap.request("terminate")

        elif workload == "clean_detach":
            ev = dap.wait_event("stopped")
            assert ev["body"]["reason"] == "breakpoint"
            dap.request("disconnect", {"terminateDebuggee": False})
            dap.close()
            dap = None

        elif workload == "opt_o2_xmm":
            ev1 = dap.wait_event("stopped")
            tid = ev1["body"]["threadId"]
            assert "OptComputeFloat" in ext._frames(dap, tid)[0]["name"]
            if topology == "dual":
                dap.request("setBreakpoints", {"source": {"path": ext.FAKE_OPT_CPP}, "breakpoints": []})
                dap.request("continue", {"threadId": tid})
                dap.wait_event("terminated")
            else:
                dap.request("continue", {"threadId": tid})
                ev2 = dap.wait_event("stopped")
                frames = ext._frames(dap, ev2["body"]["threadId"], levels=10)
                assert any("OptMidFrame" in fr["name"] for fr in frames)
                dap.request("setBreakpoints", {"source": {"path": ext.FAKE_OPT_CPP}, "breakpoints": []})
                dap.request("continue", {"threadId": ev2["body"]["threadId"]})
                dap.wait_event("terminated")

        # Validate flight recorder JSONL if enabled
        if dap is not None:
            dap.request("disconnect", {"terminateDebuggee": True})
            dap.close()
            dap = None

        if log_path:
            assert os.path.isfile(log_path)
            with open(log_path, "r", encoding="utf-8") as f:
                recs = [json.loads(ln) for ln in f if ln.strip()]
            assert any(r["comp"] == "session" for r in recs) and any(r["comp"] == "agent" for r in recs)

    except Exception:
        # Recycle agent on failure so a bad test never poisons the next matrix case
        try:
            if dap is not None:
                dap.close()
        except Exception:
            pass
        agent.recycle()
        raise
    finally:
        if dap is not None:
            try:
                dap.send("disconnect", {"terminateDebuggee": True})
            except Exception:
                pass
            dap.close()
        if attach_proc is not None:
            try:
                attach_proc.wait(timeout=5)
            except Exception:
                attach_proc.kill()
        if log_path and os.path.exists(log_path):
            try:
                os.remove(log_path)
            except OSError:
                pass
        pool.put(agent)


def build_combinatorial_matrix():
    """Generate all valid cross-axis combinations (~2,000+ runnable test cases)."""
    cases = []
    runtimes = ["win", "wine"]
    build_modes = ["dbg", "opt"]
    topologies = ["direct", "launcher", "grandchild3", "dual"]
    filter_modes = ["std", "case_padded", "dll_only", "unfiltered"]
    session_opts = ["normal", "stop_on_entry", "flight_rec"]

    dbg_workloads = [
        "dll_bp_step", "func_bp_unwind", "dllmain_attach", "dll_reload",
        "recursion_f10", "recursion_stepout", "multi_dll_step", "adv_cpp_types",
        "avx_qsort_unwind", "crash_av", "crash_div0", "exc_ud2",
        "pause_sleep", "clean_detach",
    ]
    opt_workloads = [
        "dll_bp_step", "func_bp_unwind", "dllmain_attach", "dll_reload",
        "recursion_f10", "recursion_stepout", "multi_dll_step", "opt_o2_xmm",
        "avx_qsort_unwind", "crash_av", "crash_div0", "exc_ud2",
        "pause_sleep", "clean_detach",
    ]

    idx = 1
    for rt in runtimes:
        for bm in build_modes:
            workloads = opt_workloads if bm == "opt" else dbg_workloads
            for topo in topologies:
                for filt in filter_modes:
                    for opt in session_opts:
                        # Physically invalid: stopOnEntry at main() requires test_host.exe in targetDlls!
                        if opt == "stop_on_entry" and filt == "dll_only":
                            continue
                        # Dual children: stopOnEntry on 2 simultaneous EXEs is ambiguous; skip crash/pause/detach races
                        if topo == "dual" and opt == "stop_on_entry":
                            continue
                        for wl in workloads:
                            if topo == "dual" and wl not in ("dll_bp_step", "func_bp_unwind", "dllmain_attach", "dll_reload", "adv_cpp_types", "opt_o2_xmm"):
                                continue
                            # In RelWithDebInfo (/O2), unoptimized helper inlining can merge simple recursion/alloca lines
                            if bm == "opt" and wl in ("recursion_f10", "recursion_stepout", "avx_qsort_unwind"):
                                continue
                            # Wine unfiltered mode loads ~40 Wine system DLLs; keep fast workloads to avoid 40-DLL overhead on slow ops
                            if rt == "wine" and filt == "unfiltered" and wl in ("pause_sleep", "dll_reload"):
                                continue

                            name = f"M{idx:04d}. [{rt}|{bm}|{topo}|{filt}|{opt}] {wl}"
                            fn = (lambda r=rt, b=bm, t=topo, fl=filt, o=opt, w=wl:
                                  _run_matrix_case(r, b, t, fl, o, w))
                            cases.append((name, fn))
                            idx += 1

    # Add valid Attach-by-PID combinatorial cases (Windows Debug & RelWithDebInfo)
    for bm in build_modes:
        for filt in filter_modes:
            for opt in ("normal", "flight_rec"):
                for wl in ("dll_bp_step", "clean_detach"):
                    name = f"M{idx:04d}. [win|{bm}|attach|{filt}|{opt}] {wl}"
                    fn = (lambda b=bm, fl=filt, o=opt, w=wl:
                          _run_matrix_case("win", b, "attach", fl, o, w))
                    cases.append((name, fn))
                    idx += 1

    return cases
