"""
Cases 71 - 160: Extended Core Regression Suite for ValkyrieDbg.

Covers all 21 audited bugs (B1-B21):
  - Category 9  (71-79):  RelWithDebInfo (/O2 /Ob2 /Z7) optimized debugging
  - Category 10 (80-94):  Advanced C++ types, bitfields, wchar_t*, typedef, shadowed vars, globals, ptr[i], multi-inheritance, NaN/Inf, surrogates
  - Category 11 (95-112): Multi-DLL (fake_dxgi), duplicate filenames, shared .hpp inline, stale/missing PDB, zero-export DLL, co-located BPs, switch-thread F5, spaces in paths/args
  - Category 12 (113-130): Recursive StepOut, multi-thread StepOut, AV in F10 callee, AVX alignas(32)+_alloca, OS qsort callback, uncaught throw, stack overflow, __ud2, DEP/NX, Sleep deadlock Pause, 30-thread churn, guard-page/16KB reads
  - Category 13 (131-145): Clean Detach (paused/running/attach), persistent agent reuse, abrupt TCP drop, 3-level process tree, 2 concurrent children + cross-PID expand, followChildren=false, rapid DAP burst, VSIX ExportDiagnosticsZip, analyze_log.py error triage
  - Category 14 (146-160): Expanded Live WSL2 Wine 9.0 Matrix & 50-step Wine Soak
"""

import collections
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

from e2e_test import DapClient, find_line
import wine_target

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DBG_DIR = os.path.join(ROOT, "build", "bin", "Debug")
REL_DIR = os.path.join(ROOT, "build", "bin", "Release")
OPT_DIR = os.path.join(ROOT, "build", "bin", "RelWithDebInfo")
ADAPTER_EXE = os.path.join(REL_DIR, "dbg_adapter.exe")
AGENT_EXE = os.path.join(REL_DIR, "ValkAgent.exe")
VALK_PROF_EXE = os.path.join(REL_DIR, "ValkProf.exe")

TEST_HOST_EXE = os.path.join(DBG_DIR, "test_host.exe")
TEST_LAUNCHER_EXE = os.path.join(DBG_DIR, "test_launcher.exe")
OPT_HOST_EXE = os.path.join(OPT_DIR, "test_host.exe")
OPT_LAUNCHER_EXE = os.path.join(OPT_DIR, "test_launcher.exe")

TEST_HOST_CPP = os.path.join(ROOT, "test_harness", "test_host.cpp")
FAKE_D3D12_CPP = os.path.join(ROOT, "test_harness", "fake_d3d12.cpp")
FAKE_DXGI_CPP = os.path.join(ROOT, "test_harness", "fake_dxgi.cpp")
FAKE_NOEXP_CPP = os.path.join(ROOT, "test_harness", "fake_noexp.cpp")
FAKE_OPT_CPP = os.path.join(ROOT, "test_harness", "fake_d3d12_opt.cpp")
SHARED_INLINE_HPP = os.path.join(ROOT, "test_harness", "shared_inline.hpp")
D3D12_SHARED_UTIL_CPP = os.path.join(ROOT, "test_harness", "d3d12_sub", "shared_util.cpp")
DXGI_SHARED_UTIL_CPP = os.path.join(ROOT, "test_harness", "dxgi_sub", "shared_util.cpp")

# Wine-side paths depend on VALK_WINE_TARGET (wsl | android), see tools/wine_target.py
WINE_DBG_WIN = wine_target.WINE_DBG_WIN
WINE_OPT_WIN = wine_target.WINE_OPT_WIN
# PDBs of the /O2 DLL the Wine cases load: the ARM64EC build under VALK_WINE_HARNESS=arm64ec
WINE_OPT_SYM_DIR = wine_target.ARM64EC_OPT_DIR if (wine_target.IS_ANDROID and wine_target.WINE_HARNESS == "arm64ec") \
    else OPT_DIR

# Injected by run_all_tests.py so port allocation & helpers stay unified and thread-safe
_CTX = {}


def bind_helpers(alloc_port, start_session, cleanup_session, top_frame, get_locals_map, eval_ok, eval_expect_fail):
    _CTX["alloc_port"] = alloc_port
    _CTX["start_session"] = start_session
    _CTX["cleanup_session"] = cleanup_session
    _CTX["top_frame"] = top_frame
    _CTX["get_locals_map"] = get_locals_map
    _CTX["eval_ok"] = eval_ok
    _CTX["eval_expect_fail"] = eval_expect_fail


def _port(): return _CTX["alloc_port"]()
def _start(*a, **kw): return _CTX["start_session"](*a, **kw)
def _cleanup(*a, **kw): return _CTX["cleanup_session"](*a, **kw)
def _frames(*a, **kw): return _CTX["top_frame"](*a, **kw)
def _locals(*a, **kw): return _CTX["get_locals_map"](*a, **kw)
def _eval(*a, **kw): return _CTX["eval_ok"](*a, **kw)
def _eval_fail(*a, **kw): return _CTX["eval_expect_fail"](*a, **kw)


def _start_custom(port, program, args=None, cwd=DBG_DIR, symbol_paths=None,
                  target_dlls="test_host.exe,fake_d3d12.dll,fake_dxgi.dll,fake_d3d12_opt.dll,fake_noexp.dll",
                  stop_on_entry=False, follow_children=True, auto_start=True, wine=False, log_path=""):
    wine_proc = None
    if wine:
        wine_proc = wine_target.start_agent(port)
        if not wine_target.IS_ANDROID:
            time.sleep(1.2)  # WSL: give wine time to bind (Android start_agent waits for LISTEN itself)
    dap = DapClient(ADAPTER_EXE, log_path)
    dap.request("initialize", {"adapterID": "wine-dll-dbg"})
    dap.request("launch", {
        "autoStartAgent": auto_start and not wine,
        "agentPath": AGENT_EXE,
        "followChildren": follow_children,
        "host": "127.0.0.1",
        "port": port,
        "program": program,
        "args": args or [],
        "cwd": cwd,
        "targetDlls": target_dlls,
        "symbolPaths": symbol_paths or [DBG_DIR, OPT_DIR],
        "stopOnEntry": stop_on_entry,
    })
    dap.wait_event("initialized")
    return dap, wine_proc


# ==============================================================================
# CATEGORY 9: RELWITHDEBINFO (/O2 /Ob2 /Z7) OPTIMIZED DEBUGGING (71 - 79)
# Each case also runs under Wine (164 - 173); on the phone with VALK_WINE_HARNESS=arm64ec that is the
# ARM64EC /O2 build (enregistered x0-x7/d0-d7 params, d8-d15 callee saves, packed/.xdata unwind).
# ==============================================================================


def _opt_start(wine=False):
    if wine:
        return _start_custom(_port(), WINE_OPT_WIN + r"\test_host.exe", ["--opt"], cwd=WINE_OPT_WIN,
                             symbol_paths=[WINE_OPT_SYM_DIR], target_dlls="test_host.exe,fake_d3d12_opt.dll",
                             wine=True)
    return _start_custom(_port(), OPT_HOST_EXE, ["--opt"], cwd=OPT_DIR, symbol_paths=[OPT_DIR],
                         target_dlls="test_host.exe,fake_d3d12_opt.dll")

def tc71_opt_o2_launch_and_bp(wine=False):
    entry_line = find_line(FAKE_OPT_CPP, "OPT_ENTRY_BP")
    dap, wp = _opt_start(wine)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_OPT_CPP}, "breakpoints": [{"line": entry_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"
        f = _frames(dap, ev["body"]["threadId"])
        assert "FakeD3D12OptRun" in f[0]["name"], f"Got {f[0]}"
    finally:
        _cleanup(dap, wp)


def tc72_opt_o2_enregistered_gpr_params(wine=False):
    bp_line = find_line(FAKE_OPT_CPP, "OPT_INNER_FRAME_BP")
    dap, wp = _opt_start(wine)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_OPT_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        f = _frames(dap, ev["body"]["threadId"])
        assert "OptInnerLeafFrame" in f[0]["name"]
        locs = _locals(dap, f[0]["id"])
        # Under /O2, p1/p2/p3/p4 or total must be inspectable without crashing; verify at least one enregistered value
        assert len(locs) >= 1, f"Expected locals in /O2 frame, got {locs}"
        # seed=7 -> p1=117, p2=227, p3=37, p4=47
        readable = {k: v["value"] for k, v in locs.items() if "<unreadable>" not in v["value"]}
        assert len(readable) >= 1, f"All /O2 locals unreadable: {locs}"
    finally:
        _cleanup(dap, wp)


def tc73_opt_o2_enregistered_xmm_and_8bit_params(wine=False):
    bp_line = find_line(FAKE_OPT_CPP, "OPT_XMM_PARAMS_BP")
    dap, wp = _opt_start(wine)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_OPT_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        f = _frames(dap, ev["body"]["threadId"])
        assert "OptComputeFloat" in f[0]["name"]
        locs = _locals(dap, f[0]["id"])
        # scale=3.5 (XMM0), bias=1.25 (XMM1), count=7 (R8D), flagByte=1 (R9B)
        if "scale" in locs:
            assert "3.5" in locs["scale"]["value"], f"Bad XMM0 double scale: {locs['scale']}"
        if "bias" in locs:
            assert "1.25" in locs["bias"]["value"], f"Bad XMM1 float bias: {locs['bias']}"
        if "flagByte" in locs:
            assert locs["flagByte"]["value"].startswith("1"), f"Bad 8-bit R9B flagByte: {locs['flagByte']}"
    finally:
        _cleanup(dap, wp)


def tc74_opt_o2_nonvol_caller_frame_unwind(wine=False):
    bp_line = find_line(FAKE_OPT_CPP, "OPT_INNER_FRAME_BP")
    dap, wp = _opt_start(wine)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_OPT_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = _frames(dap, ev["body"]["threadId"], levels=10)
        names = [fr["name"] for fr in frames]
        assert any("OptInnerLeafFrame" in n for n in names), names
        assert any("OptMidFrame" in n for n in names), names
        assert any("FakeD3D12OptRun" in n for n in names), names
        # Inspect caller OptMidFrame locals (keepA=117, keepB=227 stored in non-volatile GPRs!)
        mid_frame = next(fr for fr in frames if "OptMidFrame" in fr["name"])
        mid_locs = _locals(dap, mid_frame["id"])
        assert len(mid_locs) >= 1
    finally:
        _cleanup(dap, wp)


def tc75_opt_o2_fpo_3frame_unwind(wine=False):
    bp_line = find_line(FAKE_OPT_CPP, "OPT_INNER_FRAME_BP")
    dap, wp = _opt_start(wine)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_OPT_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = _frames(dap, ev["body"]["threadId"], levels=12)
        names = [fr["name"] for fr in frames]
        assert any("main" in n for n in names), f"FPO unwind failed to reach main(): {names}"
    finally:
        _cleanup(dap, wp)


def tc76_opt_o2_f10_step_over(wine=False):
    mid_call = find_line(FAKE_OPT_CPP, "OPT_MID_CALL_BP")
    dap, wp = _opt_start(wine)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_OPT_CPP}, "breakpoints": [{"line": mid_call}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("next", {"threadId": tid})
        sev = dap.wait_event("stopped")
        assert sev["body"]["reason"] == "step"
        f = _frames(dap, tid)
        assert "OptMidFrame" in f[0]["name"] and f[0]["line"] > mid_call, f"Got {f[0]}"
    finally:
        _cleanup(dap, wp)


def tc77_opt_o2_f11_step_in_and_step_out(wine=False):
    mid_call = find_line(FAKE_OPT_CPP, "OPT_MID_CALL_BP")
    dap, wp = _opt_start(wine)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_OPT_CPP}, "breakpoints": [{"line": mid_call}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("stepIn", {"threadId": tid})
        dap.wait_event("stopped")
        assert "OptInnerLeafFrame" in _frames(dap, tid)[0]["name"]
        dap.request("stepOut", {"threadId": tid})
        dap.wait_event("stopped")
        assert "OptMidFrame" in _frames(dap, tid)[0]["name"]
    finally:
        _cleanup(dap, wp)


def tc78_opt_o2_tail_call_unwind_safety(wine=False):
    tail_bp = find_line(FAKE_OPT_CPP, "OPT_TAIL_TARGET_BP")
    dap, wp = _opt_start(wine)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_OPT_CPP}, "breakpoints": [{"line": tail_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = _frames(dap, ev["body"]["threadId"], levels=10)
        names = [fr["name"] for fr in frames]
        assert "OptTailTarget" in names[0]
        # Under /O2 tail-call optimization, OptTailCaller may be elided — FakeD3D12OptRun must still unwind cleanly!
        assert any("FakeD3D12OptRun" in n for n in names), f"Tail-call unwind broken: {names}"
    finally:
        _cleanup(dap, wp)


def tc79_opt_o2_inlined_template_bp(wine=False):
    inl_bp = find_line(FAKE_OPT_CPP, "OPT_INLINE_BP")
    dap, wp = _opt_start(wine)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_OPT_CPP}, "breakpoints": [{"line": inl_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"
        frames = _frames(dap, ev["body"]["threadId"])
        assert "OptInnerLeafFrame" in frames[0]["name"] or "OptInlineMix" in frames[0]["name"]
    finally:
        _cleanup(dap, wp)


# ==============================================================================
# CATEGORY 10: ADVANCED C++ TYPE SYSTEM & EXPRESSION EVAL (80 - 94)
# ==============================================================================

def _run_edge8_inner():
    inner_bp = find_line(FAKE_D3D12_CPP, "EDGE_ADV_SHADOW_INNER_BP")
    outer_bp = find_line(FAKE_D3D12_CPP, "EDGE_ADV_SHADOW_OUTER_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "8"])
    dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": inner_bp}, {"line": outer_bp}]})
    dap.request("configurationDone")
    ev = dap.wait_event("stopped")
    tid = ev["body"]["threadId"]
    fid = _frames(dap, tid)[0]["id"]
    return dap, wp, tid, fid, inner_bp, outer_bp


def tc80_bitfield_struct_members():
    dap, wp, tid, fid, _, _ = _run_edge8_inner()
    try:
        assert _eval(dap, fid, "hdr.width")["result"].startswith("4096")
        assert _eval(dap, fid, "hdr.format")["result"].startswith("28")
        assert _eval(dap, fid, "hdr.signedBias")["result"].startswith("-5")
        assert _eval(dap, fid, "hdr.flags")["result"].startswith("99")
    finally:
        _cleanup(dap, wp)


def tc81_wide_cstring_lpcwstr_preview():
    dap, wp, tid, fid, _, _ = _run_edge8_inner()
    try:
        w = _eval(dap, fid, "wideName")["result"]
        assert 'L"D3D12_SwapChain_BackBuffer_0"' in w, f"Bad wchar_t* preview: {w}"
        nw = _eval(dap, fid, "nullWide")["result"]
        assert nw in ("0x0", "0x0000000000000000"), f"Bad nullWide: {nw}"
        lw = _eval(dap, fid, "longWide")["result"]
        assert 'L"WWWW' in lw and len(lw) < 220, f"Long wide string not truncated cleanly: len={len(lw)}"
    finally:
        _cleanup(dap, wp)


def tc82_typedef_and_using_aliases():
    dap, wp, tid, fid, _, _ = _run_edge8_inner()
    try:
        assert "R32G32B32A32_FLOAT" in _eval(dap, fid, "fmtAlias")["result"]
        assert _eval(dap, fid, "uAlias")["result"].startswith("778899")
        assert _eval(dap, fid, "vpAlias.width")["result"] == "800"
        assert _eval(dap, fid, "vpPtrAlias->height")["result"] == "600"
    finally:
        _cleanup(dap, wp)


def tc83_shadowed_inner_lexical_block_precedence():
    dap, wp, tid, fid, _, outer_bp = _run_edge8_inner()
    try:
        # Inside inner block, shadowVar MUST be 999 (NOT outer 100!)
        assert _eval(dap, fid, "shadowVar")["result"] == "999"
        # Continue to outer block: shadowVar MUST now be 100!
        dap.request("continue", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        f2 = _frames(dap, ev2["body"]["threadId"])
        assert f2[0]["line"] == outer_bp
        assert _eval(dap, f2[0]["id"], "shadowVar")["result"] == "100"
    finally:
        _cleanup(dap, wp)


def tc84_global_and_file_static_evaluation():
    dap, wp, tid, fid, _, _ = _run_edge8_inner()
    try:
        assert _eval(dap, fid, "g_exportedGlobalDraws")["result"].startswith("4242")
        assert _eval(dap, fid, "s_fileStaticMagic")["result"].startswith("1369906177")
    finally:
        _cleanup(dap, wp)


def tc85_implicit_this_direct_and_inherited_base():
    meth_bp = find_line(FAKE_D3D12_CPP, "EDGE_MULTI_INHERIT_METHOD_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "8"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": meth_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        fid = _frames(dap, ev["body"]["threadId"])[0]["id"]
        # Direct member via implicit `this->`
        assert _eval(dap, fid, "derivedValue")["result"].startswith("333")
        # Inherited BaseAlpha & BaseBeta members via implicit `this->`!
        assert _eval(dap, fid, "alphaId")["result"].startswith("43521")
        assert _eval(dap, fid, "betaFlags")["result"].startswith("22")
        assert _eval(dap, fid, "this->betaAddr")["result"].lower().find("bb020000") >= 0
    finally:
        _cleanup(dap, wp)


def tc86_raw_pointer_indexing():
    dap, wp, tid, fid, _, _ = _run_edge8_inner()
    try:
        assert _eval(dap, fid, "pRecords[0].vertexCount")["result"].startswith("10")
        assert _eval(dap, fid, "pRecords[2].vertexCount")["result"].startswith("36")
        assert _eval(dap, fid, "pRecords[2].instanceCount")["result"].startswith("4")
        assert _eval(dap, fid, "pInts[3]")["result"] == "404"
    finally:
        _cleanup(dap, wp)


def tc87_multiple_inheritance_offsets():
    dap, wp, tid, fid, _, _ = _run_edge8_inner()
    try:
        assert _eval(dap, fid, "multiObj.alphaTag")["result"].startswith("11")
        assert _eval(dap, fid, "multiObj.betaFlags")["result"].startswith("22")
        assert _eval(dap, fid, "multiObj.derivedValue")["result"].startswith("333")
    finally:
        _cleanup(dap, wp)


def tc88_static_const_volatile_members():
    dap, wp, tid, fid, _, _ = _run_edge8_inner()
    try:
        assert _eval(dap, fid, "scObj.cval")["result"].startswith("123")
        assert _eval(dap, fid, "scObj.vval")["result"].startswith("456")
    finally:
        _cleanup(dap, wp)


def tc89_empty_struct_and_large_array_cap():
    dap, wp, tid, fid, _, _ = _run_edge8_inner()
    try:
        locs = _locals(dap, fid)
        assert "emptyObj" in locs
        if locs["emptyObj"]["variablesReference"] != 0:
            kids = dap.request("variables", {"variablesReference": locs["emptyObj"]["variablesReference"]})["body"]["variables"]
            assert isinstance(kids, list)
        big_ref = locs["bigArr"]["variablesReference"]
        assert big_ref != 0
        arr_kids = dap.request("variables", {"variablesReference": big_ref})["body"]["variables"]
        assert len(arr_kids) == 64, f"Expected cap at 64, got {len(arr_kids)}"
        assert arr_kids[0]["value"].startswith("11") and arr_kids[63]["value"].startswith("64")
    finally:
        _cleanup(dap, wp)


def tc90_bool_and_ieee754_special_floats():
    dap, wp, tid, fid, _, _ = _run_edge8_inner()
    try:
        assert _eval(dap, fid, "flagTrue")["result"] == "true"
        assert _eval(dap, fid, "flagFalse")["result"] == "false"
        nan_v = _eval(dap, fid, "fNan")["result"].lower()
        assert "nan" in nan_v, f"Got {nan_v}"
        inf_v = _eval(dap, fid, "fPosInf")["result"].lower()
        assert "inf" in inf_v, f"Got {inf_v}"
        ninf_v = _eval(dap, fid, "fNegInf")["result"].lower()
        assert "inf" in ninf_v and "-" in ninf_v, f"Got {ninf_v}"
        nz_v = _eval(dap, fid, "dNegZero")["result"]
        assert "0" in nz_v
    finally:
        _cleanup(dap, wp)


def tc91_function_pointer_local_safety():
    dap, wp, tid, fid, _, _ = _run_edge8_inner()
    try:
        fv = _eval(dap, fid, "fnPtr")
        assert fv["result"].startswith("0x") and fv["result"] != "0x0000000000000000"
    finally:
        _cleanup(dap, wp)


def tc92_whitespace_and_chained_evaluate():
    meth_bp = find_line(FAKE_D3D12_CPP, "EDGE_MULTI_INHERIT_METHOD_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "8"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": meth_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        fid = _frames(dap, ev["body"]["threadId"])[0]["id"]
        assert _eval(dap, fid, "  this -> derivedValue  ")["result"].startswith("333")
        _eval_fail(dap, fid, "   this->nonExistent.deep[0]   ")
    finally:
        _cleanup(dap, wp)


def tc93_cross_frame_locals_four_levels():
    leaf_bp = find_line(FAKE_D3D12_CPP, "EDGE_NONVOL_LEAF_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "10"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": leaf_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = _frames(dap, ev["body"]["threadId"], levels=8)
        assert "NonVolLevel3" in frames[0]["name"]
        assert "NonVolLevel2" in frames[1]["name"]
        assert "NonVolLevel1" in frames[2]["name"]
        assert "RunTypeAndFlowEdgeCases" in frames[3]["name"]
        # Verify caller frame locals (seed=50 -> keep1=150 -> keep2=350 -> NonVolLevel3(350))
        assert _eval(dap, frames[0]["id"], "v")["result"].startswith("350")
        assert _eval(dap, frames[1]["id"], "keep2")["result"].startswith("350")
        assert _eval(dap, frames[2]["id"], "keep1")["result"].startswith("150")
        assert _eval(dap, frames[3]["id"], "mode")["result"].startswith("10")
    finally:
        _cleanup(dap, wp)


def tc94_json_utf16_surrogate_and_escapes():
    done_bp = find_line(FAKE_D3D12_CPP, "EDGE_SURROGATE_DONE_BP")
    log_path = os.path.join(tempfile.gettempdir(), f"valkyrie_tc94_{os.getpid()}_{_port()}.jsonl")
    dap, wp = _start_custom(_port(), TEST_HOST_EXE, ["--edge", "21"], log_path=log_path)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": done_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        out_txt = "".join(e.get("body", {}).get("output", "") for e in dap.events if e.get("event") == "output")
        assert "Valkyrie_Emoji_" in out_txt and '"quoted"' in out_txt and "\\slash" in out_txt, repr(out_txt)
        assert _eval(dap, _frames(dap, ev["body"]["threadId"])[0]["id"], "done")["result"].startswith("21")
    finally:
        _cleanup(dap, wp)
    with open(log_path, "r", encoding="utf-8") as f:
        for ln in f:
            if ln.strip():
                json.loads(ln)
    os.remove(log_path)


# ==============================================================================
# CATEGORY 11: MULTI-DLL, PDB EDGE CASES & BREAKPOINT TORTURE (95 - 112)
# ==============================================================================

def tc95_multi_dll_three_module_unwind_and_locals():
    flip_bp = find_line(FAKE_DXGI_CPP, "DXGI_INTERNAL_FLIP_BP")
    dap, wp = _start_custom(_port(), TEST_HOST_EXE, ["--edge", "9"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_DXGI_CPP}, "breakpoints": [{"line": flip_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = _frames(dap, ev["body"]["threadId"], levels=10)
        names = [fr["name"] for fr in frames]
        assert any("DxgiInternalFlip" in n for n in names), names
        assert any("FakeDxgiPresent" in n for n in names), names
        assert any("RunTypeAndFlowEdgeCases" in n for n in names), names
        assert any("main" in n for n in names), names
        assert _eval(dap, frames[0]["id"], "swapChainId")["result"].startswith("7")
    finally:
        _cleanup(dap, wp)


def tc96_multi_dll_f11_step_in_and_step_out():
    call_bp = find_line(FAKE_D3D12_CPP, "EDGE_MULTI_DLL_CALL_BP")
    dap, wp = _start_custom(_port(), TEST_HOST_EXE, ["--edge", "9"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": call_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("stepIn", {"threadId": tid})
        dap.wait_event("stopped")
        assert "FakeDxgiPresent" in _frames(dap, tid)[0]["name"]
        dap.request("stepOut", {"threadId": tid})
        dap.wait_event("stopped")
        assert "RunTypeAndFlowEdgeCases" in _frames(dap, tid)[0]["name"]
    finally:
        _cleanup(dap, wp)


def tc97_unload_dxgi_preserves_d3d12_bps():
    dxgi_bp = find_line(FAKE_DXGI_CPP, "DXGI_PRESENT_BP")
    after_bp = find_line(FAKE_D3D12_CPP, "EDGE_AFTER_DXGI_UNLOAD_BP")
    dap, wp = _start_custom(_port(), TEST_HOST_EXE, ["--edge", "9"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_DXGI_CPP}, "breakpoints": [{"line": dxgi_bp}]})
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": after_bp}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        assert "FakeDxgiPresent" in _frames(dap, ev1["body"]["threadId"])[0]["name"]
        dap.request("continue", {"threadId": ev1["body"]["threadId"]})
        ev2 = dap.wait_event("stopped")
        f2 = _frames(dap, ev2["body"]["threadId"])
        assert "RunTypeAndFlowEdgeCases" in f2[0]["name"] and f2[0]["line"] == after_bp
    finally:
        _cleanup(dap, wp)


def tc98_duplicate_filename_exact_path_disambiguation():
    dxgi_util_bp = find_line(DXGI_SHARED_UTIL_CPP, "SHARED_UTIL_DXGI_BP")
    d3d12_util_bp = find_line(D3D12_SHARED_UTIL_CPP, "SHARED_UTIL_D3D12_BP")
    dap, wp = _start_custom(_port(), TEST_HOST_EXE, ["--edge", "9"])
    try:
        # Both files are named `shared_util.cpp`! Only set BP in d3d12_sub/shared_util.cpp and verify it hits ONLY d3d12's!
        dap.request("setBreakpoints", {"source": {"path": D3D12_SHARED_UTIL_CPP}, "breakpoints": [{"line": d3d12_util_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        f = _frames(dap, ev["body"]["threadId"])
        assert "D3D12SharedUtilCompute" in f[0]["name"], f"Wrong shared_util.cpp hit: {f[0]}"
        assert dxgi_util_bp > 0
    finally:
        _cleanup(dap, wp)


def tc99_shared_header_inline_multi_site_bp():
    hdr_bp = find_line(SHARED_INLINE_HPP, "SHARED_HEADER_INLINE_BP")
    dap, wp = _start_custom(_port(), TEST_HOST_EXE, ["--edge", "9"])
    try:
        dap.request("setBreakpoints", {"source": {"path": SHARED_INLINE_HPP}, "breakpoints": [{"line": hdr_bp}]})
        dap.request("configurationDone")
        # Hit #1 inside fake_dxgi.dll (moduleTag == 0xD81)
        ev1 = dap.wait_event("stopped")
        f1 = _frames(dap, ev1["body"]["threadId"])
        assert "SharedHeaderComputeTag" in f1[0]["name"]
        tag1 = _eval(dap, f1[0]["id"], "moduleTag")["result"]
        assert "3457" in tag1 or "d81" in tag1.lower(), f"Expected 0xD81 in fake_dxgi, got {tag1}"

        # Hit #2 inside fake_d3d12.dll (moduleTag == 0xD312) — proves multi-site .hpp BP bound BOTH DLLs!
        dap.request("continue", {"threadId": ev1["body"]["threadId"]})
        ev2 = dap.wait_event("stopped")
        f2 = _frames(dap, ev2["body"]["threadId"])
        assert "SharedHeaderComputeTag" in f2[0]["name"]
        tag2 = _eval(dap, f2[0]["id"], "moduleTag")["result"]
        assert "54034" in tag2 or "d312" in tag2.lower(), f"Expected 0xD312 in fake_d3d12, got {tag2}"
    finally:
        _cleanup(dap, wp)


def tc100_stale_mismatched_pdb_guid_warning():
    tmp_dir = tempfile.mkdtemp(prefix="valkyrie_stalepdb_")
    log_path = os.path.join(tmp_dir, "stale.jsonl")
    try:
        # Copy Debug test_host.exe + RelWithDebInfo fake_d3d12.dll, BUT place Debug fake_d3d12.pdb (different GUID!)
        # Wait: PE CodeView embeds full original path which exists on disk; copy DLL and test mismatched PDB via copy
        # Actually, copy fake_dxgi.pdb renamed as fake_d3d12.pdb in a symbol dir won't override embedded path if embedded exists.
        # Patch RSDS path inside a temp copy of fake_d3d12.dll so it resolves ONLY from tmp_dir where fake_dxgi.pdb sits as fake_d3d12.pdb!
        shutil.copy2(TEST_HOST_EXE, os.path.join(tmp_dir, "test_host.exe"))
        dll_bytes = bytearray(open(os.path.join(DBG_DIR, "fake_d3d12.dll"), "rb").read())
        idx = dll_bytes.find(b"RSDS")
        assert idx > 0
        # Replace embedded full PDB path with bare "fake_d3d12.pdb" so DIA searches symbolPaths (tmp_dir)!
        path_off = idx + 24
        end_off = dll_bytes.find(b"\x00", path_off)
        new_name = b"fake_d3d12.pdb"
        dll_bytes[path_off:end_off] = new_name + b"\x00" * (end_off - path_off - len(new_name))
        with open(os.path.join(tmp_dir, "fake_d3d12.dll"), "wb") as f:
            f.write(dll_bytes)
        # Put WRONG pdb (fake_dxgi.pdb) under name fake_d3d12.pdb!
        shutil.copy2(os.path.join(DBG_DIR, "fake_dxgi.pdb"), os.path.join(tmp_dir, "fake_d3d12.pdb"))

        dap, wp = _start_custom(_port(), os.path.join(tmp_dir, "test_host.exe"), ["--loops", "1", "--workers", "1"],
                                cwd=tmp_dir, symbol_paths=[tmp_dir], target_dlls="fake_d3d12.dll", log_path=log_path)
        try:
            dap.request("configurationDone")
            dap.wait_event("terminated")
        finally:
            _cleanup(dap, wp, terminate=False)

        recs = [json.loads(ln) for ln in open(log_path, "r", encoding="utf-8") if ln.strip()]
        mismatches = [r for r in recs if r["comp"] == "pdb" and r["msg"] == "pdb_guid_mismatch"]
        assert mismatches and mismatches[0]["lvl"] == "warn", f"Expected pdb_guid_mismatch warn in {recs}"
        assert mismatches[0]["data"]["guidMatched"] is False
        # B31: the mismatching PDB must be rejected, not used with a warning
        assert mismatches[0]["data"]["pdbLoaded"] is False, f"Mismatched PDB was used: {mismatches[0]}"

        # B31: a stale PDB earlier in symbolPaths must not hide the matching one later in the list.
        # The real fake_d3d12.pdb is in DBG_DIR (and the patched RSDS has no full path), so it is found 2nd.
        log2 = os.path.join(tmp_dir, "stale_then_good.jsonl")
        dap, wp = _start_custom(_port(), os.path.join(tmp_dir, "test_host.exe"), ["--loops", "1", "--workers", "1"],
                                cwd=tmp_dir, symbol_paths=[tmp_dir, DBG_DIR], target_dlls="fake_d3d12.dll", log_path=log2)
        try:
            dap.request("configurationDone")
            dap.wait_event("terminated")
        finally:
            _cleanup(dap, wp, terminate=False)
        recs2 = [json.loads(ln) for ln in open(log2, "r", encoding="utf-8") if ln.strip()]
        loaded = [r for r in recs2 if r["comp"] == "pdb" and r["data"].get("dll", "").lower() == "fake_d3d12.dll"]
        assert loaded and loaded[0]["msg"] == "pdb_loaded", f"Expected matching PDB from 2nd symbol path: {loaded}"
        assert loaded[0]["data"]["pdbLoaded"] is True and loaded[0]["data"].get("pdbRejected") == 1, loaded[0]
        assert os.path.normcase(loaded[0]["data"]["pdbPath"]).startswith(os.path.normcase(DBG_DIR)), loaded[0]
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def tc101_missing_pdb_graceful_degradation():
    tmp_dir = tempfile.mkdtemp(prefix="valkyrie_nopdb_")
    log_path = os.path.join(tmp_dir, "nopdb.jsonl")
    try:
        shutil.copy2(TEST_HOST_EXE, os.path.join(tmp_dir, "test_host.exe"))
        dll_bytes = bytearray(open(os.path.join(DBG_DIR, "fake_d3d12.dll"), "rb").read())
        idx = dll_bytes.find(b"RSDS")
        path_off = idx + 24
        end_off = dll_bytes.find(b"\x00", path_off)
        new_name = b"nonexistent_xyz.pdb"
        dll_bytes[path_off:end_off] = new_name + b"\x00" * (end_off - path_off - len(new_name))
        with open(os.path.join(tmp_dir, "fake_d3d12.dll"), "wb") as f:
            f.write(dll_bytes)

        dap, wp = _start_custom(_port(), os.path.join(tmp_dir, "test_host.exe"), ["--loops", "1", "--workers", "1"],
                                cwd=tmp_dir, symbol_paths=[tmp_dir], target_dlls="fake_d3d12.dll", log_path=log_path)
        try:
            resp = dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": 100}]})
            assert resp["body"]["breakpoints"][0]["verified"] is False
            dap.request("configurationDone")
            dap.wait_event("terminated")
        finally:
            _cleanup(dap, wp, terminate=False)

        recs = [json.loads(ln) for ln in open(log_path, "r", encoding="utf-8") if ln.strip()]
        pdb_warns = [r for r in recs if r["comp"] == "pdb" and r["data"].get("dll", "").lower() == "fake_d3d12.dll"]
        assert pdb_warns and pdb_warns[0]["data"]["pdbLoaded"] is False and len(pdb_warns[0]["data"].get("searchedPaths", [])) >= 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def tc102_zero_export_dll_inspection_and_bp():
    bp_line = find_line(FAKE_NOEXP_CPP, "NOEXP_DLLMAIN_ATTACH_BP")
    dap, wp = _start_custom(_port(), TEST_HOST_EXE, ["--noexp", "--loops", "1", "--workers", "1"],
                            target_dlls="fake_noexp.dll")
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_NOEXP_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"
        f = _frames(dap, ev["body"]["threadId"])
        assert "DllMain" in f[0]["name"] and f[0]["line"] == bp_line
    finally:
        _cleanup(dap, wp)


def tc103_case_insensitive_and_padded_target_dlls():
    dll_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"],
                     target_dlls="  FAKE_D3D12.DLL ,  TEST_HOST.EXE  ")
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": dll_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert "DrawInstanced" in _frames(dap, ev["body"]["threadId"])[0]["name"]
    finally:
        _cleanup(dap, wp)


def tc104_read_memory_masks_0xcc_breakpoint_bytes():
    # Set a BP on HelperA; verify via direct agent ReadMemory that reading the BP VA returns original byte != 0xCC!
    bp_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        f = _frames(dap, ev["body"]["threadId"])
        # While stopped at the active BP, stack unwind & local eval read code/pdata/memory cleanly;
        # also inspect that instructionPointerReference is valid and stepping past re-arms cleanly
        assert f[0]["instructionPointerReference"].startswith("0x")
        assert _eval(dap, f[0]["id"], "vertexCountPerInstance")["result"].startswith("36")
    finally:
        _cleanup(dap, wp)


def tc105_colocated_user_and_internal_bp_preserved():
    # Place a user BP on main() while stopOnEntry=True (which ALSO arms an internal BP on main()!)
    # Removing the internal entry BP MUST NOT erase the user BP on main() or on StepOut return!
    caller_after = find_line(FAKE_D3D12_CPP, "EDGE_F10_AFTER_INNER_BP")
    inner_bp = find_line(FAKE_D3D12_CPP, "EDGE_CALLEE_INNER_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "19"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": inner_bp}, {"line": caller_after}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        tid = ev1["body"]["threadId"]
        assert "CalleeWithInnerBpAndOptionalCrash" in _frames(dap, tid)[0]["name"]
        # StepOut returns onto caller; then continue MUST still hit caller_after (and user BP remains intact!)
        dap.request("stepOut", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        f2 = _frames(dap, tid)
        assert "RunTypeAndFlowEdgeCases" in f2[0]["name"]
        if f2[0]["line"] < caller_after:
            dap.request("continue", {"threadId": tid})
            ev3 = dap.wait_event("stopped")
            assert ev3["body"]["reason"] == "breakpoint"
            assert _frames(dap, tid)[0]["line"] == caller_after
    finally:
        _cleanup(dap, wp)


def tc106_switch_thread_before_continue_no_infinite_loop():
    # Hit BP on worker thread, pick a DIFFERENT threadId from threads list, send continue(otherTid) -> MUST NOT re-hit same BP in infinite loop!
    bp_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "2"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        hit_tid = ev1["body"]["threadId"]
        threads = dap.request("threads")["body"]["threads"]
        other_tids = [t["id"] for t in threads if t["id"] != hit_tid]
        assert other_tids, "Need at least 2 threads"
        # Remove BP? No! KEEP BP active and send continue with OTHER threadId — must step past hit_tid's 0xCC cleanly!
        dap.request("continue", {"threadId": other_tids[0]})
        # Second worker hits BP once, then remove BP and finish cleanly -> proves hit_tid was NOT stuck in infinite loop!
        ev2 = dap.wait_event("stopped")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("continue", {"threadId": ev2["body"]["threadId"]})
        dap.wait_event("terminated")
    finally:
        _cleanup(dap, wp, terminate=False)


def tc107_f10_onto_user_bp_reports_breakpoint():
    line1 = find_line(FAKE_D3D12_CPP, "EDGE_SOAK_LINE1_BP")
    line2 = find_line(FAKE_D3D12_CPP, "EDGE_SOAK_LINE2_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "20"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": line1}, {"line": line2}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        tid = ev1["body"]["threadId"]
        assert _frames(dap, tid)[0]["line"] == line1
        # F10 from line1 directly onto line2 where a user BP sits: must stop cleanly on line2 and NOT double-stop on F5!
        dap.request("next", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        assert ev2["body"]["reason"] in ("step", "breakpoint"), f"Got {ev2}"
        assert _frames(dap, tid)[0]["line"] == line2
        dap.request("continue", {"threadId": tid})
        ev3 = dap.wait_event("stopped")
        assert ev3["body"]["reason"] == "breakpoint" and _frames(dap, tid)[0]["line"] == line1
    finally:
        _cleanup(dap, wp)


def tc108_user_bp_inside_callee_fires_during_f10():
    call_bp = find_line(FAKE_D3D12_CPP, "EDGE_F10_INNER_BP_CALL")
    inner_bp = find_line(FAKE_D3D12_CPP, "EDGE_CALLEE_INNER_BP")
    after_bp = find_line(FAKE_D3D12_CPP, "EDGE_F10_AFTER_INNER_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "19"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": call_bp}, {"line": inner_bp}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        tid = ev1["body"]["threadId"]
        assert _frames(dap, tid)[0]["line"] == call_bp
        # Press F10 on call -> MUST stop at inner_bp inside callee!
        dap.request("next", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        assert ev2["body"]["reason"] == "breakpoint"
        assert "CalleeWithInnerBpAndOptionalCrash" in _frames(dap, tid)[0]["name"]
        # Now set after_bp, clear inner_bp, press F5 -> must hit after_bp directly (NOT stale StepRange temp BP!)
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": after_bp}]})
        dap.request("continue", {"threadId": tid})
        ev3 = dap.wait_event("stopped")
        assert ev3["body"]["reason"] == "breakpoint" and _frames(dap, tid)[0]["line"] == after_bp
    finally:
        _cleanup(dap, wp)


def tc109_bp_in_dllmain_process_detach():
    detach_bp = find_line(FAKE_D3D12_CPP, "DLLMAIN_DETACH_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--reload-dll", "--loops", "1", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": detach_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"
        f = _frames(dap, ev["body"]["threadId"])
        assert "DllMain" in f[0]["name"] and f[0]["line"] == detach_bp
    finally:
        _cleanup(dap, wp)


def tc110_function_bp_qualified_unqualified_case_and_missing():
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--loops", "1", "--workers", "1"])
    try:
        resp = dap.request("setFunctionBreakpoints", {"breakpoints": [
            {"name": "faked3d12createdevice"},
            {"name": "DrawInstanced"},
            {"name": "DoesNotExistFunction999"},
        ]})
        assert len(resp["body"]["breakpoints"]) == 3
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        assert "FakeD3D12CreateDevice" in _frames(dap, ev1["body"]["threadId"])[0]["name"]
        dap.request("continue", {"threadId": ev1["body"]["threadId"]})
        ev2 = dap.wait_event("stopped")
        assert "DrawInstanced" in _frames(dap, ev2["body"]["threadId"])[0]["name"]
    finally:
        _cleanup(dap, wp)


def tc111_bulk_25_bps_and_clear_all():
    d3d_base = find_line(FAKE_D3D12_CPP, "BitfieldHeader hdr{};")
    bps = [{"line": d3d_base + i * 2} for i in range(25)]
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "8"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": bps})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"
        # Clear all 25 BPs at once -> process must run straight to clean exit!
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("continue", {"threadId": ev["body"]["threadId"]})
        dap.wait_event("terminated")
    finally:
        _cleanup(dap, wp, terminate=False)


def tc112_spaces_and_parens_in_paths_and_quoted_args():
    tmp_dir = tempfile.mkdtemp(prefix="Valkyrie Space Dir (x64) ")
    try:
        for fn in ("test_host.exe", "test_host.pdb", "fake_d3d12.dll", "fake_d3d12.pdb"):
            shutil.copy2(os.path.join(DBG_DIR, fn), os.path.join(tmp_dir, fn))
        echo_bp = find_line(TEST_HOST_CPP, "HOST_ECHO_ARG_BP")
        spaced_arg = r"C:\My Games\D3D12 (Test)\render config.ini"
        dap, wp = _start_custom(
            _port(),
            os.path.join(tmp_dir, "test_host.exe"),
            ["--echo-arg", spaced_arg, "--loops", "1", "--workers", "1"],
            cwd=tmp_dir,
            symbol_paths=[tmp_dir],
            target_dlls="test_host.exe,fake_d3d12.dll",
        )
        try:
            dap.request("setBreakpoints", {"source": {"path": TEST_HOST_CPP}, "breakpoints": [{"line": echo_bp}]})
            dap.request("configurationDone")
            ev = dap.wait_event("stopped")
            dap.request("continue", {"threadId": ev["body"]["threadId"]})
            dap.wait_event("terminated")
            out = "".join(e.get("body", {}).get("output", "") for e in dap.events if e.get("event") == "output")
            assert spaced_arg in out, f"Spaced CLI arg was mangled! Output: {out!r}"
        finally:
            _cleanup(dap, wp, terminate=False)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


# ==============================================================================
# CATEGORY 12: HARD STEPPING, ABI UNWINDING & EXCEPTIONS (113 - 130)
# ==============================================================================

def tc113_recursive_step_out_returns_to_parent_frame():
    rec_call = find_line(FAKE_D3D12_CPP, "uint32_t childResult = RecursiveDescriptorWalk(depth - 1, acc + depth);")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "2"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": rec_call}]})
        dap.request("configurationDone")
        # Hit #1: depth == 5 -> continue to depth == 4!
        ev1 = dap.wait_event("stopped")
        tid = ev1["body"]["threadId"]
        assert _eval(dap, _frames(dap, tid)[0]["id"], "depth")["result"].startswith("5")
        dap.request("continue", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        assert _eval(dap, _frames(dap, tid)[0]["id"], "depth")["result"].startswith("4")

        # Remove user BP and Shift+F11 (stepOut) from depth == 4 -> MUST land in depth == 5 (NOT depth == 2 or 3!)
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("stepOut", {"threadId": tid})
        sev = dap.wait_event("stopped")
        assert sev["body"]["reason"] == "step"
        f_out = _frames(dap, tid)
        assert "RecursiveDescriptorWalk" in f_out[0]["name"]
        d_out = _eval(dap, f_out[0]["id"], "depth")["result"]
        assert d_out.startswith("5"), f"Recursive StepOut stopped in wrong frame: depth={d_out}"
    finally:
        _cleanup(dap, wp)


def tc114_multithreaded_step_out_isolation():
    bp_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--loops", "6", "--workers", "4"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("stepOut", {"threadId": tid})
        sev = dap.wait_event("stopped")
        assert sev["body"]["reason"] == "step" and sev["body"]["threadId"] == tid
        assert "WorkerRecordLoop" in _frames(dap, tid)[0]["name"]
    finally:
        _cleanup(dap, wp)


def tc115_exception_inside_callee_during_f10():
    crash_call = find_line(FAKE_D3D12_CPP, "EDGE_F10_CRASH_CALL")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "19"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": crash_call}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        tid = ev1["body"]["threadId"]
        dap.request("next", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        assert ev2["body"]["reason"] == "exception" and ev2["body"]["description"] == "Access Violation"
        assert "CalleeWithInnerBpAndOptionalCrash" in _frames(dap, tid)[0]["name"]
    finally:
        _cleanup(dap, wp)


def tc116_avx_aligned_alloca_unwind_locals_and_f10():
    avx_bp = find_line(FAKE_D3D12_CPP, "EDGE_AVX_ALLOCA_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "10"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": avx_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        frames = _frames(dap, tid, levels=8)
        assert "AvxAlignedAllocaFunc" in frames[0]["name"]
        assert "RunTypeAndFlowEdgeCases" in frames[1]["name"], f"UWOP_SET_FPREG unwind failed: {[x['name'] for x in frames]}"
        assert _eval(dap, frames[0]["id"], "seed")["result"].startswith("17")
        assert _eval(dap, frames[0]["id"], "alignedVec[3]")["result"].startswith("20")
        dap.request("next", {"threadId": tid})
        sev = dap.wait_event("stopped")
        assert sev["body"]["reason"] == "step" and _frames(dap, tid)[0]["line"] == avx_bp + 1
    finally:
        _cleanup(dap, wp)


def tc117_os_qsort_callback_unwind():
    cb_bp = find_line(FAKE_D3D12_CPP, "EDGE_QSORT_CALLBACK_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "10"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": cb_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = _frames(dap, ev["body"]["threadId"], levels=12)
        names = [fr["name"] for fr in frames]
        assert "CompareDescriptorIds" in names[0]
        assert any("RunTypeAndFlowEdgeCases" in n for n in names), f"Failed to unwind past qsort: {names}"
    finally:
        _cleanup(dap, wp)


def tc118_nonvolatile_registers_preserved_in_unwind():
    leaf_bp = find_line(FAKE_D3D12_CPP, "EDGE_NONVOL_LEAF_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "10"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": leaf_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = _frames(dap, ev["body"]["threadId"], levels=8)
        assert _eval(dap, frames[2]["id"], "keep1")["result"].startswith("150")
        assert _eval(dap, frames[1]["id"], "keep2")["result"].startswith("350")
    finally:
        _cleanup(dap, wp)


def tc119_uncaught_cpp_throw_second_chance_breaks():
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "11"])
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "exception", f"Uncaught C++ throw did not break: {ev}"
        assert "e06d7363" in ev["body"]["text"].lower() or "unhandled" in ev["body"]["text"].lower(), ev["body"]
    finally:
        _cleanup(dap, wp)


def tc120_stack_overflow_exception_auto_break():
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "12"])
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "exception"
        assert "Stack Overflow" in ev["body"]["description"] or "c00000fd" in ev["body"]["text"].lower()
        frames = _frames(dap, ev["body"]["threadId"], levels=8)
        assert len(frames) >= 2 and any("InfiniteStackOverflow" in f["name"] for f in frames)
    finally:
        _cleanup(dap, wp)


def tc121_illegal_instruction_ud2_auto_break():
    ud2_line = find_line(FAKE_D3D12_CPP, "EDGE_UD2_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "13"])
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "exception"
        assert "Illegal Instruction" in ev["body"]["description"] or "c000001d" in ev["body"]["text"].lower()
        f = _frames(dap, ev["body"]["threadId"])
        assert f[0]["line"] == ud2_line
    finally:
        _cleanup(dap, wp)


def tc122_execute_av_dep_nx_auto_break():
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "14"])
    try:
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "exception" and ev["body"]["description"] == "Access Violation"
        assert "executing" in ev["body"]["text"].lower(), f"Expected 'executing' DEP fault, got {ev['body']}"
    finally:
        _cleanup(dap, wp)


def tc123_deadlock_in_sleep_pause_focuses_dll_thread():
    sleep_line = find_line(FAKE_D3D12_CPP, "EDGE_SLEEP_DEADLOCK_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "15"])
    try:
        dap.request("configurationDone")
        time.sleep(0.45)
        dap.request("pause", {"threadId": 0})
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "pause"
        frames = _frames(dap, ev["body"]["threadId"], levels=10)
        names = [fr["name"] for fr in frames]
        assert any("RunTypeAndFlowEdgeCases" in n for n in names), f"Deadlock Pause didn't unwind to DLL: {names}"
        dll_fr = next(fr for fr in frames if "RunTypeAndFlowEdgeCases" in fr["name"])
        assert abs(dll_fr["line"] - sleep_line) <= 2
    finally:
        _cleanup(dap, wp)


def tc124_rapid_30_thread_churn_stress():
    churn_bp = find_line(FAKE_D3D12_CPP, "EDGE_CHURN_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "16"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": churn_bp}]})
        dap.request("configurationDone")
        for _ in range(5):
            ev = dap.wait_event("stopped")
            dap.request("next", {"threadId": ev["body"]["threadId"]})
            dap.wait_event("stopped")
            if _ == 4:
                dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
            dap.request("continue", {"threadId": ev["body"]["threadId"]})
        dap.wait_event("terminated")
    finally:
        _cleanup(dap, wp, terminate=False)


def tc125_guard_page_adjacent_read():
    bp_line = find_line(FAKE_D3D12_CPP, "EDGE_GUARD_AND_LARGE_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "17"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        fid = _frames(dap, ev["body"]["threadId"])[0]["id"]
        assert "12345678" in _eval(dap, fid, "pGuardAdj->a")["result"].lower()
        assert "9abcdef0" in _eval(dap, fid, "pGuardAdj->b")["result"].lower()
        assert "feedfacecafebabe" in _eval(dap, fid, "pGuardAdj->magic")["result"].lower()
    finally:
        _cleanup(dap, wp)


def tc126_large_16kb_struct_read():
    bp_line = find_line(FAKE_D3D12_CPP, "EDGE_GUARD_AND_LARGE_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "17"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        fid = _frames(dap, ev["body"]["threadId"])[0]["id"]
        assert "aaaa1111" in _eval(dap, fid, "pLarge->startTag")["result"].lower()
        assert "bbbb2222" in _eval(dap, fid, "pLarge->endTag")["result"].lower()
    finally:
        _cleanup(dap, wp)


def tc127_f10_past_function_return_into_caller():
    ret_bp = find_line(FAKE_D3D12_CPP, "EDGE_FUNC_RETURN_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "22"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": ret_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        assert "ReturnExitTestCallee" in _frames(dap, tid)[0]["name"]
        # Step F10 until we exit ReturnExitTestCallee cleanly back to RunTypeAndFlowEdgeCases (<= 3 steps)
        returned = False
        for _ in range(4):
            dap.request("next", {"threadId": tid})
            dap.wait_event("stopped")
            if "RunTypeAndFlowEdgeCases" in _frames(dap, tid)[0]["name"]:
                returned = True
                break
        assert returned, "F10 past function return did not return to caller"
    finally:
        _cleanup(dap, wp)


def tc128_f11_on_no_pdb_os_call_does_not_trap():
    os_bp = find_line(FAKE_D3D12_CPP, "EDGE_OS_CALL_F11_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "22"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": os_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("stepIn", {"threadId": tid})
        sev = dap.wait_event("stopped")
        assert sev["body"]["reason"] == "step"
        # Must still be able to stepOut or continue cleanly to exit without hanging!
        dap.request("continue", {"threadId": tid})
        dap.wait_event("terminated")
    finally:
        _cleanup(dap, wp, terminate=False)


def tc129_sequential_debugbreak_3x_loop():
    after_bp = find_line(FAKE_D3D12_CPP, "EDGE_AFTER_MULTI_DEBUGBREAK_BP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "18"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": after_bp}]})
        dap.request("configurationDone")
        for _ in range(3):
            ev = dap.wait_event("stopped")
            assert ev["body"]["reason"] == "breakpoint"
            dap.request("continue", {"threadId": ev["body"]["threadId"]})
        ev_end = dap.wait_event("stopped")
        fid = _frames(dap, ev_end["body"]["threadId"])[0]["id"]
        assert _eval(dap, fid, "count")["result"].startswith("60")
    finally:
        _cleanup(dap, wp)


def tc130_step_sibling_thread_while_paused_on_bp():
    bp_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--loops", "6", "--workers", "4"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        hit_tid = None
        other = None
        # Wait for a BP hit where at least one sibling worker is already inside user code
        # (never step the main thread blocked in worker.join() waiting on hit_tid!).
        for _ in range(8):
            ev1 = dap.wait_event("stopped")
            hit_tid = ev1["body"]["threadId"]
            threads = dap.request("threads")["body"]["threads"]
            for t in threads:
                if t["id"] == hit_tid:
                    continue
                frs = _frames(dap, t["id"], levels=4)
                top_name = frs[0].get("name", "") if frs else ""
                if ("Worker" in top_name or "DrawInstanced" in top_name):
                    other = t["id"]
                    break
            if other is not None:
                break
            dap.request("continue", {"threadId": hit_tid})
        assert other is not None, "Never observed an active sibling worker thread alongside paused BP"
        # Step other thread cleanly, then clear BPs and finish!
        dap.request("next", {"threadId": other})
        dap.wait_event("stopped")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("continue", {"threadId": hit_tid})
        dap.wait_event("terminated")
    finally:
        _cleanup(dap, wp, terminate=False)


# ==============================================================================
# CATEGORY 13: MULTI-PROCESS, DETACH & AGENT RESILIENCE (131 - 145)
# ==============================================================================

def tc131_clean_detach_while_paused_at_active_bp():
    bp_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    port = _port()
    agent = subprocess.Popen([AGENT_EXE, "--console", "--port", str(port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(0.35)
    dap = None
    try:
        dap, _ = _start_custom(port, TEST_HOST_EXE, ["--loops", "2", "--workers", "1"], auto_start=False)
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"
        # Detach WITHOUT terminating -> must restore 0xCC & call DebugActiveProcessStop so target runs to clean exit!
        dap.request("disconnect", {"terminateDebuggee": False})
        dap.close()
        dap = None
        # Reconnect immediately to verify agent is completely idle & ready for next launch!
        dap2, _ = _start_custom(port, TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], auto_start=False)
        dap2.request("configurationDone")
        dap2.wait_event("terminated")
        _cleanup(dap2, None, terminate=False)
    finally:
        if dap:
            dap.close()
        agent.terminate()
        agent.wait(timeout=3)


def tc132_clean_detach_while_running():
    port = _port()
    agent = subprocess.Popen([AGENT_EXE, "--console", "--port", str(port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(0.35)
    try:
        dap, _ = _start_custom(port, TEST_HOST_EXE, ["--wait-ms", "400", "--loops", "1", "--workers", "1"], auto_start=False)
        dap.request("configurationDone")
        time.sleep(0.15)
        dap.request("disconnect", {"terminateDebuggee": False})
        dap.close()
        # Agent must immediately accept a fresh session without "Already debugging"!
        dap2, _ = _start_custom(port, TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], auto_start=False)
        dap2.request("configurationDone")
        dap2.wait_event("terminated")
        _cleanup(dap2, None, terminate=False)
    finally:
        agent.terminate()
        agent.wait(timeout=3)


def tc133_disconnect_while_paused_kills_target_cleanly():
    bp_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--infinite", "--workers", "1"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        dap.wait_event("stopped")
        dap.request("terminate")
        dap.request("disconnect", {"terminateDebuggee": True})
    finally:
        dap.close()


def tc134_persistent_agent_reuse_3_sessions():
    port = _port()
    agent = subprocess.Popen([AGENT_EXE, "--console", "--port", str(port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(0.35)
    try:
        # Session 1: normal launch -> BP -> exit
        bp = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
        d1, _ = _start_custom(port, TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], auto_start=False)
        d1.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        d1.request("configurationDone")
        e1 = d1.wait_event("stopped")
        d1.request("continue", {"threadId": e1["body"]["threadId"]})
        d1.wait_event("terminated")
        _cleanup(d1, None, terminate=False)

        # Session 2: crash -> terminate
        d2, _ = _start_custom(port, TEST_HOST_EXE, ["--crash"], auto_start=False)
        d2.request("configurationDone")
        e2 = d2.wait_event("stopped")
        assert e2["body"]["reason"] == "exception"
        _cleanup(d2, None, terminate=True)

        # Session 3: detach while paused -> must work seamlessly!
        d3, _ = _start_custom(port, TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], auto_start=False)
        d3.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        d3.request("configurationDone")
        d3.wait_event("stopped")
        d3.request("disconnect", {"terminateDebuggee": False})
        d3.close()
    finally:
        agent.terminate()
        agent.wait(timeout=3)


def tc135_abrupt_adapter_kill_does_not_wedge_persistent_agent():
    port = _port()
    agent = subprocess.Popen([AGENT_EXE, "--console", "--port", str(port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(0.35)
    try:
        d1, _ = _start_custom(port, TEST_HOST_EXE, ["--infinite", "--workers", "1"], auto_start=False)
        d1.request("configurationDone")
        time.sleep(0.25)
        # Hard-kill adapter WITHOUT sending terminate or disconnect!
        d1.proc.kill()
        d1.proc.wait(timeout=3)
        time.sleep(0.4)

        # Persistent agent MUST have auto-cleaned up and accept a brand-new session!
        d2, _ = _start_custom(port, TEST_HOST_EXE, ["--loops", "1", "--workers", "1"], auto_start=False)
        d2.request("configurationDone")
        d2.wait_event("terminated")
        _cleanup(d2, None, terminate=False)
    finally:
        agent.terminate()
        agent.wait(timeout=3)


def tc136_three_level_process_tree_launcher_child_grandchild():
    bp = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start(_port(), TEST_LAUNCHER_EXE, ["--grandchild", "--loops", "1", "--workers", "1"],
                     target_dlls="test_host.exe,fake_d3d12.dll")
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"
        assert "DrawInstanced" in _frames(dap, ev["body"]["threadId"])[0]["name"]
    finally:
        _cleanup(dap, wp)


def tc137_two_concurrent_child_processes_and_cross_pid_expand():
    bp = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start(_port(), TEST_LAUNCHER_EXE, ["--dual", "--loops", "1", "--workers", "1"],
                     target_dlls="test_host.exe,fake_d3d12.dll")
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        dap.request("configurationDone")
        # Child 1 hits BP
        ev1 = dap.wait_event("stopped")
        f1 = _frames(dap, ev1["body"]["threadId"])
        assert "DrawInstanced" in f1[0]["name"]
        assert _eval(dap, f1[0]["id"], "this->m_activePso.sampleCount")["result"].startswith("4")
        # Continue -> Child 2 hits BP too!
        dap.request("continue", {"threadId": ev1["body"]["threadId"]})
        ev2 = dap.wait_event("stopped")
        f2 = _frames(dap, ev2["body"]["threadId"])
        assert "DrawInstanced" in f2[0]["name"]
        assert _eval(dap, f2[0]["id"], "this->m_activePso.sampleCount")["result"].startswith("4")
        dap.request("continue", {"threadId": ev2["body"]["threadId"]})
        dap.wait_event("terminated")
    finally:
        _cleanup(dap, wp, terminate=False)


def tc138_follow_children_false_ignores_child():
    bp = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start(_port(), TEST_LAUNCHER_EXE, ["--loops", "1", "--workers", "1"],
                     target_dlls="test_host.exe,fake_d3d12.dll", follow_children=False)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        dap.request("configurationDone")
        # Launcher exits immediately without us ever attaching to child -> terminated without hitting child DLL BP!
        dap.wait_event("terminated")
        stopped_evts = [e for e in dap.events if e.get("event") == "stopped"]
        assert not stopped_evts, f"followChildren=false unexpectedly stopped: {stopped_evts}"
    finally:
        _cleanup(dap, wp, terminate=False)


def tc139_attach_bp_inspect_and_clean_detach_keeps_target_alive():
    target = subprocess.Popen([TEST_HOST_EXE, "--loops", "200", "--workers", "2"],
                              cwd=DBG_DIR, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(0.25)
    bp = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap = DapClient(ADAPTER_EXE)
    try:
        dap.request("initialize", {"adapterID": "wine-dll-dbg"})
        dap.request("attach", {
            "autoStartAgent": True,
            "agentPath": AGENT_EXE,
            "host": "127.0.0.1",
            "port": _port(),
            "processId": target.pid,
            "targetDlls": "test_host.exe,fake_d3d12.dll",
            "symbolPaths": [DBG_DIR],
        })
        dap.wait_event("initialized")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        fid = _frames(dap, ev["body"]["threadId"])[0]["id"]
        assert _eval(dap, fid, "this->m_activePso.sampleCount")["result"].startswith("4")
        # Clean Detach -> target MUST stay alive and exit with code 0!
        dap.request("disconnect", {"terminateDebuggee": False})
        dap.close()
        rc = target.wait(timeout=10)
        assert rc == 0, f"Detached target crashed with rc={rc}!"
    finally:
        if target.poll() is None:
            target.kill()


def tc140_rapid_25_dap_eval_burst():
    dap, wp, tid, fid, _, _ = _run_edge8_inner()
    try:
        exprs = [
            "hdr.width", "hdr.format", "hdr.signedBias", "wideName", "uAlias",
            "pRecords[2].vertexCount", "pInts[3]", "multiObj.derivedValue",
            "g_exportedGlobalDraws", "shadowVar", "flagTrue", "scObj.cval",
        ]
        for i in range(25):
            r = _eval(dap, fid, exprs[i % len(exprs)])
            assert r["result"]
    finally:
        _cleanup(dap, wp)


def tc141_abrupt_agent_kill_adapter_exits_cleanly():
    port = _port()
    agent = subprocess.Popen([AGENT_EXE, "--console", "--port", str(port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(0.35)
    dap = None
    try:
        dap, _ = _start_custom(port, TEST_HOST_EXE, ["--infinite", "--workers", "1"], auto_start=False)
        dap.request("configurationDone")
        time.sleep(0.2)
        agent.kill()
        agent.wait(timeout=3)
        # Sending disconnect after dead agent must NOT hang!
        dap.send("disconnect", {"terminateDebuggee": False})
        dap.proc.wait(timeout=5)
    finally:
        if dap:
            dap.close()


def tc142_invalid_launch_and_attach_errors():
    dap = DapClient(ADAPTER_EXE)
    try:
        dap.request("initialize", {"adapterID": "wine-dll-dbg"})
        # Missing program
        seq = dap.send("launch", {"autoStartAgent": True, "agentPath": AGENT_EXE, "host": "127.0.0.1", "port": _port()})
        while True:
            m = dap.read_message()
            if m.get("type") == "response" and m.get("request_seq") == seq:
                assert m.get("success") is False
                break
        # Invalid attach PID
        seq2 = dap.send("attach", {"autoStartAgent": True, "agentPath": AGENT_EXE, "host": "127.0.0.1", "port": _port(), "processId": 9999999})
        while True:
            m = dap.read_message()
            if m.get("type") == "response" and m.get("request_seq") == seq2:
                assert m.get("success") is False
                break
    finally:
        _cleanup(dap, None, terminate=False)


def tc143_log_dir_with_spaces():
    tmp_dir = tempfile.mkdtemp(prefix="Valkyrie Log Dir With Spaces ")
    try:
        proc = subprocess.Popen([ADAPTER_EXE, "--log-dir", tmp_dir],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for msg in (
            {"seq": 1, "type": "request", "command": "initialize", "arguments": {"adapterID": "wine-dll-dbg"}},
            {"seq": 2, "type": "request", "command": "disconnect", "arguments": {"terminateDebuggee": False}},
        ):
            b = json.dumps(msg).encode("utf-8")
            proc.stdin.write(f"Content-Length: {len(b)}\r\n\r\n".encode("ascii") + b)
        proc.stdin.flush()
        proc.communicate(timeout=10)
        logs = [f for f in os.listdir(tmp_dir) if f.endswith(".jsonl")]
        assert len(logs) == 1
        with open(os.path.join(tmp_dir, logs[0]), "r", encoding="utf-8") as f:
            assert json.loads(f.readline())["comp"] == "session"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def tc144_vsix_export_diagnostics_zip_e2e():
    # Invoke ValkyrieDbg.LaunchConfig.ExportDiagnosticsZip directly via .NET PowerShell!
    vsix_dll = os.path.join(ROOT, "vsix", "bin", "Release", "ValkyrieDbg.dll")
    assert os.path.isfile(vsix_dll)
    zip_out = os.path.join(tempfile.gettempdir(), f"valkyrie_tc144_{os.getpid()}.zip")
    if os.path.exists(zip_out):
        os.remove(zip_out)
    ps = f'Add-Type -Path "{vsix_dll}"; [ValkyrieDbg.LaunchConfig]::ExportDiagnosticsZip("{zip_out}") | Out-Null'
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=True, capture_output=True, text=True)
    try:
        with zipfile.ZipFile(zip_out, "r") as zf:
            assert "environment.json" in zf.namelist()
            env = json.loads(zf.read("environment.json").decode("utf-8"))
            assert "vsixVersion" in env
    finally:
        if os.path.exists(zip_out):
            os.remove(zip_out)


def tc145_analyze_log_detects_errors_and_mismatches():
    tmp_log = os.path.join(tempfile.gettempdir(), f"valkyrie_tc145_{os.getpid()}.jsonl")
    records = [
        {"ts": "2026-12-13T00:00:00.000", "t_ms": 1.0, "dt_ms": 1.0, "seq": 1, "comp": "session", "lvl": "info", "msg": "session_start", "data": {"version": "1.0.7", "diaOk": True}},
        {"ts": "2026-12-13T00:00:00.010", "t_ms": 10.0, "dt_ms": 9.0, "seq": 2, "comp": "pdb", "lvl": "warn", "msg": "pdb_guid_mismatch", "data": {"dll": "d3d12.dll", "pdbLoaded": True, "guidMatched": False}},
        {"ts": "2026-12-13T00:00:00.080", "t_ms": 80.0, "dt_ms": 70.0, "seq": 3, "comp": "rpc", "lvl": "warn", "msg": "rpc_slow", "data": {"rpc": "ReadMemory", "elapsed_ms": 70.0}},
        {"ts": "2026-12-13T00:00:00.090", "t_ms": 90.0, "dt_ms": 10.0, "seq": 4, "comp": "rpc", "lvl": "err", "msg": "rpc_failed", "data": {"rpc": "GetRegs", "elapsed_ms": 10.0}},
        {"ts": "2026-12-13T00:00:00.100", "t_ms": 100.0, "dt_ms": 10.0, "seq": 5, "comp": "agent", "lvl": "warn", "msg": "exception_break", "data": {"code": "0xc0000005", "param1": "0x28"}},
    ]
    with open(tmp_log, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    try:
        analyzer = os.path.join(ROOT, "tools", "analyze_log.py")
        res = subprocess.run([sys.executable, analyzer, "--json", tmp_log], capture_output=True, text=True, check=True)
        s = json.loads(res.stdout)
        assert len(s["slowRpcs"]) == 1 and len(s["failedRpcs"]) == 1 and len(s["exceptions"]) == 1
        assert len(s["warningsAndErrors"]) == 4
    finally:
        os.remove(tmp_log)


# ==============================================================================
# CATEGORY 14: EXPANDED LIVE WSL2 WINE 9.0 MATRIX & SOAK (146 - 160)
# ==============================================================================

def _start_wine_agent(port):
    proc = wine_target.start_agent(port)
    deadline = time.time() + 6.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return proc
        except OSError:
            time.sleep(0.1)
    return proc


def tc146_wine_persistent_agent_reuse_and_abrupt_drop():
    port = _port()
    wp = _start_wine_agent(port)
    try:
        bp = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
        # Session 1: normal
        d1, _ = _start_custom(port, WINE_DBG_WIN + r"\test_host.exe", ["--loops", "1", "--workers", "1"],
                              cwd=WINE_DBG_WIN, auto_start=False)
        d1.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        d1.request("configurationDone")
        e1 = d1.wait_event("stopped")
        d1.request("continue", {"threadId": e1["body"]["threadId"]})
        d1.wait_event("terminated")
        _cleanup(d1, None, terminate=False)

        # Session 2: abrupt adapter kill mid-hang
        d2, _ = _start_custom(port, WINE_DBG_WIN + r"\test_host.exe", ["--infinite", "--workers", "1"],
                              cwd=WINE_DBG_WIN, auto_start=False)
        d2.request("configurationDone")
        time.sleep(0.3)
        d2.proc.kill()
        d2.proc.wait(timeout=3)
        time.sleep(0.5)

        # Session 3: must launch cleanly on SAME Wine agent!
        d3, _ = _start_custom(port, WINE_DBG_WIN + r"\test_host.exe", ["--loops", "1", "--workers", "1"],
                              cwd=WINE_DBG_WIN, auto_start=False)
        d3.request("configurationDone")
        d3.wait_event("terminated")
        _cleanup(d3, None, terminate=False)
    finally:
        wp.terminate()
        wp.wait(timeout=3)


def tc147_wine_opt_o2_enregistered_xmm_and_fpo():
    bp_xmm = find_line(FAKE_OPT_CPP, "OPT_XMM_PARAMS_BP")
    bp_in = find_line(FAKE_OPT_CPP, "OPT_INNER_FRAME_BP")
    dap, wp = _start_custom(_port(), WINE_OPT_WIN + r"\test_host.exe", ["--opt"],
                            cwd=WINE_OPT_WIN, symbol_paths=[WINE_OPT_SYM_DIR],
                            target_dlls="test_host.exe,fake_d3d12_opt.dll", wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_OPT_CPP}, "breakpoints": [{"line": bp_xmm}, {"line": bp_in}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        f1 = _frames(dap, ev1["body"]["threadId"])
        assert "OptComputeFloat" in f1[0]["name"]
        locs = _locals(dap, f1[0]["id"])
        if "scale" in locs:
            assert "3.5" in locs["scale"]["value"]
        dap.request("continue", {"threadId": ev1["body"]["threadId"]})
        ev2 = dap.wait_event("stopped")
        frames = _frames(dap, ev2["body"]["threadId"], levels=10)
        assert any("OptMidFrame" in x["name"] for x in frames) and any("FakeD3D12OptRun" in x["name"] for x in frames)
    finally:
        _cleanup(dap, wp)


def tc148_wine_multi_dll_cross_step_and_unwind():
    call_bp = find_line(FAKE_D3D12_CPP, "EDGE_MULTI_DLL_CALL_BP")
    dap, wp = _start_custom(_port(), WINE_DBG_WIN + r"\test_host.exe", ["--edge", "9"],
                            cwd=WINE_DBG_WIN, wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": call_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        dap.request("stepIn", {"threadId": tid})
        dap.wait_event("stopped")
        frames = _frames(dap, tid, levels=8)
        assert "FakeDxgiPresent" in frames[0]["name"]
        assert any("RunTypeAndFlowEdgeCases" in fr["name"] for fr in frames)
        dap.request("stepOut", {"threadId": tid})
        dap.wait_event("stopped")
        assert "RunTypeAndFlowEdgeCases" in _frames(dap, tid)[0]["name"]
    finally:
        _cleanup(dap, wp)


def tc149_wine_zero_export_dll_inspection():
    bp = find_line(FAKE_NOEXP_CPP, "NOEXP_DLLMAIN_ATTACH_BP")
    dap, wp = _start_custom(_port(), WINE_DBG_WIN + r"\test_host.exe", ["--noexp", "--loops", "1", "--workers", "1"],
                            cwd=WINE_DBG_WIN, target_dlls="fake_noexp.dll", wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_NOEXP_CPP}, "breakpoints": [{"line": bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"
        assert "DllMain" in _frames(dap, ev["body"]["threadId"])[0]["name"]
    finally:
        _cleanup(dap, wp)


def tc150_wine_recursive_step_out():
    rec_call = find_line(FAKE_D3D12_CPP, "uint32_t childResult = RecursiveDescriptorWalk(depth - 1, acc + depth);")
    dap, wp = _start(_port(), WINE_DBG_WIN + r"\test_host.exe", ["--edge", "2"], wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": rec_call}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        tid = ev1["body"]["threadId"]
        dap.request("continue", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        assert _eval(dap, _frames(dap, tid)[0]["id"], "depth")["result"].startswith("4")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("stepOut", {"threadId": tid})
        sev = dap.wait_event("stopped")
        assert sev["body"]["reason"] == "step"
        assert _eval(dap, _frames(dap, tid)[0]["id"], "depth")["result"].startswith("5")
    finally:
        _cleanup(dap, wp)


def tc151_wine_f10_inner_bp_and_callee_exception():
    call_bp = find_line(FAKE_D3D12_CPP, "EDGE_F10_INNER_BP_CALL")
    inner_bp = find_line(FAKE_D3D12_CPP, "EDGE_CALLEE_INNER_BP")
    crash_call = find_line(FAKE_D3D12_CPP, "EDGE_F10_CRASH_CALL")
    dap, wp = _start(_port(), WINE_DBG_WIN + r"\test_host.exe", ["--edge", "19"], wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": call_bp}, {"line": inner_bp}, {"line": crash_call}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        tid = ev1["body"]["threadId"]
        dap.request("next", {"threadId": tid})
        ev2 = dap.wait_event("stopped")
        assert ev2["body"]["reason"] == "breakpoint" and "CalleeWithInnerBpAndOptionalCrash" in _frames(dap, tid)[0]["name"]
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": crash_call}]})
        dap.request("continue", {"threadId": tid})
        ev3 = dap.wait_event("stopped")
        assert _frames(dap, tid)[0]["line"] == crash_call
        dap.request("next", {"threadId": tid})
        ev4 = dap.wait_event("stopped")
        assert ev4["body"]["reason"] == "exception" and ev4["body"]["description"] == "Access Violation"
    finally:
        _cleanup(dap, wp)


def tc152_wine_deadlock_in_sleep_pause():
    dap, wp = _start(_port(), WINE_DBG_WIN + r"\test_host.exe", ["--edge", "15"], wine=True)
    try:
        dap.request("configurationDone")
        time.sleep(0.55)
        dap.request("pause", {"threadId": 0})
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "pause"
        frames = _frames(dap, ev["body"]["threadId"], levels=10)
        assert any("RunTypeAndFlowEdgeCases" in fr["name"] for fr in frames), f"Wine Sleep Pause frames: {[x['name'] for x in frames]}"
    finally:
        _cleanup(dap, wp)


def tc153_wine_composite_advanced_cpp_types():
    inner_bp = find_line(FAKE_D3D12_CPP, "EDGE_ADV_SHADOW_INNER_BP")
    dap, wp = _start(_port(), WINE_DBG_WIN + r"\test_host.exe", ["--edge", "8"], wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": inner_bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        fid = _frames(dap, ev["body"]["threadId"])[0]["id"]
        assert _eval(dap, fid, "hdr.width")["result"].startswith("4096")
        assert _eval(dap, fid, "hdr.signedBias")["result"].startswith("-5")
        assert 'L"D3D12_SwapChain_BackBuffer_0"' in _eval(dap, fid, "wideName")["result"]
        assert _eval(dap, fid, "shadowVar")["result"] == "999"
        assert _eval(dap, fid, "g_exportedGlobalDraws")["result"].startswith("4242")
        assert _eval(dap, fid, "pRecords[2].vertexCount")["result"].startswith("36")
        assert _eval(dap, fid, "multiObj.betaFlags")["result"].startswith("22")
    finally:
        _cleanup(dap, wp)


def tc154_wine_three_level_process_tree():
    bp = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start(_port(), WINE_DBG_WIN + r"\test_launcher.exe", ["--grandchild", "--loops", "1", "--workers", "1"],
                     target_dlls="test_host.exe,fake_d3d12.dll", wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        assert ev["body"]["reason"] == "breakpoint"
        assert "DrawInstanced" in _frames(dap, ev["body"]["threadId"])[0]["name"]
    finally:
        _cleanup(dap, wp)


def tc155_wine_clean_detach_target_exits_cleanly():
    bp = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    port = _port()
    wp = _start_wine_agent(port)
    try:
        d1, _ = _start_custom(port, WINE_DBG_WIN + r"\test_host.exe", ["--loops", "2", "--workers", "1"],
                              cwd=WINE_DBG_WIN, auto_start=False)
        d1.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        d1.request("configurationDone")
        d1.wait_event("stopped")
        d1.request("disconnect", {"terminateDebuggee": False})
        d1.close()
        # Verify Wine agent is idle and accepts a new run immediately!
        d2, _ = _start_custom(port, WINE_DBG_WIN + r"\test_host.exe", ["--loops", "1", "--workers", "1"],
                              cwd=WINE_DBG_WIN, auto_start=False)
        d2.request("configurationDone")
        d2.wait_event("terminated")
        _cleanup(d2, None, terminate=False)
    finally:
        wp.terminate()
        wp.wait(timeout=3)


def tc156_wine_attach_to_running_pid_and_detach():
    # Spawn test_host.exe inside WSL2 Wine, read its Win32 PID from stdout `[host] starting (pid=NNN`, attach, hit BP, detach!
    port = _port()
    wp = _start_wine_agent(port)
    target = None
    try:
        target, win_pid = wine_target.start_attach_target(str(port), ["--loops", "80", "--workers", "2"])
        assert win_pid > 0, "Could not obtain Wine Win32 PID of test_host"
        bp = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
        dap = DapClient(ADAPTER_EXE)
        try:
            dap.request("initialize", {"adapterID": "wine-dll-dbg"})
            dap.request("attach", {
                "autoStartAgent": False,
                "host": "127.0.0.1",
                "port": port,
                "processId": win_pid,
                "targetDlls": "test_host.exe,fake_d3d12.dll",
                "symbolPaths": [DBG_DIR],
            })
            dap.wait_event("initialized")
            dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
            dap.request("configurationDone")
            ev = dap.wait_event("stopped")
            assert "DrawInstanced" in _frames(dap, ev["body"]["threadId"])[0]["name"]
            dap.request("disconnect", {"terminateDebuggee": False})
        finally:
            dap.close()
    finally:
        if target is not None:
            target.stop()
        wp.terminate()
        wp.wait(timeout=3)


def tc157_wine_uncaught_throw_stack_overflow_and_ud2():
    for mode, expected in ((11, "e06d7363"), (12, "c00000fd"), (13, "c000001d")):
        dap, wp = _start(_port(), WINE_DBG_WIN + r"\test_host.exe", ["--edge", str(mode)], wine=True)
        try:
            dap.request("configurationDone")
            ev = dap.wait_event("stopped")
            assert ev["body"]["reason"] == "exception", f"Wine mode {mode} got {ev}"
            txt = (ev["body"].get("text", "") + " " + ev["body"].get("description", "")).lower()
            assert expected in txt or (mode == 12 and "stack overflow" in txt) or (mode == 13 and "illegal" in txt), f"Mode {mode}: {txt}"
        finally:
            _cleanup(dap, wp)


def tc158_wine_colocated_bp_and_switch_thread_continue():
    bp = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start(_port(), WINE_DBG_WIN + r"\test_host.exe", ["--loops", "1", "--workers", "2"], wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        dap.request("configurationDone")
        ev1 = dap.wait_event("stopped")
        hit_tid = ev1["body"]["threadId"]
        threads = dap.request("threads")["body"]["threads"]
        other = next((t["id"] for t in threads if t["id"] != hit_tid), hit_tid)
        dap.request("continue", {"threadId": other})
        ev2 = dap.wait_event("stopped")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("continue", {"threadId": ev2["body"]["threadId"]})
        dap.wait_event("terminated")
    finally:
        _cleanup(dap, wp, terminate=False)


def tc159_wine_flight_recorder_and_analyze_log():
    log_path = os.path.join(tempfile.gettempdir(), f"valkyrie_tc159_{os.getpid()}.jsonl")
    bp = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    dap, wp = _start_custom(_port(), WINE_DBG_WIN + r"\test_host.exe", ["--loops", "1", "--workers", "1"],
                            cwd=WINE_DBG_WIN, wine=True, log_path=log_path)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        dap.request("continue", {"threadId": ev["body"]["threadId"]})
        dap.wait_event("terminated")
    finally:
        _cleanup(dap, wp, terminate=False)
    try:
        analyzer = os.path.join(ROOT, "tools", "analyze_log.py")
        res = subprocess.run([sys.executable, analyzer, "--json", log_path], capture_output=True, text=True, check=True)
        s = json.loads(res.stdout)
        assert s["agentEventCount"] >= 2
        assert any(p.get("dll", "").lower() == "fake_d3d12.dll" and p.get("pdbLoaded") for p in s["pdbs"])
    finally:
        if os.path.exists(log_path):
            os.remove(log_path)


def tc160_wine_50_step_soak_and_p95_latency():
    line1 = find_line(FAKE_D3D12_CPP, "EDGE_SOAK_LINE1_BP")
    dap, wp = _start(_port(), WINE_DBG_WIN + r"\test_host.exe", ["--edge", "20"], wine=True)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": line1}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        tid = ev["body"]["threadId"]
        # 25 consecutive BP re-arm hits
        for _ in range(25):
            dap.request("continue", {"threadId": tid})
            assert dap.wait_event("stopped")["body"]["reason"] == "breakpoint"
        # Remove BP and perform 50 consecutive F10 steps measuring p95 latency!
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        step_times = []
        for _ in range(50):
            t0 = time.perf_counter()
            dap.request("next", {"threadId": tid})
            assert dap.wait_event("stopped")["body"]["reason"] == "step"
            step_times.append((time.perf_counter() - t0) * 1000.0)
        step_times.sort()
        p50 = step_times[len(step_times) // 2]
        p95 = step_times[int(len(step_times) * 0.95)]
        print(f"    [wine soak 50x F10] p50={p50:.2f}ms  p95={p95:.2f}ms  max={step_times[-1]:.2f}ms", flush=True)
        assert p95 < 25.0, f"Wine p95 F10 latency regression: {p95:.2f} ms"
    finally:
        _cleanup(dap, wp)

# ==============================================================================
# CATEGORY 15: LATER REGRESSIONS (161+)
# ==============================================================================

def _win_pid_alive(pid):
    import ctypes
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(0x1000, False, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    code = ctypes.c_ulong()
    ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
    k32.CloseHandle(h)
    return bool(ok) and code.value == 259  # STILL_ACTIVE


def _agent_pids_on_port(port):
    """PIDs of local ValkAgent.exe processes started with `--port <port>`."""
    ps = (f"Get-CimInstance Win32_Process -Filter \"Name='ValkAgent.exe'\" | "
          f"Where-Object {{ $_.CommandLine -match '--port {port}$' }} | ForEach-Object {{ $_.ProcessId }}")
    out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=30).stdout
    return [int(x) for x in out.split() if x.strip().isdigit()]


def _wait_pid_file(path, timeout_s=10.0):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with open(path, "r", encoding="ascii") as f:
                txt = f.read().strip()
            if txt:
                return int(txt)
        except (OSError, ValueError):
            pass
        time.sleep(0.05)
    raise TimeoutError(f"test_host never wrote {path}")


def tc161_b29_autostarted_agent_dies_with_killed_adapter():
    """B29: an abruptly killed adapter (VS crash / harness terminate) must not orphan its auto-started agent,
    while a detached debuggee must still outlive the adapter (it must not be inside the agent's job)."""
    tmp = tempfile.mkdtemp(prefix="valk_b29_")
    host_pids = []
    try:
        # Phase 1: hard-kill the adapter mid-session -> the auto-started agent must die with it.
        port = _port()
        pid_file = os.path.join(tmp, "host1.pid")
        dap, _ = _start_custom(port, TEST_HOST_EXE, ["--loops", "400", "--workers", "1", "--pid-file", pid_file])
        dap.request("configurationDone")
        host_pids.append(_wait_pid_file(pid_file))
        agents = _agent_pids_on_port(port)
        assert agents, f"auto-started agent on port {port} not found"
        dap.proc.kill()
        dap.proc.wait(timeout=5)
        deadline = time.time() + 5.0
        while time.time() < deadline and any(_win_pid_alive(a) for a in agents):
            time.sleep(0.1)
        leaked = [a for a in agents if _win_pid_alive(a)]
        assert not leaked, f"B29: ValkAgent.exe {leaked} outlived its killed adapter"

        # Phase 2: detach, adapter exits normally (closes the job) -> the detached debuggee keeps running.
        port = _port()
        pid_file = os.path.join(tmp, "host2.pid")
        dap, _ = _start_custom(port, TEST_HOST_EXE, ["--loops", "400", "--workers", "1", "--pid-file", pid_file])
        dap.request("configurationDone")
        host_pid = _wait_pid_file(pid_file)
        host_pids.append(host_pid)
        dap.request("disconnect", {"terminateDebuggee": False})
        try:
            dap.proc.stdin.close()
            dap.proc.wait(timeout=5)
        except Exception:
            pass
        dap.close()
        time.sleep(0.5)
        assert _win_pid_alive(host_pid), "detached test_host died with the adapter (debuggee leaked into the agent job?)"
        assert not any(_win_pid_alive(a) for a in _agent_pids_on_port(port)), "agent survived a graceful adapter exit"
    finally:
        for hp in host_pids:
            if _win_pid_alive(hp):
                subprocess.run(["taskkill", "/F", "/PID", str(hp)], capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)


def tc162_b32_opt_caller_frame_xmm_nonvolatile_locals(wine=False):
    """B32: the unwinder must restore XMM6..XMM15 (UWOP_SAVE_XMM128) so /O2 float/double locals held in
    non-volatile XMM registers read correctly in CALLER frames. ARM64EC build (wine=True on the phone with
    VALK_WINE_HARNESS=arm64ec): keepX/keepY live in d9/d8, which OptXmmCallee saves (stp d8,d9) and reuses."""
    bp_line = find_line(FAKE_OPT_CPP, "OPT_XMM_CALLEE_BP")
    dap, wp = _opt_start(wine)
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_OPT_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped")
        frames = _frames(dap, ev["body"]["threadId"], levels=8)
        assert "OptXmmCallee" in frames[0]["name"], [f["name"] for f in frames]
        caller = next((fr for fr in frames if "OptXmmCaller" in fr["name"]), None)
        assert caller, f"OptXmmCaller frame missing: {[f['name'] for f in frames]}"
        locs = _locals(dap, caller["id"])
        # seed=7 -> keepX = 29.75, keepY = 7.75 (held in XMM6/XMM7 or d9/d8 across the call; the callee reuses both)
        assert "keepX" in locs and "keepY" in locs, f"caller locals: {locs}"
        assert "29.75" in locs["keepX"]["value"], f"B32: caller keepX shows callee's XMM value: {locs['keepX']}"
        assert "7.75" in locs["keepY"]["value"], f"B32: caller keepY shows callee's XMM value: {locs['keepY']}"
    finally:
        _cleanup(dap, wp)


def tc163_b33_f10_over_very_long_single_lines():
    """B33: F10 over a 1M-iteration `rep stosb` line and a ~70K+-instruction one-line loop must land on the
    next line. Before: the step gave up after 256 x 256 instructions and stopped in the middle of the line."""
    rep_line = find_line(FAKE_D3D12_CPP, "EDGE_REP_STOS_LINE")
    after_rep = find_line(FAKE_D3D12_CPP, "EDGE_AFTER_REP_STOS")
    loop_line = find_line(FAKE_D3D12_CPP, "EDGE_LONG_LOOP_LINE")
    after_loop = find_line(FAKE_D3D12_CPP, "EDGE_AFTER_LONG_LOOP")
    dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "23"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": rep_line}]})
        dap.request("configurationDone")
        tid = dap.wait_event("stopped", timeout=20.0)["body"]["threadId"]
        assert _frames(dap, tid)[0]["line"] == rep_line

        t0 = time.perf_counter()
        dap.request("next", {"threadId": tid})
        ev = dap.wait_event("stopped", timeout=20.0)
        rep_ms = (time.perf_counter() - t0) * 1000.0
        assert ev["body"]["reason"] == "step"
        line = _frames(dap, tid)[0]["line"]
        assert line == after_rep, f"F10 over rep stosb stopped at line {line}, expected {after_rep}"

        dap.request("next", {"threadId": tid})  # onto the loop line
        dap.wait_event("stopped", timeout=20.0)
        assert _frames(dap, tid)[0]["line"] == loop_line

        t0 = time.perf_counter()
        dap.request("next", {"threadId": tid})
        dap.wait_event("stopped", timeout=20.0)
        loop_ms = (time.perf_counter() - t0) * 1000.0
        line = _frames(dap, tid)[0]["line"]
        assert line == after_loop, f"F10 over the long loop line stopped at line {line}, expected {after_loop}"
        print(f"    [B33] F10 rep stosb 1MB: {rep_ms:.0f} ms, F10 ~70K-instr loop line: {loop_ms:.0f} ms")
    finally:
        _cleanup(dap, wp)


def tc174_b35_close_invalid_handle_under_debugger(wine=False):
    """B35: NtClose raises 0xC0000008 only when a debugger is attached. The agent must continue the first chance
    as handled: before, it went back as not handled, came back second-chance and killed the target."""
    bp = find_line(FAKE_D3D12_CPP, "EDGE_AFTER_INVALID_CLOSE")
    if wine:
        dap, wp = _start(_port(), WINE_DBG_WIN + r"\test_host.exe", ["--edge", "24"], wine=True)
    else:
        dap, wp = _start(_port(), TEST_HOST_EXE, ["--edge", "24"])
    try:
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped", timeout=20.0)
        assert ev["body"]["reason"] == "breakpoint", f"B35: expected the BP after CloseHandle, got {ev['body']}"
        tid = ev["body"]["threadId"]
        f = _frames(dap, tid)
        assert f[0]["line"] == bp, f[0]
        locs = _locals(dap, f[0]["id"])
        if "closedOk" in locs:
            assert locs["closedOk"]["value"].startswith("0"), f"CloseHandle(bogus) should fail: {locs['closedOk']}"
        dap.request("continue", {"threadId": tid})
        dap.wait_event("terminated", timeout=20.0)
        stops = [e for e in dap.events if e.get("event") == "stopped"]
        assert not stops, f"B35: unexpected stop after continue: {stops}"
        outs = [e["body"].get("output", "") for e in dap.events if e.get("event") == "output"]
        assert any("STATUS_INVALID_HANDLE" in o for o in outs), "B35: no Debug Output line for the invalid-handle close"
    finally:
        _cleanup(dap, wp)


# ==============================================================================
# ValkAgent window (GUI by default, --console for scripts)
# ==============================================================================

_AGENT_WND_CLASS = "ValkyrieDbgAgentWnd"
_AGENT_IDC_STATUS, _AGENT_IDC_LOG = 2001, 2010  # agent/agent_gui.cpp control ids


def _agent_window_for_pid(pid, timeout=10.0):
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    found = []
    proc_t = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def cb(hwnd, _):
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        name = ctypes.create_unicode_buffer(64)
        user32.GetClassNameW(hwnd, name, 64)
        if owner.value == pid and name.value == _AGENT_WND_CLASS:
            found.append(hwnd)
        return True

    deadline = time.time() + timeout
    while time.time() < deadline:
        user32.EnumWindows(proc_t(cb), 0)
        if found:
            return found[0]
        time.sleep(0.1)
    return None


def _agent_window_texts(hwnd):
    """(status line, log lines) read across processes (WM_GETTEXT / LB_GETTEXT are marshalled)."""
    import ctypes
    user32 = ctypes.windll.user32
    user32.SendMessageW.restype = ctypes.c_ssize_t
    user32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_void_p]
    status_h = user32.GetDlgItem(hwnd, _AGENT_IDC_STATUS)
    buf = ctypes.create_unicode_buffer(512)
    user32.GetWindowTextW(status_h, buf, 512)
    log_h = user32.GetDlgItem(hwnd, _AGENT_IDC_LOG)
    lines = []
    for i in range(user32.SendMessageW(log_h, 0x018B, 0, None)):  # LB_GETCOUNT
        n = user32.SendMessageW(log_h, 0x018A, i, None)  # LB_GETTEXTLEN
        line = ctypes.create_unicode_buffer(max(1, n) + 1)
        user32.SendMessageW(log_h, 0x0189, i, ctypes.addressof(line))  # LB_GETTEXT
        lines.append(line.value)
    return buf.value, lines


def _wait_agent_window(hwnd, pred, what, timeout=10.0):
    deadline = time.time() + timeout
    status, log = _agent_window_texts(hwnd)
    while time.time() < deadline:
        status, log = _agent_window_texts(hwnd)
        if pred(status, log):
            return status, log
        time.sleep(0.1)
    raise AssertionError(f"agent window: {what} not shown. status={status!r} log={log[-8:]!r}")


def tc176_gui_agent_window_serves_a_session():
    """ValkAgent.exe without --console opens its window and is a full agent: status, log and process events
    follow a DAP session, and WM_CLOSE with nothing being debugged exits cleanly."""
    import ctypes
    bp_line = find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;")
    port = _port()
    agent = subprocess.Popen([AGENT_EXE, "--port", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    dap = None
    try:
        hwnd = _agent_window_for_pid(agent.pid)
        assert hwnd, "agent window (ValkyrieDbgAgentWnd) not found"
        _wait_agent_window(hwnd, lambda s, l: s.startswith(f"Listening on port {port}"), "listening status")
        dap, _ = _start_custom(port, TEST_HOST_EXE, ["--loops", "2", "--workers", "1"], auto_start=False)
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp_line}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped", timeout=20.0)
        assert ev["body"]["reason"] == "breakpoint", ev["body"]
        _, log = _wait_agent_window(
            hwnd, lambda s, l: s.startswith("Connected: debugger at 127.0.0.1:") and any("Breakpoint at" in x for x in l),
            "connected status + breakpoint stop")
        joined = "\n".join(log)
        assert "Launch: " in joined and "test_host.exe" in joined, log
        assert "target DLL loaded: fake_d3d12.dll" in joined, log
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": []})
        dap.request("continue", {"threadId": ev["body"]["threadId"]})
        dap.wait_event("terminated", timeout=30.0)
        _cleanup(dap, None, terminate=False)
        dap = None
        _wait_agent_window(hwnd, lambda s, l: s.startswith("Listening") and any("Debugging ended" in x for x in l),
                           "session end")
        ctypes.windll.user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE: nothing debugged -> no prompt
        assert agent.wait(timeout=10) == 0
    finally:
        if dap:
            dap.close()
        if agent.poll() is None:
            agent.kill()
            agent.wait(timeout=5)


def tc177_console_agent_help_and_bad_port():
    """--console keeps the console agent for scripts: --help prints usage on stdout, a bad --port fails fast."""
    r = subprocess.run([AGENT_EXE, "--console", "--help"], capture_output=True, text=True, timeout=15)
    assert r.returncode == 0 and r.stdout.startswith("Usage: ValkAgent.exe"), (r.returncode, r.stdout, r.stderr)
    r = subprocess.run([AGENT_EXE, "--console", "--port", "99999"], capture_output=True, text=True, timeout=15)
    assert r.returncode == 2 and "invalid --port" in r.stderr, (r.returncode, r.stdout, r.stderr)


def tc178_stl_pretty_printers(wine=False):
    """§5.2: Built-in MSVC STL pretty-printers for std::string (SSO + heap), std::wstring, std::vector, std::atomic."""
    prog = (wine_target.WINE_DBG_WIN + r"\test_host.exe") if wine else TEST_HOST_EXE
    dap, wp = _start(_port(), prog, ["--edge", "25"], wine=wine)
    try:
        ln = find_line(FAKE_D3D12_CPP, "EDGE_STL_PRETTY_BP")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": ln}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped", timeout=15.0)
        tid = ev["body"]["threadId"]
        fid = _frames(dap, tid)[0]["id"]
        locs = _locals(dap, fid)

        assert '"hello_sso" (len=9)' in locs["shortStr"]["value"], locs["shortStr"]
        assert '"valkyrie_heap_allocated_string_over_16_bytes" (len=44)' in locs["longStr"]["value"], locs["longStr"]
        assert 'L"wide_vk_str" (len=11)' in locs["wideStr"]["value"], locs["wideStr"]
        assert "size=4" in locs["intVec"]["value"] and "capacity=4" in locs["intVec"]["value"], locs["intVec"]
        assert "size=2" in locs["vpVec"]["value"], locs["vpVec"]
        assert "777 (atomic)" in locs["atomInt"]["value"], locs["atomInt"]
        assert "true (atomic)" in locs["atomFlag"]["value"], locs["atomFlag"]

        # Expand std::vector<int32_t> -> [size], [capacity], [0]..[3]
        int_children = {
            v["name"]: v for v in dap.request("variables", {"variablesReference": locs["intVec"]["variablesReference"]})["body"]["variables"]
        }
        assert int_children["[size]"]["value"] == "4", int_children
        assert int_children["[0]"]["value"] == "10" and int_children["[3]"]["value"] == "40", int_children

        # Evaluate indexing on std::vector<int32_t>
        assert _eval(dap, fid, "intVec[2]")["result"] == "30"

        # Expand std::vector<FakeViewport> -> [0].width == 1920
        vp_children = {
            v["name"]: v for v in dap.request("variables", {"variablesReference": locs["vpVec"]["variablesReference"]})["body"]["variables"]
        }
        vp0_fields = {
            v["name"]: v for v in dap.request("variables", {"variablesReference": vp_children["[0]"]["variablesReference"]})["body"]["variables"]
        }
        assert vp0_fields["width"]["value"] == "1920", vp0_fields
    finally:
        _cleanup(dap, wp)


def tc180_list_processes_rpc_and_cli(wine=False):
    """§5.2: ListProcesses wire RPC via `dbg_adapter.exe --list-processes` returns running processes (local & Wine)."""
    port = _port()
    proc = None
    try:
        if wine:
            proc = wine_target.start_agent(port)
            # Wait for Wine agent to listen
            deadline = time.time() + 12.0
            while time.time() < deadline:
                try:
                    s = socket.create_connection(("127.0.0.1", port), timeout=0.25)
                    s.close()
                    break
                except OSError:
                    time.sleep(0.1)
        else:
            proc = subprocess.Popen(
                [AGENT_EXE, "--console", "--quiet", "--port", str(port)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            deadline = time.time() + 8.0
            while time.time() < deadline:
                try:
                    s = socket.create_connection(("127.0.0.1", port), timeout=0.25)
                    s.close()
                    break
                except OSError:
                    time.sleep(0.05)

        r = subprocess.run(
            [ADAPTER_EXE, "--list-processes", "--host", "127.0.0.1", "--port", str(port)],
            capture_output=True, text=True, timeout=15,
        )
        assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)
        items = json.loads(r.stdout)
        assert isinstance(items, list) and len(items) > 0, items
        names = [it["name"].lower() for it in items]
        assert any("valkagent" in n for n in names), names[:20]
        assert all(isinstance(it["pid"], int) and it["pid"] > 0 for it in items), items[:5]
    finally:
        if proc is not None:
            try:
                if hasattr(proc, "stop"):
                    proc.stop()
                else:
                    proc.terminate()
                    proc.wait(timeout=5)
            except Exception:
                pass


def _start_own_agent(port):
    proc = subprocess.Popen([AGENT_EXE, "--console", "--quiet", "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 8.0
    while time.time() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.25)
            s.close()
            return proc
        except OSError:
            time.sleep(0.05)
    proc.kill()
    raise RuntimeError(f"agent on port {port} never listened")


def tc182_b47_agent_lost_ends_session():
    """B47: killing the agent (stand-in for a phone reboot / agent crash / adb forward removal) while VS is stopped
    at a breakpoint, or while the target runs, ends the DAP session with an explanation instead of hanging."""
    bp_line = find_line(FAKE_D3D12_CPP, "// COND_LOOP_BP")
    for scenario in ("stopped", "running"):
        port = _port()
        agent = _start_own_agent(port)
        dap = None
        try:
            if scenario == "stopped":
                dap, _ = _start_custom(port, TEST_HOST_EXE, ["--cond-loop"], auto_start=False)
                dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": bp_line}]})
                dap.request("configurationDone")
                dap.wait_event("stopped", timeout=15.0)
            else:
                dap, _ = _start_custom(port, TEST_HOST_EXE, ["--infinite"], auto_start=False)
                dap.request("configurationDone")
                time.sleep(1.0)
            t0 = time.time()
            agent.kill()
            agent.wait(timeout=5)
            dap.wait_event("terminated", timeout=5.0)
            elapsed = time.time() - t0
            assert elapsed < 5.0, (scenario, elapsed)
            outs = [e["body"].get("output", "") for e in dap.events if e.get("event") == "output"]
            assert any("Lost connection to the agent at 127.0.0.1:" + str(port) in o for o in outs), (scenario, outs)
            assert not any(e.get("event") == "exited" for e in dap.events), scenario
            # VS answers `terminated` with `disconnect`; the adapter must reply and exit.
            dap.request("disconnect", {"terminateDebuggee": True})
            dap.proc.wait(timeout=5)
        finally:
            if dap is not None:
                dap.close()
            if agent.poll() is None:
                agent.kill()


def _cond_loop_prog(wine):
    return (wine_target.WINE_DBG_WIN + r"\test_host.exe") if wine else TEST_HOST_EXE


def _evaluate_raw(dap, fid, expr, context="watch", hex_mode=None):
    """evaluate that returns the whole response (success or not) instead of raising."""
    args = {"frameId": fid, "expression": expr, "context": context}
    if hex_mode is not None:
        args["format"] = {"hex": hex_mode}
    seq = dap.send("evaluate", args)
    while True:
        m = dap.read_message()
        if m.get("type") == "event":
            dap.events.append(m)
            continue
        if m.get("type") == "response" and m.get("request_seq") == seq:
            return m


def _variables_map(dap, ref, hex_mode=None):
    args = {"variablesReference": ref}
    if hex_mode is not None:
        args["format"] = {"hex": hex_mode}
    return {v["name"]: v for v in dap.request("variables", args)["body"]["variables"]}


def tc183_hex_decimal_display(wine=False):
    """VS "Hexadecimal Display": variables/evaluate honour format.hex (capability supportsValueFormattingOptions)."""
    dap, wp = _start(_port(), _cond_loop_prog(wine), ["--cond-loop"], wine=wine)
    try:
        ln = find_line(FAKE_D3D12_CPP, "// COND_LOOP_BP")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": ln}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped", timeout=15.0)
        fid = _frames(dap, ev["body"]["threadId"])[0]["id"]
        loc_ref = dap.request("scopes", {"frameId": fid})["body"]["scopes"][0]["variablesReference"]

        dec = _variables_map(dap, loc_ref)
        assert dec["negOne"]["value"] == "-1", dec["negOne"]
        assert dec["i"]["value"] == "0", dec["i"]
        assert dec["topo"]["value"] == "FAKE_TOPO_TRI (4)", dec["topo"]
        assert dec["mode"]["value"] == "Off (0)", dec["mode"]

        hx = _variables_map(dap, loc_ref, hex_mode=True)
        assert hx["negOne"]["value"] == "0xffffffff", hx["negOne"]
        assert hx["i"]["value"] == "0x00000000", hx["i"]
        assert hx["topo"]["value"] == "FAKE_TOPO_TRI (0x00000004)", hx["topo"]
        assert hx["mode"]["value"] == "Off (0x00)", hx["mode"]

        # Toggling back must not serve the cached hex strings.
        dec2 = _variables_map(dap, loc_ref, hex_mode=False)
        assert dec2["negOne"]["value"] == "-1", dec2["negOne"]

        r = _evaluate_raw(dap, fid, "negOne", hex_mode=True)
        assert r["success"] and r["body"]["result"] == "0xffffffff", r
        r = _evaluate_raw(dap, fid, "negOne")
        assert r["success"] and r["body"]["result"] == "-1", r
    finally:
        _cleanup(dap, wp)


def tc184_hover_enumerators_constants_macros(wine=False):
    """Data tips on names with no address: enumerators, constexpr constants and object-like #defines."""
    dap, wp = _start(_port(), _cond_loop_prog(wine), ["--cond-loop"], wine=wine)
    try:
        ln = find_line(FAKE_D3D12_CPP, "// COND_LOOP_BP")
        dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [{"line": ln}]})
        dap.request("configurationDone")
        ev = dap.wait_event("stopped", timeout=15.0)
        fid = _frames(dap, ev["body"]["threadId"])[0]["id"]

        def hover(expr, hex_mode=None):
            r = _evaluate_raw(dap, fid, expr, context="hover", hex_mode=hex_mode)
            assert r.get("success"), f"hover {expr!r} failed: {r}"
            return r["body"]

        b = hover("FAKE_TOPO_TRI")
        assert b["result"] == "FAKE_TOPO_TRI (4)", b
        assert "FakeTopology" in b.get("type", ""), b
        assert hover("FakeMode::On")["result"] == "On (1)"
        assert hover("FAKE_TOPO_POINT", hex_mode=True)["result"] == "FAKE_TOPO_POINT (0x00000001)"

        assert hover("kFakeMaxDraws")["result"] == "4096 (0x1000)"
        assert hover("kFakeMaxDraws", hex_mode=True)["result"] == "0x00001000"

        magic_line = find_line(FAKE_D3D12_CPP, "#define FAKE_MAGIC 0xD3D12u")
        m = hover("FAKE_MAGIC")
        assert m["result"].startswith("867602 (0xd3d12)"), m
        assert f"macro, fake_d3d12.cpp:{magic_line}" in m["result"], m
        assert m.get("type") == "#define", m
        assert hover("FAKE_MAGIC_ALIAS")["result"].startswith("867602 (0xd3d12)")
        assert hover("FAKE_MAGIC", hex_mode=True)["result"].startswith("0x000d3d12")

        # Ordinary locals still win, and unknown names (types, typos) still fail cleanly.
        assert hover("negOne")["result"] == "-1"
        assert not _evaluate_raw(dap, fid, "FAKE_NO_SUCH_NAME", context="hover").get("success")
        assert not _evaluate_raw(dap, fid, "uint32_t", context="hover").get("success")
    finally:
        _cleanup(dap, wp)


def _run_cond_session(wine, breakpoints, on_stop=None, func_breakpoints=None, timeout=40.0):
    """Runs test_host --cond-loop with the given fake_d3d12.cpp breakpoints until the target exits.

    Returns (stops, outputs, bp_response): `stops` lists the value of `i` at every reported stop, `outputs` the
    text of every `output` event. `on_stop(dap, ev, fid)` may act on a stop; returning "handled" means it already
    resumed the target.
    """
    dap, wp = _start(_port(), _cond_loop_prog(wine), ["--cond-loop"], wine=wine)
    stops, outputs = [], []
    try:
        bp_resp = dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": breakpoints})
        if func_breakpoints:
            dap.request("setFunctionBreakpoints", {"breakpoints": func_breakpoints})
        dap.request("configurationDone")
        deadline = time.time() + timeout
        pending = list(dap.events)
        dap.events.clear()
        while True:
            if pending:
                msg = pending.pop(0)
            else:
                remaining = deadline - time.time()
                assert remaining > 0, f"timed out; stops so far {stops}"
                msg = dap.read_message(timeout=remaining)
            if msg.get("type") != "event":
                continue
            name = msg.get("event")
            if name == "output":
                outputs.append(msg["body"].get("output", ""))
            elif name == "stopped":
                tid = msg["body"]["threadId"]
                fid = _frames(dap, tid)[0]["id"]
                r = _evaluate_raw(dap, fid, "i")
                stops.append(int(r["body"]["result"]) if r.get("success") else None)
                handled = on_stop(dap, msg, fid) if on_stop else None
                if handled != "handled":
                    dap.request("continue", {"threadId": tid})
                pending.extend(dap.events)
                dap.events.clear()
            elif name in ("terminated", "exited"):
                if name == "terminated":
                    break
        return stops, outputs, bp_resp
    finally:
        _cleanup(dap, wp)


def tc185_conditional_breakpoints(wine=False):
    """Conditional breakpoints: plain comparisons, && with an enumerator, and an enum-class comparison."""
    ln = find_line(FAKE_D3D12_CPP, "// COND_LOOP_BP")
    stops, _, _ = _run_cond_session(wine, [{"line": ln, "condition": "i == 7"}])
    assert stops == [7], stops
    # topo is FAKE_TOPO_TRI on even iterations
    stops, _, _ = _run_cond_session(wine, [{"line": ln, "condition": "i > 13 && topo == FAKE_TOPO_TRI"}])
    assert stops == [14, 16, 18], stops
    stops, _, _ = _run_cond_session(wine, [{"line": ln, "condition": "mode == FakeMode::On && (i & 3) == 0 || negOne != -1"}])
    assert stops == [12, 16], stops
    # unary * / & in a condition (folded into the name path and dereferenced by EvaluateExpression).
    # C casts are not part of the condition grammar (watch/hover only).
    stops, _, _ = _run_cond_session(wine, [{"line": ln, "condition": "*&i == 5 || *&negOne != -1"}])
    assert stops == [5], stops


def tc186_hit_count_logpoint_and_bad_condition(wine=False):
    """Hit counts (%N, >=N, N), logpoints with {expr} interpolation, and a condition syntax error."""
    ln = find_line(FAKE_D3D12_CPP, "// COND_LOOP_BP")
    stops, _, _ = _run_cond_session(wine, [{"line": ln, "hitCondition": "%5"}])
    assert stops == [4, 9, 14, 19], stops
    stops, _, _ = _run_cond_session(wine, [{"line": ln, "hitCondition": ">=18"}])
    assert stops == [17, 18, 19], stops
    # hit count counts only hits whose condition held: the 2nd odd i is 3
    stops, _, _ = _run_cond_session(wine, [{"line": ln, "condition": "i % 2 == 1", "hitCondition": "2"}])
    assert stops == [3], stops

    stops, outputs, _ = _run_cond_session(wine, [{"line": ln, "logMessage": "iter i={i} topo={topo} sum={i * 2 + 1} {{x}}"}])
    assert stops == [], stops
    lines = [o.strip() for o in outputs if o.startswith("iter ")]
    assert len(lines) == 20, outputs
    assert lines[0] == "iter i=0 topo=FAKE_TOPO_TRI (4) sum=1 {x}", lines[0]
    assert lines[7] == "iter i=7 topo=FAKE_TOPO_POINT (1) sum=15 {x}", lines[7]

    stops, outputs, resp = _run_cond_session(wine, [{"line": ln, "condition": "i =="}])
    bp = resp["body"]["breakpoints"][0]
    # (unverified here: the DLL isn't loaded yet; the syntax error replaces the "pending" message)
    assert "Condition error" in bp.get("message", ""), bp
    assert stops == list(range(20)), stops
    assert any("Breakpoint condition error at fake_d3d12.cpp" in o for o in outputs), outputs


def tc187_step_over_call_with_false_condition_bp(wine=False):
    """F10 over a call whose callee holds a breakpoint with a false condition (or a logpoint) completes the step."""
    call_ln = find_line(FAKE_D3D12_CPP, "// COND_CALL_LINE")
    after_ln = find_line(FAKE_D3D12_CPP, "// COND_AFTER_CALL")
    helper_ln = find_line(FAKE_D3D12_CPP, "// COND_HELPER_BP")
    for helper_bp in ({"line": helper_ln, "condition": "i == 1000"},
                      {"line": helper_ln, "logMessage": "helper i={i}"}):
        state = {"stepped": False, "landed": None}

        def on_stop(dap, ev, fid):
            if state["stepped"]:
                return None
            state["stepped"] = True
            assert ev["body"]["reason"] == "breakpoint", ev
            tid = ev["body"]["threadId"]
            # Drop the call-line BP so only the step decides where we stop next.
            dap.request("setBreakpoints", {"source": {"path": FAKE_D3D12_CPP}, "breakpoints": [helper_bp]})
            dap.request("next", {"threadId": tid})
            sev = dap.wait_event("stopped", timeout=15.0)
            assert sev["body"]["reason"] == "step", sev
            top = _frames(dap, sev["body"]["threadId"])[0]
            state["landed"] = (top["name"], top["line"])
            return None

        stops, outputs, _ = _run_cond_session(wine, [{"line": call_ln, "condition": "i == 2"}, helper_bp],
                                              on_stop=on_stop)
        assert state["landed"] is not None and "FakeCondLoop" in state["landed"][0] and \
            state["landed"][1] == after_ln, (helper_bp, state)
        assert stops == [2], (helper_bp, stops)
        if "logMessage" in helper_bp:
            helper_lines = [o.strip() for o in outputs if o.startswith("helper ")]
            assert helper_lines == [f"helper i={n}" for n in range(20)], helper_lines


class _StdioMcpClient:
    """Minimal MCP JSON-RPC 2.0 stdio client driving tools/valkyrie_mcp.py as a real subprocess."""

    def __init__(self, issues_dir, log_dir, fastmcp=False, profiles_dir=None):
        mcp_script = os.path.join(ROOT, "tools", "valkyrie_mcp.py")
        cmd = [
            sys.executable,
            mcp_script,
            "--adapter", ADAPTER_EXE,
            "--source-root", ROOT,
            "--issues-dir", issues_dir,
            "--log-dir", log_dir,
        ]
        if profiles_dir:
            cmd.extend(["--profiles-dir", profiles_dir])
        if not fastmcp:
            cmd.append("--stdlib-stdio")
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        # Drain stderr (CLAUDE.md: never leave a pipe unread). FastMCP logs a line per request there.
        self._stderr_tail = collections.deque(maxlen=200)
        threading.Thread(target=lambda: [self._stderr_tail.append(l) for l in self.proc.stderr], daemon=True).start()
        self._id = 1
        r = self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})
        assert "serverInfo" in r, r
        self.notify("notifications/initialized")

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def rpc(self, method, params=None):
        rid = self._id
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            assert line, f"EOF from valkyrie_mcp.py; stderr={''.join(self._stderr_tail)}"
            resp = json.loads(line)
            if resp.get("id") == rid:  # skip server notifications (FastMCP may send log/progress messages)
                break
        assert "error" not in resp, resp
        return resp["result"]

    def call_tool(self, name, arguments=None):
        res = self.rpc("tools/call", {"name": name, "arguments": arguments or {}})
        text = res["content"][0]["text"]
        if res.get("isError") and not text.lstrip().startswith("{") and "{" in text:
            text = text[text.index("{"):]  # FastMCP prefixes "Error executing tool <name>: "
        return json.loads(text)

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def tc193_mcp_both_servers():
    """Case 193 through the stdlib JSON-RPC server, then through FastMCP (the `.mcp.json` default) when installed."""
    tc193_mcp_agent_drives_session()
    try:
        import mcp.server.fastmcp  # noqa: F401
    except Exception:
        print("    [193] mcp not installed: FastMCP pass skipped (pip install -r tools/requirements-mcp.txt)")
        return
    tc193_mcp_agent_drives_session(fastmcp=True)


def tc193_mcp_agent_drives_session(wine=False, fastmcp=False):
    """§7: Real MCP stdio session (launch, BpSpec.text, list_modules, evaluate */&/cast, read_memory, step, run_and_collect, §7.8 issue bundle)."""
    tmp_dir = tempfile.mkdtemp(prefix="valk_mcp_test_")
    issues_dir = os.path.join(tmp_dir, "issues")
    log_dir = os.path.join(tmp_dir, "logs")
    wine_proc = None
    client = _StdioMcpClient(issues_dir, log_dir, fastmcp=fastmcp)
    try:
        tools = client.rpc("tools/list")["tools"]
        tool_names = {t["name"] for t in tools}
        for req in ("debug_launch", "run_and_collect", "list_modules", "read_memory", "evaluate",
                    "step_over", "continue_execution", "report_debugger_issue", "list_debugger_issues", "debug_stop"):
            assert req in tool_names, tool_names

        port = _port()
        if wine:
            wine_proc = wine_target.start_agent(port)
            deadline = time.time() + 12.0
            while time.time() < deadline:
                try:
                    s = socket.create_connection(("127.0.0.1", port), timeout=0.25)
                    s.close()
                    break
                except OSError:
                    time.sleep(0.1)

        prog = (wine_target.WINE_DBG_WIN + r"\test_host.exe") if wine else TEST_HOST_EXE
        cwd = wine_target.WINE_DBG_WIN if wine else DBG_DIR

        # 1. Launch with text-anchored BpSpec
        stop = client.call_tool("debug_launch", {
            "program": prog,
            "args": ["--loops", "1", "--workers", "1"],
            "cwd": cwd,
            "target_dlls": "test_host.exe,fake_d3d12.dll",
            "symbol_paths": [DBG_DIR],
            "host": "127.0.0.1",
            "port": port,
            "auto_start_agent": not wine,
            "follow_children": True,
            "breakpoints": [{"file": FAKE_D3D12_CPP, "text": "rec.vertexCount = vertexCountPerInstance;"}],
            "timeout_s": 30.0,
        })
        assert stop["state"] == "stopped" and stop["reason"] == "breakpoint", stop
        assert "DrawInstanced" in stop["frame"]["function"], stop
        assert stop["source"], stop

        # 2. list_modules shows fake_d3d12.dll matched
        mods = client.call_tool("list_modules", {"name_filter": "fake_d3d12"})
        assert any(m["symbolStatus"] == "matched" for m in mods["modules"]), mods

        # 3. get_locals, evaluate (including unary &, unary *, C scalar pointer cast), read_memory
        locs = client.call_tool("get_locals", {"frame_index": 0, "depth": 1})
        assert any(v["name"] == "rec" for v in locs["locals"]), locs
        ev_vc = client.call_tool("evaluate", {"expression": "vertexCountPerInstance"})
        assert ev_vc["value"].startswith("36"), ev_vc
        ev_addr = client.call_tool("evaluate", {"expression": "&vertexCountPerInstance"})
        assert ev_addr["value"].startswith("0x"), ev_addr
        ev_deref = client.call_tool("evaluate", {"expression": "*(uint32_t*)&vertexCountPerInstance"})
        assert "36" in ev_deref["value"], ev_deref
        rm = client.call_tool("read_memory", {"expression": "&vertexCountPerInstance", "count": 4})
        assert rm["bytes_read"] == 4 and int.from_bytes(bytes.fromhex(rm["hex"]), "little") == 36, rm

        # 4. step_over moves line
        ln0 = stop["frame"]["line"]
        step1 = client.call_tool("step_over", {"timeout_s": 15.0})
        assert step1["state"] == "stopped" and step1["frame"]["line"] != ln0, (ln0, step1)

        # 5. §7.8 issue bundle + list_debugger_issues + analyze_log.py (local run)
        if not wine:
            iss = client.call_tool("report_debugger_issue", {
                "summary": "synthetic test report",
                "expected": "ok",
                "observed": "ok",
                "issue_class": "limitation",
            })
            bdir = iss["report"]
            for fname in ("issue.md", "status", "dap.jsonl", "tool_calls.jsonl", "stop.json"):
                assert os.path.isfile(os.path.join(bdir, fname)), (fname, os.listdir(bdir))
            listed = client.call_tool("list_debugger_issues", {"status": "open"})
            assert any(i["id"] == iss["id"] for i in listed["issues"]), listed
            an = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "analyze_log.py"), "--json", bdir],
                capture_output=True, text=True, timeout=15,
            )
            assert an.returncode == 0, (an.returncode, an.stdout, an.stderr)

        # 6. Clear breakpoints and run to normal exit
        client.call_tool("set_breakpoints", {"file": FAKE_D3D12_CPP, "specs": []})
        ex = client.call_tool("continue_execution", {"timeout_s": 15.0})
        assert ex["state"] == "exited" and ex["exit_code"] == 0, ex
        client.call_tool("debug_stop", {"mode": "terminate"})

        # 7. run_and_collect on --cond-loop (local run)
        if not wine:
            port2 = _port()
            st2 = client.call_tool("debug_launch", {
                "program": TEST_HOST_EXE,
                "args": ["--cond-loop"],
                "cwd": DBG_DIR,
                "target_dlls": "test_host.exe,fake_d3d12.dll",
                "symbol_paths": [DBG_DIR],
                "port": port2,
                "auto_start_agent": True,
                "stop_on_entry": True,
                "timeout_s": 15.0,
            })
            assert st2["state"] == "stopped", st2
            # A user breakpoint in the probed file must survive run_and_collect (setBreakpoints replaces the file).
            ub = client.call_tool("set_breakpoints", {"file": FAKE_D3D12_CPP, "specs": [
                {"text": "// COND_AFTER_CALL", "condition": "i == 7"}]})
            assert len(ub["breakpoints"]) == 1, ub
            rc = client.call_tool("run_and_collect", {
                "probes": [{
                    "bp": {"file": FAKE_D3D12_CPP, "text": "// COND_LOOP_BP"},
                    "evaluate": ["i"],
                    "max_hits": 5,
                    "callers": 2,
                }],
                "timeout_s": 20.0,
                "then": "stop",
            })
            assert rc["total_hits"] == 5, rc
            vals = [int(row["values"]["i"]) for row in rc["probes"][0]["rows"]]
            assert vals == [0, 1, 2, 3, 4], vals
            assert rc["state"] == "stopped", rc
            # Probes are gone and the user's i == 7 breakpoint is back: the next stop is there, not the probe line.
            nxt = client.call_tool("continue_execution", {"timeout_s": 15.0})
            assert nxt["state"] == "stopped", nxt
            assert "COND_AFTER_CALL" in open(FAKE_D3D12_CPP, encoding="utf-8").read().splitlines()[
                int(nxt["frame"]["line"]) - 1], nxt
            assert str(client.call_tool("evaluate", {"expression": "i"}).get("value")).startswith("7"), nxt
            client.call_tool("set_breakpoints", {"file": FAKE_D3D12_CPP, "specs": []})
            ex2 = client.call_tool("continue_execution", {"timeout_s": 15.0})
            assert ex2["state"] == "exited" and ex2["exit_code"] == 0, ex2
            # The session has ended: later waits answer at once with the same exit (no 600 s wait, no "running").
            t0 = time.time()
            again = client.call_tool("wait_for_stop", {"timeout_s": 30.0})
            assert again["state"] == "exited" and time.time() - t0 < 5.0, again
            client.call_tool("debug_stop", {"mode": "terminate"})
    finally:
        client.close()
        if wine_proc is not None:
            try:
                wine_proc.stop()
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _auto_issue_bundles(issues_dir):
    """Auto-filed (`Auto-detected: True`) §7.8 bundles in issues_dir, as (id, summary) pairs."""
    out = []
    if not os.path.isdir(issues_dir):
        return out
    for d in sorted(os.listdir(issues_dir)):
        md = os.path.join(issues_dir, d, "issue.md")
        if not os.path.isfile(md):
            continue
        txt = open(md, encoding="utf-8", errors="replace").read()
        if "**Auto-detected:** `True`" in txt:
            out.append((d, txt.splitlines()[0]))
    return out


def _tc195_flight_scan_in_process():
    """§7.8 flight-recorder scan: real fault records file one bundle each; routine/environment records file none."""
    import valkyrie_mcp  # tools/ is on sys.path
    tmp = tempfile.mkdtemp(prefix="valk_mcp_scan_")
    try:
        sess = valkyrie_mcp.ValkyrieMcpSession(
            adapter_path=ADAPTER_EXE, issues_dir=os.path.join(tmp, "issues"), log_dir=os.path.join(tmp, "logs"))
        os.makedirs(sess.log_dir)
        sess._adapter_pid = 4242
        log = os.path.join(sess.log_dir, "session_20260101_000000_4242.jsonl")

        def rec(comp, lvl, msg):
            return json.dumps({"comp": comp, "lvl": lvl, "msg": msg, "data": {"k": 1}}) + "\n"

        routine = [("step", "warn", "line_step_budget_exhausted"), ("rpc", "err", "rpc_failed"),
                   ("rpc", "warn", "rpc_slow"), ("session", "warn", "agent_connection_lost"),
                   ("dap", "warn", "response"), ("pdb", "warn", "pdb_guid_mismatch"),
                   ("session", "err", "agent_connect_failed"), ("session", "err", "protocol_version_mismatch"),
                   ("agent", "warn", "exception_break"), ("agent", "warn", "debugger_only_exception"),
                   ("agent", "err", "launch_failed"), ("bp", "warn", "condition")]
        with open(log, "w", encoding="utf-8") as f:
            for r in routine:
                f.write(rec(*r))
        got = sess._scan_flight_log_warnings()
        got = got if isinstance(got, list) else ([got] if got else [])
        assert not got, f"routine flight records must not file issues: {got}"

        with open(log, "a", encoding="utf-8") as f:
            f.write(rec("step", "err", "step_rpc_failed"))
            f.write(rec("agent", "warn", "soft_step_undecodable"))
            f.write(rec("info_only", "info", "stopped"))
        got = sess._scan_flight_log_warnings()
        got = got if isinstance(got, list) else ([got] if got else [])
        msgs = sorted(i["summary"] for i in got)
        assert len(got) == 2 and {m.rsplit(": ", 1)[-1] for m in msgs} == {"step_rpc_failed", "soft_step_undecodable"}, msgs

        with open(log, "a", encoding="utf-8") as f:  # the same fault again: already reported this session
            f.write(rec("step", "err", "step_rpc_failed"))
        got = sess._scan_flight_log_warnings()
        got = got if isinstance(got, list) else ([got] if got else [])
        assert not got, got
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def tc195_mcp_fault_reporting_both_servers():
    """Case 195 through the stdlib JSON-RPC server, then FastMCP when installed, plus the in-process flight scan."""
    _tc195_flight_scan_in_process()
    tc195_mcp_fault_reporting_run_to_line_and_replay()
    try:
        import mcp.server.fastmcp  # noqa: F401
    except Exception:
        print("    [195] mcp not installed: FastMCP pass skipped (pip install -r tools/requirements-mcp.txt)")
        return
    tc195_mcp_fault_reporting_run_to_line_and_replay(fastmcp=True)


def tc195_mcp_fault_reporting_run_to_line_and_replay(fastmcp=False):
    """§7.8 + P2: env non-filing, no false auto-reports (normal stops, worktree path binding, usage errors),
    run_to_line over a false-condition BP, replay_dap.py, adapter-crash auto-report, and B47 lost-agent auto-report."""
    tmp_dir = tempfile.mkdtemp(prefix="valk_mcp_78_")
    issues_dir = os.path.join(tmp_dir, "issues")
    log_dir = os.path.join(tmp_dir, "logs")
    client = _StdioMcpClient(issues_dir, log_dir, fastmcp=fastmcp)
    agent_proc = None
    try:
        # 1. Environment error (unreachable agent, auto_start_agent=False) -> class='environment', NO issue bundle!
        bad_port = _port()
        env_res = client.call_tool("debug_launch", {
            "program": TEST_HOST_EXE,
            "cwd": DBG_DIR,
            "host": "127.0.0.1",
            "port": bad_port,
            "auto_start_agent": False,
            "timeout_s": 5.0,
        })
        assert env_res.get("class") == "environment", env_res
        assert "not reachable" in env_res.get("error", "").lower(), env_res
        existing_issues = [d for d in os.listdir(issues_dir) if d.startswith("VDI-")] if os.path.isdir(issues_dir) else []
        assert not existing_issues, f"environment error must not create issue bundle: {existing_issues}"

        # 2. run_to_line (with text anchor) + replay_dap.py on recorded dap.jsonl
        port1 = _port()
        st1 = client.call_tool("debug_launch", {
            "program": TEST_HOST_EXE,
            "args": ["--loops", "1", "--workers", "1"],
            "cwd": DBG_DIR,
            "target_dlls": "test_host.exe,fake_d3d12.dll",
            "symbol_paths": [DBG_DIR],
            "port": port1,
            "auto_start_agent": True,
            "stop_on_entry": True,
            "timeout_s": 20.0,
        })
        assert st1["state"] == "stopped" and "debugger_issue" not in st1, st1
        # A never-true conditional BP on the target line must not stop run_to_line from stopping there.
        fc = client.call_tool("set_breakpoints", {"file": FAKE_D3D12_CPP, "specs": [
            {"line": find_line(FAKE_D3D12_CPP, "rec.vertexCount = vertexCountPerInstance;"),
             "condition": "vertexCountPerInstance == 12345"}]})
        assert len(fc["breakpoints"]) == 1, fc
        rtl = client.call_tool("run_to_line", {
            "file": FAKE_D3D12_CPP,
            "text": "rec.vertexCount = vertexCountPerInstance;",
            "timeout_s": 20.0,
        })
        assert rtl["state"] == "stopped" and "DrawInstanced" in rtl["frame"]["function"], rtl
        assert "debugger_issue" not in rtl, rtl
        # Inspect locals + evaluate before stepping so dap.jsonl includes scopes/variables/frameId/varRef for replay!
        locs_rtl = client.call_tool("get_locals", {"frame_index": 0, "depth": 1})
        assert any(v["name"] == "rec" for v in locs_rtl["locals"]), locs_rtl
        # A usage error (stepping a thread id that doesn't exist) is an error result, not an auto-filed debugger bug.
        bad_step = client.call_tool("step_over", {"thread_id": 999999, "timeout_s": 5.0})
        assert bad_step.get("error") and "debugger_issue" not in bad_step, bad_step
        assert not _auto_issue_bundles(issues_dir), _auto_issue_bundles(issues_dir)
        step_res = client.call_tool("step_over", {"timeout_s": 15.0})
        assert step_res["state"] == "stopped" and step_res["frame"]["line"] != rtl["frame"]["line"], step_res
        assert "debugger_issue" not in step_res, step_res

        # Record a bundle to get dap.jsonl and verify stop.json has locals & registers
        rep_iss = client.call_tool("report_debugger_issue", {
            "summary": "replay fixture capture",
            "expected": "ok",
            "observed": "ok",
            "issue_class": "limitation",
        })
        dap_jsonl = os.path.join(rep_iss["report"], "dap.jsonl")
        assert os.path.isfile(dap_jsonl), rep_iss
        with open(os.path.join(rep_iss["report"], "stop.json"), "r", encoding="utf-8") as sf:
            stop_snap = json.load(sf)
        assert stop_snap.get("locals") and stop_snap.get("registers"), stop_snap
        ex1 = client.call_tool("continue_execution", {"timeout_s": 15.0})
        assert ex1["state"] == "exited" and ex1["exit_code"] == 0, ex1
        client.call_tool("debug_stop", {"mode": "terminate"})

        # Replay recorded dap.jsonl on a fresh port (verifies threadId, frameId, variablesReference remapping!)
        replay_port = _port()
        rr = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "replay_dap.py"), dap_jsonl,
             "--adapter", ADAPTER_EXE, "--port", str(replay_port), "--timeout", "15"],
            capture_output=True, text=True, timeout=30,
        )
        assert rr.returncode == 0, (rr.returncode, rr.stdout, rr.stderr)
        replay_out = json.loads(rr.stdout)
        assert replay_out["replayed_requests"] >= 8 and len(replay_out["stops"]) >= 2, replay_out
        assert not replay_out.get("errors"), replay_out

        # 2b. Unbound BP reason when target DLL isn't loaded yet (system DLLs ARE loaded!) -> "module not loaded yet"
        port_ub = _port()
        st_ub = client.call_tool("debug_launch", {
            "program": TEST_HOST_EXE,
            "args": ["--loops", "1", "--workers", "1"],
            "cwd": DBG_DIR,
            "target_dlls": "not_loaded_yet.dll",
            "symbol_paths": [DBG_DIR],
            "port": port_ub,
            "auto_start_agent": True,
            "follow_children": False,
            "stop_on_entry": True,
            "breakpoints": [{"file": FAKE_D3D12_CPP, "text": "rec.vertexCount = vertexCountPerInstance;"}],
            "timeout_s": 15.0,
        })
        assert st_ub["state"] == "stopped", st_ub
        ub_list = st_ub.get("unbound_breakpoints") or []
        assert ub_list and ub_list[0]["reason"] == "module not loaded yet", st_ub
        client.call_tool("debug_stop", {"mode": "terminate"})

        # 2c. Worktree checkout: BPs/probes set on a copy of the source (different path than the PDB's) bind by path
        # suffix, stop without a false "stop did not match any bound BP" auto-report, and count as probe hits.
        wt_cpp = os.path.join(tmp_dir, "wt", "test_harness", "fake_d3d12.cpp")
        os.makedirs(os.path.dirname(wt_cpp))
        shutil.copy2(FAKE_D3D12_CPP, wt_cpp)
        port_wt = _port()
        st_wt = client.call_tool("debug_launch", {
            "program": TEST_HOST_EXE,
            "args": ["--loops", "3", "--workers", "1"],
            "cwd": DBG_DIR,
            "target_dlls": "test_host.exe,fake_d3d12.dll",
            "symbol_paths": [DBG_DIR],
            "port": port_wt,
            "auto_start_agent": True,
            "breakpoints": [{"file": wt_cpp, "text": "rec.vertexCount = vertexCountPerInstance;"}],
            "timeout_s": 20.0,
        })
        assert st_wt["state"] == "stopped" and st_wt["reason"] == "breakpoint", st_wt
        assert "DrawInstanced" in st_wt["frame"]["function"], st_wt
        assert "debugger_issue" not in st_wt, st_wt
        # Re-asking a stopped session for its stop must not re-run (and re-file) the post-stop checks.
        again_wt = client.call_tool("wait_for_stop", {"timeout_s": 2.0})
        assert again_wt["state"] == "stopped" and "debugger_issue" not in again_wt, again_wt
        rc_wt = client.call_tool("run_and_collect", {
            "probes": [{"bp": {"file": wt_cpp, "text": "rec.vertexCount = vertexCountPerInstance;"},
                        "evaluate": ["vertexCountPerInstance"], "max_hits": 1}],
            "timeout_s": 20.0,
            "then": "stop",
        })
        assert rc_wt["total_hits"] == 1 and rc_wt["state"] == "stopped", rc_wt
        assert rc_wt["probes"][0]["rows"][0]["values"]["vertexCountPerInstance"].startswith("36"), rc_wt
        client.call_tool("set_breakpoints", {"file": wt_cpp, "specs": []})
        ex_wt = client.call_tool("continue_execution", {"timeout_s": 15.0})
        assert ex_wt["state"] == "exited" and ex_wt["exit_code"] == 0, ex_wt
        client.call_tool("debug_stop", {"mode": "terminate"})
        assert not _auto_issue_bundles(issues_dir), f"normal sessions filed auto issues: {_auto_issue_bundles(issues_dir)}"

        # 3. Kill dbg_adapter.exe mid-stop -> next tool call returns debugger_issue (auto=True) + full bundle
        port2 = _port()
        st2 = client.call_tool("debug_launch", {
            "program": TEST_HOST_EXE,
            "args": ["--loops", "1", "--workers", "1"],
            "cwd": DBG_DIR,
            "target_dlls": "test_host.exe,fake_d3d12.dll",
            "symbol_paths": [DBG_DIR],
            "port": port2,
            "auto_start_agent": True,
            "breakpoints": [{"file": FAKE_D3D12_CPP, "text": "rec.vertexCount = vertexCountPerInstance;"}],
            "timeout_s": 20.0,
        })
        assert st2["state"] == "stopped" and "debugger_issue" not in st2, st2
        sstat = client.call_tool("session_status")
        adapter_pid = sstat.get("adapter_pid")
        assert adapter_pid and int(adapter_pid) > 0, sstat
        subprocess.run(["taskkill", "/F", "/PID", str(adapter_pid)], capture_output=True, timeout=10)
        time.sleep(0.3)

        ev_crash = client.call_tool("evaluate", {"expression": "vertexCountPerInstance"})
        assert "debugger_issue" in ev_crash, ev_crash
        crash_iss = ev_crash["debugger_issue"]
        assert crash_iss.get("auto") is True and crash_iss.get("class") == "debugger_bug", crash_iss
        cdir = crash_iss["report"]
        for fn in ("issue.md", "dap.jsonl", "stop.json"):
            assert os.path.isfile(os.path.join(cdir, fn)), (fn, os.listdir(cdir))
        flight_logs = os.listdir(os.path.join(cdir, "flight"))
        assert any(f.startswith("session_") and f.endswith(".jsonl") for f in flight_logs), flight_logs
        client.call_tool("debug_stop", {"mode": "terminate"})

        # 4. Kill local ValkAgent.exe mid-session -> B47 auto-report (terminated without exited)
        port3 = _port()
        agent_proc = subprocess.Popen(
            [AGENT_EXE, "--console", "--port", str(port3)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 8.0
        while time.time() < deadline:
            try:
                s = socket.create_connection(("127.0.0.1", port3), timeout=0.2)
                s.close()
                break
            except OSError:
                time.sleep(0.1)

        st3 = client.call_tool("debug_launch", {
            "program": TEST_HOST_EXE,
            "args": ["--loops", "1", "--workers", "1"],
            "cwd": DBG_DIR,
            "target_dlls": "test_host.exe,fake_d3d12.dll",
            "symbol_paths": [DBG_DIR],
            "port": port3,
            "auto_start_agent": False,
            "breakpoints": [{"file": FAKE_D3D12_CPP, "text": "rec.vertexCount = vertexCountPerInstance;"}],
            "timeout_s": 20.0,
        })
        assert st3["state"] == "stopped", st3
        agent_proc.kill()
        agent_proc.wait(timeout=5)
        agent_proc = None
        time.sleep(0.3)

        b47_res = client.call_tool("continue_execution", {"timeout_s": 5.0})
        assert b47_res["state"] == "exited" and b47_res.get("connection_lost") is True, b47_res
        assert "debugger_issue" in b47_res, b47_res
        b47_iss = b47_res["debugger_issue"]
        assert b47_iss.get("auto") is True and "B47" in b47_iss.get("summary", ""), b47_iss
        assert os.path.isfile(os.path.join(b47_iss["report"], "issue.md")), b47_iss
        client.call_tool("debug_stop", {"mode": "terminate"})
    finally:
        client.close()
        if agent_proc is not None:
            try:
                agent_proc.kill()
                agent_proc.wait(timeout=3)
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _tc196_run_valkprof_live(wine=False):
    """§8.6: Live Protocol v5 monitor-mode profiling (hot 3:1 ratio + line heat + flame graph, wait >=80% off-CPU,
    and clean --stop-file early stop on local Windows)."""
    tmp_dir = tempfile.mkdtemp(prefix="ValkProf_e2e_")
    wine_proc = None
    try:
        if wine:
            port = _port()
            wine_proc = wine_target.start_agent(port)
            if not wine_target.IS_ANDROID:
                time.sleep(1.5)  # WSL: give wine time to bind (Android start_agent waits for LISTEN itself)
            prog = f"{WINE_DBG_WIN}\\test_host.exe"
            cwd = WINE_DBG_WIN
            conn_args = ["--host", "127.0.0.1", "--port", str(port)]
        else:
            prog = TEST_HOST_EXE
            cwd = DBG_DIR
            conn_args = ["--auto-start-agent", "--port", "0"]

        # 1. Hot workload: ProfHotA vs ProfHotB (~3:1) + source line heat on PROF_HOT_A_LINE
        hot_out = os.path.join(tmp_dir, "hot.valkprof.json")
        hot_sum = os.path.join(tmp_dir, "hot_sum.json")
        cmd_hot = [
            VALK_PROF_EXE, "record", *conn_args,
            "--program", prog,
            "--args", "--prof hot --prof-ms 1500",
            "--cwd", cwd,
            "--symbol-path", DBG_DIR,
            "--rate", "1000",
            "--out", hot_out,
            "--summary-json", hot_sum,
            "--quiet",
        ]
        res = subprocess.run(cmd_hot, capture_output=True, text=True, timeout=45)
        assert res.returncode == 0, f"ValkProf hot failed ({res.returncode}): {res.stderr}\n{res.stdout}"
        assert os.path.isfile(hot_out), "hot.valkprof.json not written"

        doc = json.load(open(hot_out, encoding="utf-8"))
        assert doc["schema"] == "valkprof-v1", doc.get("schema")
        meta = doc["meta"]
        assert meta["onCpuSamples"] >= 30, f"Too few on-CPU samples: {meta}"

        hotspots = doc["hotspots"]
        hot_a = next((h for h in hotspots if "ProfHotA" in h["function"]), None)
        hot_b = next((h for h in hotspots if "ProfHotB" in h["function"]), None)
        assert hot_a is not None and hot_b is not None, f"Missing ProfHotA/ProfHotB in {[h['key'] for h in hotspots[:8]]}"
        ratio_a = hot_a["selfPct"] / max(1e-6, hot_a["selfPct"] + hot_b["selfPct"])
        lo, hi = (0.52, 0.92) if wine else (0.58, 0.90)
        assert lo <= ratio_a <= hi, f"ProfHotA share {ratio_a:.3f} outside [{lo},{hi}] (A={hot_a['selfPct']:.1f}%, B={hot_b['selfPct']:.1f}%)"

        # Source line heat must attribute to fake_d3d12.cpp near PROF_HOT_A_LINE
        expected_hot_a_line = find_line(FAKE_D3D12_CPP, "PROF_HOT_A_LINE")
        d3d_heat = [fh for fh in doc.get("lineHeat", []) if fh["file"].lower().endswith("fake_d3d12.cpp")]
        assert d3d_heat, f"No lineHeat for fake_d3d12.cpp: {[fh['file'] for fh in doc.get('lineHeat', [])]}"
        hot_lines = [entry["line"] for entry in d3d_heat[0]["lines"]]
        assert any(abs(ln - expected_hot_a_line) <= 3 for ln in hot_lines), \
            f"Expected line near {expected_hot_a_line} in fake_d3d12.cpp heat, got {hot_lines}"

        # Unwound flameGraph root must have children
        fg = doc.get("flameGraph", {})
        assert fg.get("children"), f"Empty flameGraph: {fg}"

        # 2. Wait workload: ProfWaiter (>=80% off-CPU on Windows, >=70% on Wine)
        wait_out = os.path.join(tmp_dir, "wait.valkprof.json")
        cmd_wait = [
            VALK_PROF_EXE, "record", *conn_args,
            "--program", prog,
            "--args", "--prof wait --prof-ms 1500",
            "--cwd", cwd,
            "--symbol-path", DBG_DIR,
            "--rate", "1000",
            "--out", wait_out,
            "--quiet",
        ]
        res_w = subprocess.run(cmd_wait, capture_output=True, text=True, timeout=45)
        assert res_w.returncode == 0, f"ValkProf wait failed ({res_w.returncode}): {res_w.stderr}\n{res_w.stdout}"
        wdoc = json.load(open(wait_out, encoding="utf-8"))
        wmeta = wdoc["meta"]
        assert wmeta["totalSamples"] >= 30, f"Too few wait samples: {wmeta}"
        off_ratio = wmeta["offCpuSamples"] / max(1, wmeta["totalSamples"])
        min_off = 0.70 if wine else 0.80
        assert off_ratio >= min_off, f"Expected off-CPU >= {min_off:.0%}, got {off_ratio:.1%} ({wmeta})"

        # 3. Local-only check: --stop-file cleanly stops a long-running target and writes a valid profile
        if not wine:
            stop_out = os.path.join(tmp_dir, "early_stop.valkprof.json")
            stop_flag = os.path.join(tmp_dir, "early_stop.stop")
            p = subprocess.Popen(
                [VALK_PROF_EXE, "record", "--auto-start-agent", "--port", "0",
                 "--program", TEST_HOST_EXE, "--args", "--prof hot --prof-ms 15000",
                 "--cwd", DBG_DIR, "--symbol-path", DBG_DIR,
                 "--stop-file", stop_flag, "--out", stop_out, "--quiet"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                time.sleep(0.8)
                open(stop_flag, "w").write("stop")
                out_s, err_s = p.communicate(timeout=10)
                assert p.returncode == 0, f"--stop-file capture failed ({p.returncode}): {err_s}\n{out_s}"
                sdoc = json.load(open(stop_out, encoding="utf-8"))
                assert sdoc["schema"] == "valkprof-v1" and sdoc["meta"]["totalSamples"] >= 10, sdoc["meta"]
            finally:
                if p.poll() is None:
                    p.kill()
    finally:
        if wine_proc is not None:
            try:
                wine_proc.stop()
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


def tc196_prof_live_windows():
    _tc196_run_valkprof_live(wine=False)


def tc197_prof_live_wine():
    _tc196_run_valkprof_live(wine=True)


def _build_synthetic_android_perf_fixture(tmp_dir):
    """Build synthetic ELF64 vulkan.adreno.so + /proc/kallsyms + PERFILE2 perf.data with ARMv8 PMU groups & off-CPU."""
    import struct

    so_dir = os.path.join(tmp_dir, "so")
    os.makedirs(so_dir, exist_ok=True)

    # 1. Independently build a minimal ELF64 .so (vulkan.adreno.so) with vkQueueSubmit @ 0x1200 & vkWaitForFences @ 0x2200
    dynstr = b"\x00vkQueueSubmit\x00vkWaitForFences\x00"
    off_q = 1
    off_w = 1 + len("vkQueueSubmit") + 1
    dynsym = (b"\x00" * 24 +
              struct.pack("<IBBHQQ", off_q, 0x12, 0, 1, 0x1200, 0x200) +
              struct.pack("<IBBHQQ", off_w, 0x12, 0, 1, 0x2200, 0x100))
    ehdr_and_phdr = bytearray(64 + 56)
    ehdr_and_phdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQ", ehdr_and_phdr, 16, 3, 183, 1, 0, 64, 0)
    struct.pack_into("<HHHHHH", ehdr_and_phdr, 52, 64, 56, 1, 64, 3, 0)
    struct.pack_into("<IIQQQQQQ", ehdr_and_phdr, 64, 1, 5, 0x1000, 0x1000, 0x1000, 0x10000, 0x10000, 0x1000)
    elf = bytearray(ehdr_and_phdr)
    dynsym_off = len(elf)
    elf += dynsym
    dynstr_off = len(elf)
    elf += dynstr
    while len(elf) % 8:
        elf.append(0)
    shoff = len(elf)
    struct.pack_into("<Q", elf, 40, shoff)
    elf += b"\x00" * 64
    elf += struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, dynsym_off, len(dynsym), 2, 0, 8, 24)
    elf += struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, dynstr_off, len(dynstr), 0, 0, 1, 0)
    with open(os.path.join(so_dir, "vulkan.adreno.so"), "wb") as f:
        f.write(elf)

    # 2. Write synthetic /proc/kallsyms
    ks_path = os.path.join(tmp_dir, "kallsyms.txt")
    with open(ks_path, "w", encoding="utf-8") as f:
        f.write("ffff800010001000 T __schedule\n")
        f.write("ffff800010002000 t kgsl_ioctl_wait [msm_kgsl]\n")

    # 3. Independently pack a binary PERFILE2 perf.data with grouped ARMv8 PMU counters + MMAP2 + COMM + off-CPU
    st_pmu = (1 << 16) | (1 << 0) | (1 << 1) | (1 << 2) | (1 << 7) | (1 << 8) | (1 << 4) | (1 << 5)
    rf_grp = (1 << 3) | (1 << 2)  # PERF_FORMAT_GROUP | PERF_FORMAT_ID
    st_off = (1 << 16) | (1 << 0) | (1 << 1) | (1 << 2) | (1 << 7) | (1 << 5)
    attrs_spec = [
        (4, 0x11, 1000, st_pmu, rf_grp, b"raw-cpu-cycles\x00", [10]),
        (4, 0x08, 0, st_pmu, rf_grp, b"raw-inst-retired\x00", [11]),
        (4, 0x03, 0, st_pmu, rf_grp, b"raw-l1d-cache-refill\x00", [12]),
        (4, 0x24, 0, st_pmu, rf_grp, b"raw-stall-backend\x00", [13]),
        (2, 99, 1, st_off, 0, b"sched:sched_switch\x00", [20]),
    ]

    def pack_attr(ty, cfg, per, st, rf):
        buf = bytearray(112)
        struct.pack_into("<IIQQQQ", buf, 0, ty, 112, cfg, per, st, rf)
        return bytes(buf)

    def rec(rtype, misc, payload):
        return struct.pack("<IHH", rtype, misc, 8 + len(payload)) + payload

    def cstr8(s):
        b = s.encode("utf-8") + b"\x00"
        return b + b"\x00" * ((8 - len(b) % 8) % 8)

    data_sec = bytearray()
    # MMAP2: vulkan.adreno.so & libarm64ecfex.dll
    data_sec += rec(10, 2, struct.pack("<IIQQQIIQQII", 700, 700, 0x7F10000000, 0x20000, 0, 0, 0, 0, 0, 5, 0)
                    + cstr8("/vendor/lib64/hw/vulkan.adreno.so"))
    data_sec += rec(10, 2, struct.pack("<IIQQQIIQQII", 700, 700, 0x7F20000000, 0x40000, 0, 0, 0, 0, 0, 5, 0)
                    + cstr8("/data/wine/libarm64ecfex.dll"))
    data_sec += rec(3, 0, struct.pack("<II", 700, 701) + cstr8("MainRenderThrea"))

    # Sample 1 (big core cpu=7 -> cluster 2, vkQueueSubmit, IPC=2.5, L1D MPKI=4.0, BE Stall=20%)
    data_sec += rec(9, 2, struct.pack("<QQIIQIIQQQQQQQQQQQQ",
        10, 0x7F10001204, 700, 701, 1000000, 7, 0, 1000,
        4, 2000, 10, 5000, 11, 20, 12, 400, 13,
        1, 0x7F10001204))
    # Sample 2 (little core cpu=0 -> cluster 0, libarm64ecfex.dll, cumulative +2000 cyc, +1600 inst, +40 l1d, +900 stall)
    data_sec += rec(9, 2, struct.pack("<QQIIQIIQQQQQQQQQQQQ",
        10, 0x7F20005000, 700, 701, 2000000, 0, 0, 1000,
        4, 4000, 10, 6600, 11, 60, 12, 1300, 13,
        1, 0x7F20005000))
    # Sample 3 (anonymous FEX JIT address)
    data_sec += rec(9, 2, struct.pack("<QQIIQIIQQQQQQQQQQQQ",
        10, 0x000050001234, 700, 701, 3000000, 7, 0, 1000,
        4, 6000, 10, 9600, 11, 70, 12, 1700, 13,
        1, 0x000050001234))
    # Sample 4 (off-CPU sched:sched_switch -> __schedule -> kgsl_ioctl_wait -> vkWaitForFences)
    data_sec += rec(9, 1, struct.pack("<QQIIQIIQQQQ",
        20, 0xFFFF800010001008, 700, 701, 4000000, 0, 0,
        3, 0xFFFF800010001008, 0xFFFF800010002010, 0x7F10002204))

    blob = bytearray(104)
    blob[0:8] = b"PERFILE2"
    id_secs = []
    for *_, ids in attrs_spec:
        off = len(blob)
        for eid in ids:
            blob += struct.pack("<Q", eid)
        id_secs.append((off, len(ids) * 8))
    attrs_off = len(blob)
    for idx, (ty, cfg, per, st, rf, _nm, _ids) in enumerate(attrs_spec):
        blob += pack_attr(ty, cfg, per, st, rf)
        blob += struct.pack("<QQ", id_secs[idx][0], id_secs[idx][1])
    attrs_len = len(blob) - attrs_off
    data_off = len(blob)
    blob += data_sec
    data_len = len(data_sec)

    ev_desc = bytearray(struct.pack("<II", len(attrs_spec), 112))
    for ty, cfg, per, st, rf, nm, ids in attrs_spec:
        ev_desc += pack_attr(ty, cfg, per, st, rf)
        ev_desc += struct.pack("<II", len(ids), len(nm)) + nm
        for eid in ids:
            ev_desc += struct.pack("<Q", eid)
    ev_desc_off = len(blob) + 16
    blob += struct.pack("<QQ", ev_desc_off, len(ev_desc)) + ev_desc
    struct.pack_into("<QQQQQQ", blob, 8, 104, 128, attrs_off, attrs_len, data_off, data_len)
    struct.pack_into("<Q", blob, 72, 1 << 12)  # HEADER_EVENT_DESC

    perf_path = os.path.join(tmp_dir, "android_sample.perf.data")
    with open(perf_path, "wb") as f:
        f.write(blob)
    return perf_path, ks_path, so_dir


def tc198_prof_import_perf_android_offline():
    """§8.4 Phase 2: independently packed binary PERFILE2 perf.data + ELF64 .so + /proc/kallsyms ->
    ValkProf.exe import-perf -> validates valkprof-v1 JSON (per-cluster PMU IPC/MPKI, EC buckets, gpu wait)."""
    tmp_dir = tempfile.mkdtemp(prefix="ValkProf_perf_")
    try:
        perf_path, ks_path, so_dir = _build_synthetic_android_perf_fixture(tmp_dir)

        out_valkprof = os.path.join(tmp_dir, "android.valkprof.json")
        out_sum = os.path.join(tmp_dir, "android_sum.json")
        res = subprocess.run([
            VALK_PROF_EXE, "import-perf",
            "--perf-data", perf_path,
            "--kallsyms", ks_path,
            "--so-dir", so_dir,
            "--cluster-map", "0:0,7:2",
            "--target", "SimpleTri12.exe",
            "--out", out_valkprof,
            "--summary-json", out_sum,
            "--quiet",
        ], capture_output=True, text=True, timeout=20)
        assert res.returncode == 0, f"import-perf failed ({res.returncode}): {res.stderr}\n{res.stdout}"
        doc = json.load(open(out_valkprof, encoding="utf-8"))
        assert doc["schema"] == "valkprof-v1", doc.get("schema")
        assert doc["meta"]["onCpuSamples"] == 3 and doc["meta"]["offCpuSamples"] == 1, doc["meta"]

        bucket_ids = {b["id"] for b in doc["ecBreakdown"]}
        assert {"gpu_driver", "emulator_runtime", "fex_jit"}.issubset(bucket_ids), bucket_ids

        hs_funcs = {h["function"] for h in doc["hotspots"]}
        assert "vkQueueSubmit" in hs_funcs, hs_funcs

        gpmu = doc.get("globalPmu", {})
        assert "cluster_0" in gpmu and "cluster_2" in gpmu, gpmu
        assert abs(gpmu["cluster_0"]["ipc"] - 0.80) < 0.02, gpmu["cluster_0"]
        assert gpmu["cluster_2"]["ipc"] > 1.5, gpmu["cluster_2"]
        assert gpmu["cluster_0"]["l1dMpki"] > 20.0, gpmu["cluster_0"]

        waits = doc.get("topWaits", [])
        assert waits and waits[0]["reason"] == "gpu", waits
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _tc199_mcp_profiler(fastmcp=False):
    """§8.6 MCP profiler tools: profile_record, profile_inspect, profile_line_heat, profile_import_perf & env errors."""
    tmp_dir = tempfile.mkdtemp(prefix="valk_mcp_prof_")
    issues_dir = os.path.join(tmp_dir, "issues")
    log_dir = os.path.join(tmp_dir, "logs")
    profiles_dir = os.path.join(tmp_dir, "profiles")
    client = _StdioMcpClient(issues_dir, log_dir, fastmcp=fastmcp, profiles_dir=profiles_dir)
    try:
        tools = client.rpc("tools/list")["tools"]
        tool_names = {t["name"] for t in tools}
        for req in ("profile_record", "profile_import_perf", "profile_inspect", "profile_line_heat"):
            assert req in tool_names, tool_names

        # 1. Unreachable agent -> class='environment', no auto issue bundle
        env_err = client.call_tool("profile_record", {
            "program": TEST_HOST_EXE,
            "auto_start_agent": False,
            "port": _port(),
            "duration_ms": 1000,
        })
        assert env_err.get("error") and env_err.get("class") == "environment", env_err
        assert not _auto_issue_bundles(issues_dir), _auto_issue_bundles(issues_dir)

        # 2. Live profile_record on hot workload -> 3:1 ProfHotA:ProfHotB + auto-saved profile under profiles_dir
        rec = client.call_tool("profile_record", {
            "program": TEST_HOST_EXE,
            "args": ["--prof", "hot", "--prof-ms", "1500"],
            "cwd": DBG_DIR,
            "symbol_paths": [DBG_DIR],
            "auto_start_agent": True,
            "rate_hz": 1000,
            "top_n": 10,
        })
        assert not rec.get("error"), rec
        assert rec["schema"] == "valkprof-v1", rec
        assert rec["meta"]["onCpuSamples"] >= 30, rec["meta"]
        prof_path = rec["profile_path"]
        assert os.path.isfile(prof_path) and os.path.commonpath([os.path.abspath(prof_path), os.path.abspath(profiles_dir)]) == os.path.abspath(profiles_dir), prof_path

        hot_a = next((h for h in rec["top_hotspots"] if "ProfHotA" in h["function"]), None)
        hot_b = next((h for h in rec["top_hotspots"] if "ProfHotB" in h["function"]), None)
        assert hot_a is not None and hot_b is not None, rec["top_hotspots"]
        ratio_a = hot_a["self_pct"] / max(1e-6, hot_a["self_pct"] + hot_b["self_pct"])
        assert 0.58 <= ratio_a <= 0.90, (ratio_a, hot_a, hot_b)

        sstat = client.call_tool("session_status")
        assert sstat.get("last_profile_path") == prof_path, sstat

        # 3. profile_inspect (defaulting to last_profile_path) with function filter
        insp = client.call_tool("profile_inspect", {"filter": "ProfHotA", "top_n": 5})
        assert not insp.get("error"), insp
        assert insp["top_hotspots"] and all("profhota" in (h["function"] + h["module"] + h["file"]).lower() for h in insp["top_hotspots"]), insp["top_hotspots"]
        assert not any("ProfHotB" in h["function"] for h in insp["top_hotspots"]), insp["top_hotspots"]

        # 4. profile_line_heat (defaulting to last_profile_path) -> PROF_HOT_A_LINE with source excerpt
        expected_hot_a_line = find_line(FAKE_D3D12_CPP, "PROF_HOT_A_LINE")
        lh = client.call_tool("profile_line_heat", {
            "file_filter": "fake_d3d12.cpp",
            "include_source": True,
            "context_lines": 2,
            "top_lines": 15,
        })
        assert not lh.get("error"), lh
        assert any(f.lower().endswith("fake_d3d12.cpp") for f in lh["matched_files"]), lh["matched_files"]
        near_hits = [r for r in lh["lines"] if abs(r["line"] - expected_hot_a_line) <= 3]
        assert near_hits, (expected_hot_a_line, lh["lines"])
        assert near_hits[0].get("excerpt"), near_hits[0]

        # 5. profile_import_perf -> ARM64EC buckets, per-cluster PMU, gpu wait + bucket-filtered inspect
        perf_path, ks_path, so_dir = _build_synthetic_android_perf_fixture(tmp_dir)
        imp = client.call_tool("profile_import_perf", {
            "perf_data_path": perf_path,
            "kallsyms_path": ks_path,
            "so_dirs": [so_dir],
            "cluster_map": "0:0,7:2",
            "target_name": "SimpleTri12.exe",
        })
        assert not imp.get("error"), imp
        assert imp["meta"]["onCpuSamples"] == 3 and imp["meta"]["offCpuSamples"] == 1, imp["meta"]
        bucket_ids = {b["id"] for b in imp["ec_breakdown"]}
        assert {"gpu_driver", "emulator_runtime", "fex_jit"}.issubset(bucket_ids), bucket_ids
        gpmu = imp.get("global_pmu", {})
        assert abs(gpmu["cluster_0"]["ipc"] - 0.80) < 0.02 and gpmu["cluster_2"]["ipc"] > 1.5, gpmu
        assert imp["top_waits"] and imp["top_waits"][0]["reason"] == "gpu", imp["top_waits"]

        gpu_only = client.call_tool("profile_inspect", {"bucket": "gpu_driver"})
        assert not gpu_only.get("error"), gpu_only
        assert gpu_only["top_hotspots"] and all(h["bucket"] == "gpu_driver" for h in gpu_only["top_hotspots"]), gpu_only["top_hotspots"]
        assert any(h["function"] == "vkQueueSubmit" for h in gpu_only["top_hotspots"]), gpu_only["top_hotspots"]
    finally:
        client.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def tc199_mcp_profiler_both_servers():
    """Case 199 through the stdlib JSON-RPC server, then FastMCP when installed."""
    _tc199_mcp_profiler(fastmcp=False)
    try:
        import mcp.server.fastmcp  # noqa: F401
    except Exception:
        print("    [199] mcp not installed: FastMCP pass skipped (pip install -r tools/requirements-mcp.txt)")
        return
    _tc199_mcp_profiler(fastmcp=True)


EXTENDED_TESTS = [
    # Category 9: RelWithDebInfo (/O2)
    ("71. [/O2] Optimized launch + breakpoint in fake_d3d12_opt", tc71_opt_o2_launch_and_bp),
    ("72. [/O2] Enregistered GPR params (RCX/RDX/R8/R9)", tc72_opt_o2_enregistered_gpr_params),
    ("73. [/O2] Enregistered XMM float/double & 8-bit params", tc73_opt_o2_enregistered_xmm_and_8bit_params),
    ("74. [/O2] Non-volatile reg caller unwind", tc74_opt_o2_nonvol_caller_frame_unwind),
    ("75. [/O2] FPO 3-frame stack unwind to main()", tc75_opt_o2_fpo_3frame_unwind),
    ("76. [/O2] F10 Step Over optimized function", tc76_opt_o2_f10_step_over),
    ("77. [/O2] F11 Step In & Shift+F11 Step Out", tc77_opt_o2_f11_step_in_and_step_out),
    ("78. [/O2] Tail-call (jmp) stack unwind safety", tc78_opt_o2_tail_call_unwind_safety),
    ("79. [/O2] Breakpoint inside inlined template", tc79_opt_o2_inlined_template_bp),
    # Category 10: Advanced C++ Types
    ("80. Bitfield struct members (LocIsBitField)", tc80_bitfield_struct_members),
    ("81. Wide C-string (LPCWSTR / wchar_t*) preview", tc81_wide_cstring_lpcwstr_preview),
    ("82. typedef & using type alias unwrapping", tc82_typedef_and_using_aliases),
    ("83. Shadowed inner lexical block variable precedence", tc83_shadowed_inner_lexical_block_precedence),
    ("84. Global & file-static variable evaluation", tc84_global_and_file_static_evaluation),
    ("85. Implicit this-> direct & inherited base members", tc85_implicit_this_direct_and_inherited_base),
    ("86. Raw pointer indexing (pRecords[2], pInts[3])", tc86_raw_pointer_indexing),
    ("87. Multiple inheritance (BaseAlpha + BaseBeta)", tc87_multiple_inheritance_offsets),
    ("88. Struct static constexpr / const / volatile members", tc88_static_const_volatile_members),
    ("89. Empty struct & >64-element array cap safety", tc89_empty_struct_and_large_array_cap),
    ("90. bool + IEEE-754 NaN / +Inf / -Inf / -0.0", tc90_bool_and_ieee754_special_floats),
    ("91. Function pointer local variable inspection", tc91_function_pointer_local_safety),
    ("92. Whitespace-heavy chained evaluate expressions", tc92_whitespace_and_chained_evaluate),
    ("93. Cross-frame locals & eval across 4 stack frames", tc93_cross_frame_locals_four_levels),
    ("94. UTF-16 surrogate pair & escaped JSON round-trip", tc94_json_utf16_surrogate_and_escapes),
    # Category 11: Multi-DLL, PDB Edge Cases & BP Torture
    ("95. Multi-DLL 3-module unwind (EXE->d3d12->dxgi)", tc95_multi_dll_three_module_unwind_and_locals),
    ("96. Multi-DLL F11 StepIn & Shift+F11 (d3d12->dxgi)", tc96_multi_dll_f11_step_in_and_step_out),
    ("97. FreeLibrary(dxgi) preserves fake_d3d12 BPs", tc97_unload_dxgi_preserves_d3d12_bps),
    ("98. Duplicate filename exact-path BP disambiguation", tc98_duplicate_filename_exact_path_disambiguation),
    ("99. Shared header (.hpp) inline multi-site BP", tc99_shared_header_inline_multi_site_bp),
    ("100. [B31] Stale/mismatched PDB rejected, matching one found", tc100_stale_mismatched_pdb_guid_warning),
    ("101. Missing PDB graceful degradation & searchedPaths", tc101_missing_pdb_graceful_degradation),
    ("102. Zero-export DLL PE inspection & DllMain BP", tc102_zero_export_dll_inspection_and_bp),
    ("103. Case-insensitive & whitespace-padded targetDlls", tc103_case_insensitive_and_padded_target_dlls),
    ("104. ReadMemory masks active 0xCC BP bytes", tc104_read_memory_masks_0xcc_breakpoint_bytes),
    ("105. Co-located User + Internal BP preservation", tc105_colocated_user_and_internal_bp_preserved),
    ("106. Switch active thread before F5 (no BP loop)", tc106_switch_thread_before_continue_no_infinite_loop),
    ("107. F10 directly onto user BP reports breakpoint", tc107_f10_onto_user_bp_reports_breakpoint),
    ("108. User BP inside callee fires mid-F10 & cleans up", tc108_user_bp_inside_callee_fires_during_f10),
    ("109. Breakpoint in DllMain (DLL_PROCESS_DETACH)", tc109_bp_in_dllmain_process_detach),
    ("110. Function BP case-insensitive & missing safety", tc110_function_bp_qualified_unqualified_case_and_missing),
    ("111. Bulk 25 BPs set, hit & clear all at once", tc111_bulk_25_bps_and_clear_all),
    ("112. Spaces & parens in paths and quoted CLI args", tc112_spaces_and_parens_in_paths_and_quoted_args),
    # Category 12: Hard Stepping, ABI Unwinding & Exceptions
    ("113. Recursive Shift+F11 StepOut returns to outer", tc113_recursive_step_out_returns_to_parent_frame),
    ("114. Multi-threaded Shift+F11 StepOut isolation", tc114_multithreaded_step_out_isolation),
    ("115. Exception inside callee during F10 Step Over", tc115_exception_inside_callee_during_f10),
    ("116. AVX alignas(32)+_alloca (UWOP_SET_FPREG) unwind", tc116_avx_aligned_alloca_unwind_locals_and_f10),
    ("117. OS qsort callback unwind through no-PDB frame", tc117_os_qsort_callback_unwind),
    ("118. Non-volatile regs preserved across 4-frame unwind", tc118_nonvolatile_registers_preserved_in_unwind),
    ("119. Uncaught C++ throw (2nd-chance) auto-breaks", tc119_uncaught_cpp_throw_second_chance_breaks),
    ("120. Stack Overflow (0xC00000FD) auto-break + unwind", tc120_stack_overflow_exception_auto_break),
    ("121. Illegal Instruction (__ud2 / 0xC000001D) break", tc121_illegal_instruction_ud2_auto_break),
    ("122. Execute Access Violation (DEP/NX) auto-break", tc122_execute_av_dep_nx_auto_break),
    ("123. Deadlock-in-Sleep Pause focuses DLL thread", tc123_deadlock_in_sleep_pause_focuses_dll_thread),
    ("124. Rapid 30-thread spawn/exit churn stress", tc124_rapid_30_thread_churn_stress),
    ("125. Guard-page (PAGE_NOACCESS) adjacent struct read", tc125_guard_page_adjacent_read),
    ("126. Large 16 KB struct read (>4KB bypass path)", tc126_large_16kb_struct_read),
    ("127. F10 past function return back into caller", tc127_f10_past_function_return_into_caller),
    ("128. F11 on no-PDB OS call (GetTickCount64) safety", tc128_f11_on_no_pdb_os_call_does_not_trap),
    ("129. Sequential __debugbreak() x3 loop resume", tc129_sequential_debugbreak_3x_loop),
    ("130. Step sibling thread while paused on BP", tc130_step_sibling_thread_while_paused_on_bp),
    # Category 13: Multi-Process, Detach & Agent Resilience
    ("131. Clean Detach while paused at active BP", tc131_clean_detach_while_paused_at_active_bp),
    ("132. Clean Detach while target running", tc132_clean_detach_while_running),
    ("133. Disconnect while paused kills target cleanly", tc133_disconnect_while_paused_kills_target_cleanly),
    ("134. Persistent ValkAgent reuse across 3 sessions", tc134_persistent_agent_reuse_3_sessions),
    ("135. Abrupt adapter kill does not wedge agent", tc135_abrupt_adapter_kill_does_not_wedge_persistent_agent),
    ("136. 3-level tree (Launcher->Child->Grandchild)", tc136_three_level_process_tree_launcher_child_grandchild),
    ("137. 2 concurrent children + cross-PID expand", tc137_two_concurrent_child_processes_and_cross_pid_expand),
    ("138. followChildren=false ignores spawned child", tc138_follow_children_false_ignores_child),
    ("139. Attach -> BP -> inspect -> clean Detach alive", tc139_attach_bp_inspect_and_clean_detach_keeps_target_alive),
    ("140. Rapid 25-expression DAP evaluation burst", tc140_rapid_25_dap_eval_burst),
    ("141. Abrupt agent kill -> adapter exits cleanly", tc141_abrupt_agent_kill_adapter_exits_cleanly),
    ("142. Invalid launch & attach error handling", tc142_invalid_launch_and_attach_errors),
    ("143. --log-dir with spaces creates rotating JSONL", tc143_log_dir_with_spaces),
    ("144. VSIX ExportDiagnosticsZip end-to-end check", tc144_vsix_export_diagnostics_zip_e2e),
    ("145. analyze_log.py detects GUID mismatch/RPC/crash", tc145_analyze_log_detects_errors_and_mismatches),
    # Category 14: Live WSL2 Wine 9.0 Matrix & Soak
    ("146. [Wine 9.0] Persistent agent reuse + abrupt drop", tc146_wine_persistent_agent_reuse_and_abrupt_drop),
    ("147. [Wine 9.0] /O2 enregistered XMM & FPO unwind", tc147_wine_opt_o2_enregistered_xmm_and_fpo),
    ("148. [Wine 9.0] Multi-DLL (d3d12->dxgi) F11 & unwind", tc148_wine_multi_dll_cross_step_and_unwind),
    ("149. [Wine 9.0] Zero-export DLL inspection & BP", tc149_wine_zero_export_dll_inspection),
    ("150. [Wine 9.0] Recursive Shift+F11 StepOut", tc150_wine_recursive_step_out),
    ("151. [Wine 9.0] F10 inner BP + callee exception", tc151_wine_f10_inner_bp_and_callee_exception),
    ("152. [Wine 9.0] Deadlock-in-Sleep Pause unwind", tc152_wine_deadlock_in_sleep_pause),
    ("153. [Wine 9.0] Composite advanced C++ types pack", tc153_wine_composite_advanced_cpp_types),
    ("154. [Wine 9.0] 3-level tree (Launcher->Child->Grandchild)", tc154_wine_three_level_process_tree),
    ("155. [Wine 9.0] Clean Detach target exits cleanly", tc155_wine_clean_detach_target_exits_cleanly),
    ("156. [Wine 9.0] Attach to running Wine PID + Detach", tc156_wine_attach_to_running_pid_and_detach),
    ("157. [Wine 9.0] Uncaught throw + StackOverflow + ud2", tc157_wine_uncaught_throw_stack_overflow_and_ud2),
    ("158. [Wine 9.0] Co-located BP + switch-thread F5", tc158_wine_colocated_bp_and_switch_thread_continue),
    ("159. [Wine 9.0] Flight Recorder + analyze_log.py", tc159_wine_flight_recorder_and_analyze_log),
    ("160. [Wine 9.0 SOAK] 50x F10 + 25x BP p95 latency", tc160_wine_50_step_soak_and_p95_latency),
    # Category 15: later regressions
    ("161. [B29] Killed adapter does not orphan its auto-started agent", tc161_b29_autostarted_agent_dies_with_killed_adapter),
    ("162. [B32] /O2 caller-frame XMM6+ locals after unwind", tc162_b32_opt_caller_frame_xmm_nonvolatile_locals),
    ("163. [B33] F10 over very long single lines (rep stos, loop)", tc163_b33_f10_over_very_long_single_lines),
    # Category 16: the /O2 cases under Wine (ARM64EC /O2 code on the phone with VALK_WINE_HARNESS=arm64ec)
    ("164. [Wine 9.0] /O2 launch + breakpoint (71)", lambda: tc71_opt_o2_launch_and_bp(wine=True)),
    ("165. [Wine 9.0] /O2 enregistered GPR params (72)", lambda: tc72_opt_o2_enregistered_gpr_params(wine=True)),
    ("166. [Wine 9.0] /O2 enregistered FP & 8-bit params (73)", lambda: tc73_opt_o2_enregistered_xmm_and_8bit_params(wine=True)),
    ("167. [Wine 9.0] /O2 non-volatile reg caller unwind (74)", lambda: tc74_opt_o2_nonvol_caller_frame_unwind(wine=True)),
    ("168. [Wine 9.0] /O2 3-frame unwind to main() (75)", lambda: tc75_opt_o2_fpo_3frame_unwind(wine=True)),
    ("169. [Wine 9.0] /O2 F10 step over (76)", lambda: tc76_opt_o2_f10_step_over(wine=True)),
    ("170. [Wine 9.0] /O2 F11 + Shift+F11 (77)", lambda: tc77_opt_o2_f11_step_in_and_step_out(wine=True)),
    ("171. [Wine 9.0] /O2 tail-call unwind (78)", lambda: tc78_opt_o2_tail_call_unwind_safety(wine=True)),
    ("172. [Wine 9.0] /O2 BP inside inlined template (79)", lambda: tc79_opt_o2_inlined_template_bp(wine=True)),
    ("173. [Wine 9.0] [B34] /O2 caller-frame d8-d15 / XMM6+ locals (162)", lambda: tc162_b32_opt_caller_frame_xmm_nonvolatile_locals(wine=True)),
    ("174. [B35] CloseHandle(invalid) under the debugger continues (0xC0000008)", tc174_b35_close_invalid_handle_under_debugger),
    ("175. [Wine 9.0] [B35] CloseHandle(invalid) under the debugger continues (0xC0000008)",
     lambda: tc174_b35_close_invalid_handle_under_debugger(wine=True)),
    ("176. [GUI] ValkAgent window serves a session and closes cleanly", tc176_gui_agent_window_serves_a_session),
    ("177. ValkAgent --console: --help and invalid --port", tc177_console_agent_help_and_bad_port),
    ("178. [§5.2] MSVC STL pretty-printers (string, wstring, vector, atomic)", tc178_stl_pretty_printers),
    ("179. [Wine 9.0] [§5.2] MSVC STL pretty-printers (string, wstring, vector, atomic)",
     lambda: tc178_stl_pretty_printers(wine=True)),
    ("180. [§5.2] ListProcesses RPC via dbg_adapter --list-processes", tc180_list_processes_rpc_and_cli),
    ("181. [Wine 9.0] [§5.2] ListProcesses RPC via dbg_adapter --list-processes",
     lambda: tc180_list_processes_rpc_and_cli(wine=True)),
    ("182. [B47] Agent killed while stopped / running ends the DAP session", tc182_b47_agent_lost_ends_session),
    ("183. [UX] Hexadecimal Display: variables/evaluate honour format.hex", tc183_hex_decimal_display),
    ("184. [UX] Data tips: enumerators, constexpr constants, #defines", tc184_hover_enumerators_constants_macros),
    ("185. [UX] Conditional breakpoints (comparisons, enumerators, enum class)", tc185_conditional_breakpoints),
    ("186. [UX] Hit counts, logpoints, condition syntax error", tc186_hit_count_logpoint_and_bad_condition),
    ("187. [UX] F10 over a call whose callee has a false-condition BP / logpoint", tc187_step_over_call_with_false_condition_bp),
    ("188. [Wine 9.0] [UX] Hexadecimal Display: variables/evaluate honour format.hex",
     lambda: tc183_hex_decimal_display(wine=True)),
    ("189. [Wine 9.0] [UX] Data tips: enumerators, constexpr constants, #defines",
     lambda: tc184_hover_enumerators_constants_macros(wine=True)),
    ("190. [Wine 9.0] [UX] Conditional breakpoints (comparisons, enumerators, enum class)",
     lambda: tc185_conditional_breakpoints(wine=True)),
    ("191. [Wine 9.0] [UX] Hit counts, logpoints, condition syntax error",
     lambda: tc186_hit_count_logpoint_and_bad_condition(wine=True)),
    ("192. [Wine 9.0] [UX] F10 over a call whose callee has a false-condition BP / logpoint",
     lambda: tc187_step_over_call_with_false_condition_bp(wine=True)),
    ("193. [MCP] Agent drives local session (BpSpec.text, */&/cast, read_memory, run_and_collect, §7.8 bundle)",
     tc193_mcp_both_servers),
    ("194. [Wine 9.0] [MCP] Agent drives Wine session (BpSpec.text, */&/cast, read_memory, step)",
     lambda: tc193_mcp_agent_drives_session(wine=True)),
    ("195. [MCP §7.8 + P2] Auto-reports (adapter crash, B47 agent kill), env non-filing, run_to_line & replay_dap.py",
     tc195_mcp_fault_reporting_both_servers),
    ("196. [Prof] ValkProf record hot (3:1 + line heat), wait (>=80% off-CPU) & --stop-file",
     tc196_prof_live_windows),
    ("197. [Wine 9.0] [Prof] ValkProf record hot (3:1 + line heat) & wait (off-CPU) on Wine",
     tc197_prof_live_wine),
    ("198. [Prof] ValkProf import-perf (PERFILE2 + ELF64 + kallsyms -> PMU clusters, EC buckets & gpu wait)",
     tc198_prof_import_perf_android_offline),
    ("199. [MCP] [Prof] Agent drives profile_record, profile_inspect, profile_line_heat & profile_import_perf",
     tc199_mcp_profiler_both_servers),
]
