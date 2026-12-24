---
name: valkyrie-debug
description: Live agentic debugging of Windows, WSL2 Wine, and Android Winlator (ARM64EC / x64) C++ targets via the ValkyrieDbg MCP server.
---

# ValkyrieDbg Live Debugging Workflow

Use the `valkyrie` MCP tools to inspect live state instead of adding printfs or guessing from static code.

## 1. Before Launching
- Prefer a launch profile in `.valkyrie/profiles.json` (`debug_launch(profile="...")`) when available.
- Set initial breakpoints in `debug_launch(..., breakpoints=[...])` so they are bound **before `configurationDone`** (catching early `DllMain` / initialization calls).
- Prefer text-anchored breakpoints (`{"file": "...", "text": "exact unique snippet", "occurrence": 1}`) over raw line numbers so edits don't drift your breakpoints.
- For remote Android Winlator targets, ensure `adb forward tcp:<port> tcp:<port>` is active and `ValkAgent.exe` is running on the device (`auto_start_agent=False`).

## 2. Verify Symbols First
- On your first stop, check `list_modules(name_filter="<your_dll>")` and confirm `symbolStatus == "matched"`.
- If a module reports `pdb mismatch` or `no pdb`, **stop and tell the user** — it is an environment/deploy issue, not a debugger bug.

## 3. Collect Evidence Efficiently
- **Prefer `run_and_collect`** over manually repeating `continue_execution` + `evaluate` loops: install 1+ probe breakpoints with `evaluate` expressions, `max_hits`, and `callers` to capture a compact multi-hit trace in a single tool call.
- **Use `run_to_line`** when you want to advance to a specific source line without disturbing existing breakpoints in that file.
- Keep runs bounded (`timeout_s <= 60`, `stop_after_hits`, or `max_hits`).
- Avoid `pause` (Break All) on Winlator x64 (FEX) threads spinning in emulated code; set a breakpoint instead.
- Use `evaluate` for C++ expressions (`.`, `->`, `[i]`, unary `*`, `&`, C pointer casts like `*(uint32_t*)ptr`, constants, enumerators, `#define`s) and `read_memory(expression=..., count=...)` for raw struct/buffer dumps.

## 4. Cleanup
- Always call `debug_stop(mode="terminate")` (or `mode="detach"` if attached to a live process you want to keep running) when finished.

## 5. Reporting Debugger Faults (§7.8)
If ValkyrieDbg itself behaves wrongly (wrong line, bogus variable value, broken step, missing frame, adapter crash, or feature limitation):
1. Call `report_debugger_issue(summary, expected, observed, issue_class, confidence)` **before** working around the issue.
2. If cheap, re-run once and record `reproduced="2/2"` or `"1/2"`.
3. Tell the user in one clear line in your next message (including the `VDI-...` ID) when a `debugger_issue` was recorded (auto-detected or manually reported), and do **not** try to patch ValkyrieDbg inside another project's debugging session.
4. Do **not** file reports for `environment` issues (agent unreachable, missing `adb forward`, stale PDB mismatch) or `target` crashes.

## 6. Live & Offline Profiling (`ValkyrieProf`)
Use the profiler MCP tools to measure CPU hotspots, off-CPU waits, ARM64EC/FEX buckets, and hardware PMU metrics without attaching a debugger:
- **`profile_record(...)`**: launches (`program`/`args`/`cwd`, or a `.valkyrie/profiles.json` `profile`) or attaches (`pid`, `duration_ms`) via `ValkProf.exe record` (Protocol v5 monitor mode). Set `android_pmu=True` for root Android `simpleperf` grouped ARMv8 PMU + off-CPU merging over `adb`. Returns a compact summary (`ec_breakdown`, `global_pmu`, `top_hotspots`, `top_call_edges`, `top_waits`, `threads`) and saves the `.valkprof.json` file (which can also be opened in Visual Studio's native ValkyrieProf viewer).
- **`profile_inspect(filter=..., bucket=...)`**: queries the last recorded/imported profile (or any explicit `profile_path`) filtered by function/module/file substring or EC bucket (`native_arm64ec`, `ec_thunk`, `fex_jit`, `emulator_runtime`, `x64_pe`, `wine_unix`, `gpu_driver`, `kernel`).
- **`profile_line_heat(file_filter=..., include_source=True)`**: returns the hottest source lines with source excerpts from allowed roots so you can jump straight to the slow line.
- **`profile_import_perf(perf_data_path=...)`**: converts an offline Android `simpleperf` / Linux `perf.data` (`PERFILE2`) plus optional `kallsyms_path` and `so_dirs` into a `valkprof-v1` JSON profile and returns its summary.
