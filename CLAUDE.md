# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

ValkyrieDbg is a DLL-focused C++ debugger for MSVC-compiled PE DLLs (e.g. a custom `d3d12.dll`) running on Windows, inside Wine on Linux/WSL2, and inside Wine ARM64EC on Android (x64 DLLs under FEX, or native ARM64EC DLLs):

```text
VS 2022 / VS 18 (vsix/, DebugAdapterHost) --DAP JSON over stdio--> dbg_adapter.exe (adapter/, Windows-only, DIA SDK)
    --binary TCP protocol, port 47110 (localhost / WSL2 / adb forward)--> ValkAgent.exe (agent/, Win32 Debug API; runs under Windows or Wine)
    --> launcher -> child EXE -> target DLL
```

`HANDOFF.md` is the authoritative engineering doc (status, full file map, hard-won fixes, ARM64EC status and roadmap).

## Build

From a VS x64 Developer Command Prompt (`vcvars64.bat`; VS 2022 or VS 18 both work, and their bundled CMake/Ninja are fine), CMake ≥ 3.24 + Ninja:

```bat
cmake -S . -B build -G "Ninja Multi-Config"          :: DIA SDK auto-detected; else -DDIA_SDK_DIR="...\DIA SDK"
cmake --build build --config Debug
cmake --build build --config Release
cmake --build build --config RelWithDebInfo           :: needed by the /O2 optimized-debugging cases (71-79)
```

Outputs land in `build\bin\<Config>\` (`msdia140.dll` is copied beside `dbg_adapter.exe`). The DIA symbolizer, unwinders and TCP client are the `valk_symbols` static library (`adapter/CMakeLists.txt`), linked by both `dbg_adapter` and the profiler CLI `ValkProf` (`profiler/`).

ARM64EC flavour (needs the "MSVC ARM64EC build tools" VS component; any prompt): `tools\build_arm64ec.bat` → `build-arm64ec\bin\` with the native `ValkAgent.exe` (Release) and ARM64EC `fake_d3d12`/`fake_dxgi` (Debug) and `fake_d3d12_opt` (RelWithDebInfo). The adapter, VSIX, `test_host` and `test_launcher` stay x64.

VSIX (requires VS extension development workload). It bundles `build\bin\Release\{dbg_adapter.exe, msdia140.dll, ValkAgent.exe}` and, when `tools\build_arm64ec.bat` has been run, the native agent from `build-arm64ec\bin\Release` as `Native\ARM64EC\ValkAgent.exe` (the build only warns if it's missing). A post-build target (`PackageAgentsZip`) also writes `vsix\bin\Release\ValkyrieDbg-agents-<ver>.zip` with both agents. Rebuild the Release native targets first:

```bat
msbuild vsix\ValkyrieDbg.csproj /t:Restore /p:Configuration=Release /p:Platform=AnyCPU
msbuild vsix\ValkyrieDbg.csproj /t:Rebuild /p:Configuration=Release /p:Platform=AnyCPU
```

`/p:Platform=AnyCPU` is required inside a vcvars64 prompt, because vcvars sets `Platform=x64` and the csproj only defines `AnyCPU` configurations (error: "BaseOutputPath/OutputPath property is not set").

## Tests

The Python suite uses `dbg_adapter.exe` / `ValkAgent.exe` / `unit_tests.exe` from `build\bin\Release` and `test_host.exe` / `test_launcher.exe` / fake DLLs from `build\bin\Debug` (and `/O2` targets from `build\bin\RelWithDebInfo`). **Build all three configs before running it.**

```bat
build\bin\Release\unit_tests.exe                         :: 63 in-memory C++20 unit tests (~3 s), no CLI args
python tools\run_all_tests.py --tier smoke --jobs 8      :: tiers: unit | smoke | core (default) | wine | wine-ec | soak | matrix | full
python tools\run_all_tests.py "113." --jobs 1            :: single case: positional case-insensitive substring filter on the case name
python tools\run_all_tests.py "DLL reload" --fail-fast
python tools\run_all_tests.py --list-counts
```

- Unit-test gotcha: `DapServerT` runs on its own thread in `AdapterFixture` and sends a DAP response *before* issuing the agent call (e.g. `HandleNext` → `SendResponse` → `StartLineStep`). After `f.Request(...)`, use the mock's `WaitFor*Count` helpers (`tests/mock_adapter_components.hpp`) before asserting on `singleStepCalls` / `continueCalls` / `setBpCalls`. Don't read those vectors directly.
- Where cases live: unit tests are in the `cases[]` table in `tests/unit_tests.cpp` `main()`. Python cases 01–70 are in `tools/run_all_tests.py` (`ALL_TESTS`), 71–199 are in `tools/tests_extended.py` (`EXTENDED_TESTS`), and the declarative combinatorial matrix is in `tools/tests_matrix.py`. Smoke/soak membership is the `SMOKE_NUMS` / `SOAK_NUMS` sets in `run_all_tests.py`.
- Wine tiers run `wine` (not `wine64`) via `wsl` in WSL2 Ubuntu. WSL (`/mnt/c/...`) and Wine (`Z:\mnt\c\...`) paths are derived from the checkout location via `to_wsl_path` / `to_wine_z_path` in `tools/e2e_test.py`, so any drive-letter checkout works. The VSIX's dev defaults come from the optional `VALKYRIEDBG_ROOT` env var (`LaunchConfig.DevBuildPath`). At launch, `LaunchConfig.ResolveNativePaths` picks the adapter/agent from the dialog's dev binaries folder (`DevBinariesDir`), then `VALKYRIEDBG_ROOT\build\bin\Release`, then the bundled `<ext>\Native\`, and prints the chosen paths to Debug Output. Pointing it at `build\bin\Release` means an adapter fix needs only a rebuild, not a VSIX reinstall (stop debugging first, since a running `dbg_adapter.exe` can't be overwritten).
- `dbg_adapter.exe` options: `--log <file>` / `--log-dir <dir>`, `--verbose-log`, `--step-timeout <seconds>` (also `/steptimeout:<n>`; how long one F10/F11 may keep stepping a single source line before stopping mid-line, default 10, 0 = no limit; the VSIX passes `StepTimeoutSeconds`). `--list-processes [--host H] [--port P]` prints the agent machine's processes as JSON (`ListProcesses` RPC, used by the VSIX Attach tab) and exits.
- Flight-recorder triage: `python tools\analyze_log.py <logs dir | session_*.jsonl | ValkyrieDbg_Diagnostics_*.zip> [--tail N] [--json]`.

### Android / Winlator (adb)

The Wine-backed cases (`--tier wine`, and `[wine|` matrix cases) can target the phone instead of WSL: `VALK_WINE_TARGET=android` (see `tools/wine_target.py`). Run `python tools\wine_target.py deploy` (copies agent + harness to `C:\valkyrie` in the container), start one *bootstrap* agent in Winlator (`C:\valkyrie\Release\ValkAgent.exe --port 47110`; it opens the agent window), then run the suite with the env var set. The tests spawn further agents and attach targets through the bootstrap (`cmd /c start` with `followChildren=false`) and kill them via `adb shell pkill`. x64 code runs under FEX in an ARM64EC Wine, so some failures are platform differences rather than debugger bugs: hardware exceptions in emulated code skip the first-chance debug event, FEX doesn't fault on integer divide-by-zero/`ud2`/stack overflow, and `ntdll` frames are native ARM64 (the x64 unwinder stops there). Known platform failures are listed in `ANDROID_KNOWN_FAILURES` (`tools/run_all_tests.py`) and reported as XFAIL/XPASS, so only unexpected failures fail the run. Add a case there only after the root cause is understood.
- ARM64EC on the phone (build with `tools\build_arm64ec.bat`, then `deploy`): `VALK_ANDROID_AGENT=arm64ec` spawns the native agent (`C:\valkyrie\ARM64EC`), and `VALK_WINE_HARNESS=arm64ec` makes the Wine cases load the ARM64EC `fake_d3d12`/`fake_dxgi` from `C:\valkyrie\DebugEC` (and the ARM64EC `/O2` `fake_d3d12_opt` from `C:\valkyrie\RelWithDebInfoEC`, used by 147 and by 164–173, which are the `/O2` cases 71–79 and 162 run through Wine) (native code, so the FEX-only entries in `EMULATED_DEBUGGEE_ONLY` don't apply). After agent or stepping changes, run `python tools\run_all_tests.py --tier wine-ec --jobs 1`: it runs the wine tier on the phone once per agent/harness combination (x64/x64, arm64ec/x64, arm64ec/arm64ec; `WINE_EC_COMBOS`) and exits non-zero if any combination has an unexpected failure.
- On every connect the agent sends an `agent_info` diag event after the Hello reply (`agent/agent_host_info.hpp`: build x64/arm64ec, Windows or Wine version, native machine). The adapter prints it to the Debug Output window, e.g. `x64 build (emulated) on Wine 9.0 (Linux, ARM64 host)`, plus a hint to use the ARM64EC agent. That line is the quickest way to see which agent a session is using.
- After a protocol bump the bootstrap must be restarted with the new agent. Until then, `VALK_BOOTSTRAP_ADAPTER=<path to an old-protocol dbg_adapter.exe>` lets `wine_target` keep spawning through the old bootstrap.
- Put binaries in the container's own `C:` drive (`<app data>/files/imagefs/home/xuser/.wine/drive_c/...`), owned by the app uid and with the app's full SELinux label (including MCS categories). The app usually can't read `/sdcard` because of scoped storage, even though Winlator maps a drive letter to it.
- Start the agent **from inside Winlator** (its Wine cmd or file manager). Starting it from adb via `run-as` puts it in the `runas_app` SELinux domain, where Wine can't map `ntdll` executable, so it crashes at startup. `runcon` into `untrusted_app` is not possible.
- In Git Bash, set `MSYS_NO_PATHCONV=1` for `adb` calls, otherwise `/sdcard/...` arguments get rewritten into Windows paths. With it set, local paths must be written as `C:/...`.
- More platform behavior seen on the phone:
  - A BP on a function's first instruction corrupts RDX.
  - FEX single-step traps per translated block.
  - `DebugBreakProcess` against a thread spinning in emulated code kills the target.
  - `SuspendThread` on a sibling that is mid-dispatch of its own int3 can block the agent (case 64).
  - Proton maps a child EXE into its parent as an image during `CreateProcess` (B28: EXE images are never targets).
- Triage on the phone: `adb shell` runs as root, so `/proc/<pid>/task/*/{wchan,syscall}` shows where agent/target threads block (`anon_pipe_read` = waiting on wineserver). The flight recorder only flushes `stopped`/`exit`/warn/err/`session`/`pdb`/`bp`/`agent`/`step` records, so a `terminate()`d adapter loses its unflushed tail; closing its stdin lets a non-wedged adapter exit and flush. Agent `EvtDiagLog` (`agent` comp) is always flushed, so temporary agent-side breadcrumbs are the reliable probe.

## Architecture

**C++20 traits-bundle dependency injection.** The core logic is class templates parameterized by a traits bundle, with no virtual interfaces:
- Agent: `DebugSessionT<Traits>` (`agent/debug_session.inl`) and `TcpServerT<Traits>`. The concepts (`ProcessBackendConcept`, `AgentTraits`, an OS-neutral `OsDebugEvent`) are in `agent/agent_traits.hpp`. The production bundle `WinX64AgentTraits` plus `Win32ProcessBackend<Arch>` is in `agent/win32_process_backend.hpp`.
- Adapter: `DapServerT<Traits>` (`adapter/dap_server.inl`). The concepts (`AgentClientConcept`, `SymbolEngineConcept`, `DapTransportConcept`) are in `adapter/adapter_traits.hpp`. The production bundle `WinX64AdapterTraits` (`TcpAgentClient`, `DiaSymbolEngine`, `StdioDapTransport`) is in `adapter/win32_adapter_traits.hpp`.
- Architecture abstraction: `protocol/arch_traits.hpp` (`ArchConcept`, `X64Arch`). This covers BP opcode bytes (multi-byte capable), IP/SP/FP, the single-step flag, and display registers. Arch-specific behavior goes here.
- ARM64EC is *not* a separate arch type: an ARM64EC process exposes every thread through the x64 `CONTEXT`, with native registers mapped onto x64 ones (`X64Arch::Arm64EcGpr`/`Arm64EcSetGpr`: x0=RCX … fp=RBP, sp=RSP, lr/x6/x7/x9–x12/x15 = `x87Low[0..7]`, x16/x17 = `x87High` pieces, d8–d15 = `xmmLow[8..15]`). What changes per address is the *code kind*, from the image's CHPE code map (`protocol/pe_hybrid.hpp`, `ModuleInfo::codeRanges`): native ARM64EC/ARM64 code gets the 4-byte `BRK #0xF000`, software single-step (`protocol/arm64_decode.hpp`, `DebugSessionT::ArmSingleStep`), ARM64 unwinding from `ExtraRFETable`/`.pdata` (`adapter/arm64_unwind.hpp`), `CV_ARM64_*` locals and the "Registers (ARM64EC)" view.
- `main.cpp` in each of `agent/` and `adapter/` only instantiates the production bundle. `tests/mock_process_backend.hpp` and `tests/mock_adapter_components.hpp` define `TestX64AgentTraits` / `TestX64AdapterTraits` by **inheriting** from the production bundles and overriding components. `unit_tests` links only `wire_protocol` and the headers, not Win32 or DIA.
- Keep `debug_session.inl` / `dap_server.inl` free of OS and DIA headers. OS calls go through the backend/client/symbol-engine components.

**Agent window vs `--console`.** `ValkAgent.exe` is a Windows-subsystem exe. Without `--console` it opens the agent window (`agent/agent_gui.cpp`: status, connected debugger, debugged processes with per-process Kill (`DebugSessionT::TerminateOne`) and Detach all / Kill all, Options → port saved in `ValkAgent.ini`, Copy connection info). Everything that spawns an agent passes `--console` before `--port` (the adapter adds `--quiet`, so the agent doesn't attach to the adapter's console), and the kill patterns match `--port <n>$`. The window's state is the OS-free `AgentStatusModel` (`agent/agent_status_model.hpp`), fed by the session's event sink and `TcpServerT::SetObserver`. The sink runs on the debug thread, so it must never block: the model takes a short lock and the window is only `PostMessage`d. In `--console` mode console debuggees get `CREATE_NO_WINDOW` when the agent has no console (`HideDebuggeeConsoleWithoutOwn`). Otherwise Windows gives each one a new console (a Windows Terminal tab), and under the debugger they exit non-zero.

**Agent/adapter split.**
- `protocol/wire_protocol.hpp` holds the binary RPC + event protocol (`kProtocolVersion = 5`). Every request and event is routed by PID. Changing the protocol means editing both sides and bumping the version; the adapter refuses an agent whose Hello reports a different version (B30).
- The agent owns everything that has to be fast or happen inside the target: breakpoint patching and memory masking, agent-side `StepRange` (F10 without per-instruction round trips), first-chance exception filtering, multi-process `DEBUG_PROCESS` following, PE/CodeView inspection (`pe_inspector.cpp`), and the Detach drain.
- The adapter owns symbols and DAP semantics: DIA PDB loading (`dia_symbols.cpp`), x64 `.pdata`/`.xdata` unwinding, locals and expression eval, source↔address BP binding, the per-stop 4 KB memory page cache, and the StepOut/Pause logic.
- Connection loss (B47): if the agent socket closes without the adapter calling `Disconnect()`, `TcpClient` fires the connection-lost callback, and `DapServerT::HandleAgentConnectionLost` (via the event queue) prints a "Lost connection to the agent" line and sends `terminated`, at most once per session. The socket has keepalive (~15 s for a half-open peer).
- Diagnostics: `adapter/diag_log.hpp` is the always-on JSONL flight recorder (`%LocalAppData%\ValkyrieDbg\logs\session_*.jsonl`, last 10 kept). It interleaves agent `EvtDiagLog` events. `adapter/json.hpp` is the in-house JSON library.
- `profiler/` is ValkyrieProf (HANDOFF §8): OS-free headers (`profile_model.hpp`, plug-in `classify.hpp`, `aggregate.hpp`, `perf_data_reader.hpp`, `elf_symbols.hpp`, `perf_import.hpp`, native `valkprof-v1` and summary exporters), host-side `symbolize.hpp` (DIA + x64/ARM64 unwind + 4 KB page cache + PE export fallback), live Protocol v5 `capture_agent.hpp`, Android `adb_runner.hpp` + `android_simpleperf.hpp` (root `simpleperf` grouped ARMv8 PMU + off-CPU + cached `.so`/kallsyms), and `ValkProf.exe` (`record [--android]` / `import-perf` / `report` / `export`). `agent/profiler_session.{hpp,inl}` runs monitor-mode sampling without `DEBUG_PROCESS` (`ProfModules=18`, `ProfThreads=19`, `ProfStart=20`, `ProfStop=21`, `EvtProfSamples=108`, `EvtProfStatus=109`, `EvtProfModules=110`). Visualization and live recording are 100% native inside Visual Studio (`vsix/ProfilerToolWindow`, `ProfileTargetDialog`, `FlameGraphControl`, `ThreadTimelineControl`, `ProfileHeatMargin` — zero browser/Firefox dependency). `test_host --prof hot|mem|thunk|wait|probe [--prof-ms N]` runs the benchmark workloads; `--tier prof` runs the live & perf.data profiler cases.
- `tools/valkyrie_mcp.py` is the MCP server for agent-driven debugging and profiling (HANDOFF §7 & §8), registered in `.mcp.json`. It drives `dbg_adapter.exe` through `DapClient` (`tools/e2e_test.py`) and `ValkProf.exe` (`profile_record`, `profile_import_perf`, `profile_inspect`, `profile_line_heat`); it uses FastMCP when `tools/requirements-mcp.txt` is installed and a built-in stdlib JSON-RPC server otherwise (`--stdlib-stdio` forces it). §7.8 issue bundles go to `%LocalAppData%\ValkyrieDbg\issues` and stay on the machine; `tools/replay_dap.py` replays a bundle's DAP transcript. The adapter supports DAP `readMemory` and `modules` for it. The Claude Code plugin `plugin/valkyrie-debug/` (skills + a `PreToolUse` agent-reachability hook) starts the same server through `scripts/run_mcp.py`, which finds the checkout via `VALKYRIEDBG_ROOT`, the plugin's location, or the cwd; load it in place with `claude --plugin-dir plugin/valkyrie-debug`.
- `test_harness/` contains the debug targets: `test_host.exe` (flags such as `--edge 1..24`, `--opt`, `--noexp`, `--reload-dll`, `--crash`), `test_launcher.exe` (`--grandchild`, `--dual`), and fake DLLs (`fake_d3d12`, `/O2` `fake_d3d12_opt`, `fake_dxgi`, zero-export `fake_noexp`). Add new debugger scenarios here and drive them from a Python case.

## Critical invariants (do not regress — full rationale in HANDOFF.md §4)

- **Single `send()` per frame.** Coalesce the header and payload into one buffer on both sides. Split sends trigger Linux's 40 ms delayed ACK on every RPC.
- **Static CRT (`/MT[d]`) + embedded debug info (`/Z7`, `/DEBUG:FULL`)** are forced in the root `CMakeLists.txt`. Wine has no MSVC debug CRT DLLs.
- **DIA is loaded without registration.** `msdia140.dll` is loaded via `LoadLibraryW` + `DllGetClassObject` from the adapter's directory. Never require `regsvr32`.
- **Key everything by `(pid, baseAddress)`.** Launcher and child both load at `0x140000000` under Wine.
- **`EXCEPTION_BREAKPOINT` handler order:** pauseRequested → known BP → initial/entry BP → recently-removed stale BP (rewind RIP). The known-BP check must come before the initial-BP check.
- **StepRange CALL detection** must not rely on `Rsp < startRsp` alone, because prologs break it. Recursion is handled with `rangeCallRsp`.
- **Always clear the Trap Flag** (`Arch::SetSingleStep(regs, false)`) when a step is cancelled (B26). Symbol-less step start → stop after 1 instruction (B27).
- **Never set the Trap Flag on a thread in native ARM64EC code**: under Wine/FEX the thread silently exits. Arm every step through `ArmSingleStep` (TF for x64 code, temporary successor BRKs for native code) and cancel with `CancelSoftStep` wherever TF would be cleared. A 0xCC written into native code doesn't trap either; it corrupts the instruction, so BP opcodes are always chosen per address (`OpcodeFor`/`IsNativeCodeAt`).
- **Caller frames are scoped at the call instruction** (`UnwoundFrame::scopeVA`: `rip - 1`, or `pc - 4` in native code; B34). MSVC's ARM64 register live ranges end right after the `BL`, so looking up locals at the return address shows the caller's d8–d15/x19–x28 locals as `<unreadable>`.
- **ARM64 `BL` pushes nothing**: call detection (StepRange step-over: `lastStepCallRet`) and StepOut's "real return" test (`m_stepOutCallerSp`) must not assume an x64-style return address at `[SP]` or SP+8 after return. PAC-signed return addresses are stripped with `VaMaskFor(highest mapped address)`, because Android kernels often use a 39-bit VA.
- **Call the symbol engine only through `Symbols()->` in `DapServerT` (B48).** Both the DAP request thread and the event worker use it, and DIA's `SymbolManager` has no lock. The proxy holds `m_symMtx` for one call; don't hold it across a handler, and keep the order `m_stateMtx` → `m_symMtx` → `m_memCacheMtx`.
- **Internal vs user breakpoints are ref-counted.** Removing an internal BP (`isInternal = true`) must not delete a co-located user BP.
- **DLL unload purges BPs** in `[base, base+imageSize)`. The adapter then resets `verified = false` so the BPs re-bind on reload.
- **VS DebugAdapterHost quirks:**
  - `launch.json` needs `languageMappings` with the C++ GUID `3A12D0B7-C26C-11D0-B442-00A0244A1DD2`.
  - `stopOnEntry` must emit `reason: "step"`, not `"entry"`.
  - The VSCT Debug menu is `guidVSDebugGroup` / `IDM_DEBUG_MENU`, not `guidSHLMainMenu`.
- **Test infra: pipes must be drained.** Never give a persistent pooled `ValkAgent.exe` `stderr=subprocess.PIPE` without a reader thread (use `DEVNULL`), because the pipe fills and deadlocks the agent. Likewise `DapClient` (`tools/e2e_test.py`) drains the adapter's stdout/stderr on background threads. If stdout isn't drained, ~20 per-DLL `output` events in unfiltered mode fill the 4 KB pipe during a test's `sleep`. The adapter's event thread then blocks in `SendEvent`, the TargetDllLoaded micro-pause never continues, and the debuggee freezes in `NtMapViewOfSection`. Keep it that way. Kill Wine agents with `wsl -- pkill -f "ValkAgent.exe --console --port <port>"`.

New bug fixes are tagged `B<n>` (e.g. B26/B27) in code, test names and commits. Add a regression case named with the tag.
