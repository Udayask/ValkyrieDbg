# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

ValkyrieDbg is a DLL-focused C++ debugger for MSVC-compiled PE DLLs (e.g. a custom `d3d12.dll`) running on Windows, inside Wine on Linux/WSL2, and (next milestone) Wine ARM64EC on Android:

```text
VS 2022 / VS 18 (vsix/, DebugAdapterHost) --DAP JSON over stdio--> dbg_adapter.exe (adapter/, Windows-only, DIA SDK)
    --binary TCP protocol, port 47110 (localhost / WSL2 / adb forward)--> dbg_agent.exe (agent/, Win32 Debug API; runs under Windows or Wine)
    --> launcher -> child EXE -> target DLL
```

`HANDOFF.md` is the authoritative engineering doc (status, full file map, hard-won fixes, Stage 3 ARM64EC roadmap).

## Build

From a VS x64 Developer Command Prompt (`vcvars64.bat`; VS 2022 or VS 18 both work, and their bundled CMake/Ninja are fine), CMake ≥ 3.24 + Ninja:

```bat
cmake -S . -B build -G "Ninja Multi-Config"          :: DIA SDK auto-detected; else -DDIA_SDK_DIR="...\DIA SDK"
cmake --build build --config Debug
cmake --build build --config Release
cmake --build build --config RelWithDebInfo           :: needed by the /O2 optimized-debugging cases (71-79)
```

Outputs land in `build\bin\<Config>\` (`msdia140.dll` is copied beside `dbg_adapter.exe`).

VSIX (requires VS extension development workload). It bundles `build\bin\Release\{dbg_adapter.exe, msdia140.dll, dbg_agent.exe}`, so rebuild the Release native targets first:

```bat
msbuild vsix\ValkyrieDbg.csproj /t:Restore /p:Configuration=Release /p:Platform=AnyCPU
msbuild vsix\ValkyrieDbg.csproj /t:Rebuild /p:Configuration=Release /p:Platform=AnyCPU
```

`/p:Platform=AnyCPU` is required inside a vcvars64 prompt, because vcvars sets `Platform=x64` and the csproj only defines `AnyCPU` configurations (error: "BaseOutputPath/OutputPath property is not set").

## Tests

The Python suite uses `dbg_adapter.exe` / `dbg_agent.exe` / `unit_tests.exe` from `build\bin\Release` and `test_host.exe` / `test_launcher.exe` / fake DLLs from `build\bin\Debug` (and `/O2` targets from `build\bin\RelWithDebInfo`). **Build all three configs before running it.**

```bat
build\bin\Release\unit_tests.exe                         :: 19 in-memory C++20 unit tests (~1.2 s), no CLI args
python tools\run_all_tests.py --tier smoke --jobs 8      :: tiers: unit | smoke | core (default) | wine | soak | matrix | full
python tools\run_all_tests.py "113." --jobs 1            :: single case: positional case-insensitive substring filter on the case name
python tools\run_all_tests.py "DLL reload" --fail-fast
python tools\run_all_tests.py --list-counts
```

- Unit-test gotcha: `DapServerT` runs on its own thread in `AdapterFixture` and sends a DAP response *before* issuing the agent call (e.g. `HandleNext` → `SendResponse` → `StartLineStep`). After `f.Request(...)`, use the mock's `WaitFor*Count` helpers (`tests/mock_adapter_components.hpp`) before asserting on `singleStepCalls` / `continueCalls` / `setBpCalls`. Don't read those vectors directly.
- Where cases live: unit tests are in the `cases[]` table in `tests/unit_tests.cpp` `main()`. Python cases 01–70 are in `tools/run_all_tests.py` (`ALL_TESTS`), 71–163 are in `tools/tests_extended.py` (`EXTENDED_TESTS`), and the declarative combinatorial matrix is in `tools/tests_matrix.py`. Smoke/soak membership is the `SMOKE_NUMS` / `SOAK_NUMS` sets in `run_all_tests.py`.
- Wine tiers run `wine` (not `wine64`) via `wsl` in WSL2 Ubuntu. WSL (`/mnt/c/...`) and Wine (`Z:\mnt\c\...`) paths are derived from the checkout location via `to_wsl_path` / `to_wine_z_path` in `tools/e2e_test.py`, so any drive-letter checkout works. The VSIX's dev defaults and local-binary fallback come from the optional `VALKYRIEDBG_ROOT` env var (`LaunchConfig.DevBuildPath`).
- `dbg_adapter.exe` options: `--log <file>` / `--log-dir <dir>`, `--verbose-log`, `--step-timeout <seconds>` (also `/steptimeout:<n>`; how long one F10/F11 may keep stepping a single source line before stopping mid-line, default 10, 0 = no limit; the VSIX passes `StepTimeoutSeconds`).
- Flight-recorder triage: `python tools\analyze_log.py <logs dir | session_*.jsonl | ValkyrieDbg_Diagnostics_*.zip> [--tail N] [--json]`.

### Android / Winlator (adb)

The Wine-backed cases (`--tier wine`, and `[wine|` matrix cases) can target the phone instead of WSL: `VALK_WINE_TARGET=android` (see `tools/wine_target.py`). Run `python tools\wine_target.py deploy` (copies agent + harness to `C:\valkyrie` in the container), start one *bootstrap* agent in Winlator (`C:\valkyrie\Release\dbg_agent.exe --port 47110`), then run the suite with the env var set. The tests spawn further agents and attach targets through the bootstrap (`cmd /c start` with `followChildren=false`) and kill them via `adb shell pkill`. x64 code runs under FEX in an ARM64EC Wine, so some failures are platform differences rather than debugger bugs: hardware exceptions in emulated code skip the first-chance debug event, FEX doesn't fault on integer divide-by-zero/`ud2`/stack overflow, and `ntdll` frames are native ARM64 (the x64 unwinder stops there). Known platform failures are listed in `ANDROID_KNOWN_FAILURES` (`tools/run_all_tests.py`) and reported as XFAIL/XPASS, so only unexpected failures fail the run. Add a case there only after the root cause is understood.
- Put binaries in the container's own `C:` drive (`<app data>/files/imagefs/home/xuser/.wine/drive_c/...`), owned by the app uid and with the app's full SELinux label (including MCS categories). The app usually can't read `/sdcard` because of scoped storage, even though Winlator maps a drive letter to it.
- Start the agent **from inside Winlator** (its Wine cmd or file manager). Starting it from adb via `run-as` puts it in the `runas_app` SELinux domain, where Wine can't map `ntdll` executable, so it crashes at startup. `runcon` into `untrusted_app` is not possible.
- In Git Bash, set `MSYS_NO_PATHCONV=1` for `adb` calls, otherwise `/sdcard/...` arguments get rewritten into Windows paths. With it set, local paths must be written as `C:/...`.
- More platform behavior seen on the phone:
  - A BP on a function's first instruction corrupts RDX.
  - FEX single-step traps per translated block.
  - `DebugBreakProcess` against a thread spinning in emulated code kills the target.
  - `SuspendThread` on a sibling that is mid-dispatch of its own int3 can block the agent (case 64).
  - Proton maps a child EXE into its parent as an image during `CreateProcess` (B28: EXE images are never targets).
- Triage on the phone: `adb shell` runs as root, so `/proc/<pid>/task/*/{wchan,syscall}` shows where agent/target threads block (`anon_pipe_read` = waiting on wineserver). The flight recorder only flushes `stopped`/`exit`/warn/err/`session`/`pdb`/`bp`/`agent` records, so a `terminate()`d adapter loses its unflushed tail; closing its stdin lets a non-wedged adapter exit and flush. Agent `EvtDiagLog` (`agent` comp) is always flushed, so temporary agent-side breadcrumbs are the reliable probe.

## Architecture

**C++20 traits-bundle dependency injection.** The core logic is class templates parameterized by a traits bundle, with no virtual interfaces:
- Agent: `DebugSessionT<Traits>` (`agent/debug_session.inl`) and `TcpServerT<Traits>`. The concepts (`ProcessBackendConcept`, `AgentTraits`, an OS-neutral `OsDebugEvent`) are in `agent/agent_traits.hpp`. The production bundle `WinX64AgentTraits` plus `Win32ProcessBackend<Arch>` is in `agent/win32_process_backend.hpp`.
- Adapter: `DapServerT<Traits>` (`adapter/dap_server.inl`). The concepts (`AgentClientConcept`, `SymbolEngineConcept`, `DapTransportConcept`) are in `adapter/adapter_traits.hpp`. The production bundle `WinX64AdapterTraits` (`TcpAgentClient`, `DiaSymbolEngine`, `StdioDapTransport`) is in `adapter/win32_adapter_traits.hpp`.
- Architecture abstraction: `protocol/arch_traits.hpp` (`ArchConcept`, `X64Arch`). This covers BP opcode bytes (multi-byte capable), IP/SP/FP, the single-step flag, and display registers. Arch-specific behavior goes here so that ARM64EC can be added as a new arch type.
- `main.cpp` in each of `agent/` and `adapter/` only instantiates the production bundle. `tests/mock_process_backend.hpp` and `tests/mock_adapter_components.hpp` define `TestX64AgentTraits` / `TestX64AdapterTraits` by **inheriting** from the production bundles and overriding components. `unit_tests` links only `wire_protocol` and the headers, not Win32 or DIA.
- Keep `debug_session.inl` / `dap_server.inl` free of OS and DIA headers. OS calls go through the backend/client/symbol-engine components.

**Agent/adapter split.**
- `protocol/wire_protocol.hpp` holds the binary RPC + event protocol (`kProtocolVersion = 3`). Every request and event is routed by PID. Changing the protocol means editing both sides and bumping the version; the adapter refuses an agent whose Hello reports a different version (B30).
- The agent owns everything that has to be fast or happen inside the target: breakpoint patching and memory masking, agent-side `StepRange` (F10 without per-instruction round trips), first-chance exception filtering, multi-process `DEBUG_PROCESS` following, PE/CodeView inspection (`pe_inspector.cpp`), and the Detach drain.
- The adapter owns symbols and DAP semantics: DIA PDB loading (`dia_symbols.cpp`), x64 `.pdata`/`.xdata` unwinding, locals and expression eval, source↔address BP binding, the per-stop 4 KB memory page cache, and the StepOut/Pause logic.
- Diagnostics: `adapter/diag_log.hpp` is the always-on JSONL flight recorder (`%LocalAppData%\ValkyrieDbg\logs\session_*.jsonl`, last 10 kept). It interleaves agent `EvtDiagLog` events. `adapter/json.hpp` is the in-house JSON library.
- `test_harness/` contains the debug targets: `test_host.exe` (flags such as `--edge 1..22`, `--opt`, `--noexp`, `--reload-dll`, `--crash`), `test_launcher.exe` (`--grandchild`, `--dual`), and fake DLLs (`fake_d3d12`, `/O2` `fake_d3d12_opt`, `fake_dxgi`, zero-export `fake_noexp`). Add new debugger scenarios here and drive them from a Python case.

## Critical invariants (do not regress — full rationale in HANDOFF.md §4)

- **Single `send()` per frame.** Coalesce the header and payload into one buffer on both sides. Split sends trigger Linux's 40 ms delayed ACK on every RPC.
- **Static CRT (`/MT[d]`) + embedded debug info (`/Z7`, `/DEBUG:FULL`)** are forced in the root `CMakeLists.txt`. Wine has no MSVC debug CRT DLLs.
- **DIA is loaded without registration.** `msdia140.dll` is loaded via `LoadLibraryW` + `DllGetClassObject` from the adapter's directory. Never require `regsvr32`.
- **Key everything by `(pid, baseAddress)`.** Launcher and child both load at `0x140000000` under Wine.
- **`EXCEPTION_BREAKPOINT` handler order:** pauseRequested → known BP → initial/entry BP → recently-removed stale BP (rewind RIP). The known-BP check must come before the initial-BP check.
- **StepRange CALL detection** must not rely on `Rsp < startRsp` alone, because prologs break it. Recursion is handled with `rangeCallRsp`.
- **Always clear the Trap Flag** (`Arch::SetSingleStep(regs, false)`) when a step is cancelled (B26). Symbol-less step start → stop after 1 instruction (B27).
- **Internal vs user breakpoints are ref-counted.** Removing an internal BP (`isInternal = true`) must not delete a co-located user BP.
- **DLL unload purges BPs** in `[base, base+imageSize)`. The adapter then resets `verified = false` so the BPs re-bind on reload.
- **VS DebugAdapterHost quirks:**
  - `launch.json` needs `languageMappings` with the C++ GUID `3A12D0B7-C26C-11D0-B442-00A0244A1DD2`.
  - `stopOnEntry` must emit `reason: "step"`, not `"entry"`.
  - The VSCT Debug menu is `guidVSDebugGroup` / `IDM_DEBUG_MENU`, not `guidSHLMainMenu`.
- **Test infra: pipes must be drained.** Never give a persistent pooled `dbg_agent.exe` `stderr=subprocess.PIPE` without a reader thread (use `DEVNULL`), because the pipe fills and deadlocks the agent. Likewise `DapClient` (`tools/e2e_test.py`) drains the adapter's stdout/stderr on background threads. If stdout isn't drained, ~20 per-DLL `output` events in unfiltered mode fill the 4 KB pipe during a test's `sleep`. The adapter's event thread then blocks in `SendEvent`, the TargetDllLoaded micro-pause never continues, and the debuggee freezes in `NtMapViewOfSection`. Keep it that way. Kill Wine agents with `wsl -- pkill -f "dbg_agent.exe --port <port>"`.

New bug fixes are tagged `B<n>` (e.g. B26/B27) in code, test names and commits. Add a regression case named with the tag.
