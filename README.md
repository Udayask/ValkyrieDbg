# ValkyrieDbg — Skunkworks Wine & Cross-PE DLL Debugger

A high-speed, DLL-focused C++ debugger (`DAP` + Microsoft `DIA SDK` + pure Win32 Debug API agent) with a **Visual Studio 2022 / VS 18 VSIX extension (`ValkyrieDbg`)**, designed for debugging MSVC-compiled PE DLLs (such as a custom `d3d12.dll` runtime) running:
- Locally on **Windows**
- Inside **Wine on Linux / WSL2** over TCP
- Inside **Wine ARM64EC on Android** over `adb forward`

## Architecture

```text
Visual Studio 2022 / VS 18 (ValkyrieDbg VSIX -> DebugAdapterHost / DAP)
        │  stdin/stdout (DAP JSON)
        ▼
  dbg_adapter.exe  (Windows: DIA SDK PDB symbols, x64 .pdata unwinder,
        │           4 KB memory page cache, .xdata cache, expression eval)
        │  TCP (127.0.0.1:47110 — localhost, WSL2 forward, or `adb forward`)
        ▼
  dbg_agent.exe    (Target: Win32 Debug API + Winsock2, static CRT /MT,
        │           DEBUG_PROCESS multi-process, agent-side StepRange)
        ▼
  Launcher -> Child EXE + Target DLL (d3d12.dll / fake_d3d12.dll)
```

## Key Features
- **Sub-millisecond Wine stepping:** Single-`send()` TCP framing (no 40 ms Delayed ACK), 4 KB per-stop memory page cache, permanent `.xdata` unwind cache, embedded stop registers, and agent-side `StepRange` (~2.5 ms per `F10` step across Windows ↔ WSL2 Wine 9.0).
- **Launcher → Child EXE → Dynamic DLL:** Uses `DEBUG_PROCESS` with `(pid, baseAddress)` module keying—stays attached to spawned child games after the launcher exits, and binds deferred DLL breakpoints before `DllMain` runs.
- **D3D12-ready ergonomics:** Silently suppresses non-target first-chance SEH noise (e.g. `SetThreadName`), auto-breaks on Access Violations with exact read/write faulting address, deadlock-aware **Break All** (skips `ntdll!DbgBreakPoint` and focuses the target DLL thread), and multi-thread-safe breakpoint re-arming.
- **ValkyrieDbg VSIX (`vsix/`):** Dark-glass Skunkworks launcher dialog (browse `.exe`, working directory, args, target DLLs, PDB symbol paths, `Win → WSL Z:\` path converter, live TCP agent ping, one-click **Export Diagnostics .zip**) bundling `/O2` `dbg_adapter.exe`, `msdia140.dll`, and `dbg_agent.exe`.
- **Always-on Flight Recorder & Triage CLI:** Structured rotating JSONL logs (`%LocalAppData%\ValkyrieDbg\logs\session_*.jsonl`, last 10 sessions) interleaving adapter (`session`, `dap`, `rpc`, `pdb`, `bp`, `step`) and target agent (`EvtDiagLog`) events with millisecond timings, PDB GUID/Age verification, and `tools\analyze_log.py` for 1-page root-cause reports from `.jsonl` or exported `.zip` bundles.

## Build Native Binaries (CMake + MSVC + Ninja Multi-Config)

From a Visual Studio x64 Developer Command Prompt:

```bat
cmake -S . -B build -G "Ninja Multi-Config"
cmake --build build --config Debug
cmake --build build --config Release --target dbg_agent dbg_adapter
```

## Build the Visual Studio VSIX Extension (`ValkyrieDbg.vsix`)

Requires the **Visual Studio extension development** workload:

```bat
msbuild vsix\ValkyrieDbg.csproj /t:Restore /p:Configuration=Release
msbuild vsix\ValkyrieDbg.csproj /t:Rebuild /p:Configuration=Release
```

Output: `vsix\bin\Release\ValkyrieDbg.vsix` (installs into VS 2022 and VS 18).

## Run the 70-Case Automated Test Suite (Windows + WSL2 Wine 9.0 + VSIX + Diagnostics)

```bat
python tools\run_all_tests.py
```

## Analyze a User Bug Report / Flight-Recorder Log

```bat
python tools\analyze_log.py "%LocalAppData%\ValkyrieDbg\logs"
python tools\analyze_log.py ValkyrieDbg_Diagnostics_20261212_231500.zip
```

Covers launch/launcher/attach, deferred & `DllMain` breakpoints, `FreeLibrary`+`LoadLibrary` DLL reload, unfiltered `targetDlls=""`, full C++ type inspection (signed/unsigned/float/char/nullptr/double-pointer/references/unions/inheritance/nested structs/lexical blocks/enums/registers), hard stepping & unwinding (prolog `F10`, recursive `F10` Step Over, 8 KB `__chkstk` frames, leaf unwinding, multi-call single line, indirect function pointers, loops, 4-level `Shift+F11`), exceptions (Write/Read AV, Div-by-Zero, `__debugbreak()`, caught C++ `try/catch`, benign `SetThreadName`), 8-thread contention, cross-4 KB-page reads, 7 live **WSL2 Wine 9.0** integration tests, and VSIX binary parity.

## Remote Wine (WSL2 / Linux) & Android Usage

1. Start the Release agent inside Wine:
   ```bash
   cd /mnt/c/Learning/wine-dll-debugger/build/bin/Release
   WINEDEBUG=-all wine dbg_agent.exe --port 47110
   ```
   *(On Android, forward the port from Windows: `adb forward tcp:47110 tcp:47110`.)*
2. In Visual Studio, open **Debug → ValkyrieDbg: Launch / Configure...** (`Ctrl+Shift+Alt+V`), pick the **WSL2 Wine** or **Android ARM64EC** preset, browse to your `.exe`, and click **LAUNCH VALKYRIEDBG**.
