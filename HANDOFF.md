# ValkyrieDbg — Engineering Handoff

**Repository:** `https://github.com/Udayask/ValkyrieDbg`  
**Local path:** any checkout (commands below run from the repo root; test scripts derive WSL/Wine paths from their own location)  
**Goal:** Build a fast, Visual Studio-integrated C++ debugger for debugging MSVC-compiled PE DLLs (specifically a custom `d3d12.dll` runtime) running locally on Windows, inside **Wine on Linux/WSL2**, and eventually **Wine ARM64EC on Android** via `adb forward`.

---

## 1. Current Status

- **Stage 1 (Local Windows) — Complete & verified**
- **Stage 2 (WSL2 Ubuntu-24.04 + Wine 9.0 over TCP) — Complete & verified**
- **Visual Studio VSIX (`ValkyrieDbg.vsix` v1.0.7) — Complete & verified** (installs into both VS 2022 `17.x` and VS 18 `18.x`, `amd64`, bundles `/O2` native binaries + `msdia140.dll` + Skunkworks emblem logos, always-on rotating JSONL flight recorder + **Export Diagnostics .zip**)
- **C++20 Traits-Bundle Architecture — Complete & verified** (pure compile-time `ArchConcept`, `AgentTraits`, `AdapterTraits` with stateful member instances, bottom-up acyclic concepts, `static_assert` validation, and inheritance-based `TestX64AgentTraits` / `TestX64AdapterTraits` overrides)
- **Automated Regression & Combinatorial Suite (`tools/run_all_tests.py` + `tests/unit_tests.cpp`) — 161/161 core (~20 s), 1,802/1,802 matrix (~2.5 m), 13/13 native C++20 unit tests (~80 ms)**
  - Tiers: `unit` (13 in-memory C++20 tests), `smoke` (31), `core` (161), `wine` (22), `soak` (8), `matrix` (1,802), `full` (1,963).
  - Measured Windows ↔ WSL2 Wine 9.0 steady-state 50-step soak latency: `F10 next` **p50 = 2.60 ms**, **p95 = 4.13 ms**, **max = 4.49 ms** (`stackTrace` **~1.15 ms**, `locals` **~4.3–6.8 ms**).
- **Stage 3 (ARM64EC + Android Wine over `adb forward`) — Next milestone**

---

## 2. Machine & Build Commands

### Installed Toolchain on Dev Machine
- Visual Studio 18 Community (`C:\Program Files\Microsoft Visual Studio\18\Community`) with MSVC `14.52.37025` (x64, x86, ARM64, and **ARM64EC** toolsets), DIA SDK, VSSDK, and `.NET Framework 4.7.2` targeting pack.
- CMake 4.2 + Ninja (`Ninja Multi-Config`).
- WSL2 `Ubuntu-24.04` with Wine 9.0 (`/usr/bin/wine` — note: command is `wine`, not `wine64`).

### Build Native C++ Binaries
```bat
"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
cmake -S . -B build -G "Ninja Multi-Config"
cmake --build build --config Debug
cmake --build build --config RelWithDebInfo
cmake --build build --config Release --target dbg_agent dbg_adapter
```
Outputs go to `build\bin\Debug\`, `build\bin\RelWithDebInfo\`, and `build\bin\Release\` (`msdia140.dll` is copied automatically beside `dbg_adapter.exe`).

### Build the VSIX Extension (`ValkyrieDbg.vsix`)
```powershell
& "C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe" vsix\ValkyrieDbg.csproj /t:Restore /p:Configuration=Release
& "C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe" vsix\ValkyrieDbg.csproj /t:Rebuild /p:Configuration=Release /v:minimal
```
Output: `vsix\bin\Release\ValkyrieDbg.vsix`.  
*(Note: `ValkyrieDbg.csproj` bundles `..\build\bin\Release\{dbg_adapter.exe, msdia140.dll, dbg_agent.exe}`, so rebuild Release C++ targets before rebuilding the VSIX.)*

### Run Automated Verification (Windows + WSL2 Wine 9.0 + `/O2` + VSIX + Diagnostics)
```bat
python tools\run_all_tests.py --tier core --jobs 8   # 160 handcrafted cases (~24s)
python tools\run_all_tests.py --tier full --jobs 8   # 1,962 cases (~2.7m)
```

---

## 3. Repository & Architecture Map

```text
protocol/
  wire_protocol.hpp         # Binary TCP protocol v3 (TargetArch, per-PID routing, Detach RPC, isInternal BP flag, StepRange, X64Regs with xmmLow[16])
  arch_traits.hpp           # Leaf C++20 ArchConcept, HasArch<T>, and X64Arch (breakpoint opcode span, IP/SP/FP, single-step flag, display register iterator)
agent/                      # dbg_agent.exe — pure Win32 Debug API + Winsock2 (static CRT /MT)
  main.cpp                  # Instantiates DebugSessionT<WinX64AgentTraits> + TcpServerT<WinX64AgentTraits>
  agent_traits.hpp          # OS-neutral OsDebugEvent, ProcessBackendConcept, HasProcessBackend<T>, AgentTraits<T>
  win32_process_backend.hpp # Win32ProcessBackend<HasArch> + WinX64AgentTraits bundle (static_assert verified)
  pe_inspector.hpp/.cpp     # Reads PE Export name + GetMappedFileNameA + CodeView RSDS PDB GUID/Age/path via ReadProcessMemory (handles zero-export DLLs)
  debug_session.hpp/.inl    # DebugSessionT<AgentTraits> — OS-header-free debug loop, generalized multi-byte BP patching/masking, Trap Flag hygiene (B26)
  tcp_server.hpp/.cpp       # TcpServerT<AgentTraits> single-send() coalesced TCP framing server + OnClientDisconnected() cleanup
adapter/                    # dbg_adapter.exe — Windows C++ DAP server + DIA SDK (static CRT /MT)
  main.cpp                  # Instantiates DapServerT<WinX64AdapterTraits>
  adapter_traits.hpp        # AgentClientConcept, SymbolEngineConcept, DapTransportConcept, AdapterTraits<T>
  win32_adapter_traits.hpp  # TcpAgentClient<T>, DiaSymbolEngine<T>, WinX64AdapterTraits bundle (static_assert verified)
  dap_transport.hpp         # StdioDapTransport<T> (Content-Length framing over stdin/stdout)
  symbol_types.hpp          # Lightweight DIA-free symbol/frame/variable types shared by production and mock symbol engines
  diag_log.hpp              # Structured JSONL Flight Recorder (ISO timestamps, t_ms/dt_ms, rotating 10-session pruning)
  json.hpp                  # Self-contained JSON parser/serializer (std::isfinite guard, UTF-16 surrogate pair decoding)
  tcp_client.hpp/.cpp       # Single-send() RPC client + async event reader thread + Detach RPC + RPC latency telemetry
  dia_symbols.hpp/.cpp      # Loads local msdia140.dll via DllGetClassObject; 2-pass exact/inlinee source BP resolution (+15 snap bound), live-range findChildrenExByVA + XMM/8/16-bit reg decoding, bitfields/wchar_t*/typedefs/base-class/static/ptr[i], UWOP_SET_FPREG unwind fix
  dap_server.hpp/.inl       # DapServerT<AdapterTraits> — multi-site BP binding, recursive/multi-thread StepOut, symbol-less 1-step stop (B27), clean Detach, Win32 arg quoting, 4 KB page cache, deadlock-aware Pause
tests/                      # Native C++20 Traits-Bundle unit tests (links only wire_protocol, ~80 ms)
  mock_process_backend.hpp  # MockProcessBackend<HasArch> + TestX64AgentTraits : WinX64AgentTraits
  mock_adapter_components.hpp # MockAgentClient, MockSymbolEngine, MemoryDapTransport + TestX64AdapterTraits : WinX64AdapterTraits
  unit_tests.cpp            # 19 deterministic in-memory unit tests (incl. 4-byte SyntheticArm64Arch, B9/B12/B17/B22/B23/B26/B27/B28/B30/B33)
vsix/                       # ValkyrieDbg Visual Studio Extension (VS 2022 + VS 18)
  ValkyrieDbg.csproj        # PackageReference VSSDK project bundling Release Native\ binaries + logos
  source.extension.vsixmanifest
  ValkyrieCommands.vsct     # Debug menu (guidVSDebugGroup:IDM_DEBUG_MENU), Tools menu, ValkyrieDbg toolbar, Ctrl+Shift+Alt+V
  ValkyriePackage.cs / ValkyrieLaunchCommand.cs
  LaunchConfig.cs           # Persists %LocalAppData%\ValkyrieDbg\last_launch.json, writes active_launch.json, Win->WSL Z:\ converter, TCP ping
  LaunchDialog.xaml/.cs     # Flashy dark-glass Skunkworks WPF launch dialog
  Resources/                # SkunkworksLogo.png (256), SkunkworksLogo128.png (128), SkunkworksIcon16.png (16)
test_harness/
  fake_d3d12.hpp/.cpp       # Fake d3d12.dll (COM interfaces, --edge 1..22: bitfields, wchar_t*, typedefs, shadowed blocks, base-class, static, ptr[i], NaN/Inf, UTF-16 surrogates, AVX/UWOP_SET_FPREG, qsort, UD2, DllMain detach)
  fake_d3d12_opt.cpp        # /O2 /Ob2 optimized target (XMM double/float params, 8-bit GPRs, __forceinline templates)
  fake_dxgi.hpp/.cpp        # Secondary DLL + duplicate filename (d3d12_sub/ & dxgi_sub/shared_util.cpp) + shared_inline.hpp
  fake_noexp.cpp            # Zero-export DLL for PE name fallback verification
  test_host.cpp             # Dynamic LoadLibrary, --opt, --noexp, --reload-dll, --edge 1..22, --echo-arg, --wait-ms, 2-8 worker threads, --crash, --hang, --infinite
  test_launcher.cpp         # Spawns test_host.exe (--grandchild 3-level tree, --dual concurrent children)
tools/
  run_all_tests.py          # Tiered parallel test runner (--tier smoke|core|wine|soak|matrix|full --jobs N)
  tests_extended.py         # Handcrafted regression cases 71..160 (/O2, C++ edge types, multi-DLL, Detach, persistent agent, 15 Wine cases + 50-step soak)
  tests_matrix.py           # Declarative 1,802-case combinatorial matrix with warm persistent Windows/Wine agent pools
  analyze_log.py            # 1-page diagnostic triage CLI for .jsonl logs and exported ValkyrieDbg_Diagnostics_*.zip bundles
  e2e_test.py / e2e_launcher_test.py / e2e_wine_test.py
```

---

## 4. Critical Invariants & Hard-Won Fixes (Do Not Regress)

1. **Single-`send()` TCP framing (`agent/tcp_server.cpp`, `adapter/tcp_client.cpp`):** Always coalesce `FrameHeader + payload` into one buffer and one `send()` call. Splitting header and payload into two `send()` calls triggers Linux's 40 ms TCP Delayed ACK on every RPC (caused 1,233 ms `stackTrace` in Wine; coalescing + caching brought it to < 5 ms).
2. **Static CRT (`/MTd`/`/MT`) & Embedded Debug Info (`/Z7` + `/DEBUG:FULL`) in `CMakeLists.txt`:**
   - Wine does not ship Microsoft Debug CRT DLLs (`ucrtbased.dll`, `VCRUNTIME140D.dll`); static CRT makes `dbg_agent.exe` and test binaries self-contained on Linux Wine and Android Wine.
   - `/Z7` avoids `mspdbsrv.exe` IPC errors while `/DEBUG:FULL` still emits full `.pdb` files.
3. **Zero-registration DIA loading (`adapter/dia_symbols.cpp`):** `msdia140.dll` is loaded via `LoadLibraryW` + `DllGetClassObject` from `dbg_adapter.exe`'s directory so `regsvr32` / admin rights are never required.
4. **Multi-process `(pid, baseAddress)` keying (`agent/debug_session.inl`, `adapter/dia_symbols.cpp`):** Under Wine, both `test_launcher.exe` and spawned `test_host.exe` load at `0x140000000`. All modules, breakpoints, and memory reads are keyed by PID. When a launcher exits while child processes remain, `CleanupProcess` removes only the launcher and keeps the session alive.
5. **`EXCEPTION_BREAKPOINT` handler order (`agent/debug_session.inl`):**
   1. `proc->pauseRequested` → `StopReason::Pause`
   2. `proc->breakpoints.find(excAddr)` (active user/internal BP, with mid-rearm sibling guard)
   3. `!proc->sawInitialBreakpoint` → `Entry` / child `TargetDllLoaded` (MUST come *after* step 2 so during `DebugActiveProcess` attach, a worker thread hitting a bound DLL BP before `ntdll!DbgUiRemoteBreakin` isn't swallowed as `Entry`)
   4. `proc->recentlyRemovedBreakpoints` + restored byte check → silently rewind `RIP` and continue stale multi-thread breakpoint hits.
6. **`StepRange` prolog & recursion safety (`agent/debug_session.inl`, `adapter/dap_server.inl`):** Never detect a `CALL` solely via `ctx.Rsp < startRsp` (breaks on function prologs like `main()` executing `sub rsp, 0x180`). Verify `(outsideFunc || ctx.Rip == rangeFuncStart)`, `ctx.Rsp + 8 == prevRsp`, and `retAddr ∈ [funcStart, funcEnd)`. Save `rangeCallRsp = rangePrevRsp`; when `rangeTempBpAddr` hits with `ctx.Rsp < rangeCallRsp` (an inner recursive frame returning to the same `retAddr`), silently step past and re-arm until `ctx.Rsp >= rangeCallRsp`.
7. **DLL unload/reload breakpoint lifecycle (`agent/debug_session.inl`, `adapter/dap_server.inl`):** On `UNLOAD_DLL_DEBUG_EVENT`, the agent purges breakpoints inside `[base, base + imageSize)` and includes `imageSize` in `EvtModuleUnload`; the adapter resets `verified = false` on matching source/function breakpoints so a subsequent `LoadLibrary` automatically re-binds them.
8. **Benign first-chance exception suppression (`agent/debug_session.inl`):** Always auto-continue first-chance `0x406D1388` (`SetThreadName`), `0xE06D7363` (MSVC C++ `throw` — uncaught exceptions still break on second-chance), and `0x40010006`/`0x4001000A` (`OutputDebugString`) even when `targetDlls=""` (unfiltered mode).
9. **Comment/blank-line breakpoint snapping (`adapter/dia_symbols.cpp`):** DIA's `findLinesByLinenum` snaps backward; `ResolveSourceLine` probes forward up to +15 lines so breakpoints snap forward like native Visual Studio.
10. **Visual Studio `DebugAdapterHost` & VSCT quirks:**
    - `launch.json` MUST include `"languageMappings"` with C++ GUID `3A12D0B7-C26C-11D0-B442-00A0244A1DD2`, otherwise VS never sends `setBreakpoints` for `.cpp` files.
    - `stopOnEntry` MUST emit DAP `"reason": "step"` (VS `DebugAdapterHost` auto-continues `"reason": "entry"`).
    - Visual Studio's **Debug** menu in VSCT is `guidVSDebugGroup` (`{C9DD4A58-47FB-11D2-83E7-00C04F9902C1}`) / `IDM_DEBUG_MENU` (`0x0401`), **not** `guidSHLMainMenu`.
11. **Deadlock-aware `Pause` & micro-pause latch (`adapter/dap_server.inl`, `agent/debug_session.inl`):** `DebugBreakProcess` creates a temporary `ntdll!DbgBreakPoint` thread. On `Pause`, `dap_server.cpp` scans non-break threads first for top-frame target code, then unwinds up to 8 frames to focus any thread blocked inside a Win32/Vulkan syscall called from a target DLL. If `Pause()` arrives while the agent is in an internal micro-pause (`TargetDllLoaded` / `Entry`), `m_pendingBreakOnResume` latches it and fires `DebugBreakProcess` immediately on `Continue()`.
12. **Clean `Detach()` drain (`agent/debug_session.inl`, Protocol v3):** Unpatching `0xCC` bytes and immediately calling `DebugActiveProcessStop` leaves queued sibling `0xCC` hits or in-flight `ntdll!DbgUiRemoteBreakin` threads unhandled, crashing the detached target with `0x80000003`. `Detach()` records removed BPs in `recentlyRemovedBreakpoints`, resumes threads, continues the debug event, drains queued debug events for up to 150 ms (rewinding stale `0xCC` `RIP`s), then calls `DebugSetProcessKillOnExit(FALSE)` + `DebugActiveProcessStop(pid)`.
13. **Fast-launcher child-spawn grace poll (`agent/debug_session.inl`):** When a fast launcher calls `CreateProcess` and exits before `WaitForDebugEvent` delivers the child's `CREATE_PROCESS_DEBUG_EVENT`, `EXIT_PROCESS_DEBUG_EVENT` empties `m_processes` prematurely. When `m_followChildren && !m_terminating`, the debug loop polls for up to 150 ms for a queued child `CREATE_PROCESS_DEBUG_EVENT` before emitting `EvtProcessExit`.
14. **`/O2` live-range locals, inlinees & snap bounds (`adapter/dia_symbols.cpp`):** Use `findChildrenExByVA(..., frame.rip)` instead of `findChildren(SymTagData)` so `/O2` variables in `XMM0..15` (`CV_AMD64_XMM0L` / `XMM0_0`) and 8/16-bit GPRs read live register values instead of unwritten shadow stack slots. Always enforce `actualLine >= line && actualLine <= line + 15` on BOTH `findLinesByLinenum` AND `findInlineeLinesByLinenum` so `/O2` breakpoints never jump >100 lines into unrelated functions.
15. **Ref-counted user vs internal breakpoints (`agent/debug_session.inl`, `adapter/dap_server.inl`):** Internal BPs (`stopOnEntry`, `StepOut` temp BPs) pass `isInternal = true` on removal so clearing them never deletes a co-located user breakpoint.
16. **Pooled agent pipe hygiene (`tools/tests_matrix.py`, `tools/run_all_tests.py`):** Never attach `stderr=subprocess.PIPE` to a persistent `dbg_agent.exe` without a reader thread—Windows' 4 KB anonymous pipe fills up after ~5 sessions and deadlocks the debug loop (`DEVNULL` is required). Under WSL2, poll TCP readiness before launching and terminate Wine agents with `wsl -- pkill -f "dbg_agent.exe --port <port>"` since killing `wsl.exe` leaves the Linux Wine process running.
17. **Orphaned Trap Flag & symbol-less stepping hygiene (`B26`, `B27`):** Whenever `ClearRangeStep()` or a queued sibling `0xCC` breakpoint cancels an active step, always clear `Arch::SetSingleStep(regs, false)` (`EFlags.TF`) so the thread never fires an unhandled `EXCEPTION_SINGLE_STEP` after `Continue()`. When `next`/`stepIn` starts inside a symbol-less module (`startFile.empty()`), stop cleanly after 1 instruction step rather than spinning 256 frozen single-steps inside OS exception dispatchers.
18. **EXE images mapped as DLLs are never targets (`B28`, `agent/pe_inspector.cpp`, `agent/debug_session.inl`, `adapter/dap_server.inl`):** Proton maps a child EXE into its *parent* as an image during `CreateProcess` (a `LOAD_DLL` event, e.g. `test_host.exe` at `0x100200000` inside the launcher). `ModuleInfo.isExeImage` (agent-local, set when `IMAGE_FILE_DLL` is clear) keeps that phantom mapping from being treated as a target, and the adapter forgets its `stopOnEntry` entry BP when the module that holds it unloads, so the BP re-arms in the real child.
19. **Auto-started agent lives in a kill-on-close Job (`B29`, `adapter/win32_adapter_traits.hpp`):** `StartLocalAgent` creates the agent suspended and assigns it to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK` job. A killed adapter can no longer orphan `dbg_agent.exe`, which used to keep holding its port and lock the EXE (LNK1104). Silent breakaway keeps debuggees out of the job so a detached target survives the adapter.
20. **Protocol version is enforced (`B30`, `adapter/dap_server.inl`):** after `Hello`, an agent reporting a `kProtocolVersion` different from the adapter's is disconnected (and an auto-started one stopped) with a clear launch error, before any `Launch`/`Attach` frame is sent.
21. **Mismatched PDBs are rejected (`B31`, `adapter/dia_symbols.cpp`):** `FindPdbCandidates` returns every existing candidate (CodeView path, then each `symbolPaths` entry). The first whose GUID *and* Age match the module is used; mismatching ones are released and reported (`pdb_guid_mismatch`, `pdbLoaded=false`, `pdbRejected=N`). Never fall back to a mismatched PDB: its lines and variable locations describe a different build.
22. **Unwinder restores XMM6..XMM15 (`B32`, `UnwindOneFrame`):** `UWOP_SAVE_XMM128` (op 8, offset x16) and `UWOP_SAVE_XMM128_FAR` (op 9, unscaled 32-bit) restore `xmmLow[n]` from the same frame base as `UWOP_SAVE_NONVOL`, so `/O2` float/double locals in caller frames are correct (case 162).
23. **Long single lines step to completion (`B33`):** the agent runs `rep` string ops behind an internal BP at the next instruction (`X64Arch::RepeatedStringOpLength`, optional arch hook) instead of trapping per iteration, single-steps up to `kRangeStepBudget` (4096) instructions per `StepRange`, and the adapter merges adjacent same-line records into one range and keeps re-issuing while still on the line under a wall-clock budget (`dbg_adapter.exe --step-timeout <seconds>`, default 10, 0 = unlimited; VSIX `StepTimeoutSeconds`) instead of a fixed 256 count. When the budget runs out it stops with a console message. Windows TF stepping costs ~50 us/instruction, so a loop line of ~200K instructions is the practical limit. `Continue(threadId)` deliberately ignores `threadId` (DAP continue resumes all threads; the BP step-over applies to the event thread).

---

## 5. Next Milestone: Stage 3 — ARM64EC & Android Wine (`adb forward`)

Suggested implementation order:

1. **Wire Protocol (`protocol/wire_protocol.hpp`):**
   - Bump `kProtocolVersion` to 4 and add `Arm64Regs` (`x[29]`, `fp`, `lr`, `sp`, `pc`, `cpsr`) alongside `X64Regs` (note `TargetArch::ARM64EC = 2` is already defined).
   - Carry arch-tagged register blobs in `GetRegs` and `EvtStopped`.
2. **ARM64EC PE Code-Map Inspection (`agent/pe_inspector.cpp`):**
   - Read `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG` → `CHPEMetadataPointer` → `IMAGE_ARM64EC_METADATA` (`CodeMap`, `CodeMapCount`) to classify any RVA in a loaded module as **x64 emulated code** vs **ARM64EC native code** (crucial because an ARM64EC process runs x64 game code calling into native ARM64EC `d3d12.dll` code!).
3. **ARM64EC Breakpoints & Stepping (`agent/debug_session.inl`):**
   - Use `0xCC` (1 byte) for x64 code ranges and `0xD43E0000` (`BRK #0xF000`, 4 bytes, little-endian) for ARM64EC native code ranges; save/restore 4 bytes accordingly and mask all 4 bytes in `ReadMemory`.
   - Use `ARM64EC_NT_CONTEXT` / `CONTEXT_ARM64` when compiled for ARM64EC (`#if defined(_M_ARM64EC) || defined(_M_ARM64)`).
   - Hardware single-step on ARM64 uses `CPSR` bit 21 (`SS` / `0x00200000`) — verify behavior under Android Wine; if Wine ARM64 doesn't forward `CPSR.SS`, implement a lightweight ARM64 next-PC decoder (`B`, `BL`, `BR`, `BLR`, `RET`, `CBZ`/`CBNZ`, `TBZ`/`TBNZ`, `B.cond`) with one-shot `BRK #0xF000` software stepping.
4. **ARM64EC Build Target (`CMakeLists.txt`):**
   - Add an ARM64EC preset/build command for `dbg_agent.exe` using MSVC's installed `arm64ec` toolset (`vcvarsamd64_arm64.bat` + `/arm64EC` + `/MACHINE:ARM64EC`).
5. **ARM64 Stack Unwinding & Locals (`adapter/dia_symbols.cpp`):**
   - Implement ARM64 `.pdata` packed & unpacked `.xdata` unwind records (`IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY`), plus `CV_ARM64_*` register IDs (`CV_ARM64_X0..X29`, `CV_ARM64_SP`, `CV_ARM64_LR`, `CV_ARM64_PC`) in `ResolveRegValue`.
6. **Optional UX Enhancements (`adapter/` & `vsix/`):**
   - PDB GUID/Age mismatch warning on `EvtModuleLoad` (compare `ModuleInfo.pdbGuid`/`pdbAge` against `IDiaSymbol::get_guid`/`get_age`).
   - Built-in pretty-printers for MSVC `std::string`, `std::vector`, `std::atomic` in `FormatTypedValue`.
   - Attach-to-PID tab (using `ListProcesses` RPC) and one-click `adb forward` helper inside `ValkyrieDbg` VSIX.
