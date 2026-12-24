# ValkyrieDbg — Engineering Handoff

**Repository:** `https://github.com/Udayask/ValkyrieDbg`  
**Local path:** any checkout (commands below run from the repo root; test scripts derive WSL/Wine paths from their own location)  
**Goal:** Build a fast, Visual Studio-integrated C++ debugger for debugging MSVC-compiled PE DLLs (specifically a custom `d3d12.dll` runtime) running locally on Windows, inside **Wine on Linux/WSL2**, and **Wine ARM64EC on Android** via `adb forward` (x64 DLLs under FEX, or native ARM64EC DLLs).

---

## 1. Current Status

- **Stage 1 (Local Windows) — Complete & verified**
- **Stage 2 (WSL2 Ubuntu-24.04 + Wine 9.0 over TCP) — Complete & verified**
- **Visual Studio VSIX (`ValkyrieDbg.vsix` v1.0.15) — Complete & verified** (installs into both VS 2022 `17.x` and VS 18 `18.x`, `amd64`, bundles `/O2` native binaries + `msdia140.dll` + Skunkworks emblem logos, always-on rotating JSONL flight recorder + **Export Diagnostics .zip**)
- **C++20 Traits-Bundle Architecture — Complete & verified** (pure compile-time `ArchConcept`, `AgentTraits`, `AdapterTraits` with stateful member instances, bottom-up acyclic concepts, `static_assert` validation, and inheritance-based `TestX64AgentTraits` / `TestX64AdapterTraits` overrides)
- **Automated Regression & Combinatorial Suite (`tools/run_all_tests.py` + `tests/unit_tests.cpp`) — 200 core cases, 1,802 matrix cases, 63 in-memory C++20 unit tests (~5 s)**
  - Tiers: `unit` (`unit_tests.exe`), `smoke` (31), `core` (200), `wine` (42), `prof` (5), `soak` (8), `matrix` (1,802), `full` (2,002), `wine-ec` (3 × wine on the phone).
  - Measured Windows ↔ WSL2 Wine 9.0 steady-state 50-step soak latency: `F10 next` **p50 = 2.60 ms**, **p95 = 4.13 ms**, **max = 4.49 ms** (`stackTrace` **~1.15 ms**, `locals` **~4.3–6.8 ms**).
- **Stage 3 (ARM64EC + Android Wine over `adb forward`) — Core done (protocol v4, §5): native ARM64EC breakpoints, software stepping, ARM64 unwinding, `CV_ARM64` locals; verified on a Winlator phone**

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
cmake --build build --config Release --target ValkAgent dbg_adapter
```
Outputs go to `build\bin\Debug\`, `build\bin\RelWithDebInfo\`, and `build\bin\Release\` (`msdia140.dll` is copied automatically beside `dbg_adapter.exe`).

### Build the VSIX Extension (`ValkyrieDbg.vsix`)
```powershell
& "C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe" vsix\ValkyrieDbg.csproj /t:Restore /p:Configuration=Release
& "C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe" vsix\ValkyrieDbg.csproj /t:Rebuild /p:Configuration=Release /v:minimal
```
Output: `vsix\bin\Release\ValkyrieDbg.vsix`.  
*(Note: `ValkyrieDbg.csproj` bundles `..\build\bin\Release\{dbg_adapter.exe, msdia140.dll, ValkAgent.exe}`, so rebuild Release C++ targets before rebuilding the VSIX.)*

### Run Automated Verification (Windows + WSL2 Wine 9.0 + `/O2` + VSIX + Diagnostics)
```bat
python tools\run_all_tests.py --tier core --jobs 8   # 160 handcrafted cases (~24s)
python tools\run_all_tests.py --tier full --jobs 8   # 1,962 cases (~2.7m)
```

---

## 3. Repository & Architecture Map

```text
protocol/
  wire_protocol.hpp         # Binary TCP protocol v4 (TargetArch, per-PID routing, Detach RPC, isInternal BP flag, StepRange, X64Regs with xmmLow[16] + x87/MM block, ModuleInfo code map)
  arch_traits.hpp           # Leaf C++20 ArchConcept, HasArch<T>, and X64Arch (breakpoint opcode span, IP/SP/FP, single-step flag, display register iterator, ARM64EC hooks: BRK opcode, Arm64EcGpr, ARM64EC register view)
  pe_hybrid.hpp             # ARM64EC/ARM64X CHPE code map + ExtraRFETable parser (agent BP opcode choice, adapter unwinder)
  arm64_decode.hpp          # AArch64 successor decoder for software single-step in native code
agent/                      # ValkAgent.exe — pure Win32 Debug API + Winsock2 (static CRT /MT)
  main.cpp                  # Args (ParseAgentArgs); --console: DebugSessionT + TcpServerT on stderr; else RunAgentGui (Windows subsystem, /ENTRY:mainCRTStartup)
  agent_gui.hpp/.cpp        # Agent window (Win32 + comctl32, runs under Wine): status, client, processes + Kill process / Detach all / Kill all, Options (ValkAgent.ini port), Copy connection info, log
  agent_status_model.hpp    # OS-free: AgentArgs, AgentHostInfo display line, ServerNote, AgentStatusModel fed by the event stream (unit-tested)
  agent_host_info.hpp       # QueryAgentHostInfo() (build, Wine version/host, native machine) + the agent_info JSON
  ValkAgent.rc/.manifest/.ico, ValkAgent_res.h  # Icon, Options dialog, comctl32 v6 + DPI-aware manifest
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
  arm64_unwind.hpp          # ARM64 packed/.xdata virtual unwinder + EC_CONTEXT hop + CV_ARM64 register ids (DIA-free, unit-tested)
  value_format.hpp          # OS-free value text: decimal ("123 (0x7b)") vs VS Hexadecimal Display ("0x0000007b"); per-thread hex flag (§10)
  macro_scan.hpp            # OS-free best-effort object-like #define lookup through a source file's includes, for data tips (§10)
  cond_expr.hpp             # OS-free breakpoint condition parser/evaluator (C precedence + conversions), hit counts, logpoint {expr} (§10)
  tcp_client.hpp/.cpp       # Single-send() RPC client + async event reader thread + Detach RPC + RPC latency telemetry + connection-lost callback & keepalive (B47)
  dia_symbols.hpp/.cpp      # Loads local msdia140.dll via DllGetClassObject; 2-pass exact/inlinee source BP resolution (+15 snap bound), live-range findChildrenExByVA + XMM/8/16-bit reg decoding, bitfields/wchar_t*/typedefs/base-class/static/ptr[i], UWOP_SET_FPREG unwind fix
  dap_server.hpp/.inl       # DapServerT<AdapterTraits> — multi-site BP binding, recursive/multi-thread StepOut, symbol-less 1-step stop (B27), clean Detach, Win32 arg quoting, 4 KB page cache, deadlock-aware Pause
tests/                      # Native C++20 Traits-Bundle unit tests (links only wire_protocol, ~80 ms)
  mock_process_backend.hpp  # MockProcessBackend<HasArch> + TestX64AgentTraits : WinX64AgentTraits
  mock_adapter_components.hpp # MockAgentClient, MockSymbolEngine, MemoryDapTransport + TestX64AdapterTraits : WinX64AdapterTraits
  unit_tests.cpp            # 25 deterministic in-memory unit tests (incl. 4-byte SyntheticArm64Arch, ARM64EC soft step/decoder/unwinder, B9/B12/B17/B22/B23/B26/B27/B28/B30/B33)
vsix/                       # ValkyrieDbg Visual Studio Extension (VS 2022 + VS 18)
  ValkyrieDbg.csproj        # PackageReference VSSDK project bundling Release Native\ binaries + logos
  source.extension.vsixmanifest
  ValkyrieCommands.vsct     # Debug menu (guidVSDebugGroup:IDM_DEBUG_MENU), Tools menu, ValkyrieDbg toolbar, Ctrl+Shift+Alt+V
  ValkyriePackage.cs / ValkyrieLaunchCommand.cs
  LaunchConfig.cs           # Persists %LocalAppData%\ValkyrieDbg\last_launch.json, writes active_launch.json, Win->WSL Z:\ converter, TCP ping
  LaunchDialog.xaml/.cs     # Flashy dark-glass Skunkworks WPF launch dialog
  Resources/                # SkunkworksLogo.png (256), SkunkworksLogo128.png (128), SkunkworksIcon16.png (16)
test_harness/
  fake_d3d12.hpp/.cpp       # Fake d3d12.dll (COM interfaces, --edge 1..24: bitfields, wchar_t*, typedefs, shadowed blocks, base-class, static, ptr[i], NaN/Inf, UTF-16 surrogates, AVX/UWOP_SET_FPREG, qsort, UD2, DllMain detach)
  fake_d3d12_opt.cpp        # /O2 /Ob2 optimized target (XMM double/float params, 8-bit GPRs, __forceinline templates)
  fake_dxgi.hpp/.cpp        # Secondary DLL + duplicate filename (d3d12_sub/ & dxgi_sub/shared_util.cpp) + shared_inline.hpp
  fake_noexp.cpp            # Zero-export DLL for PE name fallback verification
  test_host.cpp             # Dynamic LoadLibrary, --opt, --noexp, --reload-dll, --edge 1..24, --echo-arg, --wait-ms, 2-8 worker threads, --crash, --hang, --infinite, --cond-loop (FakeCondLoop, §10)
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
   - Wine does not ship Microsoft Debug CRT DLLs (`ucrtbased.dll`, `VCRUNTIME140D.dll`); static CRT makes `ValkAgent.exe` and test binaries self-contained on Linux Wine and Android Wine.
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
16. **Pooled agent pipe hygiene (`tools/tests_matrix.py`, `tools/run_all_tests.py`):** Never attach `stderr=subprocess.PIPE` to a persistent `ValkAgent.exe` without a reader thread—Windows' 4 KB anonymous pipe fills up after ~5 sessions and deadlocks the debug loop (`DEVNULL` is required). Under WSL2, poll TCP readiness before launching and terminate Wine agents with `wsl -- pkill -f "ValkAgent.exe --console --port <port>"` since killing `wsl.exe` leaves the Linux Wine process running.
17. **Orphaned Trap Flag & symbol-less stepping hygiene (`B26`, `B27`):** Whenever `ClearRangeStep()` or a queued sibling `0xCC` breakpoint cancels an active step, always clear `Arch::SetSingleStep(regs, false)` (`EFlags.TF`) so the thread never fires an unhandled `EXCEPTION_SINGLE_STEP` after `Continue()`. When `next`/`stepIn` starts inside a symbol-less module (`startFile.empty()`), stop cleanly after 1 instruction step rather than spinning 256 frozen single-steps inside OS exception dispatchers.
18. **EXE images mapped as DLLs are never targets (`B28`, `agent/pe_inspector.cpp`, `agent/debug_session.inl`, `adapter/dap_server.inl`):** Proton maps a child EXE into its *parent* as an image during `CreateProcess` (a `LOAD_DLL` event, e.g. `test_host.exe` at `0x100200000` inside the launcher). `ModuleInfo.isExeImage` (agent-local, set when `IMAGE_FILE_DLL` is clear) keeps that phantom mapping from being treated as a target, and the adapter forgets its `stopOnEntry` entry BP when the module that holds it unloads, so the BP re-arms in the real child.
19. **Auto-started agent lives in a kill-on-close Job (`B29`, `adapter/win32_adapter_traits.hpp`):** `StartLocalAgent` creates the agent suspended and assigns it to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK` job. A killed adapter can no longer orphan `ValkAgent.exe`, which used to keep holding its port and lock the EXE (LNK1104). Silent breakaway keeps debuggees out of the job so a detached target survives the adapter.
20. **Protocol version is enforced (`B30`, `adapter/dap_server.inl`):** after `Hello`, an agent reporting a `kProtocolVersion` different from the adapter's is disconnected (and an auto-started one stopped) with a clear launch error, before any `Launch`/`Attach` frame is sent.
21. **Mismatched PDBs are rejected (`B31`, `adapter/dia_symbols.cpp`):** `FindPdbCandidates` returns every existing candidate (CodeView path, then each `symbolPaths` entry). The first whose GUID *and* Age match the module is used; mismatching ones are released and reported (`pdb_guid_mismatch`, `pdbLoaded=false`, `pdbRejected=N`). Never fall back to a mismatched PDB: its lines and variable locations describe a different build.
22. **Unwinder restores XMM6..XMM15 (`B32`, `UnwindOneFrame`):** `UWOP_SAVE_XMM128` (op 8, offset x16) and `UWOP_SAVE_XMM128_FAR` (op 9, unscaled 32-bit) restore `xmmLow[n]` from the same frame base as `UWOP_SAVE_NONVOL`, so `/O2` float/double locals in caller frames are correct (case 162).
23. **Long single lines step to completion (`B33`):** the agent runs `rep` string ops behind an internal BP at the next instruction (`X64Arch::RepeatedStringOpLength`, optional arch hook) instead of trapping per iteration, single-steps up to `kRangeStepBudget` (4096) instructions per `StepRange`, and the adapter merges adjacent same-line records into one range and keeps re-issuing while still on the line under a wall-clock budget (`dbg_adapter.exe --step-timeout <seconds>`, default 10, 0 = unlimited; VSIX `StepTimeoutSeconds`) instead of a fixed 256 count. When the budget runs out it stops with a console message. Windows TF stepping costs ~50 us/instruction, so a loop line of ~200K instructions is the practical limit. `Continue(threadId)` deliberately ignores `threadId` (DAP continue resumes all threads; the BP step-over applies to the event thread).
24. **Caller-frame locals are looked up at the call site (`B34`, `UnwoundFrame::scopeVA`):** `GetFrameLocals` uses `rip - 1` (x64) or `pc - 4` (native ARM64) for caller frames, the same address the line lookup uses, instead of the return address. MSVC's ARM64 `S_DEFRANGE_REGISTER` ranges end right after the `BL` (e.g. `keepX` in D9 over `[0x59A8, 0x59BC)` with the return address at `0x59BC`), so the caller's callee-saved FP/GPR locals looked dead. Regression: case 173 (ARM64EC `/O2` on the phone).
25. **Debugger-only exceptions are continued as handled (`B35`, `DebugSessionT`):** with a debugger attached, `NtClose` on an invalid handle raises first-chance `0xC0000008` (`STATUS_INVALID_HANDLE`; also `0xC0000235` for a protected handle). Passing it back NotHandled made it second-chance in ntdll and VS showed an empty "Exception Unhandled". The agent now returns DBG_CONTINUE and reports the first 20 per process as an `agent`/`debugger_only_exception` diag, which the adapter prints as an "Exception thrown at ... continued as handled" console line. Regression: cases 174/175 (`--edge 24`, `CloseHandle(0x00BADC0C)` twice).
26. **`exitCode` is a signed Int32 (`B36`, `EvtProcessExit`):** VS DebugAdapterHost parses `exited.exitCode` as Int32, so NTSTATUS exit codes such as `0xC0000135` (`STATUS_DLL_NOT_FOUND`) failed with "Could not convert to integer". They are now sent as `int32_t` (e.g. -1073741515); the flight recorder keeps the unsigned value.
27. **Native step-over return BP vs SP-moving callees (`B37`):** on ARM64EC, `/GS` functions start with `bl __security_push_cookie`, which returns with SP 16 lower. The agent's "return BP hit with SP below the call SP = recursion" test then let the real return run free, so F10 never finished. For native calls the agent also records FP at the call (`rangeCallFp`, callee-saved) and only treats a deeper-SP hit as recursion when FP differs. MSVC ARM64 code doesn't always chain FP, so a direct recursive call (the step started inside the function the `BL` targets: `rangeCallRecursive`) treats any deeper-SP hit as recursion (wine-ec case 60).
28. **Steps go through MSVC hidden lines (`B38`, `dap_detail::IsHiddenLine`):** compiler-generated code carries the reserved line numbers `0xF00F00` / `0xFEEFEE`. F10/F11 stopped there (`ShimLog.cpp:15732480`); the adapter now treats them as no line change and keeps stepping to the next real line, as VS does.
29. **Agent window by default, `--console` for scripts (`agent/agent_gui.cpp`):** `ValkAgent.exe` is a Windows-subsystem exe, so double-clicking it (Windows, Winlator's file manager) opens the agent window without a console flash. Every spawner passes `--console` before `--port` (the adapter: `--console --quiet`). Two consequences to keep: (a) the session sink feeds `AgentStatusModel` on the debug thread and only `PostMessage`s the window; it must never block. (b) Without a console of its own, a `--console` agent launches debuggees with `CREATE_NO_WINDOW`. Otherwise each console debuggee gets a new console (on Windows 11 a Windows Terminal tab, error `0x800700e8`) and exits non-zero under the debugger (cases 01/03/04/11/12/52/56 failed that way). Regression: cases 176 (window serves a DAP session; status/log read via `WM_GETTEXT`/`LB_GETTEXT`, `WM_CLOSE` exits) and 177 (`--console --help`, bad `--port`). "Kill process" (button or right-click on a row) calls `DebugSessionT::TerminateOne(pid)`: it terminates only that process and, if the debug thread is paused on that process's event, resumes so the exit event can arrive (unit test "TerminateOne kills one process"). Control ids up to `IDC_LOG` = 2010 are read by case 176; append new ids after it.
30. **Wine's `conhost.exe` is never a debuggee (`B39`, `IsConsoleHostHelper`):** under Wine a console debuggee spawns `conhost.exe` as a child, so with `followChildren` it became a debugged process (listed in the agent window, frozen at every stop). A frozen conhost can block the debuggee's console I/O and window messages. The agent now continues its create event without announcing it and detaches it immediately (`m_pendingHelperDetachPid`, diag `console_host_detached`). Regression: unit test "Wine conhost.exe child is detached (B39)".
31. **Checked `ArmSingleStep` failure recovery (`B40`, `agent/debug_session.inl`, `adapter/dap_server.inl`):** Every `ArmSingleStep` call site (`Continue`, `SingleStep`, `StepRange`, and inside the range-step loop) now checks its boolean return. If planting a native software-step `BRK` fails (unreadable/unwritable successor or read-only/guard page), the agent logs `soft_step_arm_failed`, restores any temporarily unpatched BP, clears `rangeStepping`, thaws `suspendedThreads` (preventing a frozen-sibling deadlock), and fails the RPC (or stops cleanly with `StopReason::SingleStep` mid-loop). On the adapter side, `StartLineStep` checks the `StepRange`/`SingleStep` RPC return value and emits a DAP `stopped` event with a console warning instead of hanging Visual Studio.
32. **Sibling threads hitting transient soft-step BRKs are suspended, not livelocked (`B41`, `agent/debug_session.inl`):** When a non-stepping sibling thread hits a transient `softOwned` ARM64 software-step `BRK`, rewinding and immediately continuing (`DBG_CONTINUE`) caused a 100% CPU livelock against the same `BRK` until the stepping thread finished. Siblings are now suspended (`SuspendThread` + `suspendedThreads`) and resumed once `CancelSoftStep` removes the `BRK` (whenever `!rangeFreezeOthers && rearmBpAddr == 0`).
33. **Native soft-step preserves co-located user breakpoints (`B42`, `agent/debug_session.inl`):** If the stepping thread's native software-step lands on a pre-existing user-visible breakpoint (`!softOwned`), the agent re-arms any pending `rearmBpAddr`, cancels the soft-step, and lets the hit report `StopReason::Breakpoint` instead of silently overwriting it as `kExcCodeSingleStep`.
34. **Native code outside loaded modules stays on software BRK stepping (`B43`, `agent/debug_session.hpp/.inl`):** `ThreadRecord::inNativeOutsideModule` remembers when a native soft-step lands outside all loaded modules (JIT stubs, dynamic trampolines, unmapped thunks) and forces `IsNativeCodeAt(..., outsideNative)` to keep using software `BRK` stepping instead of falling back to x64 `EFlags.TF` (which kills native threads under Wine/FEX).
35. **LDXR..STXR successor capacity & expression `scopeVA` (`B44`, `protocol/arm64_decode.hpp`, `adapter/dia_symbols.cpp`):** Increased `arm64::Successors::kMax` from 4 to 8 and reserved a slot in `IsLoadExclusive` so conditional exit branches inside an atomic loop can never evict the mandatory post-`STXR` fallthrough (`ipc + 4`). Also updated `EvaluateExpression` to select the active module from `frame.scopeVA` (matching `B34` caller-frame locals).
36. **ARM64EC-safe `StepOver` callee unwind fallback (`B45`, `adapter/dap_server.inl`):** When `StepOver` lands inside a callee outside `startFuncVA`, the adapter now unwinds 2 frames via `UnwindStack` to obtain `frames[1].rip` instead of blindly reading x64 `[SP]` (which contains stack garbage on ARM64EC and caused `StepOver` to plant a bogus return BP and hang). Only falls back to `[SP]` for non-ARM64 frames when unwinding yields no caller.
37. **Hidden lines filtered in `stackTrace` (`B46`, `adapter/dia_symbols.cpp`, `adapter/dap_server.inl`):** When a stack frame lands on an MSVC hidden line (`0xF00F00` / `0xFEEFEE`), `HandleStackTrace` calls `SymbolManager::FindPreviousRealLine` to snap to the nearest preceding non-hidden source line in the same function (or omits `source`/`line` if none exists), matching Visual Studio while keeping raw DIA lines intact for `B38` stepping.
38. **Filtered breakpoint hits must not kill a step in progress (§10, `ResumeAfterFilteredHit`):** the agent cancels its StepRange (`ClearRangeStep`) whenever *any* user BP traps, on any thread. A hit whose condition is false, whose hit count isn't reached, or that is a logpoint is resumed by the adapter. If an F10/F11 was in flight it must be rebuilt: an internal return BP in the stepping frame when the stepping thread is inside a callee, a "step" stop if it already reached a new line, otherwise `StartLineStep` again. StepOut and adapter-planted callee BPs (`m_tempStepBpAddr != 0`) survive in the agent, so those just `Continue`. A user BP co-located with our own step BP is handed back to the step logic as `InternalBreakpoint`. Regression: case 187 and unit test "false-condition BP inside a stepped-over call keeps the F10 alive".
39. **A lost agent connection ends the DAP session (`B47`, `adapter/tcp_client.cpp`, `HandleAgentConnectionLost`):** when `TcpClient::ReaderLoop` exits without `Disconnect()` having been called (`m_closingByUs`), it calls the connection-lost callback. The callback only enqueues a `connectionLost` item on the event queue, behind any queued `EvtProcessExit`. If the session is live (launch/attach succeeded) and no `terminated` was sent yet (`m_terminatedSent`), the adapter logs `session`/`agent_connection_lost` (warn, always flushed), prints "Lost connection to the agent at host:port …" to Debug Output and sends `terminated`. It sends no `exited`, because the exit code is unknown. Before this, VS stayed in the session forever after a phone reboot, agent crash/Kill or `adb forward --remove`. The socket also has keepalive (5 s idle, 1 s interval), so a half-open connection (peer lost power, no RST) is detected in ~15 s. Regression: case 182 (agent killed while stopped and while running) and unit test "agent connection lost ends the DAP session (B47)".
40. **Symbol engine calls are serialized (`B48`, `DapServerT::Symbols()`):** the DIA `SymbolManager` has no lock, yet the DAP request thread (`stackTrace`/`variables`/`evaluate`/`setBreakpoints`) and the event worker (module load/unload, BP re-binding, stepping, breakpoint conditions) both call it. `setBreakpoints` while the target runs could race `OnModuleLoad` inserting into `m_modules`, and condition evaluation registers variable handles concurrently with VS requests. Every call now goes through `Symbols()->...`, a proxy holding a recursive mutex for the full expression only (never across a handler). Lock order `m_stateMtx` → `m_symMtx` → `m_memCacheMtx`: the ReadMemFn callbacks take only the page-cache lock plus agent RPCs, which the TCP reader thread completes without symbols. Regression: unit test `TestAdapter_SymbolEngineCallsAreSerializedB48` (the mock's overlap probe sees two threads inside the engine without the lock).
41. **Break All always reaches VS (`B49`, pause thread focus in `DapServerT::HandleAgentStopped`, `TcpClient::SendRpc(timeoutMs)`):** on the phone (ARM64EC agent, Adreno `d3d12.dll`, a BP in `FenceWaiter::Run`), one Break All never stopped. The agent reported the pause, then the event worker waited forever on an agent call while choosing the thread to show, and agent RPCs had no timeout, so VS got no `stopped`. It didn't reproduce in the rerun (3 pauses at 4–30 ms), so the root cause is still unknown. Now the focus calls (`ListThreads`, `GetRegs`) have a 1.5 s timeout and the whole selection has a 2.5 s budget. On a timeout the adapter writes a `step`/`pause_focus_timeout` warn record, prints "Break All: the agent didn't answer for thread N …" and sends `stopped` for the best thread found so far. The late reply is dropped: the timed-out caller removes its pending entry under `m_pendingMtx`, the lock the reader takes when it claims a call. RPCs without a timeout argument still wait forever.
    - Diagnostics:
      - `step`/`pause_focus` breadcrumbs (always flushed) record the thread and stage (`list_threads`, `get_regs`, `resolve`, `unwind`), so the last record names the stuck call.
      - The agent's `RunOnDebugThread` watchdog sends `agent`/`debug_thread_slow` with the request name, whether the debug thread started it, and its phase (`wait_event` / `handle_event` / `paused`), at 2, 4, 8, … s. It sends `debug_thread_slow_done` when the request finishes. The `phase` field shows whether the agent's debug thread was blocked inside an OS call or busy handling a debug event.
      - The adapter now writes agent `EvtDiagLog` records on the TCP reader thread (`EnqueueAgentEvent`), so they reach the flight recorder even while the event worker is blocked.
    - If it happens again, keep the session up and read `/proc/<agent pid>/task/*/{comm,wchan,syscall}` over adb.
    - Regression: unit test `TestAdapter_PauseFocusAgentTimeoutB49` (the mock's `SetGetRegsDelay`).
42. **`readMemory` accepts VS's requests (`B50`, `HandleReadMemory`):** after every stop, VS (DebugAdapterHost) sends `readMemory` with `count: 0` and the frame's `instructionPointerReference`. 1.0.13 answered "Invalid memoryReference or count" and VS showed the error. Now `count: 0` returns an empty successful read, a numeric `memoryReference` and surrounding whitespace are accepted, and an unparsable reference reports what was received. The flight recorder logs `readMemory` arguments. Regression: B50 checks in `TestAdapter_ReadMemoryAndModulesRequests`.

---

## 5. Stage 3 — ARM64EC & Android Wine (`adb forward`)

### 5.1 Done (protocol v4)

Verified on a Winlator (Proton 9.0 ARM64EC + FEX) phone, wine tier in three configurations: x64 agent + x64 DLLs, ARM64EC agent + x64 DLLs, ARM64EC agent + ARM64EC DLLs (`VALK_ANDROID_AGENT`, `VALK_WINE_HARNESS`; `--tier wine-ec` runs all three; see CLAUDE.md). Native-DLL soak: F10 p50 ≈ 7 ms (software stepping) vs ≈ 1.6 ms for emulated x64.

- **One register model.** An ARM64EC process shows every thread through the x64 `CONTEXT`, so there is no separate `Arm64Regs`: `X64Regs` gained the x87/MM block (`x87Low[8]`, `x87High[8]`), which is where `ARM64EC_NT_CONTEXT` keeps lr, x6, x7, x9–x12, x15 and the 16-bit pieces of x16/x17. `X64Arch::Arm64EcGpr` / `Arm64EcSetGpr` map Xn ↔ fields (x13, x14, x18, x23, x24, x28 are not representable; ARM64EC code doesn't use them). Verified on the phone: x16 read through the context at an entry thunk's `br xip0` matches the value its `adrp`/`ldr` pair loads.
- **Code map** (`protocol/pe_hybrid.hpp`, agent `pe_inspector.cpp`, serialized in `ModuleInfo::codeRanges` since v4): load config `+0xC8` `CHPEMetadataPointer` → CodeMap (kind 0 = ARM64, 1 = ARM64EC, 2 = x64) and `ExtraRFETable`. A pure ARM64 image (machine `0xAA64`, e.g. Wine's ntdll) is one ARM64 range.
- **Breakpoints:** per address, `BRK #0xF000` (`00 00 3E D4`) in native code and `0xCC` elsewhere (`BreakpointRecord::size/native`, `OpcodeFor`). A 0xCC in native code doesn't trap: it rewrites the instruction's low byte and the target runs on with corrupted code. A BRK hit arrives as first-chance `0x80000003` with PC = BRK address. Explicit `__debugbreak` (BRK not ours) is stepped past (+4) before reporting, because ARM64 doesn't advance PC.
- **Software single-step** (`protocol/arm64_decode.hpp`, `DebugSessionT::ArmSingleStep`): Trap Flag on a native thread makes the thread silently exit under Wine/FEX. Every TF site now goes through `ArmSingleStep`. For native code it decodes the instruction (B/BL, B.cond, CBZ/CBNZ, TBZ/TBNZ, BR/BLR/RET and PAC forms, LDXR…STXR as one unit) and plants internal BRKs on all successors (both sides of a conditional, so no NZCV evaluation). A successor hit by the stepping thread becomes `kExcCodeSingleStep` (unless a pre-existing user BP occupies that address, `B42`). Siblings hitting a transient step BRK are suspended until `CancelSoftStep` clears the BRK (`B41`). Undecodable indirect branches fall back to lr (`soft_step_undecodable` diag), and arm failures thaw frozen siblings and stop cleanly (`B40`). A successor that no loaded image covers (JIT code, trampolines) gets a BRK too (`InstallInternalBp(..., nativeOutsideModules)` + `inNativeOutsideModule`, `B43`); the stale-BP check accepts either opcode there.
- **Step over / out:** `BL` pushes nothing. The decoder reports the call (`lastStepCallRet`), and StepRange installs its return BP from that instead of `[SP]`. The adapter's StepOut accepts the return-address hit when `SP >= unwound caller SP` (`m_stepOutCallerSp`) instead of `SP > start SP`.
- **Unwinding** (`adapter/arm64_unwind.hpp`, `SymbolManager::UnwindArm64Frame`): ARM64 packed (Flag 1/2, canonical prolog rebuilt as instructions) and `.xdata` unwind codes, including partially executed prologs/epilogs, `save_next`, `save_any_reg`, `MSFT_OP_MACHINE_FRAME` / `CONTEXT`, and `MSFT_OP_EC_CONTEXT` (EC → x64 boundary). Entry thunks are unwound like any frame, and lr then holds the x64 return address (the emulator already popped it). The x64 unwinder takes over in `test_host`. PAC signatures are stripped with `VaMaskFor(highest mapped address)` (39-bit VA on the test phone). Cross-checked offline against `dumpbin /unwindinfo` of the four ARM64EC binaries: the packed prolog model matches all 906 distinct packed encodings instruction for instruction, and a simulator that executes each listed prolog/epilog and unwinds at every offset agrees on 96,344 points in 13,217 functions (packed and `.xdata`). This found two bugs, now fixed and covered by unit-test vectors: `save_any_reg` decoding, and packed `RegI=1, CR=1`, which MSVC emits as `sub sp,sp,#16; stp x19,lr,[sp]`.
- **Locals and registers:** `CV_ARM64_*` ids (they overlap `CV_AMD64_*` numerically, so `UnwoundFrame::arm64` selects the table) via `arm64::CvArm64RegValue`. Native frames show a "Registers (ARM64EC)" scope.
- **Build:** `tools\build_arm64ec.bat` → `build-arm64ec\` (native `ValkAgent`, ARM64EC `fake_d3d12`/`fake_dxgi`/`fake_d3d12_opt`).
- **`/O2` coverage:** the `/O2` cases 71–79 and 162 also run through Wine as 164–173. On the phone with `VALK_WINE_HARNESS=arm64ec` that is the ARM64EC `/O2` build. Case 173 checks d8/d9 restored from the callee's `stp d8,d9` save slot against real compiler output (`OptXmmCaller` keeps `keepX`/`keepY` in d9/d8, and `OptXmmCallee` saves and reuses both). All 11 `/O2` Wine cases pass in all three combinations.
- **VSIX** ships the native agent as `Native\ARM64EC\ValkAgent.exe` (case 65 checks parity when `build-arm64ec` exists).
- **Agent identification:** both agent builds send the same Hello reply (`X64Arch::kTargetArch`). After the Hello response the agent therefore sends an `agent_info` `EvtDiagLog` (`agent/agent_host_info.hpp`) with its build (`_M_ARM64EC`), Wine version and host via `wine_get_version` / `wine_get_host_version`, and the native machine via `IsWow64Process2`, which reports ARM64 even inside the FEX-emulated x64 agent. The adapter turns it into a Debug Output console line (`dap_detail::FormatAgentInfoLine`). There's no protocol bump: old agents just don't send it, and old adapters only log it.

### 5.2 Remaining / Completed Enhancements

1. Classic ARM64 code that uses x13/x14/x23/x24/x28 (pure ARM64 system DLLs) can't be stepped through precisely: those registers aren't in `ARM64EC_NT_CONTEXT` (OS/ABI limitation). Stepping falls back to `lr`.
2. ~~Exit thunks / `__os_arm64x_check_icall` in step-into~~ Done (`adapter/dap_server.inl`): `StepIn` detects `__os_arm64x_check_icall*` / `__os_arm64x_dispatch_call_no_redirect`, reads the resolved target from `X11` (`Arm64EcGpr(regs, 11)`), and plants a one-shot internal BP directly on the callee instead of single-stepping ~20 thunk instructions (unit test 39).
3. ~~Optional UX enhancements (`adapter/`, `agent/`, `vsix/`)~~ Done:
   - Built-in MSVC STL pretty-printers in `adapter/dia_symbols.cpp` for `std::string`/`std::wstring` (SSO + heap), `std::vector<T>` (size/capacity + `[0]..[N-1]` Natvis expansion + `vec[i]` eval), and `std::atomic<T>` — all driven by PDB member lookup so Debug/Release/x64/ARM64EC all work (cases 178/179).
   - `ListProcesses` wire RPC (`MsgType::ListProcesses = 17` via `CreateToolhelp32Snapshot`), `dbg_adapter.exe --list-processes` CLI (cases 180/181), **Attach PID** tab with live filter/picker in the VSIX Launch Dialog, and one-click **`adb forward`** button.

---

## 6. Next Plan (after v1.0.8)

State at v1.0.8 (`def1339` on `main`): B35–B38 were found by debugging a real ARM64EC `d3d12.dll`/`dxgi.dll`/`asynclogger.dll` (an Adreno D3D12→Vulkan layer) under `SimpleTri12.exe` in Winlator. With the ARM64EC agent, BP → F10 → F11 into `ShimLog::tr::Thunk<0>` → F10 ×4 → Shift+F11 → F5 works on the phone. In order of priority:

1. ~~**Load the adapter/agent from a dev folder (VSIX).**~~ Done (`v1.0.10`): `LaunchConfig.ResolveNativePaths` checks `DevBinariesDir` → `VALKYRIEDBG_ROOT\build\bin\Release` → bundled `<ext>\Native\`, logs the resolved paths to VS Debug Output, and updates the dialog footer hint when dev binaries are active.
2. ~~**Re-verify on the phone after B35–B46**~~ Done at v1.0.10 (`fd3a1d7` + the window agent as bootstrap): `--tier wine-ec --jobs 1` is OK in all three combos (x64/x64 and arm64ec/x64: 29 pass + 6 XFAIL; arm64ec/arm64ec: 33 pass + 2 XFAIL), including case 175. Case 64 XPASSes in every combo; keep it in `ANDROID_KNOWN_FAILURES` until the earlier `SuspendThread` hang is understood.
3. ~~**Packaging for users.**~~ Done (`v1.0.10`): `vsix/README.txt`, a post-build MSBuild target (`PackageAgentsZip`) writing `ValkyrieDbg-agents-<ver>.zip` next to `ValkyrieDbg.vsix`, and a **"📂 Agents"** button in the Launch Dialog to open the agent folder directly.
4. ~~**Hidden lines in the call stack (B38 follow-up).**~~ Done (`B46`, §4 item 37): `HandleStackTrace` snaps hidden lines to the nearest preceding real line in the same function or omits source/line.
5. ~~**Test infra vs `adb forward`.**~~ Done (`v1.0.10`): `alloc_port()` probes `127.0.0.1:<port>` with `SO_EXCLUSIVEADDRUSE` to skip occupied ports, and `tools/wine_target.py` tracks created forwards with `try/except` + `atexit` cleanup.
6. **Phone flakes without a root cause:** case 151 "agent failed to listen" (port 47263, twice) and case 159 "Timed out waiting for terminated" (once); both passed on reruns (151 4/4, 159 6/6). Don't add them to `ANDROID_KNOWN_FAILURES` until the cause is understood.
6a. **Case 160 F10 latency on the phone, arm64ec agent + arm64ec harness (open, 2026-12-22, v1.0.14):** F10 p50 ≈ 38 ms / p95 ≈ 53 ms against the 25 ms limit, in every run (5/5). The other two combinations stayed at p50 ≈ 7 ms, and on 2026-12-21 this combination passed too. It's not caused by B49/B50: the pre-change agent and pre-change adapter give the same numbers. The phone had rebooted (adbd came back non-root), so look at the phone state first: the Winlator container settings, CPU governor or thermal state. Then check whether a ~40 ms delayed-ACK stall or two 20 ms waits appear only on the native soft-step path. The rest of `wine-ec` was OK: x64/x64 and arm64ec/x64 34/41 + 7 XFAIL; arm64ec/arm64ec 38/41 + 2 XFAIL, with 64 XPASS.
7. ~~Agent GUI~~ done after v1.0.8: msvsmon-style agent window by default (§4 item 29). Verified on the phone: started inside Winlator, the process panel and Kill process during a `test_host` session, and `--tier wine-ec` with the window agent as bootstrap (v1.0.10). Not yet watched during a SimpleTri12 session.
8. ~~The §5.2 items~~ Done (icall `X11` step-into shortcut, STL pretty-printers, `ListProcesses` RPC + Attach-to-PID tab + `adb forward` button); only the OS-imposed `x13/x14/x23/x24/x28` pure-ARM64 register gap remains.
9. ~~**Agentic debugging (MCP server):**~~ **P0 + P1 + P2 + §7.8 implemented** (`90c55e6`, `b2eb01d`, `e721a0c`, `7e3eb84`, and the ARM64-side review fixes; verified locally (cases 193 and 195 through both servers) and on the phone (case 194), with open items listed in §7; `tools/valkyrie_mcp.py`, `tools/replay_dap.py`, DAP `readMemory`/`modules`, worktree path-suffix BP binding, `run_to_line`, evaluator `*`/`&`/casts, Claude Code plugin `plugin/valkyrie-debug/`, cases 193–195, unit tests 47 & 52). The Wine case 194 passes on the phone in all three `wine-ec` combinations.
10. ~~**ValkyrieProf (VTune-style CPU profiler for ARM64EC):**~~ **Phase 1 & Phase 2 done (`kProtocolVersion = 5`, v1.0.15)** (`valk_symbols`, monitor-mode `ProfilerSessionT`, `ValkProf.exe record [--android] | import-perf | report | export`, native WPF `ProfilerToolWindow` + `ProfileTargetDialog` + `ProfileHeatMargin`, Android `simpleperf` PMU + ELF64/kallsyms, B51–B58, cases 196–198, unit tests 48–50, 53–63). Phase 3 (WoA ETW PMC collector) remains.
11. ~~**B47: the DAP session doesn't end when the agent connection is lost**~~ Done (§9, §4 item 39). The phone repro (Break All → `adb reboot`) hasn't been run yet.
12. ~~**Hexadecimal Display, data tips on constants/enumerators/`#define`s, conditional breakpoints.**~~ Done (§10). Wine cases 188–192 pass on the phone in all three `--tier wine-ec` combinations (2026-12-21, after `90c55e6`). Still to try in VS on the real Adreno `d3d12.dll`.

---

## 7. Next: agentic debugging via MCP (`tools/valkyrie_mcp.py`) — P0 + P1 + P2 + §7.8 implemented

Status: **P0 + P1 + P2 + §7.8 implemented and verified** (`90c55e6`, `b2eb01d`, `e721a0c`, `7e3eb84`, and the ARM64-side review fixes below; local cases 193 and 195 through both the stdlib server and FastMCP, the Wine case 194 on the phone, unit tests 47 & 52). Includes FastMCP (`async` + `anyio.to_thread.run_sync`) with a zero-dependency pure-stdlib JSON-RPC 2.0 MCP stdio fallback, DAP `readMemory` + `modules` (PDB match state), worktree path-suffix BP binding (`CountMatchingPathSuffixComponents` + `"bound via path suffix: <pdb path>"`), `run_to_line`, unary `*`/`&` and C pointer casts in `EvaluateExpression`, `run_and_collect`, `BpSpec.text`, launch profiles (`.valkyrie/profiles.json`), §7.8 issue bundles (`report_debugger_issue` / `list_debugger_issues` + `analyze_log.py` bundle support + auto-reports on adapter crash & B47 lost agent), `tools/replay_dap.py` (`--port` override + live `threadId` remapping), and the Claude Code plugin package (`plugin/valkyrie-debug/`).

**Verification of `90c55e6` (ARM64 side).** Phone `--tier wine-ec --jobs 1` (2026-12-21): all three combinations OK (x64/x64 35 pass + 6 XFAIL + case 64 XPASS; arm64ec/x64 34 + 7 XFAIL; arm64ec/arm64ec 38 + 3 XFAIL), including 188–192 and the MCP Wine case 194. Locally, case 193 passes, and now runs the same session through the stdlib server and through FastMCP (the `.mcp.json` default). Fixed after review:
- FastMCP mode crashed on the first `tools/list` with mcp 1.28 (string annotations under `from __future__ import annotations`, and a `Dict` return annotation that turned on structured output); error results now carry `isError`.
- The stdlib server read stdin as cp1252 on Windows (garbled non-ASCII paths; bytes such as 0x9D killed it). It is UTF-8 now and answers parse errors and batches instead of dropping them.
- `debug_launch`/`debug_attach` leaked the adapter (and its auto-started agent) on any error other than `RuntimeError` after the process started.
- `run_and_collect` replaced every breakpoint in a probed file with the probes; it now keeps the user's breakpoints and restores them on return (`callers: 0` no longer becomes 3).
- After the session ended, waits blocked for the full timeout and then reported `running`, and every later wait filed another auto issue; the exit summary is now sticky and auto issues are filed once.
- The bundle writer iterated the DAP ring while the reader thread appended to it; children no longer inherit the MCP stdin (`adb shell` could swallow frames).
- Condition grammar: unary `*` / `&` on names now works in breakpoint conditions (`*p == 3`, `*&i == 5`); C casts stay watch/hover only.

Still open:
- ~~A tool whose DAP request triggers an auto issue returns only `{"error": ...}`, without the `debugger_issue` field §7.8 promises.~~ Fixed (`_AdapterFaultError` returns `debugger_issue` in both stdlib and FastMCP modes; case 195 checks it for an adapter crash and B47).
- ~~§7.8 detections not implemented: auto-filing on DAP error responses, scanning flight-recorder `err`/`warn` records, post-stop invariant checks (a stub). The Android bundle captures only `ps`, not `/proc/<pid>/task/*/{wchan,syscall}`; `stop.json` has no locals/registers.~~ Implemented in `e721a0c`/`7e3eb84` (`--android-triage` `/proc/<pid>/task/*/{wchan,syscall}`, top-frame locals/registers in `stop.json`). The detections themselves didn't work as committed; see "Verification of `e721a0c` + `7e3eb84`" below for what was fixed and what case 195 now covers.
- ~~The flight-log copy in a bundle isn't flushed first (close the adapter's stdin) and falls back to the newest `session_*.jsonl`, which may be the user's VS session.~~ Fixed: bundle writer matches only `session_*_<adapter_pid>.jsonl` (never falls back to unrelated VS logs).
- ~~Unbound-reason diagnosis falls back to all modules when the target DLL isn't loaded yet, so it says "no matching PDB (ntdll…)" instead of "module not loaded yet".~~ Fixed & verified in Case 195.
- ~~`tools/replay_dap.py` can't get past the first stop: it replays recorded `threadId`/`frameId`/`variablesReference` values (they differ per run) and aborts on the first failed request.~~ Fixed (remaps `frameId` and `variablesReference` from live responses, pairs recorded and live `threadId`s per `stopped` event, adds `--port`, and records non-fatal errors; case 195 replays a two-stop session).
- ~~Cleanup gaps: in FastMCP mode `cleanup_on_exit` waits for an in-flight wait (up to 600 s); `debug_attach` detaches a previous *launch* session, leaving its target running.~~ Fixed (`cleanup_on_exit` bounded lock timeout + direct close fallback; `debug_attach` terminates a prior launch session).

**Verification of `e721a0c` + `7e3eb84` (ARM64 side, 2026-12-21).** The adapter change (`ResolveSourceLineAll`: exact path, then the longest trailing path-component match, then file name) is sound and keeps B48 (`Symbols()->`). Case 195 as committed only covered the adapter crash, B47, the environment error, `run_to_line` and replay; it ran in stdlib mode only and never checked that a normal stop files nothing. Fixed in `tools/valkyrie_mcp.py`:
- **False `debugger_bug` on every breakpoint hit when the paths differ.** The post-stop BP-line check compared the requested file with the PDB's source path, so a filename or path-suffix binding (a worktree, a DLL built on another machine) filed a bundle per hit, with no dedup, and `wait_for_stop` on a stopped session re-ran the check. It now matches file name + bound line, only flags a stop whose source line is readable and has no `__debugbreak`/`DebugBreak`, and dedups every auto issue per session. `wait_for_stop` on a stopped session returns the cached stop. `run_and_collect` matched probes on the full path, so worktree probes got 0 hits; it matches name + line too.
- **The flight-recorder scan never fired.** It read `level`; the adapter writes `lvl`. Reading `lvl` alone would have flagged routine records (`rpc_failed`, `rpc_slow`, `line_step_budget_exhausted` (the normal `--step-timeout` stop), `agent_connection_lost` (B47), DAP `response` warnings, `pdb_guid_mismatch`). It now files only an allowlist (`_FLIGHT_FAULT_MSGS`: `step_rpc_failed`, `filtered_bp_step_lost`, `bp_patch_failed`, `soft_step_arm_failed`, `soft_step_undecodable`), one bundle per new fault kind (it kept only the last before), and only consumes complete lines.
- **The IP-outside-modules check was dead.** It split `addressRange` on `-`, but the adapter sends a bare base. It uses `baseAddress` + `imageSize` now, and runs only after `breakpoint`/`step` stops (a wild IP after an exception, Wine's unix side and FEX JIT are legitimate).
- **DAP error responses from usage mistakes were filed as bugs.** A step on a wrong or running thread ("GetRegs failed") or a step-out with no caller ("Cannot determine caller return address") return an error with `error_class` `usage`/`limitation` and a hint, no bundle (`_DAP_NON_BUG_ERRORS`). Steps while the target runs are refused before reaching the adapter, and a failed step keeps the stop cache.
- **`run_to_line` ran past the line** when the line already held any breakpoint (a false condition, a hit count, a logpoint), because it skipped adding its own. It always adds an unconditional temporary BP now, refuses a dead target, and adds a `warning` when the BP is pending (not bound in any loaded module).
- **Shutdown filed a false bug.** `cleanup_on_exit` closed the adapter under a pending FastMCP wait, which then filed "stdout closed unexpectedly". A shutting-down flag suppresses auto-filing.
- `tools/replay_dap.py`: `TimeoutError` and an unexpected event no longer crash the replay (both are reported in `errors`, and it exits non-zero then); `threadId`s are mapped per recorded thread instead of all onto the last stopped thread; a request that failed in the recording replays unchanged and counts as `expected_failures`.

Case 195 now runs through both servers and checks: no `debugger_issue` on normal stops and no auto bundles after the normal sessions; a breakpoint and a `run_and_collect` probe on a copy of `fake_d3d12.cpp` in a temp "worktree" (bound by path suffix) stop cleanly and count the hit; `wait_for_stop` on a stopped session files nothing; `run_to_line` onto a line with a never-true conditional BP stops there; `step_over` with a wrong `thread_id` returns an error and no bundle; plus an in-process flight-scan check (fault records file one bundle each, routine and environment records none, a repeat none). Each new check was run against the code as pulled and failed there. Not covered by a test: the shutdown flag (the race needs a FastMCP worker blocked in a wait while stdin closes) and the IP check (needs a bad unwind).

**Plugin (`plugin/valkyrie-debug/`).** `.mcp.json` pointed at `${CLAUDE_PLUGIN_ROOT}/../../tools/valkyrie_mcp.py`, but an installed plugin runs from a versioned copy, and paths outside the plugin root aren't supported. It now runs the bundled `scripts/run_mcp.py`, which finds the checkout from `VALKYRIEDBG_ROOT`, the plugin's own location (`claude --plugin-dir plugin/valkyrie-debug` in the repo), or the current directory and its parents. The `PreToolUse` hook wrote its warning to stderr and exited 0, which reaches neither Claude nor the user. `hooks/check_agent.py` now prints `hookSpecificOutput.additionalContext` JSON, covers `debug_attach` too, and only warns when nothing listens on a local port with `auto_start_agent: false` (a remote host or a local agent needs no `adb forward`). `claude plugin validate` passes. Not yet checked in a live Claude Code session: that the hook's note appears, and `${CLAUDE_PLUGIN_ROOT}` expansion on Windows.

### 7.1 Context
ValkyrieDbg already runs headless:
- `dbg_adapter.exe` is a standalone DAP server over stdio.
- `tools/e2e_test.py` `DapClient` drives it from Python. The whole test suite works this way, and so did the v1.0.10 phone checks of the agent window (a throwaway script built on `DapClient`).

An AI agent can therefore debug today, but only by writing one fixed script per question. It can't stop, look, and decide the next step within one live session.

Goal: an MCP (Model Context Protocol) server that holds one live debug session across tool calls. Then Claude Code, Gemini CLI, or any MCP client can launch or attach to a target (local Windows, WSL2 Wine, or Winlator over `adb forward`), set breakpoints, step, and read stack, locals, registers and expressions, the way a person uses the VS debugger.

Constraints:
- No changes to the agent or the wire protocol.
- The adapter is used as-is (an optional small `readMemory` addition is in phase 2).

### 7.2 Facts the design relies on (verified in the code)
- **DAP requests handled** (`adapter/dap_server.inl` `DispatchDapRequest`): initialize, launch, attach, setBreakpoints, setFunctionBreakpoints, setExceptionBreakpoints (no-op), configurationDone, threads, stackTrace, scopes, variables, evaluate, continue, next, stepIn, stepOut, pause, terminate, disconnect.
  - There is **no** `readMemory` / `disassemble`.
  - Anything unknown gets an empty success response.
  - Since v1.0.11 (§10.3), `setBreakpoints` / `setFunctionBreakpoints` take `condition`, `hitCondition` and `logMessage`.
- **Launch/attach arguments** (`HandleLaunchOrAttach`): `program, args, cwd, host, port, autoStartAgent, agentPath, targetDlls, symbolPaths, followChildren, stopOnEntry, processId`.
- **Scopes:** each frame has `Locals` and `Registers` (named `Registers (ARM64EC)` for native frames).
- **`evaluate`** needs a `frameId`. It supports chained paths: `var`, `a.b`, `p->m`, `arr[i]`, implicit `this->member`, globals and statics, and STL `vec[i]` (`SymbolManager::EvaluateExpression`, `adapter/dia_symbols.cpp`).
  - `std::atomic<T>` values are pretty-printed (`dia_symbols.cpp`, `_Storage` / `_My_val`).
  - There is no unary `*` or `&` and no casts. `*job.syncObj->m_pMirror` failed with "Could not evaluate" in field use (§7.7).
- **Events emitted:**
  - `stopped`: `reason` = breakpoint / step / exception / pause, plus `threadId`, `description`, `text`.
  - `output`: module loads, the `agent_info` line, debugger-only exceptions.
  - `exited` (with `exitCode`, reported as Int32 per B36), then `terminated`.
  - `breakpoint` with `reason: "changed"` when a breakpoint re-binds (`dap_server.inl`).
  - DAP frame ids and `variablesReference`s are valid only until the next resume.
- **The on-device agent (`ValkAgent`) reads `OutputDebugString`** (`agent/debug_session.inl`).
- **`DapClient`** (`tools/e2e_test.py`):
  - Drains the adapter's stdout/stderr on background threads (a CLAUDE.md invariant).
  - `request()` buffers events that arrive while it waits into `self.events`.
  - `wait_event()` checks that buffer first.
  - `close()` terminates the adapter.
- **Python:** 3.13, with `mcp` 1.28.1 already installed (`from mcp.server.fastmcp import FastMCP`).

### 7.3 Design

#### Placement and startup
- **New file:** `tools/valkyrie_mcp.py`, a single file using FastMCP over stdio. It reuses `DapClient` and `find_line` via `from e2e_test import ...` (as `tests_extended.py` does).
- **Adapter path:**
  1. `--adapter <path>`;
  2. else `%VALKYRIEDBG_ROOT%\build\bin\Release\dbg_adapter.exe`;
  3. else `<repo>\build\bin\Release\dbg_adapter.exe` (relative to the script).
- **Local agent:** for local auto-start the adapter finds `ValkAgent.exe` next to itself.
- **Registration:**
  - Claude Code: `claude mcp add valkyrie -- python C:\...\tools\valkyrie_mcp.py`, or a project `.mcp.json` at the repo root.
  - Gemini CLI: `mcpServers.valkyrie = {command: "python", args: ["tools/valkyrie_mcp.py"]}` in `.gemini/settings.json`.
- **Dependency:** `tools/requirements-mcp.txt` with `mcp>=1.2`.

#### Session model
- **One session at a time,** in a module-level `Session` object guarded by a `threading.Lock`. Every tool takes the lock, so calls never interleave on the DAP pipe.
- **Multiple debuggee processes** in that session are fine (`followChildren`); stops carry `threadId`.
- **State:** `idle → starting → stopped | running → exited`.
- **Per-stop cache:**
  - The last `stopped` body.
  - The thread id.
  - A frame list from `stackTrace`, mapping `frame_index` (0 = top) to the DAP `frameId`.
  - The cache is cleared on every resume, so tools take **frame indexes, never raw DAP ids**.
- **Output ring:** every `output` event (from `DapClient.events` or the waits) is appended to a capped ring of 2,000 lines, with sequence numbers.

#### Blocking semantics (the key agentic property)
- Run-control tools send the request, then wait for the next `stopped` / `exited` / `terminated`, up to `timeout_s`:
  - default 30 s;
  - max 600 s;
  - 60 s is suggested on Android.
- **On timeout** they return `{"state": "running"}` rather than an error. The agent can then call `wait_for_stop` or `pause`.
- **Events buffered during `request()`** are scanned first. Because of the ordering described in CLAUDE.md, the adapter can send the response before it calls the agent, so the `stopped` event may arrive before or after the response.

#### Tools
Names are verbs, and descriptions say what blocks and what's destructive.

| Tool | Args (defaults) | Does / returns |
|---|---|---|
| `debug_launch` | `profile=None, program, args=[], cwd="", target_dlls="", symbol_paths=[], host="127.0.0.1", port=47110, auto_start_agent=True, follow_children=True, stop_on_entry=False, breakpoints=[BpSpec], function_breakpoints=[], timeout_s=60` | initialize → launch → wait `initialized` → setBreakpoints / setFunctionBreakpoints → configurationDone → wait for the first stop or exit. Breakpoints go in **before** configurationDone, so an early hit isn't missed. Returns a StopSummary plus the bound breakpoints (verified, actual line). **(§7.7)** `profile` names an entry in `.valkyrie/profiles.json`; explicit args override it. |
| `debug_attach` | `process_id, host, port, target_dlls, symbol_paths, breakpoints, timeout_s` | Same as launch, but with attach. |
| `list_processes` | `host, port` | Remote: runs `dbg_adapter.exe --list-processes --host --port` and parses the JSON. Local without an agent: `tasklist /fo csv`. Optional `name_filter`. |
| `set_breakpoints` | `file, specs=[BpSpec]` | Replaces that file's breakpoints (DAP semantics). The server keeps a per-file map so the summary lists all breakpoints. Returns verified and actual lines. **(§7.7)** Every unbound breakpoint carries a reason (below). |
| `run_and_collect` **(§7.7)** | `probes=[{bp: BpSpec, evaluate: [expr], max_hits=20, callers=3}], stop_after_hits=None, timeout_s=60, then="continue"\|"stop"` | One call answers "how often is X hit, and with what values?". On each probe hit the server reads the top frame, evaluates the expressions and the caller chain, then continues. A probe stops collecting at `max_hits` (its breakpoint is removed). The call returns at exit, at `stop_after_hits` total hits, or at the timeout. Returns per-probe rows `{t_ms, thread_id, values, callers}`, hit counts, and an exit summary when the target ends. |
| `list_modules` **(§7.7)** | `name_filter=None` | For every loaded module: path, base, size, PE timestamp, whether it's in `target_dlls`, and its symbol state (`matched <pdb path>`, `no pdb`, or `pdb mismatch (GUID/age)`). |
| `read_memory` **(§7.7, moved from phase 2)** | `address \| expression, count=64, frame_index=0` | Hex + ASCII dump. The general fallback when `evaluate` can't express something. Needs the adapter `readMemory` handler. |
| `set_function_breakpoints` | `names` | Replaces the function breakpoints. |
| `continue_execution` / `step_over` / `step_in` / `step_out` | `thread_id=None` (the last stop's), `timeout_s` | Blocking; returns a StopSummary, `{"state":"running"}` or `{"state":"exited","exit_code":n}`. |
| `pause` | `timeout_s` | Blocking. The description warns: on Winlator x64 (FEX), Break All on a thread spinning in emulated code can kill the target. |
| `wait_for_stop` | `timeout_s` | Waits for the next stop or exit. |
| `get_stack` | `thread_id=None, max_frames=20` | `[{index, function, file, line, ip}]`. |
| `get_locals` | `frame_index=0, depth=1, max_children=50, filter=None` | Expands `variablesReference` up to `depth`. Values are truncated to 200 chars; returns `{name, type, value, children?}`. |
| `get_registers` | `frame_index=0` | The register scope, flattened. |
| `evaluate` | `expression, frame_index=0, depth=0` | Value, type and optional children. Fails with the adapter's message (e.g. "Could not evaluate: x"). |
| `list_threads` | none | DAP threads. |
| `get_output` | `since_seq=0, max_lines=200` | Lines from the output ring, plus `next_seq`. |
| `session_status` | none | State, last stop, adapter path, connected agent line (from `agent_info` output), and the flight-recorder log directory (`%LocalAppData%\ValkyrieDbg\logs`). |
| `debug_stop` | `mode="terminate"\|"detach"` | `disconnect` with `terminateDebuggee = (mode == "terminate")`, then `DapClient.close()`. **The only destructive tool.** |

**StopSummary (compact, built for an LLM):**
```json
{"state":"stopped","reason":"breakpoint","thread_id":2892,"description":"...",
 "frame":{"function":"FakeD3D12::DrawInstanced","file":"C:\\...\\fake_d3d12.cpp","line":214,"ip":"0x7ffb0e5fc227"},
 "source":["212:   ...","213:   ...","214:>  rec.vertexCount = vertexCountPerInstance;","215:   ..."],
 "new_output":["[wine-dbg] Loaded target module ..."]}
```
- `source` is a ±3-line excerpt from the local file when it exists. It's only shown for files under the given `symbol_paths`, the cwd, or `--source-root` paths.
- `new_output` is capped at 20 lines.
- **(§7.7)** StopSummary also carries:
  - `t_ms` since launch;
  - `callers`: the next 3 frames as `function (file:line)`;
  - `unbound_breakpoints` (with reasons) while any remain unbound.
- **(§7.7)** The exit summary is `{"state":"exited","exit_code":n,"exit_status":"STATUS_ACCESS_VIOLATION" | "0", "last_exception":{code, function, file, line} | null, "unbound_breakpoints":[...]}`. Termination is a normal result, never an exception: the throwaway script crashed with `RuntimeError` from `wait_event` when the target ended.

**BpSpec (§7.7):** `{file, line? | text?, occurrence=1, condition?, hit_condition?, log_message?}`.
- `text` binds to the line containing that substring (the `occurrence`-th match). This is `find_line` moved server-side. An agent edits the code it debugs, so line numbers drift between runs while anchor text doesn't.
- The reply gives the resolved line.
- `condition` / `hit_condition` / `log_message` pass straight through to the v1.0.11 adapter support (§10.3).

**Unbound-breakpoint reasons (§7.7):** the most expensive failure in field use was a breakpoint that silently stayed "Pending target DLL load". The server combines `breakpoint` events, `output` module-load lines and `list_modules` into one of:
- `module not loaded yet`;
- `module loaded, no matching PDB in symbol_paths`;
- `PDB has no line for this file` (it names the PDB's own source path for that file name, which exposes a worktree mismatch);
- `no code at line`.

#### Output-size and safety rules
- Every list is capped (frames, children, output). The cap is reported as `"truncated": true`.
- No tool sends raw DAP. An `allow_raw_dap` escape hatch is left out on purpose.
- Kill and terminate happen only through `debug_stop` or the target's own exit. The MCP client's per-tool approval (e.g. Claude Code permissions) can gate `debug_stop`, `pause` and `debug_launch`.
- The server never starts or kills a Winlator agent. On the phone, the user starts the bootstrap agent inside Winlator; `adb forward` is the user's or VSIX's job. `session_status` explains a failed connect: "agent not reachable at host:port; on Android run adb forward and start ValkAgent.exe inside Winlator".
- **(§7.7)** The on-device agent is shared with the user's VS session.
  - A connect refused because another client holds the agent is reported as `agent busy (another client connected)`, not as "not reachable".
  - When the MCP server's stdin closes (the client exits or is killed), it runs `debug_stop("terminate")` first, so a target is never left stopped at a breakpoint and the agent stays usable.

#### Adapter changes needed (small, separate change; promoted from phase 2 by §7.7)
- **Adapter `readMemory`** (standard DAP; `memoryReference` + `offset` + `count` → base64). It's a small handler in `dap_server.inl` using `m_client->ReadMemory`, plus `supportsReadMemoryRequest` in initialize. It backs `read_memory` and gives VS a Memory window.
- **Evaluator:** unary `*` and `&`, and C casts to pointer types (`(Foo*)0x1234`), in `EvaluateExpression`. `cond_expr.hpp` already parses unary operators, so the grammar can be shared.
- **Module symbol state:** expose per-module PDB match status (path, GUID/age match) for `list_modules`, e.g. as a structured `output` line at module load or through the DAP `modules` request.

#### Phase 2 (optional, separate change)
- **`run_to_line(file, line | text)`:** a temporary breakpoint plus continue, then the breakpoint is removed.
- **Worktree binding:** when a breakpoint's file isn't in the PDB but a PDB source path ends with the same relative path (e.g. `direct3d\dx_layers\d3d12\d3d12\Foo.cpp` in another git worktree), bind to it with a `bound via path suffix: <pdb path>` note.

### 7.4 Files
- **New:**
  - `tools/valkyrie_mcp.py`;
  - `tools/requirements-mcp.txt`;
  - `.mcp.json` (project-scope registration; it only references the repo script, no secrets).
- **Modified:**
  - `tools/tests_extended.py`: two new cases;
  - `CLAUDE.md`: short "Agentic debugging (MCP)" paragraph;
  - `HANDOFF.md`: file map and §6 note;
  - `vsix/README.txt`: optional one-liner.
  - **(§7.7, P1)** `adapter/dap_server.inl`: `readMemory`, plus module symbol state.
  - **(§7.7, P1)** `adapter/dia_symbols.cpp`: unary `*` / `&` and pointer casts in `EvaluateExpression`.
  - **(§7.7, P1)** `tests/unit_tests.cpp`: evaluator and `readMemory` cases.
- **Reused:**
  - `DapClient`, `find_line`, `to_wine_z_path` (`tools/e2e_test.py`);
  - `wine_target` path and host helpers for the Android case (`tools/wine_target.py`);
  - `dbg_adapter.exe --list-processes` (`adapter/main.cpp`).

### 7.5 Verification
1. **Case 193** "[MCP] agent drives a local session" (skipped if `import mcp` fails). It starts the server with the MCP SDK client (`mcp.client.stdio.stdio_client` + `ClientSession`), which tests the real protocol, then:
   - `debug_launch` of `test_launcher.exe` / `test_host.exe` with a breakpoint at `fake_d3d12.cpp` "rec.vertexCount = vertexCountPerInstance;" → `reason == "breakpoint"` and the line matches;
   - `get_stack[0].function` contains the fake function;
   - `get_locals` contains `rec`;
   - `evaluate("rec.vertexCount")` succeeds;
   - `step_over` moves the line;
   - `set_breakpoints(file, [])`, then `continue_execution` → `exited`;
   - `debug_stop` → the adapter exits, with no leftover `test_host` / `ValkAgent` processes.
2. **Case 194** "[Wine 9.0] [MCP] same flow on the Wine target": in the wine tier, so it runs on the phone with `VALK_WINE_TARGET=android` and in every `--tier wine-ec` combination. The host and port come from `wine_target`, with `auto_start_agent=False`.
3. **Timeout path:** `continue_execution(timeout_s=2)` on a long `--loops` run returns `{"state":"running"}`; then `pause` → stopped (local only, since Break All is unsafe under FEX).
4. **Regression:**
   - `unit_tests.exe`;
   - `--tier smoke`;
   - `--tier core` locally (forwards removed);
   - `--tier wine-ec --jobs 1` on the phone.
5. **(§7.7) New-tool cases:**
   - `run_and_collect` on `test_host --cond-loop` with a `text`-anchored probe in `FakeCondLoop` evaluating the loop variable: `max_hits=5` returns 5 rows with increasing values and `t_ms`, and the target then runs to `exited` with `exit_code 0`.
   - Stale symbols: launch with `symbol_paths` pointing at a PDB from a different build of `fake_d3d12`. `list_modules` reports `pdb mismatch`, and the breakpoint's unbound reason says so.
   - Crash exit: a `test_host` mode that faults (add one if none exists) gives `exit_status` / `last_exception` with the faulting function and line.
   - `read_memory` of a known buffer matches its contents. `evaluate("*p")` on a pointer local works.
6. **Manual:** register with Claude Code. Ask "launch test_host with fake_d3d12, stop in DrawInstanced, tell me vertexCount, step twice, then terminate", and check that the transcript uses the tools rather than scripts. Repeat with Gemini CLI.

### 7.6 Points to corroborate (for the reviewer)
1. **FastMCP and blocking tools:** sync tool functions in FastMCP 1.28 (does it run them in a worker thread or on the event loop?). Long blocking waits (up to 600 s) mustn't stall the stdio transport or trip client-side timeouts. If they would, should run-control tools be `async` with `anyio.to_thread.run_sync`?
2. **The waiting logic:** `DapClient.request()` + `wait_event()` must never lose a `stopped` that arrives *before* the response, given the CLAUDE.md gotcha that the adapter sends the response before it calls the agent.
3. **Breakpoints before configurationDone:** setting them between `initialized` and `configurationDone` must be enough for a hit early in the target's life (that's how the existing tests do it).
4. **Frame-index mapping:** it must stay valid for `get_locals` / `evaluate` after a `get_stack`, with no resume in between, including multi-process sessions where `threadId` belongs to a child process.
5. **Source excerpts:** serving them from local files only under the given roots is enough of a guard against reading arbitrary files.
6. **Scope:** is one session at a time enough for real use (one game, several processes via `followChildren`), or are concurrent sessions on different ports needed?
7. **Anything the adapter emits** that this summary would hide but an agent needs (e.g. `breakpoint` "changed" events after a DLL reload re-binds breakpoints).
8. **(§7.7) Client limits:**
   - Claude Code's MCP tool-call timeout, believed to be the `MCP_TOOL_TIMEOUT` env var: check the name and the default. The cap on `timeout_s` must stay below it, so long runs return `running` rather than a client-side error.
   - The MCP output-size warning threshold (believed to be `MAX_MCP_OUTPUT_TOKENS`). `run_and_collect` must stay well under it, using row caps plus per-expression summaries (count, distinct values, first/last).
9. **(§7.7) `run_and_collect` cost:** each hit is a stop/evaluate/continue round trip of a few ms on the phone (§10.3 cost note), plus one `evaluate` per expression. Check whether evaluating many expressions per hit should be batched into one adapter call.
10. **(§7.7) Plugin packaging:**
    - the plugin manifest and `.mcp.json` schema;
    - `${CLAUDE_PLUGIN_ROOT}` expansion in the MCP command on Windows;
    - whether plugins can ship permission rules;
    - whether to bundle `dbg_adapter.exe` or have a setup skill configure its path.

### 7.7 Field use: what an AI agent needs (2026-12)

#### What happened
Claude Code debugged the d3druntime D3D12 layer on the phone with no MCP server, through a throwaway `DapClient` script of about 120 lines (`valk_scope_dbg.py`, kept outside this repo).
- **Target:** `SimpleTri12.exe -f=N` under Winlator, with `targetDlls = d3d12.dll,dxgi.dll,asynclogger.dll`, `autoStartAgent=false` and `followChildren=true`.
- **Outcome:**
  - It showed that the layer's fence publishing worked: fence-create, signal and completion breakpoints, with values evaluated at each hit.
  - It found that the UMD's GPU Scope log stayed empty because the UMD device was never destroyed.
  - It verified the fix: a breakpoint on `pfnDestroyDevice` was hit from `~MyD3D12Device`.

The debugger was decisive. The friction, roughly in order of time lost:

| # | Friction in field use | Change (where) |
|---|---|---|
| 1 | Each question needed a script edit plus a full relaunch (launch, symbol load, run), about 30–60 s, even to add one expression. | The live session itself (§7.3). This confirms the core design. |
| 2 | The script always had the same shape: per breakpoint an anchor, a hit cap and a list of expressions, auto-continue, then a table of hits with time, thread and callers. Doing that through `continue` + `evaluate` tools would take hundreds of tool calls. | `run_and_collect` (§7.3). |
| 3 | Line numbers drifted while the agent edited the code it was debugging. The script anchored breakpoints on source text through `find_line`. | `BpSpec.text` (§7.3). |
| 4 | **Stale binary on the device.** An `adb push` silently went nowhere (Git Bash rewrote `/sdcard/...` into a Windows path), so the old `d3d12.dll` ran. The breakpoint sat at "Pending target DLL load" and never bound. A run was wasted before comparing md5s exposed it. | `list_modules` with PDB match state; unbound-breakpoint reasons in every summary (§7.3). |
| 5 | The script crashed with `RuntimeError` from `wait_event` when the target ended. For teardown work the real question was "did it exit cleanly or crash?", and that had to be inferred from logs. | Exit summary with `exit_status` and `last_exception` (§7.3). |
| 6 | `evaluate("*job.syncObj->m_pMirror")` failed; there is no unary `*`, no `&` and no casts. | Evaluator change and `read_memory` (§7.3, adapter changes). |
| 7 | The UMD (`qcdx12arm64xum.dll`) on the device had no matching PDB anywhere, so the UMD side couldn't be broken into. | `list_modules` reports it up front. The agent then asks the user for the PDB instead of finding out by trial. |
| 8 | The same source file exists in several git worktrees, and a breakpoint only binds for the worktree the PDB was built from. Switching was done with an env var. | The unbound reason names the PDB's own path. Optional suffix binding (phase 2). |
| 9 | The same launch block was repeated every run: program, cwd, args, target DLLs, symbol paths, host, port and flags. | Launch profiles (below). |
| 10 | The user and the agent took turns on the same on-device agent, VS first, then the script. | `agent busy` diagnosis; terminate on server exit (§7.3 safety rules). |
| 11 | Hit times and threads mattered: the last-frame data was lost to a parse thread killed at process exit. | `t_ms`, `thread_id` and `callers` in summaries and rows (§7.3). |

#### Launch profiles
`.valkyrie/profiles.json` lives in the repo that is being debugged, not in this repo, so each project keeps its own. Example:
```json
{"simpletri12-android": {
   "program": "f:\\test\\SimpleTri12.exe", "cwd": "f:\\test\\", "args": ["-f=1"],
   "host": "127.0.0.1", "port": 47110, "auto_start_agent": false, "follow_children": true,
   "target_dlls": "d3d12.dll,dxgi.dll,asynclogger.dll",
   "symbol_paths": ["${worktree}\\direct3d\\dx_layers\\d3d12\\ARM64EC\\Debug-Android.Developer"]}}
```
- `${worktree}` is the MCP client's working directory, or an explicit `worktree` argument. One profile then serves every git worktree.
- `debug_launch(profile="simpletri12-android", args=["-f=3"])` overrides single fields.
- A server option `--profiles <path>` adds a user-level file.

#### What the agent supplies per investigation
To be written into the CLAUDE.md "Agentic debugging (MCP)" paragraph and the tool descriptions, so that any agent follows it:
1. **Build, deploy, verify.**
   - Deploy the exact build whose PDBs are in `symbol_paths`.
   - After `debug_launch`, call `list_modules(name_filter=<target dlls>)`.
   - Don't trust a run whose target module isn't `matched`.
2. **Anchor breakpoints on text, not line numbers.** Re-anchor after every code edit.
3. **Pick the tool by question.**
   - "Is X reached, how often, with what values?" → `run_and_collect`.
   - "Why does control go there?" → launch with a breakpoint, then `step_*`, `get_locals` and `evaluate`.
   - Reach for `pause` last; on FEX it is unsafe.
4. **Bound every run:**
   - a frame/loop count in the target's args, e.g. `-f=N`;
   - a `timeout_s`;
   - `max_hits` on every probe in hot code.
5. **Clean up.** End with `debug_stop("terminate")` and leave the on-device agent running for the user.

#### Host (Claude Code) setup
- **Register the server at user scope,** not in this repo's `.mcp.json`. The agent works in the target's repo (d3druntime), so a project-scoped registration here isn't visible to it:
  ```
  claude mcp add --scope user valkyrie -- python C:\Work2\Debugger\ValkyrieDbg\tools\valkyrie_mcp.py
  ```
  Keep `.mcp.json` here for working on ValkyrieDbg itself.
- **Permissions.** Allow-list the read-only tools so a session isn't a prompt per step:
  - `get_stack`, `get_locals`, `get_registers`, `evaluate`, `read_memory`;
  - `list_threads`, `list_modules`, `list_processes`;
  - `get_output`, `session_status`, `wait_for_stop`.
  
  Leave `debug_launch`, `debug_attach`, `pause` and `debug_stop` to the user's permission mode. `run_and_collect` and the step tools resume the target but only inside a session the user already approved; they can go either way.
- **Timeouts and output size:** see §7.6 item 8.

#### Packaging as a Claude Code plugin (replaces the manual setup above once it works)
The manual `claude mcp add` works only on the machine where it was typed. The agent also still has to be told the workflow (§7.7 "What the agent supplies") through each target repo's CLAUDE.md. A plugin ships both, versioned with the debugger, as one install, the same way the existing `dxlayers-build` / `dxlayers-debug` plugins do.

**Why this split** (token cost per mechanism):
- MCP server: the session stays alive and results are compact. Only the tool names sit in context until the tools are used.
- Skill: only its one-line description sits in context until it is invoked.
- Bash + script: no standing cost, but no session survives between calls.

  In the field session, the script relaunched the target for every experiment and returned raw DAP output.

**Proposed layout** (`plugin/` in this repo, or a separate marketplace repo):
```
valkyrie-debug/
  .claude-plugin/plugin.json      name, version (track the VSIX version), description
  .mcp.json                       "valkyrie": python ${CLAUDE_PLUGIN_ROOT}/scripts/run_mcp.py (finds the checkout:
                                  VALKYRIEDBG_ROOT, the plugin's own location, or the cwd and its parents)
  skills/valkyrie-debug/SKILL.md  the §7.7 workflow: list_modules/matched check, text-anchored BpSpecs,
                                  run_and_collect vs. step, bounded runs, evaluator limits, debug_stop
  skills/valkyrie-debug/setup.md  first-run: adapter path, adb serial, `adb forward tcp:47110`, profiles file
  skills/valkyrie-triage/SKILL.md the fixing agent's workflow for §7.8 issue bundles (run in this repo)
  hooks/hooks.json                PreToolUse on debug_launch/debug_attach (hooks/check_agent.py): with
                                  auto_start_agent=false on a local port, warn (additionalContext) if nothing
                                  listens there, suggesting `adb forward` when no forward exists
```
- **Adapter path.** The MCP server needs `dbg_adapter.exe`. Either:
  - the plugin bundles a built copy, giving one version for adapter and server; or
  - a `setup` skill writes a machine-local config, as `dxlayers-build:setup` does.

  Bundling is simpler for users. A local config suits working on the adapter itself.
- **Tool descriptions plus the skill replace the CLAUDE.md paragraph.** Target repos then need no ValkyrieDbg-specific text.

**To corroborate before relying on it:**
- the exact plugin manifest and `.mcp.json` schema;
- that `${CLAUDE_PLUGIN_ROOT}` is expanded in a plugin's MCP server command on Windows;
- whether a plugin can ship the permissions allowlist above. If it can't, the allowlist remains a one-time `settings.json` step, which the setup skill can do.

#### Priorities
- **P0** (makes the field session a handful of tool calls):
  - the live session and core tools (§7.3);
  - `run_and_collect`;
  - `BpSpec.text`;
  - unbound-breakpoint reasons;
  - the exit summary;
  - debugger-fault reporting (§7.8; DAP replay is P1).
- **P1:**
  - `list_modules` with PDB match state, plus the adapter symbol-state change;
  - adapter `readMemory` and `read_memory`;
  - unary `*` / `&` and pointer casts in the evaluator;
  - launch profiles.
- **P2:**
  - worktree suffix binding;
  - `agent busy` diagnosis;
  - `run_to_line`;
  - plugin packaging. Do it once the P0 tool surface is stable, so the skill text doesn't churn.

### 7.8 Reporting debugger faults back to ValkyrieDbg (proposed, P0)
ValkyrieDbg is new. An agent using it to debug *another* project (d3druntime) will hit ValkyrieDbg bugs, and it is badly placed to notice them:
- It trusts whatever the debugger shows, the same way a person trusts VS.
- When something fails, it works around it and moves on. In the field session (§7.7), the evaluator failure became a guess, and a breakpoint that never bound cost several runs before the cause was found.

Workarounds like these leave no record, so the debugger never gets fixed. The MCP server must therefore:
1. tell the user which debug scenario didn't work, at the time it happens;
2. leave a self-contained report that a *different* agent, working in this repo, can reproduce and fix without the original session.

The agent doing the debugging only reports. It doesn't try to fix ValkyrieDbg in the middle of someone else's investigation.

#### Classification
Every failure is put into one class. Only the first two produce a fix report.

| Class | Meaning | Examples | Goes to |
|---|---|---|---|
| `debugger_bug` | ValkyrieDbg did the wrong thing | Adapter crash or hang; a step that never completes; a stop on a line other than the breakpoint's; a value that contradicts the target's own log; a breakpoint that is verified but has the wrong address | An issue report |
| `limitation` | The feature is missing, not broken | No unary `*`; no `readMemory`; no data breakpoints | An issue report, marked `limitation`, used as feature requests |
| `environment` | The setup is wrong; the user fixes it | Agent not reachable; `adb forward` missing; agent busy; PDB mismatch from a stale deploy; module not loaded | Told to the user with the fix hint. No report |
| `target` | The debuggee itself misbehaved | Access violation in target code; target exits early | Part of the investigation (exit summary). No report |

The split between `debugger_bug` and `environment` decides who fixes what. When unsure, file `debugger_bug` with `confidence: "suspected"`. A wrong report costs a triage step, but a missing one means the bug stays.

#### Detection
- **Automatic** (the server files these without being asked; the report has `auto: true`):
  - the adapter process exits, or its stdout closes, while a session is live;
  - a DAP request gets no response within its timeout (a hang, unlike a `running` target);
  - a DAP error response to a request the server built (not a user typo like a bad expression);
  - `agent connection lost` while the session is live (B47's `terminated` without `exited`);
  - flight-recorder `err` records, and `warn` records from the `step` / `bp` / `pdb` components, in the session's `session_*.jsonl`; also the agent's `soft_step_arm_failed` and `soft_step_undecodable` diags;
  - cheap invariant checks done after each stop:
    - a breakpoint stop whose `frame.line` isn't one of the bound lines of the breakpoints that are set;
    - a `step_over` that ends in a different function without the original frame returning;
    - frame 0 `ip` outside every loaded module;
    - `evaluate(name)` failing for a name that `get_locals` lists in the same frame.
- **Reported by the agent:** `report_debugger_issue`, for anything semantic the server can't check:
  - a value that contradicts a log line or the code;
  - a skipped line;
  - a missing frame;
  - a wrong variable type;
  - a tool that returned success but plainly did nothing.

  The tool descriptions and the plugin skill tell the agent to report *before* working around the problem. They also tell it to re-run the scenario once if that's cheap, and to record `reproduced: n/m`.

#### What every tool result carries
- When a report is filed (by either route), the result of the tool call that caused it gains a field:

  ```json
  "debugger_issue": {"id": "VDI-20261221-003", "class": "debugger_bug", "confidence": "suspected", "summary": "step_over did not return after 30 s on ARM64EC frame MyD3D12Device::Initialize", "report": "%LocalAppData%\\ValkyrieDbg\\issues\\VDI-20261221-003\\"}
  ```

- The agent must tell the user in its next message, in one line, for example: *"ValkyrieDbg issue VDI-20261221-003 recorded: step_over hung on an ARM64EC frame; I continued with breakpoints instead."*
- The user then knows two things: that part of the conclusion rests on a workaround, and that there is something to hand to the debugger's maintainers.
- `session_status` lists the session's issues, and `debug_stop` repeats them in its summary, so none is lost when a turn ends early.

#### The report bundle
The bundle is written to `%LocalAppData%\ValkyrieDbg\issues\<id>\`, next to the flight-recorder logs. It is written at the time of the failure, because the recorder keeps only the last 10 sessions (`PruneOldSessions`).

| File | Content |
|---|---|
| `issue.md` | Written for the fixing agent, with these sections: summary; expected vs. observed; class and confidence; `reproduced: n/m`; **scenario**; **steps** (the tool calls, in order); **versions**; **suspect code**. |
| `tool_calls.jsonl` | Every MCP tool call and result in the session, with sequence numbers and `t_ms`. The server keeps this log anyway. |
| `dap.jsonl` | Every DAP request, response and event the server exchanged with the adapter: a tap on `DapClient` send/receive, a ring of the last 5,000 messages. |
| `flight/session_*.jsonl` | A copy of this adapter's flight-recorder session, found by the adapter pid in the file name. If the adapter is alive, the server first asks it to flush: close stdin rather than `terminate()`, since a terminated adapter loses its unflushed tail (CLAUDE.md triage note). |
| `launch.json`, `breakpoints.json`, `modules.json` | The resolved launch arguments (with the profile expanded), the breakpoint map with bound lines, and a `list_modules` snapshot. |
| `stop.json` | At the failure, if stopped: StopSummary, `get_stack`, top-frame locals and registers. |
| `android/` (optional) | Only with `--android-triage` and with `adb` on the PATH: `adb shell` `/proc/<pid>/task/*/{wchan,syscall}` for the agent and target, the standard way to diagnose a phone hang (CLAUDE.md). |

The `issue.md` sections in more detail:
- **Scenario:** host (local, WSL2 Wine or Winlator); target arch; frame kind (x64, ARM64EC or native ARM64); FEX or not; `followChildren`; target exe and DLLs.
- **Versions:** adapter, agent (from `agent_info`), protocol, and the git commit for a dev build.
- **Suspect code:** taken from a symptom → file table kept in the server, for example:
  - step → `StartLineStep` / `ArmSingleStep`;
  - evaluate → `EvaluateExpression`;
  - binding → `FindPdbCandidates`;
  - stack → `UnwindOneFrame`.

The bundle stays on the machine. It contains target paths, source excerpts and memory values from the user's project. Nothing is uploaded; the user decides what to share. `tools/analyze_log.py` accepts the bundle directory, just as it accepts an Export Diagnostics zip.

#### Tools (added to the §7.3 table)
| Tool | Args | Does / returns |
|---|---|---|
| `report_debugger_issue` | `summary, expected, observed, class="debugger_bug", confidence="suspected", reproduced=None, related_calls=[seq]` | Writes the bundle and fills in everything the agent didn't give: scenario, versions, logs and snapshot. Returns `{id, path}`. It never fails the session. |
| `list_debugger_issues` | `status=None, since=None` | Lists `{id, class, summary, status, created}` from the issues directory. Used by the fixing agent, and by the user asking "what broke?". |

#### Handing a report to the fixing agent
- **Status.** Each bundle has a `status` file: `open`, `triaged`, `fixed <commit> B<n>`, `wontfix <reason>`, or `dup <id>`. The fixing agent updates it; the reporting agent never does.
- **The fixing agent's workflow** goes in a second plugin skill, `valkyrie-triage`, run in this repo. It is also summarized in CLAUDE.md:
  1. Read `issue.md`, then `python tools\analyze_log.py <bundle>\flight`.
  2. Re-classify. An `environment` problem that was filed as a bug is closed with a better message in the server's classifier. That is a fix too.
  3. Reproduce on this repo's own targets first (`test_host` / `fake_d3d12` modes, adding a mode if needed). Fall back to the reported scenario (e.g. SimpleTri12 on the phone) only when the bug depends on it.
  4. Write the regression first:
     - adapter or decoder logic → `tests/unit_tests.cpp`;
     - end-to-end behaviour → a `tools/tests_extended.py` case;
     - phone-only behaviour → the wine tier.
  5. Fix it, give it the next **B number**, and record it in the existing style: a §4 invariant item, plus a § section for anything non-trivial (as with §9 B47). Bump the version and set `status: fixed <commit> B<n>`.
- **DAP replay (P1):** `tools/replay_dap.py <bundle>\dap.jsonl --adapter <path>`.
  - It re-sends the recorded requests to a fresh adapter in order.
  - Before each request it waits for the event that preceded it in the recording.
  - It works against the same target, so the fixing agent can reproduce the failure without the reporting agent's reasoning.
  - Timing-dependent bugs may not replay. The report says when replay was tried and failed.

#### The field session, re-read with this design
- The `*job.syncObj->m_pMirror` failure would have been filed as a `limitation` (VDI-…-001). It is in §7.3 now only because a person collected the field notes.
- The breakpoint stuck at "Pending target DLL load" would have been classified as `environment` (stale DLL, `pdb mismatch`). It would have been told to the user straight away, with no report and no lost runs.

#### Files, verification, priority
- **Files:**
  - `tools/valkyrie_mcp.py` (classifier, invariant checks, bundle writer, DAP tap, two tools);
  - `tools/replay_dap.py` (P1);
  - `tools/analyze_log.py` (accept a bundle dir);
  - `CLAUDE.md` (triage workflow);
  - the plugin's `skills/valkyrie-triage/SKILL.md`.
- **Verification** (new §7.5 cases):
  - kill `dbg_adapter.exe` during a stop → the next tool result carries `debugger_issue` with `auto: true`, and the bundle has the flight log, `dap.jsonl` and `stop.json`;
  - kill the local agent → an auto report whose class matches B47;
  - `report_debugger_issue` with minimal args → a complete `issue.md`;
  - `adb forward --remove` before launch → `environment`, and no bundle;
  - replay a recorded local session → the same stop sequence.
- **Priority:** P0, together with the live session. The server's first users are also its first testers, and without this their findings are lost.

---

## 8. Next: ValkyrieProf — VTune-style profiler for ARM64EC — Phase 1 & Phase 2 (Android simpleperf PMU) done

Status: **Protocol v5 frozen (`kProtocolVersion = 5`), Phase 1 (Monitor Mode + `ProfilerSessionT` + `ValkProf record` + Native VS VSIX UI), AND Phase 2 (Android `simpleperf` PMU + Off-CPU + ELF64 `.symtab`/`.dynsym` + `/proc/kallsyms` + big.LITTLE cluster split) implemented and verified** (`valk_symbols` static library; `agent/profiler_session.{hpp,inl}`; `profiler/perf_data_reader.hpp` `PERFILE2` reader with ARMv8 grouped PMU counter deltas; `profiler/elf_symbols.hpp` ELF64 + kallsyms; `profiler/perf_import.hpp`; `profiler/adb_runner.hpp` with `%LocalAppData%\ValkyrieDbg\prof-cache`; `profiler/android_simpleperf.hpp` hybrid `ValkProf record --android` + offline `ValkProf import-perf`; `libarm64ecfex` classified as `EmulatorRuntime`; native WPF `ProfilerToolWindow` + `ProfileTargetDialog` Android PMU toggle; unit tests 56–58 & E2E cases 196–198 in `--tier prof`). Next remaining platform phase: Windows / WoA ETW PMC collector (Phase 3) and phone `wine-ec` validation of `--android`.

### 8.1 Context
There is no VTune-class profiler for ARM64EC code:
- VTune is x86-only.
- WPA/ETW works on Windows-on-ARM (WoA), but knows nothing about the EC/x64 split.
- On Android (Winlator: Wine ARM64EC + FEX), nothing understands PE images, PDBs or the CHPE code map.

ValkyrieDbg already has most of the hard pieces: DIA symbolization keyed by `(pid, base)`, a verified ARM64 unwinder, the CHPE code map per module, an agent that runs inside Windows or Wine, root `adb` on the phone, and a VSIX.

Goal: profile an ARM64EC (or x64) DLL, such as the Adreno `d3d12.dll` layer, on **Android Winlator and WoA from day one**. v1 delivers:
1. **Hotspots** (function, source line, instruction) and top-down / bottom-up call trees.
2. **Hardware-counter metrics:** IPC, cache/TLB MPKI, branch MPKI, frontend/backend stall share.
3. **An EC/emulation breakdown:** native ARM64EC vs FEX/xtajit-emulated x64 vs thunks vs Wine PE vs Wine unix vs GPU driver vs kernel. No existing tool offers this.
4. **Thread timelines with wait analysis.**

Results go directly to a native `.valkprof.json` (`valkprof-v1`) file rendered inside Visual Studio's **ValkyrieProf** WPF tool window (interactive Flame Graph, Hotspots/PMU, Call Edges/Waits, Thread Timeline) and **Editor Source-Line Heat Margin** — no browser or external viewer required.

### 8.2 Facts the design relies on (verified in the code)
- **Symbols** (`adapter/dia_symbols.hpp`, `SymbolManager`):
  - `OnModuleLoad(ModuleInfo, ReadMemFn)` loads the PDB and caches `.pdata` (x64 and ARM64 `ExtraRFETable`).
  - `ResolveAddress(pid, va)` returns a `SourceLocation`.
  - `UnwindStack(pid, regs, readMem, maxFrames)` picks the x64 or ARM64 unwinder per address.
  - Everything reads target memory through `ReadMemFn`, so it can run offline against captured bytes.
- **Code map:** `ModuleInfo::codeRanges` (`protocol/wire_protocol.hpp`, `protocol/pe_hybrid.hpp`; kind 0 = ARM64, 1 = ARM64EC, 2 = x64). The agent builds it with `InspectRemotePeModule(hProcess, base, hFileFallback, out)` (`agent/pe_inspector.hpp`), which needs only a process handle, not debug events.
- **Agent primitives:** the agent backend already has `SuspendThread`, `GetThreadContext` and `ReadMemory` (`agent/win32_process_backend.hpp`).
- **Wire protocol** (`protocol/wire_protocol.hpp`):
  - `kProtocolVersion = 4`.
  - Requests 1–17 (the last is `ListProcesses = 17`); events 100–107 (the last is `EvtDiagLog = 107`).
  - Single-`send()` framing (a CLAUDE.md invariant).
- **Build:** `adapter/CMakeLists.txt` builds `dia_symbols.cpp` and `tcp_client.cpp` straight into `dbg_adapter`. There is no reusable symbols library yet.
- **ARM64 frame chain:** the Windows ARM64 ABI requires a valid x29/lr frame chain (ETW fast stackwalk relies on it). ARM64EC PE code can therefore be walked by frame pointer.
- **Known phone constraints** (CLAUDE.md):
  - `adb shell` is root.
  - FEX single-step traps per translated block.
  - `SuspendThread` on a sibling that is mid-dispatch of its own int3 has blocked the agent before (case 64).
  - `DebugBreakProcess` against a thread spinning in emulated code kills the target.
  - `ntdll` frames are native ARM64.

### 8.3 Design

```
                         ┌──────────── device (phone or WoA box) ─────────────┐
ValkProf.exe (x64 host) │ ValkAgent.exe (v5)         PMU source               │
 ├ capture orchestrator ─┼─ TCP 47110: module/thread  ├ Android: simpleperf    │
 │                       │   maps, timer sampler,     │   (adb shell, root)    │
 │                       │   ETW collector (WoA)      └ WoA: ETW kernel session│
 │                       └─────────────────────────────────────────────────────┘
 ├ importers: agent sample stream, perf.data (pulled over adb)
 ├ symbolize: SymbolManager (PE/PDB + ARM64/x64 unwind), ELF symtab, kallsyms
 ├ classify (EC buckets) → aggregate → .valkprof bundle
 └ exporters: Firefox Profiler JSON, summary JSON/text ──► VSIX tool window + source heat margin
```

#### Hybrid sampling (the key decision)
Each platform has two sample sources:
- **PMU source** (high rate, hardware counters; sees native, Wine-unix, driver and kernel code):
  - Android: `simpleperf record`, run as root over adb. Code inside Wine can't open the PMU, but the Linux side can.
  - WoA: an ETW kernel session (SampledProfile + PMC profile sources + kernel stackwalk + CSwitch/ReadyThread), run by the native ARM64EC agent. Needs admin.
- **Agent timer sampler** (about 1 kHz, round-robin over threads): `SuspendThread` → `GetThreadContext` → copy a raw stack snapshot (a few KB from SP) → `ResumeThread`. The host unwinds the snapshot with `SymbolManager::UnwindStack`, which picks the x64 or ARM64 unwinder per address. The agent does **not** walk frame pointers: MSVC x64 code keeps no RBP chain, so only `.pdata` unwinding is reliable there.
  - It is the only way to get **guest x64 RIPs for emulated code**. PMU samples there land in anonymous FEX/xtajit JIT memory, which has no guest PC.
  - It is also the only source on Windows x64 and WSL Wine, which makes it the CI test bed.

#### Monitor mode (default)
- The agent opens the target **without `DEBUG_PROCESS`**, either by attaching to a PID or by launching it normally.
- It enumerates modules with `EnumProcessModulesEx` + `InspectRemotePeModule`.
- It snapshots modules periodically and timestamps them, so DLL loads and unloads during the run are still covered.
- No debugger overhead (debug events, OutputDebugString round trips) skews the profile. Profiling from inside a debug session is Phase 5.

#### Unwinding
- **Default: on-device frame-pointer walk.** `simpleperf --call-graph fp` on Android, and the ETW kernel stackwalk on WoA.
- **Optional accurate mode: `--call-graph dwarf`.**
  - It captures stack bytes and registers. They are unwound offline with `SymbolManager::UnwindStack`, using a `ReadMemFn` backed by the stack snapshot plus the PE image bytes stored in the bundle.
  - This recovers the caller of a leaf function, which an fp walk drops while lr isn't saved yet.
- FEX JIT frames end the on-device fp walk. The timer sampler covers that gap: its context holds the guest x64 RIP/RSP, and the host unwinds the guest stack with the x64 `.pdata`.

#### EC classification (`profiler/classify.hpp`)
The leaf PC (and each frame, for inclusive numbers) is classified by `CodeRange` kind and module into these buckets:

| Bucket | Rule |
|---|---|
| Native ARM64EC / ARM64 | PE `CodeRange` kind 1 / 0 |
| x64 PE code | kind 2, seen only through the timer sampler's guest RIP |
| FEX JIT | anonymous executable memory outside any module (Android) / xtajit code cache (WoA) |
| Emulator runtime | `libFEXCore*`, `xtajit64.dll` |
| EC thunks | `$ientry_thunk$*`, `$iexit_thunk$*`, `__os_arm64x_*` (note: `#foo` is a native ARM64EC body, not a thunk) |
| Wine PE / Wine unix | Wine's PE DLLs / Wine's unix `.so` files |
| GPU driver | `vulkan.*`, `libGLES*`, kgsl ioctls |
| Kernel | kernel addresses (`/proc/kallsyms`, ETW kernel frames) |

- The buckets become Firefox Profiler *categories* (colours) and the breakdown table.
- EC transitions are estimated from thunk samples; exact counts are Phase 5.

#### Hardware metrics
- **Android:** grouped simpleperf events:
  - `cpu-cycles` and `instructions`
  - raw ARMv8 events: `L1D_CACHE_REFILL 0x03`, `L2D_CACHE_REFILL 0x17`, `BR_MIS_PRED 0x10`, `STALL_FRONTEND 0x23`, `STALL_BACKEND 0x24`, L1I/L1D TLB refills
  - Derived per function: IPC, MPKI, frontend/backend stall share.
  - Split **per core cluster** (big.LITTLE) by the sample's `cpu` field. A function's IPC on a little core says nothing about a big core.
- **WoA:** the same metrics, from whatever PMC sources `TraceQueryInformation(TraceProfileSourceListInfo)` reports, attached per sample (`TracePmcCounterListInfo`).

#### Wait analysis
- **Android:** `simpleperf --trace-offcpu` plus `sched:sched_switch` / `sched_wakeup`. A wait is classified by its leaf frame:
  - futex = Wine sync
  - wineserver pipe/socket read = server IPC
  - kgsl ioctl = GPU wait
- **WoA:** CSwitch + ReadyThread with stacks and wait reason.
- Both feed per-thread running/waiting tracks in the timeline.

#### Linux↔Windows ids (Android)
- **pid:** the `/proc/*` process that maps the target EXE at the base the agent reports.
- **tid:**
  - Primary: read Wine's `ntdll_thread_data.unix_tid` from the TEB, using a table of offsets per Wine version, and check it against `/proc/<pid>/task`.
  - Fallback: match the sampled SP to TEB stack ranges (requires dwarf mode).
  - Last resort: Linux tids labelled with their `comm` names.

#### Wine unix calls
- Wine switches to a separate stack for unix calls.
- v1: unix-side stacks end in a synthetic `[Wine unix call]` frame and are attributed to the owning Windows thread.
- Stitching them to the PE frames through Wine's saved `syscall_frame` is Phase 5.

#### Protocol v5
- Adapter and agent bump together; the B30 refusal applies.
- **New requests:**
  - `ProfModules = 18`: pid → `ModuleInfo[]`, including `codeRanges`, without a debug attach.
  - `ProfThreads = 19`: tid, TEB stack base/limit, thread name, unix tid when available.
  - `ProfStart = 20`: `ProfConfig` (pid, rate, stack depth, the sources to enable).
  - `ProfStop = 21`.
- **New events:**
  - `EvtProfSamples = 108`: batched `ProfSample` records, one `send()` per frame.
  - `EvtProfStatus = 109`: started/stopped, dropped samples, errors such as "ETW needs elevation".
- After deploying, the phone bootstrap agent must be restarted (CLAUDE.md).

#### Output
- **`.valkprof.json` (`valkprof-v1`):** self-contained native JSON format (`profiler/export_valkprof.hpp`) with metadata, EC breakdown (hex colors), global & per-hotspot cluster PMU metrics, hotspots, caller/callee edges, off-CPU wait reasons, per-file `lineHeat`, pre-built top-down `flameGraph` trie, and coalesced per-thread timeline `spans`. Loaded directly by Visual Studio's native WPF `ProfilerToolWindow` and MEF `ProfileHeatMargin` (Firefox Profiler export removed by user decision — zero browser/web dependency).
- **Summary JSON + text (`profiler/export_summary.hpp`):** compact top-N self/total, per-line heat, EC breakdown, call edges, top waits, and global PMU for CLI & future MCP `profile` tools (§7).
- **Privacy:** everything stays 100% local inside Visual Studio and the CLI.

### 8.4 Phases
**Phase 0: spikes.** Go/no-go per platform; record the findings here before writing Phase 2/3 code. See §8.7.

**Phase 1: core plus timer sampler.** Works on Windows x64, WSL Wine and the phone.
- Protocol v5 as above.
- `ProfilerSessionT<Traits>`: OS-free, like `debug_session.inl`, with its own sampler thread.
- New `ProcessBackendConcept` members: `OpenForProfiling`, `EnumModules`, `ThreadStackRange`, `ThreadUnixTid`.
- Move `dia_symbols.cpp` and `tcp_client.cpp` into a static library `valk_symbols` that both `dbg_adapter` and `ValkProf` link.
- `ValkProf.exe record|report|export`, with the summary and Firefox exporters.

**Phase 2: Android PMU backend.**
- Run simpleperf over adb and pull `perf.data`, the mapped `.so` files (cached in `%LocalAppData%\ValkyrieDbg\prof-cache`) and `/proc/kallsyms`.
- Our own perf.data reader (`MMAP2` / `COMM` / `SAMPLE` with ip, tid, time, cpu, period, callchain, regs, stack).
- An ELF `.symtab`/`.dynsym` symbolizer (function level).
- Derived metrics with the per-cluster split, and off-CPU analysis.

**Phase 3: WoA ETW backend.**
- `agent/etw_collector.cpp`, compiled into both agents and disabled at runtime under Wine (via `agent_host_info`).
- A real-time `ProcessTrace` consumer filtered by pid, which forwards SampledProfile + PMC + stacks + CSwitch/ReadyThread as `EvtProfSamples`.
- A clear error when the agent isn't elevated.

**Phase 4: VSIX.**
- A Profiler tool window: hotspot grid (self/total, IPC, MPKI, EC bucket), caller/callee pane, EC breakdown bar, wait table, "Open in Firefox Profiler".
- A source heat margin (`IWpfTextViewMarginProvider`, per-line percentages from the summary JSON).
- A "Profile…" command that reuses the Launch Dialog's target, agent and adb fields and resolves `ValkProf.exe` like `dbg_adapter.exe` (`LaunchConfig.ResolveNativePaths`).
- `ValkProf.exe` bundled in the VSIX.

**Phase 5: later.**
- Wine `syscall_frame` stack stitching.
- FEX guest-PC attribution through perf maps, if FEX can emit them.
- Profiling from a breakpoint inside a debug session (a DAP custom request).
- Exact EC transition counts.

### 8.5 Files
- **New:**
  - `profiler/`:
    - `main.cpp`, `profile_model.hpp`, `capture_agent.cpp`, `symbolize.cpp`, `classify.hpp`, `aggregate.hpp`
    - `export_firefox.cpp`, `export_summary.cpp`
    - `adb_runner.cpp`, `android_simpleperf.cpp`, `perf_data_reader.hpp`, `elf_symbols.hpp`
    - `CMakeLists.txt`
  - Agent: `agent/profiler_session.hpp` / `.inl` and `agent/etw_collector.cpp`.
  - VSIX: `vsix/ProfilerToolWindow.xaml(.cs)`, `vsix/ProfileHeatMargin.cs`, `vsix/ValkyrieProfileCommand.cs`.
- **Modified:**
  - `protocol/wire_protocol.hpp` (v5)
  - `agent/agent_traits.hpp`, `agent/win32_process_backend.hpp`, `agent/tcp_server.cpp`
  - `adapter/CMakeLists.txt` (`valk_symbols` library) and `adapter/tcp_client.*` (profiling calls)
  - root `CMakeLists.txt` (`add_subdirectory(profiler)`)
  - `vsix/ValkyrieCommands.vsct` and `vsix/ValkyrieDbg.csproj` (bundle `ValkProf.exe`)
  - `test_harness/` (`--prof` workloads)
  - `tests/unit_tests.cpp`
  - `tools/tests_extended.py` and `tools/run_all_tests.py` (a `prof` tier)
  - `CLAUDE.md`
- **Reused:**
  - `SymbolManager` (`adapter/dia_symbols.cpp`), `adapter/arm64_unwind.hpp`, `protocol/pe_hybrid.hpp`, `InspectRemotePeModule` (`agent/pe_inspector.cpp`), `adapter/json.hpp`
  - `tools/wine_target.py`'s adb and port conventions

### 8.6 Verification
1. **Test workloads** (`test_host --prof <scenario>`, driving exports in `fake_d3d12`, which is ARM64EC in the EC harness). Each runs for a fixed duration and prints its expected ratios.
   - `ProfHotA` vs `ProfHotB`: a known 3:1 CPU split.
   - `ProfPtrChase` (64 MB random pointer chase) vs `ProfSeqScan` with the same instruction count: the MPKI gap.
   - `ProfThunkStorm`: x64 `test_host` → ARM64EC callee in a tight loop, so thunks dominate a bucket.
   - `ProfWaiter`: a thread blocked on an event 90% of the time.
2. **Unit tests** (mock backend through `TestX64AgentTraits`):
   - the perf.data parser on checked-in vectors
   - ELF lookup
   - classifier tables (`CodeRange` kinds, thunk names)
   - aggregation math (self/total, derived metrics)
   - Firefox export schema sanity
   - `ProfilerSessionT` sampling, suspend/resume balance, and batching
3. **Python cases 196+** (193–195 are §7 MCP), in a new `prof` tier:
   - **Windows x64 and WSL Wine** (timer sampler):
     - `ProfHotA`/`ProfHotB` is within ±10% of 3:1.
     - The hot line resolves to the right source line.
     - `ProfWaiter` is ≥80% off-CPU.
   - **Android** (`VALK_WINE_TARGET=android`, every `wine-ec` combination):
     - the same checks through simpleperf
     - `ProfPtrChase` L1D/L2 MPKI ≥ 5× `ProfSeqScan`
     - a non-zero thunk bucket for `ProfThunkStorm`
     - with the x64 harness: a non-zero FEX-JIT bucket, and `ProfHotA` attributed through the guest RIP
   - **WoA** (manual or elevated runner): the ETW path with the same assertions.
4. **Real-world check:** profile `SimpleTri12.exe` with the Adreno ARM64EC `d3d12.dll` on the phone.
   - The flame graph should show d3d12 → winevulkan → Wine unix → Vulkan driver.
   - The EC breakdown and per-cluster IPC should look plausible.
   - The heat margin in VS should line up with `d3d12_proxy.cpp`.
5. **Regression** after the v5 bump and the `valk_symbols` refactor: `unit_tests.exe`, `--tier core` and `--tier wine-ec --jobs 1` all stay green.

### 8.7 Points to corroborate (for the reviewer) — Phase 0 spikes
1. **simpleperf on the phone:** as root, can it open the PMU events listed in §8.3 on this kernel (`simpleperf list`, `perf_event_paranoid`)? Does `--call-graph fp -p <wine pid>` walk frames in ARM64EC PE code?
2. **PE images in `/proc/<pid>/maps`:** are they file-backed or anonymous (MSVC `FileAlignment` 0x200 suggests anonymous)? The pid match and the symbolizer both depend on the answer.
3. **The fp chain across Wine's syscall dispatcher:** does the frame-pointer chain survive it, and what does a sample inside a unix call (e.g. `vkQueueSubmit`) look like?
4. **`unix_tid`:** does `ntdll_thread_data.unix_tid` sit at a stable TEB offset in the Proton 9 ARM64EC build? If not, does SP-range matching work?
5. **The timer sampler under FEX without a debugger:** does `GetThreadContext` on a suspended emulated thread return the guest RIP? Is `SuspendThread` safe there, given the case-64 history?
6. **WoA ETW:** can an elevated native ARM64EC agent run SampledProfile + PMC + stackwalk? Do the stacks pass through ARM64EC code and xtajit64 code? Which PMC sources does Snapdragon expose?
7. **Monitor mode:** is periodic `EnumProcessModulesEx` polling good enough for DLLs that load and unload during a profile, or is a debug attach needed for exact module events?

#### Phase 0 results on the phone (2026-12-21)
Phone: Android 17, kernel 6.18, 8 Qualcomm cores (MIDR implementer 0x51, part 0x001; three variant groups: cpu0–2, cpu3–5, cpu6–7), Proton 9.0 ARM64EC in Winlator, FEX as `libarm64ecfex.dll`. Workloads: `test_host --prof hot|wait`, run outside the debugger (spawned through the bootstrap agent with `cmd /c start`). x64 = Release `test_host.exe` + x64 `fake_d3d12.dll` (emulated); EC = the same `test_host.exe` + the ARM64EC Debug `fake_d3d12.dll` (`C:\valkyrie\DebugEC`).
1. **simpleperf: yes.** `adb shell` is root, `perf_event_paranoid = -1`, `/system/bin/simpleperf` is present. `simpleperf stat -p <wine pid>` opens all nine §8.3 counters together (`raw-cpu-cycles`, `raw-inst-retired`, `raw-l1d-cache-refill`, `raw-l2d-cache-refill`, `raw-br-mis-pred`, `raw-stall-frontend`, `raw-stall-backend`, `raw-l1i-tlb-refill`, `raw-l1d-tlb-refill`); 758 raw events, plus `arm_spe_0` and `cs_etm`. `--call-graph fp -p <pid>` at 1 kHz: 0 samples lost.
   - **Native ARM64EC code: the fp chain walks** from the hot loop through ARM64EC and x64 (emulated) frames to `kernel32` (`ProfHotA` → `FakeD3D12ProfRun` → … → `test_host` `main` → `kernel32`), because ARM64EC keeps RBP in x29 and an x64 `push rbp; mov rbp, rsp` frame has the AArch64 frame-record layout.
   - **Emulated x64 code: no chain** (leaf only). FEX keeps no x29 chain the kernel can walk, and samples land on FEX code, not the guest RIP, so emulated code needs the guest context (spike 5's sampler) rather than simpleperf's fp walk.
   - `simpleperf report-sample` hides frames it can't symbolize (PE images are anonymous, below); read the raw chains with `simpleperf dump`. Reported return addresses are `lr − 2` (checked against `BL`/`BLR` in `ntdll.so`), i.e. inside the call instruction: fine for line lookup, add 2 for the real return address.
   - **Side finding, emulated x64 performance:** in the x64 `hot` run ~87% of cycles sit on two `msr fpcr` instructions (`libarm64ecfex.dll`+0xf5504, which clears FPCR.AH/NEP, and an anonymous 16 KB `rwx` page that sets them with `orr #0x6`), and only ~5% in FEX's JIT code cache (a 16 MB anonymous `rwx` region). FEX switches the FPCR float mode on every JIT entry/exit, and the loop appears to leave the JIT per block instead of staying in linked blocks (compare "FEX single-step traps per translated block"). IPC 0.92. To confirm with FEX settings (block linking / multiblock) before blaming the workload; the profiler should bucket these as Emulator Runtime.
2. **PE images in `/proc/<pid>/maps`: anonymous** for MSVC images (`test_host.exe` at 0x140000000, `fake_d3d12.dll`: device `00:00`, inode 0, one mapping per section). Wine's own PE DLLs (`ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, `libarm64ecfex.dll`) are file-backed (page-aligned sections). So the symbolizer must use the agent's module list keyed by `(pid, base)`, not maps names. The Wine process is found by `/proc/<pid>/cmdline`, which holds the Windows path (`C:\valkyrie\DebugEC\test_host.exe --prof wait …`). Winlator names the main thread `MainRenderThrea…` (`comm`).
3. **fp chain across Wine's syscall dispatcher: doesn't survive.** An off-CPU sample (`--trace-offcpu`, `wait` workload) walks kernel → `libc.so` → three `ntdll.so` frames and stops; nothing on the PE side (`ntdll.dll`, `kernel32`, `fake_d3d12`). The dispatcher switches stacks. The PE half has to be recovered from the context Wine saves at syscall entry (the thread's syscall frame) and stitched, either agent-side or from a stack/register snapshot.
   Probe for 4 and 5: `test_host --prof probe [--prof-ms N] [--prof-out <dir>]` starts three named worker threads (`probe_x64spin`: x64 spin loop in `test_host`; `probe_dllhot`: the `hot` loop in `fake_d3d12`, native with the ARM64EC DLL; `probe_wait`: blocked in `WaitForSingleObject`), writes `probe_teb_<pid>.txt` (each thread's Windows tid, TEB, stack range and a TEB dump) and runs `FakeD3D12ProbeSample` (in `fake_d3d12.dll`, so native ARM64EC with the `DebugEC` DLL and emulated with the x64 one), which writes `probe_sample_<pid>.txt`. `--prof probe-remote --prof-pid <winpid>` samples every thread of another process the same way (agent-like, not yet run on the phone). Wine forwards `SetThreadDescription` / the 0x406D1388 thread-name exception to `/proc/<pid>/task/<tid>/comm`, which gave the ground-truth Linux tid of each worker.
4. **`unix_tid` TEB offset: there is none.** No offset in the first 8–12 KB of the TEB holds the thread's Linux tid (checked against `comm`, two runs, 4 threads each; the Windows tid is at 0x48 as expected). Wine's `ntdll_thread_data` (`GdiTebBatch`, 0x2f0–0x3c8 here) holds the syscall frame pointer (0x2f0), the syscall table (0x2f8), the base of a per-thread 2 MB Wine "kernel stack" (0x370: 0x100000000 + 2 MB × n), the wineserver fds (0x388/0x390) and a thread-name allocation (0x3c0), but no tid and no `pthread_t`. **SP-range matching works** where an SP is known: `/proc/<tid>/syscall` of a blocked thread gives its Linux SP (the `probe_wait` thread: `ppoll`, SP 0x1006ff1f0, inside its kernel stack at TEB+0x370), and a PE-side SP falls in `[StackLimit, StackBase)`. A *running* thread's SP isn't exposed by `/proc` (`kstkesp` is masked), and this phone's simpleperf records fp chains even when `--call-graph dwarf` is asked for (`sample_regs_user 0x0`, also with `--post-unwind=no`), so matching simpleperf samples of running threads needs our own `perf_event_open` with `PERF_SAMPLE_REGS_USER`, or names (`comm`).
5. **Timer sampler under FEX without a debugger: works and is safe.** 1 kHz round-robin over the three workers for 10 s, x64 sampler (all emulated) and ARM64EC sampler (native): 20,000 samples, 0 `SuspendThread`/`GetThreadContext`/`ResumeThread` failures, no hang, 1000 Hz achieved.
   - **Emulated x64: the context holds the guest RIP, at block granularity.** The x64 spin thread returned the same RIP (`test_host`+0xc1b0, inside the function's `.pdata` range `[0xc150, 0xc1d0)`) in 3,333 of 3,334 samples: FEX syncs the guest state at translated-block boundaries. Function attribution is right (x64 `hot`: the `ProfHotA`/`ProfHotB` blocks got 2,505 : 814 samples, the workload's 3:1); line attribution is per block.
   - **Native ARM64EC:** real PCs spread over the loop (3.6% repeats).
   - **Blocked thread:** `ntdll.dll`+0xad1c0 (the PE-side syscall stub), i.e. the sampler sees the PE side that the simpleperf fp walk loses at the syscall dispatcher (3).
   - **Cost:** Suspend→Resume p50 ≈ 95–125 µs for every thread; p95 ≈ 3.3–4.2 ms (max 5.9 ms) while the thread runs emulated x64, ≈ 150–170 µs for native or blocked threads. Suspending emulated code waits for FEX to reach a safe point, so a 1 kHz per-thread rate over many emulated threads won't hold; budget the sampler by the measured cost, and it stalls the sampled thread for that long.
6. **WoA ETW:** needs a WoA device. 7. **Monitor mode:** a Windows-side check.

#### Phase 1/2 validation on the phone (2026-12-24, ARM64 side)
Fixes found while running the `prof` cases and live `ValkProf record --android` on the phone (and case 196 locally):
- **`B51`, off-CPU under suspend noise** (`agent/profiler_session.inl`, `profiler/symbolize.hpp`): suspending a waiting thread costs it CPU cycles of its own (the suspend APC: a plain event wait ~0, an idle thread-pool worker ~10k cycles, p95 17k, max 38k; a busy thread ~46M per 4 ms). The sampler compared `cycles == prevCycles`, so alertable waits counted as on-CPU (case 196: 48% instead of ≥80%). Now a delta below 200k cycles is off-CPU, and `NtWaitForWorkViaWorkerFactory` is classified as `threadpool_idle`. Regression: the off-CPU checks in the `ProfilerSessionT` unit test (suspend-APC noise on the waiter, no off-CPU on the active thread).
- **`B52`, thread/module discovery starved the sampler:** a Toolhelp thread snapshot is system-wide (~43 ms on the dev PC with 5,647 threads) and ran every 50 ms, so a 1 kHz capture got 60–190 Hz. Each refresh is now timed and its interval is `max(default, 20 × cost)`; case 196 captures at ~965 Hz. Regression: `TestProfiler_SlowThreadDiscoveryDoesNotStarveSamplingB52` (mock `SetEnumThreadsDelayMs`).
- **`B53`, Wine syscall stubs unnamed:** a thread blocked in Wine sits on the `ret` after `blr x16` in an ARM64 syscall stub (`movz x8,#n; mov x9,x30; adrp/ldr x16; blr x16; ret`) that the PE export table doesn't name. In an ARM64EC process `ntdll` is ARM64X and its EC export table points `Nt*` at x64 stubs (`4C 8B D1 B8 imm32`). `LoadPeExports` reads both stub forms of every `Nt*`/`Zw*` export into a syscall number → name map, and `LookupWineArm64SyscallStub` names the native stub from its `movz x8` (case 197 `wait`: 0% → ≥80% off-CPU, e.g. 1,111 of 1,174 samples).
- **`B54`, `--android` lost simpleperf silently:** simpleperf only allows `--trace-offcpu` with `cpu-clock`/`task-clock`, so PMU groups + off-CPU made it exit at once. Now PMU groups record without it (off-CPU comes from the agent's timer samples, which are kept) and `cpu-clock --trace-offcpu` is used without PMU events. After launch, the pid in the pidfile is checked with `kill -0` and the log tail is printed on failure; failed pulls and parses print warnings.
- **`B55`, the merge itself** (`profiler/perf_import.hpp`, `profiler/adb_runner.hpp`, `profiler/android_simpleperf.hpp`):
  - `FindWineLinuxPid` matched its own scanning shell or short-lived helpers (its quoting didn't survive Windows → adb → sh, and the per-process `tr|head` loop took seconds), so simpleperf got "no process with pid N". It is now one `grep -aliE '^[A-Za-z]:.*[\\/]<exe>' /proc/[0-9]*/cmdline` (Wine's argv[0] is the Windows path), with one re-lookup and retry if simpleperf still reports a missing pid.
  - Agent modules carry the Windows pid and perf samples the Linux pid, so no PE module matched: the anonymously mapped `fake_d3d12.dll` code became "FEX JIT" hex addresses. `PerfImportOptions::agentPid` maps `filterPid` to it, and samples are re-keyed to the Windows pid (and tid via `ProfThreadInfo::unixTid` when known).
  - perf times are `CLOCK_MONOTONIC`, agent times are ns since ProfStart (`durationMs` came out as 165M). The launch shell reads `now at` from `/proc/timer_list`, and `timeOffsetNs` puts perf samples on the agent axis (error ≈ half an adb round trip).
  - With `kptr_restrict = 2`, kallsyms reads back zero addresses; it is lowered for the read only and restored in the same shell.
  - Regression: `TestProfiler_PerfImportMapsLinuxPidAndClockB55`.

Results (arm64ec agent unless noted):
- Case 197 passes in all three `wine-ec` combinations (x64/x64, arm64ec/x64, arm64ec/arm64ec).
- Live `--android`, ARM64EC harness, `hot` 3 s: simpleperf attached, 3,621 samples; `ProfHotA`/`ProfHotB` 72% / 23% (agent only: 71 / 26); Native ARM64EC 95%, kernel 3.7% (named: `local_daif_restore`, `__arch_copy_from_user`, …), Wine unix 0.6%; cluster 2 IPC 1.54. `wait`: 2,149 of 2,324 samples off-CPU, reason `event`.
- Live `--android`, x64 harness: `ProfHotA`/`ProfHotB` through the guest RIP (x64 PE 51.5%) plus a FEX JIT bucket (47%).

Resolved follow-ups (B56–B58):
- **`B56`, fold perf threads onto agent threads** (`profiler/perf_import.hpp`): maps Linux thread-group leader (`tid == filterPid`) onto the agent's first unclaimed thread (main thread) and folds named threads via unique case-insensitive 15-char `comm` prefix match (`MainRenderThrea` ↔ `MainRenderThread`). Regression: `TestProfiler_PerfThreadFoldingMainAndCommPrefixB56`.
- **`B57`, PMU backend stall > 100%** (`profiler/perf_data_reader.hpp`, `profiler/perf_import.hpp`, `profiler/android_simpleperf.hpp`): `PerfDataReader` now sorts raw samples chronologically by `timeNs` before computing cumulative `PERF_SAMPLE_READ` deltas (preventing per-CPU ring-buffer out-of-order spikes) and checks `delta(time_running) > 0` so multiplexed-out intervals skip stale reads; default Android PMU group trimmed to 7 events (1 cycle + 6 programmable ARMv8 PMUv3 slots, zero multiplexing; TLB refills still available via `--pmu-events`); per-sample frontend/backend stalls bounded at `<= cycles`. Regression: `TestProfiler_PerfPmuChronoSortMultiplexAndStallBoundB57`.
- **`B58`, x64 double-counting under `--android`** (`profiler/perf_import.hpp`, `profiler/android_simpleperf.hpp`): `ReconcileAndroidHybridSamples` pairs anonymous `FexJit` perf samples with the nearest on-CPU `Timer` guest-x64 sample (same thread, ±50 ms), grafting the guest x64 callstack onto the perf sample with `EcBucket::FexJit` on frame 0 (so guest functions keep self %, source-line heat, AND real hardware PMU metrics while the FEX JIT bucket stays non-zero at 1.0× wall time), appends guest callers under `EmulatorRuntime`, and drops redundant covered `Timer` x64 samples while preserving off-CPU (B54) and startup samples. Regression: `TestProfiler_AndroidHybridReconcileNoDoubleCountB58`.
- **MCP profiler tools** (`tools/valkyrie_mcp.py`, `plugin/valkyrie-debug/`): added `profile_record`, `profile_import_perf`, `profile_inspect`, and `profile_line_heat` (dual stdlib JSON-RPC + FastMCP, source-root-gated excerpts, `PreToolUse` agent check for `profile_record`, E2E Case 199).

Open:
- Live `--android` has no automated case yet (197 covers the timer sampler only; 198 covers offline `import-perf`).

### 8.8 Work split and ordering
Two implementers work in parallel:
- **x64 implementer:** builds the shared core and everything that can be tested on Windows x64 and WSL Wine on the dev PC.
- **ARM64 implementer:** runs the Phase 0 spikes on the phone and WoA, then adds the ARM64EC-specific layers on top of the core.

The x64 side starts first. **The phone isn't available for Phase 0 yet**, so the x64 implementer begins with step 1 below and must not freeze protocol v5 until the spike results are written into §8.7.

#### Ownership

| x64 implementer (dev PC: Windows x64 + WSL) | ARM64 implementer (phone + WoA) |
|---|---|
| Protocol v5. One owner and one version bump; reserve the ARM64 fields listed under the contracts below. | Phase 0 spikes (§8.7); results written back into §8.7. |
| The `valk_symbols` static library refactor (`adapter/CMakeLists.txt`). | ARM64EC classification buckets (CHPE kinds, thunks, FEX JIT, emulator runtime, Wine PE/unix, GPU driver). |
| Agent timer sampler: `ProfilerSessionT`, backend additions, monitor mode. | Validating the timer sampler under Wine ARM64EC/FEX (guest RIP, case-64 `SuspendThread` risk). |
| `ValkProf` core: model, symbolize, aggregate, Firefox + summary exporters, `.valkprof` bundle. | The simpleperf backend: adb runner, perf.data reader, ELF/kallsyms, PMU metrics per cluster, off-CPU. |
| The ETW collector, built and tested on **x64 Windows** (SampledProfile, PMC and CSwitch/ReadyThread all exist there). | Porting and validating the ETW collector on WoA (PMC source list, stacks through EC/xtajit64 code). |
| VSIX tool window, heat margin and the Profile… command. | Linux↔Windows tid mapping (`unix_tid`, SP-range fallback) and Wine unix-call stitching. |
| `--prof` workloads and the `prof` tier on Windows x64 / WSL Wine; unit tests for the core. | `prof` cases in `--tier wine-ec` on the phone, and the SimpleTri12 + Adreno `d3d12.dll` real-world check. |

#### Contracts the x64 side must honour
These keep the ARM64 layers additive, so the core doesn't have to be rewritten:
1. **Stack snapshot, host-side unwinding.** The timer sampler sends the full registers plus raw stack bytes, and the host unwinds with `SymbolManager::UnwindStack` (§8.3). No agent-side frame walking, and no unwinder for x64 only.
2. **`ProfSample` keeps the full `X64Regs`**, including the x87/MM block: on ARM64EC it holds lr and x6–x17 (`X64Arch::Arm64EcGpr`). It also carries the stack bytes, `cpu`, `tid`, an optional `unixTid` and a source tag (timer / ETW / perf). Don't trim it to RIP/RSP.
3. **Protocol v5 reserves the ARM64 fields up front:** a per-sample counter-value array (PMC/PMU), a code-kind byte, and `unixTid` in `ProfThreads`. The phone bootstrap then needs only one restart.
4. **Classification is a plug-in table** (`profiler/classify.hpp`) keyed on module and code range. The x64 side ships the x64 PE, kernel and "unknown" buckets; the ARM64 side adds the rest without touching the aggregator.
5. **Sample sources sit behind one importer interface** (agent stream, ETW, perf.data). The aggregator and exporters must not know which source a sample came from.
6. **No silent x64 assumptions.** Anything that relies on `0xCC`, an RBP chain, `[RSP]` return addresses or x64-only `.pdata` gets marked `// ARM64: see HANDOFF §8` instead.
7. **Existing invariants still hold:** single `send()` per frame, keying by `(pid, baseAddress)`, `/MT` + `/Z7`, DIA without registration, no OS or DIA headers in the `.inl` cores, and test pipes drained (CLAUDE.md).

#### Ordering
1. **Now (x64 side; needs no protocol):**
   - the `valk_symbols` refactor, keeping `dbg_adapter` unchanged in behaviour (`--tier core` stays green);
   - `profile_model.hpp`, aggregate, classification table skeleton and both exporters, driven by synthetic samples in unit tests;
   - the `--prof` workloads in `test_harness/`;
   - a **draft** v5 layout (`ProfConfig`, `ProfSample`, `ProfThreads`) proposed in this section, not yet merged.
2. **When the phone is free (ARM64 side):** the Phase 0 spikes. Results go into §8.7 and may change the v5 draft.
3. **Freeze v5:** both sides agree the layout. Then bump `kProtocolVersion` once, on both sides.
4. **x64 side:** agent timer sampler and monitor mode, ETW on x64 Windows, the `prof` tier on Windows x64 / WSL, then the VSIX.
5. **ARM64 side:** review and harden the core; add ARM64EC classification, the simpleperf backend, the WoA ETW port, tid mapping, and the phone `wine-ec` runs.

Each hand-off point (end of step 1, the v5 freeze, end of step 4) is a commit that the other side verifies before building on it.

#### Step 1 review (x64 hand-off `90c55e6`, verified by the ARM64 side)
Builds in all configs and ARM64EC; `ValkProf report|export --synthetic` runs; unit tests 48–50 pass; `--tier core` shows no regressions from the `valk_symbols` split. The Debug `unit_tests` build needed `/bigobj` (C1128, fixed in `tests/CMakeLists.txt`). `7e3eb84` fixed 9 of the 12 items fully; re-verifying it found the Firefox export still unloadable and items 6, 8 and 11 partial, which the ARM64 side then fixed (list after the items):
1. ~~**Confirmed: profiler.firefox.com cannot load the Firefox export.**~~ Fixed (`profiler/export_firefox.hpp`): emits complete v48 processed profile shape (`meta.markerSchema`, `pages`, `counters`, `profilerOverhead`, per-thread `markers`, `resourceTable`, `nativeSymbols`, `frameTable.implementation`/full columns, `funcTable.relevantForJS`/`columnNumber`, `stackTable.category`/`subcategory`). Still unloadable after `7e3eb84`: the marker schema's field list was written as `fields`, but at v48 the key is `data` (upgrader [55] renames it and calls `markerSchema.data.filter` unguarded). Fixed by the ARM64 side; the reviewer walked upgraders 49–79 against everything else the export writes and found nothing else missing. Acceptance check done (2026-12-21): `ValkProf export --synthetic --firefox out.json` loads in profiler.firefox.com (the file is read locally in the browser).
2. ~~**Confirmed: sample weights are 10⁶× too large.**~~ Fixed: `weightType: "tracing-ms"` now writes milliseconds (`weightNs / 1e6`, i.e. `1.0` for 1 ms).
3. ~~**Confirmed: empty PMU blocks.**~~ Fixed (`profiler/aggregate.hpp`): `pmuByCluster` and `globalPmuByCluster` are only populated when a sample carries counters.
4. ~~Line heat keyed by line number only.~~ Fixed: keyed by `(sourceFile, line)` so inlined headers never merge into caller source files.
5. ~~Call edges counted per occurrence.~~ Fixed: per-sample edge deduplication (`seenEdgesInSample`) ensures edges never exceed 100%.
6. ~~Off-CPU samples drop frames & aren't sorted.~~ Fixed: `ClassifyWaitReason` classifies off-CPU leaf frames (`futex`/`wineserver`/`gpu`), Firefox export sorts samples by `timestampNs` per thread and emits off-CPU intervals as `Wait` markers instead of CPU samples.
7. ~~Counter ids: TLB refills (8, 9) dropped.~~ Fixed: `L1iTlbRefill` / `L1dTlbRefill` accumulated + `L1iTlbMpki()` / `L1dTlbMpki()` exported; documented importer raw-to-`CounterKind` translation requirement.
8. ~~`main.cpp` always uses ARM64EC rule table.~~ Fixed: defaults to `CreateX64Base()`, uses `CreateWithArm64EcRules()` only for `agentBuild == "arm64ec"` or `--arm64ec`.
9. ~~Contract 6 markers & `ResolvedFrame::codeKind`.~~ Fixed: added `// ARM64: see HANDOFF §8` markers, lowered kernel cutoff to `0xFFFF000000000000`, stopped forcing `CodeKind::Arm64` on x64 kernel frames, and added `ClassifierTable::ClassifyFrame` honoring `ResolvedFrame::codeKind`.
10. ~~Summary JSON gaps.~~ Fixed: added stable bucket slug `id`/`bucketId`, exported `callEdges`, `topWaits`, per-thread `waitMsByReason`, `globalPmu`, and deterministic tie-break sorting.
11. ~~ARM64 classifier rule precedence (`winevulkan`, `#foo`).~~ Fixed: Wine PE / Wine Unix rules run before anchored GPU rules (`winevulkan.dll` → `WinePe`, `winevulkan.so` → `WineUnix`, `vulkan.adreno.so` → `GpuDriver`), and `#foo` is no longer classed as an EC thunk (§8.3 table updated).
12. ~~Hardened unit tests.~~ Fixed: unit tests 48–50 now assert exact bucket counts, deduplicated call edges, `main` totals, wait reasons, empty PMU omission, TLB MPKI, `(sourceFile, line)` heat separation, classifier precedence & exact module range boundaries, and every required Firefox v48 table/column + ms weights.

Fixed by the ARM64 side after re-verifying `7e3eb84`:
- Item 1: the marker schema key (`data` at v48, above). Test 50 asserts the key and now checks every cross-table index of the export (`CheckFirefoxIndexRanges`: stack → frame → func → resource → lib, string indices, categories).
- Item 8: the classifier was chosen by agent build, so an x64 agent on an ARM64 phone lost the FEX/Wine/GPU buckets. `SelectClassifier` (`classify.hpp`) chooses by host machine: `ProfileSessionData::nativeMachine` (agent_info `nativeMachine`), then an `arm64ec` agent build, then the host line; `--arm64ec` still forces the ARM64 rules.
- Item 6: wait reasons came from the leaf frame only, and a simpleperf off-CPU leaf is `__schedule`. `ClassifyWaitReason` now looks at the first 12 frames below the scheduler frames (`gpu` for kgsl/`vkQueue*`/`vkWaitFor*`, `wineserver` for `anon_pipe_read`/`server_call`, `futex` for futex/`NtWaitFor*`/sleep), else the first named frame; an importer's `waitReason` still wins.
- Item 11: `.so` matching missed versioned names (`libvulkan.so.1`, `libc.so.6`) and full paths from simpleperf/maps. The rules match on the lower-case file name (`ModuleBaseNameLower`) and `IsUnixSharedObject` accepts `.so` and `.so.N[.N…]`; `libwine*` counts as Wine.
- Libs were keyed by DLL name, so the same DLL in two processes (launcher and child) pointed at one lib. Frames now find their lib by `(pid, va)` (by name only when an importer has no VA), each thread's `resourceTable` lists only its own process's modules, and lib `arch` comes from each image's code map (`arm64ec`, `arm64`, `aarch64` for an ELF on an ARM64 host, else `x86_64`).
- `aggregate.hpp`: the frameless-sample path (`regs.rip`) now has its `// ARM64: see HANDOFF §8` marker (ARM64EC maps the native PC onto Rip).

Unit tests 53 (`TestProfiler_FirefoxLibsKeyedByPidAndBase`) and 54 (`TestProfiler_ClassifierSelectionSoNamesAndWaitReasons`) cover these.

#### Protocol v5 Wire Layout (FROZEN & IMPLEMENTED — `kProtocolVersion = 5`)

All frames use the existing single-`send()` 16-byte `FrameHeader` (`kWireMagic`, `MsgType`, `flags`, `seq`, `payloadSize`), little-endian `ByteWriter`/`ByteReader` encoding:

- **`ProfModules = 18`** (monitor-mode module enumeration without `DEBUG_PROCESS`):
  - Request: `u32 pid`
  - Response: `u32 status` (`0 = ok`), `u32 count`, `count × ModuleInfo` (same `WriteModuleInfo` layout including `codeRanges`)
- **`ProfThreads = 19`:**
  - Request: `u32 pid`
  - Response: `u32 status`, `u32 count`, `count × ProfThreadWire { u32 pid, u32 tid, u32 unixTid, u64 stackBase, u64 stackLimit, string name }`
- **`ProfStart = 20` (`ProfConfigWire`):**
  - Request: `u32 pid` (`0` = launch `exePath` in monitor mode without `DEBUG_PROCESS`; `>0` = attach to existing `pid`), `string exePath`, `string args`, `string cwd`, `u32 sampleRateHz`, `u32 stackBytesPerSample`, `u32 sourceFlags` (`bit0=timer`, `bit1=etw`, `bit2=offcpu`, `bit3=followChildren`, `bit4=killOnStop`), `u32 maxDurationMs`, `u32 counterCount`, `counterCount × u16 counterId`
  - Response: `u32 status`, `u32 targetPid`, `string error`
- **`ProfStop = 21`:**
  - Request: `u32 pid` (`0 = active`), `u8 terminateTarget` (optional, default `0`)
  - Response: `u32 status`, `u64 totalSamples`, `u64 droppedSamples`
- **`ReadMemory = 10`** also falls back to `ProfilerSessionT::ReadMemory` when `DebugSessionT` does not own `pid` (so `ValkProf` reads `.pdata`/`UNWIND_INFO`/PE exports during live monitor-mode capture).
- **`EvtProfSamples = 108` (Agent → Host, batched, one `send()` per batch):**
  - Payload: `u32 sampleCount`, `sampleCount × ProfSampleWire`:
    - `u64 timestampNs`, `u64 weightNs`, `u32 pid`, `u32 tid`, `u32 unixTid`
    - `u16 cpu`, `u8 cpuCluster`, `u8 source`, `u8 codeKind`, `u8 flags` (`bit0=isOffCpu`, `bit1=hasRegs`)
    - `string waitReason`
    - If `hasRegs`: raw `X64Regs` (full struct including x87/MM block for ARM64EC `lr, x6..x17`)
    - `u64 stackBaseVa`, `u32 stackByteCount`, `u8[stackByteCount]`
    - `u16 counterCount`, `counterCount × { u16 counterId, u64 value }`
- **`EvtProfStatus = 109` (Agent → Host):**
  - Payload: `u8 state` (`0=stopped, 1=running, 2=error, 3=exited`), `u32 pid`, `u32 exitCode`, `u64 totalSamples`, `u64 droppedSamples`, `string message`
- **`EvtProfModules = 110` (Agent → Host, monitor-mode incremental module discovery):**
  - Payload: `u32 pid`, `u32 count`, `count × ModuleInfo`

---

## 9. B47 — end the DAP session when the agent connection is lost — done

Status: implemented as planned below. It is an adapter-only change: no protocol bump, and agents don't need redeploying. Deviations from the plan:
- The handler only ends the session once launch/attach has succeeded (`m_sessionLive`). A drop during Hello/Launch already fails that request; if the drop lands between the Launch RPC and its response, the launch path re-queues the loss.
- A drop after a normal `terminated` (or before the session is live) logs `session`/`agent_connection_closed` at info.
- The case numbers moved: the v1.0.11 cases took 183–192, so the proposed MCP cases are now 193/194 and the profiler cases 195+.
- Verified locally: unit tests, case 182, `--tier core`. Not yet verified on the phone.

### 9.1 Context
**Repro (2026-12-21):** VS was in Break All on `SimpleTri12.exe` (Winlator, ARM64EC agent over `adb forward`) when the phone was rebooted. The debuggee and the agent died, but VS kept showing the session as running until a manual Stop.

**Flight recorder** (`session_20261221_133703_24080.jsonl`):
- The reboot was at ~13:43.
- At 13:46:11 an `evaluate` made `ReadMemory` RPCs that **failed in 0 ms with 0 response bytes**, so the adapter already knew the socket was dead.
- No `terminated` was ever sent. VS sent `disconnect` at 13:48:12.

**Root cause:**
- adb closed the forwarded socket. `TcpClient::ReaderLoop` (`adapter/tcp_client.cpp`) got `recv() <= 0`, set `m_connected = false` and failed the pending RPCs.
- **Nothing tells `DapServerT`.** The only `exited`/`terminated` path is the agent's `EvtProcessExit` (`adapter/dap_server.inl`, `case MsgType::EvtProcessExit`), and a dead agent can't send it.
- Every kind of connection loss therefore leaves VS hanging: phone reboot or power-off, agent crash, Kill or Exit in the agent window, `adb forward --remove`, a network drop.

**Second gap:** a half-open TCP connection is never detected, because the adapter's socket has no keepalive. That happens when the remote box loses power and sends no RST, e.g. a WoA device or a PC on the LAN.

**Goal:** within about 1 s of a clean close (~15 s for a half-open connection), VS prints a clear Debug Output line and the session ends.

### 9.2 Changes
1. **A connection-lost notification in the agent client.**
   - `adapter/adapter_traits.hpp`:
     - Add `using ConnectionLostCallback = std::function<void()>;`.
     - Add `AgentClientConcept` requirement `{ c.SetConnectionLostCallback(std::move(cb)) } -> std::same_as<void>;`.
   - `adapter/tcp_client.hpp/.cpp`:
     - New members `m_onConnectionLost` and `std::atomic<bool> m_closingByUs`.
     - `Disconnect()` sets `m_closingByUs = true` **before** `shutdown`/`closesocket`; `Connect()` resets it.
     - At the end of `ReaderLoop()`, after failing the pending calls and releasing `m_pendingMtx`: `if (!m_closingByUs && m_onConnectionLost) m_onConnectionLost();`.
   - **Keepalive** in `Connect()`: `SO_KEEPALIVE` plus `WSAIoctl(SIO_KEEPALIVE_VALS)` with `{onoff=1, keepalivetime=5000, keepaliveinterval=1000}` (`<mstcpip.h>`).
     - With Windows' 10 probes, a dead peer is detected in ~15 s.
     - Ignore failures.
     - It doesn't affect the single-`send()`-per-frame invariant.
   - `adapter/win32_adapter_traits.hpp`: `TcpAgentClient::SetConnectionLostCallback` forwards to `m_tcp`.

2. **Ending the session in the DAP server** (`adapter/dap_server.hpp/.inl`).
   - `QueuedAgentEvent` gains `bool connectionLost = false`.
   - **Registration:** the constructor, next to `SetRpcTraceCallback`, registers a callback that enqueues `{MsgType{}, {}, true}` on the existing `m_evtQueue` / `m_evtCv`.
     - Going through the queue keeps the order: a `EvtProcessExit` that is already queued is handled first.
     - The callback runs on the TCP reader thread, so it must only enqueue and never call `Disconnect()`.
   - `EventWorkerLoop`: if `ev.connectionLost`, call a new `HandleAgentConnectionLost()`.
   - **New members:**
     - `std::atomic<bool> m_terminatedSent{false}`, set by the `EvtProcessExit` path.
     - `m_agentHost` / `m_agentPort` (under `m_stateMtx`), set in `HandleLaunchOrAttach` where it connects. Today they are only logged in `agent_connected`.
   - **`HandleAgentConnectionLost()`:**
     - If `m_terminatedSent` is already set (the agent dropped after a normal process exit), only log.
     - Otherwise:
       - Log `m_diag.Warn("session", "agent_connection_lost", {host, port, mode, wasStopped})`. Warn records are always flushed, so this survives Export Diagnostics.
       - Send an `output` event, category `console`: `[ValkyrieDbg] Lost connection to the agent at <host>:<port> (target rebooted, agent exited/killed, or adb forward removed). Ending the debug session.`
       - `SendEvent("terminated")`, then set `m_terminatedSent`.
       - Send no `exited`: the exit code is unknown, and `exited` is optional in DAP.
   - **The `disconnect` that follows from VS:** `HandleTerminateOrDisconnect` already skips the RPCs when `!IsConnected()`. `Disconnect()` on the dead socket is safe, because the reader has already exited and `join()` returns immediately.

3. **Mock and unit test.**
   - `tests/mock_adapter_components.hpp` `MockAgentClient`:
     - `SetConnectionLostCallback(...)`;
     - `SimulateConnectionLost()`, which sets `m_connected = false` and invokes the callback.
   - `tests/unit_tests.cpp` `TestAdapter_AgentConnectionLostEndsSessionB47`, modelled on `TestAdapter_ExitCodeSentAsSignedInt32B36`:
     - `InitializeAndLaunch()` + `configurationDone`, emit `EvtStopped` (pause), then `SimulateConnectionLost()`. Expect an `output` containing "Lost connection" and a `terminated`.
     - `EvtProcessExit`, then `SimulateConnectionLost()`. Expect exactly one `terminated`: a second `WaitForEvent("terminated")` with a short timeout must fail.
     - Register it in `cases[]` as "Adapter: agent connection lost ends the DAP session (B47)".

4. **E2E regression:** `tools/tests_extended.py` case **182 "B47 agent killed while stopped ends the session"**.
   - Locally, launch `test_launcher`/`test_host` with a `fake_d3d12.cpp` breakpoint.
   - Wait for `stopped`, then kill that session's agent by PID.
   - Expect `terminated` within 5 s, and the adapter to exit after `disconnect`.
   - Renumber the proposed (unimplemented) cases: §7.5 MCP 182/183 → 193/194, and §8.6 profiler 184+ → 195+ (183–192 went to §10).

5. **Docs:**
   - HANDOFF §4: new B47 item (connection lost → `terminated`; keepalive; `m_closingByUs` tells our own disconnect apart).
   - CLAUDE.md: one line under the agent/adapter split.
   - This section: mark it done.

### 9.3 Verification
- Build Debug, Release and RelWithDebInfo.
- `build\bin\Release\unit_tests.exe`: the new B47 test passes, along with the existing tests.
- `python tools\run_all_tests.py "182." --jobs 1`, then `--tier smoke --jobs 8` and `--tier core`. Check that normal terminate/detach paths send no second `terminated` and log no spurious `agent_connection_lost`.
- **Manual repro on the phone:**
  - VS runs the dev adapter (`VALKYRIEDBG_ROOT` or the dev binaries folder).
  - Launch SimpleTri12 → Break All → `adb reboot`, or Kill in the agent window.
  - Within ~1 s VS shows the "Lost connection" line and the session ends, and the flight recorder contains `agent_connection_lost`.
- Optional: `--tier wine-ec --jobs 1` on the phone.

---

## 10. Hexadecimal Display, data tips for compile-time values, conditional breakpoints

All adapter-side; no protocol bump and no agent change.

### 10.1 Hexadecimal Display
- VS only sends `format: {hex: true}` with `variables`/`evaluate` when `initialize` advertises `supportsValueFormattingOptions`. Before, it wasn't advertised and `format` was ignored, so the toggle did nothing.
- `HandleVariables`/`HandleEvaluate` read `format.hex` (`dap_detail::WantsHex`) and set the per-thread flag for the request with `valfmt::ScopedHexDisplay`. All value text goes through `adapter/value_format.hpp`: base types, enums, bitfields and `std::vector` size/capacity.
  - Decimal output is unchanged: `-5`, `123 (0x7b)`, `65 ('A')`, `NAME (4)`.
  - Hex output matches VS: zero-padded to the type size, signed values in two's complement (`int -1` → `0xffffffff`, `uint8_t 10` → `0x0a`, `NAME (0x00000004)`).
  - Pointers and the Registers scope are hex in both modes. Floats are unchanged.
- `CachedFrame::cachedLocalsHex` records the mode the cached locals were formatted in. A mode change recomputes them.

### 10.2 Data tips on names without an address
Data tips and Autos arrive as `evaluate` requests. `EvaluateExpression` resolves the root name as follows: frame locals, then implicit `this->`, then globals. Three fallbacks were added after the globals (`dia_symbols.cpp`):
- **Compile-time constants:** `S_CONSTANT` / `LocIsConstant`, i.e. `constexpr`, `static const` and class-scope `Cls::kX` (looked up under the UDT). The VARIANT value is converted to bits (`VariantToBits`) and formatted by the symbol's type. Folded local constants now appear in Locals too.
- **Enumerators:** a lazy per-module index (`LoadedModule::enumerators`), built on the first miss, keyed by `VALUE`, `Enum::VALUE` and `Outer::Enum::VALUE`. The result is formatted through the enum type, e.g. `FAKE_TOPO_TRI (4)`, type `FakeTopology`.
- **`#define`s** (best effort; PDBs have no macros): `adapter/macro_scan.hpp` scans the frame's source file, then its includes breadth-first to depth 3. Includes resolve relative to the including file, then against the module's source directories from DIA.
  - It picks up object-like `#define`s only, follows alias chains (`#define A B`), and caches per file by mtime.
  - Integer literals show as numbers (hex mode applies). Anything else shows the body text. The value carries a `(macro, file:line)` suffix, and the type is `#define`.
  - No preprocessing: `#if` isn't honoured, the first textual definition wins, and function-like macros are skipped.
- Failed `evaluate` responses now log at `info`, not `warn`. Autos and data tips probe every identifier on the line, type names included, so failures are routine.

### 10.3 Conditional breakpoints, hit counts, logpoints
- Capabilities: `supportsConditionalBreakpoints`, `supportsHitConditionalBreakpoints`, `supportsLogPoints`. `setBreakpoints` and `setFunctionBreakpoints` parse `condition` / `hitCondition` / `logMessage` once (`ParseBpCondition`).
  - A syntax error is returned as the breakpoint's `message`. The BP stays bound and stops, with a `Breakpoint condition error at file:line: …` stderr line, as the VS native engine does.
  - Hit counts survive a re-send of the file's BPs when the BP's spec is unchanged.
- `adapter/cond_expr.hpp` is a precedence-climbing parser over integer, float, char, `true`/`false`/`nullptr` literals and name paths (`this->m.x[2]`, `Ns::kMax`, `FakeMode::On`, macros).
  - Operators: `! - + ~ * / % + - << >> < <= > >= == != & ^ | && ||`. `&&` and `||` short-circuit.
  - C++ integral promotion and usual arithmetic conversions apply, with 32-bit `int`. So `negOne == 0xffffffff` is true and `-1 < 1u` is false.
  - Names resolve through `EvaluateExpression`, whose `VariableView` now carries the raw scalar (`hasRaw`/`raw`/`isSigned`/`isFloat`/`rawSize`).
  - Not supported: calls, casts, assignment, `?:`, strings.
- On every `StopReason::Breakpoint`, `ShouldReportUserBreakpoint` finds all user BPs bound at `(pid, address)` (source and function).
  - A plain BP always stops.
  - Otherwise: if the condition holds, `++hitCount` and test `hitCondition` (`N`/`==N`, `>=N`, `%N`; hit counts only count hits whose condition held, as in VS). Then either log (`logMessage`: `{expr}` uses the display value, or the evaluator for arithmetic; `{{`/`}}` are literal braces) or stop.
  - If any BP at the address says stop, the stop is reported. Otherwise `ResumeAfterFilteredHit` resumes (§4 item 38).
  - Flight recorder: `bp`/`condition` for the first 10 evaluations of each BP, then every 1000th, and always on error.
- **Cost:** a filtered hit is a full agent round trip (stop event, regs, locals, Continue), about 1–7 ms on the phone. A conditional BP in a hot loop slows the target accordingly. Agent-side pre-filtering of simple `reg/mem <op> const` conditions would remove the round trip, but needs a protocol bump.
- **Known gaps:**
  - When a *different* thread's filtered hit cancels an in-flight StepRange and the stepping thread is still on its start line, the adapter re-issues `StartLineStep`, which freezes the hit thread with IP back on the BP. When it's thawed it traps again, so that one hit is evaluated twice (hit count +1, logpoint printed twice).
  - ~~The symbol engine has no lock of its own.~~ Fixed by B48 (§4 item 40).
  - VS's "When changed" condition isn't expressible in DAP.

### 10.4 Tests
- Unit tests (`tests/unit_tests.cpp`):
  - value-format vectors;
  - `MacroScanner` with in-memory includes;
  - `cond_expr` precedence, conversions, errors, hit conditions and log segments;
  - DAP-level: `format.hex` reaching the symbol engine and recomputing locals; conditional, `%N`, logpoint and condition-error filtering; a false-condition BP inside a stepped-over call keeping the F10 alive.
- E2E (`tools/tests_extended.py`, `test_host --cond-loop` → `fake_d3d12!FakeCondLoop`):
  - 183: hex/decimal display.
  - 184: data tips for an enumerator, an `enum class` member, `constexpr` and `#define` (plus an alias).
  - 185: conditions with enumerators.
  - 186: hit counts, logpoints, syntax error.
  - 187: F10 over a call whose callee holds a false-condition BP or a logpoint.
  - 188–192: the same five cases on Wine.
