# ValkyrieDbg from the Ground Up

### A phased reading course on how this debugger works, for readers who have never built one

---

## How to use this guide

ValkyrieDbg was written almost entirely by AI. This course is for people who need to *own* it: review it, fix it, extend it, or decide whether to trust it. It assumes:

- You can read C++ and know what a class template is (`template <typename T> class Foo`).
- You know nothing about how debuggers work, how Windows runs programs, or what a PDB file contains.

The course has **13 phases**. Each phase builds on the previous ones. Every phase contains:

| Section | What it gives you |
|---|---|
| **Goal** | What you will understand when you finish |
| **Time** | A rough reading budget |
| **Concepts** | The theory, explained from scratch |
| **Code tour** | The real code, with clickable links to specific lines |
| **Check yourself** | Questions; answers are hidden in a collapsible block |
| **Try it** | A hands-on exercise against the real build |

Phases 0–2 are foundations. Phases 3–5 are the *agent* (the part that controls the program being debugged). Phases 6–7 are the plumbing between the parts. Phases 8–10 are the *adapter's* symbol work (turning raw addresses into source lines, call stacks, and variables). Phases 11–12 cover the hard real-world cases and how the code is tested. If you are short on time, read 0, 1, 3, 4 and 7. That gives you a working mental model.

**Accuracy note.** This guide was written by reading the source as of 2026-12-16: commit `53fb603` plus the uncommitted ARM64EC work in the working tree at that time. Line links point at that state of the files. Passages marked **(ARM64EC, in progress)** describe code that was not yet committed and may still change. If the code and this guide disagree, the code is right; please fix the guide. Appendix C lists the places where, while reading, the code looked fragile or incomplete, and which of them have since been fixed.

The older [Architecture Study Guide](ValkyrieDbg_Architecture_Study_Guide.html) is a shorter overview with diagrams. Use it as a companion, not a substitute. For the authoritative status and invariant list, see [HANDOFF.md](../HANDOFF.md).

---

## Table of contents

- [Phase 0 — How a running program looks to a debugger](#phase-0--how-a-running-program-looks-to-a-debugger)
- [Phase 1 — The big picture: what ValkyrieDbg is made of](#phase-1--the-big-picture-what-valkyriedbg-is-made-of)
- [Phase 2 — The C++ pattern used everywhere: traits bundles and concepts](#phase-2--the-c-pattern-used-everywhere-traits-bundles-and-concepts)
- [Phase 3 — The OS debug API and the agent's debug loop](#phase-3--the-os-debug-api-and-the-agents-debug-loop)
- [Phase 4 — Breakpoints](#phase-4--breakpoints)
- [Phase 5 — Stepping and Pause](#phase-5--stepping-and-pause)
- [Phase 6 — The wire: agent ↔ adapter protocol and threading](#phase-6--the-wire-agent--adapter-protocol-and-threading)
- [Phase 7 — DAP: how Visual Studio talks to the adapter](#phase-7--dap-how-visual-studio-talks-to-the-adapter)
- [Phase 8 — Symbols: PE files, PDBs and the DIA SDK](#phase-8--symbols-pe-files-pdbs-and-the-dia-sdk)
- [Phase 9 — Stack unwinding on x64](#phase-9--stack-unwinding-on-x64)
- [Phase 10 — Local variables, types and expressions](#phase-10--local-variables-types-and-expressions)
- [Phase 11 — The hard cases: multi-process, detach, Wine and Android](#phase-11--the-hard-cases-multi-process-detach-wine-and-android)
- [Phase 12 — Testing and diagnosing the debugger](#phase-12--testing-and-diagnosing-the-debugger)
- [Appendix A — Glossary](#appendix-a--glossary)
- [Appendix B — Source files in reading order](#appendix-b--source-files-in-reading-order)
- [Appendix C — Limitations and things to verify](#appendix-c--limitations-and-things-to-verify)

---

## Phase 0 — How a running program looks to a debugger

**Goal:** Know the handful of machine-level facts every later phase depends on: processes, threads, memory, registers, the stack, exceptions, and executable files.\
**Time:** 45–60 minutes. No code in this phase.

### 0.1 Processes and memory

A **process** is a running program. Each process has its own private **virtual address space**: a huge range of numbered bytes (on 64-bit Windows the usable range is about 128 TB). An address such as `0x7FF800001000` is just an index into that range. Two processes can both have something at address `0x140000000`, and the two are completely unrelated. This matters a lot later (Phase 11).

Memory is managed in **pages** of 4096 bytes (4 KB). Each page has permissions: readable, writable, executable. Program code normally lives in pages that are *read + execute* but **not writable**. A debugger that wants to modify code (Phase 4) must temporarily change the page permission.

Another process can read and write a process's memory if it has the right access. Windows provides `ReadProcessMemory` and `WriteProcessMemory` for this. A debugger uses them constantly.

### 0.2 Threads and registers

A **thread** is one path of execution inside a process. A process has one or more threads, and all of them share the same memory. Each thread has its own **registers** and its own **stack**.

Registers are a small set of very fast storage slots inside the CPU. On x64 the ones you will meet are:

| Register | Role |
|---|---|
| `RIP` | **Instruction pointer.** The address of the next instruction the thread will execute. "Where the thread is." |
| `RSP` | **Stack pointer.** The address of the top of this thread's stack. |
| `RBP` | Sometimes a *frame pointer* (a fixed reference into the current function's stack area). Optimized x64 code often uses it as an ordinary register, which is why Phase 9 exists. |
| `RAX`, `RBX`, `RCX`, `RDX`, `RSI`, `RDI`, `R8`–`R15` | General-purpose registers for integers and pointers. |
| `XMM0`–`XMM15` | 128-bit registers used for `float` and `double` math. |
| `EFLAGS` | A bundle of status bits. Bit 8 (`0x100`) is the **Trap Flag**, which Phase 5 depends on. |

When the OS pauses a thread, it saves all of these into a structure called the thread's **context**. A debugger can read and modify the context (`GetThreadContext` / `SetThreadContext`). Changing `RIP` in the context changes where the thread will continue.

### 0.3 Machine code

The CPU executes **instructions**, which are just bytes in memory. On x64 an instruction is 1 to 15 bytes long. For example, `48 89 5C 24 08` is one instruction (it stores `RBX` onto the stack). One special instruction is a single byte, `0xCC`, called **`int3`**. When the CPU executes it, the CPU stops what it is doing and reports a *breakpoint exception*. Phase 4 is built on this one byte.

### 0.4 The stack and function calls

The stack is a region of memory that each thread uses for function bookkeeping. It grows **downward**: pushing something onto it makes `RSP` *smaller*.

When code executes `call SomeFunction`:

1. The CPU pushes the **return address** (the address of the instruction right after the `call`): `RSP -= 8`, then it writes the address to `[RSP]`.
2. It jumps to `SomeFunction`.

The function's first few instructions, the **prologue**, typically save some registers and reserve space for local variables:

```text
push rbx            ; RSP -= 8, save caller's RBX
sub  rsp, 0x20      ; RSP -= 0x20, reserve 32 bytes for locals
```

At the end, the **epilogue** undoes this and `ret` pops the return address back into `RIP`.

Picture of the stack while `Inner` (called by `Outer`) is running:

```text
higher addresses
   |  ... Outer's locals ...          |
   |  return address into Outer        |  <- pushed by "call Inner"
   |  saved RBX                        |  <- pushed by Inner's prologue
   |  Inner's locals (0x20 bytes)      |
   +-----------------------------------+  <- RSP points here
lower addresses
```

A **call stack** (what Visual Studio shows in the Call Stack window) is the chain of these *frames*. To build it, the debugger has to work out, frame by frame, where each return address is stored. That is *stack unwinding* (Phase 9).

**Windows x64 calling convention, the parts you need.** The first four integer or pointer arguments go in `RCX`, `RDX`, `R8`, `R9`. The first four floating-point arguments go in `XMM0`–`XMM3`. Some registers are **non-volatile**: a function must restore them before returning (`RBX`, `RBP`, `RDI`, `RSI`, `R12`–`R15`, `XMM6`–`XMM15`). The rest are **volatile** and can be overwritten freely. The debugger can only recover the non-volatile ones for caller frames.

### 0.5 Exceptions

When something unusual happens, the CPU raises an **exception**: an `int3` byte, a single-step trap, reading an invalid address (access violation, code `0xC0000005`), dividing by zero, and so on. Software can raise exceptions too: a C++ `throw` in MSVC is exception code `0xE06D7363`.

Normally the OS hands an exception to the program's own handlers (`try`/`catch`, `__try`/`__except`). If a **debugger is attached**, the OS first tells the debugger. This is the **first chance**. The debugger can say "I handled it, continue" or "not mine, let the program handle it". If the program also fails to handle it, the debugger gets a **second chance**, which means the program is about to crash.

### 0.6 Executable files: PE, DLLs, and PDBs

Windows executables (`.exe`) and libraries (`.dll`) use the **PE** (Portable Executable) format. A PE file has headers, followed by sections (`.text` holds code, `.data` holds globals, `.pdata` holds unwind tables, and so on). When Windows loads a PE file, it maps the file into memory at some **base address**. Positions inside the image are usually written as an **RVA** (relative virtual address): `address = base + RVA`.

A **DLL** is loaded either when the program starts or later, on demand, through `LoadLibrary`. After mapping it, Windows calls the DLL's `DllMain`. ValkyrieDbg exists to debug a DLL (a custom `d3d12.dll`) that a game loads, so DLL load timing matters a lot.

PE headers contain a few things a debugger reads:

- The **export directory**, which includes the DLL's own name.
- The **debug directory**, which contains a *CodeView* record. That record holds the path to the **PDB** file plus a **GUID** and **age** that identify exactly which build of the PDB matches this binary.

A **PDB** (program database) is a separate file the linker writes. It maps addresses to source lines and back, gives function names and sizes, and describes every local variable (where it lives) and every type (its fields and sizes). Without a PDB, a debugger sees only bytes and addresses. With one, it can show you `fake_d3d12.cpp:234`.

**Optimization makes everything harder.** With `/O2`, the compiler keeps variables in registers instead of on the stack, reuses registers for different variables at different times, and **inlines** small functions (copies their body into the caller). The PDB records all of this, but the debugger has to ask the right questions (Phases 8 and 10).

<details>
<summary><b>Check yourself (answers inside)</b></summary>

1. *Two threads in the same process: what do they share and what is private to each?* They share memory (and therefore code, globals and heap). Registers and the stack are per thread.
2. *Why can't a debugger simply `WriteProcessMemory` into a function's code?* Code pages are normally not writable; the permission has to be changed first. (There is also the CPU instruction cache, see Phase 4.)
3. *After `call Foo` executes, what is at `[RSP]`?* The return address, which is the address of the instruction after the `call`.
4. *What is the difference between first-chance and second-chance exceptions?* First chance is before the program's own handlers run. Second chance means nothing in the program handled it.
5. *What ties a DLL to its matching PDB?* The GUID and age stored in the DLL's CodeView debug record, which must equal the GUID and age stored inside the PDB.
</details>

---

## Phase 1 — The big picture: what ValkyrieDbg is made of

**Goal:** Know the three executables, why the debugger is split, and roughly what happens when you press F5.\
**Time:** 45 minutes, plus about 30 minutes for the hands-on part.

### 1.1 What any debugger must do

Every debugger, however fancy, does five things:

1. **Control:** start or attach to a program and receive notifications about it.
2. **Stop:** freeze the program at a chosen place (breakpoint), on request (pause), or when it crashes (exception).
3. **Inspect:** read registers and memory while it is frozen.
4. **Step:** run one instruction or one source line and freeze again.
5. **Translate:** turn raw addresses and bytes into source files, line numbers, function names, call stacks and typed variables. This needs the PDB.

Items 1–4 need intimate access to the running process and the OS. Item 5 needs the PDB files, the source code and a symbol library. ValkyrieDbg splits along exactly this line.

### 1.2 The three pieces

```text
+---------------------+   DAP (JSON over stdin/stdout)   +-------------------------+
|  Visual Studio      | <------------------------------> |  dbg_adapter.exe        |
|  (vsix/ extension   |                                  |  adapter/  (Windows)    |
|  + DebugAdapterHost)|                                  |  - DAP semantics        |
+---------------------+                                  |  - PDB symbols via DIA  |
                                                         |  - stack unwinding      |
                                                         |  - variables / eval     |
                                                         +-----------+-------------+
                                                                     |
                                    binary RPC over TCP, port 47110  |  (localhost, WSL2,
                                                                     |   or adb forward)
                                                         +-----------v-------------+
                                                         |  ValkAgent.exe          |
                                                         |  agent/ (runs on Windows|
                                                         |   OR inside Wine)       |
                                                         |  - Win32 Debug API      |
                                                         |  - breakpoints, stepping|
                                                         |  - threads, memory      |
                                                         +-----------+-------------+
                                                                     | debugs
                                                         +-----------v-------------+
                                                         | launcher.exe -> game.exe|
                                                         |        -> d3d12.dll     |
                                                         +-------------------------+
```

- **The VSIX** ([vsix/](../vsix/)) is a Visual Studio extension. It shows a launch dialog, writes a launch configuration file, and asks Visual Studio's built-in *DebugAdapterHost* to start `dbg_adapter.exe`. It contains no debugger logic.
- **The adapter** ([adapter/](../adapter/)) always runs on the Windows machine next to Visual Studio. It speaks the **Debug Adapter Protocol** (DAP, Phase 7) to Visual Studio. It loads PDBs with Microsoft's **DIA SDK** (Phase 8). It never touches the debugged process directly. Every "read memory" or "set breakpoint" becomes a request to the agent.
- **The agent** ([agent/](../agent/)) runs wherever the target program runs: on Windows, or inside **Wine** on Linux (Wine reimplements the Windows API, so a Windows `.exe` can run on Linux). It uses the Windows debugging API to control the target. It knows nothing about source code or types, only addresses, bytes, threads and registers.

Everything they share is in [protocol/](../protocol/): the binary message format ([wire_protocol.hpp](../protocol/wire_protocol.hpp)) and the CPU architecture abstraction ([arch_traits.hpp](../protocol/arch_traits.hpp)).

### 1.3 Why split it this way?

- **Wine and Android.** The agent must run *inside* the same Windows-or-Wine environment as the target, because the debug API only works on processes it can see. The DIA SDK, the PDB files and Visual Studio live on the Windows host. Splitting lets the small agent go wherever the game goes.
- **Latency.** Each message between the machines costs time (milliseconds over WSL2 or USB/adb). So anything that needs many tiny operations, such as single-stepping 40 instructions to finish one source line, happens *inside the agent*, without a round trip per instruction (Phase 5).
- **Small trusted core.** The agent is pure Win32 plus Winsock and links the C runtime statically. It runs unchanged on Wine, which lacks Microsoft's debug runtime DLLs.

A useful way to keep the roles apart:

| Question | Who answers it |
|---|---|
| "What byte is at address X in process P?" | Agent |
| "Which thread is stopped and what are its registers?" | Agent |
| "What source line is address X?" | Adapter (PDB) |
| "Where should I put a breakpoint for `foo.cpp` line 234?" | Adapter decides the address, agent patches it |
| "What is the value of `rec.vertexCount`?" | Adapter (types from PDB, bytes fetched from agent) |
| "What does Visual Studio want next?" | Adapter (DAP) |

### 1.4 Directory map

| Directory | Contents |
|---|---|
| [protocol/](../protocol/) | Wire message format and the architecture concept (shared by agent and adapter) |
| [agent/](../agent/) | `ValkAgent.exe`: debug loop, breakpoints, stepping, TCP server, PE header reader |
| [adapter/](../adapter/) | `dbg_adapter.exe`: DAP server, TCP client, DIA symbol engine, JSON library, flight recorder |
| [vsix/](../vsix/) | The Visual Studio extension (C#) |
| [test_harness/](../test_harness/) | Programs to debug: `test_host.exe`, `test_launcher.exe`, fake DLLs with tricky code |
| [tests/](../tests/) | In-memory C++ unit tests and the mock components they use |
| [tools/](../tools/) | Python end-to-end test suite, Wine helpers, log analyzer |

### 1.5 One debug session, in fifteen steps

You do not need to understand every step yet. Each one is explained in a later phase.

1. You press the ValkyrieDbg launch button. The VSIX writes a launch JSON and runs `DebugAdapterHost.Launch` ([ValkyrieLaunchCommand.cs:106-110](../vsix/ValkyrieLaunchCommand.cs#L106-L110)).
2. Visual Studio starts `dbg_adapter.exe` and sends DAP `initialize`, then `launch`. *(Phase 7)*
3. The adapter connects over TCP to `ValkAgent.exe`, optionally starting it first, and exchanges a `Hello`. *(Phase 6)*
4. The adapter sends `Launch`. The agent calls `CreateProcessA(..., DEBUG_PROCESS, ...)`. *(Phase 3)*
5. Windows begins delivering **debug events** to the agent: process created, DLLs loaded, threads created. *(Phase 3)*
6. Windows triggers an **initial breakpoint** in the new process. The agent freezes there and reports `Entry`. *(Phase 4)*
7. Visual Studio sends `setBreakpoints` for your source files. The target DLL isn't loaded yet, so they are recorded as **pending**. *(Phase 7)*
8. Visual Studio sends `configurationDone`. The adapter tells the agent to continue.
9. The game calls `LoadLibrary("d3d12.dll")`. The agent sees the DLL load event, recognizes a **target DLL**, and briefly freezes (a "micro-pause"). *(Phase 3)*
10. The adapter loads the DLL's PDB, turns `file:line` into addresses, and asks the agent to set breakpoints there. Then it continues. *(Phases 7, 8)*
11. The game calls into the DLL and hits a breakpoint. The agent freezes the process and reports `Breakpoint`. *(Phase 4)*
12. Visual Studio asks for threads, the call stack, scopes and variables. The adapter answers by reading memory and registers through the agent and interpreting them with the PDB. *(Phases 9, 10)*
13. You press F10. The adapter works out the address range of the current line and asks the agent to `StepRange`. The agent steps instructions until it leaves the line, stepping *over* any calls. *(Phase 5)*
14. You press F5. The agent moves the thread past the breakpoint byte, re-arms the breakpoint, and lets everything run. *(Phase 4)*
15. You stop debugging. The adapter sends `Terminate` or `Detach`, the agent cleans up, and the adapter reports `terminated`. *(Phase 11)*

### Try it

From a VS x64 Developer Command Prompt at the repo root (see [CLAUDE.md](../CLAUDE.md) for details):

```bat
cmake -S . -B build -G "Ninja Multi-Config"
cmake --build build --config Debug
cmake --build build --config Release
cmake --build build --config RelWithDebInfo
build\bin\Release\unit_tests.exe
python tools\e2e_test.py
```

`e2e_test.py` drives a whole session over DAP, exactly as Visual Studio would. It prints the breakpoint it hit, the call stack and the local variables. Read [tools/e2e_test.py:151-301](../tools/e2e_test.py#L151-L301) side by side with its output. Each `dap.request(...)` corresponds to one of the fifteen steps above.

Then look at the log it wrote (`build\e2e_dap.log`) with the triage tool:

```bat
python tools\analyze_log.py build\e2e_dap.log
```

<details>
<summary><b>Check yourself</b></summary>

1. *Which executable calls `CreateProcess`?* The agent.
2. *Which executable opens the PDB?* The adapter.
3. *Why does the agent, rather than the adapter, perform line stepping?* Stepping takes many single-instruction steps. Doing each one as a network round trip would make F10 slow, especially over WSL2 or adb.
4. *If the target runs under Wine on Linux, where does `dbg_adapter.exe` run?* On the Windows host, next to Visual Studio.
</details>

---

## Phase 2 — The C++ pattern used everywhere: traits bundles and concepts

**Goal:** Be able to read `template <AgentTraits Traits> class DebugSessionT` and know what `typename Traits::template ProcessBackend<Traits>` means. Understand why tests can swap Windows out for an in-memory fake.\
**Time:** 60 minutes. This is the most C++-heavy phase. Later phases only need the summary in 2.6.

### 2.1 The problem being solved

The agent's logic ("when a breakpoint is hit, do X") should be testable without a real Windows process. The classic solution is an interface with virtual functions:

```cpp
struct IProcessBackend {
    virtual bool ReadMemory(...) = 0;
    virtual bool PatchCode(...) = 0;
};
class DebugSession { IProcessBackend* m_backend; ... };   // tests pass a fake
```

ValkyrieDbg does the same thing **at compile time** instead. The logic is a class *template*, and the "which implementation?" decision is a template argument. There are no virtual calls, and the compiler checks that the implementation has every function the logic needs.

### 2.2 A traits bundle is just a struct of type names

Look at the production bundle for the agent, [win32_process_backend.hpp:320-325](../agent/win32_process_backend.hpp#L320-L325):

```cpp
struct WinX64AgentTraits {
    using Arch = X64Arch;
    template <typename T> using ProcessBackend = Win32ProcessBackend<T>;
};
```

It contains no data and no functions. It holds two *names*:

- `Arch` is a type, `X64Arch`, that describes the CPU (Phase 2.5).
- `ProcessBackend` is an **alias template**: a name that, given any type `T`, produces `Win32ProcessBackend<T>`.

Why make `ProcessBackend` a template instead of just `using ProcessBackend = Win32ProcessBackend<...>`? Because the backend needs to know the architecture too. The session passes the *whole bundle* to the backend: `ProcessBackend<WinX64AgentTraits>` becomes `Win32ProcessBackend<WinX64AgentTraits>`, which can then read `Traits::Arch` itself.

### 2.3 How the logic class uses the bundle

[debug_session.hpp:32-41](../agent/debug_session.hpp#L32-L41):

```cpp
template <AgentTraits Traits>
class DebugSessionT {
public:
    using Arch      = typename Traits::Arch;
    using Registers = typename Arch::Registers;
    using Backend   = typename Traits::template ProcessBackend<Traits>;
    ...
private:
    Backend m_backend{};    // the actual Win32 (or mock) object, a plain member
```

Two pieces of C++ syntax that trip people up:

- `typename Traits::Arch`: when a name depends on a template parameter, the compiler doesn't know whether `Traits::Arch` is a type or a value until the template is instantiated. `typename` says "it is a type".
- `Traits::template ProcessBackend<Traits>`: likewise, `template` says "`ProcessBackend` is a template, so the `<` that follows opens a template argument list, not a less-than comparison".

Inside the class, code calls `m_backend.ReadMemory(...)`, `Arch::SetIp(regs, addr)`, and so on. It never includes `<windows.h>`. That is a project rule: [debug_session.inl](../agent/debug_session.inl) and [dap_server.inl](../adapter/dap_server.inl) must stay free of OS and DIA headers.

### 2.4 Concepts: compile-time interface checks

`template <AgentTraits Traits>` uses a C++20 **concept** in place of `typename`. A concept is a named compile-time predicate on types. If you pass a type that doesn't satisfy it, you get an error at the point of use that names the missing requirement, instead of pages of template errors from deep inside the implementation.

Read [agent_traits.hpp:66-112](../agent/agent_traits.hpp#L66-L112) like this:

```cpp
template <typename B, typename Arch>
concept ProcessBackendConcept = requires(B& b, uint64_t addr, std::span<std::byte> outBuf, ...) {
    typename B::ProcessHandle;                                          // B must define this type
    { b.ReadMemory(hProc, addr, outBuf, outSize) } -> std::same_as<bool>; // must compile and return bool
    { b.PatchCode(hProc, addr, inBuf, outU32) }    -> std::same_as<bool>;
    ...
};
```

The parameter list of `requires(...)` only introduces names to use in the checks. Nothing is evaluated at runtime. Each `{ expression } -> constraint;` line means "this expression must compile, and its type must satisfy the constraint".

The concepts are layered from the bottom up ([agent_traits.hpp:117-124](../agent/agent_traits.hpp#L117-L124)):

```cpp
template <typename T> concept HasProcessBackend =
    HasArch<T> &&
    requires { typename T::template ProcessBackend<T>; } &&
    ProcessBackendConcept<typename T::template ProcessBackend<T>, typename T::Arch>;

template <typename T> concept AgentTraits = HasArch<T> && HasProcessBackend<T>;
```

Note that `Win32ProcessBackend` is declared as `template <HasArch Traits>` ([win32_process_backend.hpp:16](../agent/win32_process_backend.hpp#L16)), **not** `template <AgentTraits Traits>`. If it required `AgentTraits`, then checking `AgentTraits<T>` would need `ProcessBackend<T>` to be valid, which would need `AgentTraits<T>`. That is a circular check the compiler can't resolve. The code comments call this "bottom-up acyclic".

Finally, each bundle is verified where it is defined, so a broken bundle fails to compile immediately:

```cpp
static_assert(AgentTraits<WinX64AgentTraits>);   // win32_process_backend.hpp:325
```

The adapter uses exactly the same scheme with three components instead of one ([adapter_traits.hpp](../adapter/adapter_traits.hpp), [win32_adapter_traits.hpp:219-226](../adapter/win32_adapter_traits.hpp#L219-L226)):

```cpp
struct WinX64AdapterTraits {
    using Arch = X64Arch;
    template <typename T> using AgentClient  = TcpAgentClient<T>;    // talks TCP to the agent
    template <typename T> using SymbolEngine = DiaSymbolEngine<T>;   // DIA / PDB
    template <typename T> using DapTransport = StdioDapTransport<T>; // stdin/stdout JSON
};
```

### 2.5 The architecture trait

[arch_traits.hpp](../protocol/arch_traits.hpp) describes everything CPU-specific that the debugger logic needs:

```cpp
struct X64Arch {
    using Registers = X64Regs;
    static constexpr size_t kBreakpointSize = 1;
    static constexpr std::array<std::byte, 1> kBreakpointOpcode{std::byte{0xCC}};   // int3
    static std::span<const std::byte> BreakpointBytes();                            // the opcode as a span
    static constexpr uint32_t kTrapFlag = 0x100u;                                   // EFLAGS.TF
    static uint64_t GetIp(const Registers& r) { return r.rip; }
    static void     SetIp(Registers& r, uint64_t a) { r.rip = a; }
    static uint64_t GetSp(const Registers& r) { return r.rsp; }
    static void     SetSingleStep(Registers& r, bool on) { ... toggles kTrapFlag ... }
    template <typename Fn> static void ForEachDisplayRegister(const Registers& r, Fn&& fn);
};
```

Everything is `static`. An architecture is a set of facts and tiny functions, not an object. The breakpoint is a `std::span` of bytes rather than a single byte because ARM64 breakpoints are 4 bytes (`BRK #0xF000`). The unit tests prove the agent works with 4-byte breakpoints by defining a fake `SyntheticArm64Arch` ([unit_tests.cpp:26-64](../tests/unit_tests.cpp#L26-L64)). The same span-of-bytes design is what lets the hybrid ARM64EC support below use a 4-byte opcode next to the 1-byte one.

**Optional hooks (ARM64EC, in progress).** `X64Arch` now also carries a few *optional* members that only some code paths use ([arch_traits.hpp:50-232](../protocol/arch_traits.hpp#L50-L232)): `NativeBreakpointBytes()` (the 4-byte ARM64 `BRK #0xF000`), `Arm64EcGpr`/`Arm64EcSetGpr` (read or write native ARM64 register *n* through the x64 register block), `ForEachArm64EcDisplayRegister`, and `RepeatedStringOpLength` (used by B33, Phase 5). They are not part of `ArchConcept`. Instead, the logic code tests for them at compile time:

```cpp
if constexpr (requires { Arch::NativeBreakpointBytes(); }) {
    // only compiled for arches that have the hook
}
```

This is the C++20 way to say "use the feature if the type has it", with no virtual functions and no cost for arches that lack it. You will see this `if constexpr (requires ...)` pattern in Phases 4, 5 and 10.

### 2.6 How tests swap the implementation

[mock_process_backend.hpp:326-330](../tests/mock_process_backend.hpp#L326-L330):

```cpp
struct TestX64AgentTraits : WinX64AgentTraits {
    template <typename T> using ProcessBackend = MockProcessBackend<T>;
};
```

The test bundle **inherits** from the production bundle and *hides* one name. `Arch` is still `X64Arch`, but `ProcessBackend` is now an in-memory fake with a byte map for memory, a register table, and a queue of scripted debug events. `DebugSessionT<TestX64AgentTraits>` is the real agent logic running against that fake. The adapter tests do the same with three fakes ([mock_adapter_components.hpp:673-679](../tests/mock_adapter_components.hpp#L673-L679)).

**Summary for later phases:** `DebugSessionT` (agent) and `DapServerT` (adapter) are the real logic. They reach the outside world only through `m_backend` (agent) or `m_client`, `m_symbols`, `m_transport` (adapter), and they use `Arch::...` for CPU details. When you read logic code, mentally replace `m_backend.X(...)` with "the Win32 function of the same name".

### 2.7 Why `.inl` files?

A class template's member functions must be visible wherever the template is instantiated, so they normally live in headers. To keep the header readable, the declarations are in `debug_session.hpp` and the bodies are in `debug_session.inl`, which the header `#include`s at the bottom ([debug_session.hpp:232](../agent/debug_session.hpp#L232)). One exception: `TcpServerT` is defined in a `.cpp` file and **explicitly instantiated** for the one bundle it needs (`template class TcpServerT<WinX64AgentTraits>;` at the end of [tcp_server.cpp](../agent/tcp_server.cpp)), because it uses Winsock and is never unit-tested.

### Try it

1. In [arch_traits.hpp](../protocol/arch_traits.hpp), temporarily comment out `SetSingleStep` in `X64Arch` and build the Debug config. Read the error. It points at `static_assert(ArchConcept<X64Arch>)` and names the unsatisfied requirement. Revert the change.
2. Read [agent/main.cpp](../agent/main.cpp) (47 lines). Find where the bundle is chosen and where the session and server are wired together through a lambda callback.

<details>
<summary><b>Check yourself</b></summary>

1. *What does `typename Traits::template ProcessBackend<Traits>` evaluate to for the production agent?* `Win32ProcessBackend<WinX64AgentTraits>`.
2. *Why does the backend take the whole bundle as its template argument instead of just the architecture?* So it can read any part of the bundle it needs (today `Arch`) without the bundle hard-coding it, and so the same alias shape works for every component.
3. *What happens at compile time if a mock is missing `PatchCode`?* `static_assert(AgentTraits<TestX64AgentTraits>)` fails, naming the missing requirement.
4. *Is there any runtime cost to this pattern compared with direct calls?* No. Everything is resolved at compile time and calls can be inlined.
</details>

---

## Phase 3 — The OS debug API and the agent's debug loop

**Goal:** Understand how a debugger "freezes time" on Windows, and walk through the agent's main loop.\
**Time:** 75 minutes.

### 3.1 Becoming a debugger

A Windows process becomes another process's debugger in one of two ways:

- **Launch:** `CreateProcess` with the `DEBUG_PROCESS` flag (also debug any children it creates) or `DEBUG_ONLY_THIS_PROCESS`. See [win32_process_backend.hpp:43](../agent/win32_process_backend.hpp#L43).
- **Attach:** `DebugActiveProcess(pid)` on an already-running process.

From then on, the OS sends the debugger **debug events**:

| Win32 event | Meaning | ValkyrieDbg name (`OsDebugEventKind`) |
|---|---|---|
| `CREATE_PROCESS_DEBUG_EVENT` | A debugged process started (includes its first thread) | `ProcessCreated` |
| `CREATE_THREAD_DEBUG_EVENT` / `EXIT_THREAD_...` | Thread started or ended | `ThreadCreated` / `ThreadExited` |
| `LOAD_DLL_DEBUG_EVENT` / `UNLOAD_DLL_...` | A DLL was mapped or unmapped | `DllLoaded` / `DllUnloaded` |
| `OUTPUT_DEBUG_STRING_EVENT` | Program called `OutputDebugString` | `DebugOutput` |
| `EXCEPTION_DEBUG_EVENT` | Any exception, including breakpoints and single-steps | `Exception` |
| `EXIT_PROCESS_DEBUG_EVENT` | Process ended | `ProcessExited` |

Two rules make this API work. They are the key to the whole agent:

1. **While the debugger is looking at an event, every thread of that process is frozen.** The process only resumes when the debugger calls `ContinueDebugEvent`. "Paused in the debugger" simply means "the debugger hasn't called `ContinueDebugEvent` yet".
2. **Only the thread that started or attached the debuggee may call `WaitForDebugEvent` and `ContinueDebugEvent`.** The debug API is tied to one thread.

`ContinueDebugEvent` takes a status. `DBG_CONTINUE` means "I handled this exception, resume as if nothing happened". `DBG_EXCEPTION_NOT_HANDLED` means "pass it to the program's own handlers". ValkyrieDbg names these `ContinueDisposition::Handled` and `NotHandled` ([agent_traits.hpp:29-32](../agent/agent_traits.hpp#L29-L32)).

### 3.2 Translating events into an OS-neutral form

`Win32ProcessBackend::WaitForEvent` ([win32_process_backend.hpp:79-141](../agent/win32_process_backend.hpp#L79-L141)) calls `WaitForDebugEvent` and copies the Win32 `DEBUG_EVENT` union into a plain `OsDebugEvent` struct ([agent_traits.hpp:34-61](../agent/agent_traits.hpp#L34-L61)). The session logic only ever sees `OsDebugEvent`. This is how it stays free of `windows.h`, and how the mock can script events.

### 3.3 One debug thread, and a command queue

Because of rule 2, `DebugSessionT` owns **one dedicated thread** that runs `DebugLoopMain`. But requests from the adapter ("set a breakpoint", "read memory") arrive on the TCP server's thread. The bridge is `RunOnDebugThread` ([debug_session.inl:80-95](../agent/debug_session.inl#L80-L95)):

```cpp
void RunOnDebugThread(std::function<void()> fn) {
    PendingCommand cmd;            // lives on the CALLER's stack
    cmd.fn = std::move(fn);
    push &cmd onto m_cmdQueue; notify the debug thread;
    wait until cmd.done;           // caller blocks here
}
```

The debug thread runs queued commands in `DrainCommands` ([debug_session.inl:97-118](../agent/debug_session.inl#L97-L118)) and marks each one done. Every public method follows the same shape. For example `SetBreakpoint` ([debug_session.inl:1732-1773](../agent/debug_session.inl#L1732-L1773)) is `RunOnDebugThread([&]{ ...actual work... })`. As a result, **all session state is touched only by the debug thread**, so most of it needs no locks.

### 3.4 The loop

Here is [DebugLoopMain](../agent/debug_session.inl#L138-L291) with the edge cases removed:

```text
while not shutdown:
    DrainCommands()                         # run any queued adapter requests
    if not attached: sleep up to 20 ms; continue
    if not WaitForEvent(ev, 15 ms): continue        # timeout: go service commands again
    HandleDebugEvent(ev, &continueStatus, &shouldPause)
    if ev is ProcessExited: ... cleanup, maybe end session ...; continue
    if shouldPause:
        WaitWhilePaused()                   # keep running commands until someone says "resume"
        ContinueEvent(pausedPid, pausedTid, continueStatus)
    else:
        ContinueEvent(ev.pid, ev.tid, continueStatus)   # not interesting: resume immediately
```

The 15 ms timeout on `WaitForEvent` exists so that the loop can still service commands when the target is running and producing no events. `Pause`, for instance, has to run on this thread.

`WaitWhilePaused` ([debug_session.inl:120-136](../agent/debug_session.inl#L120-L136)) is where "time is frozen". The process stays suspended because `ContinueEvent` hasn't been called. Meanwhile the loop keeps draining commands, so the adapter can read memory, read registers and set breakpoints. It exits when a command sets `m_resumeRequested`. `Continue`, `SingleStep` and `StepRange` all end by setting it.

### 3.5 Deciding what each event means

`HandleDebugEvent` ([debug_session.inl:293-884](../agent/debug_session.inl#L293-L884)) is a big `switch`. It produces two outputs: the continue status, and whether to pause and wait for the user. Along the way it emits **events** to the adapter (Phase 6) through `EmitEvent`.

- **ProcessCreated** ([L301-344](../agent/debug_session.inl#L301-L344)): creates a `ProcessRecord`, records the first thread, inspects the EXE's PE header, and emits `EvtModuleLoad`.
- **ThreadCreated / ThreadExited**: updates the thread table and emits an event.
- **DllLoaded** ([L374-416](../agent/debug_session.inl#L374-L416)): inspects the DLL and emits `EvtModuleLoad`. **If the DLL is a target**, it also emits `EvtStopped(TargetDllLoaded)` and pauses. This is the **micro-pause**: the DLL is mapped but its `DllMain` hasn't run yet. The adapter uses this moment to bind breakpoints, then immediately continues. That is why a breakpoint inside `DllMain` works.
- **DllUnloaded** ([L418-455](../agent/debug_session.inl#L418-L455)): forgets every breakpoint inside the DLL's address range (Phase 4.7).
- **DebugOutput**: reads the string from target memory and emits `EvtOutput`.
- **Exception** ([L474-879](../agent/debug_session.inl#L474-L879)): breakpoints and single-steps are Phases 4 and 5. For everything else:
  - Known harmless first-chance exceptions are passed back with `NotHandled` and no stop ([L834-848](../agent/debug_session.inl#L834-L848)). These are `0x406D1388` (thread naming), `0xE06D7363` (a C++ `throw`, which the program may well `catch`), and `0x40010006`/`0x4001000A` (`OutputDebugString`).
  - Other first-chance exceptions **outside a target DLL** are passed back too ([L850-854](../agent/debug_session.inl#L850-L854)). The game's own code can handle its own exceptions.
  - Anything left over (a first-chance exception inside the target DLL, or any second-chance exception) stops with `StopReason::Exception`.

### 3.6 What the agent remembers

[debug_session.hpp:78-146](../agent/debug_session.hpp#L78-L146) defines the state. For each process (`ProcessRecord`) the agent keeps:

- `threads`: thread ID → handle
- `modules`: base address → `ModuleInfo` (name, size, PDB path, GUID, age, `isTarget`, `isExeImage`, and the hybrid code map)
- `breakpoints`: address → `BreakpointRecord` (Phase 4)
- step bookkeeping, all prefixed `range*` and `rearm*` (Phases 4–5)
- `suspendedThreads`: threads the agent froze itself, so it can unfreeze exactly those

Processes are stored in `m_processes` (pid → record). There is a map for each process because one session can debug a launcher and its children at the same time (Phase 11).

### 3.7 Recognizing modules: the PE inspector

The debug event for a DLL load gives only a base address and a file handle. [pe_inspector.cpp](../agent/pe_inspector.cpp) reads the PE headers **out of the target's memory** to find:

1. The name. It tries the export directory first ([L109-118](../agent/pe_inspector.cpp#L109-L118)), then the file handle's path, then the mapped file name. As a last resort it uses the PDB filename with `.dll` substituted (for zero-export DLLs under Wine).
2. The CodeView record: PDB path, GUID and age ([L138-175](../agent/pe_inspector.cpp#L138-L175)).
3. Whether the image is an EXE rather than a DLL (`isExeImage`: the `IMAGE_FILE_DLL` header flag is clear).
4. **(ARM64EC, in progress)** The *code map* of a hybrid image ([L177-189](../agent/pe_inspector.cpp#L177-L189), parsed by [pe_hybrid.hpp](../protocol/pe_hybrid.hpp)): a list of `CodeRange`s saying which parts of the image are x64 code and which are native ARM64 code. It is empty for an ordinary x64 DLL. Phase 4.9 explains why the agent needs it.

The agent then decides whether this module is a **target** by comparing its name, case-insensitively, against the `targetDlls` list sent by the adapter ([debug_session.inl:904-919](../agent/debug_session.inl#L904-L919)). An empty list means "everything is a target", which ValkyrieDbg calls *unfiltered mode*.

**B28: an EXE is never a target.** Some Wine builds (Proton ARM64EC) map a child's `.exe` into the *parent* process during `CreateProcess`. The parent then gets a `LOAD_DLL` event for an image that never runs there. In unfiltered mode that image used to count as a target, so it got a micro-pause, and the stopOnEntry breakpoint was bound inside it. The breakpoint then vanished with the mapping. Now `isTarget` is forced off for EXE images ([debug_session.inl:382](../agent/debug_session.inl#L382)), and the adapter forgets its stopOnEntry breakpoint when the module that held it unloads, so the real child gets armed instead.

### Try it

1. Read [unit_tests.cpp `AgentFixture`](../tests/unit_tests.cpp#L186-L241). It scripts a fake process start and loader breakpoint into the mock backend, then calls `session.Launch`. Map each scripted event to a case in `HandleDebugEvent`.
2. Read `TestAgent_BenignExceptionSuppressionAndDllUnloadPurge` in [unit_tests.cpp](../tests/unit_tests.cpp#L1069) and predict, before reading its `CHECK`s, which continue disposition each exception should get.

<details>
<summary><b>Check yourself</b></summary>

1. *What exactly keeps the target frozen while you look at variables?* The agent has not called `ContinueDebugEvent` for the current event. It is sitting in `WaitWhilePaused`.
2. *Why can't the TCP thread just call `m_backend.ContinueEvent` itself?* Only the thread that created or attached the debuggee may call the debug-event functions, so all such calls are funneled to the debug thread.
3. *Why does the loop use a 15 ms timeout instead of waiting forever for events?* So it can run queued commands such as `Pause` while the target runs and produces no events.
4. *A C++ `throw` happens inside the game's EXE and is caught. Does the user see a stop?* No. `0xE06D7363` on first chance is in the benign list, and the exception is also outside the target DLL.
5. *Why stop at "DLL loaded" if the user didn't ask to?* To bind pending breakpoints before any of the DLL's code, including `DllMain`, runs. The adapter continues immediately afterward.
</details>

---

## Phase 4 — Breakpoints

**Goal:** Understand software breakpoints completely: setting, hitting, resuming past them, hiding them from memory reads, and the race conditions that arise with many threads.\
**Time:** 75 minutes.

### 4.1 The trick

To stop at address `A`:

1. Save the original byte at `A`.
2. Write `0xCC` (`int3`) there.
3. When any thread executes `A`, the CPU raises `EXCEPTION_BREAKPOINT` (`0x80000003`). The OS freezes the process and tells the debugger, and the debugger looks up `A` in its breakpoint table.

The breakpoint is **in the code itself**, so it costs nothing until it's hit, and it works on every thread.

### 4.2 Setting a breakpoint

[SetBreakpoint](../agent/debug_session.inl#L1732-L1773) saves the original bytes (`PrepareBreakpointRecord`), writes the opcode (`OpcodeFor(rec)`, which is `Arch::BreakpointBytes()` for x64 code), and stores a `BreakpointRecord` ([debug_session.hpp:95-105](../agent/debug_session.hpp#L95-L105)):

```cpp
struct BreakpointRecord {
    uint32_t id;
    uint64_t address;
    std::array<std::byte, kMaxBpSize> originalBytes;  // what we overwrote (room for the largest opcode)
    uint8_t size;      // how many bytes were patched: 1 for 0xCC, 4 for ARM64 BRK
    bool native;       // patched with the ARM64 opcode (Phase 4.9)
    std::span<const std::byte> Original() const;  // the first `size` bytes of originalBytes
    bool isInternal;   // the debugger itself wants a stop here (step-out, entry point)
    bool userVisible;  // the user set a breakpoint here
    bool active;       // the opcode is currently written
};
```

Every place that removes a breakpoint writes back `Original()`. Every place that (re)installs one writes `OpcodeFor(record)`. So the record alone decides how many bytes are involved.

The actual write is `Win32ProcessBackend::PatchCode` ([win32_process_backend.hpp:166-183](../agent/win32_process_backend.hpp#L166-L183)). It makes four calls because of facts from Phase 0:

1. `VirtualProtectEx(... PAGE_EXECUTE_READWRITE ...)`: code pages aren't writable, so this temporarily allows writing.
2. `WriteProcessMemory`: writes the byte.
3. `VirtualProtectEx(... oldProt ...)`: restores the original permission.
4. `FlushInstructionCache`: the CPU may have already cached the old instruction bytes, and this forces it to see the new ones.

### 4.3 Hitting a breakpoint

In the exception handler, a `0x80000003` at an address that is in `proc->breakpoints` and `active` is one of ours ([debug_session.inl:521-623](../agent/debug_session.inl#L521-L623)). The handler:

- Sets the thread's IP back to the breakpoint address (`Arch::SetIp(regs, excAddr)`). After an `int3`, the instruction pointer reported in the context can point *past* the `0xCC` byte, depending on the OS or emulator. Writing it back explicitly means "resume here" always means "execute the real instruction at `A`".
- Clears any leftover Trap Flag and resumes threads the agent had suspended (both explained in Phase 5).
- Emits `EvtStopped` with reason `Breakpoint` (user) or `InternalBreakpoint` (debugger's own), then pauses.

`EmitStopped` ([L1260-1293](../agent/debug_session.inl#L1260-L1293)) attaches the thread's full register set to the event. The adapter then doesn't need a separate `GetRegs` round trip before drawing the call stack.

### 4.4 Resuming past a breakpoint: the re-arm dance

Here is a puzzle. The thread is stopped at `A`, and `A` contains `0xCC`. If we just continue, it executes `0xCC` again and stops forever. If we remove the breakpoint, we lose it. The solution, in [Continue](../agent/debug_session.inl#L1429-L1466):

```text
1. Write the original byte back at A.             (breakpoint temporarily gone)
2. Suspend every OTHER thread in the process.     (so none of them can run past A unnoticed)
3. Arm a single step on this thread.              (x64: set the Trap Flag; see ArmSingleStep)
4. Remember: rearmBpAddr = A, rearmThreadId = this thread, rearmResumeAfter = true.
5. Resume.
   ... the thread executes the real instruction at A ...
6. CPU raises SINGLE_STEP (0x80000004).
7. Handler sees rearmBpAddr: writes 0xCC back at A, resumes the other threads,
   and continues silently.                                  (debug_session.inl:703-718)
```

Without step 2, another thread could execute `A` during the short window when the breakpoint is missing, and the user would never see that hit.

A related race: what if another thread **already** hit `0xCC` at `A` *before* step 1, and its event is waiting in the OS queue? When the agent gets to it, `A` holds the original byte again. The handler spots this case (`rearmBpAddr == excAddr` and a different thread, [L533-538](../agent/debug_session.inl#L533-L538)), rewinds that thread's IP to `A` (already done at [L528-531](../agent/debug_session.inl#L528-L531)), and continues it silently. That thread then executes the real instruction.

> **The central lesson of multi-threaded debugging.** Windows delivers debug events one at a time, but several threads can hit exceptions at almost the same moment. By the time you process the second event, *you have already changed the world* in response to the first. A large share of ValkyrieDbg's bug fixes (stale breakpoints, B26, the Detach drain) come from this.

### 4.5 Hiding breakpoints from memory reads

If the adapter reads memory that contains a breakpoint, it should see the **original** code, not `0xCC`. Otherwise disassembly, memory views and anything else that inspects code would be corrupted. [ReadMemory](../agent/debug_session.inl#L1812-L1845) reads the real bytes, then overwrites each active breakpoint's bytes in the result with `originalBytes`. This loop handles multi-byte breakpoints too ([L1830-1841](../agent/debug_session.inl#L1830-L1841)).

### 4.6 Two owners for one address: reference counting

The same address can be wanted by the user (a breakpoint on a line) **and** by the debugger (for example a temporary "step out" breakpoint on the return address). If step-out finishes and removes "its" breakpoint, the user's breakpoint must survive.

`BreakpointRecord` therefore has two flags, `userVisible` and `isInternal`. [RemoveBreakpoint](../agent/debug_session.inl#L1775-L1810) clears only the flag for the caller's role. It writes the original byte back only when *both* flags are clear. The adapter passes `isInternal=true` when removing its own breakpoints. This was bug **B12**, and the unit test [TestAgent_BreakpointPatchMaskAndRefCount](../tests/unit_tests.cpp#L276-L301) checks it.

### 4.7 Stale hits after removal

Suppose the user removes a breakpoint at `A` while another thread's hit on `A` is still queued. When the queued event arrives, `A` isn't in the table any more, so it would look like a genuine `int3` written into the program. To recognize this case, every removal records the address in `recentlyRemovedBreakpoints`. When a `0x80000003` arrives for such an address and the byte there is **no longer** `0xCC`, the agent rewinds IP and continues silently ([L651-673](../agent/debug_session.inl#L651-L673)). If the byte *is* `0xCC`, the program really contains an `int3` (for example a `__debugbreak()` call), and it is reported as a breakpoint ([L675-699](../agent/debug_session.inl#L675-L699)). An x64 `int3` leaves IP *after* itself, so continuing just runs on. An ARM64 `BRK` leaves IP *on* itself, so for native code the agent first moves IP past the 4 bytes. Otherwise continuing would hit the same `BRK` forever.

When a DLL unloads, its code is gone and the same addresses may later hold a *different* DLL. So the agent drops every breakpoint record in `[base, base + imageSize)` ([L429-437](../agent/debug_session.inl#L429-L437)). The adapter marks those breakpoints unverified, so they bind again automatically if the DLL is reloaded (Phase 7).

### 4.8 The initial breakpoint, and why handler order matters

When a debugger is attached, Windows deliberately executes one `int3` in each new process, during loader startup. When attaching, Windows creates a thread that runs `DbgUiRemoteBreakin`, which also does an `int3`. ValkyrieDbg uses the first such breakpoint per process (`sawInitialBreakpoint`) as `Entry` for the root process. For a child process that is itself a target EXE, it is a `TargetDllLoaded` micro-pause ([L625-649](../agent/debug_session.inl#L625-L649)).

The `EXCEPTION_BREAKPOINT` branch checks its cases in a **fixed order**, and the order is an invariant ([CLAUDE.md](../CLAUDE.md), [HANDOFF.md §4.5](../HANDOFF.md)):

1. `pauseRequested`: this is the user's Pause (Phase 5).
2. A known, active breakpoint.
3. `!sawInitialBreakpoint`: the OS's initial breakpoint.
4. A recently removed address: a stale hit, rewind and continue.
5. Otherwise: a real `int3` in the program.

Why must 2 come before 3? When *attaching* to a running game, a worker thread can hit one of our breakpoints before the OS's attach breakpoint arrives. If step 3 came first, that real breakpoint hit would be mistaken for the initial breakpoint and swallowed.

### 4.9 Two kinds of code in one process (ARM64EC, in progress)

On an ARM64 Windows device (or Winlator on Android), an **ARM64EC** process mixes two kinds of machine code. Some of it is x64 code, run by an emulator. The rest is native ARM64 code compiled to interoperate with it. A *hybrid* DLL can contain both. The OS shows the debugger every thread through the ordinary x64 `CONTEXT`, even while the thread runs native code. Native registers are mapped onto x64 slots: `x0` is `RCX`, `sp` is `RSP`, `fp` is `RBP`, and so on, with a few registers carried in the legacy x87 area (`X64Regs::x87Low`/`x87High`, which is why `kProtocolVersion` went to 4).

So ValkyrieDbg doesn't treat ARM64EC as a separate architecture. It keeps `Arch = X64Arch` and asks, **per address**, what kind of code lives there. The answer comes from the module's code map (Phase 3.7) through `IsNativeCodeAt` ([debug_session.inl:1011-1023](../agent/debug_session.inl#L1011-L1023)). Two rules follow:

- **The opcode is chosen per address.** In native code a `0xCC` doesn't trap. It silently overwrites the low byte of a 4-byte ARM64 instruction and corrupts it. So `PrepareBreakpointRecord` ([L1034-1040](../agent/debug_session.inl#L1034-L1040)) sets `native`, and `OpcodeFor` ([L1025-1031](../agent/debug_session.inl#L1025-L1031)) returns the 4-byte `BRK #0xF000` for it. The stale-hit check (4.7) compares against the same per-address opcode.
- **No Trap Flag in native code.** Under Wine/FEX, setting TF on a thread that is in native code makes the thread silently exit. Phase 5.7 shows how the agent single-steps there instead.

### Try it

1. Walk through [TestAgent_BreakpointPatchMaskAndRefCount](../tests/unit_tests.cpp#L276-L301) line by line. For each `CHECK`, find the line of [debug_session.inl](../agent/debug_session.inl) that makes it pass.
2. Run the deferred-breakpoint end-to-end case: `python tools\run_all_tests.py "07." --jobs 1`.

<details>
<summary><b>Check yourself</b></summary>

1. *Why is `FlushInstructionCache` needed after patching?* The CPU may still hold the old instruction bytes in its instruction cache.
2. *During the re-arm dance, why suspend the other threads?* While the original byte is temporarily restored, another thread could execute it and miss the breakpoint.
3. *Where does the single-step exception from the re-arm dance get handled?* In the `kExcCodeSingleStep` branch, the `rearmBpAddr != 0 && ev.tid == proc->rearmThreadId` block ([L703-733](../agent/debug_session.inl#L703-L733)).
4. *The user sets a breakpoint at the same address as a pending step-out breakpoint, then step-out completes. What happens to the byte at that address?* It stays `0xCC`. Removing the internal role leaves `userVisible` set.
5. *How does the agent tell a stale queued hit from a genuine `__debugbreak()`?* The address is in `recentlyRemovedBreakpoints` **and** the byte there is no longer `0xCC`.
</details>

---

## Phase 5 — Stepping and Pause

**Goal:** Understand single-instruction stepping, source-line stepping (F10/F11), step-out (Shift+F11), and Pause, including the split of work between agent and adapter.\
**Time:** 90 minutes. This is the most intricate logic in the codebase.

### 5.1 The hardware primitive: the Trap Flag

Setting bit 8 of `EFLAGS` (the Trap Flag, `0x100`) tells the CPU to raise a **single-step exception** (`0x80000004`) after executing exactly one instruction. The flag is then cleared automatically. So "step one instruction" means: set TF in the thread's context, continue, and wait for `0x80000004`. That is [SingleStep](../agent/debug_session.inl#L1468-L1524), which also does the re-arm dance if the thread is sitting on a breakpoint. Every place in the agent that wants "one more instruction" calls `ArmSingleStep` rather than setting TF directly. For x64 code it just sets TF. Section 5.7 covers the case where it can't.

### 5.2 From instructions to source lines

A source line usually compiles to several instructions, sometimes with `call`s among them. The PDB records, for every line, the address range of its instructions (Phase 8). To step one line:

- **Step Into (F11):** step instructions until the IP is on a *different* line.
- **Step Over (F10):** the same, but if an instruction is a `call`, run the whole called function at full speed instead of stepping through it.
- **Step Out (Shift+F11):** run until the current function returns to its caller.

### 5.3 Agent-side `StepRange`

The adapter looks up the current line's range `[rangeStart, rangeEnd)` and the enclosing function's range `[funcStart, funcEnd)`, then sends **one** `StepRange` request ([StartLineStep, dap_server.inl:186-218](../adapter/dap_server.inl#L186-L218)). The agent ([StepRange, debug_session.inl:1526-1594](../agent/debug_session.inl#L1526-L1594)) stores these in the `ProcessRecord`, optionally freezes other threads, arms a single step and resumes.

Each single-step exception is then handled **inside the agent** ([L735-813](../agent/debug_session.inl#L735-L813)):

```text
on SINGLE_STEP for the stepping thread:
    ip, sp = current registers
    if step-over AND we just executed a CALL:            (see 5.4)
        put an internal breakpoint on the return address
        resume ALL threads at full speed                  -> wait for that breakpoint
    if ip still inside [rangeStart, rangeEnd) and < kRangeStepBudget (4096) steps:
        if the next instruction is a REP string op:       (B33, see below)
            put an internal breakpoint after it, run at full speed
        else:
            arm another single step, continue silently    (no message to the adapter)
    else:
        stop and report SingleStep to the adapter
```

A typical line of 10–40 instructions therefore costs one network round trip instead of 40. This is why F10 stays at a few milliseconds even through Wine.

**B33: `rep` string instructions.** One x64 instruction can do a million iterations: `rep stosb` is how a large `memset` is often compiled. Under TF it traps once *per iteration*, so stepping over such a line took a million exceptions. Now, before arming the next step, the agent asks `Arch::RepeatedStringOpLength` whether the next instruction is a `rep`-prefixed string op. If it is, `TrySkipRepeatedStringOp` ([L1183-1209](../agent/debug_session.inl#L1183-L1209)) puts an internal breakpoint right after it and lets it run at full speed. That breakpoint is handled like the return breakpoint of 5.4.

### 5.4 Detecting a `call` correctly

How do you know the instruction you just stepped was a `call`? The obvious test, "RSP went down", is wrong. A prologue's `sub rsp, 0x180` also lowers RSP without any call. The agent requires all of these ([L752-774](../agent/debug_session.inl#L752-L774)):

- The IP is now outside the function, **or** exactly at the function's start (a recursive call to itself).
- `sp + 8 == previous sp`: exactly one 8-byte push happened, which is the return address.
- The 8 bytes at `[sp]` are an address **inside the current function**. A return address must point back into the caller.

If all three hold, the agent installs an **internal breakpoint at the return address** (`InstallInternalBp`, [L1042-1064](../agent/debug_session.inl#L1042-L1064)), remembers `rangeCallSp`, and resumes all threads at full speed.

On ARM64 the stack test doesn't work. `BL` (ARM64's call) pushes nothing; it puts the return address in the link register. So for native code the instruction decoder (5.7) reports "this was a call, returning to X" through `lastStepCallRet`, and the agent uses that instead of `sp + 8` and `[sp]`.

When that return breakpoint is hit ([L540-600](../agent/debug_session.inl#L540-L600)), three situations are possible:

- **Recursion:** if the hit has `sp < rangeCallSp`, it is a *deeper* copy of the same function returning to the same address. The agent steps past it (re-arm dance) and keeps waiting.
- **Another thread** hit the temporary breakpoint: the agent steps that thread past it silently.
- **The stepping thread, at the right depth:** the agent removes the breakpoint. If the IP is still inside the original line (for example `a(); b();` on one line), it keeps stepping. Otherwise it reports `SingleStep`.

### 5.5 The adapter's step state machine

The adapter adds a second layer on top. [HandleNext](../adapter/dap_server.inl#L1071-L1104) and [HandleStepIn](../adapter/dap_server.inl#L1106-L1139) record where the step started (file, line, SP, function) in `m_step*` fields and call `StartLineStep`. When the agent reports a stop, `HandleAgentStopped` section 3 ([L1640-1787](../adapter/dap_server.inl#L1640-L1787)) decides whether the step is really finished:

- **StepOver:** if the stop landed in a callee, the adapter puts its own breakpoint on the return address read from `[RSP]` and continues. This is a safety net for cases the agent didn't catch, such as a line with no range information. If the stop is still on the starting line and in the same frame, it starts another `StepRange`, because a line can own several separate address ranges. Otherwise it reports `stopped(reason="step")`.
- **StepIn:** keeps stepping while the line hasn't changed.
- **StepOut** ([HandleStepOut, L1141-1186](../adapter/dap_server.inl#L1141-L1186)): unwinds two frames (Phase 9) to find the caller's return address, sets an **internal** breakpoint there, and continues. A hit from a deeper recursive frame (`sp <= startRsp`) or from another thread is continued past ([L1670-1687](../adapter/dap_server.inl#L1670-L1687)). For native ARM64 frames that test can't work either, because SP doesn't change across `BL`. The adapter compares against the *unwound caller's* SP instead (`m_stepOutCallerSp`).
- **Limits (B33).** Each agent `StepRange` request runs at most `kRangeStepBudget` = 4096 instructions, then reports back (logging `range_step_limit_reached` at info level). The adapter keeps re-issuing `StepRange` while the thread is still on the starting line, bounded by **wall-clock time** rather than a count: `--step-timeout <seconds>`, default 10, 0 for no limit ([dap_server.hpp:24-29](../adapter/dap_server.hpp#L24-L29)). A long one-line loop therefore finishes, and a line that never finishes (`while (!flag) {}`) still gives control back. In that case the adapter prints "Step stopped inside line N" to the Output window.

Any *other* stop (a real breakpoint, an exception, a pause) cancels the step mode and removes the temporary breakpoint ([L1789-1797](../adapter/dap_server.inl#L1789-L1797)).

### 5.6 Two bugs that teach the rules

**B26: always clear the Trap Flag when a step is cancelled.** Suppose a step is in progress, so TF is set on thread T, and another thread's breakpoint hit (already queued) is reported instead. The step is abandoned. If TF stays set on T, then as soon as the user continues, T raises a single-step exception that no part of the debugger is expecting. It is passed to the program as unhandled, and the program crashes. Hence `ClearRangeStep` explicitly clears TF on the stepping thread ([L1211-1240](../agent/debug_session.inl#L1211-L1240)), and also cancels any software step (5.7), the breakpoint path clears it too ([L604-607](../agent/debug_session.inl#L604-L607)), and `Continue` clears a stray TF ([L1452-1458](../agent/debug_session.inl#L1452-L1458)).

**B27: a step that starts without symbols stops after one instruction.** If the thread is in code with no PDB (say, inside `ntdll`), there is no line range. The adapter falls back to a plain single step, and because `hasStartLine` is false it reports a stop right away ([L1714](../adapter/dap_server.inl#L1714), [L1748-1754](../adapter/dap_server.inl#L1748-L1754)). It doesn't keep stepping inside OS exception-dispatch code.

### 5.7 Single-stepping native code without a Trap Flag (ARM64EC, in progress)

Phase 4.9 said that TF must never be set on a thread in native ARM64 code under Wine/FEX. Yet stepping needs "stop after one instruction". The answer is **software single-step**, the technique debuggers use on CPUs without a trap flag. [ArmSingleStep](../agent/debug_session.inl#L1110-L1164) does it:

1. Read the instruction at IP. `ReadOriginalCode` returns the bytes *without* any of our breakpoints, so the decoder doesn't see a `BRK` we planted.
2. Work out every address it could go to next with `arm64::DecodeSuccessors` ([arm64_decode.hpp](../protocol/arm64_decode.hpp)). For most instructions that is just `ip + 4`. A conditional branch has two successors. `BR x5` or `RET` jumps to the address held in a register, read through `Arch::Arm64EcGpr`.
3. Plant a temporary internal `BRK` on each successor (`softStepAddrs`, at most 4) and remember which thread is stepping (`softStepTid`).
4. Resume. The first planted `BRK` that the stepping thread reaches is converted, at the top of the exception handler ([L482-504](../agent/debug_session.inl#L482-L504)), into an ordinary single-step event. From there the logic of 5.3–5.4 runs unchanged.

Two details. If a *different* thread runs into one of these temporary `BRK`s, it is continued and executes the real instruction once the `BRK` is removed. And return addresses on Android may carry a pointer-authentication signature in their top bits, which `VaMaskFor` strips before a `BRK` is planted there. Every place that used to clear TF now also calls `CancelSoftStep` ([L1095-1105](../agent/debug_session.inl#L1095-L1105)), which is the B26 rule for this kind of step.

### 5.8 Pause (Break All)

Pause can't use a breakpoint, because we don't know where the threads are. Windows offers `DebugBreakProcess`, which **creates a new thread** in the target whose only job is to execute `int3`. The agent sets `pauseRequested` and calls it ([Pause, L1596-1627](../agent/debug_session.inl#L1596-L1627)). The resulting breakpoint is classified as `Pause`, because that check comes first (Phase 4.8).

The thread that stopped is that useless injected thread. So the adapter chooses a better thread to show you ([L1806-1855](../adapter/dap_server.inl#L1806-L1855)):

1. A thread whose current IP is in code with symbols (your DLL); otherwise
2. A thread whose call stack, unwound up to 8 frames, passes through code with symbols. A typical case is a thread blocked in `WaitForSingleObject` called from your DLL, which is exactly what you want to see when investigating a deadlock.

**B22, Pause during a micro-pause.** If you press Pause during one of the agent's invisible internal stops (`TargetDllLoaded`, `Entry`), the adapter would simply continue and your Pause would be lost. The agent records `m_pendingBreakOnResume` ([L1603-1609](../agent/debug_session.inl#L1603-L1609)) and calls `DebugBreakProcess` right after the continue ([L208-222](../agent/debug_session.inl#L208-L222)).

### Try it

1. Read [TestAgent_StepRangePrologAndRecursiveCallOver](../tests/unit_tests.cpp#L753). It scripts single-step events with carefully chosen RSP values. For each scripted step, predict whether the agent continues stepping, installs a return breakpoint, or stops.
2. Run `python tools\run_all_tests.py "02." --jobs 1` (F10 through `main`'s prologue) and look in the log for `step_start` entries with `useStepRange: true`.

<details>
<summary><b>Check yourself</b></summary>

1. *Why doesn't "RSP decreased" prove a `call` happened?* Prologues and `alloca` lower RSP without calling anything.
2. *Why check that the return address points into the current function?* A real `call` from this function must return into it. That rules out other ways RSP can drop by exactly 8 bytes (for example a `push`) when the IP happens to be outside the function.
3. *In a recursive function, how does the agent avoid stopping when an inner call returns?* It compares the stack pointer at the return-breakpoint hit with `rangeCallSp`. A smaller SP means a deeper frame.
4. *What crashes the target if TF is not cleared after a cancelled step?* An unexpected single-step exception that the debugger passes on as unhandled.
5. *Why does Pause need special thread selection?* The thread that actually stopped is the one `DebugBreakProcess` injected. It's not running your code.
</details>

---

## Phase 6 — The wire: agent ↔ adapter protocol and threading

**Goal:** Understand the binary protocol, how requests are matched to responses, which threads exist on each side and why, and the TCP performance trap the design avoids.\
**Time:** 45 minutes.

### 6.1 Frames

Everything sent between adapter and agent is a **frame**: a 16-byte header followed by a payload ([wire_protocol.hpp:116-123](../protocol/wire_protocol.hpp#L116-L123)):

```cpp
#pragma pack(push, 1)              // no padding: exact byte layout on the wire
struct FrameHeader {
    uint32_t magic;        // 0x57444247 "WDBG": sanity check
    uint16_t type;         // MsgType: Hello, SetBreakpoint, EvtStopped, ...
    uint16_t flags;        // 0 = request or event, 1 = response
    uint32_t seq;          // request number; response echoes it; events use 0
    uint32_t payloadSize;
};
```

Payloads are built with `ByteWriter` and parsed with `ByteReader` ([L178-290](../protocol/wire_protocol.hpp#L178-L290)): little-endian integers, and strings sent as a `u32` length followed by the bytes. There is no schema file. **The writer on one side and the reader on the other must list fields in the same order.** For example, `EvtStopped` is written in [EmitStopped](../agent/debug_session.inl#L1279-L1292) and read in [ProcessAgentEvent](../adapter/dap_server.inl#L1463-L1477).

Message types ([L53-81](../protocol/wire_protocol.hpp#L53-L81)):

- **Requests (adapter → agent, numbers 1–16)**, each answered by one response: `Hello`, `Launch`, `Attach`, `Continue`, `SingleStep`, `StepRange`, `Pause`, `Terminate`, `Detach`, `SetBreakpoint`, `RemoveBreakpoint`, `ReadMemory`, `WriteMemory`, `GetRegs`, `ListThreads`, `ListModules`.
- **Events (agent → adapter, numbers 100–107)**, sent unprompted: `EvtModuleLoad`, `EvtModuleUnload`, `EvtStopped`, `EvtThreadCreate`, `EvtThreadExit`, `EvtProcessExit`, `EvtOutput`, `EvtDiagLog`.

### 6.2 Threads on the agent side

```text
main thread:   TcpServerT::Run  -> accept()  -> HandleClient loop:
                 read frame -> DispatchRequest -> session.Xxx(...)  [blocks in RunOnDebugThread]
                 -> write response frame
debug thread:  DebugLoopMain    -> ... EmitEvent -> callback -> server.SendEvent(...)
```

Both threads write to the same socket. `m_sendMtx` ([tcp_server.hpp:38](../agent/tcp_server.hpp#L38)) makes sure a response and an event never interleave their bytes. The server accepts **one client at a time**. If the adapter disconnects while a debuggee is attached, `OnClientDisconnected` terminates the debuggee, so the agent is clean for the next session ([debug_session.inl:1724-1730](../agent/debug_session.inl#L1724-L1730)).

### 6.3 Threads on the adapter side, and the deadlock the design avoids

```text
DAP thread:      DapServerT::Run -> read DAP request -> handler -> m_client->SetBreakpoint(...)
                                                                    [SendRpc: send, then WAIT]
reader thread:   TcpClient::ReaderLoop -> read frame
                    response? -> find waiting call by seq, wake it
                    event?    -> callback -> DapServerT::EnqueueAgentEvent (just queues it)
event worker:    DapServerT::EventWorkerLoop -> ProcessAgentEvent -> may call RPCs too
```

[SendRpc](../adapter/tcp_client.cpp#L149-L206) gives each request a new `seq`, registers a `PendingCall` in `m_pending[seq]`, sends the frame, and waits on a condition variable. [ReaderLoop](../adapter/tcp_client.cpp#L101-L147) is the **only** thread that reads the socket. When it reads a response, it wakes whichever call has that `seq`.

Why a separate event worker? Handling an agent event often requires RPCs. For example, on `EvtStopped(TargetDllLoaded)` the adapter sends `SetBreakpoint` several times and then `Continue`. If the reader thread handled events itself, it would send an RPC and then wait for a response that **only the reader thread can read**: a deadlock. So the reader just queues events, and the worker processes them in order ([dap_server.inl:1213-1237](../adapter/dap_server.inl#L1213-L1237)). Because processing is in order, the adapter always finishes `EvtModuleLoad` (loading the PDB) before it handles the `EvtStopped(TargetDllLoaded)` that follows it.

### 6.4 The single-`send()` rule

Every frame is built in one buffer and written with one `send()` call ([tcp_server.cpp:96-122](../agent/tcp_server.cpp#L96-L122), [tcp_client.cpp:177-188](../adapter/tcp_client.cpp#L177-L188)). This is a **critical invariant**. Here is why.

Two TCP features interact badly. **Nagle's algorithm** (on the sender) holds back a small packet while an earlier small packet hasn't been acknowledged. **Delayed ACK** (on the receiver) waits up to about 40 ms on Linux before acknowledging, hoping to combine the ACK with a reply. If the header and payload go out as two `send()`s, the payload can sit for about 40 ms on every RPC. Under WSL2 this made a stack trace take 1,233 ms. With coalesced sends (and `TCP_NODELAY`, [tcp_server.cpp:75-76](../agent/tcp_server.cpp#L75-L76)) plus the adapter's caches (Phase 7), it takes a few milliseconds.

### 6.5 Adding a new RPC: checklist

1. Add the `MsgType` value and its name in [wire_protocol.hpp](../protocol/wire_protocol.hpp), and bump `kProtocolVersion` (currently 4). The bump matters: since **B30** the adapter refuses to talk to an agent whose `Hello` reports a different version ([dap_server.inl:490-508](../adapter/dap_server.inl#L490-L508)). It fails the `launch` with "deploy ValkAgent.exe and dbg_adapter.exe from the same build", instead of silently misreading every frame whose layout changed. Changing the layout of an existing struct, such as `X64Regs` or `ModuleInfo`, needs a bump too.
2. Add a public method on `DebugSessionT` whose body runs inside `RunOnDebugThread`.
3. Add a `case` in [`TcpServerT::DispatchRequest`](../agent/tcp_server.cpp#L171) that reads the payload, calls the method, and writes the response.
4. Add a typed method to `TcpClient` ([tcp_client.hpp](../adapter/tcp_client.hpp), [tcp_client.cpp](../adapter/tcp_client.cpp)) and the pass-through in `TcpAgentClient` ([win32_adapter_traits.hpp](../adapter/win32_adapter_traits.hpp)).
5. Add it to `AgentClientConcept` ([adapter_traits.hpp](../adapter/adapter_traits.hpp)) **and** to `MockAgentClient` ([mock_adapter_components.hpp](../tests/mock_adapter_components.hpp)). The `static_assert`s will tell you if you forget.
6. Write a unit test and an end-to-end case.

<details>
<summary><b>Check yourself</b></summary>

1. *How does the adapter know which response belongs to which request?* By `seq`. The agent echoes the request's `seq` in its response, and events use `seq = 0` with `flags = 0`.
2. *Why can't `TcpClient::ReaderLoop` call `SetBreakpoint` itself?* It would wait for a response that only it can read. The result is deadlock.
3. *What happens on the agent if the adapter process is killed mid-session?* `HandleClient` sees the socket close and calls `OnClientDisconnected`, which terminates the debuggee so the agent is ready for a new client.
4. *Why does splitting a frame into two `send()` calls cost about 40 ms?* Nagle's algorithm holds the second segment until the first is acknowledged, and the receiver's delayed ACK holds the acknowledgement for up to about 40 ms.
</details>

---

## Phase 7 — DAP: how Visual Studio talks to the adapter

**Goal:** Understand the Debug Adapter Protocol, the startup handshake, how breakpoints become "verified", how stops are reported, and the per-stop caches.\
**Time:** 60 minutes.

### 7.1 DAP in one paragraph

The **Debug Adapter Protocol** is a JSON protocol that Microsoft defined so that any editor can talk to any debugger. It has three message kinds. **Requests** come from the editor (`{"type":"request","command":"next","arguments":{...}}`), each **response** echoes the request's `seq` as `request_seq`, and **events** are sent by the adapter unprompted (`stopped`, `breakpoint`, `output`, `exited`, `terminated`). Messages travel over stdin/stdout, each preceded by a `Content-Length: N\r\n\r\n` header ([dap_transport.hpp](../adapter/dap_transport.hpp)). ValkyrieDbg includes its own small JSON library ([json.hpp](../adapter/json.hpp)).

The adapter's main loop ([Run, dap_server.inl:256-321](../adapter/dap_server.inl#L256-L321)) reads one request at a time and dispatches it by command name ([L390-414](../adapter/dap_server.inl#L390-L414)). Unknown commands get a success response, which keeps Visual Studio happy.

### 7.2 The startup handshake

```text
Visual Studio                    dbg_adapter                          ValkAgent
     | initialize ------------------> | capabilities
     | <----------------- response ---|
     | launch {program,args,targetDlls,port,stopOnEntry,symbolPaths,...}
     | -----------------------------> | [start agent?] connect, Hello ---> |
     |                                | Launch(program,...) -------------> | CreateProcess(DEBUG_PROCESS)
     |                                | <------------------- ok ---------- |
     | <---- launch response ---------|
     | <---- event: initialized ------|
     |                                | <--- EvtModuleLoad(exe), ... ----- | (loader running)
     |                                | <--- EvtStopped(Entry) ----------- | initial breakpoint
     |                                |   (hold: wait for configurationDone)
     | setBreakpoints(file A) ------->| resolve lines -> nothing loaded yet
     | <-- verified:false "Pending" --|
     | configurationDone ------------>| bind what we can; if stopOnEntry,
     |                                | arm internal BP at main()
     |                                | Continue -----------------------> |
```

Relevant code: [HandleLaunchOrAttach](../adapter/dap_server.inl#L429-L564), the `Entry` handling ([L1557-1593](../adapter/dap_server.inl#L1557-L1593)), and [HandleConfigurationDone](../adapter/dap_server.inl#L757-L803).

Two details of the "[start agent?] connect, Hello" step. **B30:** if the `Hello` reports a protocol version other than the adapter's own, the launch fails right there (6.5). **B29:** when the adapter starts a local `ValkAgent.exe` itself, it puts the agent in a Windows *job object* with `KILL_ON_JOB_CLOSE` ([win32_adapter_traits.hpp:37-93](../adapter/win32_adapter_traits.hpp#L37-L93)). If the adapter dies (Visual Studio crashes, a test harness kills it), the kernel closes the job and kills the agent with it. Before this, an orphaned agent could hold the port and keep its EXE locked against the next build. `SILENT_BREAKAWAY_OK` keeps the *debuggees* out of the job, so a detached game keeps running.

Why hold at `Entry`? Visual Studio sends breakpoints *after* `initialized` and finishes with `configurationDone`. Without the hold, the program could race past code before its breakpoints arrived. If `Entry` arrives after `configurationDone`, the adapter skips the hold ([L1573-1591](../adapter/dap_server.inl#L1573-L1591)).

**stopOnEntry** ([TryArmEntryPointBreakpoint, L730-755](../adapter/dap_server.inl#L730-L755)) arms an *internal* breakpoint at `main`, `wmain`, `WinMain` or `wWinMain` from the PDB, or at the PE entry point if there is no PDB. When that breakpoint is hit, the adapter reports `stopped` with `reason: "step"` ([L1610-1638](../adapter/dap_server.inl#L1610-L1638)), because Visual Studio's DebugAdapterHost automatically continues on `"entry"`. If the root EXE is a launcher (not a target) and `followChildren` is on, the entry breakpoint is armed in the first *child* target EXE instead.

### 7.3 Breakpoints: pending, verified, rebound

The adapter stores breakpoints by normalized source path ([dap_server.hpp:69-78](../adapter/dap_server.hpp#L69-L78)):

```cpp
struct PendingSourceBp {
    uint32_t dapId;                  // the id Visual Studio knows
    std::string sourcePath;
    uint32_t requestedLine, actualLine;
    std::vector<std::pair<uint32_t, uint64_t>> boundSites;   // (pid, address) list
    bool verified;
};
```

- [HandleSetBreakpoints](../adapter/dap_server.inl#L566-L669): DAP always sends the **complete list** for one file. So the adapter removes all old agent breakpoints for that file, then resolves each line with `ResolveSourceLineAll` (Phase 8). One line can produce **several** addresses (inlined copies, the same DLL in two processes), and each one becomes an agent breakpoint. If nothing resolves (the DLL isn't loaded yet), the breakpoint is returned as `verified: false` with the message "Pending target DLL load".
- [RebindAllPendingBreakpoints](../adapter/dap_server.inl#L1239-L1346) runs at `configurationDone` and at every `TargetDllLoaded` micro-pause. It retries every breakpoint, adds sites not already bound, and sends a DAP `breakpoint` event with `reason: "changed"` when one becomes verified. That is how the red hollow circle turns solid in Visual Studio.
- On `EvtModuleUnload` ([L1412-1461](../adapter/dap_server.inl#L1412-L1461)), sites inside the unloaded range are dropped and the breakpoint becomes unverified again. The next load rebinds it. This adapter-side reset pairs with the agent-side purge from Phase 4.7.

### 7.4 Reporting a stop, and what Visual Studio asks next

[HandleAgentStopped](../adapter/dap_server.inl#L1529-L1906) turns agent stop reasons into DAP:

| Agent `StopReason` | Adapter action |
|---|---|
| `Entry` | hold or continue (7.2); never shown directly |
| `TargetDllLoaded` | rebind breakpoints, maybe arm a child entry breakpoint, continue; never shown |
| `InternalBreakpoint` / `SingleStep` during a step | step state machine (Phase 5.5) |
| `Breakpoint` | `stopped` `reason:"breakpoint"` |
| `Pause` | pick a useful thread (Phase 5.8), `reason:"pause"` |
| `Exception` | `reason:"exception"` with readable text (e.g. "First-chance Access Violation (0xc0000005) reading location ...") |

After a `stopped` event, Visual Studio typically sends: `threads` → `stackTrace(threadId)` → `scopes(frameId)` → `variables(variablesReference)` → more `variables` as you expand things, and `evaluate` for hovers and watches.

DAP uses **integer handles** that are valid only until the next resume:

- `frameId`: one per stack frame returned by `stackTrace` ([L849-903](../adapter/dap_server.inl#L849-L903)).
- `variablesReference`: each frame gets two scope handles, Locals and Registers (numbers 1–999). Each expandable value (a struct, pointer or array) gets a handle numbered 1000 or higher from the symbol engine.

### 7.5 Caches, and why they're cleared on every resume

While the target is stopped, nothing in it changes, so the adapter caches aggressively ([dap_server.hpp:210-219](../adapter/dap_server.hpp#L210-L219)):

- **Registers per thread**, pre-filled from the registers that come with `EvtStopped`.
- **Memory in 4 KB pages** ([ReadMemoryCached, L100-157](../adapter/dap_server.inl#L100-L157)). Unwinding and variable formatting make many small reads, and most land in a page that's already cached.
- **Frames and computed locals**, so `evaluate` can reuse the locals list.

`ClearStoppedCaches` ([L805-819](../adapter/dap_server.inl#L805-L819)) wipes all of them, and is called before every continue or step. Forgetting to clear them would show stale values after the program runs.

### 7.6 Visual Studio specifics

- The VSIX ([LaunchConfig.cs](../vsix/LaunchConfig.cs)) writes a launch JSON with `"adapter"` (the path to `dbg_adapter.exe`), `"adapterArgs"` (`--log-dir ...`), and a configuration of `"type": "wine-dll-dbg"`. It then runs the `DebugAdapterHost.Launch` command.
- The launch JSON **must** include `languageMappings` with the C++ language GUID `3A12D0B7-C26C-11D0-B442-00A0244A1DD2`. Without it, Visual Studio never sends `setBreakpoints` for `.cpp` files.
- The Debug-menu command placement in the VSCT file uses `guidVSDebugGroup` / `IDM_DEBUG_MENU`.

### Try it

Write a 20-line Python script that imports `DapClient` from [tools/e2e_test.py](../tools/e2e_test.py), launches `test_host.exe` with `stopOnEntry: True`, waits for `stopped`, prints the `stackTrace`, sends `next` three times, and prints the line after each step. Use [tc01](../tools/run_all_tests.py#L151-L163) as the template.

<details>
<summary><b>Check yourself</b></summary>

1. *Why does `setBreakpoints` remove old agent breakpoints for the file first?* DAP sends the full set for a file each time, so the new list replaces the old one.
2. *A breakpoint was set before the DLL loaded. Which adapter function binds it, and when?* `RebindAllPendingBreakpoints`, during the `TargetDllLoaded` micro-pause.
3. *Why is `stopOnEntry` reported as `"step"`?* Visual Studio's DebugAdapterHost auto-continues on `"entry"`.
4. *What would go wrong if `ClearStoppedCaches` were skipped on `continue`?* The next stop would show old register, memory and variable values.
</details>

---

## Phase 8 — Symbols: PE files, PDBs and the DIA SDK

**Goal:** Understand how the adapter finds and loads a PDB, and how it answers the two basic questions: "which line is this address?" and "which address is this line?".\
**Time:** 60 minutes.

### 8.1 The DIA SDK, loaded without registration

**DIA** (Debug Interface Access) is Microsoft's library for reading PDBs. It ships with Visual Studio as `msdia140.dll` and exposes **COM** interfaces (`IDiaDataSource`, `IDiaSession`, `IDiaSymbol`, ...). COM libraries are normally *registered* system-wide (`regsvr32`, which needs admin rights) and created with `CoCreateInstance`.

ValkyrieDbg avoids registration ([dia_symbols.cpp:153-196](../adapter/dia_symbols.cpp#L153-L196)). It calls `LoadLibraryW` on the `msdia140.dll` next to `dbg_adapter.exe`, then `GetProcAddress("DllGetClassObject")` to get the class factory, then calls `CreateInstance(IID_IDiaDataSource)`. That is what `CoCreateInstance` does internally, minus the registry lookup. The build copies `msdia140.dll` beside the adapter.

### 8.2 Finding and verifying the PDB

When an `EvtModuleLoad` arrives for a **target** module ([OnModuleLoad, L307-405](../adapter/dia_symbols.cpp#L307-L405)):

1. [FindPdbCandidates](../adapter/dia_symbols.cpp#L198-L232) builds a list of PDB files to try. First comes the exact PDB path recorded in the DLL's CodeView record (the path at link time). Then come the `symbolPaths` directories joined with the PDB *filename*, which matters when the target runs elsewhere and the link-time path doesn't exist. The launched program's own directory is added to `symbolPaths` automatically ([dap_server.inl:453-455](../adapter/dap_server.inl#L453-L455)). Every existing candidate is kept, so a stale copy early in the list can't hide a matching one later.
2. For each candidate: `loadDataFromPdb`, `openSession`, then **`put_loadAddress(base)`**. That last call tells DIA where the module sits in the target's memory, so all addresses DIA returns are absolute.
3. Compare the PDB's GUID and age with those from the PE header. **B31:** on a mismatch the candidate is **rejected** and the next one is tried. A PDB from a different build would give wrong line numbers and wrong variables without any visible error. If no candidate matches, the module runs without symbols, and the Output window says "PDB REJECTED: GUID/Age mismatch", naming the file it rejected.
4. Load the module's `.pdata` unwind table (Phase 9).

Modules that are not targets get no PDB. In call stacks they appear as `module.dll+0x1234`. This keeps startup fast when a game loads hundreds of system DLLs.

Modules are keyed by **`(pid, baseAddress)`** ([L403](../adapter/dia_symbols.cpp#L403)). Under Wine, a launcher and its child often both load at `0x140000000`, so the base alone is not unique.

### 8.3 Address → source location

[ResolveAddress](../adapter/dia_symbols.cpp#L651-L706):

1. Find the module containing the address.
2. `findSymbolByVA(va, SymTagFunction)` gives the function's name, start address and length. The step logic uses start and length as `funcStart` and `funcEnd`.
3. `findLinesByVA(va, 1)` gives the line number and source file.
4. Cache the result per address.

[GetLineRangeForAddress](../adapter/dia_symbols.cpp#L708-L818) returns the start and length of the line record containing an address. That is the `[rangeStart, rangeEnd)` used by `StepRange`.

### 8.4 Source line → addresses

The reverse direction is harder. [ResolveSourceLineAll](../adapter/dia_symbols.cpp#L425-L526):

- **Two passes over file names.** Pass 1 matches the full normalized path, which tells apart two different `shared_util.cpp` files in two DLLs (the test harness has exactly this). Pass 2 matches only the filename, for when the build machine's path differs from the one Visual Studio sends.
- **Forward snapping.** If you click on a blank or comment line, no code exists there. The resolver probes `line, line+1, ... line+15` and stops at the first line that has code, like native Visual Studio. Results are **bounds-checked** to `[line, line+15]`, because DIA can otherwise return a line far away (in `/O2` builds, over 100 lines into an unrelated function).
- **Inlined code.** `findInlineeLinesByLinenum` also finds places where the line was inlined into other functions, so a breakpoint in a `__forceinline` helper stops in every copy.
- All matches across all loaded modules and processes are returned. The adapter sets one agent breakpoint per site.

Related: [ResolveFunction](../adapter/dia_symbols.cpp#L538) handles function breakpoints by name, and [ResolveEntryPoint](../adapter/dia_symbols.cpp#L592-L649) finds `main` for `stopOnEntry`.

### Try it

From a VS Developer Command Prompt:

```bat
dumpbin /headers build\bin\Debug\fake_d3d12.dll | findstr /i "image base"
dumpbin /headers build\bin\Debug\fake_d3d12.dll | findstr /i "RSDS Format"
```

The second command shows the CodeView record: GUID, age and PDB path. That is exactly what [pe_inspector.cpp](../agent/pe_inspector.cpp#L138-L175) extracts. Then set a breakpoint on a comment line in [fake_d3d12.cpp](../test_harness/fake_d3d12.cpp) through your Phase 7 script and look at `actualLine` in the response.

<details>
<summary><b>Check yourself</b></summary>

1. *Why does the adapter call `put_loadAddress`?* So DIA reports absolute addresses in the target process instead of offsets from the image's preferred base.
2. *The game runs on Linux and its PDB path is `C:\build\x\d3d12.pdb`, which doesn't exist on your Windows box. How does the adapter still find symbols?* It searches `symbolPaths` (plus the program's directory) for `d3d12.pdb`.
3. *Why can one source breakpoint produce several agent breakpoints?* Inlined copies, multiple compilands, or the same DLL loaded in several processes.
4. *What is the +15 bound for?* It snaps breakpoints from blank lines forward, while preventing a jump into unrelated code far away.
</details>

---

## Phase 9 — Stack unwinding on x64

**Goal:** Understand how the adapter builds a call stack from nothing but the top frame's registers and the target's memory.\
**Time:** 60 minutes.

### 9.1 The problem

When a thread stops, you know its registers: `RIP` is in `Inner`. To show `Outer` and *its* caller, you must find each return address on the stack and also the caller's `RSP` and saved registers at that point. On 32-bit x86, functions conventionally saved `EBP` in a chain, so you could follow the chain. **x64 MSVC code usually doesn't use a frame pointer**, so there is no chain to follow.

### 9.2 Windows' solution: `.pdata` and unwind codes

Every x64 PE contains a table, the `.pdata` section, of **RUNTIME_FUNCTION** entries. Each entry is `{ beginRva, endRva, unwindInfoRva }` and covers one non-leaf function. The unwind info (in `.xdata`) lists the prologue's operations as **unwind codes**, each tagged with the prologue offset at which it happened. To unwind is to *undo the prologue*:

| Unwind code | Prologue did | Unwinder does |
|---|---|---|
| `UWOP_PUSH_NONVOL` (0) | `push reg` | `reg = [rsp]; rsp += 8` |
| `UWOP_ALLOC_LARGE` (1) / `ALLOC_SMALL` (2) | `sub rsp, N` | `rsp += N` |
| `UWOP_SET_FPREG` (3) | `lea rbp, [rsp+off]` | `rsp = rbp - off` |
| `UWOP_SAVE_NONVOL` (4) / `_FAR` (5) | `mov [rsp+off], reg` | `reg = [base + off]` |
| `UWOP_SAVE_XMM128` (8) / `_FAR` (9) | `movaps [rsp+off], xmmN` | `xmmN = [base + off]` (B32) |
| `UWOP_PUSH_MACHFRAME` (10) | CPU pushed an interrupt frame | read the saved `RIP`/`RSP` from it |

After undoing the prologue, `[rsp]` is the return address. So `rip = [rsp]` and `rsp += 8`, and you are now in the caller with its registers correctly restored. Repeat.

### 9.3 The code

[UnwindOneFrame](../adapter/dia_symbols.cpp#L820-L1051):

1. Find the module containing `RIP` and binary-search its `.pdata` for the entry covering the RVA ([L833-845](../adapter/dia_symbols.cpp#L833-L845)).
2. **No entry means a leaf function.** A function that calls nothing and doesn't touch RSP needs no unwind info, so the return address is right at `[rsp]` ([L847-854](../adapter/dia_symbols.cpp#L847-L854)).
3. Read the unwind info (cached per module). **Only undo codes whose prologue offset is ≤ how far into the function the IP is** (`prologOffset = rva - beginRva`, [L889](../adapter/dia_symbols.cpp#L889)). If the thread is stopped in the middle of the prologue, only part of it has happened.
4. If the function uses a frame register, compute the frame base from it first ([L893-914](../adapter/dia_symbols.cpp#L893-L914)). This was the `UWOP_SET_FPREG` fix: saved-register offsets are relative to the frame base, not to the current RSP.
5. Apply the codes ([L916-1031](../adapter/dia_symbols.cpp#L916-L1031)). **B32:** the XMM save codes are applied too ([L991-1015](../adapter/dia_symbols.cpp#L991-L1015)). `XMM6`–`XMM15` are non-volatile (Phase 0), so a caller that keeps a `double` in `XMM6` gets it back after the call. Before this fix, the unwinder only skipped over these codes, so caller frames showed the *callee's* XMM values, and float locals further up the stack read wrong. Only the low 64 bits of each XMM register travel over the wire (`X64Regs::xmmLow`), which covers scalar `float` and `double`.
6. **Chained unwind info** (flag `0x04`): large functions can split their unwind data into pieces. The unwinder follows the chain ([L1033-1040](../adapter/dia_symbols.cpp#L1033-L1040)), treating chained parts as fully executed.
7. Pop the return address ([L1044-1049](../adapter/dia_symbols.cpp#L1044-L1049)).

[UnwindStack](../adapter/dia_symbols.cpp#L1053-L1080) repeats this. Two details:

- For caller frames it resolves the source line of **`rip - 1`** ([L1064-1067](../adapter/dia_symbols.cpp#L1064-L1067)). The return address points at the instruction *after* the `call`, which may already belong to the next line, or even to the next function if the `call` was the last instruction.
- It stops when unwinding fails or makes no progress.

**Native ARM64 frames (ARM64EC, in progress).** If the code map (Phase 3.7) says the RVA is native ARM64 code, `UnwindOneFrame` hands the frame to [UnwindArm64Frame](../adapter/dia_symbols.cpp#L788-L818) instead ([L829](../adapter/dia_symbols.cpp#L829)). ARM64 has its own unwind format: 8-byte `.pdata` entries, found in a hybrid image through the load config's `ExtraRFETable`. Those entries are decoded by [arm64_unwind.hpp](../adapter/arm64_unwind.hpp). The idea is the same, undoing the prologue, but the codes differ. For example, a leaf function's return address is in the link register, not on the stack. Each `UnwoundFrame` records whether it is native (`arm64`), which later decides how its locals and registers are read (Phase 10).

All memory reads go through the `ReadMemFn` callback, which the adapter routes to the 4 KB page cache (Phase 7.5). A 20-frame stack touches a few stack pages and unwind-info pages, and nearly all reads after the first few are cache hits.

### Try it

```bat
dumpbin /unwindinfo build\bin\Debug\fake_d3d12.dll > unwind.txt
```

Find the entry for `DrawInstanced` (search its RVA from `dumpbin /symbols` or the `.map`, or just browse). Read its unwind codes, then trace by hand what `UnwindOneFrame` would do if the thread were stopped at the breakpoint line inside it.

<details>
<summary><b>Check yourself</b></summary>

1. *Why can't the debugger just follow `RBP` like on 32-bit x86?* Optimized x64 code doesn't keep `RBP` as a frame-pointer chain.
2. *What does a missing `.pdata` entry tell the unwinder?* The function is a leaf, so the return address is at `[rsp]`.
3. *Why compare unwind-code offsets with the current offset into the function?* If execution stopped partway through the prologue, only the operations already performed may be undone.
4. *Why look up `rip - 1` for caller frames?* The return address can belong to the next line or function. `rip - 1` is inside the `call` instruction.
</details>

---

## Phase 10 — Local variables, types and expressions

**Goal:** Understand how "show me `rec.vertexCount`" becomes memory reads and formatting.\
**Time:** 45 minutes.

### 10.1 Where does a variable live?

For every local variable and parameter, the PDB records a **location**, which may differ at different instruction addresses in optimized code. [GetFrameLocals](../adapter/dia_symbols.cpp#L1420-L1512) handles three kinds ([L1462-1484](../adapter/dia_symbols.cpp#L1462-L1484)):

| DIA location | Meaning | How the value is obtained |
|---|---|---|
| `LocIsRegRel` | "at register + offset", e.g. `[RSP+0x40]` | address = that frame's register + offset, then read memory |
| `LocIsEnregistered` | "the value *is* register X" (common at `/O2`, e.g. a `double` in `XMM0`) | take the register's value directly |
| `LocIsStatic` | a global or `static` | fixed address from the PDB |

The register values come from **that frame's** registers, which is why the unwinder restores non-volatile registers for every frame. [ResolveRegValue](../adapter/dia_symbols.cpp#L1099-L1137) maps DIA's CodeView register IDs (including 8-, 16- and 32-bit sub-registers and the low half of XMM registers) to fields of `X64Regs`. For a native ARM64 frame (`frame.arm64`), the same numbers mean different registers, because `CV_ARM64_*` IDs overlap the `CV_AMD64_*` ones. So `ResolveRegValue` switches to `arm64::CvArm64RegValue`, which finds each ARM64 register in its ARM64EC slot of `X64Regs` **(ARM64EC, in progress)**.

Two details that matter for correctness:

- **Live ranges.** It asks `findChildrenExByVA(..., frame.rip)` ([L1435](../adapter/dia_symbols.cpp#L1435)), meaning "variables and locations valid *at this instruction*". At `/O2` a variable may live in `XMM0` here and on the stack elsewhere. Asking without the address returns a stale stack slot.
- **Shadowing.** Nested `{ }` blocks are separate scopes (`SymTagBlock`). The code collects the innermost block containing the IP first and keeps the first occurrence of each name ([L1492-1509](../adapter/dia_symbols.cpp#L1492-L1509)), so an inner `int i` hides an outer `i`, as in C++.

### 10.2 Formatting by type

[FormatTypedValue](../adapter/dia_symbols.cpp#L1206) unwraps typedefs while keeping the typedef's name for display. It then switches on the kind of type:

- **Base types:** `bool`, `char` (shown as `65 ('A')`), `float`, `double`, signed and unsigned integers.
- **Pointers**, `char*` and `wchar_t*` strings, **arrays**, **enums**, **bitfields**.
- **Structs and classes (UDTs):** shown as a summary with a `variablesReference` handle so Visual Studio can expand them.

Expandable values are registered with `RegisterExpandable` (handle numbers from 1000 up). When you expand a value, Visual Studio sends `variables(handle)` and [ExpandVariableHandle](../adapter/dia_symbols.cpp#L1514) lists the fields, base classes (shown as `[BaseName]`) and array elements by reading memory at the stored address with the stored type. Handles are reset on every resume.

### 10.3 Expressions

[EvaluateExpression](../adapter/dia_symbols.cpp#L1670) is deliberately small. It understands **member-access paths**: `var`, `a.b`, `p->field`, `arr[3]`, `this->m_pso.debugName`. It splits the text on `.`, `->` and `[...]`, then looks up the first token:

1. among the frame's locals;
2. as a member of `this`, including inherited members (implicit `this->`);
3. as a global or static in the module.

Then it walks each following token by expanding the previous value. There is no arithmetic, no casts and no function calls.

### 10.4 The Registers scope

The second scope in each frame shows CPU registers. The adapter just calls `Arch::ForEachDisplayRegister` ([dap_server.inl:976-994](../adapter/dap_server.inl#L976-L994)). Supporting a new CPU only means providing that function in its `Arch` type. For a native ARM64 frame, if the arch has the optional `ForEachArm64EcDisplayRegister` hook (Phase 2.5), the scope is named "Registers (ARM64EC)" and lists `PC`, `SP`, `FP`, `LR` and the `X` registers that the ARM64EC context can represent, instead **(ARM64EC, in progress)**.

<details>
<summary><b>Check yourself</b></summary>

1. *A `double` parameter at `/O2` shows the wrong value even though the debugger reads its stack slot correctly. What is the likely cause, and how does the code avoid it?* The value lives in an XMM register at this instruction. `findChildrenExByVA` with the current IP returns the live location.
2. *For a variable in the **caller** frame stored relative to `RSP`, which RSP is used?* The unwound RSP for that frame, not the top thread's RSP.
3. *Can you evaluate `a + 1`?* No. Only member-access paths are supported.
</details>

---

## Phase 11 — The hard cases: multi-process, detach, Wine and Android

**Goal:** Understand the features that make this debugger work on real games rather than toy programs.\
**Time:** 45 minutes.

### 11.1 Launchers and child processes

Games are often started by a *launcher* EXE that spawns the real game and may then exit. With `DEBUG_PROCESS`, Windows makes the debugger the debugger of every descendant too. Consequences throughout the code:

- Every message and every map carries a **pid**. Modules and breakpoints are keyed by `(pid, address)`, because two EXEs can occupy the same address in different processes.
- A child process's initial breakpoint becomes a `TargetDllLoaded` micro-pause if its EXE is a target, so breakpoints bind before its `main` runs ([debug_session.inl:637-647](../agent/debug_session.inl#L637-L647)).
- When the last process exits, the session would normally end. But a **fast launcher** may exit a few milliseconds *before* Windows delivers the child's creation event. So when the process list becomes empty while following children, the agent waits up to 150 ms for a child to appear before declaring the session over. This is **B23**, at [L164-190](../agent/debug_session.inl#L164-L190).
- `CleanupProcess` removes one process and keeps the session alive for the others ([L1295-1321](../agent/debug_session.inl#L1295-L1321)).

### 11.2 Detaching without killing the game

**Detach** means stopping debugging but leaving the program running. The naive version (restore all bytes, then call `DebugActiveProcessStop`) crashes the target. Debug events that are **already queued**, such as a sibling thread's hit on a `0xCC` that has just been removed, or an in-flight attach-breakpoint thread, become real unhandled `int3` exceptions once no debugger is attached. Windows then kills the process with `0x80000003`.

[Detach](../agent/debug_session.inl#L1665-L1722), together with the loop's detach tail ([L223-277](../agent/debug_session.inl#L223-L277)), does this instead (**B9**):

1. Restore every breakpoint's bytes and add each address to `recentlyRemovedBreakpoints`.
2. Clear the Trap Flag on every thread and resume any threads the agent suspended.
3. Continue the current event.
4. **Drain** queued events for up to 150 ms: rewind IP for stale `0xCC` hits, absorb a pending initial breakpoint, and close file handles.
5. `DebugSetProcessKillOnExit(FALSE)`, then `DebugActiveProcessStop` for each pid.

### 11.3 Wine

Wine reimplements the Windows API on Linux, including the debug API. `ValkAgent.exe` runs under Wine like any Windows program, and its `WaitForDebugEvent` calls are answered by Wine. Things that differ:

- **No MSVC debug runtime DLLs.** So everything links the C runtime statically (`/MT[d]`) and embeds debug info (`/Z7`). The root [CMakeLists.txt](../CMakeLists.txt) forces this.
- **Same base address for different EXEs**, which is why the code keys by `(pid, base)`.
- **Paths differ** (`Z:\mnt\c\...` inside Wine versus `C:\...` on Windows), which is why there is filename-only source matching and the `symbolPaths` search.
- **Higher latency per operation**, which is why stepping runs in the agent, sends are coalesced, and the adapter caches.

The test tooling converts paths with `to_wsl_path` / `to_wine_z_path` in [e2e_test.py](../tools/e2e_test.py#L137-L149) and runs Wine through `wsl`.

### 11.4 Android (Winlator) and ARM64EC

The agent also runs on an Android phone inside **Winlator** (a Wine distribution for Android). There, Wine itself is ARM64EC, and x64 code is emulated by **FEX**. The Windows adapter connects through `adb forward tcp:47110 tcp:47110`. Setup quirks are listed in [CLAUDE.md](../CLAUDE.md).

The Wine test tier can target the phone instead of WSL: set `VALK_WINE_TARGET=android` and see [tools/wine_target.py](../tools/wine_target.py). The tests start further agents through one *bootstrap* agent that you start by hand inside Winlator. Some failures there are platform differences rather than debugger bugs. For example, FEX doesn't fault on an integer divide by zero, and `ntdll` frames are native ARM64. Such failures are listed, with their root causes, in `ANDROID_KNOWN_FAILURES` in [run_all_tests.py](../tools/run_all_tests.py), and are reported as XFAIL/XPASS.

**Native ARM64EC (in progress).** One process can mix emulated x64 code and native ARM64 code, and the debugger now handles both. Everything is keyed on the per-address code kind from the module's code map, so the architecture stays `X64Arch`:

| Concern | x64 code | Native ARM64 code | Where |
|---|---|---|---|
| Breakpoint opcode | `0xCC` | `BRK #0xF000` (4 bytes) | Phase 4.9 |
| Single step | Trap Flag | decode + temporary `BRK`s on successors | Phase 5.7 |
| Call detection | `[RSP]` after `sp - 8` | decoder reports `BL`/`BLR` | Phase 5.4 |
| Unwinding | `.pdata`/`.xdata` (x64) | ARM64 `.pdata` via `ExtraRFETable` | Phase 9.3 |
| Locals / registers | `CV_AMD64_*`, "Registers (x64)" | `CV_ARM64_*`, "Registers (ARM64EC)" | Phase 10 |

`tools\build_arm64ec.bat` builds a native ARM64EC agent and ARM64EC versions of the fake DLLs. `VALK_ANDROID_AGENT=arm64ec` and `VALK_WINE_HARNESS=arm64ec` select them in the phone tier. [HANDOFF.md §5](../HANDOFF.md) lists what is done and what remains. One remaining gap: classic ARM64 code that uses `x13`, `x14`, `x18`, `x23`, `x24` or `x28` can't be stepped precisely, because those registers aren't visible through the ARM64EC context.

<details>
<summary><b>Check yourself</b></summary>

1. *Why does the agent wait 150 ms after the last process exits?* A launcher can exit before the OS delivers its child's creation event.
2. *What kills a target that is detached naively?* Queued `int3` hits delivered after detach become unhandled breakpoint exceptions.
3. *Why is the CRT linked statically?* Wine lacks the MSVC debug runtime DLLs, and static linking makes the binaries self-contained.
</details>

---

## Phase 12 — Testing and diagnosing the debugger

**Goal:** Know which kind of test to write for which kind of change, and how to diagnose a failure from logs.\
**Time:** 45 minutes, plus hands-on.

### 12.1 The layers

| Layer | Where | Speed | What it proves |
|---|---|---|---|
| **Unit** (24 C++ tests) | [tests/unit_tests.cpp](../tests/unit_tests.cpp) | ~1.3 s | The agent or adapter logic against scripted fakes. Race conditions can be reproduced exactly. |
| **End-to-end core** (164 Python cases) | [tools/run_all_tests.py](../tools/run_all_tests.py) (01–70), [tools/tests_extended.py](../tools/tests_extended.py) (71–163) | ~20 s with `--jobs 8` | The real adapter, agent and test programs, driven over DAP. |
| **Wine** | `--tier wine` | minutes | The same under WSL2 + Wine, or on an Android phone with `VALK_WINE_TARGET=android` (Phase 11.4) |
| **Matrix** (~1,800 generated) | [tools/tests_matrix.py](../tools/tests_matrix.py) | ~2.5 min | Combinations of features |
| **Soak** | `SOAK_NUMS` in `run_all_tests.py` | longer | Stability and latency over many steps |

### 12.2 How a unit test works

Agent tests use `AgentFixture` ([unit_tests.cpp:186](../tests/unit_tests.cpp#L186)): a real `DebugSessionT<TestX64AgentTraits>` whose backend is `MockProcessBackend`. The test seeds fake memory (`WriteRawMemory`), fake registers (`SetRegs`) and fake modules. It then **pushes scripted debug events** (`PushEvent`), calls public session methods, and asserts on the results:

- bytes in fake memory (`PeekRawByte`) → was `0xCC` patched or restored?
- `GetContinueHistory()` → which disposition did each event get?
- events captured by the `EventCollector` → what was reported to the "adapter"?

This lets a test recreate, deterministically, the "two threads hit at once" situations from Phase 4 that are nearly impossible to trigger reliably in a real process.

Adapter tests use `AdapterFixture` with `MemoryDapTransport` (DAP messages in memory), `MockAgentClient` (records every RPC) and `MockSymbolEngine` (canned frames and variables). **Gotcha:** `DapServerT` sends a DAP response *before* making the agent call (for example, `HandleNext` sends its response and then calls `StartLineStep`). So after a request, wait with the mock's `WaitFor*Count` helpers ([mock_adapter_components.hpp:96-123](../tests/mock_adapter_components.hpp#L96-L123)) before checking `singleStepCalls` and similar fields.

### 12.3 How an end-to-end test works

[`DapClient`](../tools/e2e_test.py#L11-L127) starts `dbg_adapter.exe` as a subprocess, sends DAP requests, and waits for events. A case like [tc01](../tools/run_all_tests.py#L151-L163) is about ten lines. The debug targets are in [test_harness/](../test_harness/): `test_host.exe` loads the fake DLLs with `LoadLibrary`, and its flags trigger scenarios (`--edge 1..22` for tricky C++ types, `--reload-dll`, `--crash`, `--workers N`, ...).

**Pipe hygiene is an invariant.** `DapClient` reads the adapter's stdout and stderr on background threads. If nobody reads a pipe, it fills (about 4 KB on Windows), the adapter blocks writing to it, and everything freezes. Likewise, never give a persistent agent `stderr=subprocess.PIPE` without a reader.

### 12.4 The flight recorder

The adapter always writes a JSON-lines log, `%LocalAppData%\ValkyrieDbg\logs\session_*.jsonl`, keeping the last 10 sessions ([diag_log.hpp](../adapter/diag_log.hpp)). It records every DAP request and response, slow or failed RPCs (over 50 ms), breakpoint binding decisions (`source_bp_bound`, `source_bp_pending`, `deferred_bp_rebound`), PDB loads and rejections (`pdbRejected`, B31), step starts and `line_step_budget_exhausted` (B33), `protocol_version_mismatch` (B30), and agent-side events forwarded as `EvtDiagLog` (`process_created`, `target_dll_loaded`, `bp_patch_failed`, `range_step_limit_reached`, `soft_step_undecodable`, `exception_break`, ...).

```bat
python tools\analyze_log.py %LocalAppData%\ValkyrieDbg\logs --tail 40
```

The VSIX's *Export Diagnostics* creates a zip that the same tool accepts.

### 12.5 Fixing a bug, the house way

1. Reproduce it with a `test_harness` scenario (add a flag to `test_host` if needed).
2. Write a failing test **named with the next bug tag** `B<n>`: a unit test if it's a logic or race issue, an end-to-end case if it's an integration issue.
3. Fix it, and mention `B<n>` in a code comment and in the commit message.
4. Run `unit`, then `smoke`, then `core`. If you touched timing, multi-process or path logic, also run `wine` where available. After agent or stepping changes, run the phone's wine tier in all three agent/DLL combinations (x64/x64, ARM64EC/x64, ARM64EC/ARM64EC; see [CLAUDE.md](../CLAUDE.md)).

### Try it

```bat
python tools\run_all_tests.py --list-counts
python tools\run_all_tests.py --tier smoke --jobs 8
python tools\run_all_tests.py "B26" --jobs 1
```

Then pick any unit test, break the line of production code it protects (for example, remove the TF clearing in `ClearRangeStep`), and watch it fail. Revert. The newer cases 161–163 are good examples of end-to-end regression tests named after their bug tags (B29, B32, B33).

---

## Appendix A — Glossary

| Term | Meaning |
|---|---|
| **Adapter** | `dbg_adapter.exe`. Speaks DAP to Visual Studio and handles symbols. |
| **Agent** | `ValkAgent.exe`. Controls the target with the OS debug API. |
| **Bundle (traits bundle)** | A struct of type aliases that selects the implementations for a logic template (Phase 2). |
| **CodeView / RSDS** | The PE debug-directory record holding the PDB path, GUID and age. |
| **Concept** | A C++20 named compile-time requirement on a type. |
| **Context** | A thread's saved registers. |
| **DAP** | Debug Adapter Protocol: JSON between editor and debugger. |
| **Debug event** | A notification from the OS to the debugger. The process is frozen until it is continued. |
| **DIA** | Debug Interface Access, Microsoft's COM library for reading PDBs (`msdia140.dll`). |
| **Disposition** | Handled or NotHandled: how an exception is continued. |
| **Entry** | The OS's initial breakpoint in the root process. |
| **First / second chance** | Exception delivered before the program's handlers, or after they all declined. |
| **Internal breakpoint** | A breakpoint the debugger sets for itself (step-out, return address, entry). |
| **`int3` / `0xCC`** | The one-byte x64 breakpoint instruction. |
| **Leaf function** | A function with no `.pdata` entry. The return address is at `[RSP]`. |
| **Micro-pause** | The agent's brief internal stop at a target DLL load, used to bind breakpoints. |
| **`.pdata` / unwind codes** | The PE tables that describe how to undo each function's prologue. |
| **PDB** | Program database: symbols, lines, types, locals. |
| **Re-arm** | Restore original byte → single-step → re-patch `0xCC`, to move past a breakpoint. |
| **RVA** | Relative virtual address: offset from a module's base. |
| **StepRange** | The agent RPC that steps until the IP leaves an address range, stepping over calls. |
| **Target DLL** | A module named in `targetDlls`. Gets PDBs, and its load triggers a micro-pause. |
| **Trap Flag (TF)** | `EFLAGS` bit 8. Makes the CPU raise a single-step exception after one instruction. |
| **Unfiltered mode** | `targetDlls` is empty, so every module counts as a target. |
| **`variablesReference`** | A DAP integer handle for something Visual Studio can expand. Valid until the next resume. |

---

## Appendix B — Source files in reading order

| Order | File | Phase |
|---|---|---|
| 1 | [protocol/wire_protocol.hpp](../protocol/wire_protocol.hpp), [protocol/pe_hybrid.hpp](../protocol/pe_hybrid.hpp) | 6 (skim in 1), 3 |
| 2 | [protocol/arch_traits.hpp](../protocol/arch_traits.hpp), then [protocol/arm64_decode.hpp](../protocol/arm64_decode.hpp) once you reach Phase 5.7 | 2, 5 |
| 3 | [agent/agent_traits.hpp](../agent/agent_traits.hpp) | 2, 3 |
| 4 | [agent/win32_process_backend.hpp](../agent/win32_process_backend.hpp) | 3, 4 |
| 5 | [agent/debug_session.hpp](../agent/debug_session.hpp) | 3 |
| 6 | [agent/debug_session.inl](../agent/debug_session.inl): read in this order: lines 80–291, 293–472, 474–884, 957–1321, 1429–1845 | 3, 4, 5, 11 |
| 7 | [agent/pe_inspector.cpp](../agent/pe_inspector.cpp) | 3, 8 |
| 8 | [agent/tcp_server.cpp](../agent/tcp_server.cpp), [agent/main.cpp](../agent/main.cpp) | 6 |
| 9 | [adapter/adapter_traits.hpp](../adapter/adapter_traits.hpp), [adapter/symbol_types.hpp](../adapter/symbol_types.hpp) | 2, 7 |
| 10 | [adapter/tcp_client.cpp](../adapter/tcp_client.cpp) | 6 |
| 11 | [adapter/dap_server.hpp](../adapter/dap_server.hpp), [adapter/dap_server.inl](../adapter/dap_server.inl) | 5, 7 |
| 12 | [adapter/dia_symbols.cpp](../adapter/dia_symbols.cpp): lines 153–535 (Phase 8), 592–1080 (8, 9), 1099–1764 (10) | 8, 9, 10 |
| 13 | [adapter/arm64_unwind.hpp](../adapter/arm64_unwind.hpp) (optional, ARM64EC) | 9 |
| 14 | [tests/mock_process_backend.hpp](../tests/mock_process_backend.hpp), [tests/unit_tests.cpp](../tests/unit_tests.cpp) | 12 |
| 15 | [tools/e2e_test.py](../tools/e2e_test.py), [tools/run_all_tests.py](../tools/run_all_tests.py) | 1, 12 |
| 16 | [vsix/ValkyrieLaunchCommand.cs](../vsix/ValkyrieLaunchCommand.cs), [vsix/LaunchConfig.cs](../vsix/LaunchConfig.cs) | 7 |

---

## Appendix C — Limitations and things to verify

Because this code was AI-written, a reviewer should know where its edges are. These are observations from reading the source while writing this guide. Each is phrased so you can check it against the code. None of them is known to cause a failing test today.

**Fixed since the first edition of this guide** (all in commit `53fb603`):

- *The protocol version was not enforced.* Now the adapter refuses a mismatched agent (**B30**, Phase 6.5).
- *A PDB with a mismatched GUID or age was used anyway.* Now it is rejected and the next candidate is tried (**B31**, Phase 8.2).
- *The unwinder did not restore XMM6–XMM15.* It does now, for the low 64 bits (**B32**, Phase 9.3).
- *Every step stopped mid-line after 256 instructions or 256 adapter rounds.* Now the agent's budget is 4096 instructions per request, `rep` string ops run behind a breakpoint, and the adapter's limit is wall-clock time, set with `--step-timeout` (**B33**, Phase 5).

**Still open:**

1. **`Continue` ignores its thread argument, deliberately.** `DebugSessionT::Continue(uint32_t /*threadId*/)` always continues the thread that raised the current debug event, and all threads run ([debug_session.inl:1425-1466](../agent/debug_session.inl#L1425-L1466)). The comment there explains why: after "switch thread, then F5", the thread selected in the IDE isn't the one sitting on an executed breakpoint (case 158). That matches DAP's `allThreadsContinued: true`, but there is no "continue one thread only".
2. **Register writes are narrow.** `Win32ProcessBackend::SetThreadRegs` writes only `RIP`, `RSP` and `EFLAGS` ([win32_process_backend.hpp:241-255](../agent/win32_process_backend.hpp#L241-L255)). That is enough for the debugger's own needs. Editing a register value from Visual Studio is not supported.
3. **Symbols only for target modules.** Non-target modules get no PDB, so their frames show as `module+offset` and have no locals ([dia_symbols.cpp:314](../adapter/dia_symbols.cpp#L314)).
4. **Only the low half of XMM registers travels.** `X64Regs` carries 64 bits per XMM register, so caller-frame vector values (`__m128` and similar) can't be shown, even after B32. Scalar `float`/`double` are fine.
5. **Feature gaps that are declared honestly:** no conditional breakpoints (`supportsConditionalBreakpoints: false`), exception-breakpoint filters are accepted but ignored (`setExceptionBreakpoints` returns success without doing anything, [dap_server.inl:400](../adapter/dap_server.inl#L400)), and the expression evaluator supports member-access paths only (Phase 10.3).
6. **Linear lookups.** `FindModuleForVA` scans every module, and `ReadMemory` scans every breakpoint to mask it. The new `IsNativeCodeAt` also scans every module, and it runs on every single-step. All of these are fine at current scale but are the first suspects if many modules or breakpoints ever make things slow.
7. **ARM64EC is new code (in progress).** The hybrid breakpoint, soft single-step and ARM64 unwinding paths were uncommitted when this guide was written. Unit tests cover the code map parser, the instruction decoder, the ARM64 unwinder and software single-step against scripted fakes. Against real processes, though, these paths run only on ARM64 hosts (the phone tier), not in the Windows or WSL tiers. [HANDOFF.md §5.2](../HANDOFF.md) lists the known gaps, for example registers that ARM64EC can't represent.

If you confirm or fix any of these, update this appendix.
