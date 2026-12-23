#pragma once

#include "arch_traits.hpp"
#include "wire_protocol.hpp"

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace wdbg {

constexpr uint32_t kExcCodeBreakpoint = 0x80000003u;
constexpr uint32_t kExcCodeSingleStep = 0x80000004u;

enum class OsDebugEventKind : uint8_t {
    None = 0,
    ProcessCreated,
    ProcessExited,
    ThreadCreated,
    ThreadExited,
    DllLoaded,
    DllUnloaded,
    DebugOutput,
    Exception,
};

enum class ContinueDisposition : uint8_t {
    Handled = 0,
    NotHandled = 1,
};

template <typename ProcH, typename ThreadH, typename FileH>
struct OsDebugEvent {
    OsDebugEventKind kind = OsDebugEventKind::None;
    uint32_t pid = 0;
    uint32_t tid = 0;

    // CreateProcess / CreateThread / LoadDll / UnloadDll
    ProcH processHandle{};
    ThreadH threadHandle{};
    FileH fileHandle{};
    uint64_t imageBase = 0;
    uint64_t startAddress = 0;

    // ExitProcess
    uint32_t exitCode = 0;

    // Exception
    uint32_t exceptionCode = 0;
    uint64_t exceptionAddress = 0;
    bool firstChance = true;
    uint64_t excParam0 = 0;
    uint64_t excParam1 = 0;

    // OutputDebugString
    uint64_t debugStringAddr = 0;
    uint32_t debugStringLen = 0;
    bool debugStringUnicode = false;
};

// -----------------------------------------------------------------------------
// ProcessBackend Concept (OS debug primitive abstraction)
// -----------------------------------------------------------------------------
template <typename B, typename Arch>
concept ProcessBackendConcept = requires(
    B& b,
    const std::string& str,
    bool flag,
    uint32_t u32,
    uint32_t& outU32,
    std::string& outStr,
    uint64_t addr,
    std::span<std::byte> outBuf,
    std::span<const std::byte> inBuf,
    size_t& outSize,
    typename B::ProcessHandle hProc,
    typename B::ThreadHandle hThread,
    typename B::FileHandle hFile,
    typename Arch::Registers& mutRegs,
    const typename Arch::Registers& constRegs,
    OsDebugEvent<typename B::ProcessHandle, typename B::ThreadHandle, typename B::FileHandle>& outEv,
    ContinueDisposition disp,
    ModuleInfo& outMod,
    typename B::ProcessHandle& outProc,
    typename B::ThreadHandle& outThread,
    std::vector<ModuleInfo>& outMods,
    std::vector<uint32_t>& outTids,
    ProfThreadWire& outProfThread,
    uint64_t& outU64A,
    uint64_t& outU64B) {
    typename B::ProcessHandle;
    typename B::ThreadHandle;
    typename B::FileHandle;

    { b.Launch(str, str, str, flag, outU32, outU32, outStr) } -> std::same_as<bool>;
    { b.Attach(u32, outU32, outStr) } -> std::same_as<bool>;
    { b.WaitForEvent(outEv, u32) } -> std::same_as<bool>;
    { b.ContinueEvent(u32, u32, disp) } -> std::same_as<bool>;

    { b.ReadMemory(hProc, addr, outBuf, outSize) } -> std::same_as<bool>;
    { b.WriteMemory(hProc, addr, inBuf, outSize) } -> std::same_as<bool>;
    { b.PatchCode(hProc, addr, inBuf, outU32) } -> std::same_as<bool>;

    { b.GetThreadRegs(hThread, mutRegs, flag) } -> std::same_as<bool>;
    { b.SetThreadRegs(hThread, constRegs) } -> std::same_as<bool>;
    { b.SuspendThread(hThread) } -> std::same_as<bool>;
    { b.ResumeThread(hThread) } -> std::same_as<bool>;

    { b.BreakProcess(hProc) } -> std::same_as<bool>;
    { b.TerminateProcess(hProc, u32) } -> std::same_as<bool>;
    { b.DetachProcess(u32) } -> std::same_as<bool>;
    { b.SetKillOnExit(flag) } -> std::same_as<bool>;
    { b.CloseFileHandle(hFile) } -> std::same_as<void>;

    { b.InspectModule(hProc, addr, hFile, outMod) } -> std::same_as<bool>;
    { b.ReadDebugString(hProc, addr, u32, flag, outStr) } -> std::same_as<bool>;

    // Protocol v5: ValkyrieProf monitor-mode primitives (no DEBUG_PROCESS attach)
    { b.CurrentProcessId() } -> std::same_as<uint32_t>;
    { b.LaunchForProfiling(str, str, str, outU32, outProc, outThread, outU32, outStr) } -> std::same_as<bool>;
    { b.OpenForProfiling(u32, outProc, outU32, outStr) } -> std::same_as<bool>;
    { b.CloseProcessHandle(hProc) } -> std::same_as<void>;
    { b.CloseThreadHandle(hThread) } -> std::same_as<void>;
    { b.IsProcessAlive(hProc, outU32) } -> std::same_as<bool>;
    { b.EnumModules(u32, hProc, outMods) } -> std::same_as<bool>;
    { b.EnumThreadIds(u32, outTids) } -> std::same_as<bool>;
    { b.OpenThreadForSampling(u32, outThread) } -> std::same_as<bool>;
    { b.QueryThreadMetadata(hProc, hThread, u32, u32, outProfThread) } -> std::same_as<bool>;
    { b.QueryThreadTimesAndCycles(hThread, outU64A, outU64B) } -> std::same_as<bool>;
    { b.WaitMicros(u32) } -> std::same_as<void>;
};

// -----------------------------------------------------------------------------
// Layered Agent Traits Concepts (acyclic, short-circuiting)
// -----------------------------------------------------------------------------
template <typename T>
concept HasProcessBackend =
    HasArch<T> &&
    requires { typename T::template ProcessBackend<T>; } &&
    ProcessBackendConcept<typename T::template ProcessBackend<T>, typename T::Arch>;

template <typename T>
concept AgentTraits = HasArch<T> && HasProcessBackend<T>;

} // namespace wdbg
