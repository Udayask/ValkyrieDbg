#pragma once

#include "agent_traits.hpp"
#include "arm64_decode.hpp"
#include "wire_protocol.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <queue>
#include <span>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace wdbg {

// B39: Wine creates conhost.exe for a console debuggee as an ordinary child process, so with DEBUG_PROCESS it
// becomes a debuggee (on Windows the console host is never a debug child). Matches the bare image name.
inline bool IsConsoleHostHelper(const std::string& imageName) {
    const size_t slash = imageName.find_last_of("\\/");
    std::string n = imageName.substr(slash == std::string::npos ? 0 : slash + 1);
    for (char& c : n) c = static_cast<char>((c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c);
    return n == "conhost.exe";
}

using EventCallback = std::function<void(MsgType, const std::vector<uint8_t>&)>;

// B33: instructions the agent single-steps for one StepRange request before handing back to the adapter
// (which re-issues while the thread is still on the line, under a wall-clock budget). Was 256.
inline constexpr int kRangeStepBudget = 4096;

template <AgentTraits Traits>
class DebugSessionT {
public:
    using Arch = typename Traits::Arch;
    using Registers = typename Arch::Registers;
    using Backend = typename Traits::template ProcessBackend<Traits>;
    using ProcessHandle = typename Backend::ProcessHandle;
    using ThreadHandle = typename Backend::ThreadHandle;
    using FileHandle = typename Backend::FileHandle;
    using DebugEvent = OsDebugEvent<ProcessHandle, ThreadHandle, FileHandle>;

    explicit DebugSessionT(EventCallback onEvent);
    ~DebugSessionT();

    DebugSessionT(const DebugSessionT&) = delete;
    DebugSessionT& operator=(const DebugSessionT&) = delete;

    // Access stateful backend (e.g. for configuring MockProcessBackend in unit tests)
    Backend& GetBackend() noexcept { return m_backend; }
    const Backend& GetBackend() const noexcept { return m_backend; }

    void Start();
    void Stop();

    bool HandleHello(uint32_t& outPid, bool& outPaused, TargetArch& outArch);
    bool Launch(const std::string& exePath, const std::string& args, const std::string& cwd,
                const std::string& targetDllsCsv, bool followChildren, std::string& outErr);
    bool Attach(uint32_t pid, const std::string& targetDllsCsv, std::string& outErr);
    bool Continue(uint32_t threadId);
    bool SingleStep(uint32_t threadId, bool freezeOthers);
    bool StepRange(uint32_t threadId, uint64_t rangeStart, uint64_t rangeEnd,
                   uint64_t funcStart, uint64_t funcEnd, bool stepOver, bool freezeOthers);
    bool Pause();
    bool Terminate();
    bool TerminateOne(uint32_t pid);  // agent window: kill one debugged process
    bool Detach();
    void OnClientDisconnected();

    bool SetBreakpoint(uint32_t pid, uint64_t address, bool isInternal, uint32_t& outBpId);
    bool RemoveBreakpoint(uint32_t pid, uint64_t address, bool isInternal = false);
    bool ReadMemory(uint32_t pid, uint64_t address, uint32_t size, std::vector<uint8_t>& outData);
    bool WriteMemory(uint32_t pid, uint64_t address, const std::vector<uint8_t>& data);
    bool GetRegs(uint32_t threadId, Registers& outRegs);
    std::vector<ThreadInfo> ListThreads();
    std::vector<ModuleInfo> ListModules();

private:
    struct ThreadRecord {
        uint32_t pid = 0;
        uint32_t tid = 0;
        ThreadHandle handle{};
        uint64_t startAddress = 0;
        bool inNativeOutsideModule = false; // B43: reached dynamic/trampoline code via native ARM64 soft-step
    };

    // Largest BP opcode this arch can patch (x64 0xCC = 1, ARM64 BRK in hybrid ARM64EC images = 4).
    static constexpr size_t kMaxBpSize = [] {
        if constexpr (requires { Arch::kNativeBreakpointSize; }) {
            return Arch::kNativeBreakpointSize > Arch::kBreakpointSize ? Arch::kNativeBreakpointSize
                                                                       : Arch::kBreakpointSize;
        } else {
            return Arch::kBreakpointSize;
        }
    }();

    struct BreakpointRecord {
        uint32_t id = 0;
        uint64_t address = 0;
        std::array<std::byte, kMaxBpSize> originalBytes{};
        uint8_t size = static_cast<uint8_t>(Arch::kBreakpointSize);  // bytes patched at `address`
        bool native = false;  // ARM64EC/ARM64 code in a hybrid image: Arch::NativeBreakpointBytes()
        std::span<const std::byte> Original() const { return {originalBytes.data(), size}; }
        bool isInternal = false;
        bool userVisible = false;
        bool active = false;
    };

    struct ProcessRecord {
        uint32_t pid = 0;
        ProcessHandle hProcess{};
        bool isRootProcess = false;
        bool sawInitialBreakpoint = false;
        bool hasTargetExe = false;
        bool sawTargetDll = false;
        bool pauseRequested = false;

        uint64_t rearmBpAddr = 0;
        uint32_t rearmThreadId = 0;
        bool rearmResumeAfter = false;
        uint32_t userStepThreadId = 0;
        bool rangeStepping = false;
        bool rangeStepOver = false;
        bool rangeFreezeOthers = true;
        uint64_t rangeStart = 0;
        uint64_t rangeEnd = 0;
        uint64_t rangeFuncStart = 0;
        uint64_t rangeFuncEnd = 0;
        uint64_t rangePrevSp = 0;
        uint64_t rangeStartSp = 0;
        uint64_t rangeCallSp = 0;
        uint64_t rangeCallFp = 0;        // B37: FP at a native BL stepped over (recursion vs SP-moving callee)
        bool rangeCallNative = false;    // the call stepped over was a native ARM64 BL/BLR
        bool rangeCallRecursive = false; // ...and it entered the stepping function itself (direct recursion)
        uint64_t rangeTempBpAddr = 0;
        int rangeStepCount = 0;
        // Software single-step (native ARM64EC code, where the x64 Trap Flag cannot be used): temporary BRKs on
        // every successor of the stepped instruction. `softStepOwned[i]` is false when a BP already sat there.
        uint32_t softStepTid = 0;
        uint32_t softStepCount = 0;
        std::array<uint64_t, arm64::Successors::kMax> softStepAddrs{};
        std::array<bool, arm64::Successors::kMax> softStepOwned{};
        uint64_t softStepCallRet = 0;  // stepped instruction was BL/BLR: its return address (ARM64 pushes none)
        uint64_t lastStepCallRet = 0;  // softStepCallRet of the step that just completed (StepRange step-over)
        uint32_t debuggerOnlyExcCount = 0;  // B35: first-chance 0xC0000008/0xC0000235 seen (reported up to a cap)
        std::vector<uint32_t> suspendedThreads;

        std::unordered_map<uint32_t, ThreadRecord> threads;
        std::unordered_map<uint64_t, ModuleInfo> modules;
        std::unordered_map<uint64_t, BreakpointRecord> breakpoints;
        std::unordered_set<uint64_t> recentlyRemovedBreakpoints;
    };

    struct PendingCommand {
        std::function<void()> fn;
        std::mutex doneMtx;
        std::condition_variable doneCv;
        bool done = false;
        const char* what = "cmd";
        uint32_t arg = 0;
        std::atomic<bool> started{false};
    };

    static bool HasHandle(ProcessHandle h) noexcept { return h != ProcessHandle{}; }
    static bool HasThreadHandle(ThreadHandle h) noexcept { return h != ThreadHandle{}; }
    static bool HasFileHandle(FileHandle h) noexcept { return h != FileHandle{}; }

    // B49: `what`/`arg` name the request in the "debug_thread_slow" watchdog diag (sent from the waiting thread).
    void RunOnDebugThread(std::function<void()> fn, const char* what = "cmd", uint32_t arg = 0);
    void DebugLoopMain();
    void DrainCommands();
    void WaitWhilePaused();

    void HandleDebugEvent(const DebugEvent& ev, ContinueDisposition& outContinueStatus, bool& outShouldPause);
    bool DoLaunch(const std::string& exePath, const std::string& args, const std::string& cwd,
                  const std::string& targetDllsCsv, bool followChildren, std::string& outErr);
    bool DoAttach(uint32_t pid, const std::string& targetDllsCsv, std::string& outErr);
    void ParseTargetDllFilter(const std::string& csv);
    bool MatchesTargetFilter(const std::string& dllName) const;
    bool IsAddressInTargetDll(const ProcessRecord& proc, uint64_t addr) const;

    ProcessRecord* ResolveProcess(uint32_t pid);
    ProcessRecord* ResolveProcessForThread(uint32_t tid);

    void SuspendOtherThreads(ProcessRecord& proc, uint32_t activeTid);
    void ResumeSuspendedThreads(ProcessRecord& proc);
    bool PatchBreakpointBytes(ProcessRecord& proc, uint64_t addr, std::span<const std::byte> bytes);
    bool ReadCodeBytes(ProcessRecord& proc, uint64_t addr, std::span<std::byte> outBytes);
    bool IsNativeCodeAt(const ProcessRecord& proc, uint64_t addr, bool outsideModules = false) const;
    static std::span<const std::byte> OpcodeFor(const BreakpointRecord& rec);
    bool PrepareBreakpointRecord(ProcessRecord& proc, uint64_t addr, BreakpointRecord& rec,
                                 bool nativeOutsideModules = false);
    bool InstallInternalBp(ProcessRecord& proc, uint64_t addr, bool nativeOutsideModules = false);
    bool ReadOriginalCode(ProcessRecord& proc, uint64_t addr, std::span<std::byte> out, size_t& outRead);
    bool ArmSingleStep(ProcessRecord& proc, uint32_t tid, ThreadHandle hThread, Registers& regs);
    bool IsSoftStepAddr(const ProcessRecord& proc, uint64_t addr, bool* outOwned = nullptr) const;
    void CancelSoftStep(ProcessRecord& proc);
    void RemoveInternalBp(ProcessRecord& proc, uint64_t addr);
    void ClearRangeStep(ProcessRecord& proc);
    bool TrySkipRepeatedStringOp(ProcessRecord& proc, uint32_t tid, uint64_t ip, Registers& regs);

    void EmitEvent(MsgType type, const ByteWriter& writer);
    void EmitDiag(DiagLevel level, const char* comp, const std::string& msg, const std::string& detailsJson = "");
    void EmitStopped(const StoppedInfo& info);
    void CleanupProcess(uint32_t pid);
    void ResetAllState();

    // Stateful ProcessBackend component wired via Traits
    Backend m_backend{};

    EventCallback m_onEvent;
    std::thread m_thread;
    std::atomic<bool> m_shutdown{false};

    std::mutex m_cmdMtx;
    std::condition_variable m_cmdCv;
    std::queue<PendingCommand*> m_cmdQueue;

    // Debugged session state (owned exclusively by debug loop thread)
    uint32_t m_rootPid = 0;
    bool m_followChildren = true;
    bool m_terminating = false;
    std::atomic<bool> m_attached{false};
    // B49: what the debug thread is doing (wait_event / handle_event / paused / ...), for the watchdog diag.
    std::atomic<const char*> m_dbgPhase{"idle"};
    bool m_isPaused = false;
    bool m_pausedForUser = false;
    bool m_pendingBreakOnResume = false;
    // B39: Wine starts conhost.exe for a console debuggee as a debugged child (never on Windows). It is detached
    // right after its create event is continued, so a user pause can't freeze the debuggee's console host.
    uint32_t m_pendingHelperDetachPid = 0;
    bool m_resumeRequested = false;
    bool m_detachAfterResume = false;
    uint32_t m_pausedPid = 0;
    uint32_t m_pausedTid = 0;
    ContinueDisposition m_continueStatus = ContinueDisposition::Handled;
    uint32_t m_nextBpId = 1;
    std::mutex m_idleMtx;
    std::condition_variable m_idleCv;

    std::vector<std::string> m_targetDllFilters;
    std::unordered_map<uint32_t, std::unique_ptr<ProcessRecord>> m_processes;
    std::unordered_map<uint32_t, uint32_t> m_threadToPid;
};

} // namespace wdbg

#include "debug_session.inl"
