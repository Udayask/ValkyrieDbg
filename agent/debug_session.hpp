#pragma once

#include "wire_protocol.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <windows.h>

namespace wdbg {

using EventCallback = std::function<void(MsgType, const std::vector<uint8_t>&)>;

class DebugSession {
public:
    explicit DebugSession(EventCallback onEvent);
    ~DebugSession();

    DebugSession(const DebugSession&) = delete;
    DebugSession& operator=(const DebugSession&) = delete;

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
    bool Detach();
    void OnClientDisconnected();

    bool SetBreakpoint(uint32_t pid, uint64_t address, bool isInternal, uint32_t& outBpId);
    bool RemoveBreakpoint(uint32_t pid, uint64_t address, bool isInternal = false);
    bool ReadMemory(uint32_t pid, uint64_t address, uint32_t size, std::vector<uint8_t>& outData);
    bool WriteMemory(uint32_t pid, uint64_t address, const std::vector<uint8_t>& data);
    bool GetRegs(uint32_t threadId, X64Regs& outRegs);
    std::vector<ThreadInfo> ListThreads();
    std::vector<ModuleInfo> ListModules();

private:
    struct ThreadRecord {
        uint32_t pid = 0;
        uint32_t tid = 0;
        HANDLE handle = nullptr;
        uint64_t startAddress = 0;
    };

    struct BreakpointRecord {
        uint32_t id = 0;
        uint64_t address = 0;
        uint8_t originalByte = 0;
        bool isInternal = false;
        bool userVisible = false;
        bool active = false;
    };

    struct ProcessRecord {
        uint32_t pid = 0;
        HANDLE hProcess = nullptr;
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
        uint64_t rangePrevRsp = 0;
        uint64_t rangeStartRsp = 0;
        uint64_t rangeCallRsp = 0;
        uint64_t rangeTempBpAddr = 0;
        int rangeStepCount = 0;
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
    };

    void RunOnDebugThread(std::function<void()> fn);
    void DebugLoopMain();
    void DrainCommands();
    void WaitWhilePaused();

    void HandleDebugEvent(const DEBUG_EVENT& ev, DWORD& outContinueStatus, bool& outShouldPause);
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
    bool PatchBreakpointByte(ProcessRecord& proc, uint64_t addr, uint8_t byteVal);
    bool ReadOriginalByte(ProcessRecord& proc, uint64_t addr, uint8_t& outByte);
    bool InstallInternalBp(ProcessRecord& proc, uint64_t addr);
    void RemoveInternalBp(ProcessRecord& proc, uint64_t addr);
    void ClearRangeStep(ProcessRecord& proc);

    void EmitEvent(MsgType type, const ByteWriter& writer);
    void EmitDiag(DiagLevel level, const char* comp, const std::string& msg, const std::string& detailsJson = "");
    void EmitStopped(const StoppedInfo& info);
    void CleanupProcess(uint32_t pid);
    void ResetAllState();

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
    bool m_isPaused = false;
    bool m_pausedForUser = false;
    bool m_pendingBreakOnResume = false;
    bool m_resumeRequested = false;
    bool m_detachAfterResume = false;
    DWORD m_pausedPid = 0;
    DWORD m_pausedTid = 0;
    DWORD m_continueStatus = DBG_CONTINUE;
    uint32_t m_nextBpId = 1;
    std::mutex m_idleMtx;
    std::condition_variable m_idleCv;

    std::vector<std::string> m_targetDllFilters;
    std::unordered_map<uint32_t, std::unique_ptr<ProcessRecord>> m_processes;
    std::unordered_map<uint32_t, uint32_t> m_threadToPid;
};

} // namespace wdbg
