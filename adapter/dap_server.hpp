#pragma once

#include "diag_log.hpp"
#include "dia_symbols.hpp"
#include "json.hpp"
#include "tcp_client.hpp"
#include "wire_protocol.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>
#include <windows.h>

namespace wdbg {

struct DapServerOptions {
    std::string logPath;
    std::string logDir;
    bool verboseLog = false;
};

class DapServer {
public:
    explicit DapServer(const DapServerOptions& opts = {});
    explicit DapServer(const std::string& logPath);
    ~DapServer();

    int Run();

private:
    enum class StepMode {
        None,
        StepIn,
        StepOver,
        StepOut,
    };

    struct PendingSourceBp {
        uint32_t dapId = 0;
        std::string sourcePath;
        uint32_t requestedLine = 0;
        uint32_t actualLine = 0;
        uint32_t boundPid = 0;
        uint64_t boundAddress = 0;
        std::vector<std::pair<uint32_t, uint64_t>> boundSites;
        bool verified = false;
    };

    struct PendingFuncBp {
        uint32_t dapId = 0;
        std::string name;
        uint32_t boundPid = 0;
        uint64_t boundAddress = 0;
        bool verified = false;
    };

    struct CachedFrame {
        uint32_t frameId = 0;
        uint32_t pid = 0;
        uint32_t threadId = 0;
        UnwoundFrame frame;
        uint32_t localsScopeRef = 0;
        uint32_t regsScopeRef = 0;
        bool localsComputed = false;
        std::vector<VariableView> cachedLocals;
    };

    struct QueuedAgentEvent {
        MsgType type;
        std::vector<uint8_t> payload;
    };

    void Log(const char* fmt, ...);

    // DAP transport over stdin/stdout
    bool ReadDapMessage(Json& outMsg);
    void SendDapMessage(const Json& msg);
    void SendResponse(int64_t reqSeq, const std::string& command, bool success,
                      const Json& body = Json::MakeObject(), const std::string& message = "");
    void SendEvent(const std::string& eventName, const Json& body = Json::MakeObject());

    // DAP request handlers
    void DispatchDapRequest(const Json& req);
    void HandleInitialize(int64_t seq, const Json& args);
    void HandleLaunchOrAttach(int64_t seq, const std::string& cmd, const Json& args);
    void HandleSetBreakpoints(int64_t seq, const Json& args);
    void HandleSetFunctionBreakpoints(int64_t seq, const Json& args);
    void HandleConfigurationDone(int64_t seq);
    void HandleThreads(int64_t seq);
    void HandleStackTrace(int64_t seq, const Json& args);
    void HandleScopes(int64_t seq, const Json& args);
    void HandleVariables(int64_t seq, const Json& args);
    void HandleEvaluate(int64_t seq, const Json& args);
    void HandleContinue(int64_t seq, const Json& args);
    void HandleNext(int64_t seq, const Json& args);
    void HandleStepIn(int64_t seq, const Json& args);
    void HandleStepOut(int64_t seq, const Json& args);
    void HandlePause(int64_t seq);
    void HandleTerminateOrDisconnect(int64_t seq, const std::string& cmd, const Json& args);

    // Agent event worker
    void EnqueueAgentEvent(MsgType type, const std::vector<uint8_t>& payload);
    void EventWorkerLoop();
    void ProcessAgentEvent(const QueuedAgentEvent& ev);
    void HandleAgentStopped(const StoppedInfo& stop);

    struct MemPageKey {
        uint32_t pid = 0;
        uint64_t pageBase = 0;
        bool operator==(const MemPageKey& o) const { return pid == o.pid && pageBase == o.pageBase; }
    };
    struct MemPageKeyHash {
        size_t operator()(const MemPageKey& k) const {
            return std::hash<uint64_t>{}(k.pageBase) ^ (std::hash<uint32_t>{}(k.pid) * 2654435761u);
        }
    };

    bool ReadMemoryCached(uint32_t pid, uint64_t addr, uint32_t size, std::vector<uint8_t>& out);
    bool GetRegsCached(uint32_t tid, X64Regs& outRegs);
    void StartLineStep(uint32_t pid, uint32_t tid, uint64_t rip, bool stepOver);
    // Breakpoint resolution helpers
    void RebindAllPendingBreakpoints();
    bool TryArmEntryPointBreakpoint(uint32_t pid, bool requireTargetExe);
    ReadMemFn MakeReadMemForPid(uint32_t pid);
    uint32_t LookupPidForThread(uint32_t tid);
    bool StartLocalAgent(const std::string& agentPath, uint16_t port, std::string& outErr);
    void StopLocalAgent();
    void ClearStoppedCaches();

    DiagLogger m_diag;
    std::mutex m_stdoutMtx;
    std::atomic<int64_t> m_dapSeq{1};
    std::atomic<bool> m_running{true};

    std::unique_ptr<TcpClient> m_client;
    SymbolManager m_symbols;

    // Event worker thread (keeps RPCs off TcpClient's reader thread)
    std::thread m_evtThread;
    std::mutex m_evtMtx;
    std::condition_variable m_evtCv;
    std::queue<QueuedAgentEvent> m_evtQueue;
    std::atomic<bool> m_evtShutdown{false};

    // Local spawned dbg_agent.exe handle (when autoStartAgent == true)
    HANDLE m_localAgentProcess = nullptr;

    // Session state
    std::mutex m_stateMtx;
    bool m_stopOnEntry = false;
    bool m_followChildren = true;
    bool m_entryStopTriggered = false;
    uint32_t m_entryBpPid = 0;
    uint64_t m_entryBpAddr = 0;
    bool m_configDone = false;
    bool m_waitingForConfigDoneAtEntry = false;
    uint32_t m_entryPid = 0;
    uint32_t m_entryThreadId = 0;
    uint32_t m_lastStoppedPid = 0;
    uint32_t m_lastStoppedThreadId = 0;
    std::unordered_map<uint32_t, uint32_t> m_threadToPid;

    // Breakpoints
    uint32_t m_nextDapBpId = 1;
    std::unordered_map<std::string, std::vector<PendingSourceBp>> m_sourceBps; // key = normalized source path
    std::vector<PendingFuncBp> m_funcBps;

    // Stepping state machine
    StepMode m_stepMode = StepMode::None;
    uint32_t m_stepPid = 0;
    uint32_t m_stepThreadId = 0;
    std::string m_stepStartFile;
    uint32_t m_stepStartLine = 0;
    uint64_t m_stepStartRsp = 0;
    uint64_t m_stepStartFuncVA = 0;
    uint64_t m_tempStepBpAddr = 0;
    int m_stepCount = 0;

    // Stopped frame/scope/variable/memory/regs caches (invalidated on every resume)
    std::mutex m_memCacheMtx;
    std::unordered_map<MemPageKey, std::vector<uint8_t>, MemPageKeyHash> m_memPageCache;
    std::unordered_map<uint32_t, X64Regs> m_cachedRegsByTid;
    uint32_t m_nextFrameId = 1;
    uint32_t m_nextScopeRef = 1; // 1..999 reserved for scopes, 1000+ for DIA expandables
    std::unordered_map<uint32_t, CachedFrame> m_framesById;
    std::unordered_map<uint32_t, uint32_t> m_localsScopeToFrame;
    std::unordered_map<uint32_t, uint32_t> m_regsScopeToFrame;
};

} // namespace wdbg
