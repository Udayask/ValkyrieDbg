#pragma once

#include "adapter_traits.hpp"
#include "cond_expr.hpp"
#include "diag_log.hpp"
#include "json.hpp"
#include "symbol_types.hpp"
#include "value_format.hpp"
#include "wire_protocol.hpp"

#include <atomic>
#include <chrono>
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

namespace wdbg {

// B33: source-level F10/F11 keep re-issuing agent StepRange requests while the thread is still on the
// start line. Bounded by wall-clock time (not a fixed 256 count) so long one-line loops finish, while a
// line that never completes still returns control to the user. The time budget is configurable with
// `dbg_adapter.exe --step-timeout <seconds>` (0 = no limit); kMaxLineStepReissues is a runaway guard.
inline constexpr uint32_t kDefaultStepTimeoutSec = 10;
inline constexpr int kMaxLineStepReissues = 1000000;

struct DapServerOptions {
    std::string logPath;
    std::string logDir;
    bool verboseLog = false;
    uint32_t stepTimeoutSec = kDefaultStepTimeoutSec;  // 0 = unlimited
};

template <AdapterTraits Traits>
class DapServerT {
public:
    using Arch = typename Traits::Arch;
    using Registers = typename Arch::Registers;
    using AgentClient = typename Traits::template AgentClient<Traits>;
    using SymbolEngine = typename Traits::template SymbolEngine<Traits>;
    using DapTransport = typename Traits::template DapTransport<Traits>;

    explicit DapServerT(const DapServerOptions& opts = {});
    explicit DapServerT(const std::string& logPath);
    ~DapServerT();

    DapServerT(const DapServerT&) = delete;
    DapServerT& operator=(const DapServerT&) = delete;

    // Access stateful components (e.g., for configuring mocks in unit tests)
    AgentClient& GetClient() noexcept { return *m_client; }
    SymbolEngine& GetSymbols() noexcept { return m_symbols; }
    DapTransport& GetTransport() noexcept { return m_transport; }

    int Run();

private:
    enum class StepMode {
        None,
        StepIn,
        StepOver,
        StepOut,
    };

    // Condition / hit count / logpoint attached to a user breakpoint (DAP `condition`, `hitCondition`,
    // `logMessage`). Parsed once at setBreakpoints time; evaluated by the adapter on every hit.
    struct BpCondition {
        std::string condition;
        std::string hitCondition;
        std::string logMessage;
        cond::Expression expr;
        cond::HitCondition hit;
        std::vector<cond::LogSegment> logSegments;
        std::string parseError;  // condition/hitCondition syntax error: the BP stops and reports it
        uint64_t hitCount = 0;   // hits that passed `condition` (what `hitCondition` is tested against)
        uint64_t evalCount = 0;  // every evaluation, for diagnostics
        bool Any() const { return !condition.empty() || !hitCondition.empty() || !logMessage.empty(); }
        bool SameSpec(const BpCondition& o) const {
            return condition == o.condition && hitCondition == o.hitCondition && logMessage == o.logMessage;
        }
    };

    struct PendingSourceBp {
        uint32_t dapId = 0;
        std::string sourcePath;
        uint32_t requestedLine = 0;
        uint32_t actualLine = 0;
        uint32_t boundPid = 0;
        uint64_t boundAddress = 0;
        std::vector<std::pair<uint32_t, uint64_t>> boundSites;
        std::string matchedSourcePath;
        bool viaPathSuffix = false;
        bool verified = false;
        BpCondition cond;
    };

    struct PendingFuncBp {
        uint32_t dapId = 0;
        std::string name;
        uint32_t boundPid = 0;
        uint64_t boundAddress = 0;
        bool verified = false;
        BpCondition cond;
    };

    struct CachedFrame {
        uint32_t frameId = 0;
        uint32_t pid = 0;
        uint32_t threadId = 0;
        UnwoundFrame frame;
        uint32_t localsScopeRef = 0;
        uint32_t regsScopeRef = 0;
        bool localsComputed = false;
        bool cachedLocalsHex = false;  // display mode cachedLocals were formatted in
        std::vector<VariableView> cachedLocals;
    };

    struct QueuedAgentEvent {
        MsgType type;
        std::vector<uint8_t> payload;
        bool connectionLost = false;  // B47: not an agent event; the agent connection dropped
    };

    void Log(const char* fmt, ...);

    // DAP transport delegation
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
    void HandleModules(int64_t seq, const Json& args);
    void HandleReadMemory(int64_t seq, const Json& args);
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
    void HandleAgentConnectionLost();  // B47

    // Conditional breakpoints / hit counts / logpoints
    static void ParseBpCondition(const Json& item, BpCondition& out);
    // Evaluates the conditions of every user BP bound at (stop.pid, stop.address); emits logpoint output.
    // Returns true if the stop should be reported to the client. `outError` = condition error text (stops).
    bool ShouldReportUserBreakpoint(const StoppedInfo& stop, std::string& outError);
    bool ResolveConditionName(const UnwoundFrame& frame, const std::vector<VariableView>& locals,
                              const std::string& path, cond::Value& out, std::string& err);
    // A filtered hit (false condition, hit count not reached, logpoint) resumes the target, keeping any
    // F10/F11/Shift+F11 in progress alive (the agent cancels its StepRange whenever a user BP is hit).
    void ResumeAfterFilteredHit(const StoppedInfo& stop);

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
    bool GetRegsCached(uint32_t tid, Registers& outRegs);
    void StartLineStep(uint32_t pid, uint32_t tid, uint64_t rip, bool stepOver);

    // Breakpoint resolution helpers
    void RebindAllPendingBreakpoints();
    bool TryArmEntryPointBreakpoint(uint32_t pid, bool requireTargetExe);
    ReadMemFn MakeReadMemForPid(uint32_t pid);
    uint32_t LookupPidForThread(uint32_t tid);
    void ClearStoppedCaches();

    // B48: the symbol engine (DIA SymbolManager) is not thread-safe, and both the DAP request thread (stackTrace,
    // variables, evaluate, setBreakpoints) and the event worker (module load/unload, BP re-binding, stepping,
    // breakpoint conditions) call it. Every call goes through Symbols(): the returned proxy holds m_symMtx until
    // the end of the full expression, e.g. `Symbols()->UnwindStack(...)`. Hold it only for the call, never across
    // a handler. Lock order: m_stateMtx -> m_symMtx -> m_memCacheMtx (the ReadMemFn callbacks a symbol call makes
    // take only m_memCacheMtx plus agent RPCs, which the TCP reader thread completes without symbols). Recursive,
    // because a condition's resolve callback re-enters EvaluateExpression.
    class LockedSymbols {
    public:
        LockedSymbols(std::recursive_mutex& m, SymbolEngine& s) : m_lk(m), m_s(s) {}
        SymbolEngine* operator->() const noexcept { return &m_s; }

    private:
        std::unique_lock<std::recursive_mutex> m_lk;
        SymbolEngine& m_s;
    };
    LockedSymbols Symbols() { return LockedSymbols(m_symMtx, m_symbols); }
    std::recursive_mutex m_symMtx;

    DiagLogger m_diag;
    std::atomic<int64_t> m_dapSeq{1};
    std::atomic<bool> m_running{true};

    // Stateful components wired via AdapterTraits
    DapTransport m_transport{};
    std::unique_ptr<AgentClient> m_client;
    SymbolEngine m_symbols{};

    // Event worker thread (keeps RPCs off AgentClient's reader thread)
    std::thread m_evtThread;
    std::mutex m_evtMtx;
    std::condition_variable m_evtCv;
    std::queue<QueuedAgentEvent> m_evtQueue;
    std::atomic<bool> m_evtShutdown{false};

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
    // B47: connection-loss handling
    std::string m_agentHost;
    uint16_t m_agentPort = 0;
    std::string m_sessionMode;                  // "launch" / "attach" once it succeeded
    std::atomic<bool> m_sessionLive{false};     // launch/attach succeeded; a lost agent now ends the session
    std::atomic<bool> m_terminatedSent{false};  // `terminated` already sent (normal exit or connection loss)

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
    uint64_t m_stepStartSp = 0;
    uint64_t m_stepOutCallerSp = 0;  // native ARM64 StepOut: SP of the caller frame once the callee has returned
    uint64_t m_stepStartFuncVA = 0;
    uint64_t m_tempStepBpAddr = 0;
    int m_stepCount = 0;
    std::chrono::steady_clock::time_point m_stepStartTime{};  // B33: wall-clock budget per source-level step
    std::chrono::milliseconds m_stepTimeBudget{kDefaultStepTimeoutSec * 1000};  // 0 = unlimited (--step-timeout 0)

    struct TrackedModule {
        ModuleInfo info;
        bool pdbLoaded = false;
        std::string pdbPath;
        bool guidChecked = false;
        bool guidMatched = true;
        bool ageMatched = true;
        std::string expectedGuid;
        std::string actualGuid;
        uint32_t expectedAge = 0;
        uint32_t actualAge = 0;
        uint32_t rejectedPdbs = 0;
    };
    std::vector<TrackedModule> m_loadedModules;

    // Stopped frame/scope/variable/memory/regs caches (invalidated on every resume)
    std::mutex m_memCacheMtx;
    std::unordered_map<MemPageKey, std::vector<uint8_t>, MemPageKeyHash> m_memPageCache;
    std::unordered_map<uint32_t, Registers> m_cachedRegsByTid;
    uint32_t m_nextFrameId = 1;
    uint32_t m_nextScopeRef = 1; // 1..999 reserved for scopes, 1000+ for expandable handles
    std::unordered_map<uint32_t, CachedFrame> m_framesById;
    std::unordered_map<uint32_t, uint32_t> m_localsScopeToFrame;
    std::unordered_map<uint32_t, uint32_t> m_regsScopeToFrame;
};

} // namespace wdbg

#include "dap_server.inl"
