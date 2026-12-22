#pragma once

#include "adapter_traits.hpp"
#include "value_format.hpp"
#include "win32_adapter_traits.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <queue>
#include <string>
#include <unordered_map>
#include <vector>
#include <thread>

namespace wdbg {

// -----------------------------------------------------------------------------
// MockAgentClient (in-memory fake agent RPCs + event injection)
// -----------------------------------------------------------------------------
template <HasArch Traits>
class MockAgentClient {
public:
    using Arch = typename Traits::Arch;
    using Registers = typename Arch::Registers;

    struct BpCall {
        uint32_t pid = 0;
        uint64_t addr = 0;
        bool isInternal = false;
    };

    struct StepRangeCall {
        uint32_t tid = 0;
        uint64_t rangeStart = 0;
        uint64_t rangeEnd = 0;
        uint64_t funcStart = 0;
        uint64_t funcEnd = 0;
        bool stepOver = true;
        bool freezeOthers = true;
    };

    struct LaunchCall {
        std::string exe;
        std::string args;
        std::string cwd;
        std::string targetDlls;
        bool followChildren = true;
    };

    explicit MockAgentClient(ClientEventCallback onEvent)
        : m_onEvent(std::move(onEvent)) {}

    // --- Test configuration & event injection ---

    void EmitAgentEvent(MsgType type, const ByteWriter& writer) {
        if (m_onEvent) {
            m_onEvent(type, writer.Data());
        }
    }

    void SetMemory(uint32_t pid, uint64_t addr, const std::vector<uint8_t>& bytes) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto& mem = m_mem[pid];
        for (size_t i = 0; i < bytes.size(); ++i) {
            mem[addr + i] = bytes[i];
        }
    }

    // B49: GetRegs for `tid` takes `ms` (an agent that doesn't answer); with a shorter RPC timeout it fails.
    void SetGetRegsDelay(uint32_t tid, int ms) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_getRegsDelayMs[tid] = ms;
    }

    void SetRegs(uint32_t tid, const Registers& regs) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_regs[tid] = regs;
    }

    void SetThreads(std::vector<ThreadInfo> threads) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_threads = std::move(threads);
    }

    void SetModules(std::vector<ModuleInfo> modules) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_modules = std::move(modules);
    }

    void ResetCounters() {
        std::lock_guard<std::mutex> lk(m_mtx);
        readMemCalls = 0;
        continueCalls.clear();
        singleStepCalls.clear();
        stepRangeCalls.clear();
        setBpCalls.clear();
        removeBpCalls.clear();
    }

    bool WaitForContinueCount(size_t n, int timeoutMs = 1500) {
        std::unique_lock<std::mutex> lk(m_mtx);
        return m_cv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] {
            return continueCalls.size() >= n;
        });
    }

    // DapServerT sends the DAP response *before* issuing SingleStep/StepRange (so `stopped`
    // can never overtake the response), so tests must wait rather than read the vectors directly.
    bool WaitForSingleStepCount(size_t n, int timeoutMs = 1500) {
        std::unique_lock<std::mutex> lk(m_mtx);
        return m_cv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] {
            return singleStepCalls.size() >= n;
        });
    }

    bool WaitForStepRangeCount(size_t n, int timeoutMs = 1500) {
        std::unique_lock<std::mutex> lk(m_mtx);
        return m_cv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] {
            return stepRangeCalls.size() >= n;
        });
    }

    bool WaitForSetBpCount(size_t n, int timeoutMs = 1500) {
        std::unique_lock<std::mutex> lk(m_mtx);
        return m_cv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] {
            return setBpCalls.size() >= n;
        });
    }

    // --- AgentClientConcept implementation ---

    void SetRpcTraceCallback(RpcTraceCallback cb) { m_trace = std::move(cb); }
    void SetConnectionLostCallback(ConnectionLostCallback cb) { m_onLost = std::move(cb); }

    // B47: the agent connection drops without the adapter asking (as TcpClient's reader thread reports it).
    void SimulateConnectionLost() {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            m_connected = false;
        }
        if (m_onLost) m_onLost();
    }

    bool StartLocalAgent(const std::string& /*agentPath*/, uint16_t /*port*/, std::string& /*outErr*/) {
        std::lock_guard<std::mutex> lk(m_mtx);
        localAgentStarted = true;
        return true;
    }

    void StopLocalAgent() {
        std::lock_guard<std::mutex> lk(m_mtx);
        localAgentStarted = false;
    }

    bool Connect(const std::string& /*host*/, uint16_t /*port*/, int /*timeoutMs*/ = 5000) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_connected = true;
        return true;
    }

    void Disconnect() {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_connected = false;
    }

    bool IsConnected() const {
        std::lock_guard<std::mutex> lk(m_mtx);
        return m_connected;
    }

    bool Hello(uint32_t& outProtoVer, TargetArch& outArch, uint32_t& outPid, bool& outPaused) {
        outProtoVer = helloProtoVer;
        outArch = Arch::kTargetArch;
        outPid = 0;
        outPaused = false;
        return true;
    }

    bool Launch(const std::string& exePath, const std::string& args, const std::string& cwd,
                const std::string& targetDllsCsv, bool followChildren, std::string& /*outErr*/) {
        std::lock_guard<std::mutex> lk(m_mtx);
        launchCalls.push_back(LaunchCall{exePath, args, cwd, targetDllsCsv, followChildren});
        m_cv.notify_all();
        return true;
    }

    bool Attach(uint32_t pid, const std::string& /*targetDllsCsv*/, std::string& /*outErr*/) {
        std::lock_guard<std::mutex> lk(m_mtx);
        attachPids.push_back(pid);
        return true;
    }

    bool Continue(uint32_t threadId) {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            continueCalls.push_back(threadId);
        }
        m_cv.notify_all();
        return true;
    }

    bool SingleStep(uint32_t threadId, bool /*freezeOthers*/) {
        bool ok = true;
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            singleStepCalls.push_back(threadId);
            ok = !failSingleStep;
        }
        m_cv.notify_all();
        return ok;
    }

    bool StepRange(uint32_t threadId, uint64_t rangeStart, uint64_t rangeEnd,
                   uint64_t funcStart, uint64_t funcEnd, bool stepOver, bool freezeOthers) {
        bool ok = true;
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            stepRangeCalls.push_back(StepRangeCall{threadId, rangeStart, rangeEnd, funcStart, funcEnd, stepOver, freezeOthers});
            ok = !failStepRange;
        }
        m_cv.notify_all();
        return ok;
    }

    bool Pause() {
        std::lock_guard<std::mutex> lk(m_mtx);
        ++pauseCalls;
        return true;
    }

    bool Terminate() {
        std::lock_guard<std::mutex> lk(m_mtx);
        ++terminateCalls;
        return true;
    }

    bool Detach() {
        std::lock_guard<std::mutex> lk(m_mtx);
        ++detachCalls;
        return true;
    }

    bool SetBreakpoint(uint32_t pid, uint64_t address, bool isInternal, uint32_t& outBpId) {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            outBpId = m_nextBpId++;
            setBpCalls.push_back(BpCall{pid, address, isInternal});
        }
        m_cv.notify_all();
        return true;
    }

    bool RemoveBreakpoint(uint32_t pid, uint64_t address, bool isInternal = false) {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            removeBpCalls.push_back(BpCall{pid, address, isInternal});
        }
        m_cv.notify_all();
        return true;
    }

    bool ReadMemory(uint32_t pid, uint64_t address, uint32_t size, std::vector<uint8_t>& outData) {
        std::lock_guard<std::mutex> lk(m_mtx);
        ++readMemCalls;
        outData.clear();
        auto pit = m_mem.find(pid);
        if (pit == m_mem.end() || size == 0) return false;
        outData.reserve(size);
        for (uint32_t i = 0; i < size; ++i) {
            auto it = pit->second.find(address + i);
            if (it == pit->second.end()) break;
            outData.push_back(it->second);
        }
        return !outData.empty();
    }

    bool WriteMemory(uint32_t pid, uint64_t address, const std::vector<uint8_t>& data) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto& mem = m_mem[pid];
        for (size_t i = 0; i < data.size(); ++i) {
            mem[address + i] = data[i];
        }
        return true;
    }

    bool GetRegs(uint32_t threadId, Registers& outRegs, int timeoutMs = -1) {
        int delayMs = 0;
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            auto d = m_getRegsDelayMs.find(threadId);
            if (d != m_getRegsDelayMs.end()) delayMs = d->second;
        }
        if (delayMs > 0) {
            const bool timesOut = timeoutMs >= 0 && delayMs > timeoutMs;
            std::this_thread::sleep_for(std::chrono::milliseconds(timesOut ? timeoutMs : delayMs));
            if (timesOut) return false;
        }
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_regs.find(threadId);
        if (it == m_regs.end()) return false;
        outRegs = it->second;
        return true;
    }

    bool ListThreads(std::vector<ThreadInfo>& outThreads) {
        std::lock_guard<std::mutex> lk(m_mtx);
        outThreads = m_threads;
        return true;
    }

    bool ListModules(std::vector<ModuleInfo>& outModules) {
        std::lock_guard<std::mutex> lk(m_mtx);
        outModules = m_modules;
        return true;
    }

    // Observable state for assertions
    mutable std::mutex m_mtx;
    std::condition_variable m_cv;
    bool localAgentStarted = false;
    uint32_t helloProtoVer = kProtocolVersion;  // protocol version the fake agent reports in Hello (B30)
    bool failStepRange = false;
    bool failSingleStep = false;
    int pauseCalls = 0;
    int terminateCalls = 0;
    int detachCalls = 0;
    int readMemCalls = 0;
    std::vector<LaunchCall> launchCalls;
    std::vector<uint32_t> attachPids;
    std::vector<uint32_t> continueCalls;
    std::vector<uint32_t> singleStepCalls;
    std::vector<StepRangeCall> stepRangeCalls;
    std::vector<BpCall> setBpCalls;
    std::vector<BpCall> removeBpCalls;

private:
    ClientEventCallback m_onEvent;
    RpcTraceCallback m_trace;
    ConnectionLostCallback m_onLost;
    bool m_connected = false;
    uint32_t m_nextBpId = 1;
    std::unordered_map<uint32_t, std::unordered_map<uint64_t, uint8_t>> m_mem;
    std::unordered_map<uint32_t, Registers> m_regs;
    std::unordered_map<uint32_t, int> m_getRegsDelayMs;
    std::vector<ThreadInfo> m_threads;
    std::vector<ModuleInfo> m_modules;
};

// -----------------------------------------------------------------------------
// MockSymbolEngine (in-memory programmable symbol / line / unwind engine)
// -----------------------------------------------------------------------------
template <HasArch Traits>
class MockSymbolEngine {
public:
    using Arch = typename Traits::Arch;
    using Registers = typename Arch::Registers;

    struct LineRange {
        uint64_t startVA = 0;
        uint64_t endVA = 0;
        std::string file;
        uint32_t line = 0;
    };

    // --- Test programming helpers ---

    void AddSourceLine(const std::string& file, uint32_t reqLine, uint32_t pid, uint64_t va, uint32_t actualLine,
                       const std::string& matchedSourcePath = "", bool viaPathSuffix = false) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_sourceSites[file + ":" + std::to_string(reqLine)].push_back(
            ResolvedBpSite{pid, va, actualLine, matchedSourcePath, viaPathSuffix});
    }

    void ClearSourceSitesForPidRange(uint32_t pid, uint64_t base, uint32_t size) {
        for (auto& [k, vec] : m_sourceSites) {
            vec.erase(std::remove_if(vec.begin(), vec.end(), [&](const ResolvedBpSite& s) {
                return s.pid == pid && s.va >= base && s.va < base + size;
            }), vec.end());
        }
    }

    void AddFunction(const std::string& name, uint32_t pid, uint64_t va) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_functions[name] = {pid, va};
    }

    void SetEntryPoint(uint32_t pid, uint64_t va, bool isTargetExe) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_entryPoints[pid] = {va, isTargetExe};
    }

    void SetAddressLocation(uint32_t pid, uint64_t va, const SourceLocation& loc) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_addrLocs[Key(pid, va)] = loc;
    }

    void SetLineRange(uint32_t pid, uint64_t va, const LineRange& range) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_lineRanges[Key(pid, va)] = range;
    }

    void SetUnwindStack(uint32_t pid, uint64_t topIp, std::vector<UnwoundFrame> frames) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_stacks[Key(pid, topIp)] = std::move(frames);
    }

    void SetFrameLocals(uint64_t rip, std::vector<VariableView> locals) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_locals[rip] = std::move(locals);
    }

    void SetExpandable(uint32_t handle, uint32_t pid, std::vector<VariableView> children) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_expandablePid[handle] = pid;
        m_expandableChildren[handle] = std::move(children);
    }

    void SetEvalResult(const std::string& expr, const VariableView& var) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_evalResults[expr] = var;
    }

    // --- SymbolEngineConcept implementation ---

    bool Init(std::string& /*outErr*/) { return true; }
    const std::string& GetLoadedMsdiaPath() const { return m_msdiaPath; }
    void SetSymbolSearchPaths(const std::vector<std::string>& paths) {
        std::lock_guard<std::mutex> lk(m_mtx);
        symbolPaths = paths;
    }

    bool OnModuleLoad(const ModuleInfo& mod, const ReadMemFn& /*readMem*/, PdbLoadReport* outReport = nullptr) {
        OverlapProbe probe(*this);
        std::lock_guard<std::mutex> lk(m_mtx);
        ++moduleLoadCount;
        m_loadedMods[Key(mod.pid, mod.baseAddress)] = mod;
        if (outReport) {
            outReport->loaded = true;
            outReport->resolvedPdbPath = mod.pdbPath;
        }
        return true;
    }

    void OnModuleUnload(uint32_t pid, uint64_t baseAddress) {
        std::lock_guard<std::mutex> lk(m_mtx);
        ++moduleUnloadCount;
        auto it = m_loadedMods.find(Key(pid, baseAddress));
        if (it != m_loadedMods.end()) {
            ClearSourceSitesForPidRange(pid, baseAddress, it->second.imageSize);
            m_loadedMods.erase(it);
        }
    }

    void Clear() {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_loadedMods.clear();
    }

    bool ResolveSourceLine(const std::string& filePath, uint32_t line,
                           uint32_t& outPid, uint64_t& outVA, uint32_t& outActualLine) {
        auto all = ResolveSourceLineAll(filePath, line);
        if (all.empty()) return false;
        outPid = all[0].pid;
        outVA = all[0].va;
        outActualLine = all[0].actualLine;
        return true;
    }

    std::vector<ResolvedBpSite> ResolveSourceLineAll(const std::string& filePath, uint32_t line) {
        OverlapProbe probe(*this);
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_sourceSites.find(filePath + ":" + std::to_string(line));
        if (it == m_sourceSites.end()) return {};
        return it->second;
    }

    bool ResolveFunction(const std::string& funcName, uint32_t& outPid, uint64_t& outVA) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_functions.find(funcName);
        if (it == m_functions.end()) return false;
        outPid = it->second.first;
        outVA = it->second.second;
        return true;
    }

    bool ResolveEntryPoint(uint32_t pid, const ReadMemFn& /*readMem*/, uint64_t& outVA, bool& outIsTargetExe) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_entryPoints.find(pid);
        if (it == m_entryPoints.end()) return false;
        outVA = it->second.first;
        outIsTargetExe = it->second.second;
        return true;
    }

    SourceLocation ResolveAddress(uint32_t pid, uint64_t va) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_addrLocs.find(Key(pid, va));
        return (it != m_addrLocs.end()) ? it->second : SourceLocation{};
    }

    bool FindPreviousRealLine(uint32_t pid, uint64_t va, uint64_t funcStartVA,
                              std::string& outFile, uint32_t& outLine) {
        std::lock_guard<std::mutex> lk(m_mtx);
        if (funcStartVA == 0 || va < funcStartVA) return false;
        const std::string prefix = std::to_string(pid) + ":";
        bool found = false;
        uint64_t bestVA = 0;
        std::string bestFile;
        uint32_t bestLine = 0;
        for (const auto& [k, loc] : m_addrLocs) {
            if (k.rfind(prefix, 0) != 0) continue;
            if (!loc.valid || loc.funcStartVA != funcStartVA) continue;
            if (loc.address > va || loc.line == 0 || loc.line == 0xF00F00u || loc.line == 0xFEEFEEu) continue;
            if (!found || loc.address >= bestVA) {
                found = true;
                bestVA = loc.address;
                bestFile = loc.sourceFile;
                bestLine = loc.line;
            }
        }
        if (!found) return false;
        outFile = std::move(bestFile);
        outLine = bestLine;
        return true;
    }

    bool GetLineRangeForAddress(uint32_t pid, uint64_t va, uint64_t& outStartVA, uint64_t& outEndVA,
                                std::string& outFile, uint32_t& outLine) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_lineRanges.find(Key(pid, va));
        if (it == m_lineRanges.end()) return false;
        outStartVA = it->second.startVA;
        outEndVA = it->second.endVA;
        outFile = it->second.file;
        outLine = it->second.line;
        return true;
    }

    std::vector<UnwoundFrame> UnwindStack(uint32_t pid, const Registers& topRegs, const ReadMemFn& /*readMem*/,
                                          int maxFrames = 32) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_stacks.find(Key(pid, Arch::GetIp(topRegs)));
        if (it != m_stacks.end()) {
            auto frames = it->second;
            if (static_cast<int>(frames.size()) > maxFrames) {
                frames.resize(static_cast<size_t>(maxFrames));
            }
            return frames;
        }
        UnwoundFrame f{};
        f.pid = pid;
        f.rip = Arch::GetIp(topRegs);
        f.rsp = Arch::GetSp(topRegs);
        f.rbp = Arch::GetFp(topRegs);
        f.regs = topRegs;
        auto locIt = m_addrLocs.find(Key(pid, f.rip));
        if (locIt != m_addrLocs.end()) f.loc = locIt->second;
        return {f};
    }

    void ResetVariableHandles() {}

    uint32_t GetExpandableHandlePid(uint32_t handle) const {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_expandablePid.find(handle);
        return (it != m_expandablePid.end()) ? it->second : 0;
    }

    std::vector<VariableView> GetFrameLocals(const UnwoundFrame& frame, const ReadMemFn& /*readMem*/) {
        std::lock_guard<std::mutex> lk(m_mtx);
        ++frameLocalsCalls;
        lastHexDisplay = valfmt::HexDisplayFlag();
        auto it = m_locals.find(frame.rip);
        return (it != m_locals.end()) ? it->second : std::vector<VariableView>{};
    }

    std::vector<VariableView> ExpandVariableHandle(uint32_t handle, const ReadMemFn& readMem) {
        std::lock_guard<std::mutex> lk(m_mtx);
        // Touch readMem if configured to verify PID routing / 4KB caching
        if (probeMemOnExpandAddr != 0 && readMem) {
            std::vector<uint8_t> tmp;
            readMem(probeMemOnExpandAddr, probeMemOnExpandSize, tmp);
            lastExpandedReadData = tmp;
        }
        auto it = m_expandableChildren.find(handle);
        return (it != m_expandableChildren.end()) ? it->second : std::vector<VariableView>{};
    }

    bool EvaluateExpression(const UnwoundFrame& /*frame*/, const std::string& expr,
                            const ReadMemFn& /*readMem*/, VariableView& outVar,
                            const std::vector<VariableView>* /*precomputedLocals*/ = nullptr) {
        std::lock_guard<std::mutex> lk(m_mtx);
        lastHexDisplay = valfmt::HexDisplayFlag();
        auto it = m_evalResults.find(expr);
        if (it == m_evalResults.end()) return false;
        outVar = it->second;
        return true;
    }

    std::atomic<int> frameLocalsCalls{0};
    // B48 overlap probe: when overlapProbeMs > 0, OnModuleLoad and ResolveSourceLineAll sleep that long *outside*
    // m_mtx while counting calls in flight, so two adapter threads entering the engine at once show up in
    // maxInFlight (the real DIA SymbolManager has no internal lock).
    std::atomic<int> overlapProbeMs{0};
    std::atomic<int> inFlight{0};
    std::atomic<int> maxInFlight{0};
    std::atomic<bool> lastHexDisplay{false};  // valfmt::HexDisplayFlag() seen by the last locals/eval call
    int moduleLoadCount = 0;
    int moduleUnloadCount = 0;
    std::vector<std::string> symbolPaths;
    uint64_t probeMemOnExpandAddr = 0;
    uint32_t probeMemOnExpandSize = 0;
    std::vector<uint8_t> lastExpandedReadData;

private:
    struct OverlapProbe {
        explicit OverlapProbe(MockSymbolEngine& e) : eng(e) {
            const int ms = eng.overlapProbeMs.load();
            if (ms <= 0) return;
            active = true;
            const int now = ++eng.inFlight;
            int prev = eng.maxInFlight.load();
            while (now > prev && !eng.maxInFlight.compare_exchange_weak(prev, now)) {
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(ms));
        }
        ~OverlapProbe() {
            if (active) --eng.inFlight;
        }
        MockSymbolEngine& eng;
        bool active = false;
    };

    static std::string Key(uint32_t pid, uint64_t va) {
        return std::to_string(pid) + ":" + std::to_string(va);
    }

    mutable std::mutex m_mtx;
    std::string m_msdiaPath = "<mock-msdia>";
    std::unordered_map<std::string, ModuleInfo> m_loadedMods;
    std::unordered_map<std::string, std::vector<ResolvedBpSite>> m_sourceSites;
    std::unordered_map<std::string, std::pair<uint32_t, uint64_t>> m_functions;
    std::unordered_map<uint32_t, std::pair<uint64_t, bool>> m_entryPoints;
    std::unordered_map<std::string, SourceLocation> m_addrLocs;
    std::unordered_map<std::string, LineRange> m_lineRanges;
    std::unordered_map<std::string, std::vector<UnwoundFrame>> m_stacks;
    std::unordered_map<uint64_t, std::vector<VariableView>> m_locals;
    std::unordered_map<uint32_t, uint32_t> m_expandablePid;
    std::unordered_map<uint32_t, std::vector<VariableView>> m_expandableChildren;
    std::unordered_map<std::string, VariableView> m_evalResults;
};

// -----------------------------------------------------------------------------
// MemoryDapTransport (in-memory JSON queue replacing stdin/stdout)
// -----------------------------------------------------------------------------
template <typename Traits>
class MemoryDapTransport {
public:
    void Init() {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_initialized = true;
    }

    bool ReadMessage(Json& outMsg) {
        std::unique_lock<std::mutex> lk(m_mtx);
        m_inCv.wait(lk, [&] { return !m_inQueue.empty() || m_closed; });
        if (m_inQueue.empty()) return false;
        outMsg = std::move(m_inQueue.front());
        m_inQueue.pop();
        return true;
    }

    void WriteMessage(const Json& msg) {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            m_outMessages.push_back(msg);
        }
        m_outCv.notify_all();
    }

    // --- Test driver helpers ---

    int64_t PushRequest(const std::string& command, const Json& arguments = Json::MakeObject()) {
        int64_t seq = 0;
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            seq = m_nextReqSeq++;
            Json req = Json::MakeObject();
            req["seq"] = seq;
            req["type"] = "request";
            req["command"] = command;
            req["arguments"] = arguments;
            m_inQueue.push(std::move(req));
        }
        m_inCv.notify_one();
        return seq;
    }

    void Close() {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            m_closed = true;
        }
        m_inCv.notify_all();
    }

    bool WaitForResponse(int64_t reqSeq, Json& outResp, int timeoutMs = 2000) {
        std::unique_lock<std::mutex> lk(m_mtx);
        return m_outCv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] {
            for (const auto& m : m_outMessages) {
                if (m.Find("type") && m.Find("type")->AsString() == "response" &&
                    m.Find("request_seq") && m.Find("request_seq")->AsInt() == reqSeq) {
                    outResp = m;
                    return true;
                }
            }
            return false;
        });
    }

    bool WaitForEvent(const std::string& eventName, Json& outEvt, size_t skipCount = 0, int timeoutMs = 2000) {
        std::unique_lock<std::mutex> lk(m_mtx);
        return m_outCv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] {
            size_t seen = 0;
            for (const auto& m : m_outMessages) {
                if (m.Find("type") && m.Find("type")->AsString() == "event" &&
                    m.Find("event") && m.Find("event")->AsString() == eventName) {
                    if (seen == skipCount) {
                        outEvt = m;
                        return true;
                    }
                    ++seen;
                }
            }
            return false;
        });
    }

    size_t CountEvents(const std::string& eventName) {
        std::lock_guard<std::mutex> lk(m_mtx);
        size_t c = 0;
        for (const auto& m : m_outMessages) {
            if (m.Find("type") && m.Find("type")->AsString() == "event" &&
                m.Find("event") && m.Find("event")->AsString() == eventName) {
                ++c;
            }
        }
        return c;
    }

private:
    std::mutex m_mtx;
    std::condition_variable m_inCv;
    std::condition_variable m_outCv;
    bool m_initialized = false;
    bool m_closed = false;
    int64_t m_nextReqSeq = 1;
    std::queue<Json> m_inQueue;
    std::vector<Json> m_outMessages;
};

// -----------------------------------------------------------------------------
// Inheritance-based Test Override for Adapter Traits Bundle
// -----------------------------------------------------------------------------
struct TestX64AdapterTraits : WinX64AdapterTraits {
    template <typename T> using AgentClient = MockAgentClient<T>;
    template <typename T> using SymbolEngine = MockSymbolEngine<T>;
    template <typename T> using DapTransport = MemoryDapTransport<T>;
};

static_assert(AdapterTraits<TestX64AdapterTraits>);

} // namespace wdbg
