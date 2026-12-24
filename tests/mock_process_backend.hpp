#pragma once

#include "agent_traits.hpp"
#include "win32_process_backend.hpp"

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <queue>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace wdbg {

// -----------------------------------------------------------------------------
// In-Memory Deterministic ProcessBackend for C++20 Agent Unit Tests
// Constrained ONLY on HasArch<Traits> (bottom-up acyclic concepts).
// -----------------------------------------------------------------------------
template <HasArch Traits>
class MockProcessBackend {
public:
    using Arch = typename Traits::Arch;
    using Registers = typename Arch::Registers;
    using ProcessHandle = uint32_t;
    using ThreadHandle = uint32_t;
    using FileHandle = uint32_t;
    using DebugEvent = OsDebugEvent<ProcessHandle, ThreadHandle, FileHandle>;

    struct ContinueRecord {
        uint32_t pid = 0;
        uint32_t tid = 0;
        ContinueDisposition disp = ContinueDisposition::Handled;
    };

    // --- Test configuration / inspection helpers ---

    void SetNextLaunchPid(uint32_t pid) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_nextLaunchPid = pid;
    }

    void SetFailNextLaunch(const std::string& err) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_failLaunchErr = err;
    }

    void WriteRawMemory(ProcessHandle hProc, uint64_t addr, const std::vector<uint8_t>& bytes) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto& mem = m_memory[hProc];
        for (size_t i = 0; i < bytes.size(); ++i) {
            mem[addr + i] = bytes[i];
        }
    }

    void WriteU64(ProcessHandle hProc, uint64_t addr, uint64_t val) {
        std::vector<uint8_t> b(8);
        std::memcpy(b.data(), &val, 8);
        WriteRawMemory(hProc, addr, b);
    }

    uint8_t PeekRawByte(ProcessHandle hProc, uint64_t addr) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto pit = m_memory.find(hProc);
        if (pit == m_memory.end()) return 0;
        auto it = pit->second.find(addr);
        return (it != pit->second.end()) ? it->second : 0;
    }

    void SetRegs(ThreadHandle hThread, const Registers& regs) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_regs[hThread] = regs;
    }

    Registers PeekRegs(ThreadHandle hThread) {
        std::lock_guard<std::mutex> lk(m_mtx);
        return m_regs[hThread];
    }

    int GetSuspendCount(ThreadHandle hThread) {
        std::lock_guard<std::mutex> lk(m_mtx);
        return m_suspendCounts[hThread];
    }

    void RegisterModule(ProcessHandle hProc, const ModuleInfo& mod) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_modules[hProc][mod.baseAddress] = mod;
    }

    void RegisterDebugString(ProcessHandle hProc, uint64_t addr, const std::string& text) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_debugStrings[hProc][addr] = text;
    }

    void PushEvent(const DebugEvent& ev) {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            m_events.push(ev);
        }
        m_evCv.notify_all();
    }

    std::vector<ContinueRecord> GetContinueHistory() {
        std::lock_guard<std::mutex> lk(m_mtx);
        return m_continueHistory;
    }

    std::vector<ProcessHandle> GetBreakCalls() {
        std::lock_guard<std::mutex> lk(m_mtx);
        return m_breakCalls;
    }

    std::vector<ProcessHandle> GetTerminateCalls() {
        std::lock_guard<std::mutex> lk(m_mtx);
        return m_terminateCalls;
    }

    std::vector<uint32_t> GetDetachCalls() {
        std::lock_guard<std::mutex> lk(m_mtx);
        return m_detachCalls;
    }

    bool WaitForContinueCount(size_t targetCount, int timeoutMs = 1500) {
        std::unique_lock<std::mutex> lk(m_mtx);
        return m_continueCv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] {
            return m_continueHistory.size() >= targetCount;
        });
    }

    bool WaitForBreakCount(size_t targetCount, int timeoutMs = 1500) {
        std::unique_lock<std::mutex> lk(m_mtx);
        return m_continueCv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] {
            return m_breakCalls.size() >= targetCount;
        });
    }

    // --- ProcessBackendConcept implementation ---

    bool Launch(const std::string& /*exePath*/, const std::string& /*args*/, const std::string& /*cwd*/,
                bool /*followChildren*/, uint32_t& outRootPid, uint32_t& outOsErr, std::string& outErr) {
        std::lock_guard<std::mutex> lk(m_mtx);
        if (!m_failLaunchErr.empty()) {
            outErr = m_failLaunchErr;
            outOsErr = 2;
            m_failLaunchErr.clear();
            return false;
        }
        outRootPid = m_nextLaunchPid;
        outOsErr = 0;
        return true;
    }

    bool Attach(uint32_t /*pid*/, uint32_t& outOsErr, std::string& /*outErr*/) {
        outOsErr = 0;
        return true;
    }

    bool WaitForEvent(DebugEvent& outEv, uint32_t timeoutMs) {
        std::unique_lock<std::mutex> lk(m_mtx);
        if (!m_evCv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] { return !m_events.empty(); })) {
            return false;
        }
        outEv = m_events.front();
        m_events.pop();
        return true;
    }

    bool ContinueEvent(uint32_t pid, uint32_t tid, ContinueDisposition disp) {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            m_continueHistory.push_back(ContinueRecord{pid, tid, disp});
        }
        m_continueCv.notify_all();
        return true;
    }

    bool ReadMemory(ProcessHandle hProc, uint64_t addr, std::span<std::byte> out, size_t& outRead) {
        std::lock_guard<std::mutex> lk(m_mtx);
        outRead = 0;
        auto pit = m_memory.find(hProc);
        if (pit == m_memory.end() || out.empty()) return false;
        for (size_t i = 0; i < out.size(); ++i) {
            auto it = pit->second.find(addr + i);
            if (it == pit->second.end()) break;
            out[i] = static_cast<std::byte>(it->second);
            ++outRead;
        }
        return outRead > 0;
    }

    bool WriteMemory(ProcessHandle hProc, uint64_t addr, std::span<const std::byte> data, size_t& outWritten) {
        std::lock_guard<std::mutex> lk(m_mtx);
        outWritten = 0;
        if (hProc == 0 || data.empty()) return false;
        auto& mem = m_memory[hProc];
        for (size_t i = 0; i < data.size(); ++i) {
            mem[addr + i] = std::to_integer<uint8_t>(data[i]);
        }
        outWritten = data.size();
        return true;
    }

    bool PatchCode(ProcessHandle hProc, uint64_t addr, std::span<const std::byte> data, uint32_t& outOsErr) {
        outOsErr = 0;
        size_t wr = 0;
        if (!WriteMemory(hProc, addr, data, wr)) {
            outOsErr = 5;
            return false;
        }
        return true;
    }

    bool GetThreadRegs(ThreadHandle hThread, Registers& outRegs, bool /*includeFullState*/) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_regs.find(hThread);
        if (it == m_regs.end()) return false;
        outRegs = it->second;
        return true;
    }

    bool SetThreadRegs(ThreadHandle hThread, const Registers& regs) {
        std::lock_guard<std::mutex> lk(m_mtx);
        if (hThread == 0) return false;
        m_regs[hThread] = regs;
        return true;
    }

    bool SuspendThread(ThreadHandle hThread) {
        std::lock_guard<std::mutex> lk(m_mtx);
        if (hThread == 0) return false;
        m_suspendCounts[hThread]++;
        return true;
    }

    bool ResumeThread(ThreadHandle hThread) {
        std::lock_guard<std::mutex> lk(m_mtx);
        if (hThread == 0) return false;
        if (m_suspendCounts[hThread] > 0) {
            m_suspendCounts[hThread]--;
        }
        return true;
    }

    bool BreakProcess(ProcessHandle hProc) {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            m_breakCalls.push_back(hProc);
        }
        m_continueCv.notify_all();
        return true;
    }

    bool TerminateProcess(ProcessHandle hProc, uint32_t /*exitCode*/) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_terminateCalls.push_back(hProc);
        return true;
    }

    bool DetachProcess(uint32_t pid) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_detachCalls.push_back(pid);
        return true;
    }

    bool SetKillOnExit(bool killOnExit) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_lastKillOnExit = killOnExit;
        return true;
    }

    void CloseFileHandle(FileHandle /*hFile*/) {}

    bool InspectModule(ProcessHandle hProc, uint64_t baseAddress, FileHandle /*hFileFallback*/, ModuleInfo& outInfo) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto pit = m_modules.find(hProc);
        if (pit == m_modules.end()) return false;
        auto mit = pit->second.find(baseAddress);
        if (mit == pit->second.end()) return false;
        outInfo = mit->second;
        return true;
    }

    bool ReadDebugString(ProcessHandle hProc, uint64_t addr, uint32_t /*len*/, bool /*isUnicode*/, std::string& outText) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto pit = m_debugStrings.find(hProc);
        if (pit == m_debugStrings.end()) return false;
        auto sit = pit->second.find(addr);
        if (sit == pit->second.end()) return false;
        outText = sit->second;
        return true;
    }

    bool LastKillOnExit() {
        std::lock_guard<std::mutex> lk(m_mtx);
        return m_lastKillOnExit;
    }

    // --- Protocol v5: ValkyrieProf Monitor-Mode Mock Primitives ---
    void SetMockProcessAlive(ProcessHandle hProc, bool alive, uint32_t exitCode = 0) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_procAlive[hProc] = alive;
        m_procExitCode[hProc] = exitCode;
    }

    void AddMockProfileThread(uint32_t pid, uint32_t tid, const ProfThreadWire& meta, const Registers& regs,
                              uint64_t cyclesPerQuery = 100000) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_profThreads[pid].push_back(tid);
        m_profThreadMeta[tid] = meta;
        m_regs[tid] = regs;
        m_threadCyclesStep[tid] = cyclesPerQuery;
        m_threadCyclesAccum[tid] = cyclesPerQuery > 0 ? 1000 : 0;
    }

    void SetMockThreadCyclesStep(uint32_t tid, uint64_t step) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_threadCyclesStep[tid] = step;
    }

    uint32_t CurrentProcessId() { return 99999u; }

    bool LaunchForProfiling(const std::string& /*exePath*/, const std::string& /*args*/, const std::string& /*cwd*/,
                            uint32_t& outPid, ProcessHandle& outProc, ThreadHandle& outMainThread,
                            uint32_t& outOsErr, std::string& outErr) {
        std::lock_guard<std::mutex> lk(m_mtx);
        outOsErr = 0;
        if (!m_failLaunchErr.empty()) {
            outErr = m_failLaunchErr;
            m_failLaunchErr.clear();
            return false;
        }
        outPid = m_nextLaunchPid;
        outProc = m_nextLaunchPid;
        outMainThread = m_nextLaunchPid * 10 + 1;
        m_procAlive[outProc] = true;
        return true;
    }

    bool OpenForProfiling(uint32_t pid, ProcessHandle& outProc, uint32_t& outOsErr, std::string& outErr) {
        std::lock_guard<std::mutex> lk(m_mtx);
        outOsErr = 0;
        if (pid == 0) {
            outErr = "invalid pid";
            return false;
        }
        outProc = pid;
        if (m_procAlive.find(pid) == m_procAlive.end()) {
            m_procAlive[pid] = true;
        }
        return true;
    }

    void CloseProcessHandle(ProcessHandle /*hProc*/) {}
    void CloseThreadHandle(ThreadHandle /*hThread*/) {}

    bool IsProcessAlive(ProcessHandle hProc, uint32_t& outExitCode) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_procAlive.find(hProc);
        if (it == m_procAlive.end() || it->second) {
            outExitCode = 0;
            return true;
        }
        outExitCode = m_procExitCode[hProc];
        return false;
    }

    bool EnumModules(uint32_t pid, ProcessHandle hProc, std::vector<ModuleInfo>& outModules) {
        std::lock_guard<std::mutex> lk(m_mtx);
        outModules.clear();
        auto pit = m_modules.find(hProc);
        if (pit == m_modules.end()) return false;
        for (const auto& [base, mod] : pit->second) {
            ModuleInfo m = mod;
            m.pid = pid;
            outModules.push_back(std::move(m));
        }
        return !outModules.empty();
    }

    // B52: a system-wide thread snapshot is slow (~43 ms on a dev PC); simulate its cost.
    void SetEnumThreadsDelayMs(uint32_t ms) { m_enumThreadsDelayMs.store(ms); }

    bool EnumThreadIds(uint32_t pid, std::vector<uint32_t>& outTids) {
        if (const uint32_t d = m_enumThreadsDelayMs.load()) std::this_thread::sleep_for(std::chrono::milliseconds(d));
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_profThreads.find(pid);
        if (it == m_profThreads.end()) {
            outTids.clear();
            return true;
        }
        outTids = it->second;
        return true;
    }

    bool OpenThreadForSampling(uint32_t tid, ThreadHandle& outThread) {
        outThread = tid;
        return tid != 0;
    }

    bool QueryThreadMetadata(ProcessHandle /*hProc*/, ThreadHandle /*hThread*/, uint32_t pid, uint32_t tid,
                             ProfThreadWire& outInfo) {
        std::lock_guard<std::mutex> lk(m_mtx);
        auto it = m_profThreadMeta.find(tid);
        if (it != m_profThreadMeta.end()) {
            outInfo = it->second;
            outInfo.pid = pid;
            outInfo.tid = tid;
            return true;
        }
        outInfo = ProfThreadWire{};
        outInfo.pid = pid;
        outInfo.tid = tid;
        return true;
    }

    bool QueryThreadTimesAndCycles(ThreadHandle hThread, uint64_t& outCycles, uint64_t& outCpuTime100ns) {
        std::lock_guard<std::mutex> lk(m_mtx);
        uint64_t step = 0;
        if (auto it = m_threadCyclesStep.find(hThread); it != m_threadCyclesStep.end()) {
            step = it->second;
        }
        m_threadCyclesAccum[hThread] += step;
        outCycles = m_threadCyclesAccum[hThread];
        outCpuTime100ns = outCycles / 100;
        return true;
    }

    void WaitMicros(uint32_t us) {
        if (us > 0) {
            std::this_thread::sleep_for(std::chrono::microseconds(us));
        }
    }

private:
    std::mutex m_mtx;
    std::condition_variable m_evCv;
    std::condition_variable m_continueCv;
    uint32_t m_nextLaunchPid = 100;
    std::string m_failLaunchErr;
    bool m_lastKillOnExit = true;

    std::queue<DebugEvent> m_events;
    std::unordered_map<ProcessHandle, std::unordered_map<uint64_t, uint8_t>> m_memory;
    std::unordered_map<ThreadHandle, Registers> m_regs;
    std::unordered_map<ThreadHandle, int> m_suspendCounts;
    std::unordered_map<ProcessHandle, std::unordered_map<uint64_t, ModuleInfo>> m_modules;
    std::unordered_map<ProcessHandle, std::unordered_map<uint64_t, std::string>> m_debugStrings;

    std::vector<ContinueRecord> m_continueHistory;
    std::vector<ProcessHandle> m_breakCalls;
    std::vector<ProcessHandle> m_terminateCalls;
    std::vector<uint32_t> m_detachCalls;

    std::unordered_map<ProcessHandle, bool> m_procAlive;
    std::unordered_map<ProcessHandle, uint32_t> m_procExitCode;
    std::unordered_map<uint32_t, std::vector<uint32_t>> m_profThreads;
    std::unordered_map<uint32_t, ProfThreadWire> m_profThreadMeta;
    std::unordered_map<ThreadHandle, uint64_t> m_threadCyclesStep;
    std::atomic<uint32_t> m_enumThreadsDelayMs{0};
    std::unordered_map<ThreadHandle, uint64_t> m_threadCyclesAccum;
};

// -----------------------------------------------------------------------------
// Inheritance-based Test Override for Agent Traits Bundle
// -----------------------------------------------------------------------------
struct TestX64AgentTraits : WinX64AgentTraits {
    template <typename T> using ProcessBackend = MockProcessBackend<T>;
};

static_assert(AgentTraits<TestX64AgentTraits>);

} // namespace wdbg
