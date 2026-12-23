#pragma once

// ValkyrieProf monitor-mode sampler session (HANDOFF §8.3, §8.4, §8.8).
// OS-free traits-driven core: compiles identically with WinX64AgentTraits and TestX64AgentTraits.

#include "agent_traits.hpp"
#include "wire_protocol.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace wdbg {

template <AgentTraits Traits>
class ProfilerSessionT {
public:
    using Arch = typename Traits::Arch;
    using Registers = typename Arch::Registers;
    using Backend = typename Traits::template ProcessBackend<Traits>;
    using ProcessHandle = typename Backend::ProcessHandle;
    using ThreadHandle = typename Backend::ThreadHandle;
    using EventCallback = std::function<void(MsgType, const std::vector<uint8_t>&)>;

    explicit ProfilerSessionT(EventCallback onEvent);
    ~ProfilerSessionT();

    ProfilerSessionT(const ProfilerSessionT&) = delete;
    ProfilerSessionT& operator=(const ProfilerSessionT&) = delete;

    // Access backend (for unit tests with MockProcessBackend)
    Backend& GetBackend() { return m_backend; }
    const Backend& GetBackend() const { return m_backend; }

    // Start monitor-mode profiling (cfg.pid == 0 launches cfg.exePath without DEBUG_PROCESS;
    // cfg.pid > 0 opens an existing process in monitor mode).
    bool Start(const ProfConfigWire& cfg, uint32_t& outPid, std::string& outErr);

    // Stop active profiling session (flushes pending batches and joins sampler thread).
    bool Stop(uint32_t pid, bool terminateTarget, uint64_t& outTotalSamples, uint64_t& outDroppedSamples);

    // Called by TcpServerT when a client disconnects unexpectedly.
    void OnClientDisconnected();

    // Monitor-mode inspection RPCs (no DEBUG_PROCESS required).
    bool GetModules(uint32_t pid, std::vector<ModuleInfo>& outModules);
    bool GetThreads(uint32_t pid, std::vector<ProfThreadWire>& outThreads);

    // Memory read fallback for active profiled process (used by host SymbolManager for .pdata/UNWIND_INFO).
    bool ReadMemory(uint32_t pid, uint64_t addr, uint32_t size, std::vector<uint8_t>& outData);

    bool IsRunning() const { return m_running.load(); }
    uint32_t ActivePid() const { return m_activePid.load(); }

private:
    struct TrackedThread {
        uint32_t tid = 0;
        ThreadHandle handle{};
        ProfThreadWire meta{};
        bool hasPrevCycles = false;
        bool cyclesWork = false;
        uint64_t prevCycles = 0;
        uint64_t prevCpu100ns = 0;
        uint64_t lastCpuAdvanceNs = 0;
        uint64_t lastSampleNs = 0;
        bool seenInRefresh = false;
    };

    void SamplerLoop();
    void RefreshThreads(std::vector<TrackedThread>& threads);
    bool RefreshModulesLocked(std::vector<ModuleInfo>& outNewModules);
    bool FindModuleForPcLocked(uint64_t pc, CodeKind& outCodeKind) const;
    void FlushBatch(std::vector<ProfSampleWire>& batch);
    void EmitModules(uint32_t pid, const std::vector<ModuleInfo>& mods);
    void EmitStatus(ProfStatusState state, uint32_t pid, uint32_t exitCode, const std::string& msg);

    EventCallback m_onEvent;
    Backend m_backend;

    mutable std::mutex m_stateMtx;
    ProfConfigWire m_config{};
    ProcessHandle m_hProc{};
    bool m_launchedByUs = false;
    std::unordered_map<uint64_t, ModuleInfo> m_knownModules; // baseAddress -> ModuleInfo
    std::vector<ProfThreadWire> m_cachedThreads;
    std::chrono::steady_clock::time_point m_startTp{};

    std::atomic<bool> m_running{false};
    std::atomic<bool> m_stopRequested{false};
    std::atomic<bool> m_terminateOnStop{false};
    std::atomic<uint32_t> m_activePid{0};
    std::atomic<uint64_t> m_totalSamples{0};
    std::atomic<uint64_t> m_droppedSamples{0};

    std::thread m_workerThread;
};

} // namespace wdbg

#include "profiler_session.inl"
