#pragma once

#include "profiler_session.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <unordered_set>

namespace wdbg {

template <AgentTraits Traits>
ProfilerSessionT<Traits>::ProfilerSessionT(EventCallback onEvent)
    : m_onEvent(std::move(onEvent)) {}

template <AgentTraits Traits>
ProfilerSessionT<Traits>::~ProfilerSessionT() {
    uint64_t tot = 0, drop = 0;
    Stop(0, false, tot, drop);
}

template <AgentTraits Traits>
bool ProfilerSessionT<Traits>::Start(const ProfConfigWire& cfg, uint32_t& outPid, std::string& outErr) {
    outPid = 0;
    outErr.clear();

    // Cleanly stop any prior profiling session first.
    {
        uint64_t prevTot = 0, prevDrop = 0;
        Stop(0, false, prevTot, prevDrop);
    }

    const uint32_t selfPid = m_backend.CurrentProcessId();
    if (cfg.pid != 0 && cfg.pid == selfPid) {
        outErr = "Refusing to profile ValkAgent itself";
        return false;
    }

    ProfConfigWire norm = cfg;
    if (norm.sampleRateHz < 10) norm.sampleRateHz = 10;
    if (norm.sampleRateHz > 4000) norm.sampleRateHz = 4000;
    if (norm.stackBytesPerSample == 0) norm.stackBytesPerSample = 4096;
    if (norm.stackBytesPerSample > kMaxProfStackBytes) norm.stackBytesPerSample = kMaxProfStackBytes;
    if ((norm.sourceFlags & (kProfSourceTimer | kProfSourceEtw)) == 0) {
        norm.sourceFlags |= kProfSourceTimer;
    }

    uint32_t pid = 0;
    ProcessHandle hProc{};
    ThreadHandle hMainThread{};
    uint32_t osErr = 0;
    bool launchedByUs = false;

    if (norm.pid == 0) {
        if (norm.exePath.empty()) {
            outErr = "ProfStart requires either pid > 0 or non-empty exePath";
            return false;
        }
        if (!m_backend.LaunchForProfiling(norm.exePath, norm.args, norm.cwd, pid, hProc, hMainThread, osErr, outErr)) {
            return false;
        }
        launchedByUs = true;
    } else {
        if (!m_backend.OpenForProfiling(norm.pid, hProc, osErr, outErr)) {
            return false;
        }
        pid = norm.pid;
    }

    std::vector<ModuleInfo> initMods;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_config = norm;
        m_hProc = hProc;
        m_launchedByUs = launchedByUs;
        m_knownModules.clear();
        m_cachedThreads.clear();
        m_startTp = std::chrono::steady_clock::now();
        m_activePid.store(pid);
        m_totalSamples.store(0);
        m_droppedSamples.store(0);
        m_stopRequested.store(false);
        m_terminateOnStop.store(false);
        m_running.store(true);

        RefreshModulesLocked(initMods);
    }

    if (!initMods.empty()) {
        EmitModules(pid, initMods);
    }
    EmitStatus(ProfStatusState::Running, pid, 0, "profiling started");

    // Start the sampler thread BEFORE resuming the launched main thread so we capture from startup.
    m_workerThread = std::thread(&ProfilerSessionT::SamplerLoop, this);

    if (launchedByUs && hMainThread) {
        m_backend.ResumeThread(hMainThread);
        m_backend.CloseThreadHandle(hMainThread);
    }

    outPid = pid;
    return true;
}

template <AgentTraits Traits>
bool ProfilerSessionT<Traits>::Stop(uint32_t pid, bool terminateTarget, uint64_t& outTotalSamples,
                                    uint64_t& outDroppedSamples) {
    const uint32_t active = m_activePid.load();
    if (pid != 0 && active != 0 && pid != active) {
        outTotalSamples = m_totalSamples.load();
        outDroppedSamples = m_droppedSamples.load();
        return false;
    }

    if (terminateTarget) {
        m_terminateOnStop.store(true);
    }
    m_stopRequested.store(true);

    if (m_workerThread.joinable()) {
        if (std::this_thread::get_id() != m_workerThread.get_id()) {
            m_workerThread.join();
        } else {
            m_workerThread.detach();
        }
    }

    outTotalSamples = m_totalSamples.load();
    outDroppedSamples = m_droppedSamples.load();
    return true;
}

template <AgentTraits Traits>
void ProfilerSessionT<Traits>::OnClientDisconnected() {
    bool killTarget = false;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        killTarget = m_launchedByUs && ((m_config.sourceFlags & kProfFlagKillOnStop) != 0);
    }
    uint64_t tot = 0, drop = 0;
    Stop(0, killTarget, tot, drop);
}

template <AgentTraits Traits>
bool ProfilerSessionT<Traits>::GetModules(uint32_t pid, std::vector<ModuleInfo>& outModules) {
    outModules.clear();
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        const uint32_t active = m_activePid.load();
        if (m_hProc && (pid == 0 || pid == active)) {
            std::vector<ModuleInfo> newlyFound;
            RefreshModulesLocked(newlyFound);
            outModules.reserve(m_knownModules.size());
            for (const auto& [base, mod] : m_knownModules) {
                outModules.push_back(mod);
            }
            return true;
        }
    }

    if (pid == 0) return false;
    ProcessHandle hTemp{};
    uint32_t osErr = 0;
    std::string err;
    if (!m_backend.OpenForProfiling(pid, hTemp, osErr, err)) {
        return false;
    }
    bool ok = m_backend.EnumModules(pid, hTemp, outModules);
    m_backend.CloseProcessHandle(hTemp);
    return ok;
}

template <AgentTraits Traits>
bool ProfilerSessionT<Traits>::GetThreads(uint32_t pid, std::vector<ProfThreadWire>& outThreads) {
    outThreads.clear();
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        const uint32_t active = m_activePid.load();
        if (!m_cachedThreads.empty() && (pid == 0 || pid == active)) {
            outThreads = m_cachedThreads;
            return true;
        }
    }

    const uint32_t targetPid = (pid != 0) ? pid : m_activePid.load();
    if (targetPid == 0) return false;

    std::vector<uint32_t> tids;
    if (!m_backend.EnumThreadIds(targetPid, tids)) return false;

    ProcessHandle hTemp{};
    uint32_t osErr = 0;
    std::string err;
    const bool openedProc = m_backend.OpenForProfiling(targetPid, hTemp, osErr, err);

    for (uint32_t tid : tids) {
        ProfThreadWire info{};
        info.pid = targetPid;
        info.tid = tid;
        ThreadHandle hThread{};
        if (m_backend.OpenThreadForSampling(tid, hThread)) {
            m_backend.QueryThreadMetadata(openedProc ? hTemp : ProcessHandle{}, hThread, targetPid, tid, info);
            m_backend.CloseThreadHandle(hThread);
        }
        outThreads.push_back(std::move(info));
    }

    if (openedProc) {
        m_backend.CloseProcessHandle(hTemp);
    }
    return true;
}

template <AgentTraits Traits>
bool ProfilerSessionT<Traits>::ReadMemory(uint32_t pid, uint64_t addr, uint32_t size, std::vector<uint8_t>& outData) {
    outData.clear();
    if (size == 0) return true;
    std::lock_guard<std::mutex> lk(m_stateMtx);
    if (!m_hProc || (pid != 0 && pid != m_activePid.load())) {
        return false;
    }
    outData.resize(size);
    size_t got = 0;
    bool ok = m_backend.ReadMemory(
        m_hProc, addr,
        std::span<std::byte>(reinterpret_cast<std::byte*>(outData.data()), outData.size()),
        got);
    if (!ok || got == 0) {
        outData.clear();
        return false;
    }
    outData.resize(got);
    return true;
}

template <AgentTraits Traits>
bool ProfilerSessionT<Traits>::RefreshModulesLocked(std::vector<ModuleInfo>& outNewModules) {
    outNewModules.clear();
    if (!m_hProc) return false;
    const uint32_t pid = m_activePid.load();
    std::vector<ModuleInfo> current;
    if (!m_backend.EnumModules(pid, m_hProc, current)) {
        return false;
    }
    for (auto& m : current) {
        auto it = m_knownModules.find(m.baseAddress);
        if (it == m_knownModules.end() ||
            it->second.imageSize != m.imageSize ||
            it->second.timeDateStamp != m.timeDateStamp) {
            m_knownModules[m.baseAddress] = m;
            outNewModules.push_back(std::move(m));
        }
    }
    return !outNewModules.empty();
}

template <AgentTraits Traits>
bool ProfilerSessionT<Traits>::FindModuleForPcLocked(uint64_t pc, CodeKind& outCodeKind) const {
    outCodeKind = CodeKind::X64;
    for (const auto& [base, m] : m_knownModules) {
        if (pc >= base && pc < base + static_cast<uint64_t>(m.imageSize)) {
            if (!m.codeRanges.empty()) {
                outCodeKind = CodeKindAtRva(m.codeRanges, static_cast<uint32_t>(pc - base));
            }
            return true;
        }
    }
    return false;
}

template <AgentTraits Traits>
void ProfilerSessionT<Traits>::RefreshThreads(std::vector<TrackedThread>& threads) {
    const uint32_t pid = m_activePid.load();
    std::vector<uint32_t> tids;
    if (!m_backend.EnumThreadIds(pid, tids)) return;

    for (auto& t : threads) {
        t.seenInRefresh = false;
    }

    std::unordered_map<uint32_t, size_t> indexByTid;
    indexByTid.reserve(threads.size());
    for (size_t i = 0; i < threads.size(); ++i) {
        indexByTid[threads[i].tid] = i;
    }

    ProcessHandle hProcSnapshot{};
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        hProcSnapshot = m_hProc;
    }

    for (uint32_t tid : tids) {
        auto it = indexByTid.find(tid);
        if (it != indexByTid.end()) {
            threads[it->second].seenInRefresh = true;
            // Re-check thread name if it was initially unnamed (threads often name themselves after start)
            if (threads[it->second].meta.name.empty()) {
                ProfThreadWire updated{};
                if (m_backend.QueryThreadMetadata(hProcSnapshot, threads[it->second].handle, pid, tid, updated) &&
                    !updated.name.empty()) {
                    threads[it->second].meta.name = std::move(updated.name);
                }
            }
            continue;
        }
        ThreadHandle hThread{};
        if (!m_backend.OpenThreadForSampling(tid, hThread)) continue;
        TrackedThread tt{};
        tt.tid = tid;
        tt.handle = hThread;
        tt.seenInRefresh = true;
        m_backend.QueryThreadMetadata(hProcSnapshot, hThread, pid, tid, tt.meta);
        threads.push_back(std::move(tt));
    }

    // Close handles for exited threads
    auto eraseIt = std::remove_if(threads.begin(), threads.end(), [&](TrackedThread& t) {
        if (!t.seenInRefresh) {
            m_backend.CloseThreadHandle(t.handle);
            return true;
        }
        return false;
    });
    threads.erase(eraseIt, threads.end());

    // Update cached thread snapshot for ProfThreads RPC & late query after process exit
    std::lock_guard<std::mutex> lk(m_stateMtx);
    for (const auto& t : threads) {
        bool found = false;
        for (auto& existing : m_cachedThreads) {
            if (existing.tid == t.tid) {
                if (existing.name.empty() && !t.meta.name.empty()) existing.name = t.meta.name;
                if (existing.stackBase == 0) existing.stackBase = t.meta.stackBase;
                if (existing.stackLimit == 0) existing.stackLimit = t.meta.stackLimit;
                found = true;
                break;
            }
        }
        if (!found) {
            m_cachedThreads.push_back(t.meta);
        }
    }
}

template <AgentTraits Traits>
void ProfilerSessionT<Traits>::FlushBatch(std::vector<ProfSampleWire>& batch) {
    if (batch.empty()) return;
    if (m_onEvent) {
        ByteWriter w;
        w.WriteU32(static_cast<uint32_t>(batch.size()));
        for (const auto& s : batch) {
            w.WriteProfSample(s);
        }
        m_onEvent(MsgType::EvtProfSamples, w.Data());
    }
    batch.clear();
}

template <AgentTraits Traits>
void ProfilerSessionT<Traits>::EmitModules(uint32_t pid, const std::vector<ModuleInfo>& mods) {
    if (mods.empty() || !m_onEvent) return;
    ByteWriter w;
    w.WriteU32(pid);
    w.WriteU32(static_cast<uint32_t>(mods.size()));
    for (const auto& m : mods) {
        w.WriteModuleInfo(m);
    }
    m_onEvent(MsgType::EvtProfModules, w.Data());
}

template <AgentTraits Traits>
void ProfilerSessionT<Traits>::EmitStatus(ProfStatusState state, uint32_t pid, uint32_t exitCode,
                                          const std::string& msg) {
    if (!m_onEvent) return;
    ProfStatusWire st{};
    st.state = state;
    st.pid = pid;
    st.exitCode = exitCode;
    st.totalSamples = m_totalSamples.load();
    st.droppedSamples = m_droppedSamples.load();
    st.message = msg;
    ByteWriter w;
    w.WriteProfStatus(st);
    m_onEvent(MsgType::EvtProfStatus, w.Data());
}

template <AgentTraits Traits>
void ProfilerSessionT<Traits>::SamplerLoop() {
    ProfConfigWire cfg{};
    ProcessHandle hProc{};
    std::chrono::steady_clock::time_point startTp{};
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        cfg = m_config;
        hProc = m_hProc;
        startTp = m_startTp;
    }

    const uint32_t pid = m_activePid.load();
    const uint64_t periodNs = 1000000000ULL / static_cast<uint64_t>(cfg.sampleRateHz);
    const auto periodDur = std::chrono::nanoseconds(periodNs);

    auto elapsedNs = [&]() -> uint64_t {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - startTp).count());
    };

    std::vector<TrackedThread> threads;
    std::vector<ProfSampleWire> batch;
    batch.reserve(32);

    size_t rrIndex = 0;
    uint64_t lastThreadRefreshNs = 0;
    uint64_t lastModuleRefreshNs = 0;
    uint64_t lastAliveCheckNs = 0;
    uint64_t lastFlushNs = 0;
    bool targetExited = false;
    uint32_t exitCode = 0;

    // B52: thread/module discovery must not eat the sample budget. A Toolhelp thread snapshot walks every thread on
    // the system (~43 ms with ~5,600 threads on a dev PC), and the module refresh re-reads every PE header, so the
    // fixed 50 ms / 150 ms / 25 ms cadences left 1 kHz capture at 60-190 Hz. Each refresh is timed, and the next one
    // waits at least kRefreshCostFactor x its cost (the old cadences stay the minimum).
    constexpr uint64_t kRefreshCostFactor = 20;
    uint64_t threadRefreshIntervalNs = 50000000ULL;
    uint64_t moduleRefreshIntervalNs = 150000000ULL;
    uint64_t unknownPcRescanIntervalNs = 25000000ULL;
    auto timedThreadRefresh = [&] {
        const uint64_t t0 = elapsedNs();
        RefreshThreads(threads);
        const uint64_t cost = elapsedNs() - t0;
        threadRefreshIntervalNs = (std::max)(uint64_t(50000000ULL), cost * kRefreshCostFactor);
    };
    auto timedModuleRefreshLocked = [&](std::vector<ModuleInfo>& found) {
        const uint64_t t0 = elapsedNs();
        const bool any = RefreshModulesLocked(found);
        const uint64_t cost = elapsedNs() - t0;
        moduleRefreshIntervalNs = (std::max)(uint64_t(150000000ULL), cost * kRefreshCostFactor);
        unknownPcRescanIntervalNs = (std::max)(uint64_t(25000000ULL), cost * kRefreshCostFactor);
        return any;
    };

    timedThreadRefresh();

    auto nextTick = std::chrono::steady_clock::now();

    // RAII guard guaranteeing ResumeThread is ALWAYS balanced with SuspendThread.
    struct ScopedResume {
        Backend& backend;
        ThreadHandle h;
        bool active;
        ~ScopedResume() {
            if (active) backend.ResumeThread(h);
        }
    };

    while (!m_stopRequested.load()) {
        const uint64_t nowNs = elapsedNs();

        if (cfg.maxDurationMs > 0 && nowNs >= static_cast<uint64_t>(cfg.maxDurationMs) * 1000000ULL) {
            break;
        }

        if (nowNs - lastAliveCheckNs >= 20000000ULL || threads.empty()) {
            lastAliveCheckNs = nowNs;
            if (!m_backend.IsProcessAlive(hProc, exitCode)) {
                targetExited = true;
                break;
            }
        }

        if (nowNs - lastThreadRefreshNs >= threadRefreshIntervalNs || threads.empty()) {
            lastThreadRefreshNs = nowNs;
            timedThreadRefresh();
        }

        if (nowNs - lastModuleRefreshNs >= moduleRefreshIntervalNs) {
            lastModuleRefreshNs = nowNs;
            std::vector<ModuleInfo> newlyFound;
            {
                std::lock_guard<std::mutex> lk(m_stateMtx);
                timedModuleRefreshLocked(newlyFound);
            }
            if (!newlyFound.empty()) {
                EmitModules(pid, newlyFound);
            }
        }

        if (!threads.empty()) {
            if (rrIndex >= threads.size()) rrIndex = 0;
            TrackedThread& tt = threads[rrIndex];
            rrIndex = (rrIndex + 1) % threads.size();

            Registers regs{};
            uint64_t cycles = 0;
            uint64_t cpu100ns = 0;
            bool gotTimes = false;
            std::vector<uint8_t> stackBuf;
            uint64_t stackBaseVa = 0;
            bool captured = false;

            if (m_backend.SuspendThread(tt.handle)) {
                ScopedResume resumeGuard{m_backend, tt.handle, true};

                if (m_backend.GetThreadRegs(tt.handle, regs, true)) {
                    captured = true;
                    gotTimes = m_backend.QueryThreadTimesAndCycles(tt.handle, cycles, cpu100ns);

                    // §8.8 Contract #1 & #2: Capture raw stack snapshot for host-side SymbolManager::UnwindStack
                    // ARM64: see HANDOFF §8 (on ARM64EC, native SP maps onto regs.rsp).
                    stackBaseVa = regs.rsp;
                    if (stackBaseVa != 0 && cfg.stackBytesPerSample > 0) {
                        uint32_t wantBytes = cfg.stackBytesPerSample;
                        if (tt.meta.stackBase > stackBaseVa &&
                            (tt.meta.stackBase - stackBaseVa) < wantBytes) {
                            wantBytes = static_cast<uint32_t>(tt.meta.stackBase - stackBaseVa);
                        }
                        if (wantBytes > 0) {
                            stackBuf.resize(wantBytes);
                            size_t got = 0;
                            bool ok = m_backend.ReadMemory(
                                hProc, stackBaseVa,
                                std::span<std::byte>(reinterpret_cast<std::byte*>(stackBuf.data()), wantBytes),
                                got);
                            if (!ok || got == 0) {
                                // Crossed an unmapped guard/stack-top page: retry up to the current 4 KB page end.
                                uint32_t toPageEnd = static_cast<uint32_t>(4096u - (stackBaseVa & 4095u));
                                if (toPageEnd > 0 && toPageEnd < wantBytes) {
                                    stackBuf.resize(toPageEnd);
                                    ok = m_backend.ReadMemory(
                                        hProc, stackBaseVa,
                                        std::span<std::byte>(reinterpret_cast<std::byte*>(stackBuf.data()), toPageEnd),
                                        got);
                                }
                            }
                            if (ok && got > 0) {
                                stackBuf.resize(got);
                            } else {
                                stackBuf.clear();
                            }
                        }
                    }
                }
            }

            if (captured) {
                const uint64_t sampleNs = elapsedNs();

                // Off-CPU detection via QueryThreadCycleTime delta (exact on Windows/WoA).
                // On Wine where QueryThreadCycleTime may return 0, the host symbolizer also detects
                // blocked OS wait frames (NtWaitForSingleObject/WaitForSingleObjectEx).
                bool isOffCpu = false;
                if ((cfg.sourceFlags & kProfSourceOffCpu) != 0 && gotTimes) {
                    if (cycles > 0) {
                        tt.cyclesWork = true;
                    }
                    if (tt.cyclesWork && tt.hasPrevCycles) {
                        // B51: "no cycles since the last sample" is not exact. Suspending a thread that waits
                        // alertably (an idle thread-pool worker in NtWaitForWorkViaWorkerFactory) wakes it to run the
                        // suspend APC: ~10k cycles per sample (max ~40k measured), while a running thread uses tens of
                        // millions per interval. Below kIdleCycleDelta (well under 0.1 ms of CPU) it was waiting.
                        constexpr uint64_t kIdleCycleDelta = 200000;
                        if (cycles >= tt.prevCycles && cycles - tt.prevCycles < kIdleCycleDelta) {
                            isOffCpu = true;
                        }
                    } else if (!tt.cyclesWork && tt.hasPrevCycles) {
                        if (cpu100ns > tt.prevCpu100ns) {
                            tt.lastCpuAdvanceNs = sampleNs;
                        }
                    }
                    tt.prevCycles = cycles;
                    tt.prevCpu100ns = cpu100ns;
                    tt.hasPrevCycles = true;
                    if (tt.lastCpuAdvanceNs == 0) tt.lastCpuAdvanceNs = sampleNs;
                }

                // Spike 7 (Monitor mode): if PC is outside all known modules, immediately re-scan
                // (throttled to 25 ms) and emit EvtProfModules BEFORE this sample batch!
                CodeKind codeKind = CodeKind::X64;
                std::vector<ModuleInfo> newlyFound;
                bool known = false;
                {
                    std::lock_guard<std::mutex> lk(m_stateMtx);
                    known = FindModuleForPcLocked(regs.rip, codeKind);
                    if (!known && (sampleNs - lastModuleRefreshNs >= unknownPcRescanIntervalNs ||
                                   m_knownModules.empty())) {
                        lastModuleRefreshNs = sampleNs;
                        if (timedModuleRefreshLocked(newlyFound)) {
                            known = FindModuleForPcLocked(regs.rip, codeKind);
                        }
                    }
                }
                if (!newlyFound.empty()) {
                    FlushBatch(batch);
                    EmitModules(pid, newlyFound);
                    lastFlushNs = sampleNs;
                }

                // Adaptive sample weight: elapsed wall time since this thread's last sample.
                uint64_t weightNs = periodNs * static_cast<uint64_t>(threads.size());
                if (tt.lastSampleNs > 0 && sampleNs > tt.lastSampleNs) {
                    const uint64_t dt = sampleNs - tt.lastSampleNs;
                    const uint64_t minW = (std::max)(uint64_t(100000ULL), periodNs / 2);
                    const uint64_t maxW = periodNs * static_cast<uint64_t>(threads.size()) * 20ULL;
                    weightNs = (std::min)(maxW, (std::max)(minW, dt));
                }
                tt.lastSampleNs = sampleNs;

                ProfSampleWire sample{};
                sample.timestampNs = sampleNs;
                sample.weightNs = weightNs;
                sample.pid = pid;
                sample.tid = tt.tid;
                sample.unixTid = tt.meta.unixTid;
                sample.cpu = 0;
                sample.cpuCluster = 0;
                sample.source = 1; // SampleSource::Timer
                sample.codeKind = static_cast<uint8_t>(codeKind);
                sample.flags = kProfSampleHasRegs | (isOffCpu ? kProfSampleOffCpu : 0);
                sample.waitReason = isOffCpu ? "wait" : "";
                sample.regs = regs;
                sample.stackBaseVa = stackBaseVa;
                sample.stackBytes = std::move(stackBuf);

                batch.push_back(std::move(sample));
                m_totalSamples.fetch_add(1);

                if (batch.size() >= 32 || (sampleNs - lastFlushNs) >= 50000000ULL) {
                    FlushBatch(batch);
                    lastFlushNs = sampleNs;
                }
            }
        }

        // Adaptive pacing (HANDOFF §8.7 #5): never burst back-to-back suspends if a sample took longer than period.
        nextTick += periodDur;
        auto nowTp = std::chrono::steady_clock::now();
        if (nextTick <= nowTp) {
            nextTick = nowTp + periodDur;
        } else {
            auto waitUs = std::chrono::duration_cast<std::chrono::microseconds>(nextTick - nowTp).count();
            if (waitUs > 0) {
                m_backend.WaitMicros(static_cast<uint32_t>(waitUs));
            }
        }
    }

    // Final flush before status event and teardown
    FlushBatch(batch);

    // One last thread refresh while process might still be alive so names are preserved
    if (!targetExited) {
        RefreshThreads(threads);
    }

    for (auto& t : threads) {
        m_backend.CloseThreadHandle(t.handle);
    }
    threads.clear();

    ProcessHandle toClose{};
    bool shouldKill = false;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        toClose = m_hProc;
        shouldKill = m_launchedByUs && m_terminateOnStop.load() && !targetExited;
        m_hProc = ProcessHandle{};
        m_running.store(false);
    }

    if (toClose) {
        if (shouldKill) {
            m_backend.TerminateProcess(toClose, 0);
        }
        m_backend.CloseProcessHandle(toClose);
    }

    if (targetExited) {
        EmitStatus(ProfStatusState::Exited, pid, exitCode, "target exited");
    } else {
        EmitStatus(ProfStatusState::Stopped, pid, 0, "profiling stopped");
    }
}

} // namespace wdbg
