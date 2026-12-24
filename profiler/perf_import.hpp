#pragma once

// OS-free perf.data -> ProfileSessionData converter (HANDOFF §8.3, §8.4, §8.6).
// Combines Linux perf.data samples (PMU groups, callchains, off-CPU), agent-reported PE module maps
// (for anonymous MSVC PE images under Wine, §8.7 #2), ELF64 symbol tables, /proc/kallsyms, and
// per-cluster CPU topology into a unified ProfileSessionData ready for AggregateProfile & ExportValkProfJson.

#include "aggregate.hpp"
#include "classify.hpp"
#include "elf_symbols.hpp"
#include "perf_data_reader.hpp"
#include "profile_model.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <functional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace wdbg::prof {

struct PerfImportOptions {
    std::string targetName;
    std::string hostDesc;
    uint32_t sampleRateHz = 1000;
    uint32_t filterPid = 0; // 0 = keep all PIDs in perf.data
    std::unordered_map<uint32_t, uint8_t> cpuToCluster;
    // B55: live --android merge. perf.data carries Linux pids/tids and CLOCK_MONOTONIC times, while the agent's
    // modules, threads and timer samples carry Windows pids/tids and ns since ProfStart. When agentPid is set,
    // samples of filterPid are matched against agent modules of agentPid and re-keyed to the Windows ids, and
    // timeOffsetNs (if hasTimeOffset) is added to every perf timestamp so both sources share one time axis.
    uint32_t agentPid = 0;
    bool hasTimeOffset = false;
    int64_t timeOffsetNs = 0;
};

// Optional callbacks for resolving ELF file offsets and PE addresses (with DIA PDBs).
using ResolveElfFn = std::function<std::string(const std::string& path, uint64_t fileOffset)>;
using ResolvePeFn = std::function<bool(uint32_t pid, uint64_t va, ResolvedFrame& outFrame)>;

inline void ImportPerfDataToSession(const PerfDataFile& perf,
                                    const PerfImportOptions& opts,
                                    const KallsymsTable* kallsyms,
                                    const ResolveElfFn& resolveElf,
                                    const ResolvePeFn& resolvePe,
                                    const std::vector<ModuleInfo>& agentModules,
                                    const std::vector<ProfThreadInfo>& agentThreads,
                                    ProfileSessionData& out) {
    if (out.targetName.empty()) {
        out.targetName = opts.targetName.empty() ? "perf.data" : opts.targetName;
    }
    if (out.nativeMachine.empty()) {
        out.nativeMachine = "arm64";
    }
    if (out.hostDesc.empty()) {
        out.hostDesc = opts.hostDesc.empty() ? "Android (ARM64 simpleperf)" : opts.hostDesc;
    }
    if (out.sampleRateHz == 0) {
        out.sampleRateHz = opts.sampleRateHz ? opts.sampleRateHz : 1000u;
    }

    // 1. Merge agent PE modules (keyed by pid, baseAddress) + perf.data MMAP2 ELF mappings
    auto hasModule = [&](uint32_t pid, uint64_t base) {
        for (const auto& m : out.modules) {
            if (m.pid == pid && m.baseAddress == base) return true;
        }
        return false;
    };
    for (const auto& m : agentModules) {
        if (!hasModule(m.pid, m.baseAddress)) {
            out.modules.push_back(m);
        }
    }

    // Index MMAP2 records by pid (sorted by addr for fast lookup)
    std::vector<PerfMmapRecord> sortedMmaps;
    sortedMmaps.reserve(perf.mmaps.size());
    for (const auto& mm : perf.mmaps) {
        if (opts.filterPid != 0 && mm.pid != 0 && mm.pid != opts.filterPid) continue;
        if (mm.len == 0) continue;
        sortedMmaps.push_back(mm);
        // Add non-anonymous file-backed ELF mappings to out.modules so ClassifierTable & Exporters see them
        if (!mm.filename.empty() && mm.filename.rfind("//", 0) != 0 && mm.filename[0] != '[') {
            if (!hasModule(mm.pid, mm.addr)) {
                ModuleInfo em{};
                em.pid = mm.pid;
                em.baseAddress = mm.addr;
                em.imageSize = static_cast<uint32_t>((std::min)(mm.len, uint64_t(0xFFFFFFFFu)));
                em.dllName = mm.filename;
                out.modules.push_back(std::move(em));
            }
        }
    }

    auto findAgentMod = [&](uint32_t pid, uint64_t va) -> const ModuleInfo* {
        const uint32_t winPid = (opts.agentPid != 0 && pid == opts.filterPid) ? opts.agentPid : pid;
        for (const auto& m : agentModules) {
            if ((m.pid == winPid || m.pid == pid || m.pid == 0 || pid == 0) &&
                va >= m.baseAddress && va - m.baseAddress < static_cast<uint64_t>(m.imageSize)) {
                return &m;
            }
        }
        return nullptr;
    };

    auto findMmap = [&](uint32_t pid, uint64_t va) -> const PerfMmapRecord* {
        // Walk in reverse so newer mappings override older ones at the same VA
        for (auto it = sortedMmaps.rbegin(); it != sortedMmaps.rend(); ++it) {
            if ((it->pid == pid || it->pid == 0 || pid == 0) &&
                va >= it->addr && va - it->addr < it->len) {
                return &(*it);
            }
        }
        return nullptr;
    };

    // 2. Thread names from PERF_RECORD_COMM + agentThreads (§8.7 #4)
    // Fold Linux perf tids onto agent Windows tids so both sources share one timeline track:
    //   (a) exact ProfThreadInfo::unixTid match,
    //   (b) unique 15-char Linux comm prefix match against agent thread name (Wine forwards SetThreadDescription
    //       to /proc/<pid>/task/<tid>/comm truncated to 15 chars, e.g. "MainRenderThrea" <-> "MainRenderThread"),
    //   (c) Linux thread-group leader (tid == filterPid) -> first unclaimed agent thread (main thread).
    std::unordered_map<uint32_t, std::string> commByTid;
    for (const auto& c : perf.comms) {
        if (opts.filterPid != 0 && c.pid != 0 && c.pid != opts.filterPid) continue;
        if (!c.comm.empty()) commByTid[c.tid] = c.comm;
    }
    auto hasThread = [&](uint32_t tid) {
        for (const auto& t : out.threads) {
            if (t.tid == tid || (t.unixTid != 0 && t.unixTid == tid)) return true;
        }
        return false;
    };
    std::unordered_map<uint32_t, uint32_t> winTidByUnixTid;
    std::unordered_set<uint32_t> claimedWinTids;
    for (const auto& t : agentThreads) {
        if (!hasThread(t.tid)) out.threads.push_back(t);
        if (opts.agentPid != 0 && t.pid == opts.agentPid && t.unixTid != 0) {
            winTidByUnixTid[t.unixTid] = t.tid;
            claimedWinTids.insert(t.tid);
        }
    }

    if (opts.agentPid != 0) {
        // Collect all Linux tids present in comms or samples for filterPid
        std::vector<uint32_t> linuxTids;
        std::unordered_set<uint32_t> seenLinuxTids;
        auto noteLinuxTid = [&](uint32_t ltid) {
            if (ltid != 0 && seenLinuxTids.insert(ltid).second) linuxTids.push_back(ltid);
        };
        if (opts.filterPid != 0) noteLinuxTid(opts.filterPid);
        for (const auto& [ltid, _] : commByTid) noteLinuxTid(ltid);
        for (const auto& s : perf.samples) {
            if (opts.filterPid != 0 && s.pid != 0 && s.pid != opts.filterPid) continue;
            noteLinuxTid(s.tid);
        }

        // (b) Unique case-insensitive comm <-> agentThread.name match (exact or 15-char Linux comm truncation)
        for (uint32_t ltid : linuxTids) {
            if (winTidByUnixTid.count(ltid)) continue;
            auto cit = commByTid.find(ltid);
            if (cit == commByTid.end() || cit->second.size() < 4) continue;
            const std::string commLow = detail::ToLowerAscii(cit->second);
            uint32_t matchWinTid = 0;
            int matches = 0;
            for (const auto& t : out.threads) {
                if (t.pid != opts.agentPid || claimedWinTids.count(t.tid) || t.name.empty()) continue;
                const std::string nameLow = detail::ToLowerAscii(t.name);
                const bool eq = (nameLow == commLow);
                const bool truncPrefix = (commLow.size() == 15 && nameLow.size() > 15 &&
                                          nameLow.compare(0, 15, commLow) == 0);
                if (eq || truncPrefix) {
                    matchWinTid = t.tid;
                    ++matches;
                }
            }
            if (matches == 1 && matchWinTid != 0) {
                winTidByUnixTid[ltid] = matchWinTid;
                claimedWinTids.insert(matchWinTid);
                for (auto& t : out.threads) {
                    if (t.pid == opts.agentPid && t.tid == matchWinTid) {
                        if (t.unixTid == 0) t.unixTid = ltid;
                        break;
                    }
                }
            }
        }

        // (c) Main thread: Linux thread-group leader (tid == filterPid) -> first unclaimed agent thread
        if (opts.filterPid != 0 && !winTidByUnixTid.count(opts.filterPid)) {
            for (auto& t : out.threads) {
                if (t.pid == opts.agentPid && !claimedWinTids.count(t.tid)) {
                    winTidByUnixTid[opts.filterPid] = t.tid;
                    claimedWinTids.insert(t.tid);
                    if (t.unixTid == 0) t.unixTid = opts.filterPid;
                    if (t.name.empty()) {
                        if (auto cit = commByTid.find(opts.filterPid); cit != commByTid.end()) {
                            t.name = cit->second;
                        }
                    }
                    break;
                }
            }
        }
    }

    // 3. Convert PerfSampleRecord -> ProfSample with hybrid PE + ELF + kallsyms symbolization
    const uint64_t defaultWeightNs = 1000000000ULL / static_cast<uint64_t>(out.sampleRateHz);
    std::unordered_map<uint32_t, uint64_t> lastTimeByTid;
    uint64_t minTime = UINT64_MAX;
    uint64_t maxTime = 0;

    auto resolveOneVa = [&](uint32_t pid, uint64_t va) -> ResolvedFrame {
        ResolvedFrame rf{};
        rf.va = va;
        rf.pid = pid;
        rf.codeKind = CodeKind::Arm64;

        // 3a. Linux ARM64 kernel space (TTBR1 >= 0xFFFF000000000000)
        if (va >= 0xFFFF000000000000ULL) {
            std::string kName, kMod;
            if (kallsyms && kallsyms->Resolve(va, kName, kMod)) {
                rf.moduleName = std::move(kMod);
                rf.functionName = std::move(kName);
            } else {
                rf.moduleName = "vmlinux";
                char buf[32];
                std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(va));
                rf.functionName = buf;
            }
            return rf;
        }

        // 3b. Agent-reported PE module (handles anonymous MSVC PE images under Wine, §8.7 #2)
        if (const ModuleInfo* am = findAgentMod(pid, va)) {
            if (resolvePe && resolvePe(am->pid, va, rf)) {
                if (rf.moduleName.empty()) rf.moduleName = am->dllName;
                if (!am->codeRanges.empty()) {
                    rf.codeKind = CodeKindAtRva(am->codeRanges, static_cast<uint32_t>(va - am->baseAddress));
                }
                return rf;
            }
            rf.moduleName = am->dllName;
            if (!am->codeRanges.empty()) {
                rf.codeKind = CodeKindAtRva(am->codeRanges, static_cast<uint32_t>(va - am->baseAddress));
            }
            char buf[64];
            std::snprintf(buf, sizeof(buf), "%s+0x%llx", detail::ModuleBaseNameLower(am->dllName).c_str(),
                          static_cast<unsigned long long>(va - am->baseAddress));
            rf.functionName = buf;
            return rf;
        }

        // 3c. File-backed ELF mapping from perf.data MMAP2 (Wine unix .so, GPU driver, libc, etc.)
        if (const PerfMmapRecord* mm = findMmap(pid, va)) {
            const bool isAnon = mm->filename.empty() || mm->filename.rfind("//", 0) == 0 || mm->filename[0] == '[';
            if (!isAnon) {
                rf.moduleName = mm->filename;
                const uint64_t fileOff = (va - mm->addr) + mm->pgoff;
                if (resolveElf) {
                    rf.functionName = resolveElf(mm->filename, fileOff);
                }
                if (rf.functionName.empty()) {
                    char buf[64];
                    std::snprintf(buf, sizeof(buf), "%s+0x%llx",
                                  detail::ModuleBaseNameLower(mm->filename).c_str(),
                                  static_cast<unsigned long long>(fileOff));
                    rf.functionName = buf;
                }
                return rf;
            }
        }

        // 3d. Anonymous executable memory outside all known modules (FEX JIT on ARM64 host)
        char buf[32];
        std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(va));
        rf.functionName = buf;
        return rf;
    };

    for (const auto& s : perf.samples) {
        if (opts.filterPid != 0 && s.pid != 0 && s.pid != opts.filterPid) continue;

        ProfSample ps{};
        ps.timestampNs = s.timeNs;
        if (opts.hasTimeOffset && s.timeNs > 0) {
            const int64_t t = static_cast<int64_t>(s.timeNs) + opts.timeOffsetNs;
            ps.timestampNs = t > 0 ? static_cast<uint64_t>(t) : 0;
        }
        ps.pid = s.pid;
        ps.tid = s.tid;
        ps.unixTid = s.tid;
        if (opts.agentPid != 0 && s.pid == opts.filterPid) {
            ps.pid = opts.agentPid;
            if (auto it = winTidByUnixTid.find(s.tid); it != winTidByUnixTid.end()) ps.tid = it->second;
        }
        ps.cpu = static_cast<uint16_t>(s.cpu);
        if (auto cit = opts.cpuToCluster.find(s.cpu); cit != opts.cpuToCluster.end()) {
            ps.cpuCluster = cit->second;
        }
        ps.source = SampleSource::Perf;
        ps.codeKind = CodeKind::Arm64;
        ps.isOffCpu = s.isOffCpu;
        ps.counters = s.counters;

        // B57: Guard against impossible per-sample stall ratios (>100% due to sequential register reads
        // across PMU overflow or multiplexing skew on low-cycle cells): cap frontend/backend stalls at cycles.
        if (!ps.counters.empty()) {
            uint64_t cyc = 0;
            for (const auto& c : ps.counters) {
                if (c.counterId == static_cast<uint16_t>(CounterKind::CpuCycles)) cyc += c.value;
            }
            if (cyc > 0) {
                for (auto& c : ps.counters) {
                    if ((c.counterId == static_cast<uint16_t>(CounterKind::StallFrontend) ||
                         c.counterId == static_cast<uint16_t>(CounterKind::StallBackend)) &&
                        c.value > cyc) {
                        c.value = cyc;
                    }
                }
            }
        }

        // Weight: elapsed time since thread's previous sample (clamped) or default period
        uint64_t weightNs = defaultWeightNs;
        if (ps.timestampNs > 0) {
            if (ps.timestampNs < minTime) minTime = ps.timestampNs;
            if (ps.timestampNs > maxTime) maxTime = ps.timestampNs;
            auto it = lastTimeByTid.find(s.tid);
            if (it != lastTimeByTid.end() && ps.timestampNs > it->second) {
                const uint64_t dt = ps.timestampNs - it->second;
                if (s.isOffCpu) {
                    weightNs = (std::min)(dt, uint64_t(1000000000ULL));
                } else {
                    weightNs = (std::min)(defaultWeightNs * 10ULL, (std::max)(defaultWeightNs / 2, dt));
                }
            }
            lastTimeByTid[s.tid] = ps.timestampNs;
        }
        ps.weightNs = weightNs;

        // Build leaf-first frame list: IP + callchain (avoiding duplicate leaf IP)
        std::vector<uint64_t> ips;
        if (s.ip != 0) ips.push_back(s.ip);
        for (size_t i = 0; i < s.callchain.size(); ++i) {
            if (i == 0 && !ips.empty() && s.callchain[0] == ips[0]) continue;
            ips.push_back(s.callchain[i]);
        }
        ps.frames.reserve(ips.size());
        for (uint64_t ip : ips) {
            ps.frames.push_back(resolveOneVa(s.pid, ip));
        }

        if (ps.isOffCpu) {
            ps.waitReason = detail::ClassifyWaitReason(ps);
        }

        if (!hasThread(ps.tid)) {
            std::string name;
            if (auto it = commByTid.find(s.tid); it != commByTid.end()) {
                name = it->second;
            } else {
                name = "Thread " + std::to_string(s.tid);
            }
            out.threads.push_back(ProfThreadInfo{ps.pid, ps.tid, s.tid, 0, 0, std::move(name)});
        }

        out.samples.push_back(std::move(ps));
    }

    if (minTime < UINT64_MAX) {
        if (out.startTimeNs == 0 || minTime < out.startTimeNs) out.startTimeNs = minTime;
        if (maxTime + defaultWeightNs > out.endTimeNs) out.endTimeNs = maxTime + defaultWeightNs;
    }
}

// Reconciles hybrid --android captures where both SampleSource::Perf (simpleperf PMU) and
// SampleSource::Timer (ValkAgent guest x64 RIPs) sampled the same emulated x64 thread simultaneously:
//   - Pairs anonymous FEX-JIT perf samples with the nearest on-CPU Timer x64 sample (same tid, +/- 50 ms),
//     grafting the guest x64 callstack (function, source file, line) onto the perf sample while tagging
//     frame 0 as EcBucket::FexJit so hardware PMU metrics, source-line heat, and the FEX JIT bucket all
//     survive with 1.0x wall time instead of 2.0x double-counting.
//   - For EmulatorRuntime (libarm64ecfex.dll) perf samples, appends the paired guest x64 frames as callers
//     below the runtime frame so inclusive function attribution is preserved.
//   - Drops redundant on-CPU Timer x64 samples whose timestamp is already covered by a Perf sample on the
//     same thread (within +/- 25 ms), while keeping all off-CPU Timer samples (B54) and any Timer samples
//     captured outside simpleperf's active window (e.g. startup before attach).
inline void ReconcileAndroidHybridSamples(ProfileSessionData& sess, const ClassifierTable& cls) {
    bool hasPerf = false;
    bool hasOnCpuTimer = false;
    for (const auto& s : sess.samples) {
        if (s.source == SampleSource::Perf && !s.isOffCpu) hasPerf = true;
        if (s.source == SampleSource::Timer && !s.isOffCpu) hasOnCpuTimer = true;
    }
    if (!hasPerf || !hasOnCpuTimer) return;

    struct TimedIdx {
        uint64_t ts = 0;
        size_t idx = 0;
    };
    std::unordered_map<uint32_t, std::vector<TimedIdx>> timerByTid;
    std::vector<TimedIdx> allTimers;
    std::unordered_map<uint32_t, std::vector<uint64_t>> perfTsByTid;
    std::vector<uint64_t> allPerfTs;

    for (size_t i = 0; i < sess.samples.size(); ++i) {
        const auto& s = sess.samples[i];
        if (s.isOffCpu) continue;
        if (s.source == SampleSource::Timer && !s.frames.empty()) {
            timerByTid[s.tid].push_back(TimedIdx{s.timestampNs, i});
            allTimers.push_back(TimedIdx{s.timestampNs, i});
        } else if (s.source == SampleSource::Perf) {
            perfTsByTid[s.tid].push_back(s.timestampNs);
            allPerfTs.push_back(s.timestampNs);
        }
    }

    auto cmpTimed = [](const TimedIdx& a, const TimedIdx& b) { return a.ts < b.ts; };
    for (auto& [tid, vec] : timerByTid) std::sort(vec.begin(), vec.end(), cmpTimed);
    std::sort(allTimers.begin(), allTimers.end(), cmpTimed);
    for (auto& [tid, vec] : perfTsByTid) std::sort(vec.begin(), vec.end());
    std::sort(allPerfTs.begin(), allPerfTs.end());

    auto findNearestTimer = [&](const std::vector<TimedIdx>& vec, uint64_t ts, uint64_t maxDiffNs) -> const ProfSample* {
        if (vec.empty()) return nullptr;
        auto it = std::lower_bound(vec.begin(), vec.end(), ts,
                                   [](const TimedIdx& e, uint64_t v) { return e.ts < v; });
        const TimedIdx* best = nullptr;
        uint64_t bestDiff = UINT64_MAX;
        if (it != vec.end()) {
            uint64_t d = (it->ts >= ts) ? (it->ts - ts) : (ts - it->ts);
            if (d < bestDiff) { bestDiff = d; best = &(*it); }
        }
        if (it != vec.begin()) {
            auto prev = std::prev(it);
            uint64_t d = (ts >= prev->ts) ? (ts - prev->ts) : (prev->ts - ts);
            if (d < bestDiff) { bestDiff = d; best = &(*prev); }
        }
        return (best && bestDiff <= maxDiffNs) ? &sess.samples[best->idx] : nullptr;
    };

    auto hasNearbyPerf = [&](const std::vector<uint64_t>& vec, uint64_t ts, uint64_t maxDiffNs) -> bool {
        if (vec.empty()) return false;
        auto it = std::lower_bound(vec.begin(), vec.end(), ts);
        if (it != vec.end() && (*it - ts) <= maxDiffNs) return true;
        if (it != vec.begin() && (ts - *std::prev(it)) <= maxDiffNs) return true;
        return false;
    };

    constexpr uint64_t kPairWindowNs = 50000000ULL;    // +/- 50 ms for guest-RIP stack grafting
    constexpr uint64_t kDedupWindowNs = 25000000ULL;   // +/- 25 ms for overlapping timer sample dedup
    const bool singleTimerThread = (timerByTid.size() == 1);

    // 1. Graft guest x64 callstacks onto FEX JIT / EmulatorRuntime perf samples
    for (auto& s : sess.samples) {
        if (s.source != SampleSource::Perf || s.isOffCpu || s.frames.empty()) continue;
        EcBucket leafBucket = s.frames[0].bucket;
        if (leafBucket == EcBucket::Unknown) {
            leafBucket = cls.ClassifyFrame(s.frames[0], s.pid, sess.modules);
        }
        if (leafBucket != EcBucket::FexJit && leafBucket != EcBucket::EmulatorRuntime) continue;

        const ProfSample* paired = nullptr;
        if (auto tit = timerByTid.find(s.tid); tit != timerByTid.end()) {
            paired = findNearestTimer(tit->second, s.timestampNs, kPairWindowNs);
        }
        if (!paired && singleTimerThread) {
            paired = findNearestTimer(allTimers, s.timestampNs, kPairWindowNs);
        }
        if (!paired || paired->frames.empty()) continue;

        if (leafBucket == EcBucket::FexJit) {
            // Replace anonymous FEX JIT leaf with the paired guest x64 callstack, preserving EcBucket::FexJit
            // on frame 0 so EC breakdown still reports FEX JIT while hotspots/lineHeat/PMU credit the guest fn.
            std::vector<ResolvedFrame> grafted = paired->frames;
            grafted[0].bucket = EcBucket::FexJit;
            s.frames = std::move(grafted);
        } else {
            // EmulatorRuntime (libarm64ecfex.dll): keep runtime leaf for self %, append guest x64 callers
            s.frames[0].bucket = EcBucket::EmulatorRuntime;
            for (const auto& gf : paired->frames) {
                s.frames.push_back(gf);
            }
        }
    }

    // 2. Drop redundant on-CPU Timer samples whose window is already covered by simpleperf
    const bool singlePerfThread = (perfTsByTid.size() == 1);
    std::vector<ProfSample> merged;
    merged.reserve(sess.samples.size());
    for (auto& s : sess.samples) {
        if (s.source == SampleSource::Timer && !s.isOffCpu) {
            bool covered = false;
            if (auto pit = perfTsByTid.find(s.tid); pit != perfTsByTid.end()) {
                covered = hasNearbyPerf(pit->second, s.timestampNs, kDedupWindowNs);
            }
            if (!covered && singlePerfThread && singleTimerThread) {
                covered = hasNearbyPerf(allPerfTs, s.timestampNs, kDedupWindowNs);
            }
            if (covered) continue;
        }
        merged.push_back(std::move(s));
    }
    sess.samples = std::move(merged);
}

} // namespace wdbg::prof
