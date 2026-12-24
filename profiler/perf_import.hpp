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
#include <cstdio>
#include <functional>
#include <string>
#include <unordered_map>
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
    for (const auto& t : agentThreads) {
        if (!hasThread(t.tid)) out.threads.push_back(t);
        if (opts.agentPid != 0 && t.pid == opts.agentPid && t.unixTid != 0) winTidByUnixTid[t.unixTid] = t.tid;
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

} // namespace wdbg::prof
