#pragma once

// ValkyrieProf aggregation engine (HANDOFF §8.3, §8.6):
// Computes self/inclusive hotspots (recursion-safe), per-line heat maps, EC bucket breakdown,
// caller/callee edges, off-CPU wait analysis, and per-cluster derived PMU metrics (IPC, MPKI, stalls).

#include "classify.hpp"
#include "profile_model.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace wdbg::prof {

struct DerivedPmuMetrics {
    uint64_t cycles = 0;
    uint64_t instructions = 0;
    uint64_t l1dRefills = 0;
    uint64_t l2dRefills = 0;
    uint64_t branchMispred = 0;
    uint64_t stallFrontend = 0;
    uint64_t stallBackend = 0;

    double Ipc() const { return cycles > 0 ? static_cast<double>(instructions) / static_cast<double>(cycles) : 0.0; }
    double L1dMpki() const { return instructions > 0 ? (static_cast<double>(l1dRefills) * 1000.0) / static_cast<double>(instructions) : 0.0; }
    double L2dMpki() const { return instructions > 0 ? (static_cast<double>(l2dRefills) * 1000.0) / static_cast<double>(instructions) : 0.0; }
    double BranchMpki() const { return instructions > 0 ? (static_cast<double>(branchMispred) * 1000.0) / static_cast<double>(instructions) : 0.0; }
    double FrontendStallPct() const { return cycles > 0 ? (static_cast<double>(stallFrontend) * 100.0) / static_cast<double>(cycles) : 0.0; }
    double BackendStallPct() const { return cycles > 0 ? (static_cast<double>(stallBackend) * 100.0) / static_cast<double>(cycles) : 0.0; }
};

struct FunctionStats {
    std::string key;
    std::string moduleName;
    std::string functionName;
    std::string sourceFile;
    EcBucket bucket = EcBucket::Unknown;
    uint64_t selfSamples = 0;
    uint64_t totalSamples = 0;
    uint64_t selfWeightNs = 0;
    uint64_t totalWeightNs = 0;
    double selfPct = 0.0;
    double totalPct = 0.0;
    std::map<uint32_t, uint64_t> lineSelfWeightNs;  // line -> self weight ns (for VS source heat margin)
    std::map<uint8_t, DerivedPmuMetrics> pmuByCluster;
};

struct BucketStats {
    EcBucket bucket = EcBucket::Unknown;
    std::string name;
    uint64_t samples = 0;
    uint64_t weightNs = 0;
    double pct = 0.0;
};

struct CallEdgeStats {
    std::string caller;
    std::string callee;
    uint64_t samples = 0;
    uint64_t weightNs = 0;
};

struct ThreadSummary {
    uint32_t pid = 0;
    uint32_t tid = 0;
    std::string name;
    uint64_t onCpuSamples = 0;
    uint64_t offCpuSamples = 0;
    uint64_t onCpuWeightNs = 0;
    uint64_t offCpuWeightNs = 0;
    double offCpuPct = 0.0;
    std::map<std::string, uint64_t> waitByReasonNs;
};

struct AggregateReport {
    uint64_t totalSamples = 0;
    uint64_t onCpuSamples = 0;
    uint64_t offCpuSamples = 0;
    uint64_t totalOnCpuWeightNs = 0;
    uint64_t totalOffCpuWeightNs = 0;
    std::vector<FunctionStats> hotspots;       // Sorted by selfWeightNs descending
    std::vector<BucketStats> buckets;          // Non-zero EC buckets sorted by weightNs descending
    std::vector<CallEdgeStats> callEdges;      // Caller -> Callee sorted by weightNs descending
    std::vector<ThreadSummary> threads;        // Per-thread on/off-CPU summary
    std::map<std::string, std::map<uint32_t, double>> fileLineHeatPct;  // sourceFile -> line -> self %
    std::map<uint8_t, DerivedPmuMetrics> globalPmuByCluster;
};

namespace detail {

inline void AccumulateCounters(const std::vector<ProfCounterValue>& counters, DerivedPmuMetrics& dst) {
    for (const auto& c : counters) {
        switch (static_cast<CounterKind>(c.counterId)) {
        case CounterKind::CpuCycles: dst.cycles += c.value; break;
        case CounterKind::Instructions: dst.instructions += c.value; break;
        case CounterKind::L1dCacheRefill: dst.l1dRefills += c.value; break;
        case CounterKind::L2dCacheRefill: dst.l2dRefills += c.value; break;
        case CounterKind::BranchMispred: dst.branchMispred += c.value; break;
        case CounterKind::StallFrontend: dst.stallFrontend += c.value; break;
        case CounterKind::StallBackend: dst.stallBackend += c.value; break;
        default: break;
        }
    }
}

inline std::string MakeFuncKey(const ResolvedFrame& f) {
    if (!f.moduleName.empty() && !f.functionName.empty()) return f.moduleName + "!" + f.functionName;
    if (!f.functionName.empty()) return f.functionName;
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(f.va));
    return buf;
}

} // namespace detail

inline AggregateReport AggregateProfile(const ProfileSessionData& session,
                                        const ClassifierTable* classifier = nullptr) {
    AggregateReport rep{};
    std::unordered_map<std::string, FunctionStats> fnMap;
    std::unordered_map<uint8_t, BucketStats> bucketMap;
    std::unordered_map<std::string, CallEdgeStats> edgeMap;
    std::unordered_map<uint64_t, ThreadSummary> threadMap;

    for (const auto& ti : session.threads) {
        uint64_t tkey = (static_cast<uint64_t>(ti.pid) << 32) | ti.tid;
        auto& ts = threadMap[tkey];
        ts.pid = ti.pid;
        ts.tid = ti.tid;
        ts.name = ti.name;
    }

    for (const auto& s : session.samples) {
        ++rep.totalSamples;
        const uint64_t w = s.weightNs ? s.weightNs : 1000000ULL;
        uint64_t tkey = (static_cast<uint64_t>(s.pid) << 32) | s.tid;
        auto& ts = threadMap[tkey];
        if (ts.tid == 0) {
            ts.pid = s.pid;
            ts.tid = s.tid;
        }

        if (s.isOffCpu) {
            ++rep.offCpuSamples;
            rep.totalOffCpuWeightNs += w;
            ++ts.offCpuSamples;
            ts.offCpuWeightNs += w;
            ts.waitByReasonNs[s.waitReason.empty() ? std::string("wait") : s.waitReason] += w;
            continue;
        }

        ++rep.onCpuSamples;
        rep.totalOnCpuWeightNs += w;
        ++ts.onCpuSamples;
        ts.onCpuWeightNs += w;
        detail::AccumulateCounters(s.counters, rep.globalPmuByCluster[s.cpuCluster]);

        if (s.frames.empty()) {
            EcBucket b = classifier ? classifier->Classify(s.pid, s.regs.rip, "", session.modules) : EcBucket::Unknown;
            auto& bs = bucketMap[static_cast<uint8_t>(b)];
            bs.bucket = b;
            bs.name = EcBucketName(b);
            ++bs.samples;
            bs.weightNs += w;
            continue;
        }

        // Leaf frame owns self time, EC bucket attribution, line heat, and leaf PMU counters.
        std::unordered_set<std::string> seenInSample;
        for (size_t i = 0; i < s.frames.size(); ++i) {
            const auto& fr = s.frames[i];
            EcBucket b = fr.bucket;
            if (b == EcBucket::Unknown && classifier) {
                b = classifier->Classify(fr.pid ? fr.pid : s.pid, fr.va, fr.functionName, session.modules);
            }
            const std::string key = detail::MakeFuncKey(fr);
            auto& fs = fnMap[key];
            if (fs.key.empty()) {
                fs.key = key;
                fs.moduleName = fr.moduleName;
                fs.functionName = fr.functionName.empty() ? key : fr.functionName;
                fs.sourceFile = fr.sourceFile;
                fs.bucket = b;
            }
            if (i == 0) {
                ++fs.selfSamples;
                fs.selfWeightNs += w;
                if (!fr.sourceFile.empty() && fr.line != 0) {
                    fs.lineSelfWeightNs[fr.line] += w;
                }
                detail::AccumulateCounters(s.counters, fs.pmuByCluster[s.cpuCluster]);

                auto& bs = bucketMap[static_cast<uint8_t>(b)];
                bs.bucket = b;
                bs.name = EcBucketName(b);
                ++bs.samples;
                bs.weightNs += w;
            }
            // Recursion guard: credit each function's inclusive total at most once per sample!
            if (seenInSample.insert(key).second) {
                ++fs.totalSamples;
                fs.totalWeightNs += w;
            }
            if (i + 1 < s.frames.size()) {
                const std::string callerKey = detail::MakeFuncKey(s.frames[i + 1]);
                const std::string ekey = callerKey + "->" + key;
                auto& es = edgeMap[ekey];
                if (es.caller.empty()) {
                    es.caller = callerKey;
                    es.callee = key;
                }
                ++es.samples;
                es.weightNs += w;
            }
        }
    }

    const double denom = rep.totalOnCpuWeightNs > 0 ? static_cast<double>(rep.totalOnCpuWeightNs) : 1.0;

    rep.hotspots.reserve(fnMap.size());
    for (auto& [k, fs] : fnMap) {
        fs.selfPct = (static_cast<double>(fs.selfWeightNs) * 100.0) / denom;
        fs.totalPct = (static_cast<double>(fs.totalWeightNs) * 100.0) / denom;
        if (!fs.sourceFile.empty()) {
            for (const auto& [ln, lw] : fs.lineSelfWeightNs) {
                rep.fileLineHeatPct[fs.sourceFile][ln] += (static_cast<double>(lw) * 100.0) / denom;
            }
        }
        rep.hotspots.push_back(std::move(fs));
    }
    std::sort(rep.hotspots.begin(), rep.hotspots.end(), [](const FunctionStats& a, const FunctionStats& b) {
        if (a.selfWeightNs != b.selfWeightNs) return a.selfWeightNs > b.selfWeightNs;
        return a.totalWeightNs > b.totalWeightNs;
    });

    for (auto& [k, bs] : bucketMap) {
        bs.pct = (static_cast<double>(bs.weightNs) * 100.0) / denom;
        rep.buckets.push_back(std::move(bs));
    }
    std::sort(rep.buckets.begin(), rep.buckets.end(), [](const BucketStats& a, const BucketStats& b) {
        return a.weightNs > b.weightNs;
    });

    for (auto& [k, es] : edgeMap) {
        rep.callEdges.push_back(std::move(es));
    }
    std::sort(rep.callEdges.begin(), rep.callEdges.end(), [](const CallEdgeStats& a, const CallEdgeStats& b) {
        return a.weightNs > b.weightNs;
    });

    for (auto& [k, ts] : threadMap) {
        const uint64_t tot = ts.onCpuWeightNs + ts.offCpuWeightNs;
        ts.offCpuPct = tot > 0 ? (static_cast<double>(ts.offCpuWeightNs) * 100.0) / static_cast<double>(tot) : 0.0;
        rep.threads.push_back(std::move(ts));
    }
    std::sort(rep.threads.begin(), rep.threads.end(), [](const ThreadSummary& a, const ThreadSummary& b) {
        return (a.onCpuWeightNs + a.offCpuWeightNs) > (b.onCpuWeightNs + b.offCpuWeightNs);
    });

    return rep;
}

} // namespace wdbg::prof
