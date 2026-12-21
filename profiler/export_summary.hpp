#pragma once

// ValkyrieProf Summary JSON & human-readable text exporters (HANDOFF §8.3, §8.8 Step 1 review).
// Consumed by the CLI, future VSIX Profiler tool window + source heat margin, and MCP.

#include "aggregate.hpp"
#include "json.hpp"

#include <cmath>
#include <cstdio>
#include <sstream>
#include <string>

namespace wdbg::prof {

namespace detail {

inline Json SerializePmuMap(const std::map<uint8_t, DerivedPmuMetrics>& pmuByCluster) {
    auto round2 = [](double v) { return std::round(v * 100.0) / 100.0; };
    Json pmuObj = Json::MakeObject();
    for (const auto& [cid, pm] : pmuByCluster) {
        Json cobj = Json::MakeObject();
        cobj["cycles"] = static_cast<int64_t>(pm.cycles);
        cobj["instructions"] = static_cast<int64_t>(pm.instructions);
        cobj["ipc"] = round2(pm.Ipc());
        cobj["l1dMpki"] = round2(pm.L1dMpki());
        cobj["l2dMpki"] = round2(pm.L2dMpki());
        cobj["branchMpki"] = round2(pm.BranchMpki());
        cobj["frontendStallPct"] = round2(pm.FrontendStallPct());
        cobj["backendStallPct"] = round2(pm.BackendStallPct());
        cobj["l1iTlbMpki"] = round2(pm.L1iTlbMpki());
        cobj["l1dTlbMpki"] = round2(pm.L1dTlbMpki());
        pmuObj["cluster_" + std::to_string(cid)] = std::move(cobj);
    }
    return pmuObj;
}

} // namespace detail

inline Json ExportSummaryJson(const ProfileSessionData& session, const AggregateReport& rep, size_t topN = 50) {
    auto round2 = [](double v) { return std::round(v * 100.0) / 100.0; };

    Json root = Json::MakeObject();
    root["schema"] = "valkyrie-prof-summary-v1";
    root["target"] = session.targetName;
    root["agentBuild"] = session.agentBuild;
    root["host"] = session.hostDesc;
    root["sampleRateHz"] = session.sampleRateHz;
    root["totalSamples"] = static_cast<int64_t>(rep.totalSamples);
    root["onCpuSamples"] = static_cast<int64_t>(rep.onCpuSamples);
    root["offCpuSamples"] = static_cast<int64_t>(rep.offCpuSamples);

    if (!rep.globalPmuByCluster.empty()) {
        root["globalPmu"] = detail::SerializePmuMap(rep.globalPmuByCluster);
    }

    Json hotArr = Json::MakeArray();
    for (size_t i = 0; i < rep.hotspots.size() && i < topN; ++i) {
        const auto& h = rep.hotspots[i];
        Json item = Json::MakeObject();
        item["key"] = h.key;
        item["module"] = h.moduleName;
        item["function"] = h.functionName;
        item["sourceFile"] = h.sourceFile;
        item["bucketId"] = std::string(EcBucketId(h.bucket));
        item["bucket"] = std::string(EcBucketName(h.bucket));
        item["selfSamples"] = static_cast<int64_t>(h.selfSamples);
        item["totalSamples"] = static_cast<int64_t>(h.totalSamples);
        item["selfPct"] = round2(h.selfPct);
        item["totalPct"] = round2(h.totalPct);
        if (!h.pmuByCluster.empty()) {
            item["pmu"] = detail::SerializePmuMap(h.pmuByCluster);
        }
        hotArr.PushBack(std::move(item));
    }
    root["hotspots"] = std::move(hotArr);

    Json buckArr = Json::MakeArray();
    for (const auto& b : rep.buckets) {
        Json item = Json::MakeObject();
        item["id"] = b.id.empty() ? std::string(EcBucketId(b.bucket)) : b.id;
        item["bucket"] = b.name;
        item["samples"] = static_cast<int64_t>(b.samples);
        item["pct"] = round2(b.pct);
        buckArr.PushBack(std::move(item));
    }
    root["ecBreakdown"] = std::move(buckArr);

    Json edgeArr = Json::MakeArray();
    for (size_t i = 0; i < rep.callEdges.size() && i < topN; ++i) {
        const auto& e = rep.callEdges[i];
        Json item = Json::MakeObject();
        item["caller"] = e.caller;
        item["callee"] = e.callee;
        item["samples"] = static_cast<int64_t>(e.samples);
        item["pct"] = round2(e.pct);
        edgeArr.PushBack(std::move(item));
    }
    root["callEdges"] = std::move(edgeArr);

    Json waitArr = Json::MakeArray();
    for (size_t i = 0; i < rep.topWaits.size() && i < topN; ++i) {
        const auto& w = rep.topWaits[i];
        Json item = Json::MakeObject();
        item["reason"] = w.reason;
        item["samples"] = static_cast<int64_t>(w.samples);
        item["pct"] = round2(w.pct);
        waitArr.PushBack(std::move(item));
    }
    root["topWaits"] = std::move(waitArr);

    Json lineHeat = Json::MakeObject();
    for (const auto& [file, lines] : rep.fileLineHeatPct) {
        Json lobj = Json::MakeObject();
        for (const auto& [ln, pct] : lines) {
            lobj[std::to_string(ln)] = round2(pct);
        }
        lineHeat[file] = std::move(lobj);
    }
    root["lineHeatPct"] = std::move(lineHeat);

    Json thrArr = Json::MakeArray();
    for (const auto& t : rep.threads) {
        Json item = Json::MakeObject();
        item["pid"] = t.pid;
        item["tid"] = t.tid;
        item["name"] = t.name;
        item["onCpuSamples"] = static_cast<int64_t>(t.onCpuSamples);
        item["offCpuSamples"] = static_cast<int64_t>(t.offCpuSamples);
        item["offCpuPct"] = round2(t.offCpuPct);
        if (!t.waitByReasonNs.empty()) {
            Json wm = Json::MakeObject();
            for (const auto& [r, wns] : t.waitByReasonNs) {
                wm[r] = round2(static_cast<double>(wns) / 1e6);
            }
            item["waitMsByReason"] = std::move(wm);
        }
        thrArr.PushBack(std::move(item));
    }
    root["threads"] = std::move(thrArr);

    return root;
}

inline std::string ExportSummaryText(const ProfileSessionData& session, const AggregateReport& rep, size_t topN = 15) {
    std::ostringstream os;
    os << "=== ValkyrieProf Summary: " << (session.targetName.empty() ? "<unnamed>" : session.targetName) << " ===\n";
    os << "Samples: total=" << rep.totalSamples << " on-CPU=" << rep.onCpuSamples
       << " off-CPU=" << rep.offCpuSamples << " rate=" << session.sampleRateHz << " Hz\n\n";

    os << "EC / Emulation Breakdown:\n";
    for (const auto& b : rep.buckets) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "  %-18s %6.2f%%  (%llu samples)\n",
                      b.name.c_str(), b.pct, static_cast<unsigned long long>(b.samples));
        os << buf;
    }

    os << "\nTop Hotspots:\n";
    for (size_t i = 0; i < rep.hotspots.size() && i < topN; ++i) {
        const auto& h = rep.hotspots[i];
        char buf[256];
        std::snprintf(buf, sizeof(buf), "  %6.2f%% self  %6.2f%% total  [%-14s]  %s\n",
                      h.selfPct, h.totalPct, EcBucketName(h.bucket), h.key.c_str());
        os << buf;
    }
    return os.str();
}

} // namespace wdbg::prof
