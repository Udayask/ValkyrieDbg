#pragma once

// ValkyrieProf Summary JSON & human-readable text exporters (HANDOFF §8.3).
// Consumed by the CLI, future VSIX Profiler tool window + source heat margin, and MCP.

#include "aggregate.hpp"
#include "json.hpp"

#include <cmath>
#include <cstdio>
#include <sstream>
#include <string>

namespace wdbg::prof {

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

    Json hotArr = Json::MakeArray();
    for (size_t i = 0; i < rep.hotspots.size() && i < topN; ++i) {
        const auto& h = rep.hotspots[i];
        Json item = Json::MakeObject();
        item["key"] = h.key;
        item["module"] = h.moduleName;
        item["function"] = h.functionName;
        item["sourceFile"] = h.sourceFile;
        item["bucket"] = std::string(EcBucketName(h.bucket));
        item["selfSamples"] = static_cast<int64_t>(h.selfSamples);
        item["totalSamples"] = static_cast<int64_t>(h.totalSamples);
        item["selfPct"] = round2(h.selfPct);
        item["totalPct"] = round2(h.totalPct);
        if (!h.pmuByCluster.empty()) {
            Json pmuObj = Json::MakeObject();
            for (const auto& [cid, pm] : h.pmuByCluster) {
                Json cobj = Json::MakeObject();
                cobj["cycles"] = static_cast<int64_t>(pm.cycles);
                cobj["instructions"] = static_cast<int64_t>(pm.instructions);
                cobj["ipc"] = round2(pm.Ipc());
                cobj["l1dMpki"] = round2(pm.L1dMpki());
                cobj["l2dMpki"] = round2(pm.L2dMpki());
                cobj["branchMpki"] = round2(pm.BranchMpki());
                cobj["frontendStallPct"] = round2(pm.FrontendStallPct());
                cobj["backendStallPct"] = round2(pm.BackendStallPct());
                pmuObj["cluster_" + std::to_string(cid)] = std::move(cobj);
            }
            item["pmu"] = std::move(pmuObj);
        }
        hotArr.PushBack(std::move(item));
    }
    root["hotspots"] = std::move(hotArr);

    Json buckArr = Json::MakeArray();
    for (const auto& b : rep.buckets) {
        Json item = Json::MakeObject();
        item["bucket"] = b.name;
        item["samples"] = static_cast<int64_t>(b.samples);
        item["pct"] = round2(b.pct);
        buckArr.PushBack(std::move(item));
    }
    root["ecBreakdown"] = std::move(buckArr);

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
