#pragma once

// Native ValkyrieProf interchange format (`valkprof-v1`) exporter (HANDOFF §8.3).
// Consumed directly by the Visual Studio VSIX Profiler Tool Window (WPF Flame Graph, Hotspots/PMU,
// Call Edges, Wait Analysis, Per-Thread Running/Wait Timeline) and the VS Editor Source-Line Heat Margin.
// Zero browser or third-party viewer dependencies.

#include "aggregate.hpp"
#include "export_summary.hpp"
#include "json.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace wdbg::prof {

namespace detail {

struct FlameNode {
    std::string key;
    std::string name;
    std::string moduleName;
    std::string sourceFile;
    uint32_t line = 0;
    EcBucket bucket = EcBucket::Unknown;
    uint64_t samples = 0;
    uint64_t selfSamples = 0;
    uint64_t weightNs = 0;
    uint64_t selfWeightNs = 0;
    std::unordered_map<std::string, std::unique_ptr<FlameNode>> children;
};

inline Json SerializeFlameNode(const FlameNode& node, double totalOnCpuWeightNs) {
    auto round2 = [](double v) { return std::round(v * 100.0) / 100.0; };
    Json j = Json::MakeObject();
    j["name"] = node.name;
    j["module"] = node.moduleName;
    j["sourceFile"] = node.sourceFile;
    j["line"] = static_cast<int64_t>(node.line);
    j["bucketId"] = std::string(EcBucketId(node.bucket));
    j["color"] = std::string(EcBucketHexColor(node.bucket));
    j["samples"] = static_cast<int64_t>(node.samples);
    j["selfSamples"] = static_cast<int64_t>(node.selfSamples);
    j["pct"] = round2(totalOnCpuWeightNs > 0.0 ? (static_cast<double>(node.weightNs) * 100.0) / totalOnCpuWeightNs : 0.0);
    j["selfPct"] = round2(totalOnCpuWeightNs > 0.0 ? (static_cast<double>(node.selfWeightNs) * 100.0) / totalOnCpuWeightNs : 0.0);

    std::vector<const FlameNode*> sorted;
    sorted.reserve(node.children.size());
    for (const auto& [k, ch] : node.children) sorted.push_back(ch.get());
    std::sort(sorted.begin(), sorted.end(), [](const FlameNode* a, const FlameNode* b) {
        if (a->weightNs != b->weightNs) return a->weightNs > b->weightNs;
        return a->key < b->key;
    });

    Json kids = Json::MakeArray();
    for (const FlameNode* ch : sorted) {
        kids.PushBack(SerializeFlameNode(*ch, totalOnCpuWeightNs));
    }
    j["children"] = std::move(kids);
    return j;
}

struct TimelineSpan {
    double startMs = 0.0;
    double endMs = 0.0;
    bool isOffCpu = false;
    std::string bucketId;
    std::string color;
    std::string label;
};

} // namespace detail

inline Json ExportValkProfJson(const ProfileSessionData& session,
                               const ClassifierTable* classifier = nullptr,
                               size_t topN = 100) {
    auto round2 = [](double v) { return std::round(v * 100.0) / 100.0; };
    auto round3 = [](double v) { return std::round(v * 1000.0) / 1000.0; };

    AggregateReport rep = AggregateProfile(session, classifier);
    const double onDenom = rep.totalOnCpuWeightNs > 0 ? static_cast<double>(rep.totalOnCpuWeightNs) : 1.0;

    // Determine effective time window in ms
    uint64_t minTs = session.startTimeNs;
    uint64_t maxEndTs = session.endTimeNs;
    bool haveSampleTs = false;
    for (const auto& s : session.samples) {
        const uint64_t w = s.weightNs ? s.weightNs : 1000000ULL;
        if (!haveSampleTs) {
            if (minTs == 0 || s.timestampNs < minTs) minTs = s.timestampNs;
            haveSampleTs = true;
        } else if (s.timestampNs < minTs) {
            minTs = s.timestampNs;
        }
        if (s.timestampNs + w > maxEndTs) maxEndTs = s.timestampNs + w;
    }
    const double durationMs = maxEndTs > minTs ? static_cast<double>(maxEndTs - minTs) / 1e6 : 0.0;

    // 1. Build top-down inclusive Flame Graph trie (root -> leaf) + per-file line sample counts
    detail::FlameNode rootNode{};
    rootNode.key = "<root>";
    rootNode.name = session.targetName.empty() ? std::string("All Threads") : session.targetName;
    rootNode.bucket = EcBucket::Unknown;

    std::map<std::string, std::map<uint32_t, std::pair<uint64_t, uint64_t>>> fileLineStats;  // file -> line -> (samples, weightNs)
    std::unordered_map<uint64_t, std::vector<const ProfSample*>> samplesByThread;

    for (const auto& s : session.samples) {
        const uint64_t tkey = (static_cast<uint64_t>(s.pid) << 32) | s.tid;
        samplesByThread[tkey].push_back(&s);
        if (s.isOffCpu) continue;

        const uint64_t w = s.weightNs ? s.weightNs : 1000000ULL;
        rootNode.samples += 1;
        rootNode.weightNs += w;

        if (s.frames.empty()) {
            // ARM64: see HANDOFF §8 — frameless sample uses guest/native IP in regs.rip.
            EcBucket b = classifier ? classifier->Classify(s.pid, s.regs.rip, "", session.modules, nullptr, &s.codeKind)
                                    : EcBucket::Unknown;
            char buf[32];
            std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(s.regs.rip));
            std::string fk = buf;
            auto& child = rootNode.children[fk];
            if (!child) {
                child = std::make_unique<detail::FlameNode>();
                child->key = fk;
                child->name = fk;
                child->bucket = b;
            }
            child->samples += 1;
            child->selfSamples += 1;
            child->weightNs += w;
            child->selfWeightNs += w;
            continue;
        }

        // Leaf line heat sample counts
        const auto& leaf = s.frames[0];
        if (!leaf.sourceFile.empty() && leaf.line != 0) {
            auto& entry = fileLineStats[leaf.sourceFile][leaf.line];
            entry.first += 1;
            entry.second += w;
        }

        detail::FlameNode* cur = &rootNode;
        for (size_t ri = s.frames.size(); ri > 0; --ri) {
            const auto& fr = s.frames[ri - 1];
            EcBucket b = fr.bucket;
            if (b == EcBucket::Unknown && classifier) {
                b = classifier->ClassifyFrame(fr, s.pid, session.modules);
            }
            std::string fk = detail::MakeFuncKey(fr);
            auto& child = cur->children[fk];
            if (!child) {
                child = std::make_unique<detail::FlameNode>();
                child->key = fk;
                child->name = fr.functionName.empty() ? fk : fr.functionName;
                child->moduleName = fr.moduleName;
                child->sourceFile = fr.sourceFile;
                child->line = fr.line;
                child->bucket = b;
            }
            child->samples += 1;
            child->weightNs += w;
            if (ri == 1) {
                child->selfSamples += 1;
                child->selfWeightNs += w;
            }
            cur = child.get();
        }
    }

    // 2. Assemble valkprof-v1 JSON document
    Json root = Json::MakeObject();
    root["schema"] = "valkprof-v1";

    Json meta = Json::MakeObject();
    meta["target"] = session.targetName;
    meta["agentBuild"] = session.agentBuild;
    meta["host"] = session.hostDesc;
    meta["nativeMachine"] = session.nativeMachine;
    meta["sampleRateHz"] = session.sampleRateHz;
    meta["durationMs"] = round3(durationMs);
    meta["totalSamples"] = static_cast<int64_t>(rep.totalSamples);
    meta["onCpuSamples"] = static_cast<int64_t>(rep.onCpuSamples);
    meta["offCpuSamples"] = static_cast<int64_t>(rep.offCpuSamples);
    root["meta"] = std::move(meta);

    if (!rep.globalPmuByCluster.empty()) {
        root["globalPmu"] = detail::SerializePmuMap(rep.globalPmuByCluster);
    }

    Json buckArr = Json::MakeArray();
    for (const auto& b : rep.buckets) {
        Json item = Json::MakeObject();
        item["id"] = b.id.empty() ? std::string(EcBucketId(b.bucket)) : b.id;
        item["name"] = b.name;
        item["color"] = std::string(EcBucketHexColor(b.bucket));
        item["samples"] = static_cast<int64_t>(b.samples);
        item["pct"] = round2(b.pct);
        buckArr.PushBack(std::move(item));
    }
    root["ecBreakdown"] = std::move(buckArr);

    Json hotArr = Json::MakeArray();
    for (size_t i = 0; i < rep.hotspots.size() && i < topN; ++i) {
        const auto& h = rep.hotspots[i];
        Json item = Json::MakeObject();
        item["key"] = h.key;
        item["module"] = h.moduleName;
        item["function"] = h.functionName;
        item["sourceFile"] = h.sourceFile;
        uint32_t hottestLine = 0;
        uint64_t hottestW = 0;
        for (const auto& [fl, lw] : h.lineSelfWeightNs) {
            if (lw > hottestW) {
                hottestW = lw;
                hottestLine = fl.second;
            }
        }
        item["line"] = static_cast<int64_t>(hottestLine);
        item["bucketId"] = std::string(EcBucketId(h.bucket));
        item["bucket"] = std::string(EcBucketName(h.bucket));
        item["color"] = std::string(EcBucketHexColor(h.bucket));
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

    // Source-line heat table (array of {file, lines: [{line, selfPct, selfSamples}]}) for VS Editor Heat Margin
    Json heatArr = Json::MakeArray();
    for (const auto& [file, lineMap] : fileLineStats) {
        Json fobj = Json::MakeObject();
        fobj["file"] = file;
        Json larr = Json::MakeArray();
        for (const auto& [ln, sw] : lineMap) {
            Json litem = Json::MakeObject();
            litem["line"] = static_cast<int64_t>(ln);
            litem["selfSamples"] = static_cast<int64_t>(sw.first);
            litem["selfPct"] = round2((static_cast<double>(sw.second) * 100.0) / onDenom);
            larr.PushBack(std::move(litem));
        }
        fobj["lines"] = std::move(larr);
        heatArr.PushBack(std::move(fobj));
    }
    root["lineHeat"] = std::move(heatArr);

    // Pre-built top-down Flame Graph trie
    root["flameGraph"] = detail::SerializeFlameNode(rootNode, static_cast<double>(rep.totalOnCpuWeightNs));

    // Per-thread summary + coalesced timeline spans (for WPF Thread Running / Wait Timeline)
    Json thrArr = Json::MakeArray();
    for (const auto& t : rep.threads) {
        Json item = Json::MakeObject();
        item["pid"] = t.pid;
        item["tid"] = t.tid;
        item["name"] = t.name.empty() ? ("Thread " + std::to_string(t.tid)) : t.name;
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

        // Build time-sorted, coalesced spans
        std::vector<detail::TimelineSpan> spans;
        const uint64_t tkey = (static_cast<uint64_t>(t.pid) << 32) | t.tid;
        if (auto it = samplesByThread.find(tkey); it != samplesByThread.end()) {
            auto sortedSamples = it->second;
            std::stable_sort(sortedSamples.begin(), sortedSamples.end(),
                             [](const ProfSample* a, const ProfSample* b) { return a->timestampNs < b->timestampNs; });
            for (const ProfSample* sp : sortedSamples) {
                const uint64_t w = sp->weightNs ? sp->weightNs : 1000000ULL;
                const double sMs = static_cast<double>(sp->timestampNs >= minTs ? (sp->timestampNs - minTs) : 0) / 1e6;
                const double eMs = sMs + static_cast<double>(w) / 1e6;
                std::string bid;
                std::string col;
                std::string lbl;
                if (sp->isOffCpu) {
                    bid = "wait";
                    col = "#543038";
                    lbl = detail::ClassifyWaitReason(*sp);
                } else {
                    EcBucket b = EcBucket::Unknown;
                    if (!sp->frames.empty()) {
                        b = sp->frames[0].bucket;
                        if (b == EcBucket::Unknown && classifier) {
                            b = classifier->ClassifyFrame(sp->frames[0], sp->pid, session.modules);
                        }
                        lbl = sp->frames[0].functionName.empty() ? detail::MakeFuncKey(sp->frames[0]) : sp->frames[0].functionName;
                    } else if (classifier) {
                        b = classifier->Classify(sp->pid, sp->regs.rip, "", session.modules, nullptr, &sp->codeKind);
                        lbl = EcBucketName(b);
                    }
                    bid = EcBucketId(b);
                    col = EcBucketHexColor(b);
                }
                // Coalesce adjacent spans with identical state/bucket/label within 0.25 ms gap
                if (!spans.empty() &&
                    spans.back().isOffCpu == sp->isOffCpu &&
                    spans.back().bucketId == bid &&
                    spans.back().label == lbl &&
                    sMs <= spans.back().endMs + 0.25) {
                    if (eMs > spans.back().endMs) spans.back().endMs = eMs;
                } else {
                    spans.push_back(detail::TimelineSpan{sMs, eMs, sp->isOffCpu, bid, col, lbl});
                }
            }
        }

        Json spArr = Json::MakeArray();
        for (const auto& sp : spans) {
            Json js = Json::MakeObject();
            js["startMs"] = round3(sp.startMs);
            js["endMs"] = round3(sp.endMs);
            js["isOffCpu"] = sp.isOffCpu;
            js["bucketId"] = sp.bucketId;
            js["color"] = sp.color;
            js["label"] = sp.label;
            spArr.PushBack(std::move(js));
        }
        item["spans"] = std::move(spArr);
        thrArr.PushBack(std::move(item));
    }
    root["threads"] = std::move(thrArr);

    return root;
}

} // namespace wdbg::prof
