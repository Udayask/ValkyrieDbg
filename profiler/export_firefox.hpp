#pragma once

// Firefox Profiler processed profile format exporter (HANDOFF §8.3).
// Produces a valid processed profile JSON that loads directly into https://profiler.firefox.com
// ("Load a profile from file") with EC-bucket categories, per-thread stack/frame/func tables, and samples.

#include "aggregate.hpp"
#include "json.hpp"

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace wdbg::prof {

inline Json ExportFirefoxProfilerJson(const ProfileSessionData& session,
                                      const ClassifierTable* classifier = nullptr) {
    Json root = Json::MakeObject();

    // 1. Meta block (Firefox Profiler processed format v29)
    Json meta = Json::MakeObject();
    meta["interval"] = session.sampleRateHz > 0 ? (1000.0 / static_cast<double>(session.sampleRateHz)) : 1.0;
    meta["startTime"] = static_cast<double>(session.startTimeNs) / 1e6;
    meta["processType"] = 0;
    meta["product"] = session.targetName.empty() ? std::string("ValkyrieProf") : session.targetName;
    meta["stackwalk"] = 1;
    meta["version"] = 29;
    meta["preprocessedProfileVersion"] = 48;
    meta["symbolicated"] = true;
    meta["platform"] = session.hostDesc.empty() ? std::string("Windows") : session.hostDesc;
    meta["sampleUnits"] = Json::MakeObject();
    meta["sampleUnits"]["time"] = "ms";
    meta["sampleUnits"]["eventDelay"] = "ms";
    meta["sampleUnits"]["threadCPUDelta"] = "µs";

    // Categories mapped 1:1 from EcBucket
    Json cats = Json::MakeArray();
    for (uint8_t i = 0; i < static_cast<uint8_t>(EcBucket::Count); ++i) {
        EcBucket b = static_cast<EcBucket>(i);
        Json c = Json::MakeObject();
        c["name"] = std::string(EcBucketName(b));
        c["color"] = std::string(EcBucketColor(b));
        Json subs = Json::MakeArray();
        subs.PushBack("Other");
        c["subcategories"] = std::move(subs);
        cats.PushBack(std::move(c));
    }
    meta["categories"] = std::move(cats);
    root["meta"] = std::move(meta);

    // 2. Libs table
    Json libs = Json::MakeArray();
    for (const auto& m : session.modules) {
        Json jl = Json::MakeObject();
        jl["name"] = m.dllName;
        jl["path"] = m.dllName;
        jl["debugName"] = m.pdbPath;
        jl["debugPath"] = m.pdbPath;
        jl["start"] = static_cast<int64_t>(m.baseAddress);
        jl["end"] = static_cast<int64_t>(m.baseAddress + m.imageSize);
        jl["arch"] = m.codeRanges.empty() ? "x86_64" : "arm64ec";
        libs.PushBack(std::move(jl));
    }
    root["libs"] = std::move(libs);

    // 3. Group samples by (pid, tid)
    struct ThreadBucket {
        uint32_t pid = 0;
        uint32_t tid = 0;
        std::string name;
        std::vector<const ProfSample*> samples;
    };
    std::unordered_map<uint64_t, size_t> threadIdxMap;
    std::vector<ThreadBucket> tBuckets;
    auto getThreadBucket = [&](uint32_t pid, uint32_t tid, const std::string& name) -> ThreadBucket& {
        uint64_t k = (static_cast<uint64_t>(pid) << 32) | tid;
        auto it = threadIdxMap.find(k);
        if (it != threadIdxMap.end()) return tBuckets[it->second];
        size_t idx = tBuckets.size();
        threadIdxMap[k] = idx;
        tBuckets.push_back(ThreadBucket{pid, tid, name.empty() ? ("Thread " + std::to_string(tid)) : name, {}});
        return tBuckets.back();
    };
    for (const auto& ti : session.threads) {
        getThreadBucket(ti.pid, ti.tid, ti.name);
    }
    for (const auto& s : session.samples) {
        getThreadBucket(s.pid, s.tid, "").samples.push_back(&s);
    }

    // 4. Emit per-thread tables (stringArray, funcTable, frameTable, stackTable, samples)
    Json threadsArr = Json::MakeArray();
    for (const auto& tb : tBuckets) {
        std::vector<std::string> strings;
        std::unordered_map<std::string, int64_t> strIdx;
        auto intern = [&](const std::string& s) -> int64_t {
            auto it = strIdx.find(s);
            if (it != strIdx.end()) return it->second;
            int64_t id = static_cast<int64_t>(strings.size());
            strings.push_back(s);
            strIdx[s] = id;
            return id;
        };

        std::unordered_map<std::string, int64_t> funcMap;
        Json funcName = Json::MakeArray();
        Json funcFile = Json::MakeArray();
        Json funcLine = Json::MakeArray();
        Json funcIsJs = Json::MakeArray();
        Json funcResource = Json::MakeArray();
        auto internFunc = [&](const ResolvedFrame& fr) -> int64_t {
            std::string k = detail::MakeFuncKey(fr);
            auto it = funcMap.find(k);
            if (it != funcMap.end()) return it->second;
            int64_t id = static_cast<int64_t>(funcMap.size());
            funcMap[k] = id;
            funcName.PushBack(intern(fr.functionName.empty() ? k : fr.functionName));
            funcFile.PushBack(fr.sourceFile.empty() ? Json() : Json(intern(fr.sourceFile)));
            funcLine.PushBack(fr.line ? Json(static_cast<int64_t>(fr.line)) : Json());
            funcIsJs.PushBack(false);
            funcResource.PushBack(-1);
            return id;
        };

        std::unordered_map<std::string, int64_t> frameMap;
        Json frameFunc = Json::MakeArray();
        Json frameCat = Json::MakeArray();
        Json frameSubcat = Json::MakeArray();
        Json frameLine = Json::MakeArray();
        auto internFrame = [&](const ResolvedFrame& fr, uint32_t pid) -> int64_t {
            EcBucket b = fr.bucket;
            if (b == EcBucket::Unknown && classifier) {
                b = classifier->Classify(fr.pid ? fr.pid : pid, fr.va, fr.functionName, session.modules);
            }
            std::string k = detail::MakeFuncKey(fr) + ":" + std::to_string(fr.line) + ":" + std::to_string(static_cast<int>(b));
            auto it = frameMap.find(k);
            if (it != frameMap.end()) return it->second;
            int64_t id = static_cast<int64_t>(frameMap.size());
            frameMap[k] = id;
            frameFunc.PushBack(internFunc(fr));
            frameCat.PushBack(static_cast<int64_t>(b));
            frameSubcat.PushBack(0);
            frameLine.PushBack(fr.line ? Json(static_cast<int64_t>(fr.line)) : Json());
            return id;
        };

        std::unordered_map<std::string, int64_t> stackMap;
        Json stackPrefix = Json::MakeArray();
        Json stackFrame = Json::MakeArray();
        auto internStack = [&](int64_t prefixId, int64_t frameId) -> int64_t {
            std::string k = std::to_string(prefixId) + ":" + std::to_string(frameId);
            auto it = stackMap.find(k);
            if (it != stackMap.end()) return it->second;
            int64_t id = static_cast<int64_t>(stackMap.size());
            stackMap[k] = id;
            stackPrefix.PushBack(prefixId >= 0 ? Json(prefixId) : Json());
            stackFrame.PushBack(frameId);
            return id;
        };

        Json sampleStacks = Json::MakeArray();
        Json sampleTimes = Json::MakeArray();
        Json sampleWeights = Json::MakeArray();
        for (const ProfSample* s : tb.samples) {
            int64_t curStack = -1;
            // Firefox stackTable builds root -> leaf via prefix pointers
            for (size_t ri = s->frames.size(); ri > 0; --ri) {
                int64_t fid = internFrame(s->frames[ri - 1], s->pid);
                curStack = internStack(curStack, fid);
            }
            sampleStacks.PushBack(curStack >= 0 ? Json(curStack) : Json());
            double ms = static_cast<double>(s->timestampNs >= session.startTimeNs ? (s->timestampNs - session.startTimeNs) : 0) / 1e6;
            sampleTimes.PushBack(ms);
            sampleWeights.PushBack(static_cast<int64_t>(s->weightNs ? s->weightNs : 1000000ULL));
        }

        Json jt = Json::MakeObject();
        jt["processType"] = "default";
        jt["processName"] = session.targetName;
        jt["pid"] = std::to_string(tb.pid);
        jt["tid"] = static_cast<int64_t>(tb.tid);
        jt["name"] = tb.name;
        jt["isMainThread"] = (threadsArr.AsArray().empty());

        Json strArr = Json::MakeArray();
        for (const auto& s : strings) strArr.PushBack(s);
        jt["stringArray"] = std::move(strArr);

        Json ft = Json::MakeObject();
        ft["length"] = static_cast<int64_t>(funcMap.size());
        ft["name"] = std::move(funcName);
        ft["fileName"] = std::move(funcFile);
        ft["lineNumber"] = std::move(funcLine);
        ft["isJS"] = std::move(funcIsJs);
        ft["resource"] = std::move(funcResource);
        jt["funcTable"] = std::move(ft);

        Json frt = Json::MakeObject();
        frt["length"] = static_cast<int64_t>(frameMap.size());
        frt["func"] = std::move(frameFunc);
        frt["category"] = std::move(frameCat);
        frt["subcategory"] = std::move(frameSubcat);
        frt["line"] = std::move(frameLine);
        jt["frameTable"] = std::move(frt);

        Json stt = Json::MakeObject();
        stt["length"] = static_cast<int64_t>(stackMap.size());
        stt["prefix"] = std::move(stackPrefix);
        stt["frame"] = std::move(stackFrame);
        jt["stackTable"] = std::move(stt);

        Json smp = Json::MakeObject();
        smp["length"] = static_cast<int64_t>(tb.samples.size());
        smp["stack"] = std::move(sampleStacks);
        smp["time"] = std::move(sampleTimes);
        smp["weight"] = std::move(sampleWeights);
        smp["weightType"] = "tracing-ms";
        jt["samples"] = std::move(smp);

        threadsArr.PushBack(std::move(jt));
    }
    root["threads"] = std::move(threadsArr);
    return root;
}

} // namespace wdbg::prof
