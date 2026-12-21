#pragma once

// Firefox Profiler processed profile format v48 exporter (HANDOFF §8.3, §8.8 Step 1 review).
// Emits the complete v48 processed profile shape (meta.markerSchema, libs, per-thread markers,
// resourceTable, nativeSymbols, frameTable.implementation, stackTable categories, ms tracing weights,
// time-sorted on-CPU samples, and off-CPU Wait interval markers) so profiler.firefox.com upgrades
// and loads the file cleanly without missing-field TypeErrors.

#include "aggregate.hpp"
#include "json.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace wdbg::prof {

inline Json ExportFirefoxProfilerJson(const ProfileSessionData& session,
                                      const ClassifierTable* classifier = nullptr) {
    Json root = Json::MakeObject();

    // 1. Meta block (Firefox Profiler processed format v48)
    Json meta = Json::MakeObject();
    meta["interval"] = session.sampleRateHz > 0 ? (1000.0 / static_cast<double>(session.sampleRateHz)) : 1.0;
    meta["startTime"] = static_cast<double>(session.startTimeNs) / 1e6;
    meta["processType"] = 0;
    meta["product"] = session.targetName.empty() ? std::string("ValkyrieProf") : session.targetName;
    meta["stackwalk"] = 1;
    meta["version"] = 29;
    meta["preprocessedProfileVersion"] = 48;
    meta["symbolicated"] = true;
    meta["usesOnlyOneStackType"] = true;
    meta["sourceCodeIsNotOnSearchfox"] = true;
    meta["keepProfileThreadOrder"] = true;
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

    // Marker schema (required by profiler.firefox.com v52+ upgraders; also renders off-CPU Wait markers)
    Json markerSchema = Json::MakeArray();
    {
        Json ws = Json::MakeObject();
        ws["name"] = "Wait";
        ws["tooltipLabel"] = "{marker.data.reason}";
        ws["tableLabel"] = "{marker.name} — {marker.data.reason}";
        Json disp = Json::MakeArray();
        disp.PushBack("marker-chart");
        disp.PushBack("marker-table");
        ws["display"] = std::move(disp);
        Json fields = Json::MakeArray();
        Json fReason = Json::MakeObject();
        fReason["key"] = "reason";
        fReason["label"] = "Wait Reason";
        fReason["format"] = "string";
        fields.PushBack(std::move(fReason));
        // v48 names the field list `data`; upgrader [55] renames it to `fields` and calls `markerSchema.data.filter`
        // unguarded, so writing `fields` at v48 makes profiler.firefox.com throw while loading the file.
        ws["data"] = std::move(fields);
        markerSchema.PushBack(std::move(ws));
    }
    meta["markerSchema"] = std::move(markerSchema);
    root["meta"] = std::move(meta);

    // 2. Libs table: one lib per ModuleInfo, i.e. per (pid, baseAddress). The same DLL in two processes (launcher and
    // child both load at the same names, and under Wine at the same bases) is two libs.
    Json libs = Json::MakeArray();
    const bool arm64Host = SessionOnArm64Host(session);
    for (size_t li = 0; li < session.modules.size(); ++li) {
        const auto& m = session.modules[li];
        Json jl = Json::MakeObject();
        // ARM64: see HANDOFF §8 — arch per image from its CHPE code map: any ARM64EC range -> arm64ec, only ARM64
        // ranges -> arm64 (pure ARM64 PE), an ELF .so on an ARM64 host -> aarch64, otherwise an x64 PE.
        std::string arch = "x86_64";
        if (!m.codeRanges.empty()) {
            const bool anyEc = std::any_of(m.codeRanges.begin(), m.codeRanges.end(),
                                           [](const CodeRange& r) { return r.kind == CodeKind::Arm64EC; });
            const bool allArm64 = std::all_of(m.codeRanges.begin(), m.codeRanges.end(),
                                              [](const CodeRange& r) { return r.kind == CodeKind::Arm64; });
            arch = anyEc ? "arm64ec" : (allArm64 ? "arm64" : "x86_64");
        } else if (arm64Host && detail::IsUnixSharedObject(detail::ModuleBaseNameLower(m.dllName))) {
            arch = "aarch64";
        }
        jl["arch"] = arch;
        jl["name"] = m.dllName;
        jl["path"] = m.dllName;
        jl["debugName"] = m.pdbPath;
        jl["debugPath"] = m.pdbPath;
        jl["breakpadId"] = "";
        jl["codeId"] = Json();
        jl["start"] = static_cast<int64_t>(m.baseAddress);
        jl["end"] = static_cast<int64_t>(m.baseAddress + m.imageSize);
        libs.PushBack(std::move(jl));
    }
    // Lib of a frame: the module of the frame's process that contains its VA. Importers that only know the module
    // name (va == 0) fall back to the name, within the same process.
    auto findLibIdx = [&](const ResolvedFrame& fr, uint32_t pid) -> int64_t {
        const uint32_t fpid = fr.pid ? fr.pid : pid;
        for (size_t li = 0; li < session.modules.size(); ++li) {
            const auto& m = session.modules[li];
            if ((fpid == 0 || m.pid == fpid) && fr.va >= m.baseAddress && fr.va - m.baseAddress < m.imageSize) {
                return static_cast<int64_t>(li);
            }
        }
        if (fr.va == 0 && !fr.moduleName.empty()) {
            const std::string want = detail::ModuleBaseNameLower(fr.moduleName);
            for (size_t li = 0; li < session.modules.size(); ++li) {
                const auto& m = session.modules[li];
                if ((fpid == 0 || m.pid == fpid) && detail::ModuleBaseNameLower(m.dllName) == want) {
                    return static_cast<int64_t>(li);
                }
            }
        }
        return -1;
    };
    root["libs"] = std::move(libs);
    root["pages"] = Json::MakeArray();
    root["profilerOverhead"] = Json::MakeArray();
    root["counters"] = Json::MakeArray();

    // 3. Group samples by (pid, tid) and sort each thread's samples by timestampNs ascending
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
    for (auto& tb : tBuckets) {
        std::stable_sort(tb.samples.begin(), tb.samples.end(),
                         [](const ProfSample* a, const ProfSample* b) { return a->timestampNs < b->timestampNs; });
    }

    // 4. Emit per-thread tables (stringArray, resourceTable, nativeSymbols, funcTable, frameTable, stackTable, samples, markers)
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

        // resourceTable: one entry per module of this thread's process (type 1 = library)
        Json resLib = Json::MakeArray();
        Json resName = Json::MakeArray();
        Json resHost = Json::MakeArray();
        Json resType = Json::MakeArray();
        std::unordered_map<int64_t, int64_t> libToResIdx;
        for (size_t li = 0; li < session.modules.size(); ++li) {
            if (tb.pid != 0 && session.modules[li].pid != 0 && session.modules[li].pid != tb.pid) continue;
            int64_t rid = static_cast<int64_t>(libToResIdx.size());
            libToResIdx[static_cast<int64_t>(li)] = rid;
            resLib.PushBack(static_cast<int64_t>(li));
            resName.PushBack(intern(session.modules[li].dllName));
            resHost.PushBack(Json());
            resType.PushBack(1);
        }

        // nativeSymbols table (empty when pre-symbolicated, still required by v53+ upgraders)
        Json nsLib = Json::MakeArray();
        Json nsAddr = Json::MakeArray();
        Json nsName = Json::MakeArray();
        Json nsSize = Json::MakeArray();

        std::unordered_map<std::string, int64_t> funcMap;
        Json funcName = Json::MakeArray();
        Json funcFile = Json::MakeArray();
        Json funcLine = Json::MakeArray();
        Json funcCol = Json::MakeArray();
        Json funcIsJs = Json::MakeArray();
        Json funcRelevantForJs = Json::MakeArray();
        Json funcResource = Json::MakeArray();
        auto internFunc = [&](const ResolvedFrame& fr) -> int64_t {
            const int64_t libIdx = findLibIdx(fr, tb.pid);
            // Same name in two images of one process (e.g. two copies of a DLL): keep them apart by lib.
            std::string k = detail::MakeFuncKey(fr) + "@" + std::to_string(libIdx);
            auto it = funcMap.find(k);
            if (it != funcMap.end()) return it->second;
            int64_t id = static_cast<int64_t>(funcMap.size());
            funcMap[k] = id;
            funcName.PushBack(intern(fr.functionName.empty() ? detail::MakeFuncKey(fr) : fr.functionName));
            funcFile.PushBack(fr.sourceFile.empty() ? Json() : Json(intern(fr.sourceFile)));
            funcLine.PushBack(fr.line ? Json(static_cast<int64_t>(fr.line)) : Json());
            funcCol.PushBack(Json());
            funcIsJs.PushBack(false);
            funcRelevantForJs.PushBack(false);
            int64_t resId = -1;
            if (libIdx >= 0) {
                auto rit = libToResIdx.find(libIdx);
                if (rit != libToResIdx.end()) resId = rit->second;
            }
            funcResource.PushBack(resId);
            return id;
        };

        std::unordered_map<std::string, int64_t> frameMap;
        Json frameAddr = Json::MakeArray();
        Json frameInlineDepth = Json::MakeArray();
        Json frameFunc = Json::MakeArray();
        Json frameNativeSym = Json::MakeArray();
        Json frameInnerWin = Json::MakeArray();
        Json frameImpl = Json::MakeArray();
        Json frameCat = Json::MakeArray();
        Json frameSubcat = Json::MakeArray();
        Json frameLine = Json::MakeArray();
        Json frameCol = Json::MakeArray();
        auto internFrame = [&](const ResolvedFrame& fr, uint32_t pid, int64_t& outCat) -> int64_t {
            EcBucket b = fr.bucket;
            if (b == EcBucket::Unknown && classifier) {
                b = classifier->ClassifyFrame(fr, pid, session.modules);
            }
            outCat = static_cast<int64_t>(b);
            std::string k = detail::MakeFuncKey(fr) + "@" + std::to_string(findLibIdx(fr, pid)) + ":" +
                            std::to_string(fr.line) + ":" + std::to_string(outCat);
            auto it = frameMap.find(k);
            if (it != frameMap.end()) return it->second;
            int64_t id = static_cast<int64_t>(frameMap.size());
            frameMap[k] = id;
            frameAddr.PushBack(-1);
            frameInlineDepth.PushBack(0);
            frameFunc.PushBack(internFunc(fr));
            frameNativeSym.PushBack(Json());
            frameInnerWin.PushBack(Json());
            frameImpl.PushBack(Json());
            frameCat.PushBack(outCat);
            frameSubcat.PushBack(0);
            frameLine.PushBack(fr.line ? Json(static_cast<int64_t>(fr.line)) : Json());
            frameCol.PushBack(Json());
            return id;
        };

        std::unordered_map<std::string, int64_t> stackMap;
        Json stackPrefix = Json::MakeArray();
        Json stackFrame = Json::MakeArray();
        Json stackCat = Json::MakeArray();
        Json stackSubcat = Json::MakeArray();
        auto internStack = [&](int64_t prefixId, int64_t frameId, int64_t catId) -> int64_t {
            std::string k = std::to_string(prefixId) + ":" + std::to_string(frameId);
            auto it = stackMap.find(k);
            if (it != stackMap.end()) return it->second;
            int64_t id = static_cast<int64_t>(stackMap.size());
            stackMap[k] = id;
            stackPrefix.PushBack(prefixId >= 0 ? Json(prefixId) : Json());
            stackFrame.PushBack(frameId);
            stackCat.PushBack(catId);
            stackSubcat.PushBack(0);
            return id;
        };

        Json sampleStacks = Json::MakeArray();
        Json sampleTimes = Json::MakeArray();
        Json sampleWeights = Json::MakeArray();
        int64_t onCpuSampleCount = 0;

        Json mkData = Json::MakeArray();
        Json mkName = Json::MakeArray();
        Json mkStart = Json::MakeArray();
        Json mkEnd = Json::MakeArray();
        Json mkPhase = Json::MakeArray();
        Json mkCat = Json::MakeArray();
        int64_t markerCount = 0;

        for (const ProfSample* s : tb.samples) {
            double startMs = static_cast<double>(s->timestampNs >= session.startTimeNs ? (s->timestampNs - session.startTimeNs) : 0) / 1e6;
            double weightMs = static_cast<double>(s->weightNs ? s->weightNs : 1000000ULL) / 1e6;

            if (s->isOffCpu) {
                // Off-CPU waits go into markers (not CPU samples) so they never pollute on-CPU flame graphs.
                std::string reason = detail::ClassifyWaitReason(*s);
                Json payload = Json::MakeObject();
                payload["type"] = "Wait";
                payload["reason"] = reason;
                mkData.PushBack(std::move(payload));
                mkName.PushBack(intern("Wait"));
                mkStart.PushBack(startMs);
                mkEnd.PushBack(startMs + weightMs);
                mkPhase.PushBack(1);  // Interval marker
                mkCat.PushBack(static_cast<int64_t>(EcBucket::Unknown));
                ++markerCount;
                continue;
            }

            int64_t curStack = -1;
            // Firefox stackTable builds root -> leaf via prefix pointers
            for (size_t ri = s->frames.size(); ri > 0; --ri) {
                int64_t catId = static_cast<int64_t>(EcBucket::Unknown);
                int64_t fid = internFrame(s->frames[ri - 1], s->pid, catId);
                curStack = internStack(curStack, fid, catId);
            }
            sampleStacks.PushBack(curStack >= 0 ? Json(curStack) : Json());
            sampleTimes.PushBack(startMs);
            sampleWeights.PushBack(weightMs);  // tracing-ms expects milliseconds (1 ms = 1.0, not 1e6!)
            ++onCpuSampleCount;
        }

        Json jt = Json::MakeObject();
        jt["processType"] = "default";
        jt["processStartupTime"] = 0;
        jt["processShutdownTime"] = Json();
        jt["registerTime"] = 0;
        jt["unregisterTime"] = Json();
        jt["pausedRanges"] = Json::MakeArray();
        jt["showMarkersInTimeline"] = true;
        jt["processName"] = session.targetName;
        jt["pid"] = std::to_string(tb.pid);
        jt["tid"] = static_cast<int64_t>(tb.tid);
        jt["name"] = tb.name;
        jt["isMainThread"] = (threadsArr.AsArray().empty());

        Json strArr = Json::MakeArray();
        for (const auto& s : strings) strArr.PushBack(s);
        jt["stringArray"] = std::move(strArr);

        Json rt = Json::MakeObject();
        rt["length"] = static_cast<int64_t>(libToResIdx.size());
        rt["lib"] = std::move(resLib);
        rt["name"] = std::move(resName);
        rt["host"] = std::move(resHost);
        rt["type"] = std::move(resType);
        jt["resourceTable"] = std::move(rt);

        Json nst = Json::MakeObject();
        nst["length"] = 0;
        nst["libIndex"] = std::move(nsLib);
        nst["address"] = std::move(nsAddr);
        nst["name"] = std::move(nsName);
        nst["functionSize"] = std::move(nsSize);
        jt["nativeSymbols"] = std::move(nst);

        Json ft = Json::MakeObject();
        ft["length"] = static_cast<int64_t>(funcMap.size());
        ft["name"] = std::move(funcName);
        ft["fileName"] = std::move(funcFile);
        ft["lineNumber"] = std::move(funcLine);
        ft["columnNumber"] = std::move(funcCol);
        ft["isJS"] = std::move(funcIsJs);
        ft["relevantForJS"] = std::move(funcRelevantForJs);
        ft["resource"] = std::move(funcResource);
        jt["funcTable"] = std::move(ft);

        Json frt = Json::MakeObject();
        frt["length"] = static_cast<int64_t>(frameMap.size());
        frt["address"] = std::move(frameAddr);
        frt["inlineDepth"] = std::move(frameInlineDepth);
        frt["func"] = std::move(frameFunc);
        frt["nativeSymbol"] = std::move(frameNativeSym);
        frt["innerWindowID"] = std::move(frameInnerWin);
        frt["implementation"] = std::move(frameImpl);
        frt["category"] = std::move(frameCat);
        frt["subcategory"] = std::move(frameSubcat);
        frt["line"] = std::move(frameLine);
        frt["column"] = std::move(frameCol);
        jt["frameTable"] = std::move(frt);

        Json stt = Json::MakeObject();
        stt["length"] = static_cast<int64_t>(stackMap.size());
        stt["prefix"] = std::move(stackPrefix);
        stt["frame"] = std::move(stackFrame);
        stt["category"] = std::move(stackCat);
        stt["subcategory"] = std::move(stackSubcat);
        jt["stackTable"] = std::move(stt);

        Json smp = Json::MakeObject();
        smp["length"] = onCpuSampleCount;
        smp["stack"] = std::move(sampleStacks);
        smp["time"] = std::move(sampleTimes);
        smp["weight"] = std::move(sampleWeights);
        smp["weightType"] = "tracing-ms";
        jt["samples"] = std::move(smp);

        Json mks = Json::MakeObject();
        mks["length"] = markerCount;
        mks["data"] = std::move(mkData);
        mks["name"] = std::move(mkName);
        mks["startTime"] = std::move(mkStart);
        mks["endTime"] = std::move(mkEnd);
        mks["phase"] = std::move(mkPhase);
        mks["category"] = std::move(mkCat);
        jt["markers"] = std::move(mks);

        threadsArr.PushBack(std::move(jt));
    }
    root["threads"] = std::move(threadsArr);
    return root;
}

} // namespace wdbg::prof
