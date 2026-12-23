#include "aggregate.hpp"
#include "android_simpleperf.hpp"
#include "capture_agent.hpp"
#include "classify.hpp"
#include "dia_symbols.hpp"
#include "export_summary.hpp"
#include "export_valkprof.hpp"
#include "profile_model.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

std::string ResolveDemoSourceFile(const char* filename) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::path repoRoot = fs::path(__FILE__).parent_path().parent_path();
    fs::path cand = repoRoot / "test_harness" / filename;
    if (fs::exists(cand, ec)) return cand.lexically_normal().string();
    return filename;
}

wdbg::prof::ProfileSessionData MakeSyntheticDemoSession() {
    using namespace wdbg::prof;
    ProfileSessionData s{};
    s.targetName = "SimpleTri12.exe";
    s.agentBuild = "arm64ec";
    s.hostDesc = "Wine 9.0 (Linux, ARM64 host)";
    s.nativeMachine = "arm64";
    s.sampleRateHz = 1000;
    s.startTimeNs = 0;
    s.endTimeNs = 60000000ULL;

    wdbg::ModuleInfo d3d{};
    d3d.pid = 100;
    d3d.baseAddress = 0x7FF800000000ULL;
    d3d.imageSize = 0x40000;
    d3d.dllName = "fake_d3d12.dll";
    d3d.pdbPath = "fake_d3d12.pdb";
    d3d.codeRanges = {{0x1000, 0x20000, wdbg::CodeKind::Arm64EC}};
    s.modules.push_back(d3d);

    wdbg::ModuleInfo vk{};
    vk.pid = 100;
    vk.baseAddress = 0x7F1000000000ULL;
    vk.imageSize = 0x20000;
    vk.dllName = "vulkan.adreno.so";
    s.modules.push_back(vk);

    s.threads.push_back(ProfThreadInfo{100, 1000, 0, 0, 0, "MainRenderThread"});
    s.threads.push_back(ProfThreadInfo{100, 1001, 0, 0, 0, "SyncWaiterThread"});

    const std::string hostSrc = ResolveDemoSourceFile("test_host.cpp");
    const std::string d3dSrc = ResolveDemoSourceFile("fake_d3d12.cpp");

    ResolvedFrame mainFr{0x140001000ULL, 100, "test_host.exe", "main", hostSrc, 42, EcBucket::X64Pe, wdbg::CodeKind::X64};
    ResolvedFrame thunkFr{0x7FF800001800ULL, 100, "fake_d3d12.dll", "$ientry_thunk$DrawInstanced", d3dSrc, 230, EcBucket::EcThunk, wdbg::CodeKind::Arm64EC};
    ResolvedFrame drawFr{0x7FF800001900ULL, 100, "fake_d3d12.dll", "DrawInstanced", d3dSrc, 234, EcBucket::NativeArm64EC, wdbg::CodeKind::Arm64EC};
    ResolvedFrame hotA{0x7FF800002000ULL, 100, "fake_d3d12.dll", "ProfHotA", d3dSrc, 710, EcBucket::NativeArm64EC, wdbg::CodeKind::Arm64EC};
    ResolvedFrame hotB{0x7FF800003000ULL, 100, "fake_d3d12.dll", "ProfHotB", d3dSrc, 720, EcBucket::NativeArm64EC, wdbg::CodeKind::Arm64EC};
    ResolvedFrame gpuFr{0x7F1000001200ULL, 100, "vulkan.adreno.so", "vkQueueSubmit", "", 0, EcBucket::GpuDriver, wdbg::CodeKind::Arm64};

    // MainRenderThread: 30 ms ProfHotA (big cluster 2), 10 ms ProfHotB (little cluster 0),
    // 6 ms thunk overhead, 8 ms GPU submit, 6 ms GPU wait
    for (uint64_t i = 0; i < 30; ++i) {
        ProfSample ps{};
        ps.timestampNs = i * 1000000ULL;
        ps.weightNs = 1000000ULL;
        ps.pid = 100; ps.tid = 1000; ps.cpuCluster = 2;
        ps.source = SampleSource::Synthetic;
        ps.counters = {
            {static_cast<uint16_t>(CounterKind::CpuCycles), 2000},
            {static_cast<uint16_t>(CounterKind::Instructions), 4800},
            {static_cast<uint16_t>(CounterKind::L1dCacheRefill), 12},
            {static_cast<uint16_t>(CounterKind::L2dCacheRefill), 3},
            {static_cast<uint16_t>(CounterKind::BranchMispred), 5},
            {static_cast<uint16_t>(CounterKind::StallFrontend), 220},
            {static_cast<uint16_t>(CounterKind::StallBackend), 460},
            {static_cast<uint16_t>(CounterKind::L1dTlbRefill), 2},
        };
        ps.frames = {hotA, drawFr, thunkFr, mainFr};
        s.samples.push_back(std::move(ps));
    }
    for (uint64_t i = 0; i < 10; ++i) {
        ProfSample ps{};
        ps.timestampNs = (30 + i) * 1000000ULL;
        ps.weightNs = 1000000ULL;
        ps.pid = 100; ps.tid = 1000; ps.cpuCluster = 0;
        ps.source = SampleSource::Synthetic;
        ps.counters = {
            {static_cast<uint16_t>(CounterKind::CpuCycles), 2000},
            {static_cast<uint16_t>(CounterKind::Instructions), 1600},
            {static_cast<uint16_t>(CounterKind::L1dCacheRefill), 45},
            {static_cast<uint16_t>(CounterKind::StallBackend), 900},
        };
        ps.frames = {hotB, drawFr, thunkFr, mainFr};
        s.samples.push_back(std::move(ps));
    }
    for (uint64_t i = 0; i < 6; ++i) {
        ProfSample ps{};
        ps.timestampNs = (40 + i) * 1000000ULL;
        ps.weightNs = 1000000ULL;
        ps.pid = 100; ps.tid = 1000; ps.cpuCluster = 2;
        ps.source = SampleSource::Synthetic;
        ps.frames = {thunkFr, mainFr};
        s.samples.push_back(std::move(ps));
    }
    for (uint64_t i = 0; i < 8; ++i) {
        ProfSample ps{};
        ps.timestampNs = (46 + i) * 1000000ULL;
        ps.weightNs = 1000000ULL;
        ps.pid = 100; ps.tid = 1000; ps.cpuCluster = 2;
        ps.source = SampleSource::Synthetic;
        ps.frames = {gpuFr, drawFr, thunkFr, mainFr};
        s.samples.push_back(std::move(ps));
    }
    for (uint64_t i = 0; i < 6; ++i) {
        ProfSample ps{};
        ps.timestampNs = (54 + i) * 1000000ULL;
        ps.weightNs = 1000000ULL;
        ps.pid = 100; ps.tid = 1000;
        ps.source = SampleSource::Synthetic;
        ps.isOffCpu = true;
        ps.waitReason = "gpu";
        s.samples.push_back(std::move(ps));
    }

    // SyncWaiterThread: mostly blocked on futex + brief wineserver & CPU bursts
    for (uint64_t i = 0; i < 60; ++i) {
        ProfSample ps{};
        ps.timestampNs = i * 1000000ULL;
        ps.weightNs = 1000000ULL;
        ps.pid = 100; ps.tid = 1001;
        ps.source = SampleSource::Synthetic;
        if (i >= 24 && i < 29) {
            ps.isOffCpu = false;
            ps.frames = {hotB, mainFr};
        } else if (i >= 45 && i < 52) {
            ps.isOffCpu = true;
            ps.waitReason = "wineserver";
        } else {
            ps.isOffCpu = true;
            ps.waitReason = "futex";
        }
        s.samples.push_back(std::move(ps));
    }
    return s;
}

void PrintUsage() {
    std::printf(
        "Usage: valk_prof.exe <command> [options]\n"
        "Commands:\n"
        "  record [options]                              Live monitor-mode capture via ValkAgent (Protocol v5)\n"
        "    --program <exe>                             Launch executable in monitor mode (no debugger)\n"
        "    --args \"<arguments>\"                        Command-line arguments for --program\n"
        "    --cwd <dir>                                 Working directory for --program\n"
        "    --pid <pid>                                 Attach to running PID in monitor mode\n"
        "    --host <ip>                                 Agent host (default 127.0.0.1)\n"
        "    --port <port>                               Agent port (default 47110; 0 = ephemeral with auto-start)\n"
        "    --auto-start-agent                          Auto-launch local ValkAgent.exe --console --quiet\n"
        "    --agent-path <exe>                          Explicit ValkAgent.exe path\n"
        "    --rate <hz>                                 Sampling rate in Hz (default 1000)\n"
        "    --duration <ms>                             Max capture duration in ms (0 = until exit for --program)\n"
        "    --stack-bytes <n>                           Stack bytes per sample for unwinding (default 4096)\n"
        "    --symbol-path <dir>                         PDB search directory (repeatable or ';'-separated)\n"
        "    --android                                   Also collect root Android simpleperf PMU + off-CPU over adb\n"
        "    --adb-serial <id>                           Optional adb device serial for --android\n"
        "    --pmu-events <csv>                          Custom simpleperf --group event list (default: 9 ARMv8 PMU counters)\n"
        "    --no-pmu                                    Disable simpleperf PMU capture under --android\n"
        "    --no-offcpu                                 Disable simpleperf --trace-offcpu under --android\n"
        "    --stop-file <path>                          Stop cleanly and write output if this file appears\n"
        "    --out <file.valkprof.json>                  Write native valkprof-v1 JSON for VS ValkyrieProf\n"
        "    --summary-json <file.json>                  Also write compact summary JSON\n"
        "    --json                                      Print summary JSON to stdout\n"
        "    --quiet                                     Suppress stderr progress output\n"
        "  import-perf [options]                         Offline Android simpleperf / Linux perf.data -> valkprof-v1\n"
        "    --perf-data <file>                          Input perf.data file (PERFILE2)\n"
        "    --kallsyms <file>                           Optional /proc/kallsyms dump for kernel symbolization\n"
        "    --so-dir <dir>                              Optional ELF .so search directory (repeatable or ';'-separated)\n"
        "    --cluster-map <cpu:cluster,...>             Optional big.LITTLE cluster map (e.g. 0:0,1:0,2:0,6:2,7:2)\n"
        "    --out <file.valkprof.json>                  Write native valkprof-v1 JSON\n"
        "    --summary-json <file.json>                  Also write summary JSON\n"
        "  report --synthetic [--json]                   Print synthetic demo hotspot & EC summary\n"
        "  export --synthetic --out <file.valkprof.json> Export synthetic demo valkprof-v1 JSON\n"
        "Options:\n"
        "  --arm64ec   Force ARM64 host classifier rules (EC thunks, FEX JIT, Wine unix, GPU driver)\n");
}

void ParseClusterMap(const std::string& raw, std::unordered_map<uint32_t, uint8_t>& out) {
    size_t start = 0;
    while (start < raw.size()) {
        size_t sep = raw.find(',', start);
        if (sep == std::string::npos) sep = raw.size();
        std::string item = raw.substr(start, sep - start);
        size_t colon = item.find(':');
        if (colon != std::string::npos) {
            uint32_t cpu = static_cast<uint32_t>(std::strtoul(item.substr(0, colon).c_str(), nullptr, 10));
            uint8_t cluster = static_cast<uint8_t>(std::strtoul(item.substr(colon + 1).c_str(), nullptr, 10));
            out[cpu] = cluster;
        }
        start = sep + 1;
    }
}

void AppendSplitPaths(const std::string& raw, std::vector<std::string>& out) {
    size_t start = 0;
    while (start < raw.size()) {
        size_t sep = raw.find(';', start);
        if (sep == std::string::npos) sep = raw.size();
        std::string item = raw.substr(start, sep - start);
        while (!item.empty() && (item.front() == ' ' || item.front() == '\t')) item.erase(item.begin());
        while (!item.empty() && (item.back() == ' ' || item.back() == '\t')) item.pop_back();
        if (!item.empty()) out.push_back(std::move(item));
        start = sep + 1;
    }
}

bool WriteTextFile(const std::string& path, const std::string& content) {
    std::error_code ec;
    auto parent = std::filesystem::path(path).parent_path();
    if (!parent.empty()) {
        std::filesystem::create_directories(parent, ec);
    }
    std::ofstream ofs(path, std::ios::binary);
    if (!ofs) return false;
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    return static_cast<bool>(ofs);
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        PrintUsage();
        return 1;
    }
    std::string cmd = argv[1];
    if (cmd == "--help" || cmd == "-h") {
        PrintUsage();
        return 0;
    }

    bool synthetic = false;
    bool asJson = false;
    bool forceArm64Ec = false;
    std::string outPath;
    std::string summaryJsonPath;
    wdbg::prof::AgentCaptureConfig cap{};
    bool androidMode = false;
    wdbg::prof::AndroidSimpleperfConfig androidCfg{};
    wdbg::prof::PerfFileImportConfig perfFileCfg{};

    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "--synthetic") == 0) synthetic = true;
        else if (std::strcmp(argv[i], "--json") == 0) asJson = true;
        else if (std::strcmp(argv[i], "--arm64ec") == 0) forceArm64Ec = true;
        else if (std::strcmp(argv[i], "--auto-start-agent") == 0) cap.autoStartAgent = true;
        else if (std::strcmp(argv[i], "--quiet") == 0) cap.quiet = true;
        else if (std::strcmp(argv[i], "--no-kill") == 0) cap.killOnStop = false;
        else if (std::strcmp(argv[i], "--android") == 0) androidMode = true;
        else if (std::strcmp(argv[i], "--no-pmu") == 0) androidCfg.enablePmu = false;
        else if (std::strcmp(argv[i], "--no-offcpu") == 0) androidCfg.traceOffCpu = false;
        else if ((std::strcmp(argv[i], "--out") == 0 || std::strcmp(argv[i], "--valkprof") == 0) && i + 1 < argc) {
            outPath = argv[++i];
        } else if (std::strcmp(argv[i], "--summary-json") == 0 && i + 1 < argc) {
            summaryJsonPath = argv[++i];
        } else if (std::strcmp(argv[i], "--program") == 0 && i + 1 < argc) {
            cap.program = argv[++i];
        } else if (std::strcmp(argv[i], "--args") == 0 && i + 1 < argc) {
            cap.args = argv[++i];
        } else if (std::strcmp(argv[i], "--cwd") == 0 && i + 1 < argc) {
            cap.cwd = argv[++i];
        } else if (std::strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            cap.pid = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
            perfFileCfg.filterPid = cap.pid;
        } else if (std::strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            cap.host = argv[++i];
        } else if (std::strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            cap.port = static_cast<uint16_t>(std::strtoul(argv[++i], nullptr, 0));
        } else if (std::strcmp(argv[i], "--agent-path") == 0 && i + 1 < argc) {
            cap.agentPath = argv[++i];
        } else if (std::strcmp(argv[i], "--rate") == 0 && i + 1 < argc) {
            cap.sampleRateHz = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
            perfFileCfg.sampleRateHz = cap.sampleRateHz;
        } else if (std::strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            cap.maxDurationMs = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
        } else if (std::strcmp(argv[i], "--stack-bytes") == 0 && i + 1 < argc) {
            cap.stackBytesPerSample = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
        } else if (std::strcmp(argv[i], "--symbol-path") == 0 && i + 1 < argc) {
            AppendSplitPaths(argv[++i], cap.symbolPaths);
            AppendSplitPaths(argv[i], perfFileCfg.symbolPaths);
        } else if (std::strcmp(argv[i], "--stop-file") == 0 && i + 1 < argc) {
            cap.stopFile = argv[++i];
        } else if (std::strcmp(argv[i], "--adb-serial") == 0 && i + 1 < argc) {
            androidCfg.adbSerial = argv[++i];
        } else if (std::strcmp(argv[i], "--pmu-events") == 0 && i + 1 < argc) {
            androidCfg.pmuEvents = argv[++i];
        } else if (std::strcmp(argv[i], "--perf-data") == 0 && i + 1 < argc) {
            perfFileCfg.perfDataPath = argv[++i];
        } else if (std::strcmp(argv[i], "--kallsyms") == 0 && i + 1 < argc) {
            perfFileCfg.kallsymsPath = argv[++i];
        } else if (std::strcmp(argv[i], "--so-dir") == 0 && i + 1 < argc) {
            AppendSplitPaths(argv[++i], perfFileCfg.soSearchDirs);
        } else if (std::strcmp(argv[i], "--cluster-map") == 0 && i + 1 < argc) {
            ParseClusterMap(argv[++i], perfFileCfg.cpuToCluster);
        } else if (std::strcmp(argv[i], "--target") == 0 && i + 1 < argc) {
            perfFileCfg.targetName = argv[++i];
        }
    }

    // By host machine, not agent build: an x64 agent on an ARM64 phone needs the FEX/Wine/GPU buckets too.
    auto makeClassifier = [&](const wdbg::prof::ProfileSessionData& sess) {
        return wdbg::prof::SelectClassifier(sess, forceArm64Ec);
    };

    if (cmd == "report" && synthetic) {
        auto sess = MakeSyntheticDemoSession();
        auto cls = makeClassifier(sess);
        auto rep = wdbg::prof::AggregateProfile(sess, &cls);
        if (asJson) {
            std::string s = wdbg::prof::ExportSummaryJson(sess, rep).Dump();
            std::fwrite(s.data(), 1, s.size(), stdout);
            std::fputc('\n', stdout);
        } else {
            std::string s = wdbg::prof::ExportSummaryText(sess, rep);
            std::fwrite(s.data(), 1, s.size(), stdout);
        }
        return 0;
    }

    if (cmd == "export" && synthetic && !outPath.empty()) {
        auto sess = MakeSyntheticDemoSession();
        auto cls = makeClassifier(sess);
        std::string s = wdbg::prof::ExportValkProfJson(sess, &cls).Dump();
        if (!WriteTextFile(outPath, s)) {
            std::fprintf(stderr, "error: could not open %s for writing\n", outPath.c_str());
            return 1;
        }
        std::printf("Wrote ValkyrieProf JSON (%zu bytes) -> %s\n", s.size(), outPath.c_str());
        return 0;
    }

    auto emitSessionOutputs = [&](const wdbg::prof::ProfileSessionData& sess) -> int {
        auto cls = makeClassifier(sess);
        auto rep = wdbg::prof::AggregateProfile(sess, &cls);

        if (!outPath.empty()) {
            std::string jsonStr = wdbg::prof::ExportValkProfJson(sess, &cls).Dump();
            if (!WriteTextFile(outPath, jsonStr)) {
                std::fprintf(stderr, "error: could not open %s for writing\n", outPath.c_str());
                return 1;
            }
            if (!cap.quiet) {
                std::fprintf(stderr, "[valk_prof] wrote %zu samples (%llu on-CPU, %llu off-CPU) -> %s (%zu bytes)\n",
                             sess.samples.size(),
                             static_cast<unsigned long long>(rep.onCpuSamples),
                             static_cast<unsigned long long>(rep.offCpuSamples),
                             outPath.c_str(), jsonStr.size());
            }
        }

        if (!summaryJsonPath.empty()) {
            std::string sumStr = wdbg::prof::ExportSummaryJson(sess, rep).Dump();
            if (!WriteTextFile(summaryJsonPath, sumStr)) {
                std::fprintf(stderr, "error: could not open %s for writing\n", summaryJsonPath.c_str());
                return 1;
            }
        }

        if (asJson) {
            std::string s = wdbg::prof::ExportSummaryJson(sess, rep).Dump();
            std::fwrite(s.data(), 1, s.size(), stdout);
            std::fputc('\n', stdout);
        } else if (outPath.empty() || !cap.quiet) {
            std::string s = wdbg::prof::ExportSummaryText(sess, rep);
            std::fwrite(s.data(), 1, s.size(), stdout);
        }
        return 0;
    };

    if (cmd == "record") {
        wdbg::prof::ProfileSessionData sess{};
        std::string err;
        bool ok = false;
        if (androidMode) {
            androidCfg.agentCfg = cap;
            wdbg::prof::AndroidSimpleperfImporter importer(androidCfg);
            ok = importer.Import(sess, err);
        } else {
            wdbg::prof::AgentCaptureImporter importer(cap);
            ok = importer.Import(sess, err);
        }
        if (!ok) {
            std::fprintf(stderr, "valk_prof record failed: %s\n", err.c_str());
            return 1;
        }
        return emitSessionOutputs(sess);
    }

    if (cmd == "import-perf" && !perfFileCfg.perfDataPath.empty()) {
        wdbg::prof::ProfileSessionData sess{};
        std::string err;
        wdbg::prof::PerfFileImporter importer(perfFileCfg);
        if (!importer.Import(sess, err)) {
            std::fprintf(stderr, "valk_prof import-perf failed: %s\n", err.c_str());
            return 1;
        }
        return emitSessionOutputs(sess);
    }

    PrintUsage();
    return 1;
}
