#include "aggregate.hpp"
#include "classify.hpp"
#include "dia_symbols.hpp"
#include "export_summary.hpp"
#include "export_valkprof.hpp"
#include "profile_model.hpp"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>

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
    std::printf("Usage: valk_prof.exe <command> [options]\n"
                "Commands:\n"
                "  report --synthetic [--json]               Print hotspot & EC breakdown summary\n"
                "  export --synthetic --out <file.valkprof.json>  Export native valkprof-v1 JSON for VS ValkyrieProf\n"
                "Options:\n"
                "  --arm64ec   Use the ARM64 host rules (EC thunks, FEX JIT, Wine unix, GPU driver) even when the\n"
                "              capture doesn't say it ran on an ARM64 host (they are chosen from agent_info otherwise)\n"
                "  record ...                                (Requires Protocol v5 freeze; see HANDOFF §8.8)\n");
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
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "--synthetic") == 0) synthetic = true;
        else if (std::strcmp(argv[i], "--json") == 0) asJson = true;
        else if (std::strcmp(argv[i], "--arm64ec") == 0) forceArm64Ec = true;
        else if ((std::strcmp(argv[i], "--out") == 0 || std::strcmp(argv[i], "--valkprof") == 0) && i + 1 < argc) {
            outPath = argv[++i];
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
        std::ofstream ofs(outPath, std::ios::binary);
        if (!ofs) {
            std::fprintf(stderr, "error: could not open %s for writing\n", outPath.c_str());
            return 1;
        }
        ofs.write(s.data(), static_cast<std::streamsize>(s.size()));
        std::printf("Wrote ValkyrieProf JSON (%zu bytes) -> %s\n", s.size(), outPath.c_str());
        return 0;
    }

    if (cmd == "record") {
        std::fprintf(stderr, "valk_prof record: live agent capture awaits Protocol v5 freeze after Phase 0 spikes (HANDOFF §8.7-8.8).\n");
        return 2;
    }

    PrintUsage();
    return 1;
}
