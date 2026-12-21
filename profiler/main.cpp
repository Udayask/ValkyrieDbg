#include "aggregate.hpp"
#include "classify.hpp"
#include "dia_symbols.hpp"
#include "export_firefox.hpp"
#include "export_summary.hpp"
#include "profile_model.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

namespace {

wdbg::prof::ProfileSessionData MakeSyntheticDemoSession() {
    using namespace wdbg::prof;
    ProfileSessionData s{};
    s.targetName = "synthetic_demo.exe";
    s.agentBuild = "x64";
    s.hostDesc = "Windows (synthetic)";
    s.nativeMachine = "x64";
    s.sampleRateHz = 1000;
    s.startTimeNs = 0;
    s.endTimeNs = 40000000ULL;

    wdbg::ModuleInfo mod{};
    mod.pid = 100;
    mod.baseAddress = 0x7FF800000000ULL;
    mod.imageSize = 0x40000;
    mod.dllName = "fake_d3d12.dll";
    mod.pdbPath = "fake_d3d12.pdb";
    mod.codeRanges = {{0x1000, 0x10000, wdbg::CodeKind::Arm64EC}};
    s.modules.push_back(mod);

    s.threads.push_back(ProfThreadInfo{100, 1000, 0, 0, 0, "MainThread"});

    ResolvedFrame mainFr{0x140001000ULL, 100, "test_host.exe", "main", "test_host.cpp", 42, EcBucket::X64Pe, wdbg::CodeKind::X64};
    ResolvedFrame hotA{0x7FF800002000ULL, 100, "fake_d3d12.dll", "ProfHotA", "fake_d3d12.cpp", 710, EcBucket::NativeArm64EC, wdbg::CodeKind::Arm64EC};
    ResolvedFrame hotB{0x7FF800003000ULL, 100, "fake_d3d12.dll", "ProfHotB", "fake_d3d12.cpp", 720, EcBucket::NativeArm64EC, wdbg::CodeKind::Arm64EC};

    for (uint64_t i = 0; i < 30; ++i) {
        ProfSample ps{};
        ps.timestampNs = i * 1000000ULL;
        ps.weightNs = 1000000ULL;
        ps.pid = 100;
        ps.tid = 1000;
        ps.source = SampleSource::Synthetic;
        ps.frames = {hotA, mainFr};
        s.samples.push_back(std::move(ps));
    }
    for (uint64_t i = 0; i < 10; ++i) {
        ProfSample ps{};
        ps.timestampNs = (30 + i) * 1000000ULL;
        ps.weightNs = 1000000ULL;
        ps.pid = 100;
        ps.tid = 1000;
        ps.source = SampleSource::Synthetic;
        ps.frames = {hotB, mainFr};
        s.samples.push_back(std::move(ps));
    }
    return s;
}

void PrintUsage() {
    std::printf("Usage: valk_prof.exe <command> [options]\n"
                "Commands:\n"
                "  report --synthetic [--json]        Print hotspot & EC breakdown summary\n"
                "  export --synthetic --firefox <out> Export Firefox Profiler JSON\n"
                "Options:\n"
                "  --arm64ec   Use the ARM64 host rules (EC thunks, FEX JIT, Wine unix, GPU driver) even when the\n"
                "              capture doesn't say it ran on an ARM64 host (they are chosen from agent_info otherwise)\n"
                "  record ...                         (Requires Protocol v5 freeze; see HANDOFF §8.8)\n");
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
    std::string firefoxOut;
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "--synthetic") == 0) synthetic = true;
        else if (std::strcmp(argv[i], "--json") == 0) asJson = true;
        else if (std::strcmp(argv[i], "--arm64ec") == 0) forceArm64Ec = true;
        else if (std::strcmp(argv[i], "--firefox") == 0 && i + 1 < argc) firefoxOut = argv[++i];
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

    if (cmd == "export" && synthetic && !firefoxOut.empty()) {
        auto sess = MakeSyntheticDemoSession();
        auto cls = makeClassifier(sess);
        std::string s = wdbg::prof::ExportFirefoxProfilerJson(sess, &cls).Dump();
        std::ofstream ofs(firefoxOut, std::ios::binary);
        if (!ofs) {
            std::fprintf(stderr, "error: could not open %s for writing\n", firefoxOut.c_str());
            return 1;
        }
        ofs.write(s.data(), static_cast<std::streamsize>(s.size()));
        std::printf("Wrote Firefox Profiler JSON (%zu bytes) -> %s\n", s.size(), firefoxOut.c_str());
        return 0;
    }

    if (cmd == "record") {
        std::fprintf(stderr, "valk_prof record: live agent capture awaits Protocol v5 freeze after Phase 0 spikes (HANDOFF §8.7-8.8).\n");
        return 2;
    }

    PrintUsage();
    return 1;
}
