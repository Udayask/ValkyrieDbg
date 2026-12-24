#pragma once

// ValkyrieProf Phase 2: Android simpleperf PMU + Off-CPU + ELF/kallsyms Backend (HANDOFF §8.3, §8.4, §8.7).
// Provides:
//   - PerfFileImporter: offline perf.data + kallsyms + ELF .so -> ProfileSessionData (works with no phone attached)
//   - AndroidSimpleperfImporter: live hybrid Android capture (ValkAgent v5 PE module map + optional timer sampler
//     for FEX guest RIPs + root simpleperf PMU/off-CPU over adb + cached ELF/.so & kallsyms symbolization)

#include "adb_runner.hpp"
#include "capture_agent.hpp"
#include "elf_symbols.hpp"
#include "perf_data_reader.hpp"
#include "perf_import.hpp"
#include "profile_model.hpp"
#include "symbolize.hpp"
#include "tcp_client.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace wdbg::prof {

// Default 7 grouped ARMv8 PMU counters: fits natively on 1 dedicated cycle counter + 6 programmable
// ARMv8 PMUv3 slots with zero hardware multiplexing (avoids >100% stall skew). All 9 counters including
// L1I/L1D TLB refills remain supported via --pmu-events and PerfDataReader.
inline constexpr const char* kDefaultAndroidPmuGroup =
    "raw-cpu-cycles,raw-inst-retired,raw-l1d-cache-refill,raw-l2d-cache-refill,"
    "raw-br-mis-pred,raw-stall-frontend,raw-stall-backend";

struct PerfFileImportConfig {
    std::string perfDataPath;
    std::string kallsymsPath;
    std::vector<std::string> soSearchDirs;
    std::vector<std::string> symbolPaths;
    std::unordered_map<uint32_t, uint8_t> cpuToCluster;
    std::string targetName;
    uint32_t sampleRateHz = 1000;
    uint32_t filterPid = 0;
};

// Offline perf.data importer (implements SampleImporter per §8.8 Contract #5).
class PerfFileImporter final : public SampleImporter {
public:
    explicit PerfFileImporter(PerfFileImportConfig cfg) : m_cfg(std::move(cfg)) {}

    const char* Name() const override { return "perf-file"; }

    bool Import(ProfileSessionData& out, std::string& outErr) override {
        out = ProfileSessionData{};
        outErr.clear();

        PerfDataFile perf{};
        if (!PerfDataReader::ParseFile(m_cfg.perfDataPath, perf, outErr)) {
            return false;
        }

        KallsymsTable kallsyms;
        const KallsymsTable* ksPtr = nullptr;
        if (!m_cfg.kallsymsPath.empty() && kallsyms.LoadFromFile(m_cfg.kallsymsPath)) {
            ksPtr = &kallsyms;
        }

        // Lazy ELF64 symbol table cache by mapped path
        std::unordered_map<std::string, std::unique_ptr<ElfSymbolTable>> elfCache;
        auto resolveElf = [&](const std::string& path, uint64_t fileOffset) -> std::string {
            auto it = elfCache.find(path);
            if (it == elfCache.end()) {
                auto tbl = std::make_unique<ElfSymbolTable>();
                std::string localPath = LocateLocalElf(path);
                if (!localPath.empty()) {
                    tbl->LoadFromFile(localPath);
                }
                it = elfCache.emplace(path, std::move(tbl)).first;
            }
            return it->second ? it->second->ResolveFileOffset(fileOffset) : std::string{};
        };

        PerfImportOptions opts{};
        opts.targetName = m_cfg.targetName.empty()
            ? std::filesystem::path(m_cfg.perfDataPath).filename().string()
            : m_cfg.targetName;
        opts.hostDesc = "Android (ARM64 simpleperf offline)";
        opts.sampleRateHz = m_cfg.sampleRateHz;
        opts.filterPid = m_cfg.filterPid;
        opts.cpuToCluster = m_cfg.cpuToCluster;

        ImportPerfDataToSession(perf, opts, ksPtr, resolveElf, nullptr, {}, {}, out);
        return true;
    }

private:
    std::string LocateLocalElf(const std::string& remotePath) const {
        std::error_code ec;
        if (std::filesystem::exists(remotePath, ec)) return remotePath;
        const std::string base = std::filesystem::path(remotePath).filename().string();
        for (const auto& dir : m_cfg.soSearchDirs) {
            auto cand1 = std::filesystem::path(dir) / base;
            if (std::filesystem::exists(cand1, ec)) return cand1.string();
            if (!remotePath.empty() && remotePath[0] == '/') {
                auto cand2 = std::filesystem::path(dir) / remotePath.substr(1);
                if (std::filesystem::exists(cand2, ec)) return cand2.string();
            }
        }
        return {};
    }

    PerfFileImportConfig m_cfg;
};

struct AndroidSimpleperfConfig {
    AgentCaptureConfig agentCfg;       // Protocol v5 connection + target program/pid + symbol paths
    std::string adbSerial;             // Optional adb -s <serial>
    std::string pmuEvents = kDefaultAndroidPmuGroup;
    bool enablePmu = true;
    bool traceOffCpu = true;
    bool keepRemoteFiles = false;
};

// Live hybrid Android profiler (HANDOFF §8.3, §8.4 Phase 2):
// Runs Protocol v5 ValkAgent monitor-mode capture (PE modules/codeRanges + guest x64 timer samples)
// concurrently with root `simpleperf record` over adb, then pulls perf.data + kallsyms + mapped .so
// files into %LocalAppData%\ValkyrieDbg\prof-cache and produces a unified ProfileSessionData.
class AndroidSimpleperfImporter final : public SampleImporter {
public:
    explicit AndroidSimpleperfImporter(AndroidSimpleperfConfig cfg) : m_cfg(std::move(cfg)) {}

    const char* Name() const override { return "android-simpleperf"; }

    bool Import(ProfileSessionData& out, std::string& outErr) override {
        out = ProfileSessionData{};
        outErr.clear();

        AdbRunner adb(m_cfg.adbSerial);

        // 1. Verify adb & simpleperf availability
        {
            std::string verOut, verErr;
            if (!adb.Shell("/system/bin/simpleperf --version", verOut, verErr, 8000)) {
                outErr = "simpleperf not available over adb: " + (verErr.empty() ? verOut : verErr);
                return false;
            }
        }

        // 2. Discover big.LITTLE CPU cluster topology
        std::unordered_map<uint32_t, uint8_t> cpuToCluster;
        adb.QueryCpuClusterMap(cpuToCluster);

        // 3. Connect to ValkAgent v5 and start monitor-mode session (to get exact PE module map + guest RIPs)
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            outErr = "WSAStartup failed";
            return false;
        }
        struct WsaGuard { ~WsaGuard() { WSACleanup(); } } wsaGuard;

        ProfileSymbolizer symbolizer;
        if (!symbolizer.Init(m_cfg.agentCfg.symbolPaths, outErr)) {
            return false;
        }

        struct QueuedEvent {
            MsgType type{};
            std::vector<uint8_t> payload;
            bool disconnected = false;
        };
        std::mutex qMtx;
        std::condition_variable qCv;
        std::queue<QueuedEvent> evQueue;

        TcpClient client([&](MsgType type, const std::vector<uint8_t>& payload) {
            {
                std::lock_guard<std::mutex> lk(qMtx);
                evQueue.push(QueuedEvent{type, payload, false});
            }
            qCv.notify_one();
        });
        client.SetConnectionLostCallback([&]() {
            {
                std::lock_guard<std::mutex> lk(qMtx);
                evQueue.push(QueuedEvent{MsgType{}, {}, true});
            }
            qCv.notify_one();
        });

        const uint16_t port = m_cfg.agentCfg.port ? m_cfg.agentCfg.port : 47110;
        if (!client.Connect(m_cfg.agentCfg.host, port, 5000)) {
            outErr = "Failed to connect to on-device ValkAgent at " + m_cfg.agentCfg.host + ":" + std::to_string(port) +
                     " (check `adb forward tcp:" + std::to_string(port) + " tcp:" + std::to_string(port) + "`)";
            return false;
        }

        uint32_t protoVer = 0, existingPid = 0;
        TargetArch arch = TargetArch::Unknown;
        bool paused = false;
        if (!client.Hello(protoVer, arch, existingPid, paused) || protoVer != kProtocolVersion) {
            outErr = "ValkAgent Protocol v5 handshake failed (got v" + std::to_string(protoVer) + ")";
            return false;
        }

        ProfConfigWire wireCfg{};
        wireCfg.pid = m_cfg.agentCfg.pid;
        wireCfg.exePath = m_cfg.agentCfg.program;
        wireCfg.args = m_cfg.agentCfg.args;
        wireCfg.cwd = m_cfg.agentCfg.cwd;
        wireCfg.sampleRateHz = m_cfg.agentCfg.sampleRateHz ? m_cfg.agentCfg.sampleRateHz : 1000u;
        wireCfg.stackBytesPerSample = m_cfg.agentCfg.stackBytesPerSample ? m_cfg.agentCfg.stackBytesPerSample : 4096u;
        wireCfg.sourceFlags = kProfSourceTimer | kProfSourceOffCpu |
                              (m_cfg.agentCfg.killOnStop ? kProfFlagKillOnStop : 0u);
        wireCfg.maxDurationMs = m_cfg.agentCfg.maxDurationMs;
        if (wireCfg.pid != 0 && wireCfg.maxDurationMs == 0) wireCfg.maxDurationMs = 5000u;

        uint32_t winPid = 0;
        if (!client.ProfStart(wireCfg, winPid, outErr)) {
            return false;
        }
        // B55: the agent stamps samples with ns since ProfStart; this host time approximates that origin.
        const auto hostProfStart = std::chrono::steady_clock::now();
        bool haveDevClock = false;
        int64_t perfTimeOffsetNs = 0;

        std::string targetExeBase = !m_cfg.agentCfg.program.empty()
            ? std::filesystem::path(m_cfg.agentCfg.program).filename().string()
            : std::string{};

        // 4. Find target Linux PID via /proc/<pid>/cmdline (retry up to 2 s while Wine starts)
        uint32_t linuxPid = 0;
        if (!targetExeBase.empty()) {
            for (int attempt = 0; attempt < 20 && linuxPid == 0; ++attempt) {
                if (adb.FindWineLinuxPid(targetExeBase, linuxPid)) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }

        // 5. Launch root simpleperf on the device in the background
        const std::string remotePerf = "/data/local/tmp/valk_perf_" + std::to_string(GetCurrentProcessId()) + ".data";
        const std::string remotePidFile = "/data/local/tmp/valk_sp_" + std::to_string(GetCurrentProcessId()) + ".pid";
        bool simpleperfStarted = false;
        // B55: right after ProfStart the pid lookup can pick a process that is gone a moment later (simpleperf: "no
        // process with pid N"), so look the pid up again and retry once in that case.
        for (int spAttempt = 0; spAttempt < 2 && m_cfg.enablePmu && linuxPid != 0 && !simpleperfStarted; ++spAttempt) {
            std::string spCmd = "/system/bin/simpleperf record -p " + std::to_string(linuxPid) +
                                " -f " + std::to_string(wireCfg.sampleRateHz) +
                                " --call-graph fp";
            // B54: simpleperf only accepts --trace-offcpu with cpu-clock/task-clock ("--trace-offcpu option only
            // works with one of events cpu-clock task-clock"), so PMU events + off-CPU made it exit at once and the
            // capture silently lost every native sample. With PMU events, off-CPU comes from the agent's timer
            // samples (kept below); without them, record cpu-clock with --trace-offcpu.
            if (!m_cfg.pmuEvents.empty()) {
                spCmd += " --group " + m_cfg.pmuEvents;
            } else if (m_cfg.traceOffCpu) {
                spCmd += " -e cpu-clock --trace-offcpu";
            }
            if (wireCfg.maxDurationMs > 0) {
                const uint32_t sec = (wireCfg.maxDurationMs + 999u) / 1000u;
                spCmd += " --duration " + std::to_string(sec);
            }
            const std::string remoteLog = remotePerf + ".log";
            spCmd += " -o " + remotePerf + " >" + remoteLog + " 2>&1 & echo $! > " + remotePidFile;
            // B55: read the device CLOCK_MONOTONIC (simpleperf's sample clock) in the same shell, so perf times can
            // be mapped onto the agent's ProfStart-relative axis (error ~ half the adb round trip).
            spCmd = "grep -m1 'now at' /proc/timer_list 2>/dev/null; " + spCmd;
            std::string sOut, sErr;
            const auto hostBeforeSp = std::chrono::steady_clock::now();
            simpleperfStarted = adb.Shell(spCmd, sOut, sErr, 8000);
            const auto hostAfterSp = std::chrono::steady_clock::now();
            if (const size_t at = sOut.find("now at "); at != std::string::npos) {
                const unsigned long long devNowNs = std::strtoull(sOut.c_str() + at + 7, nullptr, 10);
                if (devNowNs != 0) {
                    const auto hostMid = hostBeforeSp + (hostAfterSp - hostBeforeSp) / 2;
                    const int64_t agentNowNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
                        hostMid - hostProfStart).count();
                    perfTimeOffsetNs = agentNowNs - static_cast<int64_t>(devNowNs);
                    haveDevClock = true;
                }
            }
            // B54: an option simpleperf rejects ends it at once; check it is still running before relying on it.
            if (simpleperfStarted) {
                std::this_thread::sleep_for(std::chrono::milliseconds(400));
                std::string aOut, aErr;
                adb.Shell("P=$(cat " + remotePidFile + " 2>/dev/null); if [ -n \"$P\" ] && kill -0 $P 2>/dev/null; then "
                          "echo VALK_SP_ALIVE; else tail -3 " + remoteLog + "; fi",
                          aOut, aErr, 8000);
                if (aOut.find("VALK_SP_ALIVE") == std::string::npos) {
                    simpleperfStarted = false;
                    if (spAttempt == 0 && aOut.find("no process with pid") != std::string::npos) {
                        const uint32_t stalePid = linuxPid;
                        linuxPid = 0;
                        if (adb.FindWineLinuxPid(targetExeBase, linuxPid) && linuxPid != 0 && linuxPid != stalePid) {
                            continue;
                        }
                        linuxPid = 0;
                        aOut += " (no other process matched)";
                    }
                    std::fprintf(stderr, "[ValkProf] warning: simpleperf exited at start; using agent timer samples only. %s\n",
                                 aOut.c_str());
                    std::fflush(stderr);
                }
            }
            if (!m_cfg.agentCfg.quiet && simpleperfStarted) {
                std::fprintf(stderr, "[ValkProf] simpleperf attached to Linux pid=%u (Win pid=%u) @ %u Hz\n",
                             linuxPid, winPid, wireCfg.sampleRateHz);
                std::fflush(stderr);
            }
        }

        // 6. Pump ValkAgent events until target exits / duration expires / --stop-file appears
        std::unordered_map<uint64_t, ModuleInfo> modMap;
        ReadMemFn liveReadMem = [&](uint64_t addr, uint32_t size, std::vector<uint8_t>& buf) -> bool {
            return client.IsConnected() && client.ReadMemory(winPid, addr, size, buf);
        };

        auto drainOne = [&](const QueuedEvent& ev, bool& done, bool& targetExited) {
            if (ev.disconnected) { done = true; return; }
            ByteReader r(ev.payload);
            if (ev.type == MsgType::EvtDiagLog) {
                uint8_t lvl = 0; std::string comp, kind, data;
                if (r.ReadU8(lvl) && r.ReadString(comp) && r.ReadString(kind) && r.ReadString(data) &&
                    comp == "agent" && kind == "agent_info") {
                    Json j;
                    if (Json::Parse(data, j) && j.IsObject()) {
                        if (const auto* b = j.Find("build"); b && b->IsString()) out.agentBuild = b->AsString();
                        if (const auto* h = j.Find("host"); h && h->IsString()) out.hostDesc = h->AsString();
                        if (const auto* nm = j.Find("nativeMachine"); nm && nm->IsString()) out.nativeMachine = nm->AsString();
                    }
                }
            } else if (ev.type == MsgType::EvtProfModules) {
                uint32_t pid = 0, cnt = 0;
                if (r.ReadU32(pid) && r.ReadU32(cnt)) {
                    for (uint32_t i = 0; i < cnt; ++i) {
                        ModuleInfo m{};
                        if (!r.ReadModuleInfo(m)) break;
                        symbolizer.RegisterModule(m, liveReadMem);
                        modMap[m.baseAddress] = std::move(m);
                    }
                }
            } else if (ev.type == MsgType::EvtProfSamples) {
                uint32_t cnt = 0;
                if (r.ReadU32(cnt) && cnt <= kMaxProfSamplesPerBatch) {
                    for (uint32_t i = 0; i < cnt; ++i) {
                        ProfSampleWire ws{};
                        if (!r.ReadProfSample(ws)) break;
                        ProfSample ps{};
                        ps.timestampNs = ws.timestampNs;
                        ps.weightNs = ws.weightNs;
                        ps.pid = ws.pid;
                        ps.tid = ws.tid;
                        ps.unixTid = ws.unixTid;
                        ps.source = SampleSource::Timer;
                        ps.codeKind = static_cast<CodeKind>(ws.codeKind);
                        ps.isOffCpu = (ws.flags & kProfSampleOffCpu) != 0;
                        ps.waitReason = std::move(ws.waitReason);
                        ps.regs = ws.regs;
                        ps.stackBaseVa = ws.stackBaseVa;
                        ps.stackBytes = std::move(ws.stackBytes);
                        symbolizer.SymbolizeSample(ps, liveReadMem);
                        ps.stackBytes.clear();
                        ps.stackBytes.shrink_to_fit();
                        // Keep timer samples when simpleperf is disabled, for emulated x64 code (guest RIPs) and (B54)
                        // for off-CPU samples: simpleperf records no off-CPU time when it samples PMU events.
                        if (!simpleperfStarted || ps.codeKind == CodeKind::X64 || ps.isOffCpu) {
                            out.samples.push_back(std::move(ps));
                        }
                    }
                }
            } else if (ev.type == MsgType::EvtProfStatus) {
                ProfStatusWire st{};
                if (r.ReadProfStatus(st)) {
                    if (st.state == ProfStatusState::Exited) { targetExited = true; done = true; }
                    else if (st.state == ProfStatusState::Stopped || st.state == ProfStatusState::Error) { done = true; }
                }
            }
        };

        bool done = false, targetExited = false;
        const auto startWall = std::chrono::steady_clock::now();
        const uint32_t wallCapMs = wireCfg.maxDurationMs > 0 ? (wireCfg.maxDurationMs + 1500u) : 0u;
        while (!done) {
            std::queue<QueuedEvent> localQ;
            {
                std::unique_lock<std::mutex> lk(qMtx);
                qCv.wait_for(lk, std::chrono::milliseconds(50), [&] { return !evQueue.empty(); });
                std::swap(localQ, evQueue);
            }
            while (!localQ.empty()) {
                drainOne(localQ.front(), done, targetExited);
                localQ.pop();
            }
            if (wallCapMs > 0) {
                auto elapsed = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - startWall).count());
                if (elapsed >= wallCapMs) break;
            }
            if (!m_cfg.agentCfg.stopFile.empty()) {
                std::error_code ec;
                if (std::filesystem::exists(m_cfg.agentCfg.stopFile, ec)) break;
            }
        }

        // Stop simpleperf cleanly via SIGINT so it flushes perf.data header + feature sections
        if (simpleperfStarted) {
            std::string kOut, kErr;
            adb.Shell("if [ -f " + remotePidFile + " ]; then kill -INT $(cat " + remotePidFile + ") 2>/dev/null; "
                      "for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 $(cat " + remotePidFile + ") 2>/dev/null || break; sleep 0.2; done; fi",
                      kOut, kErr, 10000);
        }

        // Collect final agent modules & threads before stopping
        std::vector<ProfThreadWire> wireThreads;
        if (client.IsConnected()) {
            client.ProfThreads(winPid, wireThreads);
            std::vector<ModuleInfo> finalMods;
            if (client.ProfModules(winPid, finalMods)) {
                for (auto& m : finalMods) {
                    if (modMap.find(m.baseAddress) == modMap.end()) {
                        symbolizer.RegisterModule(m, liveReadMem);
                        modMap[m.baseAddress] = std::move(m);
                    }
                }
            }
            uint64_t tot = 0, drop = 0;
            client.ProfStop(winPid, (!targetExited && m_cfg.agentCfg.pid == 0 && m_cfg.agentCfg.killOnStop), tot, drop);
        }
        client.Disconnect();

        std::vector<ModuleInfo> agentMods;
        agentMods.reserve(modMap.size());
        for (auto& [base, m] : modMap) agentMods.push_back(std::move(m));

        std::vector<ProfThreadInfo> agentThreads;
        agentThreads.reserve(wireThreads.size());
        for (auto& t : wireThreads) {
            agentThreads.push_back(ProfThreadInfo{t.pid, t.tid, t.unixTid, t.stackBase, t.stackLimit, std::move(t.name)});
        }

        // 7. Pull perf.data + /proc/kallsyms + unique .so files into local cache & merge into ProfileSessionData
        if (simpleperfStarted) {
            const std::filesystem::path tmpDir = adb.CacheRoot() / "tmp";
            std::error_code ec;
            std::filesystem::create_directories(tmpDir, ec);
            const std::string localPerf = (tmpDir / ("perf_" + std::to_string(GetCurrentProcessId()) + ".data")).string();
            const std::string localKs = (tmpDir / "kallsyms.txt").string();

            std::string pullErr;
            const bool pulled = adb.Pull(remotePerf, localPerf, pullErr, 60000);
            if (!pulled) {
                std::fprintf(stderr, "[ValkProf] warning: couldn't pull %s: %s\n", remotePerf.c_str(), pullErr.c_str());
                std::fflush(stderr);
            }
            if (pulled) {
                PerfDataFile perf{};
                std::string parseErr;
                const bool parsed = PerfDataReader::ParseFile(localPerf, perf, parseErr);
                if (!parsed) {
                    std::fprintf(stderr, "[ValkProf] warning: couldn't parse %s: %s\n", localPerf.c_str(), parseErr.c_str());
                    std::fflush(stderr);
                }
                if (parsed) {
                    // Pull /proc/kallsyms once into cache if needed
                    KallsymsTable ks;
                    std::string ksOut, ksErr;
                    // B55: with kptr_restrict >= 1 (2 on the test phone) kallsyms reads back all-zero addresses, so
                    // every kernel frame stayed an unnamed vmlinux hex address. As root, lower it for the read only
                    // (as simpleperf does) and restore the previous value in the same shell.
                    if (adb.Shell("K=/proc/sys/kernel/kptr_restrict; O=$(cat $K 2>/dev/null); "
                                  "[ -n \"$O\" ] && [ \"$O\" != 0 ] && echo 0 > $K 2>/dev/null; "
                                  "cat /proc/kallsyms; [ -n \"$O\" ] && echo $O > $K 2>/dev/null; true",
                                  ksOut, ksErr, 15000)) {
                        ks.ParseText(ksOut);
                    }

                    // Pull & cache unique ELF .so libraries referenced by MMAP2
                    std::unordered_map<std::string, std::unique_ptr<ElfSymbolTable>> elfCache;
                    auto resolveElf = [&](const std::string& path, uint64_t fileOff) -> std::string {
                        auto it = elfCache.find(path);
                        if (it == elfCache.end()) {
                            auto tbl = std::make_unique<ElfSymbolTable>();
                            std::string cachedPath = adb.PullCachedElf(path);
                            if (!cachedPath.empty()) tbl->LoadFromFile(cachedPath);
                            it = elfCache.emplace(path, std::move(tbl)).first;
                        }
                        return it->second ? it->second->ResolveFileOffset(fileOff) : std::string{};
                    };

                    // Resolve PE addresses using already-loaded DIA PDBs + PE exports (no live TCP needed)
                    auto resolvePe = [&](uint32_t pid, uint64_t va, ResolvedFrame& rf) -> bool {
                        ProfSample dummy{};
                        dummy.pid = pid;
                        dummy.regs.rip = va;
                        symbolizer.SymbolizeSample(dummy, nullptr);
                        if (!dummy.frames.empty()) {
                            rf = std::move(dummy.frames[0]);
                            return true;
                        }
                        return false;
                    };

                    PerfImportOptions impOpts{};
                    impOpts.targetName = targetExeBase.empty() ? ("pid_" + std::to_string(winPid)) : targetExeBase;
                    impOpts.hostDesc = out.hostDesc.empty() ? "Android (ARM64 simpleperf + ValkAgent)" : out.hostDesc;
                    impOpts.sampleRateHz = wireCfg.sampleRateHz;
                    impOpts.filterPid = linuxPid;
                    impOpts.agentPid = winPid;
                    impOpts.hasTimeOffset = haveDevClock;
                    impOpts.timeOffsetNs = perfTimeOffsetNs;
                    impOpts.cpuToCluster = cpuToCluster;

                    ImportPerfDataToSession(perf, impOpts, ks.SymbolCount() > 0 ? &ks : nullptr,
                                            resolveElf, resolvePe, agentMods, agentThreads, out);
                    // Reconcile overlapping x64 Timer + simpleperf FEX-JIT samples (1.0x wall time,
                    // guest function/line heat + real hardware PMU + FEX JIT bucket).
                    ReconcileAndroidHybridSamples(out, SelectClassifier(out));
                }
            }
            if (!m_cfg.keepRemoteFiles) {
                std::string rmOut, rmErr;
                adb.Shell("rm -f " + remotePerf + " " + remotePerf + ".log " + remotePidFile, rmOut, rmErr, 5000);
            }
        } else {
            out.modules = std::move(agentMods);
            out.threads = std::move(agentThreads);
            if (out.targetName.empty()) out.targetName = targetExeBase;
        }

        return true;
    }

private:
    AndroidSimpleperfConfig m_cfg;
};

} // namespace wdbg::prof
