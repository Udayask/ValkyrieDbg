#pragma once

// ValkyrieProf live monitor-mode capture importer over Protocol v5 TCP (HANDOFF §8.3, §8.8 Contract #5).
// Works identically against local Windows x64, WSL2 Wine, and remote Android Winlator / WoA ValkAgent.exe.

#include "json.hpp"
#include "profile_model.hpp"
#include "symbolize.hpp"
#include "tcp_client.hpp"
#include "wire_protocol.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <filesystem>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>
#include <windows.h>

namespace wdbg::prof {

struct AgentCaptureConfig {
    std::string host = "127.0.0.1";
    uint16_t port = 47110;
    bool autoStartAgent = false;
    std::string agentPath;

    // Target: either pid > 0 (attach in monitor mode) OR program non-empty (launch in monitor mode)
    uint32_t pid = 0;
    std::string program;
    std::string args;
    std::string cwd;

    uint32_t sampleRateHz = 1000;
    uint32_t maxDurationMs = 0; // 0 = run until target exits (for --program); defaults to 5000 for --pid
    uint32_t stackBytesPerSample = 4096;
    bool killOnStop = true;
    bool quiet = false;
    std::string stopFile; // Optional sentinel file path: if created, stop capture cleanly and write profile
    std::vector<std::string> symbolPaths;
};

class AgentCaptureImporter final : public SampleImporter {
public:
    explicit AgentCaptureImporter(AgentCaptureConfig cfg) : m_cfg(std::move(cfg)) {}

    const char* Name() const override { return "agent-v5-timer"; }

    bool Import(ProfileSessionData& out, std::string& outErr) override {
        out = ProfileSessionData{};
        outErr.clear();

        if (m_cfg.pid == 0 && m_cfg.program.empty()) {
            outErr = "Specify either --program <exe> or --pid <pid>";
            return false;
        }

        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            outErr = "WSAStartup failed";
            return false;
        }
        struct WsaGuard {
            ~WsaGuard() { WSACleanup(); }
        } wsaGuard;

        // Auto-spawn local ValkAgent.exe if requested
        PROCESS_INFORMATION agentPi{};
        bool spawnedAgent = false;
        struct AgentProcGuard {
            PROCESS_INFORMATION& pi;
            bool& spawned;
            ~AgentProcGuard() {
                if (spawned) {
                    TerminateProcess(pi.hProcess, 0);
                    WaitForSingleObject(pi.hProcess, 2000);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
            }
        } agentGuard{agentPi, spawnedAgent};

        uint16_t connectPort = m_cfg.port ? m_cfg.port : 47110;
        if (m_cfg.autoStartAgent) {
            if (m_cfg.port == 0) {
                connectPort = PickFreeLoopbackPort();
                if (connectPort == 0) connectPort = 47199;
            }
            std::string agentExe = ResolveAgentPath();
            if (agentExe.empty() || !std::filesystem::exists(agentExe)) {
                outErr = "Could not locate ValkAgent.exe (pass --agent-path)";
                return false;
            }
            std::string cmd = "\"" + agentExe + "\" --console --quiet --port " + std::to_string(connectPort);
            std::vector<char> mutCmd(cmd.begin(), cmd.end());
            mutCmd.push_back('\0');
            STARTUPINFOA si{};
            si.cb = sizeof(si);
            if (!CreateProcessA(agentExe.c_str(), mutCmd.data(), nullptr, nullptr, FALSE,
                                CREATE_NO_WINDOW, nullptr, nullptr, &si, &agentPi)) {
                outErr = "Failed to launch ValkAgent.exe (err=" + std::to_string(GetLastError()) + ")";
                return false;
            }
            spawnedAgent = true;
        }

        // Prepare host symbolizer (auto-include target executable directory in symbol search paths)
        std::vector<std::string> symPaths = m_cfg.symbolPaths;
        if (!m_cfg.program.empty()) {
            std::error_code ec;
            auto progDir = std::filesystem::path(m_cfg.program).parent_path();
            if (!progDir.empty() && std::filesystem::exists(progDir, ec)) {
                symPaths.push_back(progDir.string());
            }
        }
        ProfileSymbolizer symbolizer;
        if (!symbolizer.Init(symPaths, outErr)) {
            return false;
        }

        // Async event queue (never invoke synchronous RPCs from TcpClient's ReaderLoop thread!)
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

        if (!client.Connect(m_cfg.host, connectPort, 5000)) {
            outErr = "Failed to connect to ValkAgent at " + m_cfg.host + ":" + std::to_string(connectPort);
            return false;
        }

        uint32_t protoVer = 0, existingPid = 0;
        TargetArch arch = TargetArch::Unknown;
        bool paused = false;
        if (!client.Hello(protoVer, arch, existingPid, paused)) {
            outErr = "ValkAgent Hello handshake failed";
            return false;
        }
        if (protoVer != kProtocolVersion) {
            outErr = "ValkAgent speaks protocol v" + std::to_string(protoVer) +
                     " but valk_prof expects v" + std::to_string(kProtocolVersion) +
                     " (deploy ValkAgent.exe and valk_prof.exe from the same build)";
            return false;
        }

        // Start monitor-mode profiling on the agent
        ProfConfigWire wireCfg{};
        wireCfg.pid = m_cfg.pid;
        wireCfg.exePath = m_cfg.program;
        wireCfg.args = m_cfg.args;
        wireCfg.cwd = m_cfg.cwd;
        wireCfg.sampleRateHz = m_cfg.sampleRateHz ? m_cfg.sampleRateHz : 1000u;
        wireCfg.stackBytesPerSample = m_cfg.stackBytesPerSample ? m_cfg.stackBytesPerSample : 4096u;
        wireCfg.sourceFlags = kProfSourceTimer | kProfSourceOffCpu |
                              (m_cfg.killOnStop ? kProfFlagKillOnStop : 0u);
        wireCfg.maxDurationMs = m_cfg.maxDurationMs;
        if (wireCfg.pid != 0 && wireCfg.maxDurationMs == 0) {
            wireCfg.maxDurationMs = 5000u; // Default 5 s capture when attaching to a running PID
        }

        uint32_t targetPid = 0;
        if (!client.ProfStart(wireCfg, targetPid, outErr)) {
            if (outErr.empty()) outErr = "ProfStart RPC failed";
            return false;
        }

        if (!m_cfg.quiet) {
            std::fprintf(stderr, "[valk_prof] profiling pid=%u @ %u Hz (monitor mode, no debugger)...\n",
                         targetPid, wireCfg.sampleRateHz);
            std::fflush(stderr);
        }

        out.sampleRateHz = wireCfg.sampleRateHz;
        if (!m_cfg.program.empty()) {
            out.targetName = std::filesystem::path(m_cfg.program).filename().string();
        } else {
            out.targetName = "pid_" + std::to_string(targetPid);
        }

        std::unordered_map<uint64_t, ModuleInfo> modMap;
        ReadMemFn liveReadMem = [&](uint64_t addr, uint32_t size, std::vector<uint8_t>& buf) -> bool {
            return client.IsConnected() && client.ReadMemory(targetPid, addr, size, buf);
        };

        auto processEvent = [&](const QueuedEvent& ev, bool& done, bool& targetExited) {
            if (ev.disconnected) {
                done = true;
                return;
            }
            ByteReader r(ev.payload);
            switch (ev.type) {
            case MsgType::EvtDiagLog: {
                uint8_t lvl = 0;
                std::string comp, kind, data;
                if (r.ReadU8(lvl) && r.ReadString(comp) && r.ReadString(kind) && r.ReadString(data)) {
                    if (comp == "agent" && kind == "agent_info") {
                        Json j;
                        if (Json::Parse(data, j) && j.IsObject()) {
                            if (const auto* b = j.Find("build"); b && b->IsString()) out.agentBuild = b->AsString();
                            if (const auto* h = j.Find("host"); h && h->IsString()) out.hostDesc = h->AsString();
                            if (const auto* nm = j.Find("nativeMachine"); nm && nm->IsString()) out.nativeMachine = nm->AsString();
                        }
                    }
                }
                break;
            }
            case MsgType::EvtProfModules: {
                uint32_t pid = 0, count = 0;
                if (r.ReadU32(pid) && r.ReadU32(count)) {
                    for (uint32_t i = 0; i < count; ++i) {
                        ModuleInfo m{};
                        if (!r.ReadModuleInfo(m)) break;
                        symbolizer.RegisterModule(m, liveReadMem);
                        modMap[m.baseAddress] = std::move(m);
                    }
                }
                break;
            }
            case MsgType::EvtProfSamples: {
                uint32_t count = 0;
                if (r.ReadU32(count) && count <= kMaxProfSamplesPerBatch) {
                    for (uint32_t i = 0; i < count; ++i) {
                        ProfSampleWire ws{};
                        if (!r.ReadProfSample(ws)) break;
                        ProfSample ps{};
                        ps.timestampNs = ws.timestampNs;
                        ps.weightNs = ws.weightNs;
                        ps.pid = ws.pid;
                        ps.tid = ws.tid;
                        ps.unixTid = ws.unixTid;
                        ps.cpu = ws.cpu;
                        ps.cpuCluster = ws.cpuCluster;
                        ps.source = static_cast<SampleSource>(ws.source);
                        ps.codeKind = static_cast<CodeKind>(ws.codeKind);
                        ps.isOffCpu = (ws.flags & kProfSampleOffCpu) != 0;
                        ps.waitReason = std::move(ws.waitReason);
                        ps.regs = ws.regs;
                        ps.stackBaseVa = ws.stackBaseVa;
                        ps.stackBytes = std::move(ws.stackBytes);
                        ps.counters.reserve(ws.counters.size());
                        for (const auto& c : ws.counters) {
                            ps.counters.push_back(ProfCounterValue{c.counterId, c.value});
                        }

                        // Online unwind & symbolize while remote PE unwind pages are readable & cached
                        symbolizer.SymbolizeSample(ps, liveReadMem);
                        // Free raw stack bytes after unwinding to keep memory footprint lean
                        ps.stackBytes.clear();
                        ps.stackBytes.shrink_to_fit();

                        if (out.samples.empty()) {
                            out.startTimeNs = ps.timestampNs;
                        }
                        if (ps.timestampNs + ps.weightNs > out.endTimeNs) {
                            out.endTimeNs = ps.timestampNs + ps.weightNs;
                        }
                        out.samples.push_back(std::move(ps));
                    }
                }
                break;
            }
            case MsgType::EvtProfStatus: {
                ProfStatusWire st{};
                if (r.ReadProfStatus(st)) {
                    if (st.state == ProfStatusState::Exited) {
                        targetExited = true;
                        done = true;
                    } else if (st.state == ProfStatusState::Stopped) {
                        done = true;
                    } else if (st.state == ProfStatusState::Error) {
                        outErr = st.message.empty() ? "Agent reported profiling error" : st.message;
                        done = true;
                    }
                }
                break;
            }
            default:
                break;
            }
        };

        // Main capture loop
        bool done = false;
        bool targetExited = false;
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
                processEvent(localQ.front(), done, targetExited);
                localQ.pop();
            }
            if (wallCapMs > 0) {
                auto elapsedMs = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - startWall).count());
                if (elapsedMs >= wallCapMs) {
                    break;
                }
            }
            if (!m_cfg.stopFile.empty()) {
                std::error_code ec;
                if (std::filesystem::exists(m_cfg.stopFile, ec)) {
                    break;
                }
            }
        }

        // Fetch final thread metadata and any modules missed before stopping
        std::vector<ProfThreadWire> wireThreads;
        if (client.IsConnected()) {
            client.ProfThreads(targetPid, wireThreads);
            std::vector<ModuleInfo> finalMods;
            if (client.ProfModules(targetPid, finalMods)) {
                for (auto& m : finalMods) {
                    if (modMap.find(m.baseAddress) == modMap.end()) {
                        symbolizer.RegisterModule(m, liveReadMem);
                        modMap[m.baseAddress] = std::move(m);
                    }
                }
            }
            uint64_t tot = 0, drop = 0;
            const bool terminateTarget = (!targetExited && m_cfg.pid == 0 && m_cfg.killOnStop);
            client.ProfStop(targetPid, terminateTarget, tot, drop);
        }

        // Drain any final flushed batches that arrived before ProfStop returned
        {
            std::queue<QueuedEvent> tailQ;
            {
                std::lock_guard<std::mutex> lk(qMtx);
                std::swap(tailQ, evQueue);
            }
            bool ignoredDone = false, ignoredExit = false;
            while (!tailQ.empty()) {
                processEvent(tailQ.front(), ignoredDone, ignoredExit);
                tailQ.pop();
            }
        }

        client.Disconnect();

        // Populate modules and threads in ProfileSessionData
        out.modules.reserve(modMap.size());
        for (auto& [base, mod] : modMap) {
            out.modules.push_back(std::move(mod));
        }
        out.threads.reserve(wireThreads.size());
        for (auto& t : wireThreads) {
            out.threads.push_back(ProfThreadInfo{t.pid, t.tid, t.unixTid, t.stackBase, t.stackLimit, std::move(t.name)});
        }

        // Infer target exe name from modules if we attached by PID
        if (m_cfg.pid != 0 && !out.modules.empty()) {
            for (const auto& m : out.modules) {
                std::string low = m.dllName;
                for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (low.size() >= 4 && low.compare(low.size() - 4, 4, ".exe") == 0) {
                    out.targetName = m.dllName;
                    break;
                }
            }
        }

        if (out.hostDesc.empty()) {
            out.hostDesc = "Windows (x64)";
        }

        if (!outErr.empty() && out.samples.empty()) {
            return false;
        }
        return true;
    }

private:
    std::string ResolveAgentPath() const {
        if (!m_cfg.agentPath.empty()) return m_cfg.agentPath;
        char selfPath[MAX_PATH]{};
        DWORD n = GetModuleFileNameA(nullptr, selfPath, MAX_PATH);
        if (n > 0) {
            auto dir = std::filesystem::path(std::string(selfPath, n)).parent_path();
            auto cand = dir / "ValkAgent.exe";
            if (std::filesystem::exists(cand)) return cand.string();
        }
        return "ValkAgent.exe";
    }

    static uint16_t PickFreeLoopbackPort() {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return 0;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        uint16_t port = 0;
        if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            int len = sizeof(addr);
            if (getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
                port = ntohs(addr.sin_port);
            }
        }
        closesocket(s);
        return port;
    }

    AgentCaptureConfig m_cfg;
};

} // namespace wdbg::prof
