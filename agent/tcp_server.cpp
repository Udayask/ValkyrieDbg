#include "tcp_server.hpp"
#include "agent_host_info.hpp"
#include "win32_process_backend.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <tlhelp32.h>
#include <ws2tcpip.h>

namespace wdbg {

template <AgentTraits Traits>
TcpServerT<Traits>::TcpServerT(uint16_t port, Session& session, ProfilerSession* profiler)
    : m_port(port), m_session(session), m_profiler(profiler) {}

template <AgentTraits Traits>
TcpServerT<Traits>::~TcpServerT() {
    Stop();
}

template <AgentTraits Traits>
void TcpServerT<Traits>::Stop() {
    m_stop = true;
    if (m_listenSock != INVALID_SOCKET) {
        closesocket(m_listenSock);
        m_listenSock = INVALID_SOCKET;
    }
    std::lock_guard<std::mutex> lk(m_sendMtx);
    if (m_activeClient != INVALID_SOCKET) {
        closesocket(m_activeClient);
        m_activeClient = INVALID_SOCKET;
    }
}

template <AgentTraits Traits>
bool TcpServerT<Traits>::Run() {
    m_listenSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (m_listenSock == INVALID_SOCKET) {
        const int err = WSAGetLastError();
        std::fprintf(stderr, "[agent] socket() failed: %d\n", err);
        Note(ServerNote{ServerNote::Kind::BindFailed, m_port, err});
        return false;
    }

    int opt = 1;
    setsockopt(m_listenSock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(m_port);

    if (bind(m_listenSock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        const int err = WSAGetLastError();
        std::fprintf(stderr, "[agent] bind(port=%u) failed: %d\n", m_port, err);
        Note(ServerNote{ServerNote::Kind::BindFailed, m_port, err});
        closesocket(m_listenSock);
        m_listenSock = INVALID_SOCKET;
        return false;
    }

    if (listen(m_listenSock, 4) == SOCKET_ERROR) {
        const int err = WSAGetLastError();
        std::fprintf(stderr, "[agent] listen() failed: %d\n", err);
        Note(ServerNote{ServerNote::Kind::BindFailed, m_port, err});
        closesocket(m_listenSock);
        m_listenSock = INVALID_SOCKET;
        return false;
    }

    std::fprintf(stderr, "[agent] listening on 0.0.0.0:%u\n", m_port);
    std::fflush(stderr);
    Note(ServerNote{ServerNote::Kind::Listening, m_port});

    while (!m_stop) {
        sockaddr_in clientAddr{};
        int clientLen = sizeof(clientAddr);
        SOCKET clientSock = accept(m_listenSock, reinterpret_cast<sockaddr*>(&clientAddr), &clientLen);
        if (clientSock == INVALID_SOCKET) {
            if (m_stop) {
                break;
            }
            continue;
        }

        int noDelay = 1;
        setsockopt(clientSock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&noDelay), sizeof(noDelay));

        std::fprintf(stderr, "[agent] client connected\n");
        std::fflush(stderr);
        if (m_observer) {
            char ip[64] = "?";
            inet_ntop(AF_INET, &clientAddr.sin_addr, ip, sizeof(ip));
            ServerNote n{ServerNote::Kind::ClientConnected, m_port};
            n.peer = std::string(ip) + ":" + std::to_string(ntohs(clientAddr.sin_port));
            Note(n);
        }
        HandleClient(clientSock);
        std::fprintf(stderr, "[agent] client disconnected\n");
        std::fflush(stderr);
        Note(ServerNote{ServerNote::Kind::ClientDisconnected, m_port});
    }

    return true;
}

template <AgentTraits Traits>
void TcpServerT<Traits>::SendEvent(MsgType type, const std::vector<uint8_t>& payload) {
    std::lock_guard<std::mutex> lk(m_sendMtx);
    if (m_activeClient != INVALID_SOCKET) {
        SendFrame(m_activeClient, type, kFlagRequestOrEvent, 0, payload);
    }
}

template <AgentTraits Traits>
bool TcpServerT<Traits>::SendFrame(SOCKET sock, MsgType type, uint16_t flags, uint32_t seq, const std::vector<uint8_t>& payload) {
    FrameHeader hdr{};
    hdr.magic = kWireMagic;
    hdr.type = static_cast<uint16_t>(type);
    hdr.flags = flags;
    hdr.seq = seq;
    hdr.payloadSize = static_cast<uint32_t>(payload.size());

    // Coalesce header + payload into a single send() to avoid TCP Delayed ACK (40ms stall on Linux/WSL2)
    std::vector<uint8_t> frame(sizeof(hdr) + payload.size());
    std::memcpy(frame.data(), &hdr, sizeof(hdr));
    if (!payload.empty()) {
        std::memcpy(frame.data() + sizeof(hdr), payload.data(), payload.size());
    }

    const auto* p = reinterpret_cast<const char*>(frame.data());
    size_t sentTotal = 0;
    while (sentTotal < frame.size()) {
        int n = send(sock, p + sentTotal, static_cast<int>(frame.size() - sentTotal), 0);
        if (n <= 0) {
            return false;
        }
        sentTotal += static_cast<size_t>(n);
    }
    return true;
}

template <AgentTraits Traits>
bool TcpServerT<Traits>::RecvExact(SOCKET sock, void* buf, size_t len) {
    auto* p = static_cast<char*>(buf);
    size_t got = 0;
    while (got < len) {
        int n = recv(sock, p + got, static_cast<int>(len - got), 0);
        if (n <= 0) {
            return false;
        }
        got += static_cast<size_t>(n);
    }
    return true;
}

template <AgentTraits Traits>
void TcpServerT<Traits>::HandleClient(SOCKET clientSock) {
    {
        std::lock_guard<std::mutex> lk(m_sendMtx);
        m_activeClient = clientSock;
    }

    while (!m_stop) {
        FrameHeader hdr{};
        if (!RecvExact(clientSock, &hdr, sizeof(hdr))) {
            break;
        }
        if (hdr.magic != kWireMagic || hdr.payloadSize > 16u * 1024u * 1024u) {
            std::fprintf(stderr, "[agent] invalid wire frame\n");
            break;
        }
        std::vector<uint8_t> payload(hdr.payloadSize);
        if (hdr.payloadSize > 0 && !RecvExact(clientSock, payload.data(), payload.size())) {
            break;
        }
        DispatchRequest(clientSock, hdr, payload);
    }

    {
        std::lock_guard<std::mutex> lk(m_sendMtx);
        if (m_activeClient == clientSock) {
            m_activeClient = INVALID_SOCKET;
        }
    }
    closesocket(clientSock);
    m_session.OnClientDisconnected();
    if (m_profiler) {
        m_profiler->OnClientDisconnected();
    }
}

template <AgentTraits Traits>
void TcpServerT<Traits>::DispatchRequest(SOCKET clientSock, const FrameHeader& hdr, const std::vector<uint8_t>& payload) {
    ByteReader r(payload);
    ByteWriter w;
    MsgType type = static_cast<MsgType>(hdr.type);
    if (m_observer) {
        switch (type) {
        case MsgType::Launch:
        case MsgType::Attach:
        case MsgType::Detach:
        case MsgType::Terminate:
        case MsgType::Continue:
        case MsgType::SingleStep:
        case MsgType::StepRange: {
            ServerNote n{ServerNote::Kind::Request, m_port};
            n.request = type;
            ByteReader peek(payload);
            if (type == MsgType::Launch) {
                peek.ReadString(n.detail);
            } else if (type == MsgType::Attach) {
                uint32_t pid = 0;
                if (peek.ReadU32(pid)) n.detail = std::to_string(pid);
            }
            Note(n);
            break;
        }
        default:
            break;
        }
    }

    switch (type) {
    case MsgType::Hello: {
        uint32_t pid = 0;
        bool paused = false;
        TargetArch arch = Traits::Arch::kTargetArch;
        m_session.HandleHello(pid, paused, arch);
        w.WriteU32(kProtocolVersion);
        w.WriteU32(static_cast<uint32_t>(arch));
        w.WriteU32(pid);
        w.WriteU8(paused ? 1 : 0);
        break;
    }

    case MsgType::Launch: {
        std::string exePath, args, cwd, targetDlls;
        uint8_t followChildren = 1;
        std::string err;
        bool ok = r.ReadString(exePath) && r.ReadString(args) && r.ReadString(cwd) &&
                  r.ReadString(targetDlls) && r.ReadU8(followChildren);
        if (ok) {
            ok = m_session.Launch(exePath, args, cwd, targetDlls, followChildren != 0, err);
        } else {
            err = "Malformed Launch payload";
        }
        w.WriteU32(ok ? 0u : 1u);
        w.WriteString(err);
        break;
    }

    case MsgType::Attach: {
        uint32_t pid = 0;
        std::string targetDlls;
        std::string err;
        bool ok = r.ReadU32(pid) && r.ReadString(targetDlls);
        if (ok) {
            ok = m_session.Attach(pid, targetDlls, err);
        } else {
            err = "Malformed Attach payload";
        }
        w.WriteU32(ok ? 0u : 1u);
        w.WriteString(err);
        break;
    }

    case MsgType::Continue: {
        uint32_t tid = 0;
        r.ReadU32(tid);
        bool ok = m_session.Continue(tid);
        w.WriteU32(ok ? 0u : 1u);
        break;
    }

    case MsgType::SingleStep: {
        uint32_t tid = 0;
        uint8_t freeze = 1;
        r.ReadU32(tid);
        r.ReadU8(freeze);
        bool ok = m_session.SingleStep(tid, freeze != 0);
        w.WriteU32(ok ? 0u : 1u);
        break;
    }

    case MsgType::StepRange: {
        uint32_t tid = 0;
        uint64_t rangeStart = 0, rangeEnd = 0, funcStart = 0, funcEnd = 0;
        uint8_t stepOver = 1, freeze = 1;
        bool ok = r.ReadU32(tid) && r.ReadU64(rangeStart) && r.ReadU64(rangeEnd) &&
                  r.ReadU64(funcStart) && r.ReadU64(funcEnd) &&
                  r.ReadU8(stepOver) && r.ReadU8(freeze) &&
                  m_session.StepRange(tid, rangeStart, rangeEnd, funcStart, funcEnd, stepOver != 0, freeze != 0);
        w.WriteU32(ok ? 0u : 1u);
        break;
    }

    case MsgType::Pause: {
        bool ok = m_session.Pause();
        w.WriteU32(ok ? 0u : 1u);
        break;
    }

    case MsgType::Terminate: {
        bool ok = m_session.Terminate();
        w.WriteU32(ok ? 0u : 1u);
        break;
    }

    case MsgType::Detach: {
        bool ok = m_session.Detach();
        w.WriteU32(ok ? 0u : 1u);
        break;
    }

    case MsgType::SetBreakpoint: {
        uint32_t pid = 0;
        uint64_t addr = 0;
        uint8_t isInternal = 0;
        uint32_t bpId = 0;
        bool ok = r.ReadU32(pid) && r.ReadU64(addr) && r.ReadU8(isInternal) &&
                  m_session.SetBreakpoint(pid, addr, isInternal != 0, bpId);
        w.WriteU32(ok ? 0u : 1u);
        w.WriteU32(bpId);
        break;
    }

    case MsgType::RemoveBreakpoint: {
        uint32_t pid = 0;
        uint64_t addr = 0;
        uint8_t isInternal = 0;
        bool ok = r.ReadU32(pid) && r.ReadU64(addr);
        r.ReadU8(isInternal); // optional (defaults to 0 for user BP)
        if (ok) ok = m_session.RemoveBreakpoint(pid, addr, isInternal != 0);
        w.WriteU32(ok ? 0u : 1u);
        break;
    }

    case MsgType::ReadMemory: {
        uint32_t pid = 0;
        uint64_t addr = 0;
        uint32_t size = 0;
        std::vector<uint8_t> data;
        bool ok = r.ReadU32(pid) && r.ReadU64(addr) && r.ReadU32(size);
        if (ok) {
            ok = m_session.ReadMemory(pid, addr, size, data);
            if (!ok && m_profiler) {
                ok = m_profiler->ReadMemory(pid, addr, size, data);
            }
        }
        w.WriteU32(ok ? 0u : 1u);
        w.WriteU32(static_cast<uint32_t>(data.size()));
        if (!data.empty()) {
            w.WriteBytes(data.data(), data.size());
        }
        break;
    }

    case MsgType::WriteMemory: {
        uint32_t pid = 0;
        uint64_t addr = 0;
        uint32_t size = 0;
        bool ok = r.ReadU32(pid) && r.ReadU64(addr) && r.ReadU32(size);
        std::vector<uint8_t> data(size);
        if (ok && size > 0) {
            ok = r.ReadBytes(data.data(), size);
        }
        if (ok) {
            ok = m_session.WriteMemory(pid, addr, data);
        }
        w.WriteU32(ok ? 0u : 1u);
        break;
    }

    case MsgType::GetRegs: {
        uint32_t tid = 0;
        r.ReadU32(tid);
        typename Traits::Arch::Registers regs{};
        bool ok = m_session.GetRegs(tid, regs);
        w.WriteU32(ok ? 0u : 1u);
        w.WriteU32(static_cast<uint32_t>(Traits::Arch::kTargetArch));
        w.WriteBytes(&regs, sizeof(regs));
        break;
    }

    case MsgType::ListThreads: {
        auto threads = m_session.ListThreads();
        w.WriteU32(static_cast<uint32_t>(threads.size()));
        for (const auto& t : threads) {
            w.WriteU32(t.pid);
            w.WriteU32(t.threadId);
            w.WriteU64(t.startAddress);
        }
        break;
    }

    case MsgType::ListModules: {
        auto mods = m_session.ListModules();
        w.WriteU32(static_cast<uint32_t>(mods.size()));
        for (const auto& m : mods) {
            w.WriteModuleInfo(m);
        }
        break;
    }

    case MsgType::ListProcesses: {
        std::vector<ProcessInfo> procs;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    if (pe.th32ProcessID == 0) continue;
                    ProcessInfo pi{};
                    pi.pid = pe.th32ProcessID;
                    pi.parentPid = pe.th32ParentProcessID;
                    int need = WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, nullptr, 0, nullptr, nullptr);
                    if (need > 1) {
                        pi.exeName.resize(static_cast<size_t>(need - 1));
                        WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, pi.exeName.data(), need, nullptr, nullptr);
                    }
                    procs.push_back(std::move(pi));
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
        std::sort(procs.begin(), procs.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
            std::string la = a.exeName, lb = b.exeName;
            for (char& c : la) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            for (char& c : lb) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (la != lb) return la < lb;
            return a.pid < b.pid;
        });
        w.WriteU32(0u); // status OK (unknown RPCs return status 1)
        w.WriteU32(static_cast<uint32_t>(procs.size()));
        for (const auto& p : procs) {
            w.WriteU32(p.pid);
            w.WriteU32(p.parentPid);
            w.WriteString(p.exeName);
        }
        break;
    }

    case MsgType::ProfModules: {
        uint32_t pid = 0;
        std::vector<ModuleInfo> mods;
        bool ok = r.ReadU32(pid) && m_profiler && m_profiler->GetModules(pid, mods);
        w.WriteU32(ok ? 0u : 1u);
        w.WriteU32(static_cast<uint32_t>(mods.size()));
        for (const auto& m : mods) {
            w.WriteModuleInfo(m);
        }
        break;
    }

    case MsgType::ProfThreads: {
        uint32_t pid = 0;
        std::vector<ProfThreadWire> threads;
        bool ok = r.ReadU32(pid) && m_profiler && m_profiler->GetThreads(pid, threads);
        w.WriteU32(ok ? 0u : 1u);
        w.WriteU32(static_cast<uint32_t>(threads.size()));
        for (const auto& t : threads) {
            w.WriteProfThread(t);
        }
        break;
    }

    case MsgType::ProfStart: {
        ProfConfigWire cfg{};
        uint32_t targetPid = 0;
        std::string err;
        bool ok = r.ReadProfConfig(cfg);
        if (!ok) {
            err = "Malformed ProfStart payload";
        } else if (!m_profiler) {
            ok = false;
            err = "Profiler session unavailable";
        } else {
            ok = m_profiler->Start(cfg, targetPid, err);
        }
        w.WriteU32(ok ? 0u : 1u);
        w.WriteU32(targetPid);
        w.WriteString(err);
        break;
    }

    case MsgType::ProfStop: {
        uint32_t pid = 0;
        uint8_t terminateTarget = 0;
        uint64_t totalSamples = 0, droppedSamples = 0;
        bool ok = r.ReadU32(pid);
        r.ReadU8(terminateTarget); // optional (defaults to 0)
        if (ok && m_profiler) {
            ok = m_profiler->Stop(pid, terminateTarget != 0, totalSamples, droppedSamples);
        } else {
            ok = false;
        }
        w.WriteU32(ok ? 0u : 1u);
        w.WriteU64(totalSamples);
        w.WriteU64(droppedSamples);
        break;
    }

    default:
        w.WriteU32(1u);
        break;
    }

    std::lock_guard<std::mutex> lk(m_sendMtx);
    SendFrame(clientSock, type, kFlagResponse, hdr.seq, w.Data());
    if (type == MsgType::Hello) {
        // Same layout as DebugSessionT::EmitDiag. Sent after the Hello response so the adapter has finished
        // the handshake (and its protocol check) when it arrives; older adapters only log it.
        ByteWriter info;
        info.WriteU8(static_cast<uint8_t>(DiagLevel::Info));
        info.WriteString("agent");
        info.WriteString("agent_info");
        info.WriteString(AgentHostInfoJson());
        SendFrame(clientSock, MsgType::EvtDiagLog, kFlagRequestOrEvent, 0, info.Data());
    }
}

// Explicit instantiation for production Win32 x64 traits
template class TcpServerT<WinX64AgentTraits>;

} // namespace wdbg
