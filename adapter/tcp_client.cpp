#include "tcp_client.hpp"

#include <chrono>
#include <thread>
#include <ws2tcpip.h>
#include <mstcpip.h>

namespace wdbg {

TcpClient::TcpClient(ClientEventCallback onEvent) : m_onEvent(std::move(onEvent)) {}

TcpClient::~TcpClient() {
    Disconnect();
}

bool TcpClient::Connect(const std::string& host, uint16_t port, int timeoutMs) {
    Disconnect();

    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (true) {
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;

        std::string portStr = std::to_string(port);
        addrinfo* res = nullptr;
        if (getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) == 0 && res) {
            SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
            if (s != INVALID_SOCKET) {
                if (connect(s, res->ai_addr, static_cast<int>(res->ai_addrlen)) == 0) {
                    freeaddrinfo(res);
                    int noDelay = 1;
                    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&noDelay), sizeof(noDelay));
                    // B47: detect a half-open connection (peer lost power, no RST) in ~15 s: first probe after
                    // 5 s idle, then every 1 s (Windows sends 10 probes). Best effort; failures are ignored.
                    BOOL keepAlive = TRUE;
                    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&keepAlive), sizeof(keepAlive));
                    tcp_keepalive ka{};
                    ka.onoff = 1;
                    ka.keepalivetime = 5000;
                    ka.keepaliveinterval = 1000;
                    DWORD kaBytes = 0;
                    WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), nullptr, 0, &kaBytes, nullptr, nullptr);
                    m_closingByUs = false;
                    m_sock = s;
                    m_connected = true;
                    m_readerThread = std::thread(&TcpClient::ReaderLoop, this);
                    return true;
                }
                closesocket(s);
            }
            freeaddrinfo(res);
        }

        if (std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

void TcpClient::Disconnect() {
    m_closingByUs = true;
    m_connected = false;
    if (m_sock != INVALID_SOCKET) {
        shutdown(m_sock, SD_BOTH);
        closesocket(m_sock);
        m_sock = INVALID_SOCKET;
    }
    if (m_readerThread.joinable()) {
        if (std::this_thread::get_id() != m_readerThread.get_id()) {
            m_readerThread.join();
        } else {
            m_readerThread.detach();
        }
    }
    std::lock_guard<std::mutex> lk(m_pendingMtx);
    for (auto& [seq, call] : m_pending) {
        std::lock_guard<std::mutex> clk(call->mtx);
        call->failed = true;
        call->done = true;
        call->cv.notify_one();
    }
    m_pending.clear();
}

bool TcpClient::SendAll(const void* data, size_t len) {
    const auto* p = static_cast<const char*>(data);
    size_t sent = 0;
    while (sent < len) {
        int n = send(m_sock, p + sent, static_cast<int>(len - sent), 0);
        if (n <= 0) {
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool TcpClient::RecvExact(void* buf, size_t len) {
    auto* p = static_cast<char*>(buf);
    size_t got = 0;
    while (got < len) {
        int n = recv(m_sock, p + got, static_cast<int>(len - got), 0);
        if (n <= 0) {
            return false;
        }
        got += static_cast<size_t>(n);
    }
    return true;
}

void TcpClient::ReaderLoop() {
    while (m_connected) {
        FrameHeader hdr{};
        if (!RecvExact(&hdr, sizeof(hdr))) {
            break;
        }
        if (hdr.magic != kWireMagic || hdr.payloadSize > 16u * 1024u * 1024u) {
            break;
        }
        std::vector<uint8_t> payload(hdr.payloadSize);
        if (hdr.payloadSize > 0 && !RecvExact(payload.data(), payload.size())) {
            break;
        }

        if (hdr.flags == kFlagResponse) {
            PendingCall* call = nullptr;
            {
                std::lock_guard<std::mutex> lk(m_pendingMtx);
                auto it = m_pending.find(hdr.seq);
                if (it != m_pending.end()) {
                    call = it->second;
                    m_pending.erase(it);
                }
            }
            if (call) {
                std::lock_guard<std::mutex> clk(call->mtx);
                call->response = std::move(payload);
                call->done = true;
                call->cv.notify_one();
            }
        } else {
            if (m_onEvent) {
                m_onEvent(static_cast<MsgType>(hdr.type), payload);
            }
        }
    }

    m_connected = false;
    {
        std::lock_guard<std::mutex> lk(m_pendingMtx);
        for (auto& [seq, call] : m_pending) {
            std::lock_guard<std::mutex> clk(call->mtx);
            call->failed = true;
            call->done = true;
            call->cv.notify_one();
        }
        m_pending.clear();
    }
    // B47: tell the DAP server, unless we closed the socket ourselves.
    if (!m_closingByUs && m_onConnectionLost) {
        m_onConnectionLost();
    }
}

bool TcpClient::SendRpc(MsgType type, const std::vector<uint8_t>& reqPayload, std::vector<uint8_t>& outRespPayload,
                        int timeoutMs) {
    auto t0 = std::chrono::steady_clock::now();
    auto trace = [&](bool ok, uint32_t respBytes) {
        if (m_onRpcTrace) {
            double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            m_onRpcTrace(type, ok, ms, static_cast<uint32_t>(reqPayload.size()), respBytes);
        }
    };

    if (!m_connected) {
        trace(false, 0);
        return false;
    }

    uint32_t seq = m_nextSeq.fetch_add(1);
    PendingCall call;
    {
        std::lock_guard<std::mutex> lk(m_pendingMtx);
        m_pending[seq] = &call;
    }

    FrameHeader hdr{};
    hdr.magic = kWireMagic;
    hdr.type = static_cast<uint16_t>(type);
    hdr.flags = kFlagRequestOrEvent;
    hdr.seq = seq;
    hdr.payloadSize = static_cast<uint32_t>(reqPayload.size());

    // Coalesce header + payload into a single send() to prevent TCP Delayed ACK stalls
    std::vector<uint8_t> frame(sizeof(hdr) + reqPayload.size());
    std::memcpy(frame.data(), &hdr, sizeof(hdr));
    if (!reqPayload.empty()) {
        std::memcpy(frame.data() + sizeof(hdr), reqPayload.data(), reqPayload.size());
    }

    bool sentOk = false;
    {
        std::lock_guard<std::mutex> lk(m_sendMtx);
        sentOk = SendAll(frame.data(), frame.size());
    }

    if (!sentOk) {
        std::lock_guard<std::mutex> lk(m_pendingMtx);
        m_pending.erase(seq);
        trace(false, 0);
        return false;
    }

    std::unique_lock<std::mutex> clk(call.mtx);
    if (timeoutMs < 0) {
        call.cv.wait(clk, [&] { return call.done; });
    } else if (!call.cv.wait_for(clk, std::chrono::milliseconds(timeoutMs), [&] { return call.done; })) {
        // B49: give up. If the entry is still pending, removing it (under m_pendingMtx, which the reader holds while
        // it claims a call) guarantees nobody touches `call` after we return; the late reply is then dropped.
        clk.unlock();
        bool claimedByReader = false;
        {
            std::lock_guard<std::mutex> lk(m_pendingMtx);
            claimedByReader = (m_pending.erase(seq) == 0);
        }
        clk.lock();
        if (!claimedByReader) {
            trace(false, 0);
            return false;
        }
        // The reply arrived at the same moment: the reader is completing it right now.
        call.cv.wait(clk, [&] { return call.done; });
    }
    if (call.failed) {
        trace(false, 0);
        return false;
    }
    outRespPayload = std::move(call.response);
    trace(true, static_cast<uint32_t>(outRespPayload.size()));
    return true;
}

bool TcpClient::Hello(uint32_t& outProtoVer, TargetArch& outArch, uint32_t& outPid, bool& outPaused) {
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::Hello, {}, resp)) return false;
    ByteReader r(resp);
    uint32_t archRaw = 0;
    uint8_t paused = 0;
    if (!r.ReadU32(outProtoVer) || !r.ReadU32(archRaw) || !r.ReadU32(outPid) || !r.ReadU8(paused)) return false;
    outArch = static_cast<TargetArch>(archRaw);
    outPaused = (paused != 0);
    return true;
}

bool TcpClient::Launch(const std::string& exePath, const std::string& args, const std::string& cwd,
                       const std::string& targetDllsCsv, bool followChildren, std::string& outErr) {
    ByteWriter w;
    w.WriteString(exePath);
    w.WriteString(args);
    w.WriteString(cwd);
    w.WriteString(targetDllsCsv);
    w.WriteU8(followChildren ? 1 : 0);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::Launch, w.Data(), resp)) {
        outErr = "TCP RPC failed";
        return false;
    }
    ByteReader r(resp);
    uint32_t status = 1;
    r.ReadU32(status);
    r.ReadString(outErr);
    return status == 0;
}

bool TcpClient::Attach(uint32_t pid, const std::string& targetDllsCsv, std::string& outErr) {
    ByteWriter w;
    w.WriteU32(pid);
    w.WriteString(targetDllsCsv);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::Attach, w.Data(), resp)) {
        outErr = "TCP RPC failed";
        return false;
    }
    ByteReader r(resp);
    uint32_t status = 1;
    r.ReadU32(status);
    r.ReadString(outErr);
    return status == 0;
}

bool TcpClient::Continue(uint32_t threadId) {
    ByteWriter w;
    w.WriteU32(threadId);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::Continue, w.Data(), resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    return r.ReadU32(status) && status == 0;
}

bool TcpClient::SingleStep(uint32_t threadId, bool freezeOthers) {
    ByteWriter w;
    w.WriteU32(threadId);
    w.WriteU8(freezeOthers ? 1 : 0);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::SingleStep, w.Data(), resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    return r.ReadU32(status) && status == 0;
}

bool TcpClient::StepRange(uint32_t threadId, uint64_t rangeStart, uint64_t rangeEnd,
                          uint64_t funcStart, uint64_t funcEnd, bool stepOver, bool freezeOthers) {
    ByteWriter w;
    w.WriteU32(threadId);
    w.WriteU64(rangeStart);
    w.WriteU64(rangeEnd);
    w.WriteU64(funcStart);
    w.WriteU64(funcEnd);
    w.WriteU8(stepOver ? 1 : 0);
    w.WriteU8(freezeOthers ? 1 : 0);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::StepRange, w.Data(), resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    return r.ReadU32(status) && status == 0;
}

bool TcpClient::Pause() {
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::Pause, {}, resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    return r.ReadU32(status) && status == 0;
}

bool TcpClient::Terminate() {
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::Terminate, {}, resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    return r.ReadU32(status) && status == 0;
}

bool TcpClient::Detach() {
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::Detach, {}, resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    return r.ReadU32(status) && status == 0;
}

bool TcpClient::SetBreakpoint(uint32_t pid, uint64_t address, bool isInternal, uint32_t& outBpId) {
    ByteWriter w;
    w.WriteU32(pid);
    w.WriteU64(address);
    w.WriteU8(isInternal ? 1 : 0);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::SetBreakpoint, w.Data(), resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    return r.ReadU32(status) && r.ReadU32(outBpId) && status == 0;
}

bool TcpClient::RemoveBreakpoint(uint32_t pid, uint64_t address, bool isInternal) {
    ByteWriter w;
    w.WriteU32(pid);
    w.WriteU64(address);
    w.WriteU8(isInternal ? 1 : 0);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::RemoveBreakpoint, w.Data(), resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    return r.ReadU32(status) && status == 0;
}

bool TcpClient::ReadMemory(uint32_t pid, uint64_t address, uint32_t size, std::vector<uint8_t>& outData) {
    ByteWriter w;
    w.WriteU32(pid);
    w.WriteU64(address);
    w.WriteU32(size);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::ReadMemory, w.Data(), resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    uint32_t len = 0;
    if (!r.ReadU32(status) || status != 0 || !r.ReadU32(len)) return false;
    outData.resize(len);
    return len == 0 || r.ReadBytes(outData.data(), len);
}

bool TcpClient::WriteMemory(uint32_t pid, uint64_t address, const std::vector<uint8_t>& data) {
    ByteWriter w;
    w.WriteU32(pid);
    w.WriteU64(address);
    w.WriteU32(static_cast<uint32_t>(data.size()));
    w.WriteBytes(data.data(), data.size());
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::WriteMemory, w.Data(), resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    return r.ReadU32(status) && status == 0;
}

bool TcpClient::GetRegs(uint32_t threadId, X64Regs& outRegs, int timeoutMs) {
    ByteWriter w;
    w.WriteU32(threadId);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::GetRegs, w.Data(), resp, timeoutMs)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    uint32_t archRaw = 0;
    return r.ReadU32(status) && status == 0 && r.ReadU32(archRaw) && r.ReadBytes(&outRegs, sizeof(outRegs));
}

bool TcpClient::ListThreads(std::vector<ThreadInfo>& outThreads, int timeoutMs) {
    outThreads.clear();
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::ListThreads, {}, resp, timeoutMs)) return false;
    ByteReader r(resp);
    uint32_t count = 0;
    if (!r.ReadU32(count)) return false;
    outThreads.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        ThreadInfo ti{};
        if (!r.ReadU32(ti.pid) || !r.ReadU32(ti.threadId) || !r.ReadU64(ti.startAddress)) return false;
        outThreads.push_back(ti);
    }
    return true;
}

bool TcpClient::ListModules(std::vector<ModuleInfo>& outModules) {
    outModules.clear();
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::ListModules, {}, resp)) return false;
    ByteReader r(resp);
    uint32_t count = 0;
    if (!r.ReadU32(count)) return false;
    outModules.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        ModuleInfo m{};
        if (!r.ReadModuleInfo(m)) return false;
        outModules.push_back(std::move(m));
    }
    return true;
}

bool TcpClient::ListProcesses(std::vector<ProcessInfo>& outProcs) {
    outProcs.clear();
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::ListProcesses, {}, resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    uint32_t count = 0;
    if (!r.ReadU32(status) || status != 0 || !r.ReadU32(count)) return false;
    outProcs.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        ProcessInfo pi{};
        if (!r.ReadU32(pi.pid) || !r.ReadU32(pi.parentPid) || !r.ReadString(pi.exeName)) return false;
        outProcs.push_back(std::move(pi));
    }
    return true;
}

bool TcpClient::ProfModules(uint32_t pid, std::vector<ModuleInfo>& outModules) {
    outModules.clear();
    ByteWriter w;
    w.WriteU32(pid);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::ProfModules, w.Data(), resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    uint32_t count = 0;
    if (!r.ReadU32(status) || status != 0 || !r.ReadU32(count)) return false;
    outModules.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        ModuleInfo m{};
        if (!r.ReadModuleInfo(m)) return false;
        outModules.push_back(std::move(m));
    }
    return true;
}

bool TcpClient::ProfThreads(uint32_t pid, std::vector<ProfThreadWire>& outThreads) {
    outThreads.clear();
    ByteWriter w;
    w.WriteU32(pid);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::ProfThreads, w.Data(), resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    uint32_t count = 0;
    if (!r.ReadU32(status) || status != 0 || !r.ReadU32(count)) return false;
    outThreads.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        ProfThreadWire ti{};
        if (!r.ReadProfThread(ti)) return false;
        outThreads.push_back(std::move(ti));
    }
    return true;
}

bool TcpClient::ProfStart(const ProfConfigWire& cfg, uint32_t& outPid, std::string& outErr) {
    outPid = 0;
    outErr.clear();
    ByteWriter w;
    w.WriteProfConfig(cfg);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::ProfStart, w.Data(), resp)) {
        outErr = "TCP RPC failed";
        return false;
    }
    ByteReader r(resp);
    uint32_t status = 1;
    if (!r.ReadU32(status) || !r.ReadU32(outPid)) {
        outErr = "Malformed ProfStart response";
        return false;
    }
    r.ReadString(outErr);
    return status == 0;
}

bool TcpClient::ProfStop(uint32_t pid, bool terminateTarget, uint64_t& outTotalSamples, uint64_t& outDroppedSamples) {
    outTotalSamples = 0;
    outDroppedSamples = 0;
    ByteWriter w;
    w.WriteU32(pid);
    w.WriteU8(terminateTarget ? 1 : 0);
    std::vector<uint8_t> resp;
    if (!SendRpc(MsgType::ProfStop, w.Data(), resp)) return false;
    ByteReader r(resp);
    uint32_t status = 1;
    return r.ReadU32(status) && r.ReadU64(outTotalSamples) && r.ReadU64(outDroppedSamples) && status == 0;
}

} // namespace wdbg
