#pragma once

#include "debug_session.hpp"
#include "wire_protocol.hpp"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <vector>
#include <winsock2.h>

namespace wdbg {

template <AgentTraits Traits>
class TcpServerT {
public:
    using Session = DebugSessionT<Traits>;

    TcpServerT(uint16_t port, Session& session);
    ~TcpServerT();

    bool Run();
    void Stop();

    void SendEvent(MsgType type, const std::vector<uint8_t>& payload);

private:
    bool SendFrame(SOCKET sock, MsgType type, uint16_t flags, uint32_t seq, const std::vector<uint8_t>& payload);
    bool RecvExact(SOCKET sock, void* buf, size_t len);
    void HandleClient(SOCKET clientSock);
    void DispatchRequest(SOCKET clientSock, const FrameHeader& hdr, const std::vector<uint8_t>& payload);

    uint16_t m_port;
    Session& m_session;
    std::atomic<bool> m_stop{false};

    SOCKET m_listenSock = INVALID_SOCKET;
    std::mutex m_sendMtx;
    SOCKET m_activeClient = INVALID_SOCKET;
};

} // namespace wdbg
