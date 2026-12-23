#pragma once

#include "agent_status_model.hpp"
#include "debug_session.hpp"
#include "profiler_session.hpp"
#include "wire_protocol.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <vector>
#include <winsock2.h>

namespace wdbg {

template <AgentTraits Traits>
class TcpServerT {
public:
    using Session = DebugSessionT<Traits>;
    using ProfilerSession = ProfilerSessionT<Traits>;

    TcpServerT(uint16_t port, Session& session, ProfilerSession* profiler = nullptr);
    ~TcpServerT();

    bool Run();
    void Stop();

    void SendEvent(MsgType type, const std::vector<uint8_t>& payload);

    // Optional: listener/client/request notes for the agent window. Called on the server thread; must not block.
    // Set before Run().
    void SetObserver(std::function<void(const ServerNote&)> fn) { m_observer = std::move(fn); }

private:
    bool SendFrame(SOCKET sock, MsgType type, uint16_t flags, uint32_t seq, const std::vector<uint8_t>& payload);
    bool RecvExact(SOCKET sock, void* buf, size_t len);
    void HandleClient(SOCKET clientSock);
    void DispatchRequest(SOCKET clientSock, const FrameHeader& hdr, const std::vector<uint8_t>& payload);
    void Note(const ServerNote& n) {
        if (m_observer) m_observer(n);
    }

    uint16_t m_port;
    Session& m_session;
    ProfilerSession* m_profiler = nullptr;
    std::atomic<bool> m_stop{false};

    SOCKET m_listenSock = INVALID_SOCKET;
    std::mutex m_sendMtx;
    SOCKET m_activeClient = INVALID_SOCKET;
    std::function<void(const ServerNote&)> m_observer;
};

} // namespace wdbg
