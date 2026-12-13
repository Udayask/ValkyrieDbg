#include "debug_session.hpp"
#include "tcp_server.hpp"
#include "win32_process_backend.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <winsock2.h>

int main(int argc, char** argv) {
    uint16_t port = 47110;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = static_cast<uint16_t>(std::atoi(argv[++i]));
        } else if (std::strcmp(argv[i], "--help") == 0 || std::strcmp(argv[i], "-h") == 0) {
            std::printf("Usage: dbg_agent.exe [--port <port>]\n");
            return 0;
        }
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::fprintf(stderr, "[agent] WSAStartup failed\n");
        return 1;
    }

    using Traits = wdbg::WinX64AgentTraits;
    static_assert(wdbg::AgentTraits<Traits>);

    wdbg::TcpServerT<Traits>* serverPtr = nullptr;
    wdbg::DebugSessionT<Traits> session([&](wdbg::MsgType type, const std::vector<uint8_t>& payload) {
        if (serverPtr) {
            serverPtr->SendEvent(type, payload);
        }
    });

    wdbg::TcpServerT<Traits> server(port, session);
    serverPtr = &server;

    session.Start();
    bool ok = server.Run();
    session.Stop();

    WSACleanup();
    return ok ? 0 : 1;
}
