#include "agent_gui.hpp"
#include "agent_status_model.hpp"
#include "debug_session.hpp"
#include "profiler_session.hpp"
#include "tcp_server.hpp"
#include "win32_process_backend.hpp"

#include <cstdio>
#include <winsock2.h>
#include <windows.h>

// ValkAgent.exe is a Windows-subsystem program: started without --console (double-click, Winlator file manager)
// it opens the agent window (agent_gui.cpp); with --console it is the classic console agent used by scripts,
// tests and the adapter's auto-start.

namespace {

bool HasStdHandle(DWORD which) {
    HANDLE h = GetStdHandle(which);
    return h != nullptr && h != INVALID_HANDLE_VALUE && GetFileType(h) != FILE_TYPE_UNKNOWN;
}

// A parent that passed std handles (pipes, files, NUL, Wine's unix stdio) keeps them. Typed into an interactive
// cmd there are none, so attach to that console to show --help and the log. --quiet (adapter auto-start) skips
// this: the adapter's own console must not fill with agent output.
bool BindConsoleStreams(bool quiet) {
    if (HasStdHandle(STD_ERROR_HANDLE)) return true;
    if (quiet || !AttachConsole(ATTACH_PARENT_PROCESS)) return false;
    FILE* f = nullptr;
    freopen_s(&f, "CONOUT$", "w", stdout);
    freopen_s(&f, "CONOUT$", "w", stderr);
    return true;
}

int RunConsole(uint16_t port) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::fprintf(stderr, "[agent] WSAStartup failed\n");
        return 1;
    }

    using Traits = wdbg::WinX64AgentTraits;
    static_assert(wdbg::AgentTraits<Traits>);

    wdbg::TcpServerT<Traits>* serverPtr = nullptr;
    auto sendEv = [&](wdbg::MsgType type, const std::vector<uint8_t>& payload) {
        if (serverPtr) {
            serverPtr->SendEvent(type, payload);
        }
    };
    wdbg::DebugSessionT<Traits> session(sendEv);
    wdbg::ProfilerSessionT<Traits> profiler(sendEv);

    wdbg::TcpServerT<Traits> server(port, session, &profiler);
    serverPtr = &server;

    session.Start();
    bool ok = server.Run();
    profiler.OnClientDisconnected();
    session.Stop();

    WSACleanup();
    return ok ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    const wdbg::AgentArgs args = wdbg::ParseAgentArgs(argc, argv);

    if (args.help) {
        const bool haveOut = HasStdHandle(STD_OUTPUT_HANDLE) || BindConsoleStreams(false);
        if (haveOut) {
            std::fputs(wdbg::AgentUsageText(), stdout);
            std::fflush(stdout);
        } else {
            MessageBoxA(nullptr, wdbg::AgentUsageText(), "ValkAgent.exe", MB_OK | MB_ICONINFORMATION);
        }
        return 0;
    }

    if (args.console) {
        BindConsoleStreams(args.quiet);
        wdbg::HideDebuggeeConsoleWithoutOwn() = true;
        if (args.badPort) {
            std::fprintf(stderr, "[agent] invalid --port value\n%s", wdbg::AgentUsageText());
            return 2;
        }
        return RunConsole(args.port);
    }

    if (args.badPort) {
        MessageBoxA(nullptr, "Invalid --port value (1..65535).", "ValkAgent.exe", MB_OK | MB_ICONWARNING);
        return 2;
    }
    return wdbg::RunAgentGui(args);
}
