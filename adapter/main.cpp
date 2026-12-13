#include "dap_server.hpp"
#include "win32_adapter_traits.hpp"

#include <cstring>
#include <string>
#include <winsock2.h>

int main(int argc, char** argv) {
    wdbg::DapServerOptions opts{};
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            opts.logPath = argv[++i];
        } else if (std::strcmp(argv[i], "--log-dir") == 0 && i + 1 < argc) {
            opts.logDir = argv[++i];
        } else if (std::strcmp(argv[i], "--verbose-log") == 0) {
            opts.verboseLog = true;
        }
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return 1;
    }

    using Traits = wdbg::WinX64AdapterTraits;
    static_assert(wdbg::AdapterTraits<Traits>);

    int rc = 0;
    {
        wdbg::DapServerT<Traits> server(opts);
        rc = server.Run();
    }

    WSACleanup();
    return rc;
}
