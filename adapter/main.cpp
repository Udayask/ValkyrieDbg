#include "dap_server.hpp"
#include "win32_adapter_traits.hpp"

#include <cstdlib>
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
        } else if ((std::strcmp(argv[i], "--step-timeout") == 0 || _stricmp(argv[i], "/steptimeout") == 0) &&
                   i + 1 < argc) {
            // B33: wall-clock budget for one F10/F11 on a single source line, in seconds (0 = no limit).
            // msvsmon-style spellings are accepted too: /steptimeout 30, /steptimeout:30
            opts.stepTimeoutSec = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (_strnicmp(argv[i], "/steptimeout:", 13) == 0) {
            opts.stepTimeoutSec = static_cast<uint32_t>(std::strtoul(argv[i] + 13, nullptr, 10));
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
