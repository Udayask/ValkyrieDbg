#include "dap_server.hpp"

#include <cstring>
#include <string>
#include <winsock2.h>

int main(int argc, char** argv) {
    std::string logPath;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            logPath = argv[++i];
        }
    }

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return 1;
    }

    int rc = 0;
    {
        wdbg::DapServer server(logPath);
        rc = server.Run();
    }

    WSACleanup();
    return rc;
}
