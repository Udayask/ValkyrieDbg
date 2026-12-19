#include "dap_server.hpp"
#include "json.hpp"
#include "tcp_client.hpp"
#include "win32_adapter_traits.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <winsock2.h>

int main(int argc, char** argv) {
    wdbg::DapServerOptions opts{};
    bool listProcesses = false;
    std::string listHost = "127.0.0.1";
    uint16_t listPort = 47110;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            opts.logPath = argv[++i];
        } else if (std::strcmp(argv[i], "--log-dir") == 0 && i + 1 < argc) {
            opts.logDir = argv[++i];
        } else if (std::strcmp(argv[i], "--verbose-log") == 0) {
            opts.verboseLog = true;
        } else if (std::strcmp(argv[i], "--list-processes") == 0) {
            listProcesses = true;
        } else if (std::strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            listHost = argv[++i];
        } else if (std::strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            listPort = static_cast<uint16_t>(std::strtoul(argv[++i], nullptr, 10));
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

    if (listProcesses) {
        int rc = 1;
        {
            wdbg::TcpClient client([](wdbg::MsgType, const std::vector<uint8_t>&) {});
            if (!client.Connect(listHost, listPort, 3000)) {
                std::fprintf(stderr, "Could not connect to dbg_agent at %s:%u\n", listHost.c_str(),
                             static_cast<unsigned>(listPort));
            } else {
                uint32_t protoVer = 0, existingPid = 0;
                wdbg::TargetArch arch = wdbg::TargetArch::Unknown;
                bool paused = false;
                std::vector<wdbg::ProcessInfo> procs;
                if (!client.Hello(protoVer, arch, existingPid, paused)) {
                    std::fprintf(stderr, "Agent Hello handshake failed\n");
                } else if (protoVer != wdbg::kProtocolVersion) {
                    std::fprintf(stderr, "Protocol version mismatch: agent v%u vs adapter v%u\n", protoVer,
                                 wdbg::kProtocolVersion);
                } else if (!client.ListProcesses(procs)) {
                    std::fprintf(stderr, "Agent ListProcesses RPC failed (upgrade dbg_agent.exe)\n");
                } else {
                    wdbg::Json arr = wdbg::Json::MakeArray();
                    for (const auto& p : procs) {
                        wdbg::Json item = wdbg::Json::MakeObject();
                        item["pid"] = p.pid;
                        item["ppid"] = p.parentPid;
                        item["name"] = p.exeName;
                        arr.PushBack(std::move(item));
                    }
                    std::string out = arr.Dump();
                    std::fwrite(out.data(), 1, out.size(), stdout);
                    std::fputc('\n', stdout);
                    std::fflush(stdout);
                    rc = 0;
                }
                client.Disconnect();
            }
        }
        WSACleanup();
        return rc;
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
