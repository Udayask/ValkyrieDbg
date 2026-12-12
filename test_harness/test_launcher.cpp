#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>
#include <windows.h>

// Simulates a game launcher (Steam / Epic / custom stub) that spawns the real game EXE
// and immediately exits while the child EXE continues running and loads d3d12.dll.
int main(int argc, char** argv) {
    char selfPath[MAX_PATH]{};
    GetModuleFileNameA(nullptr, selfPath, MAX_PATH);
    std::filesystem::path selfDir = std::filesystem::path(selfPath).parent_path();

    std::string childExe = (selfDir / "test_host.exe").string();
    std::string childArgs;
    bool waitForChild = false;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--child") == 0 && i + 1 < argc) {
            childExe = argv[++i];
        } else if (std::strcmp(argv[i], "--wait") == 0) {
            waitForChild = true;
        } else {
            if (!childArgs.empty()) childArgs += " ";
            childArgs += argv[i];
        }
    }

    std::string cmdLine = "\"" + childExe + "\"";
    if (!childArgs.empty()) {
        cmdLine += " " + childArgs;
    }

    std::printf("[launcher] pid=%lu spawning child: %s\n",
                static_cast<unsigned long>(GetCurrentProcessId()), cmdLine.c_str());
    std::fflush(stdout);

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    std::vector<char> mutableCmd(cmdLine.begin(), cmdLine.end());
    mutableCmd.push_back('\0');

    if (!CreateProcessA(childExe.c_str(), mutableCmd.data(), nullptr, nullptr, FALSE,
                        0, nullptr, selfDir.string().c_str(), &si, &pi)) {
        std::fprintf(stderr, "[launcher] CreateProcessA failed: %lu\n",
                     static_cast<unsigned long>(GetLastError()));
        return 1;
    }

    std::printf("[launcher] spawned child pid=%lu\n", static_cast<unsigned long>(pi.dwProcessId));
    std::fflush(stdout);

    if (waitForChild) {
        WaitForSingleObject(pi.hProcess, INFINITE);
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    std::printf("[launcher] exiting now (child stays alive)\n");
    return 0;
}
