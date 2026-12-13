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
    bool grandchild = false;
    bool dualChildren = false;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--child") == 0 && i + 1 < argc) {
            childExe = argv[++i];
        } else if (std::strcmp(argv[i], "--wait") == 0) {
            waitForChild = true;
        } else if (std::strcmp(argv[i], "--grandchild") == 0) {
            grandchild = true;
        } else if (std::strcmp(argv[i], "--dual") == 0) {
            dualChildren = true;
        } else {
            if (!childArgs.empty()) childArgs += " ";
            childArgs += argv[i];
        }
    }

    if (grandchild) {
        // 3-level process tree: test_launcher.exe -> test_launcher.exe -> test_host.exe
        std::string nestedArgs = "--child \"" + childExe + "\"";
        if (!childArgs.empty()) nestedArgs += " " + childArgs;
        childExe = selfPath;
        childArgs = nestedArgs;
    }

    auto spawnOne = [&](const std::string& exe, const std::string& args) -> PROCESS_INFORMATION {
        std::string cmdLine = "\"" + exe + "\"";
        if (!args.empty()) cmdLine += " " + args;
        std::printf("[launcher] pid=%lu spawning child: %s\n",
                    static_cast<unsigned long>(GetCurrentProcessId()), cmdLine.c_str());
        std::fflush(stdout);

        STARTUPINFOA si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::vector<char> mutableCmd(cmdLine.begin(), cmdLine.end());
        mutableCmd.push_back('\0');
        if (!CreateProcessA(exe.c_str(), mutableCmd.data(), nullptr, nullptr, FALSE,
                            0, nullptr, selfDir.string().c_str(), &si, &pi)) {
            std::fprintf(stderr, "[launcher] CreateProcessA failed: %lu\n",
                         static_cast<unsigned long>(GetLastError()));
        }
        return pi;
    };

    std::vector<PROCESS_INFORMATION> spawned;
    spawned.push_back(spawnOne(childExe, childArgs));
    if (dualChildren) {
        spawned.push_back(spawnOne(childExe, childArgs));
    }

    for (auto& pi : spawned) {
        if (!pi.hProcess) return 1;
        std::printf("[launcher] spawned child pid=%lu\n", static_cast<unsigned long>(pi.dwProcessId));
        std::fflush(stdout);
    }

    if (waitForChild) {
        for (auto& pi : spawned) {
            WaitForSingleObject(pi.hProcess, INFINITE);
        }
    }

    for (auto& pi : spawned) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    std::printf("[launcher] exiting now (child stays alive)\n");
    return 0;
}
