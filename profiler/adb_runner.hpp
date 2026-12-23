#pragma once

// Win32 ADB runner & local ELF symbol cache for Android simpleperf profiling (HANDOFF §8.3, §8.4).
// Always drains stdout/stderr pipes concurrently so large outputs (/proc/kallsyms) never deadlock.

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>
#include <windows.h>

namespace wdbg::prof {

class AdbRunner {
public:
    explicit AdbRunner(std::string serial = "") : m_serial(std::move(serial)) {}

    const std::string& Serial() const { return m_serial; }

    // Runs `adb [-s serial] <args>` synchronously and captures stdout/stderr without pipe deadlocks.
    bool Run(const std::string& args, std::string& outStdout, std::string& outStderr,
             int& outExitCode, uint32_t timeoutMs = 30000) const {
        outStdout.clear();
        outStderr.clear();
        outExitCode = -1;

        std::string cmd = "adb";
        if (!m_serial.empty()) {
            cmd += " -s \"" + m_serial + "\"";
        }
        cmd += " " + args;

        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;

        HANDLE outRd = nullptr, outWr = nullptr;
        HANDLE errRd = nullptr, errWr = nullptr;
        if (!CreatePipe(&outRd, &outWr, &sa, 0) || !CreatePipe(&errRd, &errWr, &sa, 0)) {
            if (outRd) CloseHandle(outRd);
            if (outWr) CloseHandle(outWr);
            if (errRd) CloseHandle(errRd);
            if (errWr) CloseHandle(errWr);
            outStderr = "CreatePipe failed";
            return false;
        }
        SetHandleInformation(outRd, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(errRd, HANDLE_FLAG_INHERIT, 0);

        STARTUPINFOA si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput = outWr;
        si.hStdError = errWr;

        PROCESS_INFORMATION pi{};
        std::vector<char> mutCmd(cmd.begin(), cmd.end());
        mutCmd.push_back('\0');
        BOOL ok = CreateProcessA(nullptr, mutCmd.data(), nullptr, nullptr, TRUE,
                                 CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        CloseHandle(outWr);
        CloseHandle(errWr);
        if (!ok) {
            CloseHandle(outRd);
            CloseHandle(errRd);
            outStderr = "Failed to launch adb (err=" + std::to_string(GetLastError()) + ")";
            return false;
        }

        auto drain = [](HANDLE h, std::string& dst) {
            char buf[4096];
            DWORD got = 0;
            while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
                dst.append(buf, got);
            }
        };
        std::thread tOut(drain, outRd, std::ref(outStdout));
        std::thread tErr(drain, errRd, std::ref(outStderr));

        DWORD waitRc = WaitForSingleObject(pi.hProcess, timeoutMs ? timeoutMs : INFINITE);
        if (waitRc == WAIT_TIMEOUT) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 2000);
        }
        DWORD code = 1;
        GetExitCodeProcess(pi.hProcess, &code);
        outExitCode = static_cast<int>(code);

        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        tOut.join();
        tErr.join();
        CloseHandle(outRd);
        CloseHandle(errRd);
        return (waitRc != WAIT_TIMEOUT) && (outExitCode == 0);
    }

    bool Shell(const std::string& shellCmd, std::string& outStdout, std::string& outStderr,
               uint32_t timeoutMs = 20000) const {
        int rc = -1;
        std::string escaped = shellCmd;
        // Wrap in double quotes for Windows CreateProcess argument passing, escaping inner quotes
        std::string quoted;
        quoted.reserve(escaped.size() + 8);
        for (char c : escaped) {
            if (c == '"') quoted += "\\\"";
            else quoted.push_back(c);
        }
        return Run("shell \"" + quoted + "\"", outStdout, outStderr, rc, timeoutMs);
    }

    bool Pull(const std::string& remotePath, const std::string& localPath, std::string& outErr,
              uint32_t timeoutMs = 60000) const {
        std::error_code ec;
        auto parent = std::filesystem::path(localPath).parent_path();
        if (!parent.empty()) std::filesystem::create_directories(parent, ec);
        std::string out, err;
        int rc = -1;
        bool ok = Run("pull \"" + remotePath + "\" \"" + localPath + "\"", out, err, rc, timeoutMs);
        if (!ok) {
            outErr = err.empty() ? out : err;
        }
        return ok;
    }

    // %LocalAppData%\ValkyrieDbg\prof-cache\<serial-or-default>
    std::filesystem::path CacheRoot() const {
        char localAppData[MAX_PATH]{};
        DWORD n = GetEnvironmentVariableA("LOCALAPPDATA", localAppData, MAX_PATH);
        std::filesystem::path base = (n > 0)
            ? (std::filesystem::path(localAppData) / "ValkyrieDbg" / "prof-cache")
            : (std::filesystem::temp_directory_path() / "valkyrie_prof_cache");
        std::string sub = m_serial.empty() ? "default" : m_serial;
        for (char& c : sub) {
            if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-' && c != '_') c = '_';
        }
        return base / sub;
    }

    // Maps an Android device file path (e.g. "/vendor/lib64/hw/vulkan.adreno.so") into CacheRoot(),
    // pulling it from the phone only if not already cached locally.
    std::string PullCachedElf(const std::string& remotePath) const {
        if (remotePath.empty() || remotePath[0] != '/') return {};
        std::string rel = remotePath.substr(1);
        for (char& c : rel) {
            if (c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') c = '_';
        }
        std::filesystem::path local = CacheRoot() / rel;
        std::error_code ec;
        if (std::filesystem::exists(local, ec) && std::filesystem::file_size(local, ec) >= 64) {
            return local.string();
        }
        std::string err;
        if (Pull(remotePath, local.string(), err, 15000) && std::filesystem::exists(local, ec)) {
            return local.string();
        }
        return {};
    }

    // Spike 2 (§8.7 #2): Wine's /proc/<pid>/cmdline contains the Windows path ("C:\...\test_host.exe ...").
    // Scans /proc/[0-9]*/cmdline and returns the highest matching Linux PID.
    bool FindWineLinuxPid(const std::string& exeBaseName, uint32_t& outLinuxPid) const {
        outLinuxPid = 0;
        if (exeBaseName.empty()) return false;
        std::string low = exeBaseName;
        for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

        std::string out, err;
        const std::string cmd =
            "for p in /proc/[0-9]*; do "
            "c=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null); "
            "case \"$c\" in *'" + exeBaseName + "'*|*'" + low + "'*) echo \"${p#/proc/}\";; esac; "
            "done";
        if (!Shell(cmd, out, err, 8000)) return false;

        std::istringstream iss(out);
        uint32_t pid = 0;
        uint32_t best = 0;
        while (iss >> pid) {
            if (pid > best) best = pid;
        }
        if (best == 0) return false;
        outLinuxPid = best;
        return true;
    }

    // Reads CPU max frequencies on Android to partition cores into clusters: 0=little, 1=mid, 2=big.
    bool QueryCpuClusterMap(std::unordered_map<uint32_t, uint8_t>& outMap) const {
        outMap.clear();
        std::string out, err;
        const std::string cmd =
            "for c in /sys/devices/system/cpu/cpu[0-9]*; do "
            "id=${c##*cpu}; "
            "f=$(cat \"$c/cpufreq/cpuinfo_max_freq\" 2>/dev/null || cat \"$c/cpu_capacity\" 2>/dev/null || echo 0); "
            "echo \"$id $f\"; done";
        if (!Shell(cmd, out, err, 5000)) return false;

        std::vector<std::pair<uint32_t, uint64_t>> pairs;
        std::set<uint64_t> distinct;
        std::istringstream iss(out);
        uint32_t cpu = 0;
        uint64_t freq = 0;
        while (iss >> cpu >> freq) {
            pairs.emplace_back(cpu, freq);
            if (freq > 0) distinct.insert(freq);
        }
        if (pairs.empty()) return false;

        std::vector<uint64_t> sortedFreqs(distinct.begin(), distinct.end());
        for (const auto& [cid, f] : pairs) {
            uint8_t cluster = 0;
            if (sortedFreqs.size() >= 2 && f > 0) {
                auto it = std::lower_bound(sortedFreqs.begin(), sortedFreqs.end(), f);
                size_t idx = static_cast<size_t>(std::distance(sortedFreqs.begin(), it));
                if (sortedFreqs.size() == 2) {
                    cluster = (idx == 0) ? 0 : 2; // little=0, big=2
                } else {
                    cluster = static_cast<uint8_t>((std::min)(idx, static_cast<size_t>(2)));
                }
            }
            outMap[cid] = cluster;
        }
        return !outMap.empty();
    }

private:
    std::string m_serial;
};

} // namespace wdbg::prof
