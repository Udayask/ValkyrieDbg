#pragma once

#include "json.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>
#include <windows.h>

namespace wdbg {

// Structured JSON Lines (JSONL) Flight Recorder for root-causing field bugs.
// Thread-safe, low-overhead, supports both explicit --log <file> and rotating --log-dir <dir>.
class DiagLogger {
public:
    DiagLogger() = default;
    ~DiagLogger() { Close(); }

    DiagLogger(const DiagLogger&) = delete;
    DiagLogger& operator=(const DiagLogger&) = delete;

    bool OpenFile(const std::string& path, bool verbose = false) {
        std::lock_guard<std::mutex> lk(m_mtx);
        CloseLocked();
        if (path.empty()) return false;
        std::error_code ec;
        auto parent = std::filesystem::path(path).parent_path();
        if (!parent.empty()) {
            std::filesystem::create_directories(parent, ec);
        }
        m_file = std::fopen(path.c_str(), "wb");
        if (!m_file) return false;
        std::setvbuf(m_file, nullptr, _IOFBF, 64 * 1024);
        m_logPath = path;
        m_verbose = verbose;
        m_startTime = std::chrono::steady_clock::now();
        m_lastTime = m_startTime;
        m_seq = 0;
        return true;
    }

    bool OpenRotatingDir(const std::string& dir, bool verbose = false, size_t maxSessions = 10) {
        if (dir.empty()) return false;
        namespace fs = std::filesystem;
        std::error_code ec;
        fs::create_directories(dir, ec);

        SYSTEMTIME st{};
        GetLocalTime(&st);
        char nameBuf[96];
        std::snprintf(nameBuf, sizeof(nameBuf), "session_%04u%02u%02u_%02u%02u%02u_%lu.jsonl",
                      st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                      static_cast<unsigned long>(GetCurrentProcessId()));

        fs::path fullPath = fs::path(dir) / nameBuf;
        bool ok = OpenFile(fullPath.string(), verbose);
        if (ok && maxSessions > 0) {
            PruneOldSessions(dir, maxSessions);
        }
        return ok;
    }

    void Close() {
        std::lock_guard<std::mutex> lk(m_mtx);
        CloseLocked();
    }

    bool IsEnabled() const { return m_file != nullptr; }
    bool IsVerbose() const { return m_verbose; }
    const std::string& LogPath() const { return m_logPath; }

    void Write(const char* comp, const char* lvl, const std::string& msg, const Json& data = Json()) {
        std::lock_guard<std::mutex> lk(m_mtx);
        if (!m_file) return;

        auto now = std::chrono::steady_clock::now();
        double tMs = std::chrono::duration<double, std::milli>(now - m_startTime).count();
        double dtMs = std::chrono::duration<double, std::milli>(now - m_lastTime).count();
        m_lastTime = now;
        int64_t seq = ++m_seq;

        SYSTEMTIME st{};
        GetLocalTime(&st);
        char tsBuf[40];
        std::snprintf(tsBuf, sizeof(tsBuf), "%04u-%02u-%02uT%02u:%02u:%02u.%03u",
                      st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);

        Json rec = Json::MakeObject();
        rec["ts"] = std::string(tsBuf);
        rec["t_ms"] = std::round(tMs * 100.0) / 100.0;
        rec["dt_ms"] = std::round(dtMs * 100.0) / 100.0;
        rec["seq"] = seq;
        rec["tid"] = static_cast<int64_t>(GetCurrentThreadId());
        rec["comp"] = std::string(comp ? comp : "core");
        rec["lvl"] = std::string(lvl ? lvl : "info");
        rec["msg"] = msg;
        if (!data.IsNull()) {
            rec["data"] = data;
        }

        std::string line = rec.Dump();
        line.push_back('\n');
        std::fwrite(line.data(), 1, line.size(), m_file);

        // Always flush errors, warnings, session/bp/pdb/step boundaries so a crash or hang never loses breadcrumbs
        if (lvl && (std::strcmp(lvl, "err") == 0 || std::strcmp(lvl, "warn") == 0 ||
                    std::strcmp(comp, "session") == 0 || std::strcmp(comp, "pdb") == 0 ||
                    std::strcmp(comp, "bp") == 0 || std::strcmp(comp, "agent") == 0 ||
                    std::strcmp(comp, "step") == 0 ||
                    msg == "stopped" || msg == "exit")) {
            std::fflush(m_file);
        }
    }

    void Info(const char* comp, const std::string& msg, const Json& data = Json()) {
        Write(comp, "info", msg, data);
    }

    void Warn(const char* comp, const std::string& msg, const Json& data = Json()) {
        Write(comp, "warn", msg, data);
    }

    void Error(const char* comp, const std::string& msg, const Json& data = Json()) {
        Write(comp, "err", msg, data);
    }

    void Flush() {
        std::lock_guard<std::mutex> lk(m_mtx);
        if (m_file) std::fflush(m_file);
    }

private:
    void CloseLocked() {
        if (m_file) {
            std::fflush(m_file);
            std::fclose(m_file);
            m_file = nullptr;
        }
    }

    static void PruneOldSessions(const std::string& dir, size_t maxSessions) {
        namespace fs = std::filesystem;
        std::error_code ec;
        std::vector<fs::directory_entry> sessions;
        for (const auto& entry : fs::directory_iterator(dir, ec)) {
            if (!entry.is_regular_file(ec)) continue;
            std::string name = entry.path().filename().string();
            if (name.rfind("session_", 0) == 0 && entry.path().extension() == ".jsonl") {
                sessions.push_back(entry);
            }
        }
        if (sessions.size() <= maxSessions) return;
        std::sort(sessions.begin(), sessions.end(), [](const fs::directory_entry& a, const fs::directory_entry& b) {
            std::error_code e1, e2;
            return a.last_write_time(e1) > b.last_write_time(e2);
        });
        for (size_t i = maxSessions; i < sessions.size(); ++i) {
            fs::remove(sessions[i].path(), ec);
        }
    }

    std::mutex m_mtx;
    FILE* m_file = nullptr;
    std::string m_logPath;
    bool m_verbose = false;
    std::chrono::steady_clock::time_point m_startTime{};
    std::chrono::steady_clock::time_point m_lastTime{};
    int64_t m_seq = 0;
};

} // namespace wdbg
