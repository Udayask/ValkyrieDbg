#pragma once
// OS-free state behind the dbg_agent window (agent/agent_gui.cpp): command-line parsing, the agent build/host
// description, and a model fed by the agent's outgoing event stream plus TcpServerT notes. Header-only and
// free of Win32 so unit_tests can drive it.
//
// Threading: OnEvent() is called from the session's sink, which runs on the debug thread. It must never block
// for long: it decodes, takes m_mtx briefly and calls the change callback, which only posts a window message.

#include "../protocol/wire_protocol.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace wdbg {

constexpr uint16_t kDefaultAgentPort = 47110;

// ---------------------------------------------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------------------------------------------
struct AgentArgs {
    bool console = false;   // --console: no window, today's console agent (scripts, tests, the adapter)
    bool quiet = false;     // --quiet: with --console, don't attach to the parent's console (adapter auto-start)
    bool help = false;      // --help / -h / /?
    bool portGiven = false; // --port given (beats dbg_agent.ini in GUI mode)
    bool badPort = false;   // --port value missing or not 1..65535
    uint16_t port = kDefaultAgentPort;
};

inline bool ParseAgentPort(const char* s, uint16_t& out) {
    if (!s || !*s) return false;
    char* end = nullptr;
    const long v = std::strtol(s, &end, 10);
    if (!end || *end != '\0' || v < 1 || v > 65535) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

// Unknown arguments are ignored (so newer spawners can pass flags an older agent doesn't know).
inline AgentArgs ParseAgentArgs(int argc, const char* const* argv) {
    AgentArgs a;
    for (int i = 1; i < argc; ++i) {
        const char* arg = argv[i];
        if (std::strcmp(arg, "--port") == 0) {
            uint16_t p = 0;
            if (i + 1 < argc && ParseAgentPort(argv[i + 1], p)) {
                a.port = p;
                a.portGiven = true;
                ++i;
            } else {
                a.badPort = true;
                if (i + 1 < argc) ++i;
            }
        } else if (std::strcmp(arg, "--console") == 0) {
            a.console = true;
        } else if (std::strcmp(arg, "--quiet") == 0) {
            a.quiet = true;
        } else if (std::strcmp(arg, "--help") == 0 || std::strcmp(arg, "-h") == 0 || std::strcmp(arg, "/?") == 0) {
            a.help = true;
        }
    }
    return a;
}

inline const char* AgentUsageText() {
    return "Usage: dbg_agent.exe [--port <port>] [--console [--quiet]]\n"
           "  (no --console)  open the agent window (port from --port, else dbg_agent.ini, else 47110)\n"
           "  --console       run without a window, logging to stderr (scripts, tests, the adapter)\n"
           "  --quiet         with --console: don't attach to the parent's console window\n"
           "  --port <port>   TCP port to listen on (default 47110)\n";
}

// ---------------------------------------------------------------------------------------------------------------
// Which agent build this is and where it runs (filled by QueryAgentHostInfo() in agent_host_info.hpp)
// ---------------------------------------------------------------------------------------------------------------
struct AgentHostInfo {
    std::string build;         // "x64" | "arm64ec" | "unknown"
    bool wine = false;
    std::string wineVersion;   // e.g. "9.0"
    std::string hostSystem;    // e.g. "Linux"
    std::string hostRelease;
    std::string nativeMachine; // "x64" | "arm64" | "x86" | "unknown"
    uint32_t pid = 0;
};

// Same wording as the adapter's Debug Output line (dap_detail::FormatAgentInfoLine), without the prefix.
inline std::string AgentHostDisplayLine(const AgentHostInfo& h) {
    const std::string& native = h.nativeMachine;
    const std::string nativeName = (native == "arm64") ? "ARM64" : native;
    std::string line;
    if (h.build == "arm64ec") {
        line = "ARM64EC build (native)";
    } else if (h.build == "x64") {
        line = (native == "arm64") ? "x64 build (emulated)" : "x64 build";
    } else {
        line = (h.build.empty() ? std::string("unknown") : h.build) + " build";
    }
    if (h.wine) {
        line += " on Wine";
        if (!h.wineVersion.empty()) line += " " + h.wineVersion;
        std::string hostDesc = h.hostSystem;
        if (!native.empty() && native != "unknown") hostDesc += (hostDesc.empty() ? "" : ", ") + nativeName + " host";
        if (!hostDesc.empty()) line += " (" + hostDesc + ")";
    } else {
        line += " on Windows";
        if (!native.empty() && native != "unknown") line += " (" + nativeName + ")";
    }
    return line;
}

// ---------------------------------------------------------------------------------------------------------------
// Notes from TcpServerT (listener / client / request lifecycle)
// ---------------------------------------------------------------------------------------------------------------
struct ServerNote {
    enum class Kind { Listening, BindFailed, ClientConnected, ClientDisconnected, Request };
    Kind kind = Kind::Listening;
    uint16_t port = 0;
    int error = 0;            // BindFailed: WSA error
    std::string peer;         // ClientConnected: "ip:port"
    MsgType request = MsgType::Hello;
    std::string detail;       // Request: Launch exe path / Attach pid
};

// ---------------------------------------------------------------------------------------------------------------
// The model
// ---------------------------------------------------------------------------------------------------------------
struct AgentProcessRow {
    uint32_t pid = 0;
    uint64_t exeBase = 0;
    std::string image;
    bool exeIsTarget = false;
    std::string state = "Running";
    std::map<uint64_t, std::string> targetDlls; // base -> name

    std::string TargetDllList() const {
        std::string s;
        for (const auto& [base, name] : targetDlls) {
            if (!s.empty()) s += ", ";
            s += name;
        }
        return s;
    }
};

struct AgentStatusSnapshot {
    bool listening = false;
    uint16_t port = 0;
    int bindError = 0;          // != 0: the last listen attempt failed
    bool clientConnected = false;
    std::string clientPeer;
    std::string connectedSince; // HH:MM:SS
    std::vector<AgentProcessRow> processes;
    uint64_t version = 0;       // bumps on every change
};

class AgentStatusModel {
public:
    using Clock = std::function<std::string()>;

    explicit AgentStatusModel(size_t maxLog = 2000, Clock clock = {})
        : m_maxLog(maxLog ? maxLog : 1), m_clock(clock ? std::move(clock) : Clock(&NowHms)) {}

    // Called (outside m_mtx) after every change. Must not block: the GUI only posts a message.
    void SetOnChange(std::function<void()> fn) {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_onChange = std::move(fn);
    }

    void OnServerNote(const ServerNote& n) {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            switch (n.kind) {
            case ServerNote::Kind::Listening:
                m_snap.listening = true;
                m_snap.port = n.port;
                m_snap.bindError = 0;
                LogLocked("Listening on port " + std::to_string(n.port));
                break;
            case ServerNote::Kind::BindFailed:
                m_snap.listening = false;
                m_snap.port = n.port;
                m_snap.bindError = n.error ? n.error : -1;
                LogLocked("Cannot listen on port " + std::to_string(n.port) + " (error " + std::to_string(n.error) +
                          (n.error == 10048 ? ": port already in use" : "") + ")");
                break;
            case ServerNote::Kind::ClientConnected:
                m_snap.clientConnected = true;
                m_snap.clientPeer = n.peer;
                m_snap.connectedSince = m_clock();
                LogLocked("Debugger connected from " + n.peer);
                break;
            case ServerNote::Kind::ClientDisconnected:
                LogLocked("Debugger disconnected" + (m_snap.clientPeer.empty() ? std::string() : " (" + m_snap.clientPeer + ")"));
                m_snap.clientConnected = false;
                m_snap.clientPeer.clear();
                m_snap.connectedSince.clear();
                break;
            case ServerNote::Kind::Request:
                OnRequestLocked(n);
                break;
            }
            ++m_snap.version;
        }
        NotifyChange();
    }

    // One outgoing agent event (the same bytes the adapter receives).
    void OnEvent(MsgType type, const std::vector<uint8_t>& payload) {
        bool changed = false;
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            ByteReader r(payload);
            switch (type) {
            case MsgType::EvtModuleLoad: {
                ModuleInfo m;
                if (!r.ReadModuleInfo(m)) break;
                AgentProcessRow* row = FindRow(m.pid);
                const bool isExe = EndsWithNoCase(m.dllName, ".exe");
                if (!row) {
                    m_rows.push_back(AgentProcessRow{});
                    row = &m_rows.back();
                    row->pid = m.pid;
                    row->exeBase = m.baseAddress;
                    row->image = m.dllName;
                    row->exeIsTarget = isExe && m.isTarget != 0;
                    LogLocked("Process " + std::to_string(m.pid) + " started: " + m.dllName +
                              (row->exeIsTarget ? " (target)" : ""));
                } else if (m.isTarget && !isExe && row->targetDlls.emplace(m.baseAddress, m.dllName).second) {
                    LogLocked("Process " + std::to_string(m.pid) + ": target DLL loaded: " + m.dllName);
                }
                changed = true;
                break;
            }
            case MsgType::EvtModuleUnload: {
                uint32_t pid = 0;
                uint64_t base = 0;
                if (!r.ReadU32(pid) || !r.ReadU64(base)) break;
                auto it = std::find_if(m_rows.begin(), m_rows.end(), [&](const AgentProcessRow& p) { return p.pid == pid; });
                if (it == m_rows.end()) break;
                if (it->exeBase == base) {
                    LogLocked("Process " + std::to_string(pid) + " (" + it->image + ") ended");
                    m_rows.erase(it);
                } else if (auto d = it->targetDlls.find(base); d != it->targetDlls.end()) {
                    LogLocked("Process " + std::to_string(pid) + ": target DLL unloaded: " + d->second);
                    it->targetDlls.erase(d);
                }
                changed = true;
                break;
            }
            case MsgType::EvtProcessExit: {
                uint32_t exitCode = 0;
                r.ReadU32(exitCode);
                char buf[96];
                std::snprintf(buf, sizeof(buf), "Debugging ended (exit code %u / 0x%08X)", exitCode, exitCode);
                LogLocked(buf);
                m_rows.clear();
                changed = true;
                break;
            }
            case MsgType::EvtStopped: {
                uint32_t reason = 0, pid = 0, tid = 0, code = 0;
                uint64_t addr = 0;
                uint8_t firstChance = 0;
                if (!r.ReadU32(reason) || !r.ReadU32(pid) || !r.ReadU32(tid) || !r.ReadU64(addr) ||
                    !r.ReadU32(code) || !r.ReadU8(firstChance)) {
                    break;
                }
                changed = OnStoppedLocked(static_cast<StopReason>(reason), pid, tid, addr, code, firstChance != 0);
                break;
            }
            case MsgType::EvtDiagLog: {
                uint8_t level = 0;
                std::string comp, msg, details;
                if (!r.ReadU8(level) || !r.ReadString(comp) || !r.ReadString(msg)) break;
                r.ReadString(details);
                if (level >= static_cast<uint8_t>(DiagLevel::Warn)) {
                    if (details.size() > 240) details = details.substr(0, 240) + "...";
                    LogLocked(std::string(level >= static_cast<uint8_t>(DiagLevel::Error) ? "[error] " : "[warn] ") +
                              comp + " " + msg + (details.empty() ? "" : " " + details));
                    changed = true;
                }
                break;
            }
            default:
                break;
            }
            if (changed) ++m_snap.version;
        }
        if (changed) NotifyChange();
    }

    void Log(const std::string& line) {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            LogLocked(line);
            ++m_snap.version;
        }
        NotifyChange();
    }

    // After a Detach/Kill from the window: the session may not report every process going away.
    void ClearProcesses(const std::string& logLine) {
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            m_rows.clear();
            if (!logLine.empty()) LogLocked(logLine);
            ++m_snap.version;
        }
        NotifyChange();
    }

    void ClearLog() {
        std::lock_guard<std::mutex> lk(m_mtx);
        m_logFirstSeq += m_log.size();
        m_log.clear();
        ++m_snap.version;
    }

    AgentStatusSnapshot Snapshot() const {
        std::lock_guard<std::mutex> lk(m_mtx);
        AgentStatusSnapshot s = m_snap;
        s.processes = m_rows;
        return s;
    }

    bool HasProcesses() const {
        std::lock_guard<std::mutex> lk(m_mtx);
        return !m_rows.empty();
    }

    // Log lines with sequence number >= fromSeq (sequence numbers grow by one per line). Returns the sequence
    // number after the last line; if fromSeq fell out of the ring, outTruncated is set and lines start at the
    // oldest one kept (the window then rebuilds its list).
    uint64_t LogSince(uint64_t fromSeq, std::vector<std::string>& out, bool& outTruncated) const {
        std::lock_guard<std::mutex> lk(m_mtx);
        outTruncated = fromSeq < m_logFirstSeq;
        const uint64_t start = std::max(fromSeq, m_logFirstSeq);
        for (uint64_t s = start; s < m_logFirstSeq + m_log.size(); ++s) {
            out.push_back(m_log[static_cast<size_t>(s - m_logFirstSeq)]);
        }
        return m_logFirstSeq + m_log.size();
    }

    static std::string NowHms() {
        const std::time_t t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
        std::tm tmv{};
#if defined(_WIN32)
        localtime_s(&tmv, &t);
#else
        localtime_r(&t, &tmv);
#endif
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
        return buf;
    }

private:
    static bool EndsWithNoCase(const std::string& s, const char* suffix) {
        const size_t n = std::strlen(suffix);
        if (s.size() < n) return false;
        for (size_t i = 0; i < n; ++i) {
            const char a = static_cast<char>(std::tolower(static_cast<unsigned char>(s[s.size() - n + i])));
            if (a != suffix[i]) return false;
        }
        return true;
    }

    AgentProcessRow* FindRow(uint32_t pid) {
        for (auto& p : m_rows) {
            if (p.pid == pid) return &p;
        }
        return nullptr;
    }

    void OnRequestLocked(const ServerNote& n) {
        switch (n.request) {
        case MsgType::Launch: LogLocked("Launch: " + n.detail); break;
        case MsgType::Attach: LogLocked("Attach to pid " + n.detail); break;
        case MsgType::Detach: LogLocked("Detach requested"); break;
        case MsgType::Terminate: LogLocked("Terminate requested"); break;
        case MsgType::Continue:
        case MsgType::SingleStep:
        case MsgType::StepRange:
            for (auto& p : m_rows) p.state = "Running";
            break;
        default: break;
        }
    }

    bool OnStoppedLocked(StopReason reason, uint32_t pid, uint32_t tid, uint64_t addr, uint32_t code, bool firstChance) {
        AgentProcessRow* row = FindRow(pid);
        char addrBuf[32];
        std::snprintf(addrBuf, sizeof(addrBuf), "0x%llx", static_cast<unsigned long long>(addr));
        const std::string where = std::string(" at ") + addrBuf + " (tid " + std::to_string(tid) + ")";
        std::string state;
        bool log = true;
        switch (reason) {
        case StopReason::Breakpoint: state = "Breakpoint"; break;
        case StopReason::Entry: state = "Stopped at entry"; break;
        case StopReason::Pause: state = "Paused"; break;
        case StopReason::Exception: {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "Exception 0x%08X (%s chance)", code, firstChance ? "first" : "second");
            state = buf;
            break;
        }
        case StopReason::SingleStep:
        case StopReason::InternalBreakpoint:
            state = "Stepping";
            log = false; // one per F10/F11 re-issue: too chatty for the log
            break;
        default:
            return false; // TargetDllLoaded micro-pause etc.: not a user-visible stop
        }
        if (row) row->state = state;
        if (log) LogLocked("Process " + std::to_string(pid) + ": " + state + where);
        return true;
    }

    void LogLocked(const std::string& line) {
        m_log.push_back(m_clock() + "  " + line);
        while (m_log.size() > m_maxLog) {
            m_log.pop_front();
            ++m_logFirstSeq;
        }
    }

    void NotifyChange() {
        std::function<void()> fn;
        {
            std::lock_guard<std::mutex> lk(m_mtx);
            fn = m_onChange;
        }
        if (fn) fn();
    }

    mutable std::mutex m_mtx;
    const size_t m_maxLog;
    Clock m_clock;
    std::function<void()> m_onChange;
    AgentStatusSnapshot m_snap;
    std::vector<AgentProcessRow> m_rows;
    std::deque<std::string> m_log;
    uint64_t m_logFirstSeq = 0;
};

} // namespace wdbg
