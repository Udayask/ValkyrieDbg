#pragma once

#include <algorithm>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <filesystem>

namespace wdbg {

namespace dap_detail {

inline std::string NormalizePathKey(std::string p) {
    std::replace(p.begin(), p.end(), '/', '\\');
    std::transform(p.begin(), p.end(), p.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return p;
}

// B38: MSVC marks compiler-generated code (e.g. the /GS cookie push after a prolog, EH state updates) with
// the reserved line numbers 0xF00F00 and 0xFEEFEE. VS never stops on them; a step that lands there keeps
// going until it reaches a real line.
inline bool IsHiddenLine(uint32_t line) {
    return line == 0xF00F00u || line == 0xFEEFEEu;
}

inline std::string Hex64(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%016llx", static_cast<unsigned long long>(v));
    return buf;
}

inline std::string Hex32(uint32_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%08x", v);
    return buf;
}

// DAP ValueFormat (`format: {"hex": true}`) on variables/evaluate requests: VS's Hexadecimal Display toggle.
inline bool WantsHex(const Json& args) {
    const Json* fmt = args.Find("format");
    if (!fmt || !fmt->IsObject()) return false;
    const Json* hex = fmt->Find("hex");
    return hex && hex->AsBool(false);
}

inline std::string QuoteWin32Arg(const std::string& arg) {
    if (arg.empty()) return "\"\"";
    bool needsQuotes = false;
    for (char c : arg) {
        if (c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '"') {
            needsQuotes = true;
            break;
        }
    }
    if (!needsQuotes) return arg;

    std::string out = "\"";
    size_t backslashes = 0;
    for (char c : arg) {
        if (c == '\\') {
            ++backslashes;
        } else if (c == '"') {
            out.append(backslashes * 2 + 1, '\\');
            out.push_back('"');
            backslashes = 0;
        } else {
            out.append(backslashes, '\\');
            backslashes = 0;
            out.push_back(c);
        }
    }
    out.append(backslashes * 2, '\\');
    out.push_back('"');
    return out;
}

// Console line for the agent's `agent_info` diag event (agent/agent_host_info.hpp): which ValkAgent build the
// adapter is connected to and where it runs. The x64 and ARM64EC agents are otherwise identical on the wire.
inline std::string FormatAgentInfoLine(const Json& info) {
    auto str = [&](const char* key) {
        const Json* v = info.Find(key);
        return (v && v->IsString()) ? v->AsString() : std::string();
    };
    const std::string build = str("build");
    const std::string native = str("nativeMachine");
    std::string line = "ValkyrieDbg: connected to ValkAgent";
    if (const Json* p = info.Find("protocol"); p && p->IsNumber()) line += " (protocol v" + std::to_string(p->AsInt()) + ")";
    line += ": ";
    if (build == "arm64ec") {
        line += "ARM64EC build (native)";
    } else if (build == "x64") {
        line += (native == "arm64") ? "x64 build (emulated)" : "x64 build";
    } else {
        line += (build.empty() ? std::string("unknown") : build) + " build";
    }
    if (str("host") == "wine") {
        line += " on Wine";
        if (const std::string v = str("wineVersion"); !v.empty()) line += " " + v;
        std::string hostDesc = str("hostSystem");
        if (!native.empty() && native != "unknown") {
            hostDesc += (hostDesc.empty() ? "" : ", ") + std::string(native == "arm64" ? "ARM64" : native) + " host";
        }
        if (!hostDesc.empty()) line += " (" + hostDesc + ")";
    } else {
        line += " on Windows";
        if (!native.empty() && native != "unknown") line += " (" + std::string(native == "arm64" ? "ARM64" : native) + ")";
    }
    if (const Json* pid = info.Find("pid"); pid && pid->IsNumber()) line += ", pid " + std::to_string(pid->AsInt());
    if (build == "x64" && native == "arm64") {
        line += ". The native ARM64EC agent is faster here: Native\\ARM64EC\\ValkAgent.exe in the extension folder "
                "(build-arm64ec\\bin\\Release).";
    }
    return line + "\n";
}

// Console line for B35 `debugger_only_exception` (agent continued a first-chance 0xC0000008/0xC0000235 as handled).
inline std::string FormatDebuggerOnlyExceptionLine(const Json& info) {
    auto str = [&](const char* key) {
        const Json* v = info.Find(key);
        return (v && v->IsString()) ? v->AsString() : std::string();
    };
    auto num = [&](const char* key) {
        const Json* v = info.Find(key);
        return (v && v->IsNumber()) ? std::to_string(v->AsInt()) : std::string("?");
    };
    const std::string code = str("code");
    const bool notClosable = (code == "0xc0000235" || code == "0xC0000235");
    std::string line = "Exception thrown at " + str("addr") + " (pid " + num("pid") + ", tid " + num("tid") + "): " + code +
                       (notClosable ? " STATUS_HANDLE_NOT_CLOSABLE: a protected handle was closed."
                                    : " STATUS_INVALID_HANDLE: an invalid handle was specified (e.g. CloseHandle).") +
                       " Raised only because a debugger is attached; continued as handled.";
    if (const Json* last = info.Find("last"); last && last->IsBool() && last->AsBool()) {
        line += " Further ones in this process are not reported.";
    }
    return line + "\n";
}

inline bool IsArm64EcIcallCheckThunk(const std::string& funcName) {
    if (funcName.empty()) return false;
    return funcName.find("__os_arm64x_check_icall") != std::string::npos ||
           funcName.find("__os_arm64x_dispatch_call_no_redirect") != std::string::npos;
}

inline std::string Base64Encode(const std::vector<uint8_t>& data) {
    static constexpr char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t n = (static_cast<uint32_t>(data[i]) << 16) | (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(n >> 18) & 63]);
        out.push_back(kTbl[(n >> 12) & 63]);
        out.push_back(kTbl[(n >> 6) & 63]);
        out.push_back(kTbl[n & 63]);
        i += 3;
    }
    if (i < data.size()) {
        uint32_t n = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < data.size()) n |= static_cast<uint32_t>(data[i + 1]) << 8;
        out.push_back(kTbl[(n >> 18) & 63]);
        out.push_back(kTbl[(n >> 12) & 63]);
        out.push_back((i + 1 < data.size()) ? kTbl[(n >> 6) & 63] : '=');
        out.push_back('=');
    }
    return out;
}

} // namespace dap_detail

template <AdapterTraits Traits>
DapServerT<Traits>::DapServerT(const std::string& logPath) : DapServerT(DapServerOptions{logPath, "", false, kDefaultStepTimeoutSec}) {}

template <AdapterTraits Traits>
DapServerT<Traits>::DapServerT(const DapServerOptions& opts)
    : m_stepTimeBudget(std::chrono::milliseconds(static_cast<int64_t>(opts.stepTimeoutSec) * 1000)) {
    if (!opts.logPath.empty()) {
        m_diag.OpenFile(opts.logPath, opts.verboseLog);
    } else if (!opts.logDir.empty()) {
        m_diag.OpenRotatingDir(opts.logDir, opts.verboseLog, 10);
    }
    m_client = std::make_unique<AgentClient>([this](MsgType type, const std::vector<uint8_t>& payload) {
        EnqueueAgentEvent(type, payload);
    });
    // B47: runs on the TCP reader thread, so only enqueue. Going through the event queue keeps the order: an
    // EvtProcessExit that's already queued is handled (and sends `terminated`) first.
    m_client->SetConnectionLostCallback([this] {
        {
            std::lock_guard<std::mutex> lk(m_evtMtx);
            m_evtQueue.push(QueuedAgentEvent{MsgType{}, {}, true});
        }
        m_evtCv.notify_one();
    });
    m_client->SetRpcTraceCallback([this](MsgType type, bool ok, double elapsedMs, uint32_t reqBytes, uint32_t respBytes) {
        if (!m_diag.IsEnabled()) return;
        if (!ok || elapsedMs > 50.0 || m_diag.IsVerbose()) {
            Json d = Json::MakeObject();
            d["rpc"] = std::string(MsgTypeName(type));
            d["ok"] = ok;
            d["elapsed_ms"] = std::round(elapsedMs * 100.0) / 100.0;
            d["reqBytes"] = reqBytes;
            d["respBytes"] = respBytes;
            if (!ok) {
                m_diag.Error("rpc", "rpc_failed", d);
            } else if (elapsedMs > 50.0) {
                m_diag.Warn("rpc", "rpc_slow", d);
            } else {
                m_diag.Info("rpc", "rpc_ok", d);
            }
        }
    });
}

template <AdapterTraits Traits>
bool DapServerT<Traits>::ReadMemoryCached(uint32_t pid, uint64_t addr, uint32_t size, std::vector<uint8_t>& out) {
    out.clear();
    if (!m_client || size == 0) return false;
    if (size > 4096) {
        return m_client->ReadMemory(pid, addr, size, out);
    }

    constexpr uint64_t kPageSize = 4096;
    out.reserve(size);
    uint64_t cur = addr;
    uint32_t remaining = size;

    while (remaining > 0) {
        uint64_t pageBase = cur & ~(kPageSize - 1);
        uint32_t offsetInPage = static_cast<uint32_t>(cur - pageBase);
        uint32_t chunk = std::min<uint32_t>(remaining, static_cast<uint32_t>(kPageSize - offsetInPage));

        std::vector<uint8_t> pageData;
        bool foundInCache = false;
        {
            std::lock_guard<std::mutex> lk(m_memCacheMtx);
            auto it = m_memPageCache.find(MemPageKey{pid, pageBase});
            if (it != m_memPageCache.end()) {
                pageData = it->second;
                foundInCache = true;
            }
        }

        if (!foundInCache) {
            if (m_client->ReadMemory(pid, pageBase, static_cast<uint32_t>(kPageSize), pageData) &&
                pageData.size() >= offsetInPage + chunk) {
                std::lock_guard<std::mutex> lk(m_memCacheMtx);
                m_memPageCache[MemPageKey{pid, pageBase}] = pageData;
            } else {
                // Fallback for partial/guard-adjacent pages
                std::vector<uint8_t> direct;
                if (!m_client->ReadMemory(pid, cur, chunk, direct) || direct.empty()) {
                    return !out.empty();
                }
                out.insert(out.end(), direct.begin(), direct.end());
                cur += direct.size();
                remaining -= static_cast<uint32_t>(direct.size());
                continue;
            }
        }

        if (offsetInPage >= pageData.size()) {
            return !out.empty();
        }
        uint32_t avail = std::min<uint32_t>(chunk, static_cast<uint32_t>(pageData.size() - offsetInPage));
        out.insert(out.end(), pageData.begin() + offsetInPage, pageData.begin() + offsetInPage + avail);
        cur += avail;
        remaining -= avail;
    }

    return !out.empty();
}

template <AdapterTraits Traits>
ReadMemFn DapServerT<Traits>::MakeReadMemForPid(uint32_t pid) {
    return [this, pid](uint64_t addr, uint32_t size, std::vector<uint8_t>& out) -> bool {
        return ReadMemoryCached(pid, addr, size, out);
    };
}

template <AdapterTraits Traits>
bool DapServerT<Traits>::GetRegsCached(uint32_t tid, Registers& outRegs) {
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        auto it = m_cachedRegsByTid.find(tid);
        if (it != m_cachedRegsByTid.end()) {
            outRegs = it->second;
            return true;
        }
    }
    if (!m_client || !m_client->GetRegs(tid, outRegs)) {
        return false;
    }
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_cachedRegsByTid[tid] = outRegs;
    }
    return true;
}

template <AdapterTraits Traits>
void DapServerT<Traits>::StartLineStep(uint32_t pid, uint32_t tid, uint64_t rip, bool stepOver) {
    uint64_t lineStart = 0, lineEnd = 0;
    std::string lineFile;
    uint32_t lineNum = 0;
    SourceLocation loc = Symbols()->ResolveAddress(pid, rip);
    uint64_t funcStart = loc.funcStartVA;
    uint64_t funcEnd = (loc.funcStartVA != 0 && loc.funcLength != 0) ? (loc.funcStartVA + loc.funcLength) : 0;
    bool hasRange = Symbols()->GetLineRangeForAddress(pid, rip, lineStart, lineEnd, lineFile, lineNum) &&
                    lineEnd > lineStart;
    if (m_diag.IsEnabled()) {
        Json d = Json::MakeObject();
        d["pid"] = pid;
        d["tid"] = tid;
        d["mode"] = stepOver ? "next" : "stepIn";
        d["rip"] = dap_detail::Hex64(rip);
        d["func"] = loc.functionName;
        d["line"] = loc.valid ? (std::filesystem::path(loc.sourceFile).filename().string() + ":" + std::to_string(loc.line)) : "";
        d["useStepRange"] = hasRange;
        if (hasRange) {
            d["lineStart"] = dap_detail::Hex64(lineStart);
            d["lineEnd"] = dap_detail::Hex64(lineEnd);
            d["funcStart"] = dap_detail::Hex64(funcStart);
            d["funcEnd"] = dap_detail::Hex64(funcEnd);
        }
        m_diag.Info("step", "step_start", d);
    }
    bool started = hasRange
                       ? m_client->StepRange(tid, lineStart, lineEnd, funcStart, funcEnd, stepOver, /*freezeOthers=*/true)
                       : m_client->SingleStep(tid, true);
    if (!started) {
        // B40: agent could not arm the step (e.g. non-writable/undecodable native successor) and left the
        // target paused. Hand control back to Visual Studio cleanly instead of waiting forever for `stopped`.
        {
            std::lock_guard<std::mutex> lk(m_stateMtx);
            m_stepMode = StepMode::None;
            m_tempStepBpAddr = 0;
        }
        if (m_diag.IsEnabled()) {
            Json d = Json::MakeObject();
            d["pid"] = pid;
            d["tid"] = tid;
            d["rip"] = dap_detail::Hex64(rip);
            m_diag.Error("step", "step_rpc_failed", d);
        }
        Json outBody = Json::MakeObject();
        outBody["category"] = "console";
        outBody["output"] = "[wine-dbg] Step could not be armed at " + dap_detail::Hex64(rip) +
                            "; target remains paused.\n";
        SendEvent("output", outBody);
        Json stopBody = Json::MakeObject();
        stopBody["reason"] = "step";
        stopBody["threadId"] = tid;
        stopBody["allThreadsStopped"] = true;
        SendEvent("stopped", stopBody);
    }
}

template <AdapterTraits Traits>
uint32_t DapServerT<Traits>::LookupPidForThread(uint32_t tid) {
    std::lock_guard<std::mutex> lk(m_stateMtx);
    auto it = m_threadToPid.find(tid);
    if (it != m_threadToPid.end()) return it->second;
    return m_lastStoppedPid;
}

template <AdapterTraits Traits>
DapServerT<Traits>::~DapServerT() {
    m_evtShutdown = true;
    m_evtCv.notify_all();
    if (m_evtThread.joinable()) {
        m_evtThread.join();
    }
    if (m_client) {
        m_client->Disconnect();
    }
    if (m_client) { m_client->StopLocalAgent(); }
    if (m_diag.IsEnabled()) {
        m_diag.Info("session", "adapter_shutdown");
        m_diag.Close();
    }
}

template <AdapterTraits Traits>
void DapServerT<Traits>::Log(const char* fmt, ...) {
    if (!m_diag.IsEnabled()) return;
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    m_diag.Info("adapter", buf);
}

template <AdapterTraits Traits>
int DapServerT<Traits>::Run() {
    m_transport.Init();

    std::string diaErr;
    bool diaOk = Symbols()->Init(diaErr);

    if (m_diag.IsEnabled()) {
        char selfPath[MAX_PATH]{};
        GetModuleFileNameA(nullptr, selfPath, MAX_PATH);
        Json hdr = Json::MakeObject();
        hdr["version"] = std::string(kValkyrieVersion);
        hdr["protocolVersion"] = kProtocolVersion;
        hdr["adapterPath"] = std::string(selfPath);
        hdr["msdiaPath"] = Symbols()->GetLoadedMsdiaPath();
        hdr["diaOk"] = diaOk;
        if (!diaOk) hdr["diaErr"] = diaErr;
        hdr["verbose"] = m_diag.IsVerbose();
        hdr["stepTimeoutSec"] = static_cast<int64_t>(m_stepTimeBudget.count() / 1000);
        hdr["logPath"] = m_diag.LogPath();
        m_diag.Write("session", diaOk ? "info" : "err", "session_start", hdr);
    }

    m_evtThread = std::thread(&DapServerT::EventWorkerLoop, this);

    while (m_running) {
        Json msg;
        if (!ReadDapMessage(msg)) {
            break;
        }
        if (msg.IsObject() && msg["type"].AsString() == "request") {
            auto t0 = std::chrono::steady_clock::now();
            std::string cmd = msg.Find("command") ? msg.Find("command")->AsString() : "";
            int64_t reqSeq = msg.Find("seq") ? msg.Find("seq")->AsInt() : 0;
            if (m_diag.IsEnabled()) {
                Json d = Json::MakeObject();
                d["dir"] = "in";
                d["cmd"] = cmd;
                d["seq"] = reqSeq;
                if (m_diag.IsVerbose() || cmd == "launch" || cmd == "attach" ||
                    cmd == "setBreakpoints" || cmd == "setFunctionBreakpoints" || cmd == "readMemory") {
                    if (const Json* a = msg.Find("arguments")) d["args"] = *a;
                }
                m_diag.Info("dap", "request", d);
            }
            DispatchDapRequest(msg);
            if (m_diag.IsEnabled()) {
                double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
                if (ms > 50.0 || m_diag.IsVerbose()) {
                    Json d = Json::MakeObject();
                    d["cmd"] = cmd;
                    d["seq"] = reqSeq;
                    d["elapsed_ms"] = std::round(ms * 100.0) / 100.0;
                    m_diag.Write("dap", ms > 50.0 ? "warn" : "info", "request_done", d);
                }
            }
        }
    }

    m_evtShutdown = true;
    m_evtCv.notify_all();
    if (m_evtThread.joinable()) {
        m_evtThread.join();
    }
    return 0;
}

template <AdapterTraits Traits>
bool DapServerT<Traits>::ReadDapMessage(Json& outMsg) {
    return m_transport.ReadMessage(outMsg);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::SendDapMessage(const Json& msg) {
    if (m_diag.IsEnabled()) {
        std::string kind = msg.Find("type") ? msg.Find("type")->AsString() : "";
        if (kind == "response") {
            bool ok = msg.Find("success") ? msg.Find("success")->AsBool(true) : true;
            std::string cmd = msg.Find("command") ? msg.Find("command")->AsString() : "";
            Json d = Json::MakeObject();
            d["dir"] = "out";
            d["cmd"] = cmd;
            d["request_seq"] = msg.Find("request_seq") ? msg.Find("request_seq")->AsInt() : 0;
            d["success"] = ok;
            if (!ok && msg.Find("message")) d["message"] = msg.Find("message")->AsString();
            if (m_diag.IsVerbose() || !ok) {
                if (const Json* b = msg.Find("body")) d["body"] = *b;
            }
            // A failed evaluate is routine (VS's Autos window and data tips probe every identifier on the line,
            // including type names), so it's info, not an always-flushed warn.
            m_diag.Write("dap", (ok || cmd == "evaluate") ? "info" : "warn", "response", d);
        } else if (kind == "event") {
            std::string evName = msg.Find("event") ? msg.Find("event")->AsString() : "";
            if (m_diag.IsVerbose() || evName == "stopped" || evName == "terminated" ||
                evName == "exited" || evName == "breakpoint" || evName == "initialized") {
                Json d = Json::MakeObject();
                d["dir"] = "out";
                d["event"] = evName;
                if (const Json* b = msg.Find("body")) d["body"] = *b;
                m_diag.Info("dap", evName == "stopped" ? "stopped" : "event", d);
            }
        }
    }
    m_transport.WriteMessage(msg);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::SendResponse(int64_t reqSeq, const std::string& command, bool success,
                             const Json& body, const std::string& message) {
    Json resp = Json::MakeObject();
    resp["seq"] = m_dapSeq.fetch_add(1);
    resp["type"] = "response";
    resp["request_seq"] = reqSeq;
    resp["success"] = success;
    resp["command"] = command;
    if (!message.empty()) {
        resp["message"] = message;
    }
    if (!body.IsNull()) {
        resp["body"] = body;
    }
    SendDapMessage(resp);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::SendEvent(const std::string& eventName, const Json& body) {
    Json evt = Json::MakeObject();
    evt["seq"] = m_dapSeq.fetch_add(1);
    evt["type"] = "event";
    evt["event"] = eventName;
    if (!body.IsNull()) {
        evt["body"] = body;
    }
    SendDapMessage(evt);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::DispatchDapRequest(const Json& req) {
    int64_t seq = req.Find("seq") ? req.Find("seq")->AsInt() : 0;
    std::string cmd = req.Find("command") ? req.Find("command")->AsString() : "";
    Json args = req.Find("arguments") ? *req.Find("arguments") : Json::MakeObject();

    if (cmd == "initialize") HandleInitialize(seq, args);
    else if (cmd == "launch" || cmd == "attach") HandleLaunchOrAttach(seq, cmd, args);
    else if (cmd == "setBreakpoints") HandleSetBreakpoints(seq, args);
    else if (cmd == "setFunctionBreakpoints") HandleSetFunctionBreakpoints(seq, args);
    else if (cmd == "setExceptionBreakpoints") SendResponse(seq, cmd, true);
    else if (cmd == "configurationDone") HandleConfigurationDone(seq);
    else if (cmd == "threads") HandleThreads(seq);
    else if (cmd == "modules") HandleModules(seq, args);
    else if (cmd == "readMemory") HandleReadMemory(seq, args);
    else if (cmd == "stackTrace") HandleStackTrace(seq, args);
    else if (cmd == "scopes") HandleScopes(seq, args);
    else if (cmd == "variables") HandleVariables(seq, args);
    else if (cmd == "evaluate") HandleEvaluate(seq, args);
    else if (cmd == "continue") HandleContinue(seq, args);
    else if (cmd == "next") HandleNext(seq, args);
    else if (cmd == "stepIn") HandleStepIn(seq, args);
    else if (cmd == "stepOut") HandleStepOut(seq, args);
    else if (cmd == "pause") HandlePause(seq);
    else if (cmd == "terminate" || cmd == "disconnect") HandleTerminateOrDisconnect(seq, cmd, args);
    else SendResponse(seq, cmd, true);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleInitialize(int64_t seq, const Json& /*args*/) {
    Json caps = Json::MakeObject();
    caps["supportsConfigurationDoneRequest"] = true;
    caps["supportsFunctionBreakpoints"] = true;
    caps["supportsEvaluateForHovers"] = true;
    caps["supportsTerminateRequest"] = true;
    // Conditions, hit counts and logpoints are evaluated adapter-side on each hit (ShouldReportUserBreakpoint).
    caps["supportsConditionalBreakpoints"] = true;
    caps["supportsHitConditionalBreakpoints"] = true;
    caps["supportsLogPoints"] = true;
    caps["supportsStepBack"] = false;
    // VS sends `format: {hex: true}` with variables/evaluate (Hexadecimal Display) only when this is advertised.
    caps["supportsValueFormattingOptions"] = true;
    caps["supportsReadMemoryRequest"] = true;
    caps["supportsModulesRequest"] = true;
    SendResponse(seq, "initialize", true, caps);
}


template <AdapterTraits Traits>
void DapServerT<Traits>::HandleLaunchOrAttach(int64_t seq, const std::string& cmd, const Json& args) {
    std::string host = args.Find("host") ? args.Find("host")->AsStringOr("127.0.0.1") : "127.0.0.1";
    uint16_t port = static_cast<uint16_t>(args.Find("port") ? args.Find("port")->AsInt(47110) : 47110);
    bool autoStart = args.Find("autoStartAgent") ? args.Find("autoStartAgent")->AsBool(false) : false;
    std::string agentPath = args.Find("agentPath") ? args.Find("agentPath")->AsString() : "";
    std::string targetDlls = args.Find("targetDlls") ? args.Find("targetDlls")->AsString() : "fake_d3d12.dll,d3d12.dll";
    bool followChildren = args.Find("followChildren") ? args.Find("followChildren")->AsBool(true) : true;
    m_followChildren = followChildren;
    m_stopOnEntry = args.Find("stopOnEntry") ? args.Find("stopOnEntry")->AsBool(false) : false;
    m_entryStopTriggered = false;
    m_entryBpPid = 0;
    m_entryBpAddr = 0;

    std::vector<std::string> symPaths;
    if (const Json* sp = args.Find("symbolPaths")) {
        if (sp->IsArray()) {
            for (const auto& item : sp->AsArray()) {
                if (item.IsString()) symPaths.push_back(item.AsString());
            }
        } else if (sp->IsString() && !sp->AsString().empty()) {
            symPaths.push_back(sp->AsString());
        }
    }
    if (const Json* prog = args.Find("program"); prog && prog->IsString() && !prog->AsString().empty()) {
        symPaths.push_back(std::filesystem::path(prog->AsString()).parent_path().string());
    }
    Symbols()->SetSymbolSearchPaths(symPaths);

    if (autoStart) {
        std::string startErr;
        if (!m_client->StartLocalAgent(agentPath, port, startErr)) {
            Json d = Json::MakeObject();
            d["agentPath"] = agentPath;
            d["port"] = port;
            d["error"] = startErr;
            m_diag.Error("session", "auto_start_agent_failed", d);
            SendResponse(seq, cmd, false, Json::MakeObject(), startErr);
            return;
        }
    }

    if (!m_client->Connect(host, port, 5000)) {
        Json d = Json::MakeObject();
        d["host"] = host;
        d["port"] = port;
        m_diag.Error("session", "agent_connect_failed", d);
        SendResponse(seq, cmd, false, Json::MakeObject(),
                     "Could not connect to ValkAgent at " + host + ":" + std::to_string(port));
        return;
    }

    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_agentHost = host;
        m_agentPort = port;
    }

    uint32_t protoVer = 0, existingPid = 0;
    TargetArch arch = TargetArch::Unknown;
    bool alreadyPaused = false;
    if (!m_client->Hello(protoVer, arch, existingPid, alreadyPaused)) {
        m_diag.Error("session", "agent_hello_failed");
        SendResponse(seq, cmd, false, Json::MakeObject(), "Agent Hello handshake failed");
        return;
    }

    // B30: refuse a mismatched agent. Every later frame layout depends on kProtocolVersion, so a
    // v2 agent talking to a v3 adapter would silently misparse registers/events instead of failing.
    if (protoVer != kProtocolVersion) {
        std::string msg = "ValkAgent speaks protocol v" + std::to_string(protoVer) + " but dbg_adapter expects v" +
                          std::to_string(kProtocolVersion) +
                          "; deploy ValkAgent.exe and dbg_adapter.exe from the same build";
        Json d = Json::MakeObject();
        d["agentProtoVer"] = protoVer;
        d["adapterProtoVer"] = kProtocolVersion;
        d["host"] = host;
        d["port"] = port;
        m_diag.Error("session", "protocol_version_mismatch", d);
        m_client->Disconnect();
        if (autoStart) {
            m_client->StopLocalAgent();
        }
        SendResponse(seq, cmd, false, Json::MakeObject(), msg);
        return;
    }

    if (m_diag.IsEnabled()) {
        Json d = Json::MakeObject();
        d["mode"] = cmd;
        d["host"] = host;
        d["port"] = port;
        d["autoStart"] = autoStart;
        d["agentProtoVer"] = protoVer;
        d["agentArch"] = static_cast<uint32_t>(arch);
        d["targetDlls"] = targetDlls;
        d["followChildren"] = followChildren;
        d["stopOnEntry"] = m_stopOnEntry;
        Json spArr = Json::MakeArray();
        for (const auto& s : symPaths) spArr.PushBack(s);
        d["symbolPaths"] = std::move(spArr);
        if (const Json* prog = args.Find("program")) d["program"] = prog->AsString();
        m_diag.Info("session", "agent_connected", d);
    }

    std::string err;
    if (cmd == "launch") {
        std::string program = args.Find("program") ? args.Find("program")->AsString() : "";
        std::string cwd = args.Find("cwd") ? args.Find("cwd")->AsString() : "";
        std::string progArgs;
        if (const Json* a = args.Find("args")) {
            if (a->IsString()) {
                progArgs = a->AsString();
            } else if (a->IsArray()) {
                for (size_t i = 0; i < a->AsArray().size(); ++i) {
                    if (i > 0) progArgs += " ";
                    progArgs += dap_detail::QuoteWin32Arg(a->AsArray()[i].AsString());
                }
            }
        }
        if (program.empty()) {
            SendResponse(seq, cmd, false, Json::MakeObject(), "Missing 'program' in launch configuration");
            return;
        }
        if (!m_client->Launch(program, progArgs, cwd, targetDlls, followChildren, err)) {
            SendResponse(seq, cmd, false, Json::MakeObject(), err);
            return;
        }
    } else {
        uint32_t pid = static_cast<uint32_t>(args.Find("processId") ? args.Find("processId")->AsInt(0) : 0);
        if (pid != 0) {
            if (!m_client->Attach(pid, targetDlls, err)) {
                SendResponse(seq, cmd, false, Json::MakeObject(), err);
                return;
            }
        }
    }

    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_sessionMode = cmd;
    }
    m_terminatedSent = false;
    m_sessionLive = true;
    // B47: a drop between the Launch/Attach RPC and here was handled while the session wasn't live yet.
    if (!m_client->IsConnected()) {
        {
            std::lock_guard<std::mutex> lk(m_evtMtx);
            m_evtQueue.push(QueuedAgentEvent{MsgType{}, {}, true});
        }
        m_evtCv.notify_one();
    }

    SendResponse(seq, cmd, true);
    // Notify VS / client that it may now send setBreakpoints & configurationDone
    SendEvent("initialized");
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleSetBreakpoints(int64_t seq, const Json& args) {
    std::string srcPath;
    if (const Json* src = args.Find("source")) {
        if (const Json* p = src->Find("path")) srcPath = p->AsString();
        else if (const Json* n = src->Find("name")) srcPath = n->AsString();
    }
    std::string key = dap_detail::NormalizePathKey(srcPath);

    // Collect old bound (pid, address) pairs for this source file to remove from agent
    std::vector<std::pair<uint32_t, uint64_t>> oldAddrs;
    // VS resends every BP of the file when any one changes: keep hit counts of BPs whose spec is unchanged.
    std::vector<std::pair<uint32_t, BpCondition>> oldConds;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        auto it = m_sourceBps.find(key);
        if (it != m_sourceBps.end()) {
            for (const auto& bp : it->second) {
                if (bp.cond.Any()) oldConds.emplace_back(bp.requestedLine, bp.cond);
                if (!bp.boundSites.empty()) {
                    for (const auto& s : bp.boundSites) oldAddrs.push_back(s);
                } else if (bp.boundAddress != 0) {
                    oldAddrs.push_back({bp.boundPid, bp.boundAddress});
                }
            }
            it->second.clear();
        }
    }
    for (const auto& [pid, addr] : oldAddrs) {
        m_client->RemoveBreakpoint(pid, addr, /*isInternal=*/false);
    }

    Json bpArray = Json::MakeArray();
    std::vector<PendingSourceBp> newList;

    if (const Json* bps = args.Find("breakpoints"); bps && bps->IsArray()) {
        for (const auto& item : bps->AsArray()) {
            uint32_t reqLine = static_cast<uint32_t>(item.Find("line") ? item.Find("line")->AsInt(0) : 0);
            PendingSourceBp pb{};
            {
                std::lock_guard<std::mutex> lk(m_stateMtx);
                pb.dapId = m_nextDapBpId++;
            }
            pb.sourcePath = srcPath;
            pb.requestedLine = reqLine;
            pb.actualLine = reqLine;
            ParseBpCondition(item, pb.cond);
            for (const auto& [oldLine, oc] : oldConds) {
                if (oldLine == reqLine && oc.SameSpec(pb.cond)) {
                    pb.cond.hitCount = oc.hitCount;
                    break;
                }
            }

            std::string failReason;
            auto sites = Symbols()->ResolveSourceLineAll(srcPath, reqLine);
            if (!sites.empty()) {
                for (const auto& s : sites) {
                    uint32_t agentBpId = 0;
                    if (m_client->SetBreakpoint(s.pid, s.va, false, agentBpId)) {
                        if (!pb.verified) {
                            pb.boundPid = s.pid;
                            pb.boundAddress = s.va;
                            pb.actualLine = s.actualLine;
                            pb.matchedSourcePath = s.matchedSourcePath;
                            pb.viaPathSuffix = s.viaPathSuffix;
                            pb.verified = true;
                        }
                        pb.boundSites.push_back({s.pid, s.va});
                    }
                }
                if (!pb.verified) {
                    failReason = "agent_set_bp_failed";
                }
            } else {
                failReason = "pending_pdb_or_line_not_found";
            }

            if (m_diag.IsEnabled()) {
                Json d = Json::MakeObject();
                d["id"] = pb.dapId;
                d["file"] = std::filesystem::path(srcPath).filename().string();
                d["reqLine"] = reqLine;
                d["actualLine"] = pb.actualLine;
                d["verified"] = pb.verified;
                if (pb.verified) {
                    d["pid"] = pb.boundPid;
                    d["va"] = dap_detail::Hex64(pb.boundAddress);
                    if (pb.actualLine != reqLine) d["snappedDelta"] = static_cast<int64_t>(pb.actualLine) - static_cast<int64_t>(reqLine);
                } else {
                    d["reason"] = failReason;
                }
                m_diag.Info("bp", pb.verified ? "source_bp_bound" : "source_bp_pending", d);
            }

            Json jbp = Json::MakeObject();
            jbp["id"] = pb.dapId;
            jbp["verified"] = pb.verified;
            jbp["line"] = pb.actualLine;
            if (!pb.cond.parseError.empty()) {
                jbp["message"] = pb.cond.parseError;
            } else if (!pb.verified) {
                jbp["message"] = "Pending target DLL load";
            } else if (pb.viaPathSuffix && !pb.matchedSourcePath.empty()) {
                jbp["message"] = "bound via path suffix: " + pb.matchedSourcePath;
            }
            bpArray.PushBack(std::move(jbp));
            newList.push_back(std::move(pb));
        }
    }

    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_sourceBps[key] = std::move(newList);
    }

    Json body = Json::MakeObject();
    body["breakpoints"] = std::move(bpArray);
    SendResponse(seq, "setBreakpoints", true, body);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleSetFunctionBreakpoints(int64_t seq, const Json& args) {
    std::vector<std::pair<uint32_t, uint64_t>> oldAddrs;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        for (const auto& fb : m_funcBps) {
            if (fb.boundAddress != 0) oldAddrs.push_back({fb.boundPid, fb.boundAddress});
        }
        m_funcBps.clear();
    }
    for (const auto& [pid, addr] : oldAddrs) {
        m_client->RemoveBreakpoint(pid, addr);
    }

    Json bpArray = Json::MakeArray();
    std::vector<PendingFuncBp> newList;

    if (const Json* bps = args.Find("breakpoints"); bps && bps->IsArray()) {
        for (const auto& item : bps->AsArray()) {
            std::string name = item.Find("name") ? item.Find("name")->AsString() : "";
            PendingFuncBp fb{};
            {
                std::lock_guard<std::mutex> lk(m_stateMtx);
                fb.dapId = m_nextDapBpId++;
            }
            fb.name = name;
            ParseBpCondition(item, fb.cond);

            uint32_t targetPid = 0;
            uint64_t va = 0;
            if (!name.empty() && Symbols()->ResolveFunction(name, targetPid, va)) {
                uint32_t agentBpId = 0;
                if (m_client->SetBreakpoint(targetPid, va, false, agentBpId)) {
                    fb.boundPid = targetPid;
                    fb.boundAddress = va;
                    fb.verified = true;
                }
            }

            Json jbp = Json::MakeObject();
            jbp["id"] = fb.dapId;
            jbp["verified"] = fb.verified;
            if (!fb.cond.parseError.empty()) {
                jbp["message"] = fb.cond.parseError;
            } else if (!fb.verified) {
                jbp["message"] = "Pending target DLL load";
            }
            bpArray.PushBack(std::move(jbp));
            newList.push_back(std::move(fb));
        }
    }

    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_funcBps = std::move(newList);
    }

    Json body = Json::MakeObject();
    body["breakpoints"] = std::move(bpArray);
    SendResponse(seq, "setFunctionBreakpoints", true, body);
}

template <AdapterTraits Traits>
bool DapServerT<Traits>::TryArmEntryPointBreakpoint(uint32_t pid, bool requireTargetExe) {
    uint64_t entryVA = 0;
    bool isTargetExe = false;
    if (!Symbols()->ResolveEntryPoint(pid, MakeReadMemForPid(pid), entryVA, isTargetExe)) {
        return false;
    }
    if (requireTargetExe && !isTargetExe) {
        return false;
    }
    uint32_t bpId = 0;
    if (!m_client->SetBreakpoint(pid, entryVA, true, bpId)) {
        return false;
    }
    std::lock_guard<std::mutex> lk(m_stateMtx);
    m_entryBpPid = pid;
    m_entryBpAddr = entryVA;
    if (m_diag.IsEnabled()) {
        Json d = Json::MakeObject();
        d["pid"] = pid;
        d["va"] = dap_detail::Hex64(entryVA);
        d["isTargetExe"] = isTargetExe;
        m_diag.Info("bp", "entry_bp_armed", d);
    }
    return true;
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleConfigurationDone(int64_t seq) {
    bool waitingAtEntry = false;
    bool stopOnEntry = false;
    bool followChildren = true;
    uint32_t entryPid = 0;
    uint32_t entryTid = 0;

    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_configDone = true;
        if (m_waitingForConfigDoneAtEntry) {
            m_waitingForConfigDoneAtEntry = false;
            waitingAtEntry = true;
            stopOnEntry = m_stopOnEntry;
            followChildren = m_followChildren;
            entryPid = m_entryPid;
            entryTid = m_entryThreadId;
        }
    }

    SendResponse(seq, "configurationDone", true);

    // Ensure any pending breakpoints in already-loaded root EXE / static DLLs are bound before resuming Entry!
    RebindAllPendingBreakpoints();

    if (waitingAtEntry) {
        if (stopOnEntry) {
            // If root EXE is a target EXE (or we're not following a launcher's children), arm main()/AddressOfEntryPoint.
            // If root EXE is a launcher (not in targetDlls & followChildren=true), let it run and stop at the child target EXE's entry!
            if (TryArmEntryPointBreakpoint(entryPid, /*requireTargetExe=*/followChildren)) {
                m_client->Continue(entryTid);
            } else if (followChildren) {
                m_client->Continue(entryTid);
            } else {
                Json body = Json::MakeObject();
                body["reason"] = "step";
                body["description"] = "Stopped at entry point";
                body["threadId"] = entryTid;
                body["allThreadsStopped"] = true;
                SendEvent("stopped", body);
            }
        } else {
            m_client->Continue(entryTid);
        }
    }
}

template <AdapterTraits Traits>
void DapServerT<Traits>::ClearStoppedCaches() {
    {
        std::lock_guard<std::mutex> lk(m_memCacheMtx);
        m_memPageCache.clear();
    }
    std::lock_guard<std::mutex> lk(m_stateMtx);
    m_cachedRegsByTid.clear();
    m_framesById.clear();
    m_localsScopeToFrame.clear();
    m_regsScopeToFrame.clear();
    m_nextFrameId = 1;
    m_nextScopeRef = 1;
    Symbols()->ResetVariableHandles();
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleThreads(int64_t seq) {
    std::vector<ThreadInfo> threads;
    m_client->ListThreads(threads);

    uint32_t firstPid = threads.empty() ? 0 : threads[0].pid;
    bool multiProc = false;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        for (const auto& t : threads) {
            m_threadToPid[t.threadId] = t.pid;
            if (t.pid != firstPid) multiProc = true;
        }
    }

    Json arr = Json::MakeArray();
    for (const auto& t : threads) {
        Json jt = Json::MakeObject();
        jt["id"] = t.threadId;
        jt["name"] = multiProc ? ("[PID " + std::to_string(t.pid) + "] Thread " + std::to_string(t.threadId))
                               : ("Thread " + std::to_string(t.threadId));
        arr.PushBack(std::move(jt));
    }
    Json body = Json::MakeObject();
    body["threads"] = std::move(arr);
    SendResponse(seq, "threads", true, body);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleModules(int64_t seq, const Json& args) {
    int64_t startModule = args.Find("startModule") ? args.Find("startModule")->AsInt(0) : 0;
    int64_t moduleCount = args.Find("moduleCount") ? args.Find("moduleCount")->AsInt(0) : 0;
    if (startModule < 0) startModule = 0;

    std::vector<TrackedModule> snap;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        snap = m_loadedModules;
    }

    Json arr = Json::MakeArray();
    const size_t beginIdx = std::min<size_t>(static_cast<size_t>(startModule), snap.size());
    const size_t endIdx = (moduleCount > 0)
                              ? std::min<size_t>(beginIdx + static_cast<size_t>(moduleCount), snap.size())
                              : snap.size();
    for (size_t i = beginIdx; i < endIdx; ++i) {
        const auto& tm = snap[i];
        Json jm = Json::MakeObject();
        jm["id"] = std::to_string(tm.info.pid) + ":" + dap_detail::Hex64(tm.info.baseAddress);
        jm["name"] = tm.info.dllName;
        jm["path"] = tm.info.dllName;
        jm["addressRange"] = dap_detail::Hex64(tm.info.baseAddress);
        jm["isUserCode"] = (tm.info.isTarget != 0);
        jm["pid"] = tm.info.pid;
        jm["baseAddress"] = dap_detail::Hex64(tm.info.baseAddress);
        jm["imageSize"] = tm.info.imageSize;
        if (tm.pdbLoaded) {
            jm["symbolStatus"] = "matched";
            jm["symbolFilePath"] = tm.pdbPath;
        } else if (tm.guidChecked && (!tm.guidMatched || !tm.ageMatched)) {
            jm["symbolStatus"] = "pdb mismatch (GUID/age)";
            if (!tm.pdbPath.empty()) jm["symbolFilePath"] = tm.pdbPath;
            jm["expectedGuid"] = tm.expectedGuid;
            jm["actualGuid"] = tm.actualGuid;
            jm["expectedAge"] = tm.expectedAge;
            jm["actualAge"] = tm.actualAge;
        } else {
            jm["symbolStatus"] = "no pdb";
        }
        if (!tm.info.pdbPath.empty()) jm["codeViewPdb"] = tm.info.pdbPath;
        arr.PushBack(std::move(jm));
    }

    Json body = Json::MakeObject();
    body["modules"] = std::move(arr);
    body["totalModules"] = static_cast<int64_t>(snap.size());
    SendResponse(seq, "modules", true, body);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleReadMemory(int64_t seq, const Json& args) {
    // B50: VS (DebugAdapterHost) sends readMemory shapes the 1.0.13 handler rejected with "Invalid memoryReference
    // or count". Accept a numeric memoryReference and surrounding whitespace, and answer count 0 with an empty read
    // (valid per DAP) instead of an error.
    const Json* refJ = args.Find("memoryReference");
    std::string refStr;
    uint64_t baseAddr = 0;
    bool refOk = false;
    if (refJ && refJ->IsNumber()) {
        baseAddr = static_cast<uint64_t>(refJ->IsInt() ? refJ->AsInt(0) : static_cast<int64_t>(refJ->AsDouble(0)));
        refStr = dap_detail::Hex64(baseAddr);
        refOk = true;
    } else if (refJ && refJ->IsString()) {
        refStr = refJ->AsString();
        const size_t b = refStr.find_first_not_of(" \t");
        const size_t e = refStr.find_last_not_of(" \t");
        const std::string trimmed = (b == std::string::npos) ? std::string() : refStr.substr(b, e - b + 1);
        if (!trimmed.empty()) {
            char* endp = nullptr;
            baseAddr = std::strtoull(trimmed.c_str(), &endp, 0);
            refOk = endp && *endp == '\0';
        }
    }
    if (!refOk) {
        SendResponse(seq, "readMemory", false, Json::MakeObject(),
                     "Could not parse memoryReference: '" + (refJ ? (refJ->IsString() ? refStr : refJ->Dump()) : std::string("<missing>")) + "'");
        return;
    }
    const int64_t offset = args.Find("offset") ? args.Find("offset")->AsInt(0) : 0;
    const int64_t countRaw = args.Find("count") ? args.Find("count")->AsInt(0) : 0;
    const uint64_t addr = static_cast<uint64_t>(static_cast<int64_t>(baseAddr) + offset);
    if (countRaw <= 0) {
        Json body = Json::MakeObject();
        body["address"] = dap_detail::Hex64(addr);
        body["unreadableBytes"] = static_cast<int64_t>(0);
        body["data"] = std::string();
        SendResponse(seq, "readMemory", true, body);
        return;
    }
    const uint32_t count = static_cast<uint32_t>(std::min<int64_t>(countRaw, 65536));
    uint32_t pid = 0;
    if (const Json* p = args.Find("pid"); p && p->IsNumber()) {
        pid = static_cast<uint32_t>(p->AsInt(0));
    }
    if (pid == 0) {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        pid = m_lastStoppedPid;
    }
    if (pid == 0) {
        SendResponse(seq, "readMemory", false, Json::MakeObject(), "No active process for readMemory");
        return;
    }

    std::vector<uint8_t> data;
    bool ok = m_client->ReadMemory(pid, addr, count, data);
    if (!ok && data.empty()) {
        SendResponse(seq, "readMemory", false, Json::MakeObject(),
                     "Unreadable memory at " + dap_detail::Hex64(addr));
        return;
    }

    Json body = Json::MakeObject();
    body["address"] = dap_detail::Hex64(addr);
    body["unreadableBytes"] = static_cast<int64_t>(count > data.size() ? count - data.size() : 0);
    body["data"] = dap_detail::Base64Encode(data);
    SendResponse(seq, "readMemory", true, body);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleStackTrace(int64_t seq, const Json& args) {
    uint32_t tid = static_cast<uint32_t>(args.Find("threadId") ? args.Find("threadId")->AsInt(0) : 0);
    int maxFrames = static_cast<int>(args.Find("levels") ? args.Find("levels")->AsInt(20) : 20);
    if (maxFrames <= 0) maxFrames = 32;

    uint32_t pid = LookupPidForThread(tid);
    Registers regs{};
    if (!GetRegsCached(tid, regs)) {
        Json body = Json::MakeObject();
        body["stackFrames"] = Json::MakeArray();
        body["totalFrames"] = 0;
        SendResponse(seq, "stackTrace", true, body);
        return;
    }

    auto unwound = Symbols()->UnwindStack(pid, regs, MakeReadMemForPid(pid), maxFrames);
    struct DisplayLoc {
        bool valid = false;
        std::string file;
        uint32_t line = 0;
    };
    std::vector<DisplayLoc> displayLocs;
    displayLocs.reserve(unwound.size());
    for (const auto& uf : unwound) {
        DisplayLoc dl{};
        dl.valid = uf.loc.valid;
        dl.file = uf.loc.sourceFile;
        dl.line = uf.loc.line;
        if (dl.valid && dap_detail::IsHiddenLine(dl.line)) {
            // B46: never show MSVC hidden sentinel lines (0xF00F00 / 0xFEEFEE) in stackTrace.
            // Snap to the nearest preceding real line in the same function, or omit source/line.
            dl.valid = false;
            dl.file.clear();
            dl.line = 0;
            if constexpr (requires { m_symbols.FindPreviousRealLine(pid, uint64_t{}, uint64_t{}, dl.file, dl.line); }) {
                const uint64_t queryVA = (uf.scopeVA != 0) ? uf.scopeVA : uf.rip;
                std::string prevFile;
                uint32_t prevLine = 0;
                if (Symbols()->FindPreviousRealLine(pid, queryVA, uf.loc.funcStartVA, prevFile, prevLine) &&
                    !prevFile.empty() && prevLine != 0 && !dap_detail::IsHiddenLine(prevLine)) {
                    dl.file = std::move(prevFile);
                    dl.line = prevLine;
                    dl.valid = true;
                }
            }
        }
        displayLocs.push_back(std::move(dl));
    }

    Json framesArr = Json::MakeArray();

    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        for (size_t i = 0; i < unwound.size(); ++i) {
            const auto& uf = unwound[i];
            const auto& dl = displayLocs[i];
            uint32_t fid = m_nextFrameId++;
            CachedFrame cf{};
            cf.frameId = fid;
            cf.pid = pid;
            cf.threadId = tid;
            cf.frame = uf;
            cf.localsScopeRef = m_nextScopeRef++;
            cf.regsScopeRef = m_nextScopeRef++;
            m_localsScopeToFrame[cf.localsScopeRef] = fid;
            m_regsScopeToFrame[cf.regsScopeRef] = fid;
            m_framesById[fid] = cf;

            Json jf = Json::MakeObject();
            jf["id"] = fid;
            jf["name"] = uf.loc.functionName.empty() ? dap_detail::Hex64(uf.rip) : uf.loc.functionName;
            jf["line"] = dl.valid ? static_cast<int64_t>(dl.line) : int64_t(0);
            jf["column"] = dl.valid ? int64_t(1) : int64_t(0);
            jf["instructionPointerReference"] = dap_detail::Hex64(uf.rip);
            if (dl.valid) {
                Json src = Json::MakeObject();
                src["name"] = std::filesystem::path(dl.file).filename().string();
                src["path"] = dl.file;
                jf["source"] = std::move(src);
            }
            framesArr.PushBack(std::move(jf));
        }
    }

    Json body = Json::MakeObject();
    body["stackFrames"] = std::move(framesArr);
    body["totalFrames"] = static_cast<int64_t>(unwound.size());
    SendResponse(seq, "stackTrace", true, body);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleScopes(int64_t seq, const Json& args) {
    uint32_t fid = static_cast<uint32_t>(args.Find("frameId") ? args.Find("frameId")->AsInt(0) : 0);
    Json scopesArr = Json::MakeArray();

    std::lock_guard<std::mutex> lk(m_stateMtx);
    auto it = m_framesById.find(fid);
    if (it != m_framesById.end()) {
        Json locals = Json::MakeObject();
        locals["name"] = "Locals";
        locals["variablesReference"] = it->second.localsScopeRef;
        locals["expensive"] = false;
        scopesArr.PushBack(std::move(locals));

        Json regs = Json::MakeObject();
        regs["name"] = Arch::ScopeName();
        if constexpr (requires { Arch::ForEachArm64EcDisplayRegister(it->second.frame.regs, [](const RegisterDisplayEntry&) {}); }) {
            if (it->second.frame.arm64) regs["name"] = "Registers (ARM64EC)";
        }
        regs["variablesReference"] = it->second.regsScopeRef;
        regs["expensive"] = false;
        scopesArr.PushBack(std::move(regs));
    }

    Json body = Json::MakeObject();
    body["scopes"] = std::move(scopesArr);
    SendResponse(seq, "scopes", true, body);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleVariables(int64_t seq, const Json& args) {
    uint32_t ref = static_cast<uint32_t>(args.Find("variablesReference") ? args.Find("variablesReference")->AsInt(0) : 0);
    const bool hex = dap_detail::WantsHex(args);
    valfmt::ScopedHexDisplay hexScope(hex);
    Json varsArr = Json::MakeArray();

    bool isLocals = false;
    bool isRegs = false;
    CachedFrame cf{};

    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        if (auto it = m_localsScopeToFrame.find(ref); it != m_localsScopeToFrame.end()) {
            isLocals = true;
            cf = m_framesById[it->second];
        } else if (auto rit = m_regsScopeToFrame.find(ref); rit != m_regsScopeToFrame.end()) {
            isRegs = true;
            cf = m_framesById[rit->second];
        }
    }

    auto appendVar = [&](const VariableView& v) {
        Json jv = Json::MakeObject();
        jv["name"] = v.name;
        jv["value"] = v.value;
        jv["type"] = v.typeName;
        jv["variablesReference"] = v.variablesReference;
        if (v.address != 0) jv["memoryReference"] = dap_detail::Hex64(v.address);
        varsArr.PushBack(std::move(jv));
    };

    if (isLocals) {
        std::vector<VariableView> locals;
        if (cf.localsComputed && cf.cachedLocalsHex == hex) {
            locals = cf.cachedLocals;
        } else {
            locals = Symbols()->GetFrameLocals(cf.frame, MakeReadMemForPid(cf.pid));
            std::lock_guard<std::mutex> lk(m_stateMtx);
            if (auto it = m_framesById.find(cf.frameId); it != m_framesById.end()) {
                it->second.localsComputed = true;
                it->second.cachedLocalsHex = hex;
                it->second.cachedLocals = locals;
            }
        }
        for (const auto& v : locals) appendVar(v);
    } else if (isRegs) {
        auto emitReg = [&](const RegisterDisplayEntry& entry) {
            Json jv = Json::MakeObject();
            jv["name"] = entry.name;
            jv["value"] = (entry.hexBytes == 4)
                              ? dap_detail::Hex32(static_cast<uint32_t>(entry.value))
                              : dap_detail::Hex64(entry.value);
            jv["type"] = entry.typeName;
            jv["variablesReference"] = 0;
            varsArr.PushBack(std::move(jv));
        };
        bool shown = false;
        if constexpr (requires { Arch::ForEachArm64EcDisplayRegister(cf.frame.regs, emitReg); }) {
            if (cf.frame.arm64) {
                Arch::ForEachArm64EcDisplayRegister(cf.frame.regs, emitReg);
                shown = true;
            }
        }
        if (!shown) Arch::ForEachDisplayRegister(cf.frame.regs, emitReg);
    } else if (ref >= 1000) {
        uint32_t activePid = Symbols()->GetExpandableHandlePid(ref);
        if (activePid == 0) {
            std::lock_guard<std::mutex> lk(m_stateMtx);
            activePid = m_lastStoppedPid;
        }
        auto children = Symbols()->ExpandVariableHandle(ref, MakeReadMemForPid(activePid));
        for (const auto& v : children) appendVar(v);
    }

    Json body = Json::MakeObject();
    body["variables"] = std::move(varsArr);
    SendResponse(seq, "variables", true, body);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleEvaluate(int64_t seq, const Json& args) {
    std::string expr = args.Find("expression") ? args.Find("expression")->AsString() : "";
    uint32_t fid = static_cast<uint32_t>(args.Find("frameId") ? args.Find("frameId")->AsInt(0) : 0);
    const bool hex = dap_detail::WantsHex(args);
    valfmt::ScopedHexDisplay hexScope(hex);

    CachedFrame cf{};
    bool hasFrame = false;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        auto it = m_framesById.find(fid);
        if (it != m_framesById.end()) {
            cf = it->second;
            hasFrame = true;
        }
    }

    if (!hasFrame) {
        SendResponse(seq, "evaluate", false, Json::MakeObject(), "No active frame");
        return;
    }

    if (!cf.localsComputed || cf.cachedLocalsHex != hex) {
        auto locals = Symbols()->GetFrameLocals(cf.frame, MakeReadMemForPid(cf.pid));
        cf.localsComputed = true;
        cf.cachedLocalsHex = hex;
        cf.cachedLocals = locals;
        std::lock_guard<std::mutex> lk(m_stateMtx);
        if (auto it = m_framesById.find(cf.frameId); it != m_framesById.end()) {
            it->second.localsComputed = true;
            it->second.cachedLocalsHex = hex;
            it->second.cachedLocals = std::move(locals);
        }
    }

    VariableView res{};
    if (!Symbols()->EvaluateExpression(cf.frame, expr, MakeReadMemForPid(cf.pid), res, &cf.cachedLocals)) {
        SendResponse(seq, "evaluate", false, Json::MakeObject(), "Could not evaluate: " + expr);
        return;
    }

    Json body = Json::MakeObject();
    body["result"] = res.value;
    body["type"] = res.typeName;
    body["variablesReference"] = res.variablesReference;
    if (res.address != 0) body["memoryReference"] = dap_detail::Hex64(res.address);
    SendResponse(seq, "evaluate", true, body);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleContinue(int64_t seq, const Json& args) {
    uint32_t tid = static_cast<uint32_t>(args.Find("threadId") ? args.Find("threadId")->AsInt(0) : 0);
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_stepMode = StepMode::None;
        if (tid == 0) tid = m_lastStoppedThreadId;
    }
    ClearStoppedCaches();

    Json body = Json::MakeObject();
    body["allThreadsContinued"] = true;
    SendResponse(seq, "continue", true, body);
    m_client->Continue(tid);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleNext(int64_t seq, const Json& args) {
    uint32_t tid = static_cast<uint32_t>(args.Find("threadId") ? args.Find("threadId")->AsInt(0) : 0);
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        if (tid == 0) tid = m_lastStoppedThreadId;
    }

    uint32_t pid = LookupPidForThread(tid);
    Registers regs{};
    if (!GetRegsCached(tid, regs)) {
        SendResponse(seq, "next", false, Json::MakeObject(), "GetRegs failed");
        return;
    }

    SourceLocation loc = Symbols()->ResolveAddress(pid, Arch::GetIp(regs));
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_stepMode = StepMode::StepOver;
        m_stepPid = pid;
        m_stepThreadId = tid;
        m_stepStartFile = loc.sourceFile;
        m_stepStartLine = loc.line;
        m_stepStartSp = Arch::GetSp(regs);
        m_stepStartFuncVA = loc.funcStartVA;
        m_tempStepBpAddr = 0;
        m_stepCount = 0;
        m_stepStartTime = std::chrono::steady_clock::now();
    }

    ClearStoppedCaches();
    SendResponse(seq, "next", true);
    StartLineStep(pid, tid, Arch::GetIp(regs), /*stepOver=*/true);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleStepIn(int64_t seq, const Json& args) {
    uint32_t tid = static_cast<uint32_t>(args.Find("threadId") ? args.Find("threadId")->AsInt(0) : 0);
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        if (tid == 0) tid = m_lastStoppedThreadId;
    }

    uint32_t pid = LookupPidForThread(tid);
    Registers regs{};
    if (!GetRegsCached(tid, regs)) {
        SendResponse(seq, "stepIn", false, Json::MakeObject(), "GetRegs failed");
        return;
    }

    SourceLocation loc = Symbols()->ResolveAddress(pid, Arch::GetIp(regs));
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_stepMode = StepMode::StepIn;
        m_stepPid = pid;
        m_stepThreadId = tid;
        m_stepStartFile = loc.sourceFile;
        m_stepStartLine = loc.line;
        m_stepStartSp = Arch::GetSp(regs);
        m_stepStartFuncVA = loc.funcStartVA;
        m_tempStepBpAddr = 0;
        m_stepCount = 0;
        m_stepStartTime = std::chrono::steady_clock::now();
    }

    ClearStoppedCaches();
    SendResponse(seq, "stepIn", true);
    StartLineStep(pid, tid, Arch::GetIp(regs), /*stepOver=*/false);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleStepOut(int64_t seq, const Json& args) {
    uint32_t tid = static_cast<uint32_t>(args.Find("threadId") ? args.Find("threadId")->AsInt(0) : 0);
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        if (tid == 0) tid = m_lastStoppedThreadId;
    }

    uint32_t pid = LookupPidForThread(tid);
    Registers regs{};
    if (!GetRegsCached(tid, regs)) {
        SendResponse(seq, "stepOut", false, Json::MakeObject(), "GetRegs failed");
        return;
    }

    auto frames = Symbols()->UnwindStack(pid, regs, MakeReadMemForPid(pid), 2);
    if (frames.size() < 2 || frames[1].rip == 0) {
        SendResponse(seq, "stepOut", false, Json::MakeObject(), "Cannot determine caller return address");
        return;
    }

    uint64_t retAddr = frames[1].rip;
    uint32_t bpId = 0;
    if (!m_client->SetBreakpoint(pid, retAddr, true, bpId)) {
        SendResponse(seq, "stepOut", false, Json::MakeObject(), "Failed to set stepOut breakpoint");
        return;
    }

    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_stepMode = StepMode::StepOut;
        m_stepPid = pid;
        m_stepThreadId = tid;
        m_stepStartSp = Arch::GetSp(regs);
        // ARM64 BL pushes nothing: at a callee's first instruction SP already equals the caller's SP, so the
        // x64 rule "real return has SP above the start SP" cannot work. Compare with the unwound caller SP.
        m_stepOutCallerSp = frames[0].arm64 ? frames[1].rsp : 0;
        m_tempStepBpAddr = retAddr;
        m_stepCount = 0;
        m_stepStartTime = std::chrono::steady_clock::now();
    }

    ClearStoppedCaches();
    SendResponse(seq, "stepOut", true);
    m_client->Continue(tid);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandlePause(int64_t seq) {
    m_client->Pause();
    SendResponse(seq, "pause", true);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleTerminateOrDisconnect(int64_t seq, const std::string& cmd, const Json& args) {
    bool terminate = (cmd == "terminate") ||
                     (args.Find("terminateDebuggee") ? args.Find("terminateDebuggee")->AsBool(true) : true);
    if (m_client && m_client->IsConnected()) {
        if (terminate) {
            m_client->Terminate();
        } else {
            m_client->Detach();
        }
    }
    SendResponse(seq, cmd, true);
    if (cmd == "disconnect") {
        m_sessionLive = false;
        m_client->Disconnect();
        if (m_client) { m_client->StopLocalAgent(); }
        m_running = false;
    }
}

// --- Agent event worker (runs off TcpClient's reader thread so RPCs never deadlock) ---

template <AdapterTraits Traits>
void DapServerT<Traits>::EnqueueAgentEvent(MsgType type, const std::vector<uint8_t>& payload) {
    // B49: write agent diag records from the reader thread, so they reach the flight recorder even while the event
    // worker is blocked (e.g. in an RPC the agent never answers); the worker only does their DAP side effects.
    if (type == MsgType::EvtDiagLog && m_diag.IsEnabled()) {
        ByteReader r(payload);
        uint8_t lvlRaw = 0;
        std::string comp, msg, details;
        if (r.ReadU8(lvlRaw) && r.ReadString(comp) && r.ReadString(msg) && r.ReadString(details)) {
            const char* lvlStr = (lvlRaw == 2) ? "err" : (lvlRaw == 1 ? "warn" : "info");
            Json parsed;
            if (!details.empty()) {
                if (!Json::Parse(details, parsed)) {
                    parsed = Json::MakeObject();
                    parsed["raw"] = details;
                }
            }
            m_diag.Write(comp.empty() ? "agent" : comp.c_str(), lvlStr, msg, parsed);
        }
    }
    {
        std::lock_guard<std::mutex> lk(m_evtMtx);
        m_evtQueue.push(QueuedAgentEvent{type, payload});
    }
    m_evtCv.notify_one();
}

template <AdapterTraits Traits>
void DapServerT<Traits>::EventWorkerLoop() {
    while (!m_evtShutdown) {
        QueuedAgentEvent ev{};
        {
            std::unique_lock<std::mutex> lk(m_evtMtx);
            m_evtCv.wait(lk, [&] { return !m_evtQueue.empty() || m_evtShutdown.load(); });
            if (m_evtShutdown) break;
            ev = std::move(m_evtQueue.front());
            m_evtQueue.pop();
        }
        if (ev.connectionLost) {
            HandleAgentConnectionLost();
            continue;
        }
        ProcessAgentEvent(ev);
    }
}

template <AdapterTraits Traits>
void DapServerT<Traits>::RebindAllPendingBreakpoints() {
    std::vector<PendingSourceBp> toResolveSrc;
    std::vector<PendingFuncBp> toResolveFunc;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        for (const auto& [k, list] : m_sourceBps) {
            for (const auto& bp : list) {
                // Re-check all source BPs on module load so shared .hpp inline functions & multi-child DLLs also bind!
                toResolveSrc.push_back(bp);
            }
        }
        for (const auto& fb : m_funcBps) {
            if (!fb.verified) toResolveFunc.push_back(fb);
        }
    }

    for (auto& bp : toResolveSrc) {
        auto sites = Symbols()->ResolveSourceLineAll(bp.sourcePath, bp.requestedLine);
        bool newlyVerified = false;
        uint32_t primaryLine = bp.actualLine;
        std::string primaryMatchedPath = bp.matchedSourcePath;
        bool primaryViaSuffix = bp.viaPathSuffix;
        for (const auto& s : sites) {
            bool alreadyBound = false;
            for (const auto& ex : bp.boundSites) {
                if (ex.first == s.pid && ex.second == s.va) { alreadyBound = true; break; }
            }
            if (alreadyBound) continue;

            uint32_t agentBpId = 0;
            if (m_client->SetBreakpoint(s.pid, s.va, false, agentBpId)) {
                {
                    std::lock_guard<std::mutex> lk(m_stateMtx);
                    auto& list = m_sourceBps[dap_detail::NormalizePathKey(bp.sourcePath)];
                    for (auto& entry : list) {
                        if (entry.dapId == bp.dapId) {
                            if (!entry.verified) {
                                entry.boundPid = s.pid;
                                entry.boundAddress = s.va;
                                entry.actualLine = s.actualLine;
                                entry.matchedSourcePath = s.matchedSourcePath;
                                entry.viaPathSuffix = s.viaPathSuffix;
                                entry.verified = true;
                                newlyVerified = true;
                                primaryLine = s.actualLine;
                                primaryMatchedPath = s.matchedSourcePath;
                                primaryViaSuffix = s.viaPathSuffix;
                            }
                            entry.boundSites.push_back({s.pid, s.va});
                            break;
                        }
                    }
                }
                if (m_diag.IsEnabled()) {
                    Json d = Json::MakeObject();
                    d["id"] = bp.dapId;
                    d["file"] = std::filesystem::path(bp.sourcePath).filename().string();
                    d["reqLine"] = bp.requestedLine;
                    d["actualLine"] = s.actualLine;
                    d["pid"] = s.pid;
                    d["va"] = dap_detail::Hex64(s.va);
                    m_diag.Info("bp", "deferred_bp_rebound", d);
                }
            }
        }
        if (newlyVerified) {
            Json evBody = Json::MakeObject();
            evBody["reason"] = "changed";
            Json jbp = Json::MakeObject();
            jbp["id"] = bp.dapId;
            jbp["verified"] = true;
            jbp["line"] = primaryLine;
            if (!bp.cond.parseError.empty()) {
                jbp["message"] = bp.cond.parseError;
            } else if (primaryViaSuffix && !primaryMatchedPath.empty()) {
                jbp["message"] = "bound via path suffix: " + primaryMatchedPath;
            }
            evBody["breakpoint"] = std::move(jbp);
            SendEvent("breakpoint", evBody);
        }
    }

    for (auto& fb : toResolveFunc) {
        uint32_t targetPid = 0;
        uint64_t va = 0;
        if (Symbols()->ResolveFunction(fb.name, targetPid, va)) {
            uint32_t agentBpId = 0;
            if (m_client->SetBreakpoint(targetPid, va, false, agentBpId)) {
                {
                    std::lock_guard<std::mutex> lk(m_stateMtx);
                    for (auto& entry : m_funcBps) {
                        if (entry.dapId == fb.dapId) {
                            entry.boundPid = targetPid;
                            entry.boundAddress = va;
                            entry.verified = true;
                            break;
                        }
                    }
                }
                if (m_diag.IsEnabled()) {
                    Json d = Json::MakeObject();
                    d["id"] = fb.dapId;
                    d["func"] = fb.name;
                    d["pid"] = targetPid;
                    d["va"] = dap_detail::Hex64(va);
                    m_diag.Info("bp", "deferred_func_bp_rebound", d);
                }
                Json evBody = Json::MakeObject();
                evBody["reason"] = "changed";
                Json jbp = Json::MakeObject();
                jbp["id"] = fb.dapId;
                jbp["verified"] = true;
                if (!fb.cond.parseError.empty()) jbp["message"] = fb.cond.parseError;
                evBody["breakpoint"] = std::move(jbp);
                SendEvent("breakpoint", evBody);
            }
        }
    }
}

template <AdapterTraits Traits>
void DapServerT<Traits>::ProcessAgentEvent(const QueuedAgentEvent& ev) {
    ByteReader r(ev.payload);

    switch (ev.type) {
    case MsgType::EvtModuleLoad: {
        ModuleInfo mod{};
        if (r.ReadModuleInfo(mod)) {
            PdbLoadReport rep{};
            bool pdbLoaded = Symbols()->OnModuleLoad(mod, MakeReadMemForPid(mod.pid), &rep);
            {
                std::lock_guard<std::mutex> lk(m_stateMtx);
                TrackedModule tm{};
                tm.info = mod;
                tm.pdbLoaded = pdbLoaded;
                tm.pdbPath = rep.resolvedPdbPath;
                tm.guidChecked = rep.guidChecked;
                tm.guidMatched = rep.guidMatched;
                tm.ageMatched = rep.ageMatched;
                tm.expectedGuid = rep.expectedGuid;
                tm.actualGuid = rep.actualGuid;
                tm.expectedAge = rep.expectedAge;
                tm.actualAge = rep.actualAge;
                tm.rejectedPdbs = rep.rejectedPdbs;
                auto it = std::find_if(m_loadedModules.begin(), m_loadedModules.end(), [&](const TrackedModule& x) {
                    return x.info.pid == mod.pid && x.info.baseAddress == mod.baseAddress;
                });
                if (it != m_loadedModules.end()) *it = std::move(tm);
                else m_loadedModules.push_back(std::move(tm));
            }
            if (m_diag.IsEnabled() && (mod.isTarget || m_diag.IsVerbose())) {
                Json d = Json::MakeObject();
                d["pid"] = mod.pid;
                d["dll"] = mod.dllName;
                d["base"] = dap_detail::Hex64(mod.baseAddress);
                d["size"] = mod.imageSize;
                d["target"] = (mod.isTarget != 0);
                d["pdbLoaded"] = pdbLoaded;
                d["pdataCount"] = static_cast<int64_t>(rep.pdataCount);
                if (!rep.resolvedPdbPath.empty()) d["pdbPath"] = rep.resolvedPdbPath;
                if (rep.diaHresult != 0) d["diaHresult"] = dap_detail::Hex32(rep.diaHresult);
                if (rep.rejectedPdbs != 0) d["pdbRejected"] = rep.rejectedPdbs;
                if (rep.guidChecked) {
                    d["guidMatched"] = rep.guidMatched;
                    d["ageMatched"] = rep.ageMatched;
                    if (!rep.guidMatched || !rep.ageMatched) {
                        d["expectedGuid"] = rep.expectedGuid;
                        d["actualGuid"] = rep.actualGuid;
                        d["expectedAge"] = rep.expectedAge;
                        d["actualAge"] = rep.actualAge;
                    }
                }
                if (mod.isTarget && !pdbLoaded) {
                    Json sp = Json::MakeArray();
                    for (const auto& s : rep.searchedPaths) sp.PushBack(s);
                    d["searchedPaths"] = std::move(sp);
                }
                const char* lvl = "info";
                if (mod.isTarget && (!pdbLoaded || (rep.guidChecked && (!rep.guidMatched || !rep.ageMatched)))) {
                    lvl = "warn";
                }
                m_diag.Write("pdb", lvl,
                             (rep.guidChecked && (!rep.guidMatched || !rep.ageMatched))
                                 ? "pdb_guid_mismatch"
                                 : (pdbLoaded ? "pdb_loaded" : "module_loaded"),
                             d);
            }
            if (mod.isTarget) {
                std::string suffix = pdbLoaded ? " (PDB loaded)" : " (PDB NOT FOUND)";
                if (!pdbLoaded && rep.guidChecked && (!rep.guidMatched || !rep.ageMatched)) {
                    // B31: the mismatching PDB is NOT used (it would give wrong lines/locals)
                    suffix = " (PDB REJECTED: GUID/Age mismatch with " + rep.resolvedPdbPath +
                             "; running without symbols. Rebuild, or point symbolPaths at the matching PDB)";
                }
                Json outBody = Json::MakeObject();
                outBody["category"] = "console";
                outBody["output"] = "[wine-dbg] Loaded target module (pid=" + std::to_string(mod.pid) + "): " +
                                    mod.dllName + " @ " + dap_detail::Hex64(mod.baseAddress) + suffix + "\n";
                SendEvent("output", outBody);
            }
        }
        break;
    }

    case MsgType::EvtModuleUnload: {
        uint32_t pid = 0;
        uint64_t base = 0;
        uint32_t imgSize = 0;
        if (r.ReadU32(pid) && r.ReadU64(base)) {
            r.ReadU32(imgSize);
            Symbols()->OnModuleUnload(pid, base);

            // Reset breakpoints bound inside the unloaded DLL so reloading re-binds them cleanly!
            std::lock_guard<std::mutex> lk(m_stateMtx);
            m_loadedModules.erase(
                std::remove_if(m_loadedModules.begin(), m_loadedModules.end(),
                               [&](const TrackedModule& x) {
                                   return x.info.pid == pid && x.info.baseAddress == base;
                               }),
                m_loadedModules.end());
            // The agent purged the one-shot stopOnEntry BP with the module; forget it too so the next
            // target image (e.g. the real child after a transient mapping in the launcher) gets armed.
            if (m_entryBpAddr != 0 && m_entryBpPid == pid &&
                (imgSize == 0 || (m_entryBpAddr >= base && m_entryBpAddr < base + imgSize))) {
                m_entryBpAddr = 0;
                m_entryBpPid = 0;
            }
            for (auto& [k, list] : m_sourceBps) {
                for (auto& bp : list) {
                    bp.boundSites.erase(
                        std::remove_if(bp.boundSites.begin(), bp.boundSites.end(),
                                       [&](const std::pair<uint32_t, uint64_t>& s) {
                                           return s.first == pid &&
                                                  (imgSize == 0 || (s.second >= base && s.second < base + imgSize));
                                       }),
                        bp.boundSites.end());
                    if (bp.boundSites.empty()) {
                        if (bp.verified && bp.boundPid == pid &&
                            (imgSize == 0 || (bp.boundAddress >= base && bp.boundAddress < base + imgSize))) {
                            bp.verified = false;
                            bp.boundAddress = 0;
                            bp.boundPid = 0;
                        }
                    } else {
                        bp.boundPid = bp.boundSites[0].first;
                        bp.boundAddress = bp.boundSites[0].second;
                    }
                }
            }
            for (auto& fb : m_funcBps) {
                if (fb.verified && fb.boundPid == pid &&
                    (imgSize == 0 || (fb.boundAddress >= base && fb.boundAddress < base + imgSize))) {
                    fb.verified = false;
                    fb.boundAddress = 0;
                    fb.boundPid = 0;
                }
            }
        }
        break;
    }

    case MsgType::EvtStopped: {
        StoppedInfo stop{};
        uint32_t reasonRaw = 0;
        if (r.ReadU32(reasonRaw) && r.ReadU32(stop.pid) && r.ReadU32(stop.threadId) && r.ReadU64(stop.address) &&
            r.ReadU32(stop.exceptionCode) && r.ReadU8(stop.isFirstChance)) {
            r.ReadU64(stop.excParam0);
            r.ReadU64(stop.excParam1);
            if (r.ReadU8(stop.hasRegs) && stop.hasRegs) {
                r.ReadBytes(&stop.regs, sizeof(stop.regs));
            }
            stop.reason = static_cast<StopReason>(reasonRaw);
            HandleAgentStopped(stop);
        }
        break;
    }

    case MsgType::EvtProcessExit: {
        uint32_t exitCode = 0;
        r.ReadU32(exitCode);
        if (m_diag.IsEnabled()) {
            Json d = Json::MakeObject();
            d["exitCode"] = exitCode;
            m_diag.Info("session", "exit", d);
        }
        // B36: VS's DebugAdapterHost parses exitCode as Int32, so NTSTATUS/HRESULT exit codes >= 0x80000000
        // (0xC0000135 DLL not found, 0x80070057 E_INVALIDARG) sent unsigned make it show a conversion error
        // instead of ending the session. Send the signed value, as GetExitCodeProcess callers usually print it.
        Json exitBody = Json::MakeObject();
        exitBody["exitCode"] = static_cast<int64_t>(static_cast<int32_t>(exitCode));
        SendEvent("exited", exitBody);
        m_terminatedSent = true;
        SendEvent("terminated");
        break;
    }

    case MsgType::EvtOutput: {
        std::string text;
        if (r.ReadString(text)) {
            Json outBody = Json::MakeObject();
            outBody["category"] = "stdout";
            outBody["output"] = text;
            SendEvent("output", outBody);
        }
        break;
    }

    case MsgType::EvtDiagLog: {
        uint8_t lvlRaw = 0;
        std::string comp, msg, details;
        if (r.ReadU8(lvlRaw) && r.ReadString(comp) && r.ReadString(msg) && r.ReadString(details)) {
            // The flight-recorder record was already written by EnqueueAgentEvent (B49).
            if (msg == "debugger_only_exception" && (comp.empty() || comp == "agent")) {
                Json info;
                if (!details.empty() && Json::Parse(details, info) && info.IsObject()) {
                    Json outBody = Json::MakeObject();
                    outBody["category"] = "console";
                    outBody["output"] = dap_detail::FormatDebuggerOnlyExceptionLine(info);
                    SendEvent("output", outBody);
                }
            }
            if (msg == "agent_info" && (comp.empty() || comp == "agent")) {
                Json info;
                if (!details.empty() && Json::Parse(details, info) && info.IsObject()) {
                    Json outBody = Json::MakeObject();
                    outBody["category"] = "console";
                    outBody["output"] = dap_detail::FormatAgentInfoLine(info);
                    SendEvent("output", outBody);
                }
            }
        }
        break;
    }

    default:
        break;
    }
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleAgentStopped(const StoppedInfo& stop) {
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_lastStoppedPid = stop.pid;
        m_lastStoppedThreadId = stop.threadId;
        if (stop.threadId != 0 && stop.pid != 0) {
            m_threadToPid[stop.threadId] = stop.pid;
        }
        if (stop.hasRegs && stop.threadId != 0) {
            m_cachedRegsByTid[stop.threadId] = stop.regs;
        }
    }

    if (m_diag.IsEnabled() && stop.reason != StopReason::TargetDllLoaded) {
        Json d = Json::MakeObject();
        d["reason"] = std::string(StopReasonName(stop.reason));
        d["pid"] = stop.pid;
        d["tid"] = stop.threadId;
        d["rip"] = dap_detail::Hex64(stop.address);
        if (stop.hasRegs) d["rsp"] = dap_detail::Hex64(Arch::GetSp(stop.regs));
        if (stop.exceptionCode != 0) {
            d["excCode"] = dap_detail::Hex32(stop.exceptionCode);
            d["firstChance"] = (stop.isFirstChance != 0);
        }
        m_diag.Write("step", stop.reason == StopReason::Exception ? "warn" : "info", "agent_stopped", d);
    }

    // 1. Initial OS loader breakpoint: hold until DAP client sends configurationDone
    if (stop.reason == StopReason::Entry) {
        bool alreadyConfigured = false;
        bool stopOnEntry = false;
        bool followChildren = true;
        {
            std::lock_guard<std::mutex> lk(m_stateMtx);
            alreadyConfigured = m_configDone;
            stopOnEntry = m_stopOnEntry;
            followChildren = m_followChildren;
            if (!alreadyConfigured) {
                m_waitingForConfigDoneAtEntry = true;
                m_entryPid = stop.pid;
                m_entryThreadId = stop.threadId;
            }
        }
        if (alreadyConfigured) {
            RebindAllPendingBreakpoints();
            if (stopOnEntry) {
                if (TryArmEntryPointBreakpoint(stop.pid, /*requireTargetExe=*/followChildren)) {
                    m_client->Continue(stop.threadId);
                } else if (followChildren) {
                    m_client->Continue(stop.threadId);
                } else {
                    Json body = Json::MakeObject();
                    body["reason"] = "step";
                    body["description"] = "Stopped at entry point";
                    body["threadId"] = stop.threadId;
                    body["allThreadsStopped"] = true;
                    SendEvent("stopped", body);
                }
            } else {
                m_client->Continue(stop.threadId);
            }
        }
        return;
    }

    // 2. Target DLL or child target EXE just loaded: bind all pending breakpoints before DllMain/main runs, then resume!
    if (stop.reason == StopReason::TargetDllLoaded) {
        RebindAllPendingBreakpoints();
        bool shouldArmChildEntry = false;
        {
            std::lock_guard<std::mutex> lk(m_stateMtx);
            shouldArmChildEntry = m_stopOnEntry && !m_entryStopTriggered && m_entryBpAddr == 0;
        }
        if (shouldArmChildEntry) {
            TryArmEntryPointBreakpoint(stop.pid, /*requireTargetExe=*/true);
        }
        m_client->Continue(stop.threadId);
        return;
    }

    // 2b. Check if we hit our one-shot stopOnEntry breakpoint (main / WinMain / AddressOfEntryPoint)
    if (stop.reason == StopReason::InternalBreakpoint || stop.reason == StopReason::Breakpoint) {
        uint32_t entryBpPid = 0;
        uint64_t entryBpAddr = 0;
        {
            std::lock_guard<std::mutex> lk(m_stateMtx);
            entryBpPid = m_entryBpPid;
            entryBpAddr = m_entryBpAddr;
        }
        if (entryBpAddr != 0 && stop.pid == entryBpPid && stop.address == entryBpAddr) {
            m_client->RemoveBreakpoint(entryBpPid, entryBpAddr, /*isInternal=*/true);
            {
                std::lock_guard<std::mutex> lk(m_stateMtx);
                m_entryBpPid = 0;
                m_entryBpAddr = 0;
                m_entryStopTriggered = true;
            }
            if (stop.reason == StopReason::InternalBreakpoint) {
                Json body = Json::MakeObject();
                body["reason"] = "step";
                body["description"] = "Stopped at entry point";
                body["threadId"] = stop.threadId;
                body["allThreadsStopped"] = true;
                SendEvent("stopped", body);
                return;
            }
            // If co-located with a user BP, fall through to report "breakpoint" with the user BP intact!
        }
    }

    // 3. Handle source-level stepping state machine
    StepMode curStep = StepMode::None;
    uint32_t stepPid = 0;
    uint32_t stepTid = 0;
    std::string startFile;
    uint32_t startLine = 0;
    uint64_t startRsp = 0;
    uint64_t stepOutCallerSp = 0;
    uint64_t startFuncVA = 0;
    uint64_t tempBp = 0;
    int stepCount = 0;
    std::chrono::steady_clock::time_point stepStartTime{};
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        curStep = m_stepMode;
        stepStartTime = m_stepStartTime;
        stepPid = m_stepPid;
        stepTid = m_stepThreadId;
        startFile = m_stepStartFile;
        startLine = m_stepStartLine;
        startRsp = m_stepStartSp;
        stepOutCallerSp = m_stepOutCallerSp;
        startFuncVA = m_stepStartFuncVA;
        tempBp = m_tempStepBpAddr;
        stepCount = ++m_stepCount;
    }

    if (curStep != StepMode::None &&
        (stop.reason == StopReason::SingleStep || stop.reason == StopReason::InternalBreakpoint)) {
        // If another thread hit our temporary return breakpoint, keep tempBp armed and let Continue step past it!
        if (stop.reason == StopReason::InternalBreakpoint && tempBp != 0 && stop.threadId != stepTid) {
            ClearStoppedCaches();
            m_client->Continue(stop.threadId);
            return;
        }

        Registers regs{};
        bool gotRegs = GetRegsCached(stepTid, regs);

        // In recursive StepOut, inner frames return to the exact same retAddr with Arch::GetSp(regs) <= startRsp.
        // Keep tempBp armed and let Continue single-step past + re-arm until we unwind above startRsp!
        if (stop.reason == StopReason::InternalBreakpoint && curStep == StepMode::StepOut &&
            tempBp != 0 && gotRegs &&
            (stepOutCallerSp != 0 ? Arch::GetSp(regs) < stepOutCallerSp : Arch::GetSp(regs) <= startRsp)) {
            ClearStoppedCaches();
            m_client->Continue(stop.threadId);
            return;
        }

        if (stop.reason == StopReason::InternalBreakpoint && tempBp != 0) {
            m_client->RemoveBreakpoint(stepPid, tempBp, /*isInternal=*/true);
            std::lock_guard<std::mutex> lk(m_stateMtx);
            m_tempStepBpAddr = 0;
        }

        // B33: a line may legitimately need far more than 256 agent round trips (long one-line loops).
        // Keep re-issuing while the thread is still on the start line, bounded by wall-clock time so a
        // line that never finishes (e.g. `while (!flag) {}`) still hands control back to the user.
        bool budgetExhausted = false;
        auto withinLineBudget = [&] {
            bool ok = stepCount < kMaxLineStepReissues &&
                      (m_stepTimeBudget.count() == 0 ||
                       std::chrono::steady_clock::now() - stepStartTime < m_stepTimeBudget);
            if (!ok) budgetExhausted = true;
            return ok;
        };

        if (gotRegs) {
            SourceLocation loc = Symbols()->ResolveAddress(stepPid, Arch::GetIp(regs));

            if (curStep == StepMode::StepOut) {
                std::lock_guard<std::mutex> lk(m_stateMtx);
                m_stepMode = StepMode::None;
            } else if (curStep == StepMode::StepOver) {
                bool hasStartLine = !startFile.empty() && startLine != 0;
                if (hasStartLine) {
                    bool outsideStartFunc = (loc.funcStartVA != startFuncVA || !loc.valid ||
                                             (startFuncVA != 0 && Arch::GetIp(regs) == startFuncVA));
                    bool enteredCallee = (Arch::GetSp(regs) < startRsp) && outsideStartFunc;
                    bool checkArm64EntryCallee = (Arch::GetSp(regs) == startRsp) && outsideStartFunc;
                    if (enteredCallee || checkArm64EntryCallee) {
                        // B45: Unwind 2 frames to locate the return address (handles ARM64EC where BL uses LR
                        // instead of [SP], as well as x64 callees that already adjusted SP in their prolog).
                        uint64_t retAddr = 0;
                        bool isArm64 = false;
                        auto frames = Symbols()->UnwindStack(stepPid, regs, MakeReadMemForPid(stepPid), 2);
                        if (!frames.empty()) {
                            isArm64 = frames[0].arm64;
                            if (frames.size() >= 2 && frames[1].rip != 0) {
                                if (enteredCallee ||
                                    (isArm64 && startFuncVA != 0 && frames[1].loc.funcStartVA == startFuncVA)) {
                                    retAddr = frames[1].rip;
                                }
                            }
                        }
                        if (retAddr == 0 && enteredCallee && !isArm64) {
                            std::vector<uint8_t> retBuf;
                            if (m_client->ReadMemory(stepPid, Arch::GetSp(regs), 8, retBuf) && retBuf.size() == 8) {
                                std::memcpy(&retAddr, retBuf.data(), 8);
                            }
                        }
                        uint32_t bpId = 0;
                        if (retAddr != 0 && m_client->SetBreakpoint(stepPid, retAddr, true, bpId)) {
                            {
                                std::lock_guard<std::mutex> lk(m_stateMtx);
                                m_tempStepBpAddr = retAddr;
                            }
                            ClearStoppedCaches();
                            m_client->Continue(stepTid);
                            return;
                        }
                    }

                    bool lineChanged = loc.valid && !dap_detail::IsHiddenLine(loc.line) &&
                                       (loc.line != startLine || loc.sourceFile != startFile);
                    bool leftFunc = (Arch::GetSp(regs) > startRsp);
                    if (!lineChanged && !leftFunc && withinLineBudget()) {
                        ClearStoppedCaches();
                        StartLineStep(stepPid, stepTid, Arch::GetIp(regs), /*stepOver=*/true);
                        return;
                    }
                }
                std::lock_guard<std::mutex> lk(m_stateMtx);
                m_stepMode = StepMode::None;
            } else if (curStep == StepMode::StepIn) {
                bool hasStartLine = !startFile.empty() && startLine != 0;
                bool lineChanged = loc.valid && !dap_detail::IsHiddenLine(loc.line) &&
                                   (loc.line != startLine || loc.sourceFile != startFile);
                if (hasStartLine && !lineChanged && withinLineBudget()) {
                    // ARM64EC StepIn shortcut (§5.2): when stepping into an indirect call / exit thunk
                    // (__os_arm64x_check_icall*), x11 holds the resolved callee target. Plant a one-shot
                    // internal BP directly at x11 instead of single-stepping ~20 thunk instructions.
                    if constexpr (requires(uint64_t& out) { Arch::Arm64EcGpr(regs, 11u, out); }) {
                        uint64_t icallTarget = 0;
                        if (dap_detail::IsArm64EcIcallCheckThunk(loc.functionName) &&
                            Arch::Arm64EcGpr(regs, 11u, icallTarget) &&
                            icallTarget >= 0x10000ULL && icallTarget < 0x0000800000000000ULL &&
                            icallTarget != Arch::GetIp(regs)) {
                            uint32_t bpId = 0;
                            if (m_client->SetBreakpoint(stepPid, icallTarget, /*isInternal=*/true, bpId)) {
                                {
                                    std::lock_guard<std::mutex> lk(m_stateMtx);
                                    m_tempStepBpAddr = icallTarget;
                                }
                                if (m_diag.IsEnabled()) {
                                    Json d = Json::MakeObject();
                                    d["pid"] = stepPid;
                                    d["tid"] = stepTid;
                                    d["thunk"] = loc.functionName;
                                    d["from"] = dap_detail::Hex64(Arch::GetIp(regs));
                                    d["targetX11"] = dap_detail::Hex64(icallTarget);
                                    m_diag.Info("step", "arm64ec_icall_shortcut", d);
                                }
                                ClearStoppedCaches();
                                m_client->Continue(stepTid);
                                return;
                            }
                        }
                    }
                    ClearStoppedCaches();
                    StartLineStep(stepPid, stepTid, Arch::GetIp(regs), /*stepOver=*/false);
                    return;
                }
                std::lock_guard<std::mutex> lk(m_stateMtx);
                m_stepMode = StepMode::None;
            }
        } else {
            std::lock_guard<std::mutex> lk(m_stateMtx);
            m_stepMode = StepMode::None;
        }

        if (budgetExhausted) {
            double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - stepStartTime).count();
            Json d = Json::MakeObject();
            d["pid"] = stepPid;
            d["tid"] = stop.threadId;
            d["line"] = startLine;
            d["reissues"] = stepCount;
            d["elapsed_s"] = std::round(secs * 10.0) / 10.0;
            m_diag.Warn("step", "line_step_budget_exhausted", d);
            Json outBody = Json::MakeObject();
            outBody["category"] = "console";
            char buf[160];
            std::snprintf(buf, sizeof(buf),
                          "[wine-dbg] Step stopped inside line %u: still executing after %.1f s. Step again to continue.\n",
                          startLine, secs);
            outBody["output"] = std::string(buf);
            SendEvent("output", outBody);
        }
        Json body = Json::MakeObject();
        body["reason"] = "step";
        body["threadId"] = stop.threadId;
        body["allThreadsStopped"] = true;
        SendEvent("stopped", body);
        return;
    }

    // Conditional breakpoints, hit counts and logpoints: a hit that doesn't satisfy them never reaches VS.
    std::string condError;
    if (stop.reason == StopReason::Breakpoint && !ShouldReportUserBreakpoint(stop, condError)) {
        if (curStep != StepMode::None && tempBp != 0 && stop.address == tempBp && stop.threadId == stepTid) {
            // Co-located with our own step breakpoint: the step has arrived; let the step logic decide.
            StoppedInfo asStep = stop;
            asStep.reason = StopReason::InternalBreakpoint;
            HandleAgentStopped(asStep);
            return;
        }
        ResumeAfterFilteredHit(stop);
        return;
    }
    if (!condError.empty()) {
        Json outBody = Json::MakeObject();
        outBody["category"] = "stderr";
        outBody["output"] = "[wine-dbg] " + condError + "\n";
        SendEvent("output", outBody);
    }

    // Any real breakpoint / pause / exception cancels active step mode
    if (tempBp != 0) {
        m_client->RemoveBreakpoint(stepPid, tempBp, /*isInternal=*/true);
    }
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_stepMode = StepMode::None;
        m_tempStepBpAddr = 0;
    }

    std::string dapReason = "breakpoint";
    std::string description;
    std::string text;
    uint32_t reportThreadId = stop.threadId;
    switch (stop.reason) {
    case StopReason::Breakpoint: dapReason = "breakpoint"; break;
    case StopReason::SingleStep: dapReason = "step"; break;
    case StopReason::Pause: {
        dapReason = "pause";
        // DebugBreakProcess injects a temporary ntdll!DbgBreakPoint thread;
        // 1) Prefer a thread whose top RIP is directly inside a target DLL/EXE.
        // 2) Fallback: pick a thread whose call stack unwinds through a target DLL/EXE (e.g., deadlocked in WaitForSingleObject).
        std::vector<ThreadInfo> threads;
        // B49: choosing the focus thread is best-effort, so it must never keep `stopped` from VS. An agent call that
        // doesn't answer (seen once on the phone: Break All never stopped) is cut off after kFocusCallMs, and the
        // whole selection after kFocusBudgetMs; VS then shows the best thread found so far.
        constexpr int kFocusCallMs = 1500;
        constexpr int64_t kFocusBudgetMs = 2500;
        const auto focusT0 = std::chrono::steady_clock::now();
        auto focusElapsedMs = [&] {
            return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - focusT0)
                .count();
        };
        auto callListThreads = [&](std::vector<ThreadInfo>& out) {
            if constexpr (requires { m_client->ListThreads(out, kFocusCallMs); }) {
                return m_client->ListThreads(out, kFocusCallMs);
            } else {
                return m_client->ListThreads(out);
            }
        };
        auto callGetRegs = [&](uint32_t tid, Registers& regs) {
            if constexpr (requires { m_client->GetRegs(tid, regs, kFocusCallMs); }) {
                return m_client->GetRegs(tid, regs, kFocusCallMs);
            } else {
                return m_client->GetRegs(tid, regs);
            }
        };
        // Breadcrumbs ("step" records are always flushed): the last pause_focus record names the thread and stage.
        auto focusCrumb = [&](uint32_t tid, const char* stage) {
            if (!m_diag.IsEnabled()) return;
            Json d = Json::MakeObject();
            d["tid"] = tid;
            d["stage"] = stage;
            m_diag.Info("step", "pause_focus", d);
        };
        uint32_t slowTid = 0;
        const char* slowStage = nullptr;
        auto timedCall = [&](uint32_t tid, const char* stage, auto&& fn) {
            const int64_t before = focusElapsedMs();
            const bool ok = fn();
            if (!ok && focusElapsedMs() - before >= kFocusCallMs) {
                slowTid = tid;
                slowStage = stage;
            }
            return ok;
        };
        focusCrumb(stop.threadId, "list_threads");
        const bool listed = timedCall(stop.threadId, "list_threads", [&] { return callListThreads(threads); });
        uint32_t stackMatchTid = 0;
        if (listed) {
            for (const auto& t : threads) {
                if (t.pid != stop.pid || t.threadId == stop.threadId) continue;
                if (focusElapsedMs() >= kFocusBudgetMs) {
                    slowTid = t.threadId;
                    slowStage = "budget";
                    break;
                }
                Registers regs{};
                focusCrumb(t.threadId, "get_regs");
                if (!timedCall(t.threadId, "get_regs", [&] { return callGetRegs(t.threadId, regs); })) {
                    if (slowStage) break;  // the agent is stuck on this thread; later calls would queue behind it
                    continue;
                }
                focusCrumb(t.threadId, "resolve");
                SourceLocation loc = Symbols()->ResolveAddress(t.pid, Arch::GetIp(regs));
                if (loc.valid) {
                    reportThreadId = t.threadId;
                    std::lock_guard<std::mutex> lk(m_stateMtx);
                    m_lastStoppedThreadId = reportThreadId;
                    m_threadToPid[reportThreadId] = t.pid;
                    m_cachedRegsByTid[reportThreadId] = regs;
                    break;
                }
                if (stackMatchTid == 0) {
                    focusCrumb(t.threadId, "unwind");
                    auto frames = Symbols()->UnwindStack(t.pid, regs, MakeReadMemForPid(t.pid), 8);
                    for (const auto& fr : frames) {
                        if (fr.loc.valid) {
                            stackMatchTid = t.threadId;
                            std::lock_guard<std::mutex> lk(m_stateMtx);
                            m_cachedRegsByTid[t.threadId] = regs;
                            break;
                        }
                    }
                }
            }
        }
        if (reportThreadId == stop.threadId && stackMatchTid != 0) {
            reportThreadId = stackMatchTid;
            std::lock_guard<std::mutex> lk(m_stateMtx);
            m_lastStoppedThreadId = reportThreadId;
            m_threadToPid[reportThreadId] = stop.pid;
        }
        if (slowStage) {
            const int64_t elapsed = focusElapsedMs();
            if (m_diag.IsEnabled()) {
                Json d = Json::MakeObject();
                d["tid"] = slowTid;
                d["stage"] = slowStage;
                d["elapsed_ms"] = elapsed;
                d["focusedTid"] = reportThreadId;
                m_diag.Warn("step", "pause_focus_timeout", d);
            }
            Json outBody = Json::MakeObject();
            outBody["category"] = "console";
            outBody["output"] = "[wine-dbg] Break All: the agent didn't answer for thread " + std::to_string(slowTid) +
                                " (" + slowStage + ", " + std::to_string(elapsed) + " ms); showing thread " +
                                std::to_string(reportThreadId) + ". Stack/locals of other threads may be slow.\n";
            SendEvent("output", outBody);
        }
        if (m_diag.IsEnabled()) {
            Json d = Json::MakeObject();
            d["breakTid"] = stop.threadId;
            d["focusedTid"] = reportThreadId;
            d["threadCount"] = static_cast<int64_t>(threads.size());
            m_diag.Info("step", "pause_thread_focus", d);
        }
        break;
    }
    case StopReason::Exception: {
        dapReason = "exception";
        std::string chanceStr = stop.isFirstChance ? "First-chance" : "Unhandled";
        switch (stop.exceptionCode) {
        case 0xC0000005u: {
            const char* op = (stop.excParam0 == 0) ? "reading" : (stop.excParam0 == 1 ? "writing" : "executing");
            description = "Access Violation";
            text = chanceStr + " Access Violation (" + dap_detail::Hex32(stop.exceptionCode) + ") " + op +
                   " location " + dap_detail::Hex64(stop.excParam1) + " at RIP=" + dap_detail::Hex64(stop.address);
            break;
        }
        case 0xC0000094u:
            description = "Integer Divide by Zero";
            text = chanceStr + " Integer Divide by Zero (" + dap_detail::Hex32(stop.exceptionCode) + ") at RIP=" + dap_detail::Hex64(stop.address);
            break;
        case 0xC00000FDu:
            description = "Stack Overflow";
            text = chanceStr + " Stack Overflow (" + dap_detail::Hex32(stop.exceptionCode) + ") at RIP=" + dap_detail::Hex64(stop.address);
            break;
        case 0xC000001Du:
            description = "Illegal Instruction";
            text = chanceStr + " Illegal Instruction (" + dap_detail::Hex32(stop.exceptionCode) + ") at RIP=" + dap_detail::Hex64(stop.address);
            break;
        default:
            description = "Exception " + dap_detail::Hex32(stop.exceptionCode);
            text = chanceStr + " Exception " + dap_detail::Hex32(stop.exceptionCode) + " at RIP=" + dap_detail::Hex64(stop.address);
            break;
        }
        Json outBody = Json::MakeObject();
        outBody["category"] = "stderr";
        outBody["output"] = "[wine-dbg] " + text + "\n";
        SendEvent("output", outBody);
        break;
    }
    default:
        dapReason = "breakpoint";
        break;
    }

    Json body = Json::MakeObject();
    body["reason"] = dapReason;
    body["threadId"] = reportThreadId;
    body["allThreadsStopped"] = true;
    if (!description.empty()) {
        body["description"] = description;
    }
    if (!text.empty()) {
        body["text"] = text;
    }
    SendEvent("stopped", body);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::ParseBpCondition(const Json& item, BpCondition& out) {
    auto str = [&](const char* k) -> std::string {
        const Json* j = item.Find(k);
        return (j && j->IsString()) ? j->AsString() : std::string();
    };
    auto blank = [](const std::string& v) {
        for (char c : v) {
            if (!std::isspace(static_cast<unsigned char>(c))) return false;
        }
        return true;
    };
    out = BpCondition{};
    out.condition = str("condition");
    out.hitCondition = str("hitCondition");
    out.logMessage = str("logMessage");
    if (blank(out.condition)) out.condition.clear();
    if (blank(out.hitCondition)) out.hitCondition.clear();
    if (!out.condition.empty()) {
        std::string err;
        if (!out.expr.Parse(out.condition, err)) out.parseError = "Condition error: " + err;
    }
    if (!out.hitCondition.empty()) {
        std::string err;
        if (!out.hit.Parse(out.hitCondition, err) && out.parseError.empty()) out.parseError = "Hit count error: " + err;
    }
    if (!out.logMessage.empty()) out.logSegments = cond::ParseLogMessage(out.logMessage);
}

template <AdapterTraits Traits>
bool DapServerT<Traits>::ResolveConditionName(const UnwoundFrame& frame, const std::vector<VariableView>& locals,
                                              const std::string& path, cond::Value& out, std::string& err) {
    VariableView v{};
    if (!Symbols()->EvaluateExpression(frame, path, MakeReadMemForPid(frame.pid), v, &locals)) {
        err = "'" + path + "' not found";
        return false;
    }
    if (!v.hasRaw) {
        err = "'" + path + "' is not a scalar (" + (v.value.empty() ? v.typeName : v.value) + ")";
        return false;
    }
    if (v.isFloat) {
        out = cond::Value::Float(v.f);
    } else {
        const uint8_t size = v.rawSize ? v.rawSize : 8;
        out = v.isSigned ? cond::Value::Int(static_cast<int64_t>(v.raw), size) : cond::Value::UInt(v.raw, size);
    }
    return true;
}

template <AdapterTraits Traits>
bool DapServerT<Traits>::ShouldReportUserBreakpoint(const StoppedInfo& stop, std::string& outError) {
    struct Match {
        bool isFunc = false;
        uint32_t dapId = 0;
        std::string where;
        BpCondition cond;  // snapshot (Expression is shared, cheap to copy)
    };
    std::vector<Match> matches;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        for (const auto& [key, list] : m_sourceBps) {
            for (const auto& bp : list) {
                bool at = (bp.boundPid == stop.pid && bp.boundAddress == stop.address);
                for (const auto& site : bp.boundSites) at = at || (site.first == stop.pid && site.second == stop.address);
                if (!at) continue;
                Match m;
                m.dapId = bp.dapId;
                m.where = std::filesystem::path(bp.sourcePath).filename().string() + ":" + std::to_string(bp.actualLine);
                m.cond = bp.cond;
                matches.push_back(std::move(m));
            }
        }
        for (const auto& fb : m_funcBps) {
            if (fb.boundPid != stop.pid || fb.boundAddress != stop.address) continue;
            Match m;
            m.isFunc = true;
            m.dapId = fb.dapId;
            m.where = fb.name;
            m.cond = fb.cond;
            matches.push_back(std::move(m));
        }
    }
    // Unknown site, or any plain BP at this address: stop (a plain BP always wins).
    if (matches.empty()) return true;
    for (const auto& m : matches) {
        if (!m.cond.Any()) return true;
    }

    Registers regs{};
    bool gotRegs = stop.hasRegs ? (regs = stop.regs, true) : GetRegsCached(stop.threadId, regs);
    UnwoundFrame frame{};
    bool haveFrame = false;
    std::vector<VariableView> locals;
    bool localsReady = false;
    auto ensureFrame = [&]() -> bool {
        if (haveFrame) return true;
        if (!gotRegs) return false;
        auto frames = Symbols()->UnwindStack(stop.pid, regs, MakeReadMemForPid(stop.pid), 1);
        if (frames.empty()) return false;
        frame = frames[0];
        haveFrame = true;
        return true;
    };
    auto ensureLocals = [&]() -> bool {
        if (!ensureFrame()) return false;
        if (!localsReady) {
            locals = Symbols()->GetFrameLocals(frame, MakeReadMemForPid(stop.pid));
            localsReady = true;
        }
        return true;
    };
    cond::ResolveFn resolve = [&](const std::string& path, cond::Value& out, std::string& err) -> bool {
        if (!ensureLocals()) {
            err = "no frame";
            return false;
        }
        return ResolveConditionName(frame, locals, path, out, err);
    };

    bool report = false;
    for (auto& m : matches) {
        const auto t0 = std::chrono::steady_clock::now();
        bool stopThis = false;
        bool passed = true;  // condition satisfied
        std::string err = m.cond.parseError;
        if (err.empty() && m.cond.expr.Valid()) {
            cond::Value v;
            if (m.cond.expr.Evaluate(resolve, v, err)) passed = v.Truthy();
        }
        uint64_t hits = 0;
        uint64_t evals = 0;
        if (err.empty() && passed) {
            std::lock_guard<std::mutex> lk(m_stateMtx);
            auto bump = [&](BpCondition& c) {
                hits = ++c.hitCount;
                evals = ++c.evalCount;
            };
            if (m.isFunc) {
                for (auto& fb : m_funcBps) {
                    if (fb.dapId == m.dapId) bump(fb.cond);
                }
            } else {
                for (auto& [key, list] : m_sourceBps) {
                    for (auto& bp : list) {
                        if (bp.dapId == m.dapId) bump(bp.cond);
                    }
                }
            }
        } else {
            std::lock_guard<std::mutex> lk(m_stateMtx);
            for (auto& [key, list] : m_sourceBps) {
                for (auto& bp : list) {
                    if (bp.dapId == m.dapId) evals = ++bp.cond.evalCount;
                }
            }
            for (auto& fb : m_funcBps) {
                if (fb.dapId == m.dapId) evals = ++fb.cond.evalCount;
            }
        }

        if (!err.empty()) {
            // Like the VS native engine: a broken condition stops, with the reason.
            stopThis = true;
            if (!outError.empty()) outError += "\n[wine-dbg] ";
            outError += "Breakpoint condition error at " + m.where + ": " + err;
        } else if (passed && m.cond.hit.ShouldStop(hits)) {
            if (!m.cond.logMessage.empty()) {
                std::string text;
                for (const auto& seg : m.cond.logSegments) {
                    if (!seg.isExpr) {
                        text += seg.text;
                        continue;
                    }
                    VariableView vv{};
                    std::string e;
                    cond::Value cv;
                    if (ensureLocals() &&
                        Symbols()->EvaluateExpression(frame, seg.text, MakeReadMemForPid(stop.pid), vv, &locals)) {
                        text += vv.value;
                    } else if (cond::EvaluateText(seg.text, resolve, cv, e)) {
                        text += cv.ToString();
                    } else {
                        text += "<error: " + (e.empty() ? seg.text : e) + ">";
                    }
                }
                Json outBody = Json::MakeObject();
                outBody["category"] = "console";
                outBody["output"] = text + "\n";
                SendEvent("output", outBody);
            } else {
                stopThis = true;
            }
        }
        report = report || stopThis;

        if (m_diag.IsEnabled() && (evals <= 10 || evals % 1000 == 0 || !err.empty())) {
            Json d = Json::MakeObject();
            d["id"] = m.dapId;
            d["where"] = m.where;
            d["tid"] = stop.threadId;
            d["evals"] = static_cast<int64_t>(evals);
            d["hits"] = static_cast<int64_t>(hits);
            d["stop"] = stopThis;
            d["us"] = static_cast<int64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                               std::chrono::steady_clock::now() - t0).count());
            if (!err.empty()) d["error"] = err;
            m_diag.Write("bp", err.empty() ? "info" : "warn", "condition", d);
        }
    }
    return report;
}

template <AdapterTraits Traits>
void DapServerT<Traits>::ResumeAfterFilteredHit(const StoppedInfo& stop) {
    StepMode curStep = StepMode::None;
    uint32_t stepPid = 0, stepTid = 0;
    std::string startFile;
    uint32_t startLine = 0;
    uint64_t startRsp = 0, startFuncVA = 0, tempBp = 0;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        curStep = m_stepMode;
        stepPid = m_stepPid;
        stepTid = m_stepThreadId;
        startFile = m_stepStartFile;
        startLine = m_stepStartLine;
        startRsp = m_stepStartSp;
        startFuncVA = m_stepStartFuncVA;
        tempBp = m_tempStepBpAddr;
    }

    // Nothing in progress, or the step is carried by our own internal BP (StepOut / callee return), which the
    // agent leaves armed: just continue past the user BP.
    if (curStep == StepMode::None || tempBp != 0) {
        ClearStoppedCaches();
        m_client->Continue(stop.threadId);
        return;
    }

    // An agent-side StepRange was in flight; the agent cancelled it when the BP trapped. Rebuild it.
    Registers sregs{};
    bool got = (stop.threadId == stepTid && stop.hasRegs) ? (sregs = stop.regs, true) : m_client->GetRegs(stepTid, sregs);
    if (!got) {
        {
            std::lock_guard<std::mutex> lk(m_stateMtx);
            m_stepMode = StepMode::None;
        }
        m_diag.Warn("step", "filtered_bp_step_lost", Json::MakeObject());
        ClearStoppedCaches();
        m_client->Continue(stop.threadId);
        return;
    }

    const uint64_t ip = Arch::GetIp(sregs);
    if (curStep == StepMode::StepOver && startFuncVA != 0) {
        // Inside a callee of the stepping frame (e.g. F10 over a call whose body holds a false-condition BP):
        // finish the step-over with a return BP in the stepping frame, as for an adapter-detected callee.
        auto frames = Symbols()->UnwindStack(stepPid, sregs, MakeReadMemForPid(stepPid), 16);
        const bool inStartFrame = !frames.empty() && frames[0].loc.funcStartVA == startFuncVA &&
                                  frames[0].rsp >= startRsp;
        if (!inStartFrame) {
            for (size_t k = 1; k < frames.size(); ++k) {
                if (frames[k].rip == 0) break;
                if (frames[k].loc.funcStartVA == startFuncVA && frames[k].rsp >= startRsp) {
                    uint32_t bpId = 0;
                    if (m_client->SetBreakpoint(stepPid, frames[k].rip, /*isInternal=*/true, bpId)) {
                        {
                            std::lock_guard<std::mutex> lk(m_stateMtx);
                            m_tempStepBpAddr = frames[k].rip;
                        }
                        if (m_diag.IsEnabled()) {
                            Json d = Json::MakeObject();
                            d["tid"] = stepTid;
                            d["retBp"] = dap_detail::Hex64(frames[k].rip);
                            d["depth"] = static_cast<int64_t>(k);
                            m_diag.Info("step", "filtered_bp_step_resume_return", d);
                        }
                        ClearStoppedCaches();
                        m_client->Continue(stop.threadId);
                        return;
                    }
                    break;
                }
            }
        }
    }

    SourceLocation loc = Symbols()->ResolveAddress(stepPid, ip);
    const bool lineChanged = loc.valid && !dap_detail::IsHiddenLine(loc.line) &&
                             (loc.line != startLine || loc.sourceFile != startFile);
    if (stop.threadId == stepTid && lineChanged) {
        // The stepping thread reached a new line: that's where the step would have stopped anyway.
        {
            std::lock_guard<std::mutex> lk(m_stateMtx);
            m_stepMode = StepMode::None;
        }
        Json body = Json::MakeObject();
        body["reason"] = "step";
        body["threadId"] = stop.threadId;
        body["allThreadsStopped"] = true;
        SendEvent("stopped", body);
        return;
    }
    if (m_diag.IsEnabled()) {
        Json d = Json::MakeObject();
        d["tid"] = stepTid;
        d["hitTid"] = stop.threadId;
        d["rip"] = dap_detail::Hex64(ip);
        m_diag.Info("step", "filtered_bp_step_restart", d);
    }
    ClearStoppedCaches();
    StartLineStep(stepPid, stepTid, ip, /*stepOver=*/curStep == StepMode::StepOver);
}

template <AdapterTraits Traits>
void DapServerT<Traits>::HandleAgentConnectionLost() {
    std::string host;
    uint16_t port = 0;
    std::string mode;
    uint32_t lastStoppedTid = 0;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        host = m_agentHost;
        port = m_agentPort;
        mode = m_sessionMode;
        lastStoppedTid = m_lastStoppedThreadId;
    }
    Json d = Json::MakeObject();
    d["host"] = host;
    d["port"] = port;
    d["mode"] = mode;
    if (!m_sessionLive || m_terminatedSent) {
        // Before launch/attach succeeded the failing RPC already reports it; after `terminated` it's the normal
        // end of a session (the agent closes once its last process exits or it is stopped).
        d["sessionLive"] = m_sessionLive.load();
        d["terminatedSent"] = m_terminatedSent.load();
        m_diag.Info("session", "agent_connection_closed", d);
        return;
    }
    m_terminatedSent = true;
    d["lastStoppedTid"] = lastStoppedTid;
    m_diag.Warn("session", "agent_connection_lost", d);

    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_stepMode = StepMode::None;
        m_tempStepBpAddr = 0;
    }
    Json outBody = Json::MakeObject();
    outBody["category"] = "console";
    outBody["output"] = "[ValkyrieDbg] Lost connection to the agent at " + host + ":" + std::to_string(port) +
                        " (target rebooted, agent exited/killed, or adb forward removed). Ending the debug session.\n";
    SendEvent("output", outBody);
    SendEvent("terminated");
}

} // namespace wdbg
