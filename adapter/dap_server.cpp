#include "dap_server.hpp"

#include <algorithm>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <io.h>

namespace wdbg {

namespace {

std::string NormalizePathKey(std::string p) {
    std::replace(p.begin(), p.end(), '/', '\\');
    std::transform(p.begin(), p.end(), p.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return p;
}

std::string Hex64(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%016llx", static_cast<unsigned long long>(v));
    return buf;
}

std::string Hex32(uint32_t v) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%08x", v);
    return buf;
}

std::string QuoteWin32Arg(const std::string& arg) {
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

} // namespace

DapServer::DapServer(const std::string& logPath) : DapServer(DapServerOptions{logPath, "", false}) {}

DapServer::DapServer(const DapServerOptions& opts) {
    if (!opts.logPath.empty()) {
        m_diag.OpenFile(opts.logPath, opts.verboseLog);
    } else if (!opts.logDir.empty()) {
        m_diag.OpenRotatingDir(opts.logDir, opts.verboseLog, 10);
    }
    m_client = std::make_unique<TcpClient>([this](MsgType type, const std::vector<uint8_t>& payload) {
        EnqueueAgentEvent(type, payload);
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

bool DapServer::ReadMemoryCached(uint32_t pid, uint64_t addr, uint32_t size, std::vector<uint8_t>& out) {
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

ReadMemFn DapServer::MakeReadMemForPid(uint32_t pid) {
    return [this, pid](uint64_t addr, uint32_t size, std::vector<uint8_t>& out) -> bool {
        return ReadMemoryCached(pid, addr, size, out);
    };
}

bool DapServer::GetRegsCached(uint32_t tid, X64Regs& outRegs) {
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

void DapServer::StartLineStep(uint32_t pid, uint32_t tid, uint64_t rip, bool stepOver) {
    uint64_t lineStart = 0, lineEnd = 0;
    std::string lineFile;
    uint32_t lineNum = 0;
    SourceLocation loc = m_symbols.ResolveAddress(pid, rip);
    uint64_t funcStart = loc.funcStartVA;
    uint64_t funcEnd = (loc.funcStartVA != 0 && loc.funcLength != 0) ? (loc.funcStartVA + loc.funcLength) : 0;
    bool hasRange = m_symbols.GetLineRangeForAddress(pid, rip, lineStart, lineEnd, lineFile, lineNum) &&
                    lineEnd > lineStart;
    if (m_diag.IsEnabled()) {
        Json d = Json::MakeObject();
        d["pid"] = pid;
        d["tid"] = tid;
        d["mode"] = stepOver ? "next" : "stepIn";
        d["rip"] = Hex64(rip);
        d["func"] = loc.functionName;
        d["line"] = loc.valid ? (std::filesystem::path(loc.sourceFile).filename().string() + ":" + std::to_string(loc.line)) : "";
        d["useStepRange"] = hasRange;
        if (hasRange) {
            d["lineStart"] = Hex64(lineStart);
            d["lineEnd"] = Hex64(lineEnd);
            d["funcStart"] = Hex64(funcStart);
            d["funcEnd"] = Hex64(funcEnd);
        }
        m_diag.Info("step", "step_start", d);
    }
    if (hasRange) {
        m_client->StepRange(tid, lineStart, lineEnd, funcStart, funcEnd, stepOver, /*freezeOthers=*/true);
    } else {
        m_client->SingleStep(tid, true);
    }
}

uint32_t DapServer::LookupPidForThread(uint32_t tid) {
    std::lock_guard<std::mutex> lk(m_stateMtx);
    auto it = m_threadToPid.find(tid);
    if (it != m_threadToPid.end()) return it->second;
    return m_lastStoppedPid;
}

DapServer::~DapServer() {
    m_evtShutdown = true;
    m_evtCv.notify_all();
    if (m_evtThread.joinable()) {
        m_evtThread.join();
    }
    if (m_client) {
        m_client->Disconnect();
    }
    StopLocalAgent();
    if (m_diag.IsEnabled()) {
        m_diag.Info("session", "adapter_shutdown");
        m_diag.Close();
    }
}

void DapServer::Log(const char* fmt, ...) {
    if (!m_diag.IsEnabled()) return;
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    m_diag.Info("adapter", buf);
}

int DapServer::Run() {
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);

    std::string diaErr;
    bool diaOk = m_symbols.Init(diaErr);

    if (m_diag.IsEnabled()) {
        char selfPath[MAX_PATH]{};
        GetModuleFileNameA(nullptr, selfPath, MAX_PATH);
        Json hdr = Json::MakeObject();
        hdr["version"] = std::string(kValkyrieVersion);
        hdr["protocolVersion"] = kProtocolVersion;
        hdr["adapterPath"] = std::string(selfPath);
        hdr["msdiaPath"] = m_symbols.GetLoadedMsdiaPath();
        hdr["diaOk"] = diaOk;
        if (!diaOk) hdr["diaErr"] = diaErr;
        hdr["verbose"] = m_diag.IsVerbose();
        hdr["logPath"] = m_diag.LogPath();
        m_diag.Write("session", diaOk ? "info" : "err", "session_start", hdr);
    }

    m_evtThread = std::thread(&DapServer::EventWorkerLoop, this);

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
                    cmd == "setBreakpoints" || cmd == "setFunctionBreakpoints") {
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

bool DapServer::ReadDapMessage(Json& outMsg) {
    int contentLength = -1;
    std::string line;

    while (true) {
        line.clear();
        int ch = 0;
        while ((ch = std::fgetc(stdin)) != EOF) {
            if (ch == '\n') break;
            if (ch != '\r') line.push_back(static_cast<char>(ch));
        }
        if (ch == EOF && line.empty()) {
            return false;
        }
        if (line.empty()) {
            if (contentLength >= 0) break;
            continue;
        }
        const std::string prefix = "Content-Length:";
        if (line.size() >= prefix.size() && _strnicmp(line.c_str(), prefix.c_str(), prefix.size()) == 0) {
            contentLength = std::atoi(line.c_str() + prefix.size());
        }
    }

    if (contentLength <= 0 || contentLength > 32 * 1024 * 1024) {
        return false;
    }

    std::string body(static_cast<size_t>(contentLength), '\0');
    size_t readTotal = 0;
    while (readTotal < static_cast<size_t>(contentLength)) {
        size_t n = std::fread(body.data() + readTotal, 1, static_cast<size_t>(contentLength) - readTotal, stdin);
        if (n == 0) return false;
        readTotal += n;
    }

    return Json::Parse(body, outMsg);
}

void DapServer::SendDapMessage(const Json& msg) {
    std::string body = msg.Dump();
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
            m_diag.Write("dap", ok ? "info" : "warn", "response", d);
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
    std::string header = "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n";

    std::lock_guard<std::mutex> lk(m_stdoutMtx);
    std::fwrite(header.data(), 1, header.size(), stdout);
    std::fwrite(body.data(), 1, body.size(), stdout);
    std::fflush(stdout);
}

void DapServer::SendResponse(int64_t reqSeq, const std::string& command, bool success,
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

void DapServer::SendEvent(const std::string& eventName, const Json& body) {
    Json evt = Json::MakeObject();
    evt["seq"] = m_dapSeq.fetch_add(1);
    evt["type"] = "event";
    evt["event"] = eventName;
    if (!body.IsNull()) {
        evt["body"] = body;
    }
    SendDapMessage(evt);
}

void DapServer::DispatchDapRequest(const Json& req) {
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

void DapServer::HandleInitialize(int64_t seq, const Json& /*args*/) {
    Json caps = Json::MakeObject();
    caps["supportsConfigurationDoneRequest"] = true;
    caps["supportsFunctionBreakpoints"] = true;
    caps["supportsEvaluateForHovers"] = true;
    caps["supportsTerminateRequest"] = true;
    caps["supportsConditionalBreakpoints"] = false;
    caps["supportsStepBack"] = false;
    SendResponse(seq, "initialize", true, caps);
}

bool DapServer::StartLocalAgent(const std::string& agentPath, uint16_t port, std::string& outErr) {
    StopLocalAgent();

    std::string exePath = agentPath;
    if (exePath.empty()) {
        char selfPath[MAX_PATH]{};
        GetModuleFileNameA(nullptr, selfPath, MAX_PATH);
        exePath = (std::filesystem::path(selfPath).parent_path() / "dbg_agent.exe").string();
    }

    std::string cmdLine = "\"" + exePath + "\" --port " + std::to_string(port);
    std::vector<char> mutableCmd(cmdLine.begin(), cmdLine.end());
    mutableCmd.push_back('\0');

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    BOOL ok = CreateProcessA(
        exePath.c_str(),
        mutableCmd.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_NO_WINDOW,
        nullptr,
        nullptr,
        &si,
        &pi);

    if (!ok) {
        outErr = "Failed to auto-start dbg_agent.exe at " + exePath + " (err=" + std::to_string(GetLastError()) + ")";
        return false;
    }

    CloseHandle(pi.hThread);
    m_localAgentProcess = pi.hProcess;
    return true;
}

void DapServer::StopLocalAgent() {
    if (m_localAgentProcess) {
        TerminateProcess(m_localAgentProcess, 0);
        CloseHandle(m_localAgentProcess);
        m_localAgentProcess = nullptr;
    }
}

void DapServer::HandleLaunchOrAttach(int64_t seq, const std::string& cmd, const Json& args) {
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
    m_symbols.SetSymbolSearchPaths(symPaths);

    if (autoStart) {
        std::string startErr;
        if (!StartLocalAgent(agentPath, port, startErr)) {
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
                     "Could not connect to dbg_agent at " + host + ":" + std::to_string(port));
        return;
    }

    uint32_t protoVer = 0, existingPid = 0;
    TargetArch arch = TargetArch::Unknown;
    bool alreadyPaused = false;
    if (!m_client->Hello(protoVer, arch, existingPid, alreadyPaused)) {
        m_diag.Error("session", "agent_hello_failed");
        SendResponse(seq, cmd, false, Json::MakeObject(), "Agent Hello handshake failed");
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
                    progArgs += QuoteWin32Arg(a->AsArray()[i].AsString());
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

    SendResponse(seq, cmd, true);
    // Notify VS / client that it may now send setBreakpoints & configurationDone
    SendEvent("initialized");
}

void DapServer::HandleSetBreakpoints(int64_t seq, const Json& args) {
    std::string srcPath;
    if (const Json* src = args.Find("source")) {
        if (const Json* p = src->Find("path")) srcPath = p->AsString();
        else if (const Json* n = src->Find("name")) srcPath = n->AsString();
    }
    std::string key = NormalizePathKey(srcPath);

    // Collect old bound (pid, address) pairs for this source file to remove from agent
    std::vector<std::pair<uint32_t, uint64_t>> oldAddrs;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        auto it = m_sourceBps.find(key);
        if (it != m_sourceBps.end()) {
            for (const auto& bp : it->second) {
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

            std::string failReason;
            auto sites = m_symbols.ResolveSourceLineAll(srcPath, reqLine);
            if (!sites.empty()) {
                for (const auto& s : sites) {
                    uint32_t agentBpId = 0;
                    if (m_client->SetBreakpoint(s.pid, s.va, false, agentBpId)) {
                        if (!pb.verified) {
                            pb.boundPid = s.pid;
                            pb.boundAddress = s.va;
                            pb.actualLine = s.actualLine;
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
                    d["va"] = Hex64(pb.boundAddress);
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
            if (!pb.verified) {
                jbp["message"] = "Pending target DLL load";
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

void DapServer::HandleSetFunctionBreakpoints(int64_t seq, const Json& args) {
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

            uint32_t targetPid = 0;
            uint64_t va = 0;
            if (!name.empty() && m_symbols.ResolveFunction(name, targetPid, va)) {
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
            if (!fb.verified) {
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

bool DapServer::TryArmEntryPointBreakpoint(uint32_t pid, bool requireTargetExe) {
    uint64_t entryVA = 0;
    bool isTargetExe = false;
    if (!m_symbols.ResolveEntryPoint(pid, MakeReadMemForPid(pid), entryVA, isTargetExe)) {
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
        d["va"] = Hex64(entryVA);
        d["isTargetExe"] = isTargetExe;
        m_diag.Info("bp", "entry_bp_armed", d);
    }
    return true;
}

void DapServer::HandleConfigurationDone(int64_t seq) {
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

void DapServer::ClearStoppedCaches() {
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
    m_symbols.ResetVariableHandles();
}

void DapServer::HandleThreads(int64_t seq) {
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

void DapServer::HandleStackTrace(int64_t seq, const Json& args) {
    uint32_t tid = static_cast<uint32_t>(args.Find("threadId") ? args.Find("threadId")->AsInt(0) : 0);
    int maxFrames = static_cast<int>(args.Find("levels") ? args.Find("levels")->AsInt(20) : 20);
    if (maxFrames <= 0) maxFrames = 32;

    uint32_t pid = LookupPidForThread(tid);
    X64Regs regs{};
    if (!GetRegsCached(tid, regs)) {
        Json body = Json::MakeObject();
        body["stackFrames"] = Json::MakeArray();
        body["totalFrames"] = 0;
        SendResponse(seq, "stackTrace", true, body);
        return;
    }

    auto unwound = m_symbols.UnwindStack(pid, regs, MakeReadMemForPid(pid), maxFrames);
    Json framesArr = Json::MakeArray();

    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        for (const auto& uf : unwound) {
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
            jf["name"] = uf.loc.functionName.empty() ? Hex64(uf.rip) : uf.loc.functionName;
            jf["line"] = uf.loc.valid ? static_cast<int64_t>(uf.loc.line) : int64_t(0);
            jf["column"] = uf.loc.valid ? int64_t(1) : int64_t(0);
            jf["instructionPointerReference"] = Hex64(uf.rip);
            if (uf.loc.valid) {
                Json src = Json::MakeObject();
                src["name"] = std::filesystem::path(uf.loc.sourceFile).filename().string();
                src["path"] = uf.loc.sourceFile;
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

void DapServer::HandleScopes(int64_t seq, const Json& args) {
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
        regs["name"] = "Registers (x64)";
        regs["variablesReference"] = it->second.regsScopeRef;
        regs["expensive"] = false;
        scopesArr.PushBack(std::move(regs));
    }

    Json body = Json::MakeObject();
    body["scopes"] = std::move(scopesArr);
    SendResponse(seq, "scopes", true, body);
}

void DapServer::HandleVariables(int64_t seq, const Json& args) {
    uint32_t ref = static_cast<uint32_t>(args.Find("variablesReference") ? args.Find("variablesReference")->AsInt(0) : 0);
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
        varsArr.PushBack(std::move(jv));
    };

    if (isLocals) {
        std::vector<VariableView> locals;
        if (cf.localsComputed) {
            locals = cf.cachedLocals;
        } else {
            locals = m_symbols.GetFrameLocals(cf.frame, MakeReadMemForPid(cf.pid));
            std::lock_guard<std::mutex> lk(m_stateMtx);
            if (auto it = m_framesById.find(cf.frameId); it != m_framesById.end()) {
                it->second.localsComputed = true;
                it->second.cachedLocals = locals;
            }
        }
        for (const auto& v : locals) appendVar(v);
    } else if (isRegs) {
        const auto& r = cf.frame.regs;
        auto addReg = [&](const char* name, uint64_t val) {
            Json jv = Json::MakeObject();
            jv["name"] = name;
            jv["value"] = Hex64(val);
            jv["type"] = "uint64_t";
            jv["variablesReference"] = 0;
            varsArr.PushBack(std::move(jv));
        };
        addReg("RIP", r.rip);
        addReg("RSP", r.rsp);
        addReg("RBP", r.rbp);
        addReg("RAX", r.rax);
        addReg("RBX", r.rbx);
        addReg("RCX", r.rcx);
        addReg("RDX", r.rdx);
        addReg("RSI", r.rsi);
        addReg("RDI", r.rdi);
        addReg("R8", r.r8);
        addReg("R9", r.r9);
        addReg("R10", r.r10);
        addReg("R11", r.r11);
        addReg("R12", r.r12);
        addReg("R13", r.r13);
        addReg("R14", r.r14);
        addReg("R15", r.r15);
        Json ef = Json::MakeObject();
        ef["name"] = "EFLAGS";
        ef["value"] = Hex32(r.eflags);
        ef["type"] = "uint32_t";
        ef["variablesReference"] = 0;
        varsArr.PushBack(std::move(ef));
    } else if (ref >= 1000) {
        uint32_t activePid = m_symbols.GetExpandableHandlePid(ref);
        if (activePid == 0) {
            std::lock_guard<std::mutex> lk(m_stateMtx);
            activePid = m_lastStoppedPid;
        }
        auto children = m_symbols.ExpandVariableHandle(ref, MakeReadMemForPid(activePid));
        for (const auto& v : children) appendVar(v);
    }

    Json body = Json::MakeObject();
    body["variables"] = std::move(varsArr);
    SendResponse(seq, "variables", true, body);
}

void DapServer::HandleEvaluate(int64_t seq, const Json& args) {
    std::string expr = args.Find("expression") ? args.Find("expression")->AsString() : "";
    uint32_t fid = static_cast<uint32_t>(args.Find("frameId") ? args.Find("frameId")->AsInt(0) : 0);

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

    if (!cf.localsComputed) {
        auto locals = m_symbols.GetFrameLocals(cf.frame, MakeReadMemForPid(cf.pid));
        cf.localsComputed = true;
        cf.cachedLocals = locals;
        std::lock_guard<std::mutex> lk(m_stateMtx);
        if (auto it = m_framesById.find(cf.frameId); it != m_framesById.end()) {
            it->second.localsComputed = true;
            it->second.cachedLocals = std::move(locals);
        }
    }

    VariableView res{};
    if (!m_symbols.EvaluateExpression(cf.frame, expr, MakeReadMemForPid(cf.pid), res, &cf.cachedLocals)) {
        SendResponse(seq, "evaluate", false, Json::MakeObject(), "Could not evaluate: " + expr);
        return;
    }

    Json body = Json::MakeObject();
    body["result"] = res.value;
    body["type"] = res.typeName;
    body["variablesReference"] = res.variablesReference;
    SendResponse(seq, "evaluate", true, body);
}

void DapServer::HandleContinue(int64_t seq, const Json& args) {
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

void DapServer::HandleNext(int64_t seq, const Json& args) {
    uint32_t tid = static_cast<uint32_t>(args.Find("threadId") ? args.Find("threadId")->AsInt(0) : 0);
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        if (tid == 0) tid = m_lastStoppedThreadId;
    }

    uint32_t pid = LookupPidForThread(tid);
    X64Regs regs{};
    if (!GetRegsCached(tid, regs)) {
        SendResponse(seq, "next", false, Json::MakeObject(), "GetRegs failed");
        return;
    }

    SourceLocation loc = m_symbols.ResolveAddress(pid, regs.rip);
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_stepMode = StepMode::StepOver;
        m_stepPid = pid;
        m_stepThreadId = tid;
        m_stepStartFile = loc.sourceFile;
        m_stepStartLine = loc.line;
        m_stepStartRsp = regs.rsp;
        m_stepStartFuncVA = loc.funcStartVA;
        m_tempStepBpAddr = 0;
        m_stepCount = 0;
    }

    ClearStoppedCaches();
    SendResponse(seq, "next", true);
    StartLineStep(pid, tid, regs.rip, /*stepOver=*/true);
}

void DapServer::HandleStepIn(int64_t seq, const Json& args) {
    uint32_t tid = static_cast<uint32_t>(args.Find("threadId") ? args.Find("threadId")->AsInt(0) : 0);
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        if (tid == 0) tid = m_lastStoppedThreadId;
    }

    uint32_t pid = LookupPidForThread(tid);
    X64Regs regs{};
    if (!GetRegsCached(tid, regs)) {
        SendResponse(seq, "stepIn", false, Json::MakeObject(), "GetRegs failed");
        return;
    }

    SourceLocation loc = m_symbols.ResolveAddress(pid, regs.rip);
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        m_stepMode = StepMode::StepIn;
        m_stepPid = pid;
        m_stepThreadId = tid;
        m_stepStartFile = loc.sourceFile;
        m_stepStartLine = loc.line;
        m_stepStartRsp = regs.rsp;
        m_stepStartFuncVA = loc.funcStartVA;
        m_tempStepBpAddr = 0;
        m_stepCount = 0;
    }

    ClearStoppedCaches();
    SendResponse(seq, "stepIn", true);
    StartLineStep(pid, tid, regs.rip, /*stepOver=*/false);
}

void DapServer::HandleStepOut(int64_t seq, const Json& args) {
    uint32_t tid = static_cast<uint32_t>(args.Find("threadId") ? args.Find("threadId")->AsInt(0) : 0);
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        if (tid == 0) tid = m_lastStoppedThreadId;
    }

    uint32_t pid = LookupPidForThread(tid);
    X64Regs regs{};
    if (!GetRegsCached(tid, regs)) {
        SendResponse(seq, "stepOut", false, Json::MakeObject(), "GetRegs failed");
        return;
    }

    auto frames = m_symbols.UnwindStack(pid, regs, MakeReadMemForPid(pid), 2);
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
        m_stepStartRsp = regs.rsp;
        m_tempStepBpAddr = retAddr;
        m_stepCount = 0;
    }

    ClearStoppedCaches();
    SendResponse(seq, "stepOut", true);
    m_client->Continue(tid);
}

void DapServer::HandlePause(int64_t seq) {
    m_client->Pause();
    SendResponse(seq, "pause", true);
}

void DapServer::HandleTerminateOrDisconnect(int64_t seq, const std::string& cmd, const Json& args) {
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
        m_client->Disconnect();
        StopLocalAgent();
        m_running = false;
    }
}

// --- Agent event worker (runs off TcpClient's reader thread so RPCs never deadlock) ---

void DapServer::EnqueueAgentEvent(MsgType type, const std::vector<uint8_t>& payload) {
    {
        std::lock_guard<std::mutex> lk(m_evtMtx);
        m_evtQueue.push(QueuedAgentEvent{type, payload});
    }
    m_evtCv.notify_one();
}

void DapServer::EventWorkerLoop() {
    while (!m_evtShutdown) {
        QueuedAgentEvent ev{};
        {
            std::unique_lock<std::mutex> lk(m_evtMtx);
            m_evtCv.wait(lk, [&] { return !m_evtQueue.empty() || m_evtShutdown.load(); });
            if (m_evtShutdown) break;
            ev = std::move(m_evtQueue.front());
            m_evtQueue.pop();
        }
        ProcessAgentEvent(ev);
    }
}

void DapServer::RebindAllPendingBreakpoints() {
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
        auto sites = m_symbols.ResolveSourceLineAll(bp.sourcePath, bp.requestedLine);
        bool newlyVerified = false;
        uint32_t primaryLine = bp.actualLine;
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
                    auto& list = m_sourceBps[NormalizePathKey(bp.sourcePath)];
                    for (auto& entry : list) {
                        if (entry.dapId == bp.dapId) {
                            if (!entry.verified) {
                                entry.boundPid = s.pid;
                                entry.boundAddress = s.va;
                                entry.actualLine = s.actualLine;
                                entry.verified = true;
                                newlyVerified = true;
                                primaryLine = s.actualLine;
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
                    d["va"] = Hex64(s.va);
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
            evBody["breakpoint"] = std::move(jbp);
            SendEvent("breakpoint", evBody);
        }
    }

    for (auto& fb : toResolveFunc) {
        uint32_t targetPid = 0;
        uint64_t va = 0;
        if (m_symbols.ResolveFunction(fb.name, targetPid, va)) {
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
                    d["va"] = Hex64(va);
                    m_diag.Info("bp", "deferred_func_bp_rebound", d);
                }
                Json evBody = Json::MakeObject();
                evBody["reason"] = "changed";
                Json jbp = Json::MakeObject();
                jbp["id"] = fb.dapId;
                jbp["verified"] = true;
                evBody["breakpoint"] = std::move(jbp);
                SendEvent("breakpoint", evBody);
            }
        }
    }
}

void DapServer::ProcessAgentEvent(const QueuedAgentEvent& ev) {
    ByteReader r(ev.payload);

    switch (ev.type) {
    case MsgType::EvtModuleLoad: {
        ModuleInfo mod{};
        if (r.ReadModuleInfo(mod)) {
            PdbLoadReport rep{};
            bool pdbLoaded = m_symbols.OnModuleLoad(mod, MakeReadMemForPid(mod.pid), &rep);
            if (m_diag.IsEnabled() && (mod.isTarget || m_diag.IsVerbose())) {
                Json d = Json::MakeObject();
                d["pid"] = mod.pid;
                d["dll"] = mod.dllName;
                d["base"] = Hex64(mod.baseAddress);
                d["size"] = mod.imageSize;
                d["target"] = (mod.isTarget != 0);
                d["pdbLoaded"] = pdbLoaded;
                d["pdataCount"] = static_cast<int64_t>(rep.pdataCount);
                if (!rep.resolvedPdbPath.empty()) d["pdbPath"] = rep.resolvedPdbPath;
                if (rep.diaHresult != 0) d["diaHresult"] = Hex32(rep.diaHresult);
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
                if (pdbLoaded && rep.guidChecked && (!rep.guidMatched || !rep.ageMatched)) {
                    suffix = " (WARNING: PDB GUID/Age mismatch — rebuild or check symbolPaths!)";
                }
                Json outBody = Json::MakeObject();
                outBody["category"] = "console";
                outBody["output"] = "[wine-dbg] Loaded target module (pid=" + std::to_string(mod.pid) + "): " +
                                    mod.dllName + " @ " + Hex64(mod.baseAddress) + suffix + "\n";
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
            m_symbols.OnModuleUnload(pid, base);

            // Reset breakpoints bound inside the unloaded DLL so reloading re-binds them cleanly!
            std::lock_guard<std::mutex> lk(m_stateMtx);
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
        Json exitBody = Json::MakeObject();
        exitBody["exitCode"] = exitCode;
        SendEvent("exited", exitBody);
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
            if (m_diag.IsEnabled()) {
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
        break;
    }

    default:
        break;
    }
}

void DapServer::HandleAgentStopped(const StoppedInfo& stop) {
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
        d["rip"] = Hex64(stop.address);
        if (stop.hasRegs) d["rsp"] = Hex64(stop.regs.rsp);
        if (stop.exceptionCode != 0) {
            d["excCode"] = Hex32(stop.exceptionCode);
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
    uint64_t startFuncVA = 0;
    uint64_t tempBp = 0;
    int stepCount = 0;
    {
        std::lock_guard<std::mutex> lk(m_stateMtx);
        curStep = m_stepMode;
        stepPid = m_stepPid;
        stepTid = m_stepThreadId;
        startFile = m_stepStartFile;
        startLine = m_stepStartLine;
        startRsp = m_stepStartRsp;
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

        X64Regs regs{};
        bool gotRegs = GetRegsCached(stepTid, regs);

        // In recursive StepOut, inner frames return to the exact same retAddr with regs.rsp <= startRsp.
        // Keep tempBp armed and let Continue single-step past + re-arm until we unwind above startRsp!
        if (stop.reason == StopReason::InternalBreakpoint && curStep == StepMode::StepOut &&
            tempBp != 0 && gotRegs && regs.rsp <= startRsp) {
            ClearStoppedCaches();
            m_client->Continue(stop.threadId);
            return;
        }

        if (stop.reason == StopReason::InternalBreakpoint && tempBp != 0) {
            m_client->RemoveBreakpoint(stepPid, tempBp, /*isInternal=*/true);
            std::lock_guard<std::mutex> lk(m_stateMtx);
            m_tempStepBpAddr = 0;
        }

        if (gotRegs) {
            SourceLocation loc = m_symbols.ResolveAddress(stepPid, regs.rip);

            if (curStep == StepMode::StepOut) {
                std::lock_guard<std::mutex> lk(m_stateMtx);
                m_stepMode = StepMode::None;
            } else if (curStep == StepMode::StepOver) {
                bool enteredCallee = (regs.rsp < startRsp) &&
                                     (loc.funcStartVA != startFuncVA || !loc.valid ||
                                      (startFuncVA != 0 && regs.rip == startFuncVA));
                if (enteredCallee) {
                    std::vector<uint8_t> retBuf;
                    if (m_client->ReadMemory(stepPid, regs.rsp, 8, retBuf) && retBuf.size() == 8) {
                        uint64_t retAddr = 0;
                        std::memcpy(&retAddr, retBuf.data(), 8);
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
                }

                bool lineChanged = loc.valid && (loc.line != startLine || loc.sourceFile != startFile);
                bool leftFunc = (regs.rsp > startRsp);
                if (!lineChanged && !leftFunc && stepCount < 256) {
                    ClearStoppedCaches();
                    StartLineStep(stepPid, stepTid, regs.rip, /*stepOver=*/true);
                    return;
                }
                std::lock_guard<std::mutex> lk(m_stateMtx);
                m_stepMode = StepMode::None;
            } else if (curStep == StepMode::StepIn) {
                bool lineChanged = loc.valid && (loc.line != startLine || loc.sourceFile != startFile);
                if (!lineChanged && stepCount < 256) {
                    ClearStoppedCaches();
                    StartLineStep(stepPid, stepTid, regs.rip, /*stepOver=*/false);
                    return;
                }
                std::lock_guard<std::mutex> lk(m_stateMtx);
                m_stepMode = StepMode::None;
            }
        } else {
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
        if (m_client->ListThreads(threads)) {
            uint32_t stackMatchTid = 0;
            for (const auto& t : threads) {
                if (t.pid != stop.pid || t.threadId == stop.threadId) continue;
                X64Regs regs{};
                if (m_client->GetRegs(t.threadId, regs)) {
                    SourceLocation loc = m_symbols.ResolveAddress(t.pid, regs.rip);
                    if (loc.valid) {
                        reportThreadId = t.threadId;
                        std::lock_guard<std::mutex> lk(m_stateMtx);
                        m_lastStoppedThreadId = reportThreadId;
                        m_threadToPid[reportThreadId] = t.pid;
                        m_cachedRegsByTid[reportThreadId] = regs;
                        break;
                    }
                    if (stackMatchTid == 0) {
                        auto frames = m_symbols.UnwindStack(t.pid, regs, MakeReadMemForPid(t.pid), 8);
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
            if (m_diag.IsEnabled()) {
                Json d = Json::MakeObject();
                d["breakTid"] = stop.threadId;
                d["focusedTid"] = reportThreadId;
                d["threadCount"] = static_cast<int64_t>(threads.size());
                m_diag.Info("step", "pause_thread_focus", d);
            }
        }
        break;
    }
    case StopReason::Exception: {
        dapReason = "exception";
        std::string chanceStr = stop.isFirstChance ? "First-chance" : "Unhandled";
        switch (stop.exceptionCode) {
        case EXCEPTION_ACCESS_VIOLATION: {
            const char* op = (stop.excParam0 == 0) ? "reading" : (stop.excParam0 == 1 ? "writing" : "executing");
            description = "Access Violation";
            text = chanceStr + " Access Violation (" + Hex32(stop.exceptionCode) + ") " + op +
                   " location " + Hex64(stop.excParam1) + " at RIP=" + Hex64(stop.address);
            break;
        }
        case EXCEPTION_INT_DIVIDE_BY_ZERO:
            description = "Integer Divide by Zero";
            text = chanceStr + " Integer Divide by Zero (" + Hex32(stop.exceptionCode) + ") at RIP=" + Hex64(stop.address);
            break;
        case EXCEPTION_STACK_OVERFLOW:
            description = "Stack Overflow";
            text = chanceStr + " Stack Overflow (" + Hex32(stop.exceptionCode) + ") at RIP=" + Hex64(stop.address);
            break;
        case EXCEPTION_ILLEGAL_INSTRUCTION:
            description = "Illegal Instruction";
            text = chanceStr + " Illegal Instruction (" + Hex32(stop.exceptionCode) + ") at RIP=" + Hex64(stop.address);
            break;
        default:
            description = "Exception " + Hex32(stop.exceptionCode);
            text = chanceStr + " Exception " + Hex32(stop.exceptionCode) + " at RIP=" + Hex64(stop.address);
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

} // namespace wdbg
