#include "debug_session.hpp"
#include "pe_inspector.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace wdbg {

namespace {

std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string TrimAscii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string EscapeJsonStr(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"': out += "\\\""; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    return out;
}

constexpr uint8_t kX64Int3 = 0xCC;
constexpr DWORD kX64TrapFlag = 0x100;

} // namespace

DebugSession::DebugSession(EventCallback onEvent) : m_onEvent(std::move(onEvent)) {}

DebugSession::~DebugSession() {
    Stop();
}

void DebugSession::Start() {
    m_shutdown = false;
    m_thread = std::thread(&DebugSession::DebugLoopMain, this);
}

void DebugSession::Stop() {
    m_shutdown = true;
    m_cmdCv.notify_all();
    if (m_thread.joinable()) {
        m_thread.join();
    }
}

void DebugSession::RunOnDebugThread(std::function<void()> fn) {
    if (m_shutdown) {
        return;
    }
    PendingCommand cmd;
    cmd.fn = std::move(fn);
    {
        std::lock_guard<std::mutex> lk(m_cmdMtx);
        m_cmdQueue.push(&cmd);
    }
    m_cmdCv.notify_one();

    std::unique_lock<std::mutex> doneLk(cmd.doneMtx);
    cmd.doneCv.wait(doneLk, [&] { return cmd.done || m_shutdown.load(); });
}

void DebugSession::DrainCommands() {
    while (true) {
        PendingCommand* cmd = nullptr;
        {
            std::lock_guard<std::mutex> lk(m_cmdMtx);
            if (m_cmdQueue.empty()) {
                break;
            }
            cmd = m_cmdQueue.front();
            m_cmdQueue.pop();
        }
        if (cmd && cmd->fn) {
            cmd->fn();
        }
        if (cmd) {
            std::lock_guard<std::mutex> doneLk(cmd->doneMtx);
            cmd->done = true;
            cmd->doneCv.notify_one();
        }
    }
}

void DebugSession::WaitWhilePaused() {
    m_isPaused = true;
    m_resumeRequested = false;

    while (!m_shutdown && m_attached && !m_resumeRequested) {
        DrainCommands();
        if (m_resumeRequested || !m_attached || m_shutdown) {
            break;
        }
        std::unique_lock<std::mutex> lk(m_cmdMtx);
        m_cmdCv.wait_for(lk, std::chrono::milliseconds(20),
                         [&] { return !m_cmdQueue.empty() || m_shutdown.load(); });
    }

    m_isPaused = false;
}

void DebugSession::DebugLoopMain() {
    while (!m_shutdown) {
        DrainCommands();

        if (!m_attached) {
            std::unique_lock<std::mutex> lk(m_cmdMtx);
            m_cmdCv.wait_for(lk, std::chrono::milliseconds(20),
                             [&] { return !m_cmdQueue.empty() || m_shutdown.load(); });
            continue;
        }

        DEBUG_EVENT ev{};
        if (!WaitForDebugEvent(&ev, 15)) {
            continue;
        }

        DWORD continueStatus = DBG_CONTINUE;
        bool shouldPause = false;
        HandleDebugEvent(ev, continueStatus, shouldPause);

        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            DWORD exitCode = ev.u.ExitProcess.dwExitCode;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, continueStatus);
            CleanupProcess(ev.dwProcessId);
            if (m_processes.empty()) {
                ByteWriter w;
                w.WriteU32(exitCode);
                EmitEvent(MsgType::EvtProcessExit, w);
                ResetAllState();
            }
            continue;
        }

        if (shouldPause && m_attached) {
            m_pausedPid = ev.dwProcessId;
            m_pausedTid = ev.dwThreadId;
            m_continueStatus = continueStatus;
            WaitWhilePaused();
            if (m_attached) {
                ContinueDebugEvent(m_pausedPid, m_pausedTid, m_continueStatus);
            }
        } else if (m_attached) {
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, continueStatus);
        }
    }

    for (auto& [pid, proc] : m_processes) {
        if (proc && proc->hProcess) {
            TerminateProcess(proc->hProcess, 1);
        }
    }
    ResetAllState();
    DrainCommands();
}

void DebugSession::HandleDebugEvent(const DEBUG_EVENT& ev, DWORD& outContinueStatus, bool& outShouldPause) {
    outContinueStatus = DBG_CONTINUE;
    outShouldPause = false;

    switch (ev.dwDebugEventCode) {
    case CREATE_PROCESS_DEBUG_EVENT: {
        const auto& info = ev.u.CreateProcessInfo;
        auto proc = std::make_unique<ProcessRecord>();
        proc->pid = ev.dwProcessId;
        proc->hProcess = info.hProcess;
        proc->isRootProcess = (ev.dwProcessId == m_rootPid) || (m_processes.empty() && m_rootPid == 0);
        if (m_rootPid == 0) {
            m_rootPid = ev.dwProcessId;
        }

        ThreadRecord tr{};
        tr.pid = ev.dwProcessId;
        tr.tid = ev.dwThreadId;
        tr.handle = info.hThread;
        tr.startAddress = reinterpret_cast<uint64_t>(info.lpStartAddress);
        proc->threads[tr.tid] = tr;
        m_threadToPid[tr.tid] = ev.dwProcessId;

        ModuleInfo mod{};
        if (InspectRemotePeModule(proc->hProcess, reinterpret_cast<uint64_t>(info.lpBaseOfImage), info.hFile, mod)) {
            mod.pid = ev.dwProcessId;
            mod.isTarget = MatchesTargetFilter(mod.dllName) ? 1 : 0;
            proc->hasTargetExe = (mod.isTarget != 0);
            proc->modules[mod.baseAddress] = mod;
            std::fprintf(stderr, "[agent] process created: pid=%u exe=%s @ 0x%llx (target=%u, root=%d)\n",
                         ev.dwProcessId, mod.dllName.c_str(),
                         static_cast<unsigned long long>(mod.baseAddress),
                         mod.isTarget, proc->isRootProcess ? 1 : 0);
            char diagBuf[512];
            std::snprintf(diagBuf, sizeof(diagBuf),
                          "{\"pid\":%u,\"exe\":\"%s\",\"base\":\"0x%llx\",\"target\":%u,\"root\":%s}",
                          ev.dwProcessId, EscapeJsonStr(mod.dllName).c_str(),
                          static_cast<unsigned long long>(mod.baseAddress),
                          mod.isTarget, proc->isRootProcess ? "true" : "false");
            EmitDiag(DiagLevel::Info, "agent", "process_created", diagBuf);
            ByteWriter w;
            w.WriteModuleInfo(mod);
            EmitEvent(MsgType::EvtModuleLoad, w);
        }
        if (info.hFile) {
            CloseHandle(info.hFile);
        }
        m_processes[ev.dwProcessId] = std::move(proc);
        break;
    }

    case CREATE_THREAD_DEBUG_EVENT: {
        auto* proc = ResolveProcess(ev.dwProcessId);
        if (!proc) break;
        ThreadRecord tr{};
        tr.pid = ev.dwProcessId;
        tr.tid = ev.dwThreadId;
        tr.handle = ev.u.CreateThread.hThread;
        tr.startAddress = reinterpret_cast<uint64_t>(ev.u.CreateThread.lpStartAddress);
        proc->threads[tr.tid] = tr;
        m_threadToPid[tr.tid] = ev.dwProcessId;

        ByteWriter w;
        w.WriteU32(tr.tid);
        EmitEvent(MsgType::EvtThreadCreate, w);
        break;
    }

    case EXIT_THREAD_DEBUG_EVENT: {
        if (auto* proc = ResolveProcess(ev.dwProcessId)) {
            proc->threads.erase(ev.dwThreadId);
        }
        m_threadToPid.erase(ev.dwThreadId);
        ByteWriter w;
        w.WriteU32(ev.dwThreadId);
        EmitEvent(MsgType::EvtThreadExit, w);
        break;
    }

    case LOAD_DLL_DEBUG_EVENT: {
        auto* proc = ResolveProcess(ev.dwProcessId);
        const auto& info = ev.u.LoadDll;
        if (proc) {
            uint64_t base = reinterpret_cast<uint64_t>(info.lpBaseOfDll);
            ModuleInfo mod{};
            if (InspectRemotePeModule(proc->hProcess, base, info.hFile, mod)) {
                mod.pid = ev.dwProcessId;
                mod.isTarget = MatchesTargetFilter(mod.dllName) ? 1 : 0;
                proc->modules[mod.baseAddress] = mod;

                ByteWriter w;
                w.WriteModuleInfo(mod);
                EmitEvent(MsgType::EvtModuleLoad, w);

                if (mod.isTarget) {
                    std::fprintf(stderr, "[agent] target DLL loaded (pid=%u): %s @ 0x%llx (pdb=%s)\n",
                                 ev.dwProcessId, mod.dllName.c_str(),
                                 static_cast<unsigned long long>(mod.baseAddress),
                                 mod.pdbPath.c_str());
                    char diagBuf[1024];
                    std::snprintf(diagBuf, sizeof(diagBuf),
                                  "{\"pid\":%u,\"dll\":\"%s\",\"base\":\"0x%llx\",\"size\":%u,\"pdbAge\":%u}",
                                  ev.dwProcessId, EscapeJsonStr(mod.dllName).c_str(),
                                  static_cast<unsigned long long>(mod.baseAddress),
                                  mod.imageSize, mod.pdbAge);
                    EmitDiag(DiagLevel::Info, "agent", "target_dll_loaded", diagBuf);
                    StoppedInfo stop{};
                    stop.reason = StopReason::TargetDllLoaded;
                    stop.pid = ev.dwProcessId;
                    stop.threadId = ev.dwThreadId;
                    stop.address = mod.baseAddress;
                    EmitStopped(stop);
                    outShouldPause = true;
                }
            }
        }
        if (info.hFile) {
            CloseHandle(info.hFile);
        }
        break;
    }

    case UNLOAD_DLL_DEBUG_EVENT: {
        uint64_t base = reinterpret_cast<uint64_t>(ev.u.UnloadDll.lpBaseOfDll);
        uint32_t imgSize = 0;
        uint32_t purgedBps = 0;
        bool wasTarget = false;
        std::string unloadedName;
        if (auto* proc = ResolveProcess(ev.dwProcessId)) {
            if (auto mit = proc->modules.find(base); mit != proc->modules.end()) {
                imgSize = mit->second.imageSize;
                wasTarget = (mit->second.isTarget != 0);
                unloadedName = mit->second.dllName;
                // Purge breakpoints that lived in the unloaded DLL's address range
                for (auto bit = proc->breakpoints.begin(); bit != proc->breakpoints.end(); ) {
                    if (bit->first >= base && bit->first < base + imgSize) {
                        proc->recentlyRemovedBreakpoints.erase(bit->first);
                        bit = proc->breakpoints.erase(bit);
                        ++purgedBps;
                    } else {
                        ++bit;
                    }
                }
                proc->modules.erase(mit);
            }
        }
        if (wasTarget || purgedBps > 0) {
            char diagBuf[512];
            std::snprintf(diagBuf, sizeof(diagBuf),
                          "{\"pid\":%u,\"dll\":\"%s\",\"base\":\"0x%llx\",\"size\":%u,\"purgedBps\":%u}",
                          ev.dwProcessId, EscapeJsonStr(unloadedName).c_str(),
                          static_cast<unsigned long long>(base), imgSize, purgedBps);
            EmitDiag(DiagLevel::Info, "agent", "dll_unloaded", diagBuf);
        }
        ByteWriter w;
        w.WriteU32(ev.dwProcessId);
        w.WriteU64(base);
        w.WriteU32(imgSize);
        EmitEvent(MsgType::EvtModuleUnload, w);
        break;
    }

    case OUTPUT_DEBUG_STRING_EVENT: {
        auto* proc = ResolveProcess(ev.dwProcessId);
        if (!proc) break;
        const auto& dbgStr = ev.u.DebugString;
        if (dbgStr.nDebugStringLength > 0 && dbgStr.lpDebugStringData) {
            std::string text;
            if (dbgStr.fUnicode) {
                std::vector<wchar_t> wbuf(dbgStr.nDebugStringLength + 1, L'\0');
                SIZE_T read = 0;
                if (ReadProcessMemory(proc->hProcess, dbgStr.lpDebugStringData, wbuf.data(),
                                      dbgStr.nDebugStringLength * sizeof(wchar_t), &read)) {
                    int needed = WideCharToMultiByte(CP_UTF8, 0, wbuf.data(), -1, nullptr, 0, nullptr, nullptr);
                    if (needed > 1) {
                        text.resize(static_cast<size_t>(needed - 1));
                        WideCharToMultiByte(CP_UTF8, 0, wbuf.data(), -1, text.data(), needed, nullptr, nullptr);
                    }
                }
            } else {
                std::vector<char> buf(dbgStr.nDebugStringLength + 1, '\0');
                SIZE_T read = 0;
                if (ReadProcessMemory(proc->hProcess, dbgStr.lpDebugStringData, buf.data(),
                                      dbgStr.nDebugStringLength, &read)) {
                    text.assign(buf.data());
                }
            }
            if (!text.empty()) {
                ByteWriter w;
                w.WriteString(text);
                EmitEvent(MsgType::EvtOutput, w);
            }
        }
        break;
    }

    case EXIT_PROCESS_DEBUG_EVENT: {
        // Actual cleanup & conditional EvtProcessExit happen right after ContinueDebugEvent in DebugLoopMain
        break;
    }

    case EXCEPTION_DEBUG_EVENT: {
        auto* proc = ResolveProcess(ev.dwProcessId);
        if (!proc) break;

        const auto& exc = ev.u.Exception;
        const DWORD code = exc.ExceptionRecord.ExceptionCode;
        const uint64_t excAddr = reinterpret_cast<uint64_t>(exc.ExceptionRecord.ExceptionAddress);
        const bool firstChance = (exc.dwFirstChance != 0);

        if (code == EXCEPTION_BREAKPOINT) {
            if (proc->pauseRequested) {
                proc->pauseRequested = false;
                StoppedInfo stop{};
                stop.reason = StopReason::Pause;
                stop.pid = ev.dwProcessId;
                stop.threadId = ev.dwThreadId;
                stop.address = excAddr;
                stop.exceptionCode = code;
                stop.isFirstChance = 1;
                EmitStopped(stop);
                outShouldPause = true;
                break;
            }

            // Check our own installed software breakpoints BEFORE !sawInitialBreakpoint
            // (during DebugActiveProcess attach, a worker thread may hit a newly bound DLL BP
            // before Windows delivers the synthetic ntdll!DbgUiRemoteBreakin exception).
            auto bpIt = proc->breakpoints.find(excAddr);
            if (bpIt != proc->breakpoints.end() && bpIt->second.active) {
                auto tIt = proc->threads.find(ev.dwThreadId);
                CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                bool gotCtx = (tIt != proc->threads.end() && tIt->second.handle && GetThreadContext(tIt->second.handle, &ctx));
                if (gotCtx) {
                    ctx.Rip = excAddr;
                    SetThreadContext(tIt->second.handle, &ctx);
                }

                // If another thread's queued EXCEPTION_BREAKPOINT arrives while rearmThreadId is mid-rearm
                // at this exact address, keep this sibling rewound at excAddr and suspended until re-arm completes.
                if (proc->rearmBpAddr == excAddr && ev.dwThreadId != proc->rearmThreadId) {
                    outContinueStatus = DBG_CONTINUE;
                    outShouldPause = false;
                    break;
                }

                // Handle agent-side StepRange temporary return breakpoint
                if (proc->rangeStepping && proc->rangeTempBpAddr == excAddr) {
                    if (ev.dwThreadId == proc->userStepThreadId) {
                        // In a recursive call, inner frames return to the exact same retAddr with a deeper RSP
                        // (ctx.Rsp < rangeCallRsp). Step past and re-arm until we return to the originating frame!
                        if (gotCtx && proc->rangeCallRsp != 0 && ctx.Rsp < proc->rangeCallRsp && !bpIt->second.userVisible) {
                            PatchBreakpointByte(*proc, excAddr, bpIt->second.originalByte);
                            SuspendOtherThreads(*proc, ev.dwThreadId);
                            ctx.EFlags |= kX64TrapFlag;
                            SetThreadContext(tIt->second.handle, &ctx);
                            proc->rearmBpAddr = excAddr;
                            proc->rearmThreadId = ev.dwThreadId;
                            proc->rearmResumeAfter = true;
                            outContinueStatus = DBG_CONTINUE;
                            outShouldPause = false;
                            break;
                        }

                        RemoveInternalBp(*proc, excAddr);
                        proc->rangeTempBpAddr = 0;
                        proc->rangeCallRsp = 0;
                        if (gotCtx) {
                            proc->rangePrevRsp = ctx.Rsp;
                        }
                        // If still inside the same source line (e.g., two calls on one line), keep stepping!
                        if (gotCtx && ctx.Rip >= proc->rangeStart && ctx.Rip < proc->rangeEnd && proc->rangeStepCount < 256) {
                            if (proc->rangeFreezeOthers) {
                                SuspendOtherThreads(*proc, ev.dwThreadId);
                            }
                            ctx.EFlags |= kX64TrapFlag;
                            SetThreadContext(tIt->second.handle, &ctx);
                            outContinueStatus = DBG_CONTINUE;
                            outShouldPause = false;
                            break;
                        }
                        ClearRangeStep(*proc);
                        ResumeSuspendedThreads(*proc);
                        StoppedInfo stop{};
                        stop.reason = StopReason::SingleStep;
                        stop.pid = ev.dwProcessId;
                        stop.threadId = ev.dwThreadId;
                        stop.address = excAddr;
                        stop.exceptionCode = code;
                        stop.isFirstChance = 1;
                        EmitStopped(stop);
                        outShouldPause = true;
                        break;
                    } else if (!bpIt->second.userVisible) {
                        // Another thread hit our internal StepRange return BP: step it past silently
                        PatchBreakpointByte(*proc, excAddr, bpIt->second.originalByte);
                        SuspendOtherThreads(*proc, ev.dwThreadId);
                        if (gotCtx) {
                            ctx.EFlags |= kX64TrapFlag;
                            SetThreadContext(tIt->second.handle, &ctx);
                        }
                        proc->rearmBpAddr = excAddr;
                        proc->rearmThreadId = ev.dwThreadId;
                        proc->rearmResumeAfter = true;
                        outContinueStatus = DBG_CONTINUE;
                        outShouldPause = false;
                        break;
                    }
                }

                ClearRangeStep(*proc);
                if (!proc->suspendedThreads.empty()) {
                    ResumeSuspendedThreads(*proc);
                }
                proc->userStepThreadId = 0;

                StoppedInfo stop{};
                stop.reason = bpIt->second.userVisible ? StopReason::Breakpoint : StopReason::InternalBreakpoint;
                stop.pid = ev.dwProcessId;
                stop.threadId = ev.dwThreadId;
                stop.address = excAddr;
                stop.exceptionCode = code;
                stop.isFirstChance = 1;
                EmitStopped(stop);
                outShouldPause = true;
                break;
            }

            if (!proc->sawInitialBreakpoint) {
                proc->sawInitialBreakpoint = true;
                if (proc->isRootProcess) {
                    StoppedInfo stop{};
                    stop.reason = StopReason::Entry;
                    stop.pid = ev.dwProcessId;
                    stop.threadId = ev.dwThreadId;
                    stop.address = excAddr;
                    stop.exceptionCode = code;
                    stop.isFirstChance = 1;
                    EmitStopped(stop);
                    outShouldPause = true;
                } else if (proc->hasTargetExe) {
                    // Child process whose EXE matches targetDlls: pause briefly so adapter binds EXE breakpoints before main()!
                    StoppedInfo stop{};
                    stop.reason = StopReason::TargetDllLoaded;
                    stop.pid = ev.dwProcessId;
                    stop.threadId = ev.dwThreadId;
                    stop.address = excAddr;
                    stop.exceptionCode = code;
                    stop.isFirstChance = 1;
                    EmitStopped(stop);
                    outShouldPause = true;
                }
                break;
            }

            // Stale multi-thread breakpoint: another thread hit 0xCC before we removed the breakpoint.
            uint8_t curByte = 0;
            if (proc->recentlyRemovedBreakpoints.count(excAddr) &&
                ReadOriginalByte(*proc, excAddr, curByte) && curByte != kX64Int3) {
                auto tIt = proc->threads.find(ev.dwThreadId);
                if (tIt != proc->threads.end() && tIt->second.handle) {
                    CONTEXT ctx{};
                    ctx.ContextFlags = CONTEXT_CONTROL;
                    if (GetThreadContext(tIt->second.handle, &ctx)) {
                        ctx.Rip = excAddr;
                        SetThreadContext(tIt->second.handle, &ctx);
                    }
                }
                outContinueStatus = DBG_CONTINUE;
                outShouldPause = false;
                break;
            }

            // Explicit DebugBreak() in target code
            StoppedInfo stop{};
            stop.reason = StopReason::Breakpoint;
            stop.pid = ev.dwProcessId;
            stop.threadId = ev.dwThreadId;
            stop.address = excAddr;
            stop.exceptionCode = code;
            stop.isFirstChance = firstChance ? 1 : 0;
            EmitStopped(stop);
            outShouldPause = true;
            break;
        }

        if (code == EXCEPTION_SINGLE_STEP) {
            if (proc->rearmBpAddr != 0 && ev.dwThreadId == proc->rearmThreadId) {
                auto bpIt = proc->breakpoints.find(proc->rearmBpAddr);
                if (bpIt != proc->breakpoints.end() && bpIt->second.active) {
                    PatchBreakpointByte(*proc, proc->rearmBpAddr, kX64Int3);
                }
                bool resumeAfter = proc->rearmResumeAfter;
                proc->rearmBpAddr = 0;
                proc->rearmThreadId = 0;
                proc->rearmResumeAfter = false;

                if (resumeAfter) {
                    ResumeSuspendedThreads(*proc);
                    outContinueStatus = DBG_CONTINUE;
                    outShouldPause = false;
                    break;
                }
                // If we are in StepRange, fall through to StepRange check below!
                if (!proc->rangeStepping) {
                    ResumeSuspendedThreads(*proc);
                    proc->userStepThreadId = 0;
                    StoppedInfo stop{};
                    stop.reason = StopReason::SingleStep;
                    stop.pid = ev.dwProcessId;
                    stop.threadId = ev.dwThreadId;
                    stop.address = excAddr;
                    stop.exceptionCode = code;
                    stop.isFirstChance = 1;
                    EmitStopped(stop);
                    outShouldPause = true;
                    break;
                }
            }

            if (proc->rangeStepping && ev.dwThreadId == proc->userStepThreadId) {
                auto tIt = proc->threads.find(ev.dwThreadId);
                CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_CONTROL;
                bool gotCtx = (tIt != proc->threads.end() && tIt->second.handle && GetThreadContext(tIt->second.handle, &ctx));
                ++proc->rangeStepCount;

                if (gotCtx) {
                    bool outsideLine = (ctx.Rip < proc->rangeStart || ctx.Rip >= proc->rangeEnd);
                    bool outsideFunc = (proc->rangeFuncEnd > proc->rangeFuncStart)
                                           ? (ctx.Rip < proc->rangeFuncStart || ctx.Rip >= proc->rangeFuncEnd)
                                           : outsideLine;
                    bool isRecursiveEntry =
                        (proc->rangeFuncEnd > proc->rangeFuncStart && ctx.Rip == proc->rangeFuncStart);

                    // A real CALL into a callee (or a direct recursive call to rangeFuncStart) leaves the line,
                    // decrements RSP by 8, and pushes a return address that points back inside [funcStart, funcEnd).
                    if (proc->rangeStepOver && (outsideFunc || isRecursiveEntry) && ctx.Rsp + 8 == proc->rangePrevRsp) {
                        uint64_t retAddr = 0;
                        SIZE_T rd = 0;
                        bool validRet =
                            ReadProcessMemory(proc->hProcess, reinterpret_cast<LPCVOID>(ctx.Rsp), &retAddr, 8, &rd) &&
                            rd == 8 && retAddr != 0 &&
                            (proc->rangeFuncEnd <= proc->rangeFuncStart ||
                             (retAddr >= proc->rangeFuncStart && retAddr < proc->rangeFuncEnd));
                        if (validRet && InstallInternalBp(*proc, retAddr)) {
                            proc->rangeTempBpAddr = retAddr;
                            proc->rangeCallRsp = proc->rangePrevRsp;
                            ResumeSuspendedThreads(*proc);
                            outContinueStatus = DBG_CONTINUE;
                            outShouldPause = false;
                            break;
                        }
                    }

                    proc->rangePrevRsp = ctx.Rsp;

                    if (!outsideLine && proc->rangeStepCount < 256) {
                        // Still inside same source line: step again locally without any TCP round-trip!
                        ctx.EFlags |= kX64TrapFlag;
                        SetThreadContext(tIt->second.handle, &ctx);
                        outContinueStatus = DBG_CONTINUE;
                        outShouldPause = false;
                        break;
                    }
                }

                // Finished range step!
                if (proc->rangeStepCount >= 256) {
                    char diagBuf[256];
                    std::snprintf(diagBuf, sizeof(diagBuf),
                                  "{\"pid\":%u,\"tid\":%u,\"rip\":\"0x%llx\",\"steps\":%d}",
                                  ev.dwProcessId, ev.dwThreadId, static_cast<unsigned long long>(excAddr),
                                  proc->rangeStepCount);
                    EmitDiag(DiagLevel::Warn, "agent", "range_step_limit_reached", diagBuf);
                }
                ClearRangeStep(*proc);
                ResumeSuspendedThreads(*proc);
                StoppedInfo stop{};
                stop.reason = StopReason::SingleStep;
                stop.pid = ev.dwProcessId;
                stop.threadId = ev.dwThreadId;
                stop.address = excAddr;
                stop.exceptionCode = code;
                stop.isFirstChance = 1;
                EmitStopped(stop);
                outShouldPause = true;
                break;
            }

            if (proc->userStepThreadId != 0 && ev.dwThreadId == proc->userStepThreadId) {
                proc->userStepThreadId = 0;
                ResumeSuspendedThreads(*proc);
                StoppedInfo stop{};
                stop.reason = StopReason::SingleStep;
                stop.pid = ev.dwProcessId;
                stop.threadId = ev.dwThreadId;
                stop.address = excAddr;
                stop.exceptionCode = code;
                stop.isFirstChance = 1;
                EmitStopped(stop);
                outShouldPause = true;
                break;
            }

            outContinueStatus = DBG_EXCEPTION_NOT_HANDLED;
            break;
        }

        // Always auto-continue well-known benign first-chance exceptions (even when targetDlls="" is unfiltered):
        // - 0x406D1388: MSVC SetThreadName debugger notification
        // - 0xE06D7363: MSVC C++ throw (caught try/catch continues; uncaught re-raises as second-chance!)
        // - 0x40010006 / 0x4001000A: OutputDebugStringA / OutputDebugStringW notifications
        if (firstChance && (code == 0x406D1388u || code == 0xE06D7363u ||
                            code == 0x40010006u || code == 0x4001000Au)) {
            if (code == 0x406D1388u || code == 0xE06D7363u) {
                char diagBuf[256];
                std::snprintf(diagBuf, sizeof(diagBuf),
                              "{\"pid\":%u,\"tid\":%u,\"code\":\"0x%08lx\",\"addr\":\"0x%llx\"}",
                              ev.dwProcessId, ev.dwThreadId, static_cast<unsigned long>(code),
                              static_cast<unsigned long long>(excAddr));
                EmitDiag(DiagLevel::Info, "agent", "benign_exception_suppressed", diagBuf);
            }
            outContinueStatus = DBG_EXCEPTION_NOT_HANDLED;
            outShouldPause = false;
            break;
        }

        // Auto-continue benign first-chance exceptions outside our target DLLs/EXEs
        if (firstChance && !IsAddressInTargetDll(*proc, excAddr)) {
            outContinueStatus = DBG_EXCEPTION_NOT_HANDLED;
            outShouldPause = false;
            break;
        }

        StoppedInfo stop{};
        stop.reason = StopReason::Exception;
        stop.pid = ev.dwProcessId;
        stop.threadId = ev.dwThreadId;
        stop.address = excAddr;
        stop.exceptionCode = code;
        stop.isFirstChance = firstChance ? 1 : 0;
        if (exc.ExceptionRecord.NumberParameters >= 1) {
            stop.excParam0 = exc.ExceptionRecord.ExceptionInformation[0];
        }
        if (exc.ExceptionRecord.NumberParameters >= 2) {
            stop.excParam1 = exc.ExceptionRecord.ExceptionInformation[1];
        }
        {
            char diagBuf[384];
            std::snprintf(diagBuf, sizeof(diagBuf),
                          "{\"pid\":%u,\"tid\":%u,\"code\":\"0x%08lx\",\"addr\":\"0x%llx\",\"firstChance\":%s,\"param0\":\"0x%llx\",\"param1\":\"0x%llx\"}",
                          ev.dwProcessId, ev.dwThreadId, static_cast<unsigned long>(code),
                          static_cast<unsigned long long>(excAddr), firstChance ? "true" : "false",
                          static_cast<unsigned long long>(stop.excParam0),
                          static_cast<unsigned long long>(stop.excParam1));
            EmitDiag(DiagLevel::Warn, "agent", "exception_break", diagBuf);
        }
        EmitStopped(stop);
        outContinueStatus = DBG_EXCEPTION_NOT_HANDLED;
        outShouldPause = true;
        break;
    }

    default:
        break;
    }
}

void DebugSession::ParseTargetDllFilter(const std::string& csv) {
    m_targetDllFilters.clear();
    size_t start = 0;
    while (start <= csv.size()) {
        size_t comma = csv.find(',', start);
        std::string token = (comma == std::string::npos) ? csv.substr(start) : csv.substr(start, comma - start);
        token = ToLowerAscii(TrimAscii(token));
        if (!token.empty()) {
            m_targetDllFilters.push_back(token);
        }
        if (comma == std::string::npos) {
            break;
        }
        start = comma + 1;
    }
}

bool DebugSession::MatchesTargetFilter(const std::string& dllName) const {
    if (dllName.empty()) {
        return false;
    }
    if (m_targetDllFilters.empty()) {
        return true;
    }
    std::string lower = ToLowerAscii(dllName);
    for (const auto& f : m_targetDllFilters) {
        if (lower == f) {
            return true;
        }
    }
    return false;
}

bool DebugSession::IsAddressInTargetDll(const ProcessRecord& proc, uint64_t addr) const {
    for (const auto& [base, mod] : proc.modules) {
        if (mod.isTarget && addr >= base && addr < base + mod.imageSize) {
            return true;
        }
    }
    return false;
}

DebugSession::ProcessRecord* DebugSession::ResolveProcess(uint32_t pid) {
    if (pid != 0) {
        auto it = m_processes.find(pid);
        return (it != m_processes.end()) ? it->second.get() : nullptr;
    }
    if (m_isPaused && m_pausedPid != 0) {
        auto it = m_processes.find(m_pausedPid);
        if (it != m_processes.end()) return it->second.get();
    }
    if (m_processes.size() == 1) {
        return m_processes.begin()->second.get();
    }
    auto it = m_processes.find(m_rootPid);
    return (it != m_processes.end()) ? it->second.get() : nullptr;
}

DebugSession::ProcessRecord* DebugSession::ResolveProcessForThread(uint32_t tid) {
    auto it = m_threadToPid.find(tid);
    if (it != m_threadToPid.end()) {
        return ResolveProcess(it->second);
    }
    return ResolveProcess(0);
}

void DebugSession::SuspendOtherThreads(ProcessRecord& proc, uint32_t activeTid) {
    ResumeSuspendedThreads(proc);
    for (const auto& [tid, tr] : proc.threads) {
        if (tid != activeTid && tr.handle) {
            if (SuspendThread(tr.handle) != static_cast<DWORD>(-1)) {
                proc.suspendedThreads.push_back(tid);
            }
        }
    }
}

void DebugSession::ResumeSuspendedThreads(ProcessRecord& proc) {
    for (uint32_t tid : proc.suspendedThreads) {
        auto it = proc.threads.find(tid);
        if (it != proc.threads.end() && it->second.handle) {
            ResumeThread(it->second.handle);
        }
    }
    proc.suspendedThreads.clear();
}

bool DebugSession::PatchBreakpointByte(ProcessRecord& proc, uint64_t addr, uint8_t byteVal) {
    if (!proc.hProcess) {
        return false;
    }
    DWORD oldProt = 0;
    VirtualProtectEx(proc.hProcess, reinterpret_cast<LPVOID>(addr), 1, PAGE_EXECUTE_READWRITE, &oldProt);
    SIZE_T written = 0;
    BOOL ok = WriteProcessMemory(proc.hProcess, reinterpret_cast<LPVOID>(addr), &byteVal, 1, &written);
    if (oldProt != 0) {
        DWORD tmp = 0;
        VirtualProtectEx(proc.hProcess, reinterpret_cast<LPVOID>(addr), 1, oldProt, &tmp);
    }
    if (ok && written == 1) {
        FlushInstructionCache(proc.hProcess, reinterpret_cast<LPCVOID>(addr), 1);
        return true;
    }
    {
        char diagBuf[256];
        std::snprintf(diagBuf, sizeof(diagBuf),
                      "{\"pid\":%u,\"addr\":\"0x%llx\",\"byte\":\"0x%02x\",\"winErr\":%lu}",
                      proc.pid, static_cast<unsigned long long>(addr),
                      static_cast<unsigned>(byteVal), static_cast<unsigned long>(GetLastError()));
        EmitDiag(DiagLevel::Error, "agent", "bp_patch_failed", diagBuf);
    }
    return false;
}

bool DebugSession::ReadOriginalByte(ProcessRecord& proc, uint64_t addr, uint8_t& outByte) {
    if (!proc.hProcess) {
        return false;
    }
    SIZE_T read = 0;
    return ReadProcessMemory(proc.hProcess, reinterpret_cast<LPCVOID>(addr), &outByte, 1, &read) != 0 && read == 1;
}

bool DebugSession::InstallInternalBp(ProcessRecord& proc, uint64_t addr) {
    auto it = proc.breakpoints.find(addr);
    if (it != proc.breakpoints.end()) {
        it->second.isInternal = true;
        if (!it->second.active) {
            PatchBreakpointByte(proc, addr, kX64Int3);
            it->second.active = true;
        }
        return true;
    }
    uint8_t orig = 0;
    if (!ReadOriginalByte(proc, addr, orig) || !PatchBreakpointByte(proc, addr, kX64Int3)) {
        return false;
    }
    BreakpointRecord rec{};
    rec.id = m_nextBpId++;
    rec.address = addr;
    rec.originalByte = orig;
    rec.isInternal = true;
    rec.userVisible = false;
    rec.active = true;
    proc.breakpoints[addr] = rec;
    proc.recentlyRemovedBreakpoints.erase(addr);
    return true;
}

void DebugSession::RemoveInternalBp(ProcessRecord& proc, uint64_t addr) {
    auto it = proc.breakpoints.find(addr);
    if (it == proc.breakpoints.end()) return;
    it->second.isInternal = false;
    if (!it->second.userVisible) {
        if (it->second.active) {
            PatchBreakpointByte(proc, addr, it->second.originalByte);
        }
        proc.recentlyRemovedBreakpoints.insert(addr);
        proc.breakpoints.erase(it);
    }
}

void DebugSession::ClearRangeStep(ProcessRecord& proc) {
    if (proc.rangeTempBpAddr != 0) {
        RemoveInternalBp(proc, proc.rangeTempBpAddr);
        proc.rangeTempBpAddr = 0;
    }
    proc.rangeStepping = false;
    proc.rangeStepOver = false;
    proc.rangeStart = 0;
    proc.rangeEnd = 0;
    proc.rangeFuncStart = 0;
    proc.rangeFuncEnd = 0;
    proc.rangePrevRsp = 0;
    proc.rangeStartRsp = 0;
    proc.rangeCallRsp = 0;
    proc.rangeStepCount = 0;
    proc.userStepThreadId = 0;
}

void DebugSession::EmitEvent(MsgType type, const ByteWriter& writer) {
    if (m_onEvent) {
        m_onEvent(type, writer.Data());
    }
}

void DebugSession::EmitDiag(DiagLevel level, const char* comp, const std::string& msg, const std::string& detailsJson) {
    ByteWriter w;
    w.WriteU8(static_cast<uint8_t>(level));
    w.WriteString(comp ? comp : "agent");
    w.WriteString(msg);
    w.WriteString(detailsJson);
    EmitEvent(MsgType::EvtDiagLog, w);
}

void DebugSession::EmitStopped(const StoppedInfo& info) {
    StoppedInfo copy = info;
    if (!copy.hasRegs && copy.threadId != 0) {
        if (auto* proc = ResolveProcess(copy.pid)) {
            auto tIt = proc->threads.find(copy.threadId);
            if (tIt != proc->threads.end() && tIt->second.handle) {
                CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
                if (GetThreadContext(tIt->second.handle, &ctx)) {
                    copy.hasRegs = 1;
                    copy.regs.rax = ctx.Rax;
                    copy.regs.rbx = ctx.Rbx;
                    copy.regs.rcx = ctx.Rcx;
                    copy.regs.rdx = ctx.Rdx;
                    copy.regs.rsi = ctx.Rsi;
                    copy.regs.rdi = ctx.Rdi;
                    copy.regs.rbp = ctx.Rbp;
                    copy.regs.rsp = ctx.Rsp;
                    copy.regs.r8 = ctx.R8;
                    copy.regs.r9 = ctx.R9;
                    copy.regs.r10 = ctx.R10;
                    copy.regs.r11 = ctx.R11;
                    copy.regs.r12 = ctx.R12;
                    copy.regs.r13 = ctx.R13;
                    copy.regs.r14 = ctx.R14;
                    copy.regs.r15 = ctx.R15;
                    copy.regs.rip = ctx.Rip;
                    copy.regs.eflags = ctx.EFlags;
                }
            }
        }
    }

    ByteWriter w;
    w.WriteU32(static_cast<uint32_t>(copy.reason));
    w.WriteU32(copy.pid);
    w.WriteU32(copy.threadId);
    w.WriteU64(copy.address);
    w.WriteU32(copy.exceptionCode);
    w.WriteU8(copy.isFirstChance);
    w.WriteU64(copy.excParam0);
    w.WriteU64(copy.excParam1);
    w.WriteU8(copy.hasRegs);
    if (copy.hasRegs) {
        w.WriteBytes(&copy.regs, sizeof(copy.regs));
    }
    EmitEvent(MsgType::EvtStopped, w);
}

void DebugSession::CleanupProcess(uint32_t pid) {
    auto it = m_processes.find(pid);
    if (it == m_processes.end()) return;

    ProcessRecord& proc = *it->second;
    ResumeSuspendedThreads(proc);

    for (const auto& [base, mod] : proc.modules) {
        ByteWriter w;
        w.WriteU32(pid);
        w.WriteU64(base);
        w.WriteU32(mod.imageSize);
        EmitEvent(MsgType::EvtModuleUnload, w);
    }
    for (const auto& [tid, tr] : proc.threads) {
        m_threadToPid.erase(tid);
    }
    std::fprintf(stderr, "[agent] process exited: pid=%u (remaining=%zu)\n",
                 pid, m_processes.size() - 1);
    {
        char diagBuf[192];
        std::snprintf(diagBuf, sizeof(diagBuf), "{\"pid\":%u,\"remaining\":%zu}", pid, m_processes.size() - 1);
        EmitDiag(DiagLevel::Info, "agent", "process_exited", diagBuf);
    }
    m_processes.erase(it);
}

void DebugSession::ResetAllState() {
    for (auto& [pid, proc] : m_processes) {
        if (proc) ResumeSuspendedThreads(*proc);
    }
    m_processes.clear();
    m_threadToPid.clear();
    m_rootPid = 0;
    m_attached = false;
    m_isPaused = false;
    m_resumeRequested = false;
    m_pausedPid = 0;
    m_pausedTid = 0;
}

bool DebugSession::DoLaunch(const std::string& exePath, const std::string& args, const std::string& cwd,
                            const std::string& targetDllsCsv, bool followChildren, std::string& outErr) {
    if (m_attached) {
        outErr = "Already debugging a process";
        return false;
    }
    ResetAllState();
    ParseTargetDllFilter(targetDllsCsv);

    std::string cmdLine = "\"" + exePath + "\"";
    if (!args.empty()) {
        cmdLine += " " + args;
    }

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    const char* cwdPtr = cwd.empty() ? nullptr : cwd.c_str();
    std::vector<char> mutableCmd(cmdLine.begin(), cmdLine.end());
    mutableCmd.push_back('\0');

    DWORD creationFlags = followChildren ? DEBUG_PROCESS : DEBUG_ONLY_THIS_PROCESS;
    BOOL ok = CreateProcessA(
        exePath.c_str(),
        mutableCmd.data(),
        nullptr,
        nullptr,
        FALSE,
        creationFlags,
        nullptr,
        cwdPtr,
        &si,
        &pi);

    if (!ok) {
        DWORD err = GetLastError();
        outErr = "CreateProcessA failed with error " + std::to_string(err);
        char diagBuf[768];
        std::snprintf(diagBuf, sizeof(diagBuf), "{\"exe\":\"%s\",\"winErr\":%lu}",
                      EscapeJsonStr(exePath).c_str(), static_cast<unsigned long>(err));
        EmitDiag(DiagLevel::Error, "agent", "launch_failed", diagBuf);
        return false;
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    m_rootPid = pi.dwProcessId;
    m_attached = true;
    return true;
}

bool DebugSession::DoAttach(uint32_t pid, const std::string& targetDllsCsv, std::string& outErr) {
    if (m_attached) {
        outErr = "Already debugging a process";
        return false;
    }
    ResetAllState();
    ParseTargetDllFilter(targetDllsCsv);

    if (!DebugActiveProcess(pid)) {
        DWORD err = GetLastError();
        outErr = "DebugActiveProcess failed with error " + std::to_string(err);
        char diagBuf[192];
        std::snprintf(diagBuf, sizeof(diagBuf), "{\"pid\":%u,\"winErr\":%lu}",
                      pid, static_cast<unsigned long>(err));
        EmitDiag(DiagLevel::Error, "agent", "attach_failed", diagBuf);
        return false;
    }
    DebugSetProcessKillOnExit(FALSE);
    m_rootPid = pid;
    m_attached = true;
    return true;
}

// --- Public thread-safe RPC entry points ---

bool DebugSession::HandleHello(uint32_t& outPid, bool& outPaused, TargetArch& outArch) {
    RunOnDebugThread([&] {
        outPid = m_isPaused ? m_pausedPid : m_rootPid;
        outPaused = m_isPaused;
        outArch = TargetArch::X64;
    });
    return true;
}

bool DebugSession::Launch(const std::string& exePath, const std::string& args, const std::string& cwd,
                          const std::string& targetDllsCsv, bool followChildren, std::string& outErr) {
    bool ok = false;
    RunOnDebugThread([&] {
        ok = DoLaunch(exePath, args, cwd, targetDllsCsv, followChildren, outErr);
    });
    return ok;
}

bool DebugSession::Attach(uint32_t pid, const std::string& targetDllsCsv, std::string& outErr) {
    bool ok = false;
    RunOnDebugThread([&] {
        ok = DoAttach(pid, targetDllsCsv, outErr);
    });
    return ok;
}

bool DebugSession::Continue(uint32_t threadId) {
    bool ok = false;
    RunOnDebugThread([&] {
        if (!m_attached || !m_isPaused) {
            return;
        }
        uint32_t tid = (threadId != 0) ? threadId : m_pausedTid;
        auto* proc = ResolveProcess(m_pausedPid);
        if (proc) {
            auto tIt = proc->threads.find(tid);
            if (tIt != proc->threads.end() && tIt->second.handle) {
                CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_CONTROL;
                if (GetThreadContext(tIt->second.handle, &ctx)) {
                    auto bpIt = proc->breakpoints.find(ctx.Rip);
                    if (bpIt != proc->breakpoints.end() && bpIt->second.active) {
                        PatchBreakpointByte(*proc, ctx.Rip, bpIt->second.originalByte);
                        SuspendOtherThreads(*proc, tid);
                        ctx.EFlags |= kX64TrapFlag;
                        SetThreadContext(tIt->second.handle, &ctx);
                        proc->rearmBpAddr = ctx.Rip;
                        proc->rearmThreadId = tid;
                        proc->rearmResumeAfter = true;
                    }
                }
            }
        }
        m_resumeRequested = true;
        ok = true;
    });
    return ok;
}

bool DebugSession::SingleStep(uint32_t threadId, bool freezeOthers) {
    bool ok = false;
    RunOnDebugThread([&] {
        if (!m_attached || !m_isPaused) {
            return;
        }
        uint32_t tid = (threadId != 0) ? threadId : m_pausedTid;
        auto* proc = ResolveProcessForThread(tid);
        if (!proc) return;
        auto tIt = proc->threads.find(tid);
        if (tIt == proc->threads.end() || !tIt->second.handle) {
            return;
        }

        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(tIt->second.handle, &ctx)) {
            return;
        }

        if (freezeOthers) {
            SuspendOtherThreads(*proc, tid);
        }

        auto bpIt = proc->breakpoints.find(ctx.Rip);
        if (bpIt != proc->breakpoints.end() && bpIt->second.active) {
            PatchBreakpointByte(*proc, ctx.Rip, bpIt->second.originalByte);
            if (!freezeOthers) {
                SuspendOtherThreads(*proc, tid);
            }
            proc->rearmBpAddr = ctx.Rip;
            proc->rearmThreadId = tid;
            proc->rearmResumeAfter = false;
        } else {
            proc->userStepThreadId = tid;
        }

        ctx.EFlags |= kX64TrapFlag;
        SetThreadContext(tIt->second.handle, &ctx);
        m_resumeRequested = true;
        ok = true;
    });
    return ok;
}

bool DebugSession::StepRange(uint32_t threadId, uint64_t rangeStart, uint64_t rangeEnd,
                             uint64_t funcStart, uint64_t funcEnd, bool stepOver, bool freezeOthers) {
    bool ok = false;
    RunOnDebugThread([&] {
        if (!m_attached || !m_isPaused) {
            return;
        }
        uint32_t tid = (threadId != 0) ? threadId : m_pausedTid;
        auto* proc = ResolveProcessForThread(tid);
        if (!proc) return;
        auto tIt = proc->threads.find(tid);
        if (tIt == proc->threads.end() || !tIt->second.handle) {
            return;
        }

        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(tIt->second.handle, &ctx)) {
            return;
        }

        ClearRangeStep(*proc);
        proc->rangeStepping = true;
        proc->rangeStepOver = stepOver;
        proc->rangeFreezeOthers = freezeOthers;
        proc->rangeStart = rangeStart;
        proc->rangeEnd = rangeEnd;
        proc->rangeFuncStart = funcStart;
        proc->rangeFuncEnd = funcEnd;
        proc->rangePrevRsp = ctx.Rsp;
        proc->rangeStartRsp = ctx.Rsp;
        proc->rangeStepCount = 0;
        proc->userStepThreadId = tid;

        if (freezeOthers) {
            SuspendOtherThreads(*proc, tid);
        }

        auto bpIt = proc->breakpoints.find(ctx.Rip);
        if (bpIt != proc->breakpoints.end() && bpIt->second.active) {
            PatchBreakpointByte(*proc, ctx.Rip, bpIt->second.originalByte);
            if (!freezeOthers) {
                SuspendOtherThreads(*proc, tid);
            }
            proc->rearmBpAddr = ctx.Rip;
            proc->rearmThreadId = tid;
            proc->rearmResumeAfter = false;
        }

        ctx.EFlags |= kX64TrapFlag;
        SetThreadContext(tIt->second.handle, &ctx);
        m_resumeRequested = true;
        ok = true;
    });
    return ok;
}

bool DebugSession::Pause() {
    bool ok = false;
    RunOnDebugThread([&] {
        if (!m_attached || m_processes.empty()) {
            return;
        }
        if (m_isPaused) {
            ok = true;
            return;
        }
        // Prefer pausing a process that has a target module loaded; fallback to any active process
        ProcessRecord* target = nullptr;
        for (auto& [pid, proc] : m_processes) {
            for (const auto& [base, mod] : proc->modules) {
                if (mod.isTarget) {
                    target = proc.get();
                    break;
                }
            }
            if (target) break;
        }
        if (!target) {
            target = m_processes.begin()->second.get();
        }
        target->pauseRequested = true;
        ok = (DebugBreakProcess(target->hProcess) != 0);
    });
    return ok;
}

bool DebugSession::Terminate() {
    bool ok = false;
    RunOnDebugThread([&] {
        for (auto& [pid, proc] : m_processes) {
            if (proc && proc->hProcess) {
                TerminateProcess(proc->hProcess, 0);
            }
        }
        if (m_isPaused) {
            m_resumeRequested = true;
        }
        ok = true;
    });
    return ok;
}

bool DebugSession::SetBreakpoint(uint32_t pid, uint64_t address, bool isInternal, uint32_t& outBpId) {
    bool ok = false;
    RunOnDebugThread([&] {
        auto* proc = ResolveProcess(pid);
        if (!proc || !proc->hProcess) {
            return;
        }
        auto it = proc->breakpoints.find(address);
        if (it != proc->breakpoints.end()) {
            if (!isInternal) {
                it->second.userVisible = true;
            } else {
                it->second.isInternal = true;
            }
            if (!it->second.active) {
                PatchBreakpointByte(*proc, address, kX64Int3);
                it->second.active = true;
            }
            outBpId = it->second.id;
            ok = true;
            return;
        }

        uint8_t orig = 0;
        if (!ReadOriginalByte(*proc, address, orig)) {
            return;
        }
        if (!PatchBreakpointByte(*proc, address, kX64Int3)) {
            return;
        }

        BreakpointRecord rec{};
        rec.id = m_nextBpId++;
        rec.address = address;
        rec.originalByte = orig;
        rec.isInternal = isInternal;
        rec.userVisible = !isInternal;
        rec.active = true;
        proc->breakpoints[address] = rec;
        proc->recentlyRemovedBreakpoints.erase(address);
        outBpId = rec.id;
        ok = true;
    });
    return ok;
}

bool DebugSession::RemoveBreakpoint(uint32_t pid, uint64_t address) {
    bool ok = false;
    RunOnDebugThread([&] {
        auto* proc = ResolveProcess(pid);
        if (!proc) {
            ok = true;
            return;
        }
        auto it = proc->breakpoints.find(address);
        if (it == proc->breakpoints.end()) {
            ok = true;
            return;
        }
        if (it->second.active) {
            PatchBreakpointByte(*proc, address, it->second.originalByte);
        }
        proc->recentlyRemovedBreakpoints.insert(address);
        proc->breakpoints.erase(it);
        ok = true;
    });
    return ok;
}

bool DebugSession::ReadMemory(uint32_t pid, uint64_t address, uint32_t size, std::vector<uint8_t>& outData) {
    bool ok = false;
    RunOnDebugThread([&] {
        outData.clear();
        auto* proc = ResolveProcess(pid);
        if (!proc || !proc->hProcess || size == 0) {
            return;
        }
        outData.resize(size);
        SIZE_T bytesRead = 0;
        if (!ReadProcessMemory(proc->hProcess, reinterpret_cast<LPCVOID>(address),
                               outData.data(), size, &bytesRead) ||
            bytesRead == 0) {
            outData.clear();
            return;
        }
        outData.resize(bytesRead);

        for (const auto& [bpAddr, bp] : proc->breakpoints) {
            if (bp.active && bpAddr >= address && bpAddr < address + outData.size()) {
                outData[static_cast<size_t>(bpAddr - address)] = bp.originalByte;
            }
        }
        ok = true;
    });
    return ok;
}

bool DebugSession::WriteMemory(uint32_t pid, uint64_t address, const std::vector<uint8_t>& data) {
    bool ok = false;
    RunOnDebugThread([&] {
        auto* proc = ResolveProcess(pid);
        if (!proc || !proc->hProcess || data.empty()) {
            return;
        }
        SIZE_T written = 0;
        ok = (WriteProcessMemory(proc->hProcess, reinterpret_cast<LPVOID>(address),
                                 data.data(), data.size(), &written) != 0 &&
              written == data.size());
    });
    return ok;
}

bool DebugSession::GetRegs(uint32_t threadId, X64Regs& outRegs) {
    bool ok = false;
    RunOnDebugThread([&] {
        std::memset(&outRegs, 0, sizeof(outRegs));
        uint32_t tid = (threadId != 0) ? threadId : m_pausedTid;
        auto* proc = ResolveProcessForThread(tid);
        if (!proc) return;
        auto it = proc->threads.find(tid);
        if (it == proc->threads.end() || !it->second.handle) {
            return;
        }
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
        if (!GetThreadContext(it->second.handle, &ctx)) {
            return;
        }
        outRegs.rax = ctx.Rax;
        outRegs.rbx = ctx.Rbx;
        outRegs.rcx = ctx.Rcx;
        outRegs.rdx = ctx.Rdx;
        outRegs.rsi = ctx.Rsi;
        outRegs.rdi = ctx.Rdi;
        outRegs.rbp = ctx.Rbp;
        outRegs.rsp = ctx.Rsp;
        outRegs.r8 = ctx.R8;
        outRegs.r9 = ctx.R9;
        outRegs.r10 = ctx.R10;
        outRegs.r11 = ctx.R11;
        outRegs.r12 = ctx.R12;
        outRegs.r13 = ctx.R13;
        outRegs.r14 = ctx.R14;
        outRegs.r15 = ctx.R15;
        outRegs.rip = ctx.Rip;
        outRegs.eflags = ctx.EFlags;
        ok = true;
    });
    return ok;
}

std::vector<ThreadInfo> DebugSession::ListThreads() {
    std::vector<ThreadInfo> result;
    RunOnDebugThread([&] {
        for (const auto& [pid, proc] : m_processes) {
            for (const auto& [tid, tr] : proc->threads) {
                result.push_back(ThreadInfo{pid, tid, tr.startAddress});
            }
        }
    });
    return result;
}

std::vector<ModuleInfo> DebugSession::ListModules() {
    std::vector<ModuleInfo> result;
    RunOnDebugThread([&] {
        for (const auto& [pid, proc] : m_processes) {
            for (const auto& [base, mod] : proc->modules) {
                result.push_back(mod);
            }
        }
    });
    return result;
}

} // namespace wdbg
