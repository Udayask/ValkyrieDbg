#pragma once

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace wdbg {

namespace detail {

inline std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

inline std::string TrimAscii(const std::string& s) {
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

inline std::string EscapeJsonStr(const std::string& s) {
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

} // namespace detail

template <AgentTraits Traits>
DebugSessionT<Traits>::DebugSessionT(EventCallback onEvent)
    : m_onEvent(std::move(onEvent)) {}

template <AgentTraits Traits>
DebugSessionT<Traits>::~DebugSessionT() {
    Stop();
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::Start() {
    m_shutdown = false;
    m_thread = std::thread(&DebugSessionT::DebugLoopMain, this);
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::Stop() {
    m_shutdown = true;
    m_cmdCv.notify_all();
    if (m_thread.joinable()) {
        m_thread.join();
    }
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::RunOnDebugThread(std::function<void()> fn, const char* what, uint32_t arg) {
    if (m_shutdown) {
        return;
    }
    PendingCommand cmd;
    cmd.fn = std::move(fn);
    cmd.what = what ? what : "cmd";
    cmd.arg = arg;
    {
        std::lock_guard<std::mutex> lk(m_cmdMtx);
        m_cmdQueue.push(&cmd);
    }
    m_cmdCv.notify_one();

    // B49 watchdog: an RPC whose command doesn't finish (debug thread blocked in an OS call, or busy with an event)
    // otherwise hangs the adapter silently. Report it from this (waiting) thread at 2, 4, 8, ... s; EvtDiagLog is
    // always flushed by the adapter, so the last record names the stuck request and the debug thread's phase.
    const auto t0 = std::chrono::steady_clock::now();
    auto nextReport = std::chrono::seconds(2);
    bool reported = false;
    std::unique_lock<std::mutex> doneLk(cmd.doneMtx);
    while (!cmd.doneCv.wait_until(doneLk, t0 + nextReport, [&] { return cmd.done || m_shutdown.load(); })) {
        const auto waitedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::steady_clock::now() - t0).count();
        const char* phase = m_dbgPhase.load();
        const bool started = cmd.started.load();
        doneLk.unlock();
        char diagBuf[256];
        std::snprintf(diagBuf, sizeof(diagBuf),
                      "{\"what\":\"%s\",\"arg\":%u,\"started\":%s,\"phase\":\"%s\",\"waitMs\":%lld}",
                      cmd.what, cmd.arg, started ? "true" : "false", phase ? phase : "?",
                      static_cast<long long>(waitedMs));
        EmitDiag(DiagLevel::Warn, "agent", "debug_thread_slow", diagBuf);
        reported = true;
        nextReport *= 2;
        doneLk.lock();
    }
    if (reported) {
        const auto waitedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::steady_clock::now() - t0).count();
        doneLk.unlock();
        char diagBuf[160];
        std::snprintf(diagBuf, sizeof(diagBuf), "{\"what\":\"%s\",\"arg\":%u,\"waitMs\":%lld}",
                      cmd.what, cmd.arg, static_cast<long long>(waitedMs));
        EmitDiag(DiagLevel::Warn, "agent", "debug_thread_slow_done", diagBuf);
    }
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::DrainCommands() {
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
            cmd->started = true;
            cmd->fn();
        }
        if (cmd) {
            std::lock_guard<std::mutex> doneLk(cmd->doneMtx);
            cmd->done = true;
            cmd->doneCv.notify_one();
        }
    }
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::WaitWhilePaused() {
    m_isPaused = true;
    m_resumeRequested = false;
    m_dbgPhase = "paused";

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
    m_dbgPhase = "resuming";
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::DebugLoopMain() {
    while (!m_shutdown) {
        DrainCommands();

        if (!m_attached) {
            std::unique_lock<std::mutex> lk(m_cmdMtx);
            m_cmdCv.wait_for(lk, std::chrono::milliseconds(20),
                             [&] { return !m_cmdQueue.empty() || m_shutdown.load(); });
            continue;
        }

        DebugEvent ev{};
        m_dbgPhase = "wait_event";
        if (!m_backend.WaitForEvent(ev, 15)) {
            continue;
        }

        ContinueDisposition continueStatus = ContinueDisposition::Handled;
        bool shouldPause = false;
        m_dbgPhase = "handle_event";
        HandleDebugEvent(ev, continueStatus, shouldPause);

        if (ev.kind == OsDebugEventKind::ProcessExited) {
            uint32_t exitCode = ev.exitCode;
            m_backend.ContinueEvent(ev.pid, ev.tid, continueStatus);
            CleanupProcess(ev.pid);

            // Fast game launchers (e.g. Steam / test_launcher.exe) can exit 1-15ms BEFORE Windows
            // delivers CREATE_PROCESS_DEBUG_EVENT for the spawned child game (in both filtered and
            // unfiltered targetDlls modes). Poll briefly before declaring the debug session ended!
            if (m_processes.empty() && m_followChildren && !m_terminating) {
                auto graceEnd = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
                while (m_processes.empty() && !m_shutdown && !m_terminating &&
                       std::chrono::steady_clock::now() < graceEnd) {
                    DebugEvent childEv{};
                    if (m_backend.WaitForEvent(childEv, 25)) {
                        ContinueDisposition cStatus = ContinueDisposition::Handled;
                        bool cPause = false;
                        HandleDebugEvent(childEv, cStatus, cPause);
                        if (cPause && m_attached) {
                            m_pausedPid = childEv.pid;
                            m_pausedTid = childEv.tid;
                            m_continueStatus = cStatus;
                            WaitWhilePaused();
                            if (m_attached) {
                                m_backend.ContinueEvent(m_pausedPid, m_pausedTid, m_continueStatus);
                            }
                        } else {
                            m_backend.ContinueEvent(childEv.pid, childEv.tid, cStatus);
                        }
                        break;
                    }
                }
            }

            if (m_processes.empty()) {
                ByteWriter w;
                w.WriteU32(exitCode);
                EmitEvent(MsgType::EvtProcessExit, w);
                ResetAllState();
            }
            continue;
        }

        if (shouldPause && m_attached) {
            m_pausedPid = ev.pid;
            m_pausedTid = ev.tid;
            m_continueStatus = continueStatus;
            WaitWhilePaused();
            if (m_attached) {
                m_backend.ContinueEvent(m_pausedPid, m_pausedTid, m_continueStatus);
                if (m_pendingBreakOnResume && !m_detachAfterResume && !m_processes.empty()) {
                    m_pendingBreakOnResume = false;
                    ProcessRecord* target = nullptr;
                    for (auto& [pid, proc] : m_processes) {
                        for (const auto& [base, mod] : proc->modules) {
                            if (mod.isTarget) { target = proc.get(); break; }
                        }
                        if (target) break;
                    }
                    if (!target) target = m_processes.begin()->second.get();
                    if (target && HasHandle(target->hProcess)) {
                        target->pauseRequested = true;
                        m_backend.BreakProcess(target->hProcess);
                    }
                }
                if (m_detachAfterResume) {
                    m_detachAfterResume = false;
                    // Drain any queued sibling-thread breakpoint hits or in-flight remote breakin
                    // before detaching so the target never crashes with 0x80000003!
                    auto drainDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
                    while (std::chrono::steady_clock::now() < drainDeadline) {
                        bool anyWaitingInit = false;
                        for (const auto& [dpid, dproc] : m_processes) {
                            if (dproc && !dproc->sawInitialBreakpoint) { anyWaitingInit = true; break; }
                        }
                        DebugEvent dev{};
                        if (!m_backend.WaitForEvent(dev, anyWaitingInit ? 25 : 15)) {
                            if (!anyWaitingInit) break;
                            continue;
                        }
                        ContinueDisposition st = ContinueDisposition::Handled;
                        if (dev.kind == OsDebugEventKind::Exception) {
                            uint32_t ecode = dev.exceptionCode;
                            uint64_t eaddr = dev.exceptionAddress;
                            auto* dp = ResolveProcess(dev.pid);
                            if (ecode == kExcCodeBreakpoint && dp) {
                                if (dp->recentlyRemovedBreakpoints.count(eaddr)) {
                                    auto tit = dp->threads.find(dev.tid);
                                    if (tit != dp->threads.end() && HasThreadHandle(tit->second.handle)) {
                                        Registers r{};
                                        if (m_backend.GetThreadRegs(tit->second.handle, r, false)) {
                                            Arch::SetIp(r, eaddr);
                                            m_backend.SetThreadRegs(tit->second.handle, r);
                                        }
                                    }
                                    st = ContinueDisposition::Handled;
                                } else if (!dp->sawInitialBreakpoint) {
                                    dp->sawInitialBreakpoint = true;
                                    st = ContinueDisposition::Handled;
                                } else {
                                    st = ContinueDisposition::NotHandled;
                                }
                            } else if (ecode != kExcCodeSingleStep) {
                                st = ContinueDisposition::NotHandled;
                            }
                        } else if ((dev.kind == OsDebugEventKind::ProcessCreated ||
                                    dev.kind == OsDebugEventKind::DllLoaded) &&
                                   HasFileHandle(dev.fileHandle)) {
                            m_backend.CloseFileHandle(dev.fileHandle);
                        }
                        m_backend.ContinueEvent(dev.pid, dev.tid, st);
                    }
                    m_backend.SetKillOnExit(false);
                    std::vector<uint32_t> pids;
                    for (const auto& [pid, p] : m_processes) pids.push_back(pid);
                    for (uint32_t pid : pids) {
                        m_backend.DetachProcess(pid);
                    }
                    ResetAllState();
                }
            }
        } else if (m_attached) {
            m_backend.ContinueEvent(ev.pid, ev.tid, continueStatus);
        }

        if (m_pendingHelperDetachPid != 0 && m_attached) {
            const uint32_t helperPid = m_pendingHelperDetachPid;
            m_pendingHelperDetachPid = 0;
            const bool ok = m_backend.DetachProcess(helperPid);
            char diagBuf[96];
            std::snprintf(diagBuf, sizeof(diagBuf), "{\"pid\":%u,\"ok\":%s}", helperPid, ok ? "true" : "false");
            EmitDiag(DiagLevel::Info, "agent", "console_host_detached", diagBuf);
            if (ok) CleanupProcess(helperPid);
        }
    }

    for (auto& [pid, proc] : m_processes) {
        if (proc && HasHandle(proc->hProcess)) {
            m_backend.TerminateProcess(proc->hProcess, 1);
        }
    }
    ResetAllState();
    DrainCommands();
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::HandleDebugEvent(const DebugEvent& ev,
                                             ContinueDisposition& outContinueStatus,
                                             bool& outShouldPause) {
    outContinueStatus = ContinueDisposition::Handled;
    outShouldPause = false;

    switch (ev.kind) {
    case OsDebugEventKind::ProcessCreated: {
        auto proc = std::make_unique<ProcessRecord>();
        proc->pid = ev.pid;
        proc->hProcess = ev.processHandle;
        proc->isRootProcess = (ev.pid == m_rootPid) || (m_processes.empty() && m_rootPid == 0);
        if (m_rootPid == 0) {
            m_rootPid = ev.pid;
        }

        ThreadRecord tr{};
        tr.pid = ev.pid;
        tr.tid = ev.tid;
        tr.handle = ev.threadHandle;
        tr.startAddress = ev.startAddress;
        proc->threads[tr.tid] = tr;
        m_threadToPid[tr.tid] = ev.pid;

        ModuleInfo mod{};
        if (m_backend.InspectModule(proc->hProcess, ev.imageBase, ev.fileHandle, mod)) {
            mod.pid = ev.pid;
            mod.isTarget = MatchesTargetFilter(mod.dllName) ? 1 : 0;
            proc->hasTargetExe = (mod.isTarget != 0);
            proc->modules[mod.baseAddress] = mod;
            if (!proc->isRootProcess && IsConsoleHostHelper(mod.dllName)) {
                // B39: Wine's console host for a console debuggee. Not announced; detached once this event is
                // continued (DebugLoopMain), so it can't freeze while the user is paused.
                m_pendingHelperDetachPid = ev.pid;
                if (HasFileHandle(ev.fileHandle)) m_backend.CloseFileHandle(ev.fileHandle);
                m_processes[ev.pid] = std::move(proc);
                break;
            }
            std::fprintf(stderr, "[agent] process created: pid=%u exe=%s @ 0x%llx (target=%u, root=%d)\n",
                         ev.pid, mod.dllName.c_str(),
                         static_cast<unsigned long long>(mod.baseAddress),
                         mod.isTarget, proc->isRootProcess ? 1 : 0);
            char diagBuf[512];
            std::snprintf(diagBuf, sizeof(diagBuf),
                          "{\"pid\":%u,\"exe\":\"%s\",\"base\":\"0x%llx\",\"target\":%u,\"root\":%s}",
                          ev.pid, detail::EscapeJsonStr(mod.dllName).c_str(),
                          static_cast<unsigned long long>(mod.baseAddress),
                          mod.isTarget, proc->isRootProcess ? "true" : "false");
            EmitDiag(DiagLevel::Info, "agent", "process_created", diagBuf);
            ByteWriter w;
            w.WriteModuleInfo(mod);
            EmitEvent(MsgType::EvtModuleLoad, w);
        }
        if (HasFileHandle(ev.fileHandle)) {
            m_backend.CloseFileHandle(ev.fileHandle);
        }
        m_processes[ev.pid] = std::move(proc);
        break;
    }

    case OsDebugEventKind::ThreadCreated: {
        auto* proc = ResolveProcess(ev.pid);
        if (!proc) break;
        ThreadRecord tr{};
        tr.pid = ev.pid;
        tr.tid = ev.tid;
        tr.handle = ev.threadHandle;
        tr.startAddress = ev.startAddress;
        proc->threads[tr.tid] = tr;
        m_threadToPid[tr.tid] = ev.pid;

        ByteWriter w;
        w.WriteU32(tr.tid);
        EmitEvent(MsgType::EvtThreadCreate, w);
        break;
    }

    case OsDebugEventKind::ThreadExited: {
        if (auto* proc = ResolveProcess(ev.pid)) {
            proc->threads.erase(ev.tid);
        }
        m_threadToPid.erase(ev.tid);
        ByteWriter w;
        w.WriteU32(ev.tid);
        EmitEvent(MsgType::EvtThreadExit, w);
        break;
    }

    case OsDebugEventKind::DllLoaded: {
        auto* proc = ResolveProcess(ev.pid);
        if (proc) {
            ModuleInfo mod{};
            if (m_backend.InspectModule(proc->hProcess, ev.imageBase, ev.fileHandle, mod)) {
                mod.pid = ev.pid;
                // An .exe image arriving as a DLL load (e.g. Wine mapping the child exe into the launcher
                // during CreateProcess) is never a target: no micro-pause, no entry/deferred BP binding.
                mod.isTarget = (!mod.isExeImage && MatchesTargetFilter(mod.dllName)) ? 1 : 0;
                proc->modules[mod.baseAddress] = mod;

                ByteWriter w;
                w.WriteModuleInfo(mod);
                EmitEvent(MsgType::EvtModuleLoad, w);

                if (mod.isTarget) {
                    proc->sawTargetDll = true;
                    std::fprintf(stderr, "[agent] target DLL loaded (pid=%u): %s @ 0x%llx (pdb=%s)\n",
                                 ev.pid, mod.dllName.c_str(),
                                 static_cast<unsigned long long>(mod.baseAddress),
                                 mod.pdbPath.c_str());
                    char diagBuf[1024];
                    std::snprintf(diagBuf, sizeof(diagBuf),
                                  "{\"pid\":%u,\"dll\":\"%s\",\"base\":\"0x%llx\",\"size\":%u,\"pdbAge\":%u}",
                                  ev.pid, detail::EscapeJsonStr(mod.dllName).c_str(),
                                  static_cast<unsigned long long>(mod.baseAddress),
                                  mod.imageSize, mod.pdbAge);
                    EmitDiag(DiagLevel::Info, "agent", "target_dll_loaded", diagBuf);
                    StoppedInfo stop{};
                    stop.reason = StopReason::TargetDllLoaded;
                    stop.pid = ev.pid;
                    stop.threadId = ev.tid;
                    stop.address = mod.baseAddress;
                    EmitStopped(stop);
                    outShouldPause = true;
                }
            }
        }
        if (HasFileHandle(ev.fileHandle)) {
            m_backend.CloseFileHandle(ev.fileHandle);
        }
        break;
    }

    case OsDebugEventKind::DllUnloaded: {
        uint64_t base = ev.imageBase;
        uint32_t imgSize = 0;
        uint32_t purgedBps = 0;
        bool wasTarget = false;
        std::string unloadedName;
        if (auto* proc = ResolveProcess(ev.pid)) {
            if (auto mit = proc->modules.find(base); mit != proc->modules.end()) {
                imgSize = mit->second.imageSize;
                wasTarget = (mit->second.isTarget != 0);
                unloadedName = mit->second.dllName;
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
                          ev.pid, detail::EscapeJsonStr(unloadedName).c_str(),
                          static_cast<unsigned long long>(base), imgSize, purgedBps);
            EmitDiag(DiagLevel::Info, "agent", "dll_unloaded", diagBuf);
        }
        ByteWriter w;
        w.WriteU32(ev.pid);
        w.WriteU64(base);
        w.WriteU32(imgSize);
        EmitEvent(MsgType::EvtModuleUnload, w);
        break;
    }

    case OsDebugEventKind::DebugOutput: {
        auto* proc = ResolveProcess(ev.pid);
        if (!proc) break;
        std::string text;
        if (m_backend.ReadDebugString(proc->hProcess, ev.debugStringAddr, ev.debugStringLen,
                                      ev.debugStringUnicode, text) &&
            !text.empty()) {
            ByteWriter w;
            w.WriteString(text);
            EmitEvent(MsgType::EvtOutput, w);
        }
        break;
    }

    case OsDebugEventKind::ProcessExited:
        break;

    case OsDebugEventKind::Exception: {
        auto* proc = ResolveProcess(ev.pid);
        if (!proc) break;

        uint32_t code = ev.exceptionCode;
        const uint64_t excAddr = ev.exceptionAddress;
        const bool firstChance = ev.firstChance;

        // Software single-step BRK (native ARM64EC code): the stepping thread arriving at one of the planted
        // successors IS the single-step trap, so convert it and let the single-step logic below handle it.
        bool softOwned = false;
        if (code == kExcCodeBreakpoint && proc->softStepTid != 0 && IsSoftStepAddr(*proc, excAddr, &softOwned)) {
            auto tIt = proc->threads.find(ev.tid);
            Registers regs{};
            bool gotCtx = (tIt != proc->threads.end() && HasThreadHandle(tIt->second.handle) &&
                           m_backend.GetThreadRegs(tIt->second.handle, regs, false));
            if (gotCtx) {
                Arch::SetIp(regs, excAddr);
                m_backend.SetThreadRegs(tIt->second.handle, regs);
            }
            if (ev.tid == proc->softStepTid) {
                // B43: remember if a native soft-step landed in dynamic code outside every loaded module so the
                // next step doesn't fall back to x64 Trap Flag (which kills native threads under Wine/FEX).
                if (tIt != proc->threads.end()) {
                    bool inAnyModule = false;
                    for (const auto& [base, mod] : proc->modules) {
                        if (excAddr >= base && excAddr - base < mod.imageSize) {
                            inAnyModule = true;
                            break;
                        }
                    }
                    tIt->second.inNativeOutsideModule = !inAnyModule;
                }

                // B42: if a pre-existing user-visible BP sits at this successor, do not swallow it as an
                // internal single-step. Re-arm any previous BP we were stepping off first, cancel the soft-step,
                // and let the normal breakpoint path below report StopReason::Breakpoint.
                auto existingBp = proc->breakpoints.find(excAddr);
                const bool hitUserBp = (!softOwned && existingBp != proc->breakpoints.end() &&
                                        existingBp->second.active && existingBp->second.userVisible);
                if (hitUserBp) {
                    if (proc->rearmBpAddr != 0 && ev.tid == proc->rearmThreadId) {
                        auto rIt = proc->breakpoints.find(proc->rearmBpAddr);
                        if (rIt != proc->breakpoints.end() && rIt->second.active) {
                            PatchBreakpointBytes(*proc, proc->rearmBpAddr, OpcodeFor(rIt->second));
                        }
                        proc->rearmBpAddr = 0;
                        proc->rearmThreadId = 0;
                        proc->rearmResumeAfter = false;
                    }
                    CancelSoftStep(*proc);
                } else {
                    proc->lastStepCallRet = proc->softStepCallRet;
                    CancelSoftStep(*proc);
                    if (!proc->rangeFreezeOthers && proc->rearmBpAddr == 0) {
                        ResumeSuspendedThreads(*proc);
                    }
                    code = kExcCodeSingleStep;
                }
            } else if (softOwned) {
                // B41: A sibling hit a transient step BRK while softStepTid hasn't reached it yet.
                // Suspend the sibling so it doesn't spin re-executing the still-patched BRK; it will be
                // resumed once CancelSoftStep removes the BRK.
                if (tIt != proc->threads.end() && HasThreadHandle(tIt->second.handle) &&
                    std::find(proc->suspendedThreads.begin(), proc->suspendedThreads.end(), ev.tid) ==
                        proc->suspendedThreads.end()) {
                    if (m_backend.SuspendThread(tIt->second.handle)) {
                        proc->suspendedThreads.push_back(ev.tid);
                    }
                }
                outContinueStatus = ContinueDisposition::Handled;
                outShouldPause = false;
                break;
            }
        }

        if (code == kExcCodeBreakpoint) {
            if (proc->pauseRequested) {
                proc->pauseRequested = false;
                StoppedInfo stop{};
                stop.reason = StopReason::Pause;
                stop.pid = ev.pid;
                stop.threadId = ev.tid;
                stop.address = excAddr;
                stop.exceptionCode = code;
                stop.isFirstChance = 1;
                EmitStopped(stop);
                outShouldPause = true;
                break;
            }

            // Check our own installed software breakpoints BEFORE !sawInitialBreakpoint
            auto bpIt = proc->breakpoints.find(excAddr);
            if (bpIt != proc->breakpoints.end() && bpIt->second.active) {
                auto tIt = proc->threads.find(ev.tid);
                Registers regs{};
                bool gotCtx = (tIt != proc->threads.end() && HasThreadHandle(tIt->second.handle) &&
                               m_backend.GetThreadRegs(tIt->second.handle, regs, false));
                if (gotCtx) {
                    Arch::SetIp(regs, excAddr);
                    m_backend.SetThreadRegs(tIt->second.handle, regs);
                }

                // Sibling thread arrived while rearmThreadId is mid-rearm at this exact address
                if (proc->rearmBpAddr == excAddr && ev.tid != proc->rearmThreadId) {
                    outContinueStatus = ContinueDisposition::Handled;
                    outShouldPause = false;
                    break;
                }

                // Handle agent-side StepRange temporary return breakpoint
                if (proc->rangeStepping && proc->rangeTempBpAddr == excAddr) {
                    if (ev.tid == proc->userStepThreadId) {
                        // In a recursive call, inner frames return to the exact same retAddr with a deeper SP.
                        // B37: native ARM64 callees may legitimately return with a lower SP (ARM64EC /GS
                        // __security_push_cookie pushes the cookie), so for a native call into another function a
                        // deeper SP is recursion only if FP differs too (FP is callee-saved; an inner recursive
                        // frame that chains FP has its own). A direct recursive BL keeps the SP-only rule: MSVC
                        // ARM64 code doesn't always set up FP, so inner frames can share the caller's FP.
                        const bool deeperSp = gotCtx && proc->rangeCallSp != 0 && Arch::GetSp(regs) < proc->rangeCallSp;
                        const bool recursiveHit =
                            deeperSp && (!proc->rangeCallNative || proc->rangeCallRecursive ||
                                         Arch::GetFp(regs) != proc->rangeCallFp);
                        if (recursiveHit && !bpIt->second.userVisible) {
                            PatchBreakpointBytes(*proc, excAddr, bpIt->second.Original());
                            SuspendOtherThreads(*proc, ev.tid);
                            if (ArmSingleStep(*proc, ev.tid, tIt->second.handle, regs)) {
                                proc->rearmBpAddr = excAddr;
                                proc->rearmThreadId = ev.tid;
                                proc->rearmResumeAfter = true;
                                outContinueStatus = ContinueDisposition::Handled;
                                outShouldPause = false;
                                break;
                            }
                            // B40: failed to arm step-over of recursive return BP — abort step cleanly instead of hanging!
                            ClearRangeStep(*proc);
                            ResumeSuspendedThreads(*proc);
                            StoppedInfo stop{};
                            stop.reason = StopReason::SingleStep;
                            stop.pid = ev.pid;
                            stop.threadId = ev.tid;
                            stop.address = excAddr;
                            stop.exceptionCode = code;
                            stop.isFirstChance = 1;
                            EmitStopped(stop);
                            outShouldPause = true;
                            break;
                        }

                        RemoveInternalBp(*proc, excAddr);
                        proc->rangeTempBpAddr = 0;
                        proc->rangeCallSp = 0;
                        proc->rangeCallFp = 0;
                        proc->rangeCallNative = false;
                        proc->rangeCallRecursive = false;
                        if (gotCtx) {
                            proc->rangePrevSp = Arch::GetSp(regs);
                        }
                        // If still inside the same source line (e.g., two calls on one line), keep stepping!
                        if (gotCtx && Arch::GetIp(regs) >= proc->rangeStart && Arch::GetIp(regs) < proc->rangeEnd &&
                            proc->rangeStepCount < kRangeStepBudget) {
                            if (proc->rangeFreezeOthers) {
                                SuspendOtherThreads(*proc, ev.tid);
                            }
                            if (ArmSingleStep(*proc, ev.tid, tIt->second.handle, regs)) {
                                outContinueStatus = ContinueDisposition::Handled;
                                outShouldPause = false;
                                break;
                            }
                            // B40: fall through to stop cleanly & thaw siblings if ArmSingleStep failed
                        }
                        ClearRangeStep(*proc);
                        ResumeSuspendedThreads(*proc);
                        StoppedInfo stop{};
                        stop.reason = StopReason::SingleStep;
                        stop.pid = ev.pid;
                        stop.threadId = ev.tid;
                        stop.address = excAddr;
                        stop.exceptionCode = code;
                        stop.isFirstChance = 1;
                        EmitStopped(stop);
                        outShouldPause = true;
                        break;
                    } else if (!bpIt->second.userVisible) {
                        // Another thread hit our internal StepRange return BP: step it past silently
                        PatchBreakpointBytes(*proc, excAddr, bpIt->second.Original());
                        SuspendOtherThreads(*proc, ev.tid);
                        if (gotCtx && ArmSingleStep(*proc, ev.tid, tIt->second.handle, regs)) {
                            proc->rearmBpAddr = excAddr;
                            proc->rearmThreadId = ev.tid;
                            proc->rearmResumeAfter = true;
                        } else {
                            // B40: cannot step sibling past return BP — abort StepRange & thaw siblings
                            ClearRangeStep(*proc);
                            ResumeSuspendedThreads(*proc);
                        }
                        outContinueStatus = ContinueDisposition::Handled;
                        outShouldPause = false;
                        break;
                    }
                }

                ClearRangeStep(*proc);
                CancelSoftStep(*proc);
                if (gotCtx && Arch::IsSingleStepEnabled(regs)) {
                    Arch::SetSingleStep(regs, false);
                    m_backend.SetThreadRegs(tIt->second.handle, regs);
                }
                if (!proc->suspendedThreads.empty()) {
                    ResumeSuspendedThreads(*proc);
                }
                proc->userStepThreadId = 0;

                StoppedInfo stop{};
                stop.reason = bpIt->second.userVisible ? StopReason::Breakpoint : StopReason::InternalBreakpoint;
                stop.pid = ev.pid;
                stop.threadId = ev.tid;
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
                    stop.pid = ev.pid;
                    stop.threadId = ev.tid;
                    stop.address = excAddr;
                    stop.exceptionCode = code;
                    stop.isFirstChance = 1;
                    EmitStopped(stop);
                    outShouldPause = true;
                } else if (proc->hasTargetExe) {
                    StoppedInfo stop{};
                    stop.reason = StopReason::TargetDllLoaded;
                    stop.pid = ev.pid;
                    stop.threadId = ev.tid;
                    stop.address = excAddr;
                    stop.exceptionCode = code;
                    stop.isFirstChance = 1;
                    EmitStopped(stop);
                    outShouldPause = true;
                }
                break;
            }

            // Stale multi-thread breakpoint: another thread hit the BP opcode before removal completed
            BreakpointRecord probe{};
            probe.native = IsNativeCodeAt(*proc, excAddr);
            // Outside every image either opcode may have been planted (soft-step successors use BRK there).
            const bool eitherOpcode = !probe.native && IsNativeCodeAt(*proc, excAddr, /*outsideModules=*/true);
            auto bpOp = OpcodeFor(probe);
            std::array<std::byte, kMaxBpSize> curStore{};
            std::span<std::byte> curBytes(curStore.data(), bpOp.size());
            bool isStillBpOpcode = false;
            if (proc->recentlyRemovedBreakpoints.count(excAddr) && ReadCodeBytes(*proc, excAddr, curBytes)) {
                isStillBpOpcode = std::equal(curBytes.begin(), curBytes.end(), bpOp.begin());
                if (!isStillBpOpcode && eitherOpcode) {
                    probe.native = true;
                    auto nativeOp = OpcodeFor(probe);
                    std::span<std::byte> nativeBytes(curStore.data(), nativeOp.size());
                    isStillBpOpcode = ReadCodeBytes(*proc, excAddr, nativeBytes) &&
                                      std::equal(nativeBytes.begin(), nativeBytes.end(), nativeOp.begin());
                }
                if (!isStillBpOpcode) {
                    auto tIt = proc->threads.find(ev.tid);
                    if (tIt != proc->threads.end() && HasThreadHandle(tIt->second.handle)) {
                        Registers regs{};
                        if (m_backend.GetThreadRegs(tIt->second.handle, regs, false)) {
                            Arch::SetIp(regs, excAddr);
                            m_backend.SetThreadRegs(tIt->second.handle, regs);
                        }
                    }
                    outContinueStatus = ContinueDisposition::Handled;
                    outShouldPause = false;
                    break;
                }
            }

            // Explicit DebugBreak() in target code. ARM64 BRK does not advance PC (x64 int3 does): step past it
            // so that continuing does not re-execute it forever.
            if constexpr (requires { Arch::NativeBreakpointBytes(); }) {
                std::array<std::byte, Arch::kNativeBreakpointSize> cur{};
                auto tIt = proc->threads.find(ev.tid);
                if (IsNativeCodeAt(*proc, excAddr) && ReadCodeBytes(*proc, excAddr, std::span<std::byte>(cur)) &&
                    std::equal(cur.begin(), cur.end(), Arch::NativeBreakpointBytes().begin()) &&
                    tIt != proc->threads.end() && HasThreadHandle(tIt->second.handle)) {
                    Registers regs{};
                    if (m_backend.GetThreadRegs(tIt->second.handle, regs, false) && Arch::GetIp(regs) == excAddr) {
                        Arch::SetIp(regs, excAddr + Arch::kNativeBreakpointSize);
                        m_backend.SetThreadRegs(tIt->second.handle, regs);
                    }
                }
            }
            StoppedInfo stop{};
            stop.reason = StopReason::Breakpoint;
            stop.pid = ev.pid;
            stop.threadId = ev.tid;
            stop.address = excAddr;
            stop.exceptionCode = code;
            stop.isFirstChance = firstChance ? 1 : 0;
            EmitStopped(stop);
            outShouldPause = true;
            break;
        }

        if (code == kExcCodeSingleStep) {
            if (proc->rearmBpAddr != 0 && ev.tid == proc->rearmThreadId) {
                auto bpIt = proc->breakpoints.find(proc->rearmBpAddr);
                if (bpIt != proc->breakpoints.end() && bpIt->second.active) {
                    PatchBreakpointBytes(*proc, proc->rearmBpAddr, OpcodeFor(bpIt->second));
                }
                bool resumeAfter = proc->rearmResumeAfter;
                proc->rearmBpAddr = 0;
                proc->rearmThreadId = 0;
                proc->rearmResumeAfter = false;

                if (resumeAfter) {
                    ResumeSuspendedThreads(*proc);
                    outContinueStatus = ContinueDisposition::Handled;
                    outShouldPause = false;
                    break;
                }
                if (!proc->rangeStepping) {
                    ResumeSuspendedThreads(*proc);
                    proc->userStepThreadId = 0;
                    StoppedInfo stop{};
                    stop.reason = StopReason::SingleStep;
                    stop.pid = ev.pid;
                    stop.threadId = ev.tid;
                    stop.address = excAddr;
                    stop.exceptionCode = code;
                    stop.isFirstChance = 1;
                    EmitStopped(stop);
                    outShouldPause = true;
                    break;
                }
            }

            if (proc->rangeStepping && ev.tid == proc->userStepThreadId) {
                auto tIt = proc->threads.find(ev.tid);
                Registers regs{};
                bool gotCtx = (tIt != proc->threads.end() && HasThreadHandle(tIt->second.handle) &&
                               m_backend.GetThreadRegs(tIt->second.handle, regs, false));
                ++proc->rangeStepCount;

                if (gotCtx) {
                    uint64_t ip = Arch::GetIp(regs);
                    uint64_t sp = Arch::GetSp(regs);
                    bool outsideLine = (ip < proc->rangeStart || ip >= proc->rangeEnd);
                    bool outsideFunc = (proc->rangeFuncEnd > proc->rangeFuncStart)
                                           ? (ip < proc->rangeFuncStart || ip >= proc->rangeFuncEnd)
                                           : outsideLine;
                    bool isRecursiveEntry =
                        (proc->rangeFuncEnd > proc->rangeFuncStart && ip == proc->rangeFuncStart);

                    // Detect CALL (or direct recursive call). x64: SP dropped by 8 and [SP] holds the return
                    // address in func. ARM64 (software step): the decoder saw BL/BLR and knows the return address.
                    const uint64_t armCallRet = proc->lastStepCallRet;
                    proc->lastStepCallRet = 0;
                    if (proc->rangeStepOver && (outsideFunc || isRecursiveEntry) &&
                        (armCallRet != 0 || sp + 8 == proc->rangePrevSp)) {
                        uint64_t retAddr = armCallRet;
                        size_t rd = sizeof(retAddr);
                        std::span<std::byte> retSpan(reinterpret_cast<std::byte*>(&retAddr), sizeof(retAddr));
                        bool validRet =
                            (armCallRet != 0 || m_backend.ReadMemory(proc->hProcess, sp, retSpan, rd)) &&
                            rd == sizeof(retAddr) && retAddr != 0 &&
                            (proc->rangeFuncEnd <= proc->rangeFuncStart ||
                             (retAddr >= proc->rangeFuncStart && retAddr < proc->rangeFuncEnd));
                        if (validRet && InstallInternalBp(*proc, retAddr)) {
                            proc->rangeTempBpAddr = retAddr;
                            proc->rangeCallSp = proc->rangePrevSp;
                            proc->rangeCallFp = Arch::GetFp(regs);  // BL leaves FP alone: still the caller's
                            proc->rangeCallNative = (armCallRet != 0);
                            proc->rangeCallRecursive = isRecursiveEntry;
                            ResumeSuspendedThreads(*proc);
                            outContinueStatus = ContinueDisposition::Handled;
                            outShouldPause = false;
                            break;
                        }
                    }

                    proc->rangePrevSp = sp;

                    if (!outsideLine && proc->rangeStepCount < kRangeStepBudget) {
                        // B33: a REP string instruction traps once per ITERATION under TF (a 1 MB memset
                        // is a million traps). Run it to completion behind an internal BP instead.
                        if (!IsNativeCodeAt(*proc, ip) && TrySkipRepeatedStringOp(*proc, ev.tid, ip, regs)) {
                            outContinueStatus = ContinueDisposition::Handled;
                            outShouldPause = false;
                            break;
                        }
                        if (ArmSingleStep(*proc, ev.tid, tIt->second.handle, regs)) {
                            outContinueStatus = ContinueDisposition::Handled;
                            outShouldPause = false;
                            break;
                        }
                        // B40: ArmSingleStep failed — fall through to ClearRangeStep + ResumeSuspendedThreads + stop!
                    }
                }

                if (proc->rangeStepCount >= kRangeStepBudget) {
                    char diagBuf[256];
                    std::snprintf(diagBuf, sizeof(diagBuf),
                                  "{\"pid\":%u,\"tid\":%u,\"rip\":\"0x%llx\",\"steps\":%d}",
                                  ev.pid, ev.tid, static_cast<unsigned long long>(excAddr),
                                  proc->rangeStepCount);
                    EmitDiag(DiagLevel::Info, "agent", "range_step_limit_reached", diagBuf);
                }
                ClearRangeStep(*proc);
                ResumeSuspendedThreads(*proc);
                StoppedInfo stop{};
                stop.reason = StopReason::SingleStep;
                stop.pid = ev.pid;
                stop.threadId = ev.tid;
                stop.address = excAddr;
                stop.exceptionCode = code;
                stop.isFirstChance = 1;
                EmitStopped(stop);
                outShouldPause = true;
                break;
            }

            if (proc->userStepThreadId != 0 && ev.tid == proc->userStepThreadId) {
                proc->userStepThreadId = 0;
                ResumeSuspendedThreads(*proc);
                StoppedInfo stop{};
                stop.reason = StopReason::SingleStep;
                stop.pid = ev.pid;
                stop.threadId = ev.tid;
                stop.address = excAddr;
                stop.exceptionCode = code;
                stop.isFirstChance = 1;
                EmitStopped(stop);
                outShouldPause = true;
                break;
            }

            outContinueStatus = ContinueDisposition::NotHandled;
            break;
        }

        // B35: exceptions that only exist because a debugger is attached. NtClose raises STATUS_INVALID_HANDLE
        // (and STATUS_HANDLE_NOT_CLOSABLE) when the process is being debugged; undebugged, CloseHandle just fails.
        // Continue them as HANDLED (DBG_CONTINUE, as VS/WinDbg do): passing them on as not handled turns a
        // harmless failed CloseHandle into an unhandled second-chance exception that kills the target.
        if (firstChance && (code == 0xC0000008u || code == 0xC0000235u)) {
            constexpr uint32_t kMaxReports = 20;
            const uint32_t n = ++proc->debuggerOnlyExcCount;
            if (n <= kMaxReports) {
                char diagBuf[256];
                std::snprintf(diagBuf, sizeof(diagBuf),
                              "{\"pid\":%u,\"tid\":%u,\"code\":\"0x%08lx\",\"addr\":\"0x%llx\",\"count\":%u,\"last\":%s}",
                              ev.pid, ev.tid, static_cast<unsigned long>(code),
                              static_cast<unsigned long long>(excAddr), n, n == kMaxReports ? "true" : "false");
                EmitDiag(DiagLevel::Warn, "agent", "debugger_only_exception", diagBuf);
            }
            outContinueStatus = ContinueDisposition::Handled;
            outShouldPause = false;
            break;
        }

        // Always auto-continue well-known benign first-chance exceptions
        if (firstChance && (code == 0x406D1388u || code == 0xE06D7363u ||
                            code == 0x40010006u || code == 0x4001000Au)) {
            if (code == 0x406D1388u || code == 0xE06D7363u) {
                char diagBuf[256];
                std::snprintf(diagBuf, sizeof(diagBuf),
                              "{\"pid\":%u,\"tid\":%u,\"code\":\"0x%08lx\",\"addr\":\"0x%llx\"}",
                              ev.pid, ev.tid, static_cast<unsigned long>(code),
                              static_cast<unsigned long long>(excAddr));
                EmitDiag(DiagLevel::Info, "agent", "benign_exception_suppressed", diagBuf);
            }
            outContinueStatus = ContinueDisposition::NotHandled;
            outShouldPause = false;
            break;
        }

        if (firstChance && !IsAddressInTargetDll(*proc, excAddr)) {
            outContinueStatus = ContinueDisposition::NotHandled;
            outShouldPause = false;
            break;
        }

        StoppedInfo stop{};
        stop.reason = StopReason::Exception;
        stop.pid = ev.pid;
        stop.threadId = ev.tid;
        stop.address = excAddr;
        stop.exceptionCode = code;
        stop.isFirstChance = firstChance ? 1 : 0;
        stop.excParam0 = ev.excParam0;
        stop.excParam1 = ev.excParam1;
        {
            char diagBuf[384];
            std::snprintf(diagBuf, sizeof(diagBuf),
                          "{\"pid\":%u,\"tid\":%u,\"code\":\"0x%08lx\",\"addr\":\"0x%llx\",\"firstChance\":%s,\"param0\":\"0x%llx\",\"param1\":\"0x%llx\"}",
                          ev.pid, ev.tid, static_cast<unsigned long>(code),
                          static_cast<unsigned long long>(excAddr), firstChance ? "true" : "false",
                          static_cast<unsigned long long>(stop.excParam0),
                          static_cast<unsigned long long>(stop.excParam1));
            EmitDiag(DiagLevel::Warn, "agent", "exception_break", diagBuf);
        }
        EmitStopped(stop);
        outContinueStatus = ContinueDisposition::NotHandled;
        outShouldPause = true;
        break;
    }

    default:
        break;
    }
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::ParseTargetDllFilter(const std::string& csv) {
    m_targetDllFilters.clear();
    size_t start = 0;
    while (start <= csv.size()) {
        size_t comma = csv.find(',', start);
        std::string token = (comma == std::string::npos) ? csv.substr(start) : csv.substr(start, comma - start);
        token = detail::ToLowerAscii(detail::TrimAscii(token));
        if (!token.empty()) {
            m_targetDllFilters.push_back(token);
        }
        if (comma == std::string::npos) {
            break;
        }
        start = comma + 1;
    }
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::MatchesTargetFilter(const std::string& dllName) const {
    if (dllName.empty()) {
        return false;
    }
    if (m_targetDllFilters.empty()) {
        return true;
    }
    std::string lower = detail::ToLowerAscii(dllName);
    for (const auto& f : m_targetDllFilters) {
        if (lower == f) {
            return true;
        }
    }
    return false;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::IsAddressInTargetDll(const ProcessRecord& proc, uint64_t addr) const {
    for (const auto& [base, mod] : proc.modules) {
        if (mod.isTarget && addr >= base && addr < base + mod.imageSize) {
            return true;
        }
    }
    return false;
}

template <AgentTraits Traits>
typename DebugSessionT<Traits>::ProcessRecord* DebugSessionT<Traits>::ResolveProcess(uint32_t pid) {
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

template <AgentTraits Traits>
typename DebugSessionT<Traits>::ProcessRecord* DebugSessionT<Traits>::ResolveProcessForThread(uint32_t tid) {
    auto it = m_threadToPid.find(tid);
    if (it != m_threadToPid.end()) {
        return ResolveProcess(it->second);
    }
    return ResolveProcess(0);
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::SuspendOtherThreads(ProcessRecord& proc, uint32_t activeTid) {
    ResumeSuspendedThreads(proc);
    for (const auto& [tid, tr] : proc.threads) {
        if (tid != activeTid && HasThreadHandle(tr.handle)) {
            if (m_backend.SuspendThread(tr.handle)) {
                proc.suspendedThreads.push_back(tid);
            }
        }
    }
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::ResumeSuspendedThreads(ProcessRecord& proc) {
    for (uint32_t tid : proc.suspendedThreads) {
        auto it = proc.threads.find(tid);
        if (it != proc.threads.end() && HasThreadHandle(it->second.handle)) {
            m_backend.ResumeThread(it->second.handle);
        }
    }
    proc.suspendedThreads.clear();
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::PatchBreakpointBytes(ProcessRecord& proc, uint64_t addr, std::span<const std::byte> bytes) {
    if (!HasHandle(proc.hProcess)) {
        return false;
    }
    uint32_t osErr = 0;
    if (m_backend.PatchCode(proc.hProcess, addr, bytes, osErr)) {
        return true;
    }
    {
        unsigned firstByte = bytes.empty() ? 0u : static_cast<unsigned>(std::to_integer<uint8_t>(bytes[0]));
        char diagBuf[256];
        std::snprintf(diagBuf, sizeof(diagBuf),
                      "{\"pid\":%u,\"addr\":\"0x%llx\",\"byte\":\"0x%02x\",\"winErr\":%lu}",
                      proc.pid, static_cast<unsigned long long>(addr),
                      firstByte, static_cast<unsigned long>(osErr));
        EmitDiag(DiagLevel::Error, "agent", "bp_patch_failed", diagBuf);
    }
    return false;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::ReadCodeBytes(ProcessRecord& proc, uint64_t addr, std::span<std::byte> outBytes) {
    if (!HasHandle(proc.hProcess)) {
        return false;
    }
    size_t rd = 0;
    return m_backend.ReadMemory(proc.hProcess, addr, outBytes, rd) && rd == outBytes.size();
}

// True when `addr` lies in native ARM64EC/ARM64 code of a hybrid image (and this arch can patch it).
// `outsideModules` is the answer for an address no loaded image covers (e.g. JIT code reached by a soft step).
template <AgentTraits Traits>
bool DebugSessionT<Traits>::IsNativeCodeAt(const ProcessRecord& proc, uint64_t addr, bool outsideModules) const {
    if constexpr (requires { Arch::NativeBreakpointBytes(); }) {
        for (const auto& [base, mod] : proc.modules) {
            if (addr >= base && addr - base < mod.imageSize) {
                return !mod.codeRanges.empty() &&
                       IsNativeArm64Code(CodeKindAtRva(mod.codeRanges, static_cast<uint32_t>(addr - base)));
            }
        }
        return outsideModules;
    }
    (void)proc;
    (void)addr;
    (void)outsideModules;
    return false;
}

template <AgentTraits Traits>
std::span<const std::byte> DebugSessionT<Traits>::OpcodeFor(const BreakpointRecord& rec) {
    if constexpr (requires { Arch::NativeBreakpointBytes(); }) {
        if (rec.native) return Arch::NativeBreakpointBytes();
    }
    return Arch::BreakpointBytes();
}

// Picks the opcode for `addr` (x64 0xCC, or ARM64 BRK inside native hybrid code) and saves the bytes it covers.
template <AgentTraits Traits>
bool DebugSessionT<Traits>::PrepareBreakpointRecord(ProcessRecord& proc, uint64_t addr, BreakpointRecord& rec,
                                                    bool nativeOutsideModules) {
    rec.address = addr;
    rec.native = IsNativeCodeAt(proc, addr, nativeOutsideModules);
    rec.size = static_cast<uint8_t>(OpcodeFor(rec).size());
    return ReadCodeBytes(proc, addr, std::span<std::byte>(rec.originalBytes.data(), rec.size));
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::InstallInternalBp(ProcessRecord& proc, uint64_t addr, bool nativeOutsideModules) {
    auto it = proc.breakpoints.find(addr);
    if (it != proc.breakpoints.end()) {
        it->second.isInternal = true;
        if (!it->second.active) {
            PatchBreakpointBytes(proc, addr, OpcodeFor(it->second));
            it->second.active = true;
        }
        return true;
    }
    BreakpointRecord rec{};
    if (!PrepareBreakpointRecord(proc, addr, rec, nativeOutsideModules) ||
        !PatchBreakpointBytes(proc, addr, OpcodeFor(rec))) {
        return false;
    }
    rec.id = m_nextBpId++;
    rec.isInternal = true;
    rec.userVisible = false;
    rec.active = true;
    proc.breakpoints[addr] = rec;
    proc.recentlyRemovedBreakpoints.erase(addr);
    return true;
}

// Code bytes as the program sees them: active BP opcodes replaced by the bytes they cover.
template <AgentTraits Traits>
bool DebugSessionT<Traits>::ReadOriginalCode(ProcessRecord& proc, uint64_t addr, std::span<std::byte> out,
                                             size_t& outRead) {
    outRead = 0;
    if (!HasHandle(proc.hProcess) || !m_backend.ReadMemory(proc.hProcess, addr, out, outRead) || outRead == 0) {
        return false;
    }
    const uint64_t end = addr + outRead;
    for (const auto& [bpAddr, bp] : proc.breakpoints) {
        if (!bp.active) continue;
        for (size_t i = 0; i < bp.size; ++i) {
            if (bpAddr + i >= addr && bpAddr + i < end) out[static_cast<size_t>(bpAddr + i - addr)] = bp.originalBytes[i];
        }
    }
    return true;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::IsSoftStepAddr(const ProcessRecord& proc, uint64_t addr, bool* outOwned) const {
    for (uint32_t i = 0; i < proc.softStepCount; ++i) {
        if (proc.softStepAddrs[i] == addr) {
            if (outOwned) *outOwned = proc.softStepOwned[i];
            return true;
        }
    }
    return false;
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::CancelSoftStep(ProcessRecord& proc) {
    for (uint32_t i = 0; i < proc.softStepCount; ++i) {
        if (proc.softStepOwned[i]) RemoveInternalBp(proc, proc.softStepAddrs[i]);
    }
    proc.softStepTid = 0;
    proc.softStepCount = 0;
    proc.softStepAddrs = {};
    proc.softStepOwned = {};
    proc.softStepCallRet = 0;
}

// Arms a single instruction step of `tid`. x64 code: Trap Flag. Native ARM64EC/ARM64 code: the Trap Flag would
// kill the thread under Wine/FEX, so decode the instruction and plant temporary BRKs on all its successors; the
// first one the thread reaches is converted into a single-step event (HandleDebugEvent).
template <AgentTraits Traits>
bool DebugSessionT<Traits>::ArmSingleStep(ProcessRecord& proc, uint32_t tid, ThreadHandle hThread, Registers& regs) {
    proc.lastStepCallRet = 0;
    if constexpr (requires(const Registers& r, uint64_t& v) {
                      Arch::NativeBreakpointBytes();
                      { Arch::Arm64EcGpr(r, 0u, v) } -> std::convertible_to<bool>;
                  }) {
        const uint64_t ip = Arch::GetIp(regs);
        auto tIt = proc.threads.find(tid);
        bool inAnyModule = false;
        for (const auto& [base, mod] : proc.modules) {
            if (ip >= base && ip - base < mod.imageSize) {
                inAnyModule = true;
                break;
            }
        }
        if (inAnyModule && tIt != proc.threads.end()) {
            tIt->second.inNativeOutsideModule = false;
        }
        const bool outsideNative = (!inAnyModule && tIt != proc.threads.end() && tIt->second.inNativeOutsideModule);
        if (IsNativeCodeAt(proc, ip, /*outsideModules=*/outsideNative)) {
            CancelSoftStep(proc);
            Registers full = regs;
            m_backend.GetThreadRegs(hThread, full, true);
            std::array<uint32_t, 17> code{};
            size_t rd = 0;
            std::span<std::byte> raw(reinterpret_cast<std::byte*>(code.data()), sizeof(code));
            uint64_t highest = Arch::GetSp(full);
            for (const auto& [base, mod] : proc.modules) highest = std::max<uint64_t>(highest, base + mod.imageSize);
            const uint64_t vaMask = arm64::VaMaskFor(highest);  // strips PAC signatures from BRAA/RETAA targets
            arm64::Successors next{};
            bool decoded = ReadOriginalCode(proc, ip, raw, rd) && rd >= 4 &&
                           arm64::DecodeSuccessors(ip, std::span<const uint32_t>(code.data(), rd / 4),
                                                   [&](unsigned n, uint64_t& v) { return Arch::Arm64EcGpr(full, n, v); },
                                                   next, vaMask);
            if (!decoded) {
                // Target register not visible through the ARM64EC context (x13/x14/x18/x23/x24/x28 in classic
                // ARM64 code): fall back to the return address so that control still comes back.
                uint64_t lr = 0;
                next = arm64::Successors{};
                if (Arch::Arm64EcGpr(full, 30, lr) && lr != 0) next.Add(lr & vaMask);
                char diagBuf[160];
                std::snprintf(diagBuf, sizeof(diagBuf), "{\"tid\":%u,\"pc\":\"0x%llx\",\"insn\":\"0x%08x\"}", tid,
                              static_cast<unsigned long long>(ip), static_cast<unsigned>(code[0]));
                EmitDiag(DiagLevel::Warn, "agent", "soft_step_undecodable", diagBuf);
            }
            for (uint32_t i = 0; i < next.count; ++i) {
                const uint64_t a = next.addr[i];
                const bool existing = proc.breakpoints.count(a) != 0;
                // A successor outside every image is reached from native code (JIT/trampoline): BRK, not 0xCC.
                if (!existing && !InstallInternalBp(proc, a, /*nativeOutsideModules=*/true)) continue;
                proc.softStepAddrs[proc.softStepCount] = a;
                proc.softStepOwned[proc.softStepCount] = !existing;
                ++proc.softStepCount;
            }
            proc.softStepTid = tid;
            proc.softStepCallRet = next.isCall ? next.returnAddr : 0;
            if (Arch::IsSingleStepEnabled(regs)) {
                Arch::SetSingleStep(regs, false);
                m_backend.SetThreadRegs(hThread, regs);
            }
            if (proc.softStepCount == 0) {
                proc.softStepTid = 0;
                proc.softStepCallRet = 0;
                char diagBuf[160];
                std::snprintf(diagBuf, sizeof(diagBuf), "{\"pid\":%u,\"tid\":%u,\"pc\":\"0x%llx\"}", proc.pid, tid,
                              static_cast<unsigned long long>(ip));
                EmitDiag(DiagLevel::Error, "agent", "soft_step_arm_failed", diagBuf);
                return false;
            }
            return true;
        }
    }
    (void)tid;
    Arch::SetSingleStep(regs, true);
    return m_backend.SetThreadRegs(hThread, regs);
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::RemoveInternalBp(ProcessRecord& proc, uint64_t addr) {
    auto it = proc.breakpoints.find(addr);
    if (it == proc.breakpoints.end()) return;
    it->second.isInternal = false;
    if (!it->second.userVisible) {
        if (it->second.active) {
            PatchBreakpointBytes(proc, addr, it->second.Original());
        }
        proc.recentlyRemovedBreakpoints.insert(addr);
        proc.breakpoints.erase(it);
    }
}

// B33: run a REP-prefixed string instruction (rep stos/movs/...) to completion behind an internal BP at the
// next instruction instead of trapping once per iteration. Only for arches that can decode one (optional
// Arch::RepeatedStringOpLength hook); everything else keeps plain single-stepping.
template <AgentTraits Traits>
bool DebugSessionT<Traits>::TrySkipRepeatedStringOp(ProcessRecord& proc, uint32_t tid, uint64_t ip, Registers& regs) {
    if constexpr (requires(std::span<const std::byte> c) {
                      { Arch::RepeatedStringOpLength(c) } -> std::convertible_to<size_t>;
                  }) {
        if (proc.rangeTempBpAddr != 0 || !HasHandle(proc.hProcess)) return false;
        // Raw read on purpose: if a user BP sits at ip we see the BP opcode, decline, and let it fire.
        std::array<std::byte, 8> code{};
        size_t rd = 0;
        if (!m_backend.ReadMemory(proc.hProcess, ip, std::span<std::byte>(code), rd) || rd == 0) return false;
        size_t len = Arch::RepeatedStringOpLength(std::span<const std::byte>(code.data(), rd));
        if (len == 0) return false;
        uint64_t next = ip + len;
        if (!InstallInternalBp(proc, next)) return false;
        proc.rangeTempBpAddr = next;
        proc.rangeCallSp = 0;  // not a call: the temp-BP hit path must not treat it as recursion
        proc.rangeCallNative = false;
        proc.rangeCallRecursive = false;
        auto tIt = proc.threads.find(tid);
        if (Arch::IsSingleStepEnabled(regs) && tIt != proc.threads.end() && HasThreadHandle(tIt->second.handle)) {
            Arch::SetSingleStep(regs, false);
            m_backend.SetThreadRegs(tIt->second.handle, regs);
        }
        return true;
    } else {
        (void)proc; (void)tid; (void)ip; (void)regs;
        return false;
    }
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::ClearRangeStep(ProcessRecord& proc) {
    CancelSoftStep(proc);
    proc.lastStepCallRet = 0;
    if (proc.rangeTempBpAddr != 0) {
        RemoveInternalBp(proc, proc.rangeTempBpAddr);
        proc.rangeTempBpAddr = 0;
    }
    if (proc.userStepThreadId != 0) {
        auto tIt = proc.threads.find(proc.userStepThreadId);
        if (tIt != proc.threads.end() && HasThreadHandle(tIt->second.handle)) {
            Registers regs{};
            if (m_backend.GetThreadRegs(tIt->second.handle, regs, false) && Arch::IsSingleStepEnabled(regs)) {
                Arch::SetSingleStep(regs, false);
                m_backend.SetThreadRegs(tIt->second.handle, regs);
            }
        }
    }
    proc.rangeStepping = false;
    proc.rangeStepOver = false;
    proc.rangeStart = 0;
    proc.rangeEnd = 0;
    proc.rangeFuncStart = 0;
    proc.rangeFuncEnd = 0;
    proc.rangePrevSp = 0;
    proc.rangeStartSp = 0;
    proc.rangeCallSp = 0;
    proc.rangeCallFp = 0;
    proc.rangeCallNative = false;
    proc.rangeCallRecursive = false;
    proc.rangeStepCount = 0;
    proc.userStepThreadId = 0;
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::EmitEvent(MsgType type, const ByteWriter& writer) {
    if (m_onEvent) {
        m_onEvent(type, writer.Data());
    }
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::EmitDiag(DiagLevel level, const char* comp,
                                     const std::string& msg, const std::string& detailsJson) {
    ByteWriter w;
    w.WriteU8(static_cast<uint8_t>(level));
    w.WriteString(comp ? comp : "agent");
    w.WriteString(msg);
    w.WriteString(detailsJson);
    EmitEvent(MsgType::EvtDiagLog, w);
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::EmitStopped(const StoppedInfo& info) {
    m_pausedForUser = (info.reason != StopReason::TargetDllLoaded && info.reason != StopReason::Entry);
    StoppedInfo copy = info;
    if (!copy.hasRegs && copy.threadId != 0) {
        if (auto* proc = ResolveProcess(copy.pid)) {
            auto tIt = proc->threads.find(copy.threadId);
            if (tIt != proc->threads.end() && HasThreadHandle(tIt->second.handle)) {
                Registers regs{};
                if (m_backend.GetThreadRegs(tIt->second.handle, regs, true)) {
                    copy.hasRegs = 1;
                    if constexpr (std::is_same_v<Registers, X64Regs>) {
                        copy.regs = regs;
                    }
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

template <AgentTraits Traits>
void DebugSessionT<Traits>::CleanupProcess(uint32_t pid) {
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

template <AgentTraits Traits>
void DebugSessionT<Traits>::ResetAllState() {
    for (auto& [pid, proc] : m_processes) {
        if (proc) ResumeSuspendedThreads(*proc);
    }
    m_processes.clear();
    m_threadToPid.clear();
    m_rootPid = 0;
    {
        std::lock_guard<std::mutex> lk(m_idleMtx);
        m_attached = false;
    }
    m_idleCv.notify_all();
    m_isPaused = false;
    m_pausedForUser = false;
    m_pendingBreakOnResume = false;
    m_resumeRequested = false;
    m_detachAfterResume = false;
    m_terminating = false;
    m_pausedPid = 0;
    m_pausedTid = 0;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::DoLaunch(const std::string& exePath, const std::string& args, const std::string& cwd,
                                     const std::string& targetDllsCsv, bool followChildren, std::string& outErr) {
    if (m_attached) {
        outErr = "Already debugging a process";
        return false;
    }
    ResetAllState();
    ParseTargetDllFilter(targetDllsCsv);
    m_followChildren = followChildren;

    uint32_t rootPid = 0;
    uint32_t osErr = 0;
    if (!m_backend.Launch(exePath, args, cwd, followChildren, rootPid, osErr, outErr)) {
        char diagBuf[768];
        std::snprintf(diagBuf, sizeof(diagBuf), "{\"exe\":\"%s\",\"winErr\":%lu}",
                      detail::EscapeJsonStr(exePath).c_str(), static_cast<unsigned long>(osErr));
        EmitDiag(DiagLevel::Error, "agent", "launch_failed", diagBuf);
        return false;
    }

    m_rootPid = rootPid;
    m_attached = true;
    return true;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::DoAttach(uint32_t pid, const std::string& targetDllsCsv, std::string& outErr) {
    if (m_attached) {
        outErr = "Already debugging a process";
        return false;
    }
    ResetAllState();
    ParseTargetDllFilter(targetDllsCsv);

    uint32_t osErr = 0;
    if (!m_backend.Attach(pid, osErr, outErr)) {
        char diagBuf[192];
        std::snprintf(diagBuf, sizeof(diagBuf), "{\"pid\":%u,\"winErr\":%lu}",
                      pid, static_cast<unsigned long>(osErr));
        EmitDiag(DiagLevel::Error, "agent", "attach_failed", diagBuf);
        return false;
    }
    m_rootPid = pid;
    m_attached = true;
    return true;
}

// --- Public thread-safe RPC entry points ---

template <AgentTraits Traits>
bool DebugSessionT<Traits>::HandleHello(uint32_t& outPid, bool& outPaused, TargetArch& outArch) {
    RunOnDebugThread([&] {
        outPid = m_isPaused ? m_pausedPid : m_rootPid;
        outPaused = m_isPaused;
        outArch = Arch::kTargetArch;
    }, "HandleHello");
    return true;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::Launch(const std::string& exePath, const std::string& args, const std::string& cwd,
                                   const std::string& targetDllsCsv, bool followChildren, std::string& outErr) {
    bool ok = false;
    RunOnDebugThread([&] {
        ok = DoLaunch(exePath, args, cwd, targetDllsCsv, followChildren, outErr);
    }, "Launch");
    return ok;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::Attach(uint32_t pid, const std::string& targetDllsCsv, std::string& outErr) {
    bool ok = false;
    RunOnDebugThread([&] {
        ok = DoAttach(pid, targetDllsCsv, outErr);
    }, "Attach");
    return ok;
}

// `threadId` is deliberately unused. DAP `continue` resumes ALL threads (the adapter answers
// allThreadsContinued=true), and the BP step-over below must be applied to the thread that actually raised
// the current debug event (m_pausedTid), not to whichever thread the user has selected in the IDE: after a
// "switch thread + F5" the selected thread is not sitting on an executed int3 (see case 158).
template <AgentTraits Traits>
bool DebugSessionT<Traits>::Continue(uint32_t /*threadId*/) {
    bool ok = false;
    RunOnDebugThread([&] {
        if (!m_attached || !m_isPaused) {
            return;
        }
        uint32_t tid = m_pausedTid;
        auto* proc = ResolveProcess(m_pausedPid);
        if (proc) {
            auto tIt = proc->threads.find(tid);
            if (tIt != proc->threads.end() && HasThreadHandle(tIt->second.handle)) {
                Registers regs{};
                if (m_backend.GetThreadRegs(tIt->second.handle, regs, false)) {
                    uint64_t ip = Arch::GetIp(regs);
                    auto bpIt = proc->breakpoints.find(ip);
                    if (bpIt != proc->breakpoints.end() && bpIt->second.active) {
                        PatchBreakpointBytes(*proc, ip, bpIt->second.Original());
                        SuspendOtherThreads(*proc, tid);
                        if (ArmSingleStep(*proc, tid, tIt->second.handle, regs)) {
                            proc->rearmBpAddr = ip;
                            proc->rearmThreadId = tid;
                            proc->rearmResumeAfter = true;
                        } else {
                            // B40: failed to arm step-over — do not leave siblings suspended forever!
                            ResumeSuspendedThreads(*proc);
                        }
                    } else if (proc->userStepThreadId == 0 && proc->rearmBpAddr == 0) {
                        CancelSoftStep(*proc);
                        if (Arch::IsSingleStepEnabled(regs)) {
                            Arch::SetSingleStep(regs, false);
                            m_backend.SetThreadRegs(tIt->second.handle, regs);
                        }
                    }
                }
            }
        }
        m_resumeRequested = true;
        ok = true;
    }, "Continue");
    return ok;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::SingleStep(uint32_t threadId, bool freezeOthers) {
    bool ok = false;
    RunOnDebugThread([&] {
        if (!m_attached || !m_isPaused) {
            return;
        }
        uint32_t tid = (threadId != 0) ? threadId : m_pausedTid;
        auto* proc = ResolveProcessForThread(tid);
        if (!proc) return;
        auto tIt = proc->threads.find(tid);
        if (tIt == proc->threads.end() || !HasThreadHandle(tIt->second.handle)) {
            return;
        }

        Registers regs{};
        if (!m_backend.GetThreadRegs(tIt->second.handle, regs, false)) {
            return;
        }

        if (freezeOthers) {
            SuspendOtherThreads(*proc, tid);
        } else if (tid != m_pausedTid && m_pausedPid == proc->pid) {
            auto ptIt = proc->threads.find(m_pausedTid);
            if (ptIt != proc->threads.end() && HasThreadHandle(ptIt->second.handle)) {
                Registers pregs{};
                if (m_backend.GetThreadRegs(ptIt->second.handle, pregs, false)) {
                    auto pbp = proc->breakpoints.find(Arch::GetIp(pregs));
                    if (pbp != proc->breakpoints.end() && pbp->second.active) {
                        if (m_backend.SuspendThread(ptIt->second.handle)) {
                            proc->suspendedThreads.push_back(m_pausedTid);
                        }
                    }
                }
            }
        }

        uint64_t ip = Arch::GetIp(regs);
        auto bpIt = proc->breakpoints.find(ip);
        if (bpIt != proc->breakpoints.end() && bpIt->second.active) {
            PatchBreakpointBytes(*proc, ip, bpIt->second.Original());
            if (!freezeOthers) {
                SuspendOtherThreads(*proc, tid);
            }
            proc->rearmBpAddr = ip;
            proc->rearmThreadId = tid;
            proc->rearmResumeAfter = false;
        } else {
            proc->userStepThreadId = tid;
        }

        if (!ArmSingleStep(*proc, tid, tIt->second.handle, regs)) {
            // B40: failed to arm single-step — restore BP, thaw siblings, stay paused & return error
            if (proc->rearmBpAddr != 0) {
                auto rIt = proc->breakpoints.find(proc->rearmBpAddr);
                if (rIt != proc->breakpoints.end() && rIt->second.active) {
                    PatchBreakpointBytes(*proc, proc->rearmBpAddr, OpcodeFor(rIt->second));
                }
                proc->rearmBpAddr = 0;
                proc->rearmThreadId = 0;
                proc->rearmResumeAfter = false;
            }
            proc->userStepThreadId = 0;
            ResumeSuspendedThreads(*proc);
            return;
        }
        m_resumeRequested = true;
        ok = true;
    }, "SingleStep");
    return ok;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::StepRange(uint32_t threadId, uint64_t rangeStart, uint64_t rangeEnd,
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
        if (tIt == proc->threads.end() || !HasThreadHandle(tIt->second.handle)) {
            return;
        }

        Registers regs{};
        if (!m_backend.GetThreadRegs(tIt->second.handle, regs, false)) {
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
        proc->rangePrevSp = Arch::GetSp(regs);
        proc->rangeStartSp = Arch::GetSp(regs);
        proc->rangeStepCount = 0;
        proc->userStepThreadId = tid;

        if (freezeOthers) {
            SuspendOtherThreads(*proc, tid);
        } else if (tid != m_pausedTid && m_pausedPid == proc->pid) {
            auto ptIt = proc->threads.find(m_pausedTid);
            if (ptIt != proc->threads.end() && HasThreadHandle(ptIt->second.handle)) {
                Registers pregs{};
                if (m_backend.GetThreadRegs(ptIt->second.handle, pregs, false)) {
                    auto pbp = proc->breakpoints.find(Arch::GetIp(pregs));
                    if (pbp != proc->breakpoints.end() && pbp->second.active) {
                        if (m_backend.SuspendThread(ptIt->second.handle)) {
                            proc->suspendedThreads.push_back(m_pausedTid);
                        }
                    }
                }
            }
        }

        uint64_t ip = Arch::GetIp(regs);
        auto bpIt = proc->breakpoints.find(ip);
        if (bpIt != proc->breakpoints.end() && bpIt->second.active) {
            PatchBreakpointBytes(*proc, ip, bpIt->second.Original());
            if (!freezeOthers) {
                SuspendOtherThreads(*proc, tid);
            }
            proc->rearmBpAddr = ip;
            proc->rearmThreadId = tid;
            proc->rearmResumeAfter = false;
        }

        if (!ArmSingleStep(*proc, tid, tIt->second.handle, regs)) {
            // B40: failed to arm StepRange — restore BP, clear range state, thaw siblings & return error
            if (proc->rearmBpAddr != 0) {
                auto rIt = proc->breakpoints.find(proc->rearmBpAddr);
                if (rIt != proc->breakpoints.end() && rIt->second.active) {
                    PatchBreakpointBytes(*proc, proc->rearmBpAddr, OpcodeFor(rIt->second));
                }
                proc->rearmBpAddr = 0;
                proc->rearmThreadId = 0;
                proc->rearmResumeAfter = false;
            }
            ClearRangeStep(*proc);
            ResumeSuspendedThreads(*proc);
            return;
        }
        m_resumeRequested = true;
        ok = true;
    }, "StepRange");
    return ok;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::Pause() {
    bool ok = false;
    RunOnDebugThread([&] {
        if (!m_attached || m_processes.empty()) {
            return;
        }
        if (m_isPaused) {
            if (!m_pausedForUser) {
                m_pendingBreakOnResume = true;
            }
            ok = true;
            return;
        }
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
        ok = m_backend.BreakProcess(target->hProcess);
    }, "Pause");
    return ok;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::Terminate() {
    bool ok = false;
    bool wasAttached = false;
    RunOnDebugThread([&] {
        wasAttached = m_attached.load();
        m_terminating = true;
        for (auto& [pid, proc] : m_processes) {
            if (proc && HasHandle(proc->hProcess)) {
                m_backend.TerminateProcess(proc->hProcess, 0);
            }
        }
        if (m_isPaused) {
            m_resumeRequested = true;
        }
        ok = true;
    }, "Terminate");
    if (wasAttached) {
        std::unique_lock<std::mutex> lk(m_idleMtx);
        bool drained = m_idleCv.wait_for(lk, std::chrono::milliseconds(2000), [&] { return !m_attached.load(); });
        if (!drained) {
            lk.unlock();
            RunOnDebugThread([&] {
                for (auto& [pid, proc] : m_processes) {
                    if (proc && HasHandle(proc->hProcess)) {
                        m_backend.TerminateProcess(proc->hProcess, 1);
                    }
                    m_backend.DetachProcess(pid);
                }
                ResetAllState();
            }, "Terminate");
        }
    }
    return ok;
}

// Kill one debugged process (agent window). Its exit then arrives as a normal debug event. If the debug thread
// is paused on an event of that process, resume so the event is continued and the process can actually die.
template <AgentTraits Traits>
bool DebugSessionT<Traits>::TerminateOne(uint32_t pid) {
    bool ok = false;
    RunOnDebugThread([&] {
        auto* proc = ResolveProcess(pid);
        if (!proc || !HasHandle(proc->hProcess)) return;
        ok = m_backend.TerminateProcess(proc->hProcess, 1);
        if (ok && m_isPaused && m_pausedPid == pid) {
            m_resumeRequested = true;
        }
        char diagBuf[96];
        std::snprintf(diagBuf, sizeof(diagBuf), "{\"pid\":%u,\"ok\":%s}", pid, ok ? "true" : "false");
        EmitDiag(DiagLevel::Info, "agent", "terminate_one", diagBuf);
    }, "TerminateOne");
    return ok;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::Detach() {
    bool ok = false;
    bool waitDetach = false;
    RunOnDebugThread([&] {
        if (!m_attached) {
            ok = true;
            return;
        }
        for (auto& [pid, proc] : m_processes) {
            if (!proc) continue;
            ClearRangeStep(*proc);
            for (const auto& [bpAddr, bp] : proc->breakpoints) {
                if (bp.active) {
                    PatchBreakpointBytes(*proc, bpAddr, bp.Original());
                    proc->recentlyRemovedBreakpoints.insert(bpAddr);
                }
            }
            proc->breakpoints.clear();
            proc->rearmBpAddr = 0;
            proc->rearmThreadId = 0;
            proc->rearmResumeAfter = false;
            proc->pauseRequested = false;
            for (const auto& [tid, tr] : proc->threads) {
                if (HasThreadHandle(tr.handle)) {
                    Registers regs{};
                    if (m_backend.GetThreadRegs(tr.handle, regs, false) && Arch::IsSingleStepEnabled(regs)) {
                        Arch::SetSingleStep(regs, false);
                        m_backend.SetThreadRegs(tr.handle, regs);
                    }
                }
            }
            ResumeSuspendedThreads(*proc);
        }

        if (m_isPaused) {
            m_continueStatus = ContinueDisposition::Handled;
            m_detachAfterResume = true;
            m_resumeRequested = true;
            waitDetach = true;
        } else {
            m_backend.SetKillOnExit(false);
            std::vector<uint32_t> pids;
            for (const auto& [pid, p] : m_processes) pids.push_back(pid);
            for (uint32_t pid : pids) {
                m_backend.DetachProcess(pid);
            }
            ResetAllState();
        }
        ok = true;
    }, "Detach");

    if (waitDetach) {
        std::unique_lock<std::mutex> lk(m_idleMtx);
        m_idleCv.wait_for(lk, std::chrono::milliseconds(2000), [&] { return !m_attached.load(); });
    }
    return ok;
}

template <AgentTraits Traits>
void DebugSessionT<Traits>::OnClientDisconnected() {
    if (m_attached.load()) {
        std::fprintf(stderr, "[agent] client dropped while attached; cleaning up debuggee so agent stays ready\n");
        Terminate();
    }
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::SetBreakpoint(uint32_t pid, uint64_t address, bool isInternal, uint32_t& outBpId) {
    bool ok = false;
    RunOnDebugThread([&] {
        auto* proc = ResolveProcess(pid);
        if (!proc || !HasHandle(proc->hProcess)) {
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
                PatchBreakpointBytes(*proc, address, OpcodeFor(it->second));
                it->second.active = true;
            }
            outBpId = it->second.id;
            ok = true;
            return;
        }

        BreakpointRecord rec{};
        if (!PrepareBreakpointRecord(*proc, address, rec)) {
            return;
        }
        if (!PatchBreakpointBytes(*proc, address, OpcodeFor(rec))) {
            return;
        }
        rec.id = m_nextBpId++;
        rec.isInternal = isInternal;
        rec.userVisible = !isInternal;
        rec.active = true;
        proc->breakpoints[address] = rec;
        proc->recentlyRemovedBreakpoints.erase(address);
        outBpId = rec.id;
        ok = true;
    }, "SetBreakpoint");
    return ok;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::RemoveBreakpoint(uint32_t pid, uint64_t address, bool isInternal) {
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
        if (isInternal) {
            it->second.isInternal = false;
            if (it->second.userVisible) {
                ok = true;
                return;
            }
        } else {
            it->second.userVisible = false;
            if (it->second.isInternal) {
                ok = true;
                return;
            }
        }
        if (it->second.active) {
            PatchBreakpointBytes(*proc, address, it->second.Original());
        }
        proc->recentlyRemovedBreakpoints.insert(address);
        proc->breakpoints.erase(it);
        ok = true;
    }, "RemoveBreakpoint");
    return ok;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::ReadMemory(uint32_t pid, uint64_t address, uint32_t size, std::vector<uint8_t>& outData) {
    bool ok = false;
    RunOnDebugThread([&] {
        outData.clear();
        auto* proc = ResolveProcess(pid);
        if (!proc || !HasHandle(proc->hProcess) || size == 0) {
            return;
        }
        outData.resize(size);
        size_t bytesRead = 0;
        std::span<std::byte> outSpan(reinterpret_cast<std::byte*>(outData.data()), outData.size());
        if (!m_backend.ReadMemory(proc->hProcess, address, outSpan, bytesRead) || bytesRead == 0) {
            outData.clear();
            return;
        }
        outData.resize(bytesRead);

        // Mask active software breakpoints (supports 1-byte x64 0xCC and 4-byte ARM64 BRK!)
        const uint64_t readEnd = address + outData.size();
        for (const auto& [bpAddr, bp] : proc->breakpoints) {
            if (!bp.active) continue;
            for (size_t i = 0; i < bp.size; ++i) {
                uint64_t byteAddr = bpAddr + i;
                if (byteAddr >= address && byteAddr < readEnd) {
                    outData[static_cast<size_t>(byteAddr - address)] =
                        std::to_integer<uint8_t>(bp.originalBytes[i]);
                }
            }
        }
        ok = true;
    }, "ReadMemory");
    return ok;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::WriteMemory(uint32_t pid, uint64_t address, const std::vector<uint8_t>& data) {
    bool ok = false;
    RunOnDebugThread([&] {
        auto* proc = ResolveProcess(pid);
        if (!proc || !HasHandle(proc->hProcess) || data.empty()) {
            return;
        }
        size_t written = 0;
        std::span<const std::byte> inSpan(reinterpret_cast<const std::byte*>(data.data()), data.size());
        ok = m_backend.WriteMemory(proc->hProcess, address, inSpan, written);
    }, "WriteMemory");
    return ok;
}

template <AgentTraits Traits>
bool DebugSessionT<Traits>::GetRegs(uint32_t threadId, Registers& outRegs) {
    bool ok = false;
    RunOnDebugThread([&] {
        std::memset(&outRegs, 0, sizeof(outRegs));
        uint32_t tid = (threadId != 0) ? threadId : m_pausedTid;
        auto* proc = ResolveProcessForThread(tid);
        if (!proc) return;
        auto it = proc->threads.find(tid);
        if (it == proc->threads.end() || !HasThreadHandle(it->second.handle)) {
            return;
        }
        ok = m_backend.GetThreadRegs(it->second.handle, outRegs, true);
    }, "GetRegs", threadId);
    return ok;
}

template <AgentTraits Traits>
std::vector<ThreadInfo> DebugSessionT<Traits>::ListThreads() {
    std::vector<ThreadInfo> result;
    RunOnDebugThread([&] {
        for (const auto& [pid, proc] : m_processes) {
            for (const auto& [tid, tr] : proc->threads) {
                result.push_back(ThreadInfo{pid, tid, tr.startAddress});
            }
        }
    }, "ListThreads");
    return result;
}

template <AgentTraits Traits>
std::vector<ModuleInfo> DebugSessionT<Traits>::ListModules() {
    std::vector<ModuleInfo> result;
    RunOnDebugThread([&] {
        for (const auto& [pid, proc] : m_processes) {
            for (const auto& [base, mod] : proc->modules) {
                result.push_back(mod);
            }
        }
    }, "ListModules");
    return result;
}

} // namespace wdbg
