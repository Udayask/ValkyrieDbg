#pragma once

#include "agent_traits.hpp"
#include "pe_inspector.hpp"

#include <atomic>
#include <cstring>
#include <string>
#include <vector>
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>

namespace wdbg {

// ValkAgent.exe is a Windows-subsystem exe, so it usually has no console. A console debuggee started without one
// gets a brand-new console (a Windows Terminal tab on Windows 11; under a debugger the handoff can fail and the
// target exits non-zero). With --console (scripts, tests, the adapter's auto-start) main() sets this and such
// debuggees get a hidden console instead (CREATE_NO_WINDOW), as when the agent was a console exe. The agent
// window leaves it off: there, a console debuggee gets its own console window, as under Visual Studio.
inline std::atomic<bool>& HideDebuggeeConsoleWithoutOwn() {
    static std::atomic<bool> hide{false};
    return hide;
}

inline bool ProcessHasConsole() {
    DWORD pids[1]{};
    return ::GetConsoleProcessList(pids, 1) != 0;
}

// -----------------------------------------------------------------------------
// Win32 ProcessBackend implementation (constrained ONLY on HasArch<Traits>)
// -----------------------------------------------------------------------------
template <HasArch Traits>
class Win32ProcessBackend {
public:
    using Arch = typename Traits::Arch;
    using Registers = typename Arch::Registers;
    using ProcessHandle = HANDLE;
    using ThreadHandle = HANDLE;
    using FileHandle = HANDLE;
    using DebugEvent = OsDebugEvent<ProcessHandle, ThreadHandle, FileHandle>;

    bool Launch(const std::string& exePath, const std::string& args, const std::string& cwd,
                bool followChildren, uint32_t& outRootPid, uint32_t& outOsErr, std::string& outErr) {
        outRootPid = 0;
        outOsErr = 0;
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
        if (HideDebuggeeConsoleWithoutOwn() && !ProcessHasConsole()) {
            creationFlags |= CREATE_NO_WINDOW; // ignored for GUI-subsystem debuggees
        }
        BOOL ok = ::CreateProcessA(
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
            outOsErr = static_cast<uint32_t>(::GetLastError());
            outErr = "CreateProcessA failed with error " + std::to_string(outOsErr);
            return false;
        }

        ::CloseHandle(pi.hThread);
        ::CloseHandle(pi.hProcess);
        outRootPid = static_cast<uint32_t>(pi.dwProcessId);
        return true;
    }

    bool Attach(uint32_t pid, uint32_t& outOsErr, std::string& outErr) {
        outOsErr = 0;
        if (!::DebugActiveProcess(pid)) {
            outOsErr = static_cast<uint32_t>(::GetLastError());
            outErr = "DebugActiveProcess failed with error " + std::to_string(outOsErr);
            return false;
        }
        ::DebugSetProcessKillOnExit(FALSE);
        return true;
    }

    bool WaitForEvent(DebugEvent& outEv, uint32_t timeoutMs) {
        DEBUG_EVENT ev{};
        if (!::WaitForDebugEvent(&ev, timeoutMs)) {
            return false;
        }
        outEv = DebugEvent{};
        outEv.pid = ev.dwProcessId;
        outEv.tid = ev.dwThreadId;

        switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            outEv.kind = OsDebugEventKind::ProcessCreated;
            outEv.processHandle = ev.u.CreateProcessInfo.hProcess;
            outEv.threadHandle = ev.u.CreateProcessInfo.hThread;
            outEv.fileHandle = ev.u.CreateProcessInfo.hFile;
            outEv.imageBase = reinterpret_cast<uint64_t>(ev.u.CreateProcessInfo.lpBaseOfImage);
            outEv.startAddress = reinterpret_cast<uint64_t>(ev.u.CreateProcessInfo.lpStartAddress);
            break;
        case EXIT_PROCESS_DEBUG_EVENT:
            outEv.kind = OsDebugEventKind::ProcessExited;
            outEv.exitCode = ev.u.ExitProcess.dwExitCode;
            break;
        case CREATE_THREAD_DEBUG_EVENT:
            outEv.kind = OsDebugEventKind::ThreadCreated;
            outEv.threadHandle = ev.u.CreateThread.hThread;
            outEv.startAddress = reinterpret_cast<uint64_t>(ev.u.CreateThread.lpStartAddress);
            break;
        case EXIT_THREAD_DEBUG_EVENT:
            outEv.kind = OsDebugEventKind::ThreadExited;
            break;
        case LOAD_DLL_DEBUG_EVENT:
            outEv.kind = OsDebugEventKind::DllLoaded;
            outEv.fileHandle = ev.u.LoadDll.hFile;
            outEv.imageBase = reinterpret_cast<uint64_t>(ev.u.LoadDll.lpBaseOfDll);
            break;
        case UNLOAD_DLL_DEBUG_EVENT:
            outEv.kind = OsDebugEventKind::DllUnloaded;
            outEv.imageBase = reinterpret_cast<uint64_t>(ev.u.UnloadDll.lpBaseOfDll);
            break;
        case OUTPUT_DEBUG_STRING_EVENT:
            outEv.kind = OsDebugEventKind::DebugOutput;
            outEv.debugStringAddr = reinterpret_cast<uint64_t>(ev.u.DebugString.lpDebugStringData);
            outEv.debugStringLen = ev.u.DebugString.nDebugStringLength;
            outEv.debugStringUnicode = (ev.u.DebugString.fUnicode != 0);
            break;
        case EXCEPTION_DEBUG_EVENT:
            outEv.kind = OsDebugEventKind::Exception;
            outEv.exceptionCode = ev.u.Exception.ExceptionRecord.ExceptionCode;
            outEv.exceptionAddress = reinterpret_cast<uint64_t>(ev.u.Exception.ExceptionRecord.ExceptionAddress);
            outEv.firstChance = (ev.u.Exception.dwFirstChance != 0);
            if (ev.u.Exception.ExceptionRecord.NumberParameters >= 1) {
                outEv.excParam0 = ev.u.Exception.ExceptionRecord.ExceptionInformation[0];
            }
            if (ev.u.Exception.ExceptionRecord.NumberParameters >= 2) {
                outEv.excParam1 = ev.u.Exception.ExceptionRecord.ExceptionInformation[1];
            }
            break;
        default:
            outEv.kind = OsDebugEventKind::None;
            break;
        }
        return true;
    }

    bool ContinueEvent(uint32_t pid, uint32_t tid, ContinueDisposition disp) {
        DWORD status = (disp == ContinueDisposition::Handled) ? DBG_CONTINUE : DBG_EXCEPTION_NOT_HANDLED;
        return ::ContinueDebugEvent(pid, tid, status) != 0;
    }

    bool ReadMemory(ProcessHandle hProc, uint64_t addr, std::span<std::byte> out, size_t& outRead) {
        outRead = 0;
        if (!hProc || out.empty()) return false;
        SIZE_T rd = 0;
        BOOL ok = ::ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(addr), out.data(), out.size(), &rd);
        outRead = static_cast<size_t>(rd);
        return ok != 0 && outRead > 0;
    }

    bool WriteMemory(ProcessHandle hProc, uint64_t addr, std::span<const std::byte> data, size_t& outWritten) {
        outWritten = 0;
        if (!hProc || data.empty()) return false;
        SIZE_T wr = 0;
        BOOL ok = ::WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(addr), data.data(), data.size(), &wr);
        outWritten = static_cast<size_t>(wr);
        return ok != 0 && outWritten == data.size();
    }

    bool PatchCode(ProcessHandle hProc, uint64_t addr, std::span<const std::byte> data, uint32_t& outOsErr) {
        outOsErr = 0;
        if (!hProc || data.empty()) return false;
        DWORD oldProt = 0;
        ::VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(addr), data.size(), PAGE_EXECUTE_READWRITE, &oldProt);
        SIZE_T written = 0;
        BOOL ok = ::WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(addr), data.data(), data.size(), &written);
        if (oldProt != 0) {
            DWORD tmp = 0;
            ::VirtualProtectEx(hProc, reinterpret_cast<LPVOID>(addr), data.size(), oldProt, &tmp);
        }
        if (ok && written == data.size()) {
            ::FlushInstructionCache(hProc, reinterpret_cast<LPCVOID>(addr), data.size());
            return true;
        }
        outOsErr = static_cast<uint32_t>(::GetLastError());
        return false;
    }

    bool GetThreadRegs(ThreadHandle hThread, Registers& outRegs, bool includeFullState) {
        if (!hThread) return false;
        if constexpr (std::is_same_v<Arch, X64Arch>) {
            CONTEXT ctx{};
            ctx.ContextFlags = includeFullState
                                   ? (CONTEXT_INTEGER | CONTEXT_CONTROL | CONTEXT_FLOATING_POINT)
                                   : CONTEXT_CONTROL;
            if (!::GetThreadContext(hThread, &ctx)) {
                return false;
            }
            std::memset(&outRegs, 0, sizeof(outRegs));
            outRegs.rip = ctx.Rip;
            outRegs.rsp = ctx.Rsp;
            outRegs.rbp = ctx.Rbp;
            outRegs.eflags = ctx.EFlags;
            if (includeFullState) {
                outRegs.rax = ctx.Rax;
                outRegs.rbx = ctx.Rbx;
                outRegs.rcx = ctx.Rcx;
                outRegs.rdx = ctx.Rdx;
                outRegs.rsi = ctx.Rsi;
                outRegs.rdi = ctx.Rdi;
                outRegs.r8 = ctx.R8;
                outRegs.r9 = ctx.R9;
                outRegs.r10 = ctx.R10;
                outRegs.r11 = ctx.R11;
                outRegs.r12 = ctx.R12;
                outRegs.r13 = ctx.R13;
                outRegs.r14 = ctx.R14;
                outRegs.r15 = ctx.R15;
                outRegs.xmmLow[0] = ctx.Xmm0.Low;
                outRegs.xmmLow[1] = ctx.Xmm1.Low;
                outRegs.xmmLow[2] = ctx.Xmm2.Low;
                outRegs.xmmLow[3] = ctx.Xmm3.Low;
                outRegs.xmmLow[4] = ctx.Xmm4.Low;
                outRegs.xmmLow[5] = ctx.Xmm5.Low;
                outRegs.xmmLow[6] = ctx.Xmm6.Low;
                outRegs.xmmLow[7] = ctx.Xmm7.Low;
                outRegs.xmmLow[8] = ctx.Xmm8.Low;
                outRegs.xmmLow[9] = ctx.Xmm9.Low;
                outRegs.xmmLow[10] = ctx.Xmm10.Low;
                outRegs.xmmLow[11] = ctx.Xmm11.Low;
                outRegs.xmmLow[12] = ctx.Xmm12.Low;
                outRegs.xmmLow[13] = ctx.Xmm13.Low;
                outRegs.xmmLow[14] = ctx.Xmm14.Low;
                outRegs.xmmLow[15] = ctx.Xmm15.Low;
                for (int i = 0; i < 8; ++i) {  // ARM64EC: lr, x6, x7, x9..x12, x15 and x16/x17 pieces
                    outRegs.x87Low[i] = ctx.FltSave.FloatRegisters[i].Low;
                    outRegs.x87High[i] = static_cast<uint16_t>(ctx.FltSave.FloatRegisters[i].High & 0xFFFF);
                }
            }
            return true;
        }
        return false;
    }

    bool SetThreadRegs(ThreadHandle hThread, const Registers& regs) {
        if (!hThread) return false;
        if constexpr (std::is_same_v<Arch, X64Arch>) {
            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_CONTROL;
            if (!::GetThreadContext(hThread, &ctx)) {
                return false;
            }
            ctx.Rip = regs.rip;
            ctx.Rsp = regs.rsp;
            ctx.EFlags = regs.eflags;
            return ::SetThreadContext(hThread, &ctx) != 0;
        }
        return false;
    }

    bool SuspendThread(ThreadHandle hThread) {
        return hThread && ::SuspendThread(hThread) != static_cast<DWORD>(-1);
    }

    bool ResumeThread(ThreadHandle hThread) {
        return hThread && ::ResumeThread(hThread) != static_cast<DWORD>(-1);
    }

    bool BreakProcess(ProcessHandle hProc) {
        return hProc && ::DebugBreakProcess(hProc) != 0;
    }

    bool TerminateProcess(ProcessHandle hProc, uint32_t exitCode) {
        return hProc && ::TerminateProcess(hProc, exitCode) != 0;
    }

    bool DetachProcess(uint32_t pid) {
        return ::DebugActiveProcessStop(pid) != 0;
    }

    bool SetKillOnExit(bool killOnExit) {
        return ::DebugSetProcessKillOnExit(killOnExit ? TRUE : FALSE) != 0;
    }

    void CloseFileHandle(FileHandle hFile) {
        if (hFile) {
            ::CloseHandle(hFile);
        }
    }

    bool InspectModule(ProcessHandle hProc, uint64_t baseAddress, FileHandle hFileFallback, ModuleInfo& outInfo) {
        return InspectRemotePeModule(hProc, baseAddress, hFileFallback, outInfo);
    }

    bool ReadDebugString(ProcessHandle hProc, uint64_t addr, uint32_t len, bool isUnicode, std::string& outText) {
        outText.clear();
        if (!hProc || len == 0 || addr == 0) return false;
        if (isUnicode) {
            std::vector<wchar_t> wbuf(len + 1, L'\0');
            SIZE_T rd = 0;
            if (!::ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(addr), wbuf.data(), len * sizeof(wchar_t), &rd)) {
                return false;
            }
            int needed = ::WideCharToMultiByte(CP_UTF8, 0, wbuf.data(), -1, nullptr, 0, nullptr, nullptr);
            if (needed > 1) {
                outText.resize(static_cast<size_t>(needed - 1));
                ::WideCharToMultiByte(CP_UTF8, 0, wbuf.data(), -1, outText.data(), needed, nullptr, nullptr);
            }
            return !outText.empty();
        }
        std::vector<char> buf(len + 1, '\0');
        SIZE_T rd = 0;
        if (!::ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(addr), buf.data(), len, &rd)) {
            return false;
        }
        outText.assign(buf.data());
        return !outText.empty();
    }

    // -------------------------------------------------------------------------
    // Protocol v5: ValkyrieProf Monitor-Mode Primitives (no DEBUG_PROCESS)
    // -------------------------------------------------------------------------
    uint32_t CurrentProcessId() {
        return static_cast<uint32_t>(::GetCurrentProcessId());
    }

    bool LaunchForProfiling(const std::string& exePath, const std::string& args, const std::string& cwd,
                            uint32_t& outPid, ProcessHandle& outProc, ThreadHandle& outMainThread,
                            uint32_t& outOsErr, std::string& outErr) {
        outPid = 0;
        outProc = nullptr;
        outMainThread = nullptr;
        outOsErr = 0;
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

        DWORD creationFlags = CREATE_SUSPENDED;
        if (HideDebuggeeConsoleWithoutOwn() && !ProcessHasConsole()) {
            creationFlags |= CREATE_NO_WINDOW;
        }
        BOOL ok = ::CreateProcessA(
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
            outOsErr = static_cast<uint32_t>(::GetLastError());
            outErr = "CreateProcessA (monitor mode) failed with error " + std::to_string(outOsErr);
            return false;
        }
        outPid = static_cast<uint32_t>(pi.dwProcessId);
        outProc = pi.hProcess;
        outMainThread = pi.hThread;
        return true;
    }

    bool OpenForProfiling(uint32_t pid, ProcessHandle& outProc, uint32_t& outOsErr, std::string& outErr) {
        outProc = nullptr;
        outOsErr = 0;
        HANDLE h = ::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE | PROCESS_TERMINATE,
                                 FALSE, pid);
        if (!h) {
            h = ::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, pid);
        }
        if (!h) {
            outOsErr = static_cast<uint32_t>(::GetLastError());
            outErr = "OpenProcess(pid=" + std::to_string(pid) + ") failed with error " + std::to_string(outOsErr);
            return false;
        }
        outProc = h;
        return true;
    }

    void CloseProcessHandle(ProcessHandle hProc) {
        if (hProc) ::CloseHandle(hProc);
    }

    void CloseThreadHandle(ThreadHandle hThread) {
        if (hThread) ::CloseHandle(hThread);
    }

    bool IsProcessAlive(ProcessHandle hProc, uint32_t& outExitCode) {
        outExitCode = 0;
        if (!hProc) return false;
        DWORD code = 0;
        if (!::GetExitCodeProcess(hProc, &code)) return false;
        if (code == STILL_ACTIVE) return true;
        outExitCode = static_cast<uint32_t>(code);
        return false;
    }

    bool EnumModules(uint32_t pid, ProcessHandle hProc, std::vector<ModuleInfo>& outModules) {
        outModules.clear();
        if (!hProc) return false;

        std::vector<uint64_t> bases;
        std::vector<HMODULE> hmods(256);
        DWORD needed = 0;
        if (::EnumProcessModulesEx(hProc, hmods.data(), static_cast<DWORD>(hmods.size() * sizeof(HMODULE)),
                                   &needed, LIST_MODULES_ALL)) {
            if (needed > hmods.size() * sizeof(HMODULE)) {
                hmods.resize(needed / sizeof(HMODULE) + 16);
                ::EnumProcessModulesEx(hProc, hmods.data(), static_cast<DWORD>(hmods.size() * sizeof(HMODULE)),
                                       &needed, LIST_MODULES_ALL);
            }
            const size_t count = (std::min)(hmods.size(), static_cast<size_t>(needed / sizeof(HMODULE)));
            bases.reserve(count);
            for (size_t i = 0; i < count; ++i) {
                bases.push_back(reinterpret_cast<uint64_t>(hmods[i]));
            }
        } else {
            HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if (snap != INVALID_HANDLE_VALUE) {
                MODULEENTRY32W me{};
                me.dwSize = sizeof(me);
                for (BOOL ok = ::Module32FirstW(snap, &me); ok; ok = ::Module32NextW(snap, &me)) {
                    bases.push_back(reinterpret_cast<uint64_t>(me.modBaseAddr));
                }
                ::CloseHandle(snap);
            }
        }

        outModules.reserve(bases.size());
        for (uint64_t base : bases) {
            if (base == 0) continue;
            ModuleInfo mi{};
            if (!InspectRemotePeModule(hProc, base, nullptr, mi)) {
                mi.baseAddress = base;
                MODULEINFO pmi{};
                if (::GetModuleInformation(hProc, reinterpret_cast<HMODULE>(base), &pmi, sizeof(pmi))) {
                    mi.imageSize = static_cast<uint32_t>(pmi.SizeOfImage);
                }
                char nameBuf[MAX_PATH]{};
                if (::GetModuleBaseNameA(hProc, reinterpret_cast<HMODULE>(base), nameBuf, sizeof(nameBuf)) > 0) {
                    mi.dllName = nameBuf;
                }
            }
            if (mi.dllName.empty()) {
                char nameBuf[MAX_PATH]{};
                if (::GetModuleBaseNameA(hProc, reinterpret_cast<HMODULE>(base), nameBuf, sizeof(nameBuf)) > 0) {
                    mi.dllName = nameBuf;
                }
            }
            mi.pid = pid;
            outModules.push_back(std::move(mi));
        }
        return !outModules.empty();
    }

    bool EnumThreadIds(uint32_t pid, std::vector<uint32_t>& outTids) {
        outTids.clear();
        HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) return false;
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        for (BOOL ok = ::Thread32First(snap, &te); ok; ok = ::Thread32Next(snap, &te)) {
            if (te.th32OwnerProcessID == pid) {
                outTids.push_back(static_cast<uint32_t>(te.th32ThreadID));
            }
        }
        ::CloseHandle(snap);
        return true;
    }

    bool OpenThreadForSampling(uint32_t tid, ThreadHandle& outThread) {
        outThread = ::OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
        return outThread != nullptr;
    }

    bool QueryThreadMetadata(ProcessHandle hProc, ThreadHandle hThread, uint32_t pid, uint32_t tid,
                             ProfThreadWire& outInfo) {
        outInfo = ProfThreadWire{};
        outInfo.pid = pid;
        outInfo.tid = tid;
        outInfo.unixTid = 0; // ARM64/Android: Wine exposes no TEB unix_tid (HANDOFF §8.7 #4); matched by SP/comm

        if (!hThread) return false;

        // Thread name via GetThreadDescription (Windows 10 1607+ & modern Wine)
        using PfnGetThreadDesc = HRESULT(WINAPI*)(HANDLE, PWSTR*);
        static PfnGetThreadDesc pGetDesc = reinterpret_cast<PfnGetThreadDesc>(
            ::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "GetThreadDescription"));
        if (pGetDesc) {
            PWSTR wdesc = nullptr;
            if (SUCCEEDED(pGetDesc(hThread, &wdesc)) && wdesc) {
                if (wdesc[0] != L'\0') {
                    int need = ::WideCharToMultiByte(CP_UTF8, 0, wdesc, -1, nullptr, 0, nullptr, nullptr);
                    if (need > 1) {
                        outInfo.name.resize(static_cast<size_t>(need - 1));
                        ::WideCharToMultiByte(CP_UTF8, 0, wdesc, -1, outInfo.name.data(), need, nullptr, nullptr);
                    }
                }
                ::LocalFree(wdesc);
            }
        }

        // TEB StackBase / StackLimit via NtQueryInformationThread(ThreadBasicInformation = 0)
        struct ClientId { void* uniqueProcess; void* uniqueThread; };
        struct ThreadBasicInfo {
            LONG exitStatus;
            void* tebBaseAddress;
            ClientId clientId;
            ULONG_PTR affinityMask;
            LONG priority;
            LONG basePriority;
        };
        using PfnNtQueryInfoThread = LONG(NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
        static PfnNtQueryInfoThread pNtQit = reinterpret_cast<PfnNtQueryInfoThread>(
            ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));
        if (pNtQit && hProc) {
            ThreadBasicInfo tbi{};
            if (pNtQit(hThread, 0, &tbi, sizeof(tbi), nullptr) == 0 && tbi.tebBaseAddress) {
                NT_TIB tib{};
                SIZE_T rd = 0;
                if (::ReadProcessMemory(hProc, tbi.tebBaseAddress, &tib, sizeof(tib), &rd) && rd == sizeof(tib)) {
                    outInfo.stackBase = reinterpret_cast<uint64_t>(tib.StackBase);
                    outInfo.stackLimit = reinterpret_cast<uint64_t>(tib.StackLimit);
                }
            }
        }
        return true;
    }

    bool QueryThreadTimesAndCycles(ThreadHandle hThread, uint64_t& outCycles, uint64_t& outCpuTime100ns) {
        outCycles = 0;
        outCpuTime100ns = 0;
        if (!hThread) return false;

        bool any = false;
        ULONG64 cyc = 0;
        if (::QueryThreadCycleTime(hThread, &cyc)) {
            outCycles = static_cast<uint64_t>(cyc);
            any = true;
        }
        FILETIME ct{}, et{}, kt{}, ut{};
        if (::GetThreadTimes(hThread, &ct, &et, &kt, &ut)) {
            ULARGE_INTEGER k{}, u{};
            k.LowPart = kt.dwLowDateTime;
            k.HighPart = kt.dwHighDateTime;
            u.LowPart = ut.dwLowDateTime;
            u.HighPart = ut.dwHighDateTime;
            outCpuTime100ns = k.QuadPart + u.QuadPart;
            any = true;
        }
        return any;
    }

    void WaitMicros(uint32_t us) {
        if (us == 0) return;
        // High-resolution waitable timer (Windows 10 1803+ & Wine) avoids the default 15.6 ms Sleep granularity,
        // enabling true 1 kHz (1 ms) sampling without globally mutating system timer resolution.
        struct HiResTimer {
            HANDLE h = nullptr;
            HiResTimer() {
#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
                constexpr DWORD kHighResFlag = 0x00000002u;
#else
                constexpr DWORD kHighResFlag = CREATE_WAITABLE_TIMER_HIGH_RESOLUTION;
#endif
                h = ::CreateWaitableTimerExW(nullptr, nullptr, kHighResFlag, TIMER_ALL_ACCESS);
                if (!h) {
                    h = ::CreateWaitableTimerW(nullptr, TRUE, nullptr);
                }
            }
            ~HiResTimer() {
                if (h) ::CloseHandle(h);
            }
        };
        thread_local HiResTimer timer;
        if (timer.h) {
            LARGE_INTEGER due{};
            due.QuadPart = -static_cast<LONGLONG>(us) * 10LL; // 100 ns units, negative = relative
            if (::SetWaitableTimer(timer.h, &due, 0, nullptr, nullptr, FALSE)) {
                ::WaitForSingleObject(timer.h, INFINITE);
                return;
            }
        }
        ::Sleep((us + 999u) / 1000u);
    }
};

// -----------------------------------------------------------------------------
// Production Win32 x64 Agent Traits Bundle
// -----------------------------------------------------------------------------
struct WinX64AgentTraits {
    using Arch = X64Arch;
    template <typename T> using ProcessBackend = Win32ProcessBackend<T>;
};

static_assert(AgentTraits<WinX64AgentTraits>);

} // namespace wdbg
