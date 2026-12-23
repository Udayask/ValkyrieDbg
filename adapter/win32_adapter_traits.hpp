#pragma once

#include "adapter_traits.hpp"
#include "dap_transport.hpp"
#include "dia_symbols.hpp"
#include "tcp_client.hpp"

#include <filesystem>
#include <string>
#include <vector>
#include <windows.h>

namespace wdbg {

// -----------------------------------------------------------------------------
// Win32 TCP AgentClient (constrained ONLY on HasArch<Traits>)
// -----------------------------------------------------------------------------
template <HasArch Traits>
class TcpAgentClient {
public:
    using Arch = typename Traits::Arch;
    using Registers = typename Arch::Registers;

    explicit TcpAgentClient(ClientEventCallback onEvent)
        : m_tcp(std::move(onEvent)) {}

    ~TcpAgentClient() {
        Disconnect();
        StopLocalAgent();
    }

    TcpAgentClient(const TcpAgentClient&) = delete;
    TcpAgentClient& operator=(const TcpAgentClient&) = delete;

    void SetRpcTraceCallback(RpcTraceCallback cb) { m_tcp.SetRpcTraceCallback(std::move(cb)); }
    void SetConnectionLostCallback(ConnectionLostCallback cb) { m_tcp.SetConnectionLostCallback(std::move(cb)); }

    bool StartLocalAgent(const std::string& agentPath, uint16_t port, std::string& outErr) {
        StopLocalAgent();

        std::string exePath = agentPath;
        if (exePath.empty()) {
            char selfPath[MAX_PATH]{};
            ::GetModuleFileNameA(nullptr, selfPath, MAX_PATH);
            exePath = (std::filesystem::path(selfPath).parent_path() / "ValkAgent.exe").string();
        }

        // --console: no agent window (it opens one by default); --quiet: don't attach to this adapter's console.
        std::string cmdLine = "\"" + exePath + "\" --console --quiet --port " + std::to_string(port);
        std::vector<char> mutableCmd(cmdLine.begin(), cmdLine.end());
        mutableCmd.push_back('\0');

        STARTUPINFOA si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};

        BOOL ok = ::CreateProcessA(
            exePath.c_str(),
            mutableCmd.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW | CREATE_SUSPENDED,
            nullptr,
            nullptr,
            &si,
            &pi);

        if (!ok) {
            outErr = "Failed to auto-start ValkAgent.exe at " + exePath + " (err=" + std::to_string(::GetLastError()) + ")";
            return false;
        }

        // B29: tie the auto-started agent's lifetime to this adapter. If the adapter is killed
        // (VS crash, test harness terminate()), the kernel closes the job handle and kills the agent,
        // instead of leaving an orphaned ValkAgent.exe holding its port and its EXE locked.
        // SILENT_BREAKAWAY_OK keeps the debuggees the agent launches OUT of the job, so a detached
        // target keeps running after the adapter exits. Best effort: on failure we just run unjobbed.
        m_localAgentJob = ::CreateJobObjectA(nullptr, nullptr);
        if (m_localAgentJob) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
            lim.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
            if (!::SetInformationJobObject(m_localAgentJob, JobObjectExtendedLimitInformation, &lim, sizeof(lim)) ||
                !::AssignProcessToJobObject(m_localAgentJob, pi.hProcess)) {
                ::CloseHandle(m_localAgentJob);
                m_localAgentJob = nullptr;
            }
        }

        ::ResumeThread(pi.hThread);
        ::CloseHandle(pi.hThread);
        m_localAgentProcess = pi.hProcess;
        return true;
    }

    void StopLocalAgent() {
        if (m_localAgentProcess) {
            ::TerminateProcess(m_localAgentProcess, 0);
            ::CloseHandle(m_localAgentProcess);
            m_localAgentProcess = nullptr;
        }
        if (m_localAgentJob) {
            ::CloseHandle(m_localAgentJob);
            m_localAgentJob = nullptr;
        }
    }

    bool Connect(const std::string& host, uint16_t port, int timeoutMs = 5000) {
        return m_tcp.Connect(host, port, timeoutMs);
    }
    void Disconnect() { m_tcp.Disconnect(); }
    bool IsConnected() const { return m_tcp.IsConnected(); }

    bool Hello(uint32_t& outProtoVer, TargetArch& outArch, uint32_t& outPid, bool& outPaused) {
        return m_tcp.Hello(outProtoVer, outArch, outPid, outPaused);
    }
    bool Launch(const std::string& exePath, const std::string& args, const std::string& cwd,
                const std::string& targetDllsCsv, bool followChildren, std::string& outErr) {
        return m_tcp.Launch(exePath, args, cwd, targetDllsCsv, followChildren, outErr);
    }
    bool Attach(uint32_t pid, const std::string& targetDllsCsv, std::string& outErr) {
        return m_tcp.Attach(pid, targetDllsCsv, outErr);
    }
    bool Continue(uint32_t threadId) { return m_tcp.Continue(threadId); }
    bool SingleStep(uint32_t threadId, bool freezeOthers) { return m_tcp.SingleStep(threadId, freezeOthers); }
    bool StepRange(uint32_t threadId, uint64_t rangeStart, uint64_t rangeEnd,
                   uint64_t funcStart, uint64_t funcEnd, bool stepOver, bool freezeOthers) {
        return m_tcp.StepRange(threadId, rangeStart, rangeEnd, funcStart, funcEnd, stepOver, freezeOthers);
    }
    bool Pause() { return m_tcp.Pause(); }
    bool Terminate() { return m_tcp.Terminate(); }
    bool Detach() { return m_tcp.Detach(); }
    bool SetBreakpoint(uint32_t pid, uint64_t address, bool isInternal, uint32_t& outBpId) {
        return m_tcp.SetBreakpoint(pid, address, isInternal, outBpId);
    }
    bool RemoveBreakpoint(uint32_t pid, uint64_t address, bool isInternal = false) {
        return m_tcp.RemoveBreakpoint(pid, address, isInternal);
    }
    bool ReadMemory(uint32_t pid, uint64_t address, uint32_t size, std::vector<uint8_t>& outData) {
        return m_tcp.ReadMemory(pid, address, size, outData);
    }
    bool WriteMemory(uint32_t pid, uint64_t address, const std::vector<uint8_t>& data) {
        return m_tcp.WriteMemory(pid, address, data);
    }
    bool GetRegs(uint32_t threadId, Registers& outRegs, int timeoutMs = -1) {
        return m_tcp.GetRegs(threadId, outRegs, timeoutMs);
    }
    bool ListThreads(std::vector<ThreadInfo>& outThreads, int timeoutMs = -1) {
        return m_tcp.ListThreads(outThreads, timeoutMs);
    }
    bool ListModules(std::vector<ModuleInfo>& outModules) { return m_tcp.ListModules(outModules); }

private:
    TcpClient m_tcp;
    HANDLE m_localAgentProcess = nullptr;
    HANDLE m_localAgentJob = nullptr;  // B29: KILL_ON_JOB_CLOSE job owning the auto-started agent
};

// -----------------------------------------------------------------------------
// DIA SDK SymbolEngine (constrained ONLY on HasArch<Traits>)
// -----------------------------------------------------------------------------
template <HasArch Traits>
class DiaSymbolEngine {
public:
    using Arch = typename Traits::Arch;
    using Registers = typename Arch::Registers;

    bool Init(std::string& outErr) { return m_mgr.Init(outErr); }
    const std::string& GetLoadedMsdiaPath() const { return m_mgr.GetLoadedMsdiaPath(); }
    void SetSymbolSearchPaths(const std::vector<std::string>& paths) { m_mgr.SetSymbolSearchPaths(paths); }
    bool OnModuleLoad(const ModuleInfo& mod, const ReadMemFn& readMem, PdbLoadReport* outReport = nullptr) {
        return m_mgr.OnModuleLoad(mod, readMem, outReport);
    }
    void OnModuleUnload(uint32_t pid, uint64_t baseAddress) { m_mgr.OnModuleUnload(pid, baseAddress); }
    void Clear() { m_mgr.Clear(); }

    bool ResolveSourceLine(const std::string& filePath, uint32_t line,
                           uint32_t& outPid, uint64_t& outVA, uint32_t& outActualLine) {
        return m_mgr.ResolveSourceLine(filePath, line, outPid, outVA, outActualLine);
    }
    std::vector<ResolvedBpSite> ResolveSourceLineAll(const std::string& filePath, uint32_t line) {
        return m_mgr.ResolveSourceLineAll(filePath, line);
    }
    bool ResolveFunction(const std::string& funcName, uint32_t& outPid, uint64_t& outVA) {
        return m_mgr.ResolveFunction(funcName, outPid, outVA);
    }
    bool ResolveEntryPoint(uint32_t pid, const ReadMemFn& readMem, uint64_t& outVA, bool& outIsTargetExe) {
        return m_mgr.ResolveEntryPoint(pid, readMem, outVA, outIsTargetExe);
    }

    SourceLocation ResolveAddress(uint32_t pid, uint64_t va) { return m_mgr.ResolveAddress(pid, va); }
    bool GetLineRangeForAddress(uint32_t pid, uint64_t va, uint64_t& outStartVA, uint64_t& outEndVA,
                                std::string& outFile, uint32_t& outLine) {
        return m_mgr.GetLineRangeForAddress(pid, va, outStartVA, outEndVA, outFile, outLine);
    }
    std::vector<UnwoundFrame> UnwindStack(uint32_t pid, const Registers& topRegs, const ReadMemFn& readMem,
                                          int maxFrames = 32) {
        return m_mgr.UnwindStack(pid, topRegs, readMem, maxFrames);
    }

    void ResetVariableHandles() { m_mgr.ResetVariableHandles(); }
    uint32_t GetExpandableHandlePid(uint32_t handle) const { return m_mgr.GetExpandableHandlePid(handle); }
    std::vector<VariableView> GetFrameLocals(const UnwoundFrame& frame, const ReadMemFn& readMem) {
        return m_mgr.GetFrameLocals(frame, readMem);
    }
    std::vector<VariableView> ExpandVariableHandle(uint32_t handle, const ReadMemFn& readMem) {
        return m_mgr.ExpandVariableHandle(handle, readMem);
    }
    bool EvaluateExpression(const UnwoundFrame& frame, const std::string& expr,
                            const ReadMemFn& readMem, VariableView& outVar,
                            const std::vector<VariableView>* precomputedLocals = nullptr) {
        return m_mgr.EvaluateExpression(frame, expr, readMem, outVar, precomputedLocals);
    }

private:
    SymbolManager m_mgr;
};

// -----------------------------------------------------------------------------
// Production Win32 x64 Adapter Traits Bundle
// -----------------------------------------------------------------------------
struct WinX64AdapterTraits {
    using Arch = X64Arch;
    template <typename T> using AgentClient = TcpAgentClient<T>;
    template <typename T> using SymbolEngine = DiaSymbolEngine<T>;
    template <typename T> using DapTransport = StdioDapTransport<T>;
};

static_assert(AdapterTraits<WinX64AdapterTraits>);

} // namespace wdbg
