#pragma once

#include "adapter_traits.hpp"
#include "wire_protocol.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>
#include <winsock2.h>

namespace wdbg {

class TcpClient {
public:
    explicit TcpClient(ClientEventCallback onEvent);
    ~TcpClient();

    void SetRpcTraceCallback(RpcTraceCallback cb) { m_onRpcTrace = std::move(cb); }
    // B47: called (on the reader thread) when the connection closes without Disconnect() having been called.
    void SetConnectionLostCallback(ConnectionLostCallback cb) { m_onConnectionLost = std::move(cb); }

    bool Connect(const std::string& host, uint16_t port, int timeoutMs = 5000);
    void Disconnect();
    bool IsConnected() const { return m_connected.load(); }

    // Typed synchronous RPC calls to ValkAgent.exe
    bool Hello(uint32_t& outProtoVer, TargetArch& outArch, uint32_t& outPid, bool& outPaused);
    bool Launch(const std::string& exePath, const std::string& args, const std::string& cwd,
                const std::string& targetDllsCsv, bool followChildren, std::string& outErr);
    bool Attach(uint32_t pid, const std::string& targetDllsCsv, std::string& outErr);
    bool Continue(uint32_t threadId);
    bool SingleStep(uint32_t threadId, bool freezeOthers);
    bool StepRange(uint32_t threadId, uint64_t rangeStart, uint64_t rangeEnd,
                   uint64_t funcStart, uint64_t funcEnd, bool stepOver, bool freezeOthers);
    bool Pause();
    bool Terminate();
    bool Detach();
    bool SetBreakpoint(uint32_t pid, uint64_t address, bool isInternal, uint32_t& outBpId);
    bool RemoveBreakpoint(uint32_t pid, uint64_t address, bool isInternal = false);
    bool ReadMemory(uint32_t pid, uint64_t address, uint32_t size, std::vector<uint8_t>& outData);
    bool WriteMemory(uint32_t pid, uint64_t address, const std::vector<uint8_t>& data);
    // timeoutMs < 0 waits for the reply forever (the default for every RPC). B49: with a timeout the call gives up,
    // returns false and the agent's late reply is dropped (best-effort callers such as the pause thread focus).
    bool GetRegs(uint32_t threadId, X64Regs& outRegs, int timeoutMs = -1);
    bool ListThreads(std::vector<ThreadInfo>& outThreads, int timeoutMs = -1);
    bool ListModules(std::vector<ModuleInfo>& outModules);
    bool ListProcesses(std::vector<ProcessInfo>& outProcs);

    // Protocol v5: ValkyrieProf monitor-mode RPCs
    bool ProfModules(uint32_t pid, std::vector<ModuleInfo>& outModules);
    bool ProfThreads(uint32_t pid, std::vector<ProfThreadWire>& outThreads);
    bool ProfStart(const ProfConfigWire& cfg, uint32_t& outPid, std::string& outErr);
    bool ProfStop(uint32_t pid, bool terminateTarget, uint64_t& outTotalSamples, uint64_t& outDroppedSamples);

private:
    struct PendingCall {
        std::mutex mtx;
        std::condition_variable cv;
        bool done = false;
        bool failed = false;
        std::vector<uint8_t> response;
    };

    bool SendRpc(MsgType type, const std::vector<uint8_t>& reqPayload, std::vector<uint8_t>& outRespPayload,
                 int timeoutMs = -1);
    bool SendAll(const void* data, size_t len);
    bool RecvExact(void* buf, size_t len);
    void ReaderLoop();

    ClientEventCallback m_onEvent;
    RpcTraceCallback m_onRpcTrace;
    ConnectionLostCallback m_onConnectionLost;
    std::atomic<bool> m_closingByUs{false};  // Disconnect() in progress: the reader's exit is not a loss
    SOCKET m_sock = INVALID_SOCKET;
    std::atomic<bool> m_connected{false};
    std::atomic<uint32_t> m_nextSeq{1};
    std::thread m_readerThread;

    std::mutex m_sendMtx;
    std::mutex m_pendingMtx;
    std::unordered_map<uint32_t, PendingCall*> m_pending;
};

} // namespace wdbg
