#pragma once

#include "arch_traits.hpp"
#include "json.hpp"
#include "symbol_types.hpp"
#include "wire_protocol.hpp"

#include <concepts>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace wdbg {

using ClientEventCallback = std::function<void(MsgType, const std::vector<uint8_t>&)>;
using RpcTraceCallback = std::function<void(MsgType, bool ok, double elapsedMs, uint32_t reqBytes, uint32_t respBytes)>;
// B47: the agent connection closed without the adapter asking (agent died, target rebooted, adb forward
// removed, keepalive timeout). Invoked on the client's reader thread; must only enqueue work.
using ConnectionLostCallback = std::function<void()>;

// -----------------------------------------------------------------------------
// Adapter Component Concepts (bottom-up, acyclic)
// -----------------------------------------------------------------------------
template <typename C, typename Arch>
concept AgentClientConcept =
    std::constructible_from<C, ClientEventCallback> &&
    requires(C& c,
             RpcTraceCallback traceCb,
             ConnectionLostCallback lostCb,
             const std::string& str,
             std::string& outStr,
             uint16_t u16,
             int i32,
             uint32_t u32,
             uint32_t& outU32,
             uint64_t u64,
             bool flag,
             bool& outBool,
             TargetArch& outArch,
             std::vector<uint8_t>& outBytes,
             const std::vector<uint8_t>& inBytes,
             typename Arch::Registers& outRegs,
             std::vector<ThreadInfo>& outThreads,
             std::vector<ModuleInfo>& outModules) {
        { c.SetRpcTraceCallback(std::move(traceCb)) } -> std::same_as<void>;
        { c.SetConnectionLostCallback(std::move(lostCb)) } -> std::same_as<void>;
        { c.StartLocalAgent(str, u16, outStr) } -> std::same_as<bool>;
        { c.StopLocalAgent() } -> std::same_as<void>;
        { c.Connect(str, u16, i32) } -> std::same_as<bool>;
        { c.Disconnect() } -> std::same_as<void>;
        { c.IsConnected() } -> std::same_as<bool>;

        { c.Hello(outU32, outArch, outU32, outBool) } -> std::same_as<bool>;
        { c.Launch(str, str, str, str, flag, outStr) } -> std::same_as<bool>;
        { c.Attach(u32, str, outStr) } -> std::same_as<bool>;
        { c.Continue(u32) } -> std::same_as<bool>;
        { c.SingleStep(u32, flag) } -> std::same_as<bool>;
        { c.StepRange(u32, u64, u64, u64, u64, flag, flag) } -> std::same_as<bool>;
        { c.Pause() } -> std::same_as<bool>;
        { c.Terminate() } -> std::same_as<bool>;
        { c.Detach() } -> std::same_as<bool>;
        { c.SetBreakpoint(u32, u64, flag, outU32) } -> std::same_as<bool>;
        { c.RemoveBreakpoint(u32, u64, flag) } -> std::same_as<bool>;
        { c.ReadMemory(u32, u64, u32, outBytes) } -> std::same_as<bool>;
        { c.WriteMemory(u32, u64, inBytes) } -> std::same_as<bool>;
        { c.GetRegs(u32, outRegs) } -> std::same_as<bool>;
        { c.ListThreads(outThreads) } -> std::same_as<bool>;
        { c.ListModules(outModules) } -> std::same_as<bool>;
    };

template <typename S, typename Arch>
concept SymbolEngineConcept = requires(
    S& s,
    const S& cs,
    std::string& outStr,
    const std::string& str,
    const std::vector<std::string>& paths,
    const ModuleInfo& mod,
    const ReadMemFn& readMem,
    PdbLoadReport* report,
    uint32_t u32,
    uint32_t& outU32,
    uint64_t u64,
    uint64_t& outU64,
    bool& outBool,
    const typename Arch::Registers& regs,
    int maxFrames,
    const UnwoundFrame& frame,
    VariableView& outVar,
    const std::vector<VariableView>* precomputed) {
    { s.Init(outStr) } -> std::same_as<bool>;
    { cs.GetLoadedMsdiaPath() } -> std::convertible_to<const std::string&>;
    { s.SetSymbolSearchPaths(paths) } -> std::same_as<void>;
    { s.OnModuleLoad(mod, readMem, report) } -> std::same_as<bool>;
    { s.OnModuleUnload(u32, u64) } -> std::same_as<void>;
    { s.Clear() } -> std::same_as<void>;

    { s.ResolveSourceLine(str, u32, outU32, outU64, outU32) } -> std::same_as<bool>;
    { s.ResolveSourceLineAll(str, u32) } -> std::same_as<std::vector<ResolvedBpSite>>;
    { s.ResolveFunction(str, outU32, outU64) } -> std::same_as<bool>;
    { s.ResolveEntryPoint(u32, readMem, outU64, outBool) } -> std::same_as<bool>;

    { s.ResolveAddress(u32, u64) } -> std::same_as<SourceLocation>;
    { s.GetLineRangeForAddress(u32, u64, outU64, outU64, outStr, outU32) } -> std::same_as<bool>;
    { s.UnwindStack(u32, regs, readMem, maxFrames) } -> std::same_as<std::vector<UnwoundFrame>>;

    { s.ResetVariableHandles() } -> std::same_as<void>;
    { cs.GetExpandableHandlePid(u32) } -> std::same_as<uint32_t>;
    { s.GetFrameLocals(frame, readMem) } -> std::same_as<std::vector<VariableView>>;
    { s.ExpandVariableHandle(u32, readMem) } -> std::same_as<std::vector<VariableView>>;
    { s.EvaluateExpression(frame, str, readMem, outVar, precomputed) } -> std::same_as<bool>;
};

template <typename Tr>
concept DapTransportConcept = requires(Tr& tr, Json& outMsg, const Json& msg) {
    { tr.Init() } -> std::same_as<void>;
    { tr.ReadMessage(outMsg) } -> std::same_as<bool>;
    { tr.WriteMessage(msg) } -> std::same_as<void>;
};

// -----------------------------------------------------------------------------
// Layered Adapter Traits Concepts (acyclic, short-circuiting)
// -----------------------------------------------------------------------------
template <typename T>
concept HasAgentClient =
    HasArch<T> &&
    requires { typename T::template AgentClient<T>; } &&
    AgentClientConcept<typename T::template AgentClient<T>, typename T::Arch>;

template <typename T>
concept HasSymbolEngine =
    HasArch<T> &&
    requires { typename T::template SymbolEngine<T>; } &&
    SymbolEngineConcept<typename T::template SymbolEngine<T>, typename T::Arch>;

template <typename T>
concept HasDapTransport =
    requires { typename T::template DapTransport<T>; } &&
    DapTransportConcept<typename T::template DapTransport<T>>;

template <typename T>
concept AdapterTraits =
    HasArch<T> && HasAgentClient<T> && HasSymbolEngine<T> && HasDapTransport<T>;

} // namespace wdbg
