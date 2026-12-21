#pragma once

#include "pe_hybrid.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace wdbg {

constexpr uint32_t kWireMagic = 0x57444247u; // "WDBG"
constexpr uint32_t kProtocolVersion = 4;  // v4: X64Regs x87/MM block (ARM64EC lr,x6..x17), ModuleInfo code map
constexpr const char* kValkyrieVersion = "1.0.13";

enum class DiagLevel : uint8_t {
    Info = 0,
    Warn = 1,
    Error = 2,
};

enum class TargetArch : uint32_t {
    Unknown = 0,
    X64 = 1,
    ARM64EC = 2,
};

enum class StopReason : uint32_t {
    None = 0,
    Entry = 1,
    Breakpoint = 2,
    InternalBreakpoint = 3,
    SingleStep = 4,
    Pause = 5,
    Exception = 6,
    TargetDllLoaded = 7,
};

inline const char* StopReasonName(StopReason r) {
    switch (r) {
    case StopReason::None: return "none";
    case StopReason::Entry: return "entry";
    case StopReason::Breakpoint: return "breakpoint";
    case StopReason::InternalBreakpoint: return "internal_bp";
    case StopReason::SingleStep: return "single_step";
    case StopReason::Pause: return "pause";
    case StopReason::Exception: return "exception";
    case StopReason::TargetDllLoaded: return "target_dll_loaded";
    default: return "unknown";
    }
}

enum class MsgType : uint16_t {
    // Requests (Adapter -> Agent) & matching Responses (flags = 1)
    Hello = 1,
    Launch = 2,
    Attach = 3,
    Continue = 4,
    SingleStep = 5,
    Pause = 6,
    Terminate = 7,
    SetBreakpoint = 8,
    RemoveBreakpoint = 9,
    ReadMemory = 10,
    WriteMemory = 11,
    GetRegs = 12,
    ListThreads = 13,
    ListModules = 14,
    StepRange = 15,
    Detach = 16,
    ListProcesses = 17,

    // Async Events (Agent -> Adapter, seq = 0)
    EvtModuleLoad = 100,
    EvtModuleUnload = 101,
    EvtStopped = 102,
    EvtThreadCreate = 103,
    EvtThreadExit = 104,
    EvtProcessExit = 105,
    EvtOutput = 106,
    EvtDiagLog = 107,
};

inline const char* MsgTypeName(MsgType t) {
    switch (t) {
    case MsgType::Hello: return "Hello";
    case MsgType::Launch: return "Launch";
    case MsgType::Attach: return "Attach";
    case MsgType::Continue: return "Continue";
    case MsgType::SingleStep: return "SingleStep";
    case MsgType::Pause: return "Pause";
    case MsgType::Terminate: return "Terminate";
    case MsgType::SetBreakpoint: return "SetBreakpoint";
    case MsgType::RemoveBreakpoint: return "RemoveBreakpoint";
    case MsgType::ReadMemory: return "ReadMemory";
    case MsgType::WriteMemory: return "WriteMemory";
    case MsgType::GetRegs: return "GetRegs";
    case MsgType::ListThreads: return "ListThreads";
    case MsgType::ListModules: return "ListModules";
    case MsgType::StepRange: return "StepRange";
    case MsgType::Detach: return "Detach";
    case MsgType::ListProcesses: return "ListProcesses";
    case MsgType::EvtModuleLoad: return "EvtModuleLoad";
    case MsgType::EvtModuleUnload: return "EvtModuleUnload";
    case MsgType::EvtStopped: return "EvtStopped";
    case MsgType::EvtThreadCreate: return "EvtThreadCreate";
    case MsgType::EvtThreadExit: return "EvtThreadExit";
    case MsgType::EvtProcessExit: return "EvtProcessExit";
    case MsgType::EvtOutput: return "EvtOutput";
    case MsgType::EvtDiagLog: return "EvtDiagLog";
    default: return "Unknown";
    }
}

constexpr uint16_t kFlagRequestOrEvent = 0;
constexpr uint16_t kFlagResponse = 1;

#pragma pack(push, 1)
struct FrameHeader {
    uint32_t magic;
    uint16_t type;
    uint16_t flags;
    uint32_t seq;
    uint32_t payloadSize;
};

struct X64Regs {
    uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint64_t rip;
    uint32_t eflags;
    uint32_t reserved;
    uint64_t xmmLow[16];
    // v4: legacy x87/MMX register file (CONTEXT.FltSave.FloatRegisters[i].Low / .High & 0xFFFF). In an ARM64EC
    // process these slots carry native registers (ARM64EC_NT_CONTEXT): x87Low = lr, x6, x7, x9, x10, x11, x12, x15;
    // x87High[0..3] = 16-bit pieces of x16, x87High[4..7] = pieces of x17. See X64Arch::Arm64EcGpr.
    uint64_t x87Low[8];
    uint16_t x87High[8];
};
#pragma pack(pop)

struct ModuleInfo {
    uint32_t pid = 0;
    uint64_t baseAddress = 0;
    uint32_t imageSize = 0;
    uint32_t timeDateStamp = 0;
    uint32_t pdbAge = 0;
    uint8_t pdbGuid[16]{};
    uint8_t isTarget = 0;
    std::string dllName;
    std::string pdbPath;
    // Agent-local, NOT serialized: the PE lacks IMAGE_FILE_DLL. Some Wine builds (Proton ARM64EC)
    // map a child's .exe into the *parent* during CreateProcess; that LOAD_DLL event never runs code.
    bool isExeImage = false;
    // v4: ARM64EC/ARM64X code map (empty for plain x64 images; one Arm64 range for a pure ARM64 image).
    // The agent picks BRK vs 0xCC per address from it; the adapter picks the unwinder and register view.
    std::vector<CodeRange> codeRanges;
};

struct ThreadInfo {
    uint32_t pid = 0;
    uint32_t threadId = 0;
    uint64_t startAddress = 0;
};

struct ProcessInfo {
    uint32_t pid = 0;
    uint32_t parentPid = 0;
    std::string exeName;
};

struct StoppedInfo {
    StopReason reason = StopReason::None;
    uint32_t pid = 0;
    uint32_t threadId = 0;
    uint64_t address = 0;
    uint32_t exceptionCode = 0;
    uint8_t isFirstChance = 0;
    uint64_t excParam0 = 0;
    uint64_t excParam1 = 0;
    uint8_t hasRegs = 0;
    X64Regs regs{};
};

// Simple little-endian binary writer/reader helpers
class ByteWriter {
public:
    void WriteU8(uint8_t v) { m_buf.push_back(v); }

    void WriteU16(uint16_t v) { AppendRaw(&v, sizeof(v)); }
    void WriteU32(uint32_t v) { AppendRaw(&v, sizeof(v)); }
    void WriteU64(uint64_t v) { AppendRaw(&v, sizeof(v)); }

    void WriteBytes(const void* data, size_t size) {
        if (size > 0) {
            AppendRaw(data, size);
        }
    }

    void WriteString(const std::string& s) {
        WriteU32(static_cast<uint32_t>(s.size()));
        WriteBytes(s.data(), s.size());
    }

    void WriteModuleInfo(const ModuleInfo& m) {
        WriteU32(m.pid);
        WriteU64(m.baseAddress);
        WriteU32(m.imageSize);
        WriteU32(m.timeDateStamp);
        WriteU32(m.pdbAge);
        WriteBytes(m.pdbGuid, sizeof(m.pdbGuid));
        WriteU8(m.isTarget);
        WriteString(m.dllName);
        WriteString(m.pdbPath);
        WriteU32(static_cast<uint32_t>(m.codeRanges.size()));
        for (const auto& r : m.codeRanges) {
            WriteU32(r.rva);
            WriteU32(r.length);
            WriteU8(static_cast<uint8_t>(r.kind));
        }
    }

    const std::vector<uint8_t>& Data() const { return m_buf; }

private:
    void AppendRaw(const void* ptr, size_t len) {
        const auto* p = static_cast<const uint8_t*>(ptr);
        m_buf.insert(m_buf.end(), p, p + len);
    }

    std::vector<uint8_t> m_buf;
};

class ByteReader {
public:
    ByteReader(const uint8_t* data, size_t size) : m_data(data), m_size(size), m_pos(0) {}
    explicit ByteReader(const std::vector<uint8_t>& v) : m_data(v.data()), m_size(v.size()), m_pos(0) {}

    bool ReadU8(uint8_t& out) { return ReadRaw(&out, sizeof(out)); }
    bool ReadU16(uint16_t& out) { return ReadRaw(&out, sizeof(out)); }
    bool ReadU32(uint32_t& out) { return ReadRaw(&out, sizeof(out)); }
    bool ReadU64(uint64_t& out) { return ReadRaw(&out, sizeof(out)); }

    bool ReadBytes(void* out, size_t len) { return ReadRaw(out, len); }

    bool ReadString(std::string& out) {
        uint32_t len = 0;
        if (!ReadU32(len) || m_pos + len > m_size) {
            return false;
        }
        out.assign(reinterpret_cast<const char*>(m_data + m_pos), len);
        m_pos += len;
        return true;
    }

    bool ReadModuleInfo(ModuleInfo& m) {
        return ReadU32(m.pid) &&
               ReadU64(m.baseAddress) &&
               ReadU32(m.imageSize) &&
               ReadU32(m.timeDateStamp) &&
               ReadU32(m.pdbAge) &&
               ReadBytes(m.pdbGuid, sizeof(m.pdbGuid)) &&
               ReadU8(m.isTarget) &&
               ReadString(m.dllName) &&
               ReadString(m.pdbPath) &&
               ReadCodeRanges(m.codeRanges);
    }

    bool ReadCodeRanges(std::vector<CodeRange>& out) {
        uint32_t n = 0;
        if (!ReadU32(n) || n > pe_hybrid_detail::kMaxCodeRanges || static_cast<size_t>(n) * 9 > Remaining()) return false;
        out.resize(n);
        for (auto& r : out) {
            uint8_t kind = 0;
            if (!ReadU32(r.rva) || !ReadU32(r.length) || !ReadU8(kind) || kind > 2) return false;
            r.kind = static_cast<CodeKind>(kind);
        }
        return true;
    }

    size_t Remaining() const { return m_size - m_pos; }

private:
    bool ReadRaw(void* out, size_t len) {
        if (m_pos + len > m_size) {
            return false;
        }
        if (len > 0) {
            std::memcpy(out, m_data + m_pos, len);
            m_pos += len;
        }
        return true;
    }

    const uint8_t* m_data;
    size_t m_size;
    size_t m_pos;
};

} // namespace wdbg
