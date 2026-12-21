#pragma once

// ValkyrieProf core data model & importer interface (HANDOFF §8.3, §8.8).
// OS-free and DIA-free so unit tests and host-side tools share the exact model.

#include "pe_hybrid.hpp"
#include "wire_protocol.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace wdbg::prof {

enum class SampleSource : uint8_t {
    Unknown = 0,
    Timer = 1,      // Agent 1 kHz SuspendThread/GetThreadContext stack snapshot
    Etw = 2,        // Windows / WoA ETW kernel session
    Perf = 3,       // Android simpleperf perf.data
    Synthetic = 4,  // Unit test / demo generator
};

inline const char* SampleSourceName(SampleSource s) {
    switch (s) {
    case SampleSource::Timer: return "timer";
    case SampleSource::Etw: return "etw";
    case SampleSource::Perf: return "perf";
    case SampleSource::Synthetic: return "synthetic";
    default: return "unknown";
    }
}

// EC/emulation classification buckets (HANDOFF §8.3).
// Order matches Firefox Profiler category indices (0..10).
enum class EcBucket : uint8_t {
    NativeArm64 = 0,
    NativeArm64EC = 1,
    X64Pe = 2,
    FexJit = 3,
    EmulatorRuntime = 4,
    EcThunk = 5,
    WinePe = 6,
    WineUnix = 7,
    GpuDriver = 8,
    Kernel = 9,
    Unknown = 10,
    Count = 11,
};

inline const char* EcBucketId(EcBucket b) {
    switch (b) {
    case EcBucket::NativeArm64: return "native_arm64";
    case EcBucket::NativeArm64EC: return "native_arm64ec";
    case EcBucket::X64Pe: return "x64_pe";
    case EcBucket::FexJit: return "fex_jit";
    case EcBucket::EmulatorRuntime: return "emulator_runtime";
    case EcBucket::EcThunk: return "ec_thunk";
    case EcBucket::WinePe: return "wine_pe";
    case EcBucket::WineUnix: return "wine_unix";
    case EcBucket::GpuDriver: return "gpu_driver";
    case EcBucket::Kernel: return "kernel";
    default: return "unknown";
    }
}

inline const char* EcBucketName(EcBucket b) {
    switch (b) {
    case EcBucket::NativeArm64: return "Native ARM64";
    case EcBucket::NativeArm64EC: return "Native ARM64EC";
    case EcBucket::X64Pe: return "x64 PE";
    case EcBucket::FexJit: return "FEX/xtajit JIT";
    case EcBucket::EmulatorRuntime: return "Emulator Runtime";
    case EcBucket::EcThunk: return "EC Thunks";
    case EcBucket::WinePe: return "Wine PE";
    case EcBucket::WineUnix: return "Wine Unix";
    case EcBucket::GpuDriver: return "GPU Driver";
    case EcBucket::Kernel: return "Kernel";
    default: return "Unknown";
    }
}

inline const char* EcBucketColor(EcBucket b) {
    switch (b) {
    case EcBucket::NativeArm64: return "green";
    case EcBucket::NativeArm64EC: return "teal";
    case EcBucket::X64Pe: return "blue";
    case EcBucket::FexJit: return "orange";
    case EcBucket::EmulatorRuntime: return "yellow";
    case EcBucket::EcThunk: return "purple";
    case EcBucket::WinePe: return "lightblue";
    case EcBucket::WineUnix: return "magenta";
    case EcBucket::GpuDriver: return "red";
    case EcBucket::Kernel: return "brown";
    default: return "grey";
    }
}

// Normalized hardware counter ids (ARMv8 PMU & WoA/x64 PMC).
// Importers MUST translate platform/raw PMU event numbers (e.g. ARMv8 L1D_CACHE_REFILL = 0x03,
// BR_MIS_PRED = 0x10) into these normalized CounterKind values so raw ids never collide here.
enum class CounterKind : uint16_t {
    CpuCycles = 1,
    Instructions = 2,
    L1dCacheRefill = 3,
    L2dCacheRefill = 4,
    BranchMispred = 5,
    StallFrontend = 6,
    StallBackend = 7,
    L1iTlbRefill = 8,
    L1dTlbRefill = 9,
};

struct ProfCounterValue {
    uint16_t counterId = 0;  // CounterKind or platform-specific id
    uint64_t value = 0;
};

struct ProfThreadInfo {
    uint32_t pid = 0;
    uint32_t tid = 0;
    uint32_t unixTid = 0;       // ARM64/Android: Linux tid from TEB or SP-range match (0 if unavailable)
    uint64_t stackBase = 0;
    uint64_t stackLimit = 0;
    std::string name;
};

struct ResolvedFrame {
    uint64_t va = 0;
    uint32_t pid = 0;
    std::string moduleName;
    std::string functionName;
    std::string sourceFile;
    uint32_t line = 0;
    EcBucket bucket = EcBucket::Unknown;
    CodeKind codeKind = CodeKind::X64;
};

// Raw sample captured from any backend (§8.8 Contract #1 & #2: keeps full X64Regs including x87/MM block
// plus raw stack snapshot for host-side SymbolManager::UnwindStack).
struct ProfSample {
    uint64_t timestampNs = 0;
    uint64_t weightNs = 1000000;  // Default 1 ms (1 kHz)
    uint32_t pid = 0;
    uint32_t tid = 0;
    uint32_t unixTid = 0;
    uint16_t cpu = 0;
    uint8_t cpuCluster = 0;       // 0 = default/little, 1 = mid, 2 = big (for big.LITTLE IPC split)
    SampleSource source = SampleSource::Unknown;
    CodeKind codeKind = CodeKind::X64;
    bool isOffCpu = false;
    std::string waitReason;       // e.g. "futex", "wineserver", "kgsl", "Event"
    X64Regs regs{};               // Full register context (x64 + ARM64EC x87/MM block)
    uint64_t stackBaseVa = 0;     // Lowest VA of `stackBytes` (typically SP at capture time)
    std::vector<uint8_t> stackBytes;
    std::vector<ProfCounterValue> counters;
    // Populated by the symbolizer/unwinder (or pre-populated by synthetic/importer sources).
    // Index 0 = leaf (innermost) frame; last = root frame.
    std::vector<ResolvedFrame> frames;
};

struct ProfileSessionData {
    std::string targetName;
    std::string agentBuild;     // agent_info "build": "x64" | "arm64ec"
    std::string hostDesc;       // human-readable host line (agent_info), e.g. "Wine 9.0 (Linux, ARM64 host)"
    std::string nativeMachine;  // agent_info "nativeMachine": "x64" | "arm64" | "" (unknown). An x64 agent under
                                // FEX on an ARM64 phone reports "arm64", which selects the ARM64 classifier rules.
    uint32_t sampleRateHz = 1000;
    uint64_t startTimeNs = 0;
    uint64_t endTimeNs = 0;
    std::vector<ModuleInfo> modules;
    std::vector<ProfThreadInfo> threads;
    std::vector<ProfSample> samples;
};

// §8.8 Contract #5: Every sample source (agent stream, ETW, perf.data, synthetic) implements one interface.
class SampleImporter {
public:
    virtual ~SampleImporter() = default;
    virtual const char* Name() const = 0;
    virtual bool Import(ProfileSessionData& out, std::string& outErr) = 0;
};

} // namespace wdbg::prof
