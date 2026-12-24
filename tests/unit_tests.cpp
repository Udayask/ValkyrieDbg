#include "arm64_unwind.hpp"
#include "dap_server.hpp"
#include "agent_status_model.hpp"
#include "debug_session.hpp"
#include "profiler_session.hpp"
#include "export_summary.hpp"
#include "export_valkprof.hpp"
#include "perf_import.hpp"
#include "mock_adapter_components.hpp"
#include "mock_process_backend.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace {

// -----------------------------------------------------------------------------
// Compile-time Architecture Extensibility Proof (4-byte BRK #0xF000 Arch)
// Verifies DebugSessionT<Traits> & ArchConcept work for multi-byte opcodes too!
// -----------------------------------------------------------------------------
struct SyntheticArm64Arch {
    struct Registers {
        uint64_t x[29]{};
        uint64_t fp = 0;
        uint64_t lr = 0;
        uint64_t sp = 0;
        uint64_t pc = 0;
        uint32_t cpsr = 0;
    };

    static constexpr wdbg::TargetArch kTargetArch = wdbg::TargetArch::ARM64EC;
    static constexpr size_t kBreakpointSize = 4;
    // BRK #0xF000 little-endian = 0xD43E0000
    static constexpr std::array<std::byte, 4> kBreakpointOpcode{
        std::byte{0x00}, std::byte{0x00}, std::byte{0x3E}, std::byte{0xD4}};
    static constexpr uint32_t kCpsrSingleStep = 0x00200000u;

    static constexpr std::span<const std::byte> BreakpointBytes() noexcept {
        return std::span<const std::byte>(kBreakpointOpcode);
    }
    static constexpr const char* ScopeName() noexcept { return "Registers (ARM64)"; }
    static constexpr uint64_t GetIp(const Registers& r) noexcept { return r.pc; }
    static constexpr void SetIp(Registers& r, uint64_t addr) noexcept { r.pc = addr; }
    static constexpr uint64_t GetSp(const Registers& r) noexcept { return r.sp; }
    static constexpr uint64_t GetFp(const Registers& r) noexcept { return r.fp; }
    static constexpr bool IsSingleStepEnabled(const Registers& r) noexcept { return (r.cpsr & kCpsrSingleStep) != 0; }
    static constexpr void SetSingleStep(Registers& r, bool enable) noexcept {
        if (enable) r.cpsr |= kCpsrSingleStep;
        else r.cpsr &= ~kCpsrSingleStep;
    }
    template <typename Fn>
    static void ForEachDisplayRegister(const Registers& r, Fn&& fn) {
        fn(wdbg::RegisterDisplayEntry{"PC", r.pc, "uint64_t", 8});
        fn(wdbg::RegisterDisplayEntry{"SP", r.sp, "uint64_t", 8});
        fn(wdbg::RegisterDisplayEntry{"FP", r.fp, "uint64_t", 8});
        fn(wdbg::RegisterDisplayEntry{"LR", r.lr, "uint64_t", 8});
        fn(wdbg::RegisterDisplayEntry{"CPSR", r.cpsr, "uint32_t", 4});
    }
};

struct TestArm64AgentTraits {
    using Arch = SyntheticArm64Arch;
    template <typename T> using ProcessBackend = wdbg::MockProcessBackend<T>;
};

static_assert(wdbg::ArchConcept<wdbg::X64Arch>);
static_assert(wdbg::ArchConcept<SyntheticArm64Arch>);
static_assert(wdbg::AgentTraits<wdbg::WinX64AgentTraits>);
static_assert(wdbg::AgentTraits<wdbg::TestX64AgentTraits>);
static_assert(wdbg::AgentTraits<TestArm64AgentTraits>);
static_assert(wdbg::AdapterTraits<wdbg::WinX64AdapterTraits>);
static_assert(wdbg::AdapterTraits<wdbg::TestX64AdapterTraits>);

// Negative concept sanity checks (acyclic concepts fail cleanly on incomplete traits)
struct EmptyTraits {};
struct ArchOnlyTraits { using Arch = wdbg::X64Arch; };
static_assert(!wdbg::HasArch<EmptyTraits>);
static_assert(wdbg::HasArch<ArchOnlyTraits>);
static_assert(!wdbg::HasProcessBackend<ArchOnlyTraits>);
static_assert(!wdbg::AgentTraits<ArchOnlyTraits>);
static_assert(!wdbg::AdapterTraits<ArchOnlyTraits>);

// -----------------------------------------------------------------------------
// Minimal Assertion & Event Collector Helpers
// -----------------------------------------------------------------------------
struct TestFailure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

#define CHECK(cond)                                                                                   \
    do {                                                                                              \
        if (!(cond)) {                                                                                \
            throw TestFailure(std::string("CHECK failed at line ") + std::to_string(__LINE__) +       \
                              ": " #cond);                                                            \
        }                                                                                             \
    } while (0)

struct CapturedEvent {
    wdbg::MsgType type;
    std::vector<uint8_t> payload;
};

struct EventCollector {
    std::mutex mtx;
    std::condition_variable cv;
    std::vector<CapturedEvent> events;

    void OnEvent(wdbg::MsgType type, const std::vector<uint8_t>& payload) {
        {
            std::lock_guard<std::mutex> lk(mtx);
            events.push_back(CapturedEvent{type, payload});
        }
        cv.notify_all();
    }

    bool WaitFor(wdbg::MsgType type, size_t skipCount, CapturedEvent& outEv, int timeoutMs = 1500) {
        std::unique_lock<std::mutex> lk(mtx);
        return cv.wait_for(lk, std::chrono::milliseconds(timeoutMs), [&] {
            size_t seen = 0;
            for (const auto& e : events) {
                if (e.type == type) {
                    if (seen == skipCount) {
                        outEv = e;
                        return true;
                    }
                    ++seen;
                }
            }
            return false;
        });
    }

    size_t Count(wdbg::MsgType type) {
        std::lock_guard<std::mutex> lk(mtx);
        size_t c = 0;
        for (const auto& e : events) {
            if (e.type == type) ++c;
        }
        return c;
    }
};

wdbg::StoppedInfo ParseStopped(const std::vector<uint8_t>& payload) {
    wdbg::ByteReader r(payload);
    wdbg::StoppedInfo s{};
    uint32_t reason = 0;
    CHECK(r.ReadU32(reason));
    s.reason = static_cast<wdbg::StopReason>(reason);
    CHECK(r.ReadU32(s.pid));
    CHECK(r.ReadU32(s.threadId));
    CHECK(r.ReadU64(s.address));
    CHECK(r.ReadU32(s.exceptionCode));
    CHECK(r.ReadU8(s.isFirstChance));
    CHECK(r.ReadU64(s.excParam0));
    CHECK(r.ReadU64(s.excParam1));
    CHECK(r.ReadU8(s.hasRegs));
    if (s.hasRegs) {
        CHECK(r.ReadBytes(&s.regs, sizeof(s.regs)));
    }
    return s;
}

wdbg::ByteWriter MakeStoppedPayload(const wdbg::StoppedInfo& s) {
    wdbg::ByteWriter w;
    w.WriteU32(static_cast<uint32_t>(s.reason));
    w.WriteU32(s.pid);
    w.WriteU32(s.threadId);
    w.WriteU64(s.address);
    w.WriteU32(s.exceptionCode);
    w.WriteU8(s.isFirstChance);
    w.WriteU64(s.excParam0);
    w.WriteU64(s.excParam1);
    w.WriteU8(s.hasRegs);
    if (s.hasRegs) {
        w.WriteBytes(&s.regs, sizeof(s.regs));
    }
    return w;
}

// Helper: boot a MockProcessBackend session with pid=100, tid=1000, exe + target DLL, paused at Entry
struct AgentFixture {
    using Session = wdbg::DebugSessionT<wdbg::TestX64AgentTraits>;
    using Backend = typename Session::Backend;
    using DebugEvent = typename Session::DebugEvent;

    EventCollector collector;
    Session session;

    static constexpr uint32_t kPid = 100;
    static constexpr uint32_t kTid = 1000;
    static constexpr uint32_t kProcH = 10;
    static constexpr uint32_t kThreadH = 101;
    static constexpr uint64_t kExeBase = 0x140000000ULL;
    static constexpr uint64_t kDllBase = 0x7FF800000000ULL;
    static constexpr uint64_t kCodeAddr = kDllBase + 0x1000ULL;

    AgentFixture()
        : session([this](wdbg::MsgType t, const std::vector<uint8_t>& p) { collector.OnEvent(t, p); }) {
        session.Start();
    }

    ~AgentFixture() {
        session.Stop();
    }

    void BootToEntry(const std::string& targetDlls = "fake_d3d12.dll", bool followChildren = true) {
        auto& b = session.GetBackend();
        b.SetNextLaunchPid(kPid);

        wdbg::ModuleInfo exeMod{};
        exeMod.pid = kPid;
        exeMod.baseAddress = kExeBase;
        exeMod.imageSize = 0x20000;
        exeMod.dllName = "test_host.exe";
        exeMod.pdbPath = "test_host.pdb";
        b.RegisterModule(kProcH, exeMod);

        wdbg::ModuleInfo dllMod{};
        dllMod.pid = kPid;
        dllMod.baseAddress = kDllBase;
        dllMod.imageSize = 0x40000;
        dllMod.dllName = "fake_d3d12.dll";
        dllMod.pdbPath = "fake_d3d12.pdb";
        b.RegisterModule(kProcH, dllMod);

        // Seed code bytes in DLL
        b.WriteRawMemory(kProcH, kCodeAddr, {0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0xC3});

        wdbg::X64Regs regs{};
        regs.rip = kExeBase + 0x100;
        regs.rsp = 0x0000005000001000ULL;
        regs.rbp = 0x0000005000001080ULL;
        regs.xmmLow[0] = 0x400921FB54442D18ULL; // pi
        b.SetRegs(kThreadH, regs);

        std::string err;
        CHECK(session.Launch("test_host.exe", "", "", targetDlls, followChildren, err));

        DebugEvent evProc{};
        evProc.kind = wdbg::OsDebugEventKind::ProcessCreated;
        evProc.pid = kPid;
        evProc.tid = kTid;
        evProc.processHandle = kProcH;
        evProc.threadHandle = kThreadH;
        evProc.imageBase = kExeBase;
        evProc.startAddress = kExeBase + 0x100;
        b.PushEvent(evProc);

        DebugEvent evEntry{};
        evEntry.kind = wdbg::OsDebugEventKind::Exception;
        evEntry.pid = kPid;
        evEntry.tid = kTid;
        evEntry.exceptionCode = wdbg::kExcCodeBreakpoint;
        evEntry.exceptionAddress = kExeBase + 0x100;
        evEntry.firstChance = true;
        b.PushEvent(evEntry);

        CapturedEvent stopped{};
        CHECK(collector.WaitFor(wdbg::MsgType::EvtStopped, 0, stopped));
        auto s = ParseStopped(stopped.payload);
        CHECK(s.reason == wdbg::StopReason::Entry);
        CHECK(s.hasRegs == 1);
        CHECK(s.regs.xmmLow[0] == 0x400921FB54442D18ULL);
    }
};

// -----------------------------------------------------------------------------
// AGENT UNIT TESTS (DebugSessionT<TestX64AgentTraits> & TestArm64AgentTraits)
// -----------------------------------------------------------------------------

void TestAgent_BreakpointPatchMaskAndRefCount() {
    AgentFixture f;
    f.BootToEntry();
    auto& b = f.session.GetBackend();

    // Set user BP at kCodeAddr (original byte 0x48)
    uint32_t bp1 = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, AgentFixture::kCodeAddr, /*isInternal=*/false, bp1));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, AgentFixture::kCodeAddr) == 0xCC);

    // ReadMemory MUST mask 0xCC back to original 0x48
    std::vector<uint8_t> mem;
    CHECK(f.session.ReadMemory(AgentFixture::kPid, AgentFixture::kCodeAddr, 4, mem));
    CHECK(mem.size() == 4 && mem[0] == 0x48 && mem[1] == 0x89);

    // Co-located internal BP (B12 ref-counting): removing internal BP MUST keep user BP patched!
    uint32_t bp2 = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, AgentFixture::kCodeAddr, /*isInternal=*/true, bp2));
    CHECK(bp2 == bp1);
    CHECK(f.session.RemoveBreakpoint(AgentFixture::kPid, AgentFixture::kCodeAddr, /*isInternal=*/true));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, AgentFixture::kCodeAddr) == 0xCC);

    // Removing user BP now unpatches back to 0x48
    CHECK(f.session.RemoveBreakpoint(AgentFixture::kPid, AgentFixture::kCodeAddr, /*isInternal=*/false));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, AgentFixture::kCodeAddr) == 0x48);
}

void TestAgent_FourByteArm64BreakpointMasking() {
    EventCollector col;
    wdbg::DebugSessionT<TestArm64AgentTraits> sess(
        [&](wdbg::MsgType t, const std::vector<uint8_t>& p) { col.OnEvent(t, p); });
    sess.Start();

    auto& b = sess.GetBackend();
    b.SetNextLaunchPid(200);
    wdbg::ModuleInfo exe{};
    exe.pid = 200;
    exe.baseAddress = 0x100000;
    exe.imageSize = 0x10000;
    exe.dllName = "arm64_app.exe";
    b.RegisterModule(20, exe);
    b.WriteRawMemory(20, 0x101000, {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF});

    SyntheticArm64Arch::Registers r{};
    r.pc = 0x101000;
    r.sp = 0x800000;
    b.SetRegs(201, r);

    std::string err;
    CHECK(sess.Launch("arm64_app.exe", "", "", "", false, err));

    using Ev = typename wdbg::DebugSessionT<TestArm64AgentTraits>::DebugEvent;
    Ev e1{};
    e1.kind = wdbg::OsDebugEventKind::ProcessCreated;
    e1.pid = 200;
    e1.tid = 2000;
    e1.processHandle = 20;
    e1.threadHandle = 201;
    e1.imageBase = 0x100000;
    b.PushEvent(e1);

    Ev e2{};
    e2.kind = wdbg::OsDebugEventKind::Exception;
    e2.pid = 200;
    e2.tid = 2000;
    e2.exceptionCode = wdbg::kExcCodeBreakpoint;
    e2.exceptionAddress = 0x101000;
    b.PushEvent(e2);

    CapturedEvent stopEv{};
    CHECK(col.WaitFor(wdbg::MsgType::EvtStopped, 0, stopEv));

    uint32_t pid = 0;
    bool paused = false;
    wdbg::TargetArch arch = wdbg::TargetArch::Unknown;
    CHECK(sess.HandleHello(pid, paused, arch));
    CHECK(arch == wdbg::TargetArch::ARM64EC);

    // Patch 4-byte BRK #0xF000 (0x00, 0x00, 0x3E, 0xD4)
    uint32_t bpId = 0;
    CHECK(sess.SetBreakpoint(200, 0x101000, false, bpId));
    CHECK(b.PeekRawByte(20, 0x101000) == 0x00);
    CHECK(b.PeekRawByte(20, 0x101001) == 0x00);
    CHECK(b.PeekRawByte(20, 0x101002) == 0x3E);
    CHECK(b.PeekRawByte(20, 0x101003) == 0xD4);

    // ReadMemory spanning across the 4-byte breakpoint masks ALL 4 bytes back to original!
    std::vector<uint8_t> mem;
    CHECK(sess.ReadMemory(200, 0x101000, 6, mem));
    CHECK(mem == (std::vector<uint8_t>{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}));

    // Removing restores all 4 bytes
    CHECK(sess.RemoveBreakpoint(200, 0x101000, false));
    CHECK(b.PeekRawByte(20, 0x101000) == 0xAA);
    CHECK(b.PeekRawByte(20, 0x101003) == 0xDD);

    sess.Stop();
}

// Synthetic ARM64X image: DOS/NT headers -> load config -> CHPE metadata -> unsorted code map.
static std::vector<uint8_t> MakeHybridImage(uint64_t preferredBase) {
    std::vector<uint8_t> img(0x1000, 0);
    auto put32 = [&](size_t off, uint32_t v) { std::memcpy(img.data() + off, &v, 4); };
    auto put64 = [&](size_t off, uint64_t v) { std::memcpy(img.data() + off, &v, 8); };
    img[0] = 'M';
    img[1] = 'Z';
    put32(0x3C, 0x80);
    put32(0x80, 0x00004550u);              // "PE\0\0"
    const size_t opt = 0x80 + 4 + 20;
    img[opt] = 0x0B;                        // PE32+ magic 0x20B
    img[opt + 1] = 0x02;
    put64(opt + 24, preferredBase);
    put32(opt + 108, 16);                   // NumberOfRvaAndSizes
    put32(opt + 112 + 10 * 8, 0x400);       // load config RVA
    put32(opt + 116 + 10 * 8, 0x140);
    put32(0x400, 0x140);                    // load config Size
    put64(0x400 + 0xC8, preferredBase + 0x600); // CHPEMetadataPointer (VA at preferred base)
    put32(0x600, 2);                        // version
    put32(0x604, 0x700);                    // code map RVA
    put32(0x608, 3);                        // code map count
    put32(0x640, 0x800);                    // ExtraRFETable
    put32(0x644, 0x18);
    put32(0x700, 0x3000 | 2); put32(0x704, 0x1000); // x64
    put32(0x708, 0x1000 | 1); put32(0x70C, 0x2000); // ARM64EC
    put32(0x710, 0x5000 | 0); put32(0x714, 0x100);  // ARM64
    return img;
}

void TestPeHybrid_ParseChpeCodeMap() {
    const uint64_t preferred = 0x180000000ULL;
    const uint64_t mapped = 0x7FF810000000ULL;  // image relocated: CHPE VA must fall back to the preferred base
    auto img = MakeHybridImage(preferred);
    auto read = [&](uint64_t addr, uint32_t size, void* dst) {
        if (addr < mapped || addr - mapped + size > img.size()) return false;
        std::memcpy(dst, img.data() + (addr - mapped), size);
        return true;
    };
    wdbg::HybridImageInfo info{};
    CHECK(wdbg::ParseHybridImage(read, mapped, 0x10000, info));
    CHECK(info.isHybrid);
    CHECK(info.codeRanges.size() == 3);
    CHECK(info.codeRanges[0].rva == 0x1000 && info.codeRanges[0].kind == wdbg::CodeKind::Arm64EC);
    CHECK(info.codeRanges[1].rva == 0x3000 && info.codeRanges[1].kind == wdbg::CodeKind::X64);
    CHECK(info.extraRfeRva == 0x800 && info.extraRfeSize == 0x18);
    CHECK(wdbg::CodeKindAtRva(info.codeRanges, 0x1500) == wdbg::CodeKind::Arm64EC);
    CHECK(wdbg::CodeKindAtRva(info.codeRanges, 0x2FFF) == wdbg::CodeKind::Arm64EC);
    CHECK(wdbg::CodeKindAtRva(info.codeRanges, 0x3000) == wdbg::CodeKind::X64);
    CHECK(wdbg::CodeKindAtRva(info.codeRanges, 0x5050) == wdbg::CodeKind::Arm64);
    CHECK(wdbg::CodeKindAtRva(info.codeRanges, 0x4800) == wdbg::CodeKind::X64);  // gap
    CHECK(wdbg::CodeKindAtRva(info.codeRanges, 0x0800) == wdbg::CodeKind::X64);

    // Plain x64 image (no load config) is not hybrid.
    std::memset(img.data() + 0x80 + 24 + 112 + 80, 0, 8);
    CHECK(!wdbg::ParseHybridImage(read, mapped, 0x10000, info));
    CHECK(!info.isHybrid && info.codeRanges.empty());
}

void TestAgent_HybridImageBreakpointOpcodePerAddress() {
    AgentFixture f;
    f.BootToEntry();
    auto& b = f.session.GetBackend();

    const uint64_t ecBase = 0x7FF900000000ULL;
    wdbg::ModuleInfo ec{};
    ec.pid = AgentFixture::kPid;
    ec.baseAddress = ecBase;
    ec.imageSize = 0x10000;
    ec.dllName = "hybrid_ec.dll";
    ec.codeRanges = {{0x1000, 0x2000, wdbg::CodeKind::Arm64EC}, {0x3000, 0x1000, wdbg::CodeKind::X64}};
    b.RegisterModule(AgentFixture::kProcH, ec);
    b.WriteRawMemory(AgentFixture::kProcH, ecBase + 0x1100, {0xFD, 0x7B, 0xBF, 0xA9, 0x11, 0x22});  // stp fp,lr,[sp,#-16]!
    b.WriteRawMemory(AgentFixture::kProcH, ecBase + 0x3100, {0x48, 0x83, 0xEC, 0x28});

    CHECK(f.session.Continue(AgentFixture::kTid));
    AgentFixture::DebugEvent ev{};
    ev.kind = wdbg::OsDebugEventKind::DllLoaded;
    ev.pid = AgentFixture::kPid;
    ev.tid = AgentFixture::kTid;
    ev.imageBase = ecBase;
    b.PushEvent(ev);
    CapturedEvent modEv{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtModuleLoad, 1, modEv));

    // Native ARM64EC code -> 4-byte BRK #0xF000; a 0xCC there would silently corrupt the instruction.
    uint32_t bpNative = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, ecBase + 0x1100, false, bpNative));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, ecBase + 0x1100) == 0x00);
    CHECK(b.PeekRawByte(AgentFixture::kProcH, ecBase + 0x1101) == 0x00);
    CHECK(b.PeekRawByte(AgentFixture::kProcH, ecBase + 0x1102) == 0x3E);
    CHECK(b.PeekRawByte(AgentFixture::kProcH, ecBase + 0x1103) == 0xD4);
    CHECK(b.PeekRawByte(AgentFixture::kProcH, ecBase + 0x1104) == 0x11);

    // x64 range of the same image (and plain x64 modules) -> 0xCC.
    uint32_t bpX64 = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, ecBase + 0x3100, false, bpX64));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, ecBase + 0x3100) == 0xCC);
    CHECK(b.PeekRawByte(AgentFixture::kProcH, ecBase + 0x3101) == 0x83);
    uint32_t bpPlain = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, AgentFixture::kCodeAddr, false, bpPlain));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, AgentFixture::kCodeAddr) == 0xCC);

    std::vector<uint8_t> mem;
    CHECK(f.session.ReadMemory(AgentFixture::kPid, ecBase + 0x1100, 6, mem));
    CHECK(mem == (std::vector<uint8_t>{0xFD, 0x7B, 0xBF, 0xA9, 0x11, 0x22}));

    CHECK(f.session.RemoveBreakpoint(AgentFixture::kPid, ecBase + 0x1100, false));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, ecBase + 0x1100) == 0xFD);
    CHECK(b.PeekRawByte(AgentFixture::kProcH, ecBase + 0x1103) == 0xA9);
    CHECK(f.session.RemoveBreakpoint(AgentFixture::kPid, ecBase + 0x3100, false));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, ecBase + 0x3100) == 0x48);
}

void TestArm64_DecodeSuccessors() {
    using wdbg::arm64::Successors;
    auto noRegs = [](unsigned, uint64_t&) { return false; };
    const uint64_t pc = 0x10000;
    auto one = [&](uint32_t insn, auto&& rd, Successors& s) {
        uint32_t c[1] = {insn};
        return wdbg::arm64::DecodeSuccessors(pc, std::span<const uint32_t>(c, 1), rd, s);
    };
    Successors s{};
    CHECK(one(0xD503201Fu, noRegs, s) && s.count == 1 && s.addr[0] == pc + 4 && !s.isCall);           // nop
    CHECK(one(0x14000010u, noRegs, s) && s.count == 1 && s.addr[0] == pc + 0x40);                     // b +0x40
    CHECK(one(0x17FFFFFFu, noRegs, s) && s.count == 1 && s.addr[0] == pc - 4);                        // b -4
    CHECK(one(0x94000040u, noRegs, s) && s.isCall && s.addr[0] == pc + 0x100 && s.returnAddr == pc + 4); // bl
    CHECK(one(0x54000080u, noRegs, s) && s.count == 2);                                               // b.eq +0x10
    CHECK(one(0xB4000080u, noRegs, s) && s.count == 2 && s.addr[0] == pc + 0x10 && s.addr[1] == pc + 4); // cbz
    CHECK(one(0x37080040u, noRegs, s) && s.count == 2 && s.addr[0] == pc + 8);                        // tbnz w0,#1,+8
    CHECK(!one(0xD65F03C0u, noRegs, s));                                                              // ret, lr unknown
    auto regs = [](unsigned n, uint64_t& v) { v = (n == 30) ? 0x7FF0'0000'1234ULL : (n == 16 ? 0x0012'0000'5678ULL : 0); return n == 30 || n == 16; };
    CHECK(one(0xD65F03C0u, regs, s) && s.count == 1 && s.addr[0] == 0x7FF000001234ULL && !s.isCall);  // ret
    CHECK(one(0xD65F0BFFu, regs, s) && s.addr[0] == 0x7FF000001234ULL);                               // retaa -> x30
    CHECK(one(0xD63F0200u, regs, s) && s.isCall && s.addr[0] == 0x001200005678ULL && s.returnAddr == pc + 4); // blr x16
    CHECK(one(0xD61F0200u, regs, s) && !s.isCall && s.addr[0] == 0x001200005678ULL);                  // br x16
    // ldaxr w8,[x0] ; add w8,w8,#1 ; stlxr w9,w8,[x0] ; cbnz w9,<ldaxr>  -> one BRK after the stlxr only
    uint32_t seq[4] = {0x885FFC08u, 0x11000508u, 0x8809FC08u, 0x35FFFFA9u};
    CHECK(wdbg::arm64::DecodeSuccessors(pc, std::span<const uint32_t>(seq, 4), noRegs, s));
    CHECK(s.count == 1 && s.addr[0] == pc + 12);

    // PAC stripping follows the process VA width (39-bit Android kernel: signature right above bit 38)
    CHECK((0x16014000BC43ULL & wdbg::arm64::VaMaskFor(0x7FFFFE019CULL)) == 0x14000BC43ULL);
    CHECK(wdbg::arm64::VaMaskFor(0x7FFF12340000ULL) == 0x00007FFFFFFFFFFFULL);

    // ARM64EC register view through the x64 CONTEXT (ARM64EC_NT_CONTEXT)
    wdbg::X64Regs r{};
    r.rcx = 1; r.rax = 8; r.rbp = 29; r.rsp = 31; r.x87Low[0] = 30; r.x87Low[5] = 11;
    r.x87High[0] = 0x1111; r.x87High[1] = 0x2222; r.x87High[2] = 0x3333; r.x87High[3] = 0x4444;
    uint64_t v = 0;
    CHECK(wdbg::X64Arch::Arm64EcGpr(r, 0, v) && v == 1);
    CHECK(wdbg::X64Arch::Arm64EcGpr(r, 8, v) && v == 8);
    CHECK(wdbg::X64Arch::Arm64EcGpr(r, 11, v) && v == 11);
    CHECK(wdbg::X64Arch::Arm64EcGpr(r, 29, v) && v == 29);
    CHECK(wdbg::X64Arch::Arm64EcGpr(r, 30, v) && v == 30);
    CHECK(wdbg::X64Arch::Arm64EcGpr(r, 31, v) && v == 31);
    CHECK(wdbg::X64Arch::Arm64EcGpr(r, 16, v) && v == 0x4444333322221111ULL);
    CHECK(!wdbg::X64Arch::Arm64EcGpr(r, 13, v) && !wdbg::X64Arch::Arm64EcGpr(r, 28, v));
}

// Native ARM64EC code cannot be Trap-Flag stepped under Wine/FEX (the thread dies). Continue-over-BP and an
// F10 StepRange must run on temporary BRK successors, with BL/BLR stepped over via the decoded return address.
void TestAgent_Arm64EcSoftwareSingleStep() {
    AgentFixture f;
    f.BootToEntry();
    auto& b = f.session.GetBackend();
    const auto H = AgentFixture::kProcH;

    const uint64_t ecBase = 0x7FF900000000ULL;
    wdbg::ModuleInfo ec{};
    ec.pid = AgentFixture::kPid;
    ec.baseAddress = ecBase;
    ec.imageSize = 0x10000;
    ec.dllName = "hybrid_ec.dll";
    ec.codeRanges = {{0x1000, 0x2000, wdbg::CodeKind::Arm64EC}};
    b.RegisterModule(H, ec);
    const uint64_t A = ecBase + 0x1100;
    auto put = [&](uint64_t at, uint32_t insn) {
        b.WriteRawMemory(H, at, {uint8_t(insn), uint8_t(insn >> 8), uint8_t(insn >> 16), uint8_t(insn >> 24)});
    };
    put(A + 0x0, 0xB4000080u);  // cbz x0, A+0x10
    put(A + 0x4, 0x94000040u);  // bl  A+0x104
    put(A + 0x8, 0xD65F03C0u);  // ret
    put(A + 0xC, 0xD503201Fu);  // nop
    put(A + 0x10, 0xD503201Fu); // nop
    put(A + 0x104, 0xD503201Fu);
    const uint64_t x64Ret = ecBase + 0x3000;  // x64 code (outside the native range): 0xCC, not BRK
    b.WriteRawMemory(H, x64Ret, {0x48, 0x8B, 0xC1});
    auto isBrk = [&](uint64_t at) {
        return b.PeekRawByte(H, at) == 0x00 && b.PeekRawByte(H, at + 1) == 0x00 && b.PeekRawByte(H, at + 2) == 0x3E &&
               b.PeekRawByte(H, at + 3) == 0xD4;
    };
    auto continues = [&] { return b.GetContinueHistory().size(); };
    auto push = [&](uint64_t addr) {
        auto r = b.PeekRegs(AgentFixture::kThreadH);
        r.rip = addr;
        b.SetRegs(AgentFixture::kThreadH, r);
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::Exception;
        ev.pid = AgentFixture::kPid;
        ev.tid = AgentFixture::kTid;
        ev.exceptionCode = wdbg::kExcCodeBreakpoint;
        ev.exceptionAddress = addr;
        ev.firstChance = true;
        b.PushEvent(ev);
    };

    CHECK(f.session.Continue(AgentFixture::kTid));
    AgentFixture::DebugEvent ld{};
    ld.kind = wdbg::OsDebugEventKind::DllLoaded;
    ld.pid = AgentFixture::kPid;
    ld.tid = AgentFixture::kTid;
    ld.imageBase = ecBase;
    b.PushEvent(ld);
    CapturedEvent modEv{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtModuleLoad, 1, modEv));

    uint32_t bpId = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, A, false, bpId));
    CHECK(isBrk(A));

    // 1) BP hit, then Continue: no Trap Flag; BRKs on both CBZ successors; the taken one re-arms the user BP.
    push(A);
    CapturedEvent st{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 1, st));
    CHECK(ParseStopped(st.payload).reason == wdbg::StopReason::Breakpoint);
    size_t c0 = continues();
    CHECK(f.session.Continue(AgentFixture::kTid));
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK((b.PeekRegs(AgentFixture::kThreadH).eflags & wdbg::X64Arch::kTrapFlag) == 0);
    CHECK(b.PeekRawByte(H, A) == 0x80);  // original cbz restored while stepping over it
    CHECK(isBrk(A + 4) && isBrk(A + 0x10));
    c0 = continues();
    push(A + 0x10);
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(isBrk(A));                                           // user BP re-armed
    CHECK(b.PeekRawByte(H, A + 4) == 0x40 && b.PeekRawByte(H, A + 0x10) == 0x1F);  // step BRKs gone
    CHECK(f.collector.Count(wdbg::MsgType::EvtStopped) == 2);  // silent

    // 2) BP hit, then F10 over the line [A, A+0x10): cbz falls through, BL is stepped over via its return
    //    address, RET leaves the line through x30 (ARM64EC: CONTEXT.FltSave.FloatRegisters[0].Low).
    auto r = b.PeekRegs(AgentFixture::kThreadH);
    r.x87Low[0] = x64Ret;
    b.SetRegs(AgentFixture::kThreadH, r);
    push(A);
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 2, st));
    c0 = continues();
    CHECK(f.session.StepRange(AgentFixture::kTid, A, A + 0x10, A, A + 0x20, /*stepOver=*/true, /*freezeOthers=*/true));
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(isBrk(A + 4) && isBrk(A + 0x10));
    c0 = continues();
    push(A + 4);  // fell through: next instruction is the BL
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(isBrk(A) && isBrk(A + 0x104));          // user BP re-armed; BRK on the callee
    CHECK(b.PeekRawByte(H, A + 0x10) == 0x1F);    // the untaken CBZ successor was removed
    c0 = continues();
    push(A + 0x104);
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(isBrk(A + 8));                           // entered the callee: return BP at A+8, callee runs free
    CHECK(b.PeekRawByte(H, A + 0x104) == 0x1F);  // callee step BRK removed
    c0 = continues();
    push(A + 8);  // callee returned (same SP): still inside the line, step the RET
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(b.PeekRawByte(H, x64Ret) == 0xCC);      // RET target is x64 code -> x64 opcode
    push(x64Ret);
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 3, st));
    auto s = ParseStopped(st.payload);
    CHECK(s.reason == wdbg::StopReason::SingleStep);
    CHECK(s.address == x64Ret);
    CHECK(b.PeekRawByte(H, x64Ret) == 0x48);      // no step BRK left behind
    CHECK(b.PeekRawByte(H, A + 8) == 0xC0);

    // 3) Single-step a native RET into code no image covers (JIT / trampoline): the successor gets BRK, not 0xCC.
    const uint64_t jit = 0x7FFA00000000ULL;
    b.WriteRawMemory(H, jit, {0x1F, 0x20, 0x03, 0xD5});  // nop
    r = b.PeekRegs(AgentFixture::kThreadH);
    r.rip = A + 8;
    r.x87Low[0] = jit;
    b.SetRegs(AgentFixture::kThreadH, r);
    c0 = continues();
    CHECK(f.session.SingleStep(AgentFixture::kTid, /*freezeOthers=*/false));
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK((b.PeekRegs(AgentFixture::kThreadH).eflags & wdbg::X64Arch::kTrapFlag) == 0);
    CHECK(isBrk(jit));
    push(jit);
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 4, st));
    s = ParseStopped(st.payload);
    CHECK(s.reason == wdbg::StopReason::SingleStep && s.address == jit);
    CHECK(b.PeekRawByte(H, jit) == 0x1F && b.PeekRawByte(H, jit + 3) == 0xD5);  // restored

    // 4) B37: F10 over a native BL whose callee returns with a LOWER SP (ARM64EC /GS __security_push_cookie
    //    pushes the cookie). Same FP => the real return, not recursion: the step must end at the return address.
    //    A hit with a deeper SP *and* a different FP is an inner recursive frame and must keep running.
    const uint64_t callSp = 0x5000, callFp = 0x5100;
    auto setSpFp = [&](uint64_t sp, uint64_t fp) {
        auto q = b.PeekRegs(AgentFixture::kThreadH);
        q.rsp = sp;
        q.rbp = fp;
        b.SetRegs(AgentFixture::kThreadH, q);
    };
    r = b.PeekRegs(AgentFixture::kThreadH);
    r.rip = A + 4;  // the BL
    r.rsp = callSp;
    r.rbp = callFp;
    b.SetRegs(AgentFixture::kThreadH, r);
    c0 = continues();
    CHECK(f.session.StepRange(AgentFixture::kTid, A + 4, A + 8, A, A + 0x20, /*stepOver=*/true, /*freezeOthers=*/true));
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(isBrk(A + 0x104));
    c0 = continues();
    push(A + 0x104);  // entered the callee (BL: SP/FP unchanged)
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(isBrk(A + 8));  // return BP
    const size_t stopsBefore = f.collector.Count(wdbg::MsgType::EvtStopped);
    setSpFp(callSp - 0x40, 0x4FC0);  // inner recursive frame: deeper SP, its own FP -> keep running
    c0 = continues();
    push(A + 8);
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(f.collector.Count(wdbg::MsgType::EvtStopped) == stopsBefore);
    // the agent soft-stepped the RET at A+8 to re-arm the BP behind it (successor = lr = jit); let that land
    CHECK(isBrk(jit));
    c0 = continues();
    setSpFp(callSp - 0x40, 0x4FC0);
    push(jit);
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(isBrk(A + 8));  // re-armed
    setSpFp(callSp - 0x10, callFp);  // real return, 16 bytes lower (cookie), same FP
    push(A + 8);
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, stopsBefore, st));
    s = ParseStopped(st.payload);
    CHECK(s.reason == wdbg::StopReason::SingleStep && s.address == A + 8);

    // 5) B37 follow-up (wine-ec case 60): F10 over a DIRECT recursive BL. MSVC ARM64 code doesn't always chain FP,
    //    so inner recursive frames can return with the caller's FP; a deeper SP alone must mean recursion here.
    CHECK(f.session.RemoveBreakpoint(AgentFixture::kPid, A, false));
    put(A + 4, 0x97FFFFFFu);  // bl A (the function calls itself)
    r = b.PeekRegs(AgentFixture::kThreadH);
    r.rip = A + 4;
    r.rsp = callSp;
    r.rbp = callFp;
    r.x87Low[0] = jit;
    b.SetRegs(AgentFixture::kThreadH, r);
    c0 = continues();
    CHECK(f.session.StepRange(AgentFixture::kTid, A + 4, A + 8, A, A + 0x20, /*stepOver=*/true, /*freezeOthers=*/true));
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(isBrk(A));  // successor of the BL: the function's own entry
    c0 = continues();
    push(A);          // recursive entry (BL: SP/FP unchanged)
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(isBrk(A + 8));  // return BP
    const size_t stopsBeforeRec = f.collector.Count(wdbg::MsgType::EvtStopped);
    setSpFp(callSp - 0x20, callFp);  // inner frame returns into its caller frame: deeper SP, SAME FP
    c0 = continues();
    push(A + 8);
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(f.collector.Count(wdbg::MsgType::EvtStopped) == stopsBeforeRec);  // kept running
    CHECK(isBrk(jit));
    c0 = continues();
    push(jit);
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(isBrk(A + 8));  // re-armed
    setSpFp(callSp, callFp);  // the outermost call returns
    push(A + 8);
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, stopsBeforeRec, st));
    s = ParseStopped(st.payload);
    CHECK(s.reason == wdbg::StopReason::SingleStep && s.address == A + 8);
}

// Native ARM64EC frames: packed and .xdata unwind data (body, partial prolog), leaf, EC_CONTEXT hop, CV_ARM64 ids.
void TestArm64_UnwinderPackedXdataLeafEcContext() {
    std::unordered_map<uint64_t, uint8_t> mem;
    auto w64 = [&](uint64_t a, uint64_t v) { for (int i = 0; i < 8; ++i) mem[a + i] = uint8_t(v >> (8 * i)); };
    auto w32 = [&](uint64_t a, uint32_t v) { for (int i = 0; i < 4; ++i) mem[a + i] = uint8_t(v >> (8 * i)); };
    auto rd = [&](uint64_t a, uint32_t n, void* dst) {
        auto* d = static_cast<uint8_t*>(dst);
        for (uint32_t i = 0; i < n; ++i) {
            auto it = mem.find(a + i);
            if (it == mem.end()) return false;
            d[i] = it->second;
        }
        return true;
    };
    const uint64_t base = 0x7FF900000000ULL;
    const uint32_t packed = 1u | (0x40u << 2) | (2u << 16) | (3u << 21) | (3u << 23);  // RegI=2, CR=3, 48-byte frame
    std::vector<wdbg::arm64::RuntimeFunction> pdata = {{0x1000, packed}, {0x2000, 0x3000}, {0x4000, 0x5000}};
    // .xdata @0x3000: 0x40 insns, 2 code words: alloc_s(64) set_fp save_fplr_x(16) save_next save_r19r20_x(32) end
    w32(base + 0x3000, 0x40u | (2u << 27));
    for (uint8_t i = 0, c[] = {0x04, 0xE1, 0x81, 0xE6, 0x24, 0xE4, 0xE3, 0xE3}; i < 8; ++i) mem[base + 0x3004 + i] = c[i];
    // .xdata @0x5000: MSFT_OP_EC_CONTEXT, end
    w32(base + 0x5000, 0x10u | (1u << 27));
    for (uint8_t i = 0, c[] = {0xEB, 0xE4, 0xE3, 0xE3}; i < 4; ++i) mem[base + 0x5004 + i] = c[i];
    auto unwind = [&](wdbg::X64Regs& r) {
        auto u = wdbg::arm64::FromEcContext(r);
        auto res = wdbg::arm64::UnwindFrame(rd, base, std::span<const wdbg::arm64::RuntimeFunction>(pdata), u);
        wdbg::arm64::ToEcContext(u, r);
        return res.status;
    };
    using St = wdbg::arm64::UnwindStatus;

    // 1) packed, body: stp x19,x20,[sp,#-16]! ; stp fp,lr,[sp,#-32]! ; mov fp,sp ; (alloca: sp below fp)
    w64(0xFFF0, 0x1919); w64(0xFFF8, 0x2020); w64(0xFFD0, 0xF0F0); w64(0xFFD8, base + 0x8888);
    wdbg::X64Regs r{};
    r.rip = base + 0x1000 + 0x20;
    r.rsp = 0xFF00;
    r.rbp = 0xFFD0;
    r.x87Low[0] = 0xDEAD;
    CHECK(unwind(r) == St::Ok);
    CHECK(r.rip == base + 0x8888 && r.rsp == 0x10000 && r.rbp == 0xF0F0 && r.r12 == 0x1919 && r.r13 == 0x2020);
    // packed, after only the first prolog instruction: x19/x20 saved, lr still live
    r = {};
    r.rip = base + 0x1000 + 4;
    r.rsp = 0xFFF0;
    r.x87Low[0] = base + 0x7777;
    CHECK(unwind(r) == St::Ok);
    CHECK(r.rip == base + 0x7777 && r.rsp == 0x10000 && r.r12 == 0x1919);
    // packed, function entry: nothing executed
    r = {};
    r.rip = base + 0x1000;
    r.rsp = 0x10000;
    r.x87Low[0] = base + 0x6666;
    CHECK(unwind(r) == St::Ok && r.rip == base + 0x6666 && r.rsp == 0x10000);

    // 2) .xdata, body and partial prolog (save_next widens save_r19r20_x to x19..x22)
    w64(0x1FFE0, 0x19); w64(0x1FFE8, 0x20); w64(0x1FFF0, 0x21); w64(0x1FFF8, 0x22);
    w64(0x1FFD0, 0xF00D); w64(0x1FFD8, base + 0x9999);
    r = {};
    r.rip = base + 0x2000 + 0x40;
    r.rsp = 0x1FF90;
    r.rbp = 0x1FFD0;
    CHECK(unwind(r) == St::Ok);
    CHECK(r.rip == base + 0x9999 && r.rsp == 0x20000 && r.rbp == 0xF00D);
    CHECK(r.r12 == 0x19 && r.r13 == 0x20 && r.r14 == 0x21 && r.r15 == 0x22);
    r = {};
    r.rip = base + 0x2000 + 12;  // save_fplr_x done, set_fp/alloc_s not yet
    r.rsp = 0x1FFD0;
    r.rbp = 0x1234;
    CHECK(unwind(r) == St::Ok);
    CHECK(r.rip == base + 0x9999 && r.rsp == 0x20000 && r.rbp == 0xF00D && r.r15 == 0x22);

    // 3) leaf (no .pdata entry): caller = lr, sp unchanged
    r = {};
    r.rip = base + 0x6000;
    r.rsp = 0x5000;
    r.x87Low[0] = base + 0x1234;
    CHECK(unwind(r) == St::Leaf && r.rip == base + 0x1234 && r.rsp == 0x5000);

    // 4) EC -> x64 boundary: an x64 CONTEXT saved at sp describes the caller
    r = {};
    r.rip = base + 0x4004;
    r.rsp = 0x30000;
    auto u = wdbg::arm64::FromEcContext(r);
    auto res = wdbg::arm64::UnwindFrame(rd, base, std::span<const wdbg::arm64::RuntimeFunction>(pdata), u);
    CHECK(res.status == St::EcContext && res.contextAddr == 0x30000);
    for (uint64_t a = 0; a < 0x2A0; ++a) mem[0x30000 + a] = 0;
    w64(0x30000 + 0xF8, 0x140001234ULL);  // Rip
    w64(0x30000 + 0x98, 0x31000);         // Rsp
    w64(0x30000 + 0xA0, 0x31080);         // Rbp
    wdbg::X64Regs x{};
    CHECK(wdbg::arm64::ReadX64Context(rd, res.contextAddr, x));
    CHECK(x.rip == 0x140001234ULL && x.rsp == 0x31000 && x.rbp == 0x31080);

    // 5) CV_ARM64 register ids (cvconst.h) through the ARM64EC view
    wdbg::X64Regs c{};
    c.rsp = 0x111; c.rbp = 0x222; c.rcx = 0xFFFFFFFF00000005ULL; c.x87Low[0] = 0x333; c.xmmLow[1] = 0x3FF0000000000000ULL;
    uint64_t v = 0;
    CHECK(wdbg::arm64::CvArm64RegValue(81, c, v) && v == 0x111);   // SP
    CHECK(wdbg::arm64::CvArm64RegValue(79, c, v) && v == 0x222);   // FP
    CHECK(wdbg::arm64::CvArm64RegValue(80, c, v) && v == 0x333);   // LR
    CHECK(wdbg::arm64::CvArm64RegValue(50, c, v) && v == 0xFFFFFFFF00000005ULL);  // X0
    CHECK(wdbg::arm64::CvArm64RegValue(10, c, v) && v == 5);       // W0
    CHECK(wdbg::arm64::CvArm64RegValue(141, c, v) && v == 0x3FF0000000000000ULL);  // D1
    CHECK(!wdbg::arm64::CvArm64RegValue(63, c, v));                // X13: not in the ARM64EC context

    // 6) Real MSVC encodings (checked against dumpbin /unwindinfo of the ARM64EC fake_d3d12.dll).
    //    Packed 0x00A10035 (RegI=1, CR=1, 16-byte frame): MSVC emits `sub sp,sp,#16 ; stp x19,lr,[sp]`,
    //    not a pre-indexed pair store.
    pdata.push_back({0x8000, 0x00A10035u});
    //    $ientry_thunk xdata: pacibsp ; stp q6,q7,[sp,#-0xA0]! (save_any_reg Q pair + writeback) ;
    //    save_next x4 (q8..q15) ; stp fp,lr,[sp,#-16]! ; mov fp,sp ; epilog at insn 0x12 (code index 0x0B)
    //    starting with a body-level `add sp,sp,#0x20`.
    pdata.push_back({0x9000, 0xA000});
    const uint32_t thunkX[] = {0x4040001D, 0x02C00012, 0xE6E681E1, 0x66E7E6E6, 0x02E4FC89,
                               0x884EE781, 0xE7864CE7, 0x48E7844A, 0x8966E782, 0xE4E3E3FC};
    for (uint32_t i = 0; i < 10; ++i) w32(base + 0xA000 + 4 * i, thunkX[i]);

    const uint64_t P = 0x60000;  // caller SP of the packed function
    w64(P - 16, 0x1313); w64(P - 8, base + 0x4321);
    r = {};
    r.rip = base + 0x8000 + 0x10;  // body
    r.rsp = P - 16;
    r.x87Low[0] = 0xDEAD;
    CHECK(unwind(r) == St::Ok);
    CHECK(r.rip == base + 0x4321 && r.rsp == P && r.r12 == 0x1313);
    r = {};
    r.rip = base + 0x8000 + 4;  // after the sub, before the stp: lr still live
    r.rsp = P - 16;
    r.x87Low[0] = base + 0x5555;
    CHECK(unwind(r) == St::Ok && r.rip == base + 0x5555 && r.rsp == P);

    const uint64_t S = 0x50000;  // caller SP of the thunk
    const uint64_t fpAt = S - 0xB0;
    w64(fpAt, 0xF00F); w64(fpAt + 8, base + 0x2468);
    for (int q = 6; q <= 15; ++q) w64(S - 0xA0 + 16 * uint64_t(q - 6), 0xD000u + q);  // low halves of q6..q15
    auto thunkAt = [&](uint32_t off, uint64_t sp, bool fpLrLive) {
        wdbg::X64Regs t{};
        t.rip = base + 0x9000 + off;
        t.rsp = sp;
        t.rbp = fpLrLive ? 0xF00F : fpAt;
        t.x87Low[0] = fpLrLive ? base + 0x2468 : 0xBAD;
        CHECK(unwind(t) == St::Ok);
        CHECK(t.rip == base + 0x2468 && t.rsp == S && t.rbp == 0xF00F);
        CHECK(t.xmmLow[8] == 0xD008 && t.xmmLow[15] == 0xD00F);
    };
    thunkAt(0x40, fpAt - 0x20, false);  // body, with the extra 0x20 allocation
    thunkAt(0x48, fpAt - 0x20, false);  // first epilog instruction (not yet executed)
    thunkAt(0x4C, fpAt, false);         // after add sp,sp,#0x20
    thunkAt(0x50, S - 0xA0, true);      // after ldp fp,lr
    thunkAt(0x1C, fpAt, false);         // prolog: before mov fp,sp
}

void TestAgent_StepRangePrologAndRecursiveCallOver() {
    AgentFixture f;
    f.BootToEntry();
    auto& b = f.session.GetBackend();

    const uint64_t funcStart = AgentFixture::kCodeAddr;
    const uint64_t funcEnd = funcStart + 0x100;
    const uint64_t lineStart = funcStart;
    const uint64_t lineEnd = funcStart + 0x10;
    const uint64_t retAddr = funcStart + 0x0C;
    const uint64_t nextLineAddr = funcStart + 0x14;
    const uint64_t baseRsp = 0x5000001000ULL;

    // Seed bytes at retAddr for internal return BP
    b.WriteRawMemory(AgentFixture::kProcH, retAddr, {0x90, 0x90, 0x90, 0x90});

    // Position thread at funcStart with baseRsp
    wdbg::X64Regs r = b.PeekRegs(AgentFixture::kThreadH);
    r.rip = funcStart;
    r.rsp = baseRsp;
    b.SetRegs(AgentFixture::kThreadH, r);

    // Start StepRange (F10 Step Over)
    CHECK(f.session.StepRange(AgentFixture::kTid, lineStart, lineEnd, funcStart, funcEnd, /*stepOver=*/true, true));
    CHECK(b.WaitForContinueCount(2)); // ProcessCreated + Entry resumed
    CHECK((b.PeekRegs(AgentFixture::kThreadH).eflags & wdbg::X64Arch::kTrapFlag) != 0);

    // Step 1: prolog executes `sub rsp, 0x40` inside same line (NOT a CALL!)
    r.rip = funcStart + 4;
    r.rsp = baseRsp - 0x40;
    r.eflags &= ~wdbg::X64Arch::kTrapFlag;
    b.SetRegs(AgentFixture::kThreadH, r);
    {
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::Exception;
        ev.pid = AgentFixture::kPid;
        ev.tid = AgentFixture::kTid;
        ev.exceptionCode = wdbg::kExcCodeSingleStep;
        ev.exceptionAddress = r.rip;
        b.PushEvent(ev);
    }
    CHECK(b.WaitForContinueCount(3));
    // Must stay single-stepping without installing a bogus return BP
    CHECK((b.PeekRegs(AgentFixture::kThreadH).eflags & wdbg::X64Arch::kTrapFlag) != 0);

    // Step 2: recursive CALL back to funcStart! SP drops by 8 and [SP] = retAddr
    r.rip = funcStart;
    r.rsp = baseRsp - 0x48;
    r.eflags &= ~wdbg::X64Arch::kTrapFlag;
    b.SetRegs(AgentFixture::kThreadH, r);
    b.WriteU64(AgentFixture::kProcH, r.rsp, retAddr);
    {
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::Exception;
        ev.pid = AgentFixture::kPid;
        ev.tid = AgentFixture::kTid;
        ev.exceptionCode = wdbg::kExcCodeSingleStep;
        ev.exceptionAddress = r.rip;
        b.PushEvent(ev);
    }
    CHECK(b.WaitForContinueCount(4));
    // Return BP MUST be installed at retAddr!
    CHECK(b.PeekRawByte(AgentFixture::kProcH, retAddr) == 0xCC);

    // Step 3: inner recursive call returns to retAddr with DEEPER SP (baseRsp - 0x80 < baseRsp - 0x40)
    // Agent MUST silently step past & re-arm without stopping user!
    r.rip = retAddr + 1;
    r.rsp = baseRsp - 0x80;
    b.SetRegs(AgentFixture::kThreadH, r);
    {
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::Exception;
        ev.pid = AgentFixture::kPid;
        ev.tid = AgentFixture::kTid;
        ev.exceptionCode = wdbg::kExcCodeBreakpoint;
        ev.exceptionAddress = retAddr;
        b.PushEvent(ev);
    }
    CHECK(b.WaitForContinueCount(5));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, retAddr) == 0x90); // temporarily unpatched for re-arm
    CHECK(b.PeekRegs(AgentFixture::kThreadH).rip == retAddr);

    // Single-step completes re-arm
    r.rip = retAddr + 1;
    r.eflags &= ~wdbg::X64Arch::kTrapFlag;
    b.SetRegs(AgentFixture::kThreadH, r);
    {
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::Exception;
        ev.pid = AgentFixture::kPid;
        ev.tid = AgentFixture::kTid;
        ev.exceptionCode = wdbg::kExcCodeSingleStep;
        ev.exceptionAddress = r.rip;
        b.PushEvent(ev);
    }
    CHECK(b.WaitForContinueCount(6));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, retAddr) == 0xCC); // re-armed!
    CHECK(f.collector.Count(wdbg::MsgType::EvtStopped) == 1);     // still only initial Entry stop!

    // Step 4: outer call returns to retAddr at original SP (baseRsp - 0x40), then steps to nextLineAddr
    r.rip = retAddr + 1;
    r.rsp = baseRsp - 0x40;
    b.SetRegs(AgentFixture::kThreadH, r);
    {
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::Exception;
        ev.pid = AgentFixture::kPid;
        ev.tid = AgentFixture::kTid;
        ev.exceptionCode = wdbg::kExcCodeBreakpoint;
        ev.exceptionAddress = retAddr;
        b.PushEvent(ev);
    }
    // retAddr is inside [lineStart, lineEnd), so agent removes temp BP and keeps stepping to nextLineAddr
    CHECK(b.WaitForContinueCount(7));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, retAddr) == 0x90);

    r.rip = nextLineAddr;
    r.eflags &= ~wdbg::X64Arch::kTrapFlag;
    b.SetRegs(AgentFixture::kThreadH, r);
    {
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::Exception;
        ev.pid = AgentFixture::kPid;
        ev.tid = AgentFixture::kTid;
        ev.exceptionCode = wdbg::kExcCodeSingleStep;
        ev.exceptionAddress = nextLineAddr;
        b.PushEvent(ev);
    }

    CapturedEvent stepStop{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 1, stepStop));
    auto s = ParseStopped(stepStop.payload);
    CHECK(s.reason == wdbg::StopReason::SingleStep);
    CHECK(s.address == nextLineAddr);
}

// B33: x64 REP string-op decoder used to skip per-iteration TF traps.
void TestArch_RepeatedStringOpLengthB33() {
    auto len = [](std::initializer_list<uint8_t> bytes) {
        std::vector<std::byte> v;
        for (uint8_t b : bytes) v.push_back(static_cast<std::byte>(b));
        return wdbg::X64Arch::RepeatedStringOpLength(std::span<const std::byte>(v));
    };
    CHECK(len({0xF3, 0xAA}) == 2);              // rep stosb
    CHECK(len({0xF3, 0x48, 0xAB}) == 3);        // rep stosq
    CHECK(len({0xF3, 0xA4, 0x90}) == 2);        // rep movsb
    CHECK(len({0x66, 0xF3, 0xA5}) == 3);        // rep movsw
    CHECK(len({0xF2, 0xAE}) == 2);              // repne scasb
    CHECK(len({0xF3, 0x48, 0xA6}) == 3);        // repe cmpsq
    CHECK(len({0xAA}) == 0);                    // stosb without rep: single iteration, plain step
    CHECK(len({0xF3, 0xC3}) == 0);              // rep ret
    CHECK(len({0xF3, 0x0F, 0xB8, 0xC0}) == 0);  // popcnt (F3 is a mandatory prefix, not REP)
    CHECK(len({0xF3}) == 0);                    // truncated read
    CHECK(len({0xCC, 0xAA}) == 0);              // user BP on the instruction: decline, let it fire
}

// B33: a StepRange that lands on `rep stosq` must not single-step every iteration: it runs the instruction
// behind an internal BP at the next instruction, then resumes line-stepping.
void TestAgent_RepStringOpRunsBehindTempBpB33() {
    AgentFixture f;
    f.BootToEntry();
    auto& b = f.session.GetBackend();

    const uint64_t funcStart = AgentFixture::kCodeAddr;
    const uint64_t repAddr = funcStart + 4;
    const uint64_t afterRep = repAddr + 3;  // F3 48 AB
    const uint64_t nextLineAddr = funcStart + 0x14;
    const uint64_t baseRsp = 0x5000001000ULL;
    b.WriteRawMemory(AgentFixture::kProcH, funcStart, {0x90, 0x90, 0x90, 0x90, 0xF3, 0x48, 0xAB, 0x90, 0x90, 0x90, 0x90, 0x90});

    wdbg::X64Regs r = b.PeekRegs(AgentFixture::kThreadH);
    r.rip = funcStart;
    r.rsp = baseRsp;
    b.SetRegs(AgentFixture::kThreadH, r);
    CHECK(f.session.StepRange(AgentFixture::kTid, funcStart, funcStart + 0x10, funcStart, funcStart + 0x100, true, true));
    CHECK(b.WaitForContinueCount(2));

    auto pushStep = [&](uint32_t code, uint64_t addr) {
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::Exception;
        ev.pid = AgentFixture::kPid;
        ev.tid = AgentFixture::kTid;
        ev.exceptionCode = code;
        ev.exceptionAddress = addr;
        b.PushEvent(ev);
    };

    // Trap lands on the rep stosq: TF must be OFF and an internal BP armed right after it.
    r.rip = repAddr;
    r.eflags &= ~wdbg::X64Arch::kTrapFlag;
    b.SetRegs(AgentFixture::kThreadH, r);
    pushStep(wdbg::kExcCodeSingleStep, repAddr);
    CHECK(b.WaitForContinueCount(3));
    CHECK((b.PeekRegs(AgentFixture::kThreadH).eflags & wdbg::X64Arch::kTrapFlag) == 0);
    CHECK(b.PeekRawByte(AgentFixture::kProcH, afterRep) == 0xCC);

    // The whole rep finishes and hits the temp BP: removed, and stepping resumes inside the line.
    r.rip = afterRep + 1;
    b.SetRegs(AgentFixture::kThreadH, r);
    pushStep(wdbg::kExcCodeBreakpoint, afterRep);
    CHECK(b.WaitForContinueCount(4));
    CHECK(b.PeekRawByte(AgentFixture::kProcH, afterRep) == 0x90);
    CHECK(b.PeekRegs(AgentFixture::kThreadH).rip == afterRep);
    CHECK((b.PeekRegs(AgentFixture::kThreadH).eflags & wdbg::X64Arch::kTrapFlag) != 0);
    CHECK(f.collector.Count(wdbg::MsgType::EvtStopped) == 1);  // only the Entry stop so far

    r.rip = nextLineAddr;
    r.eflags &= ~wdbg::X64Arch::kTrapFlag;
    b.SetRegs(AgentFixture::kThreadH, r);
    pushStep(wdbg::kExcCodeSingleStep, nextLineAddr);
    CapturedEvent stepStop{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 1, stepStop));
    auto s = ParseStopped(stepStop.payload);
    CHECK(s.reason == wdbg::StopReason::SingleStep);
    CHECK(s.address == nextLineAddr);
}

void TestAgent_PauseDuringInternalMicroPauseB22() {
    AgentFixture f;
    f.BootToEntry();
    auto& b = f.session.GetBackend();

    // Currently paused at internal StopReason::Entry (m_pausedForUser == false).
    // Calling Pause() now MUST latch m_pendingBreakOnResume and fire BreakProcess upon Continue()!
    CHECK(f.session.Pause());
    CHECK(b.GetBreakCalls().empty());

    CHECK(f.session.Continue(AgentFixture::kTid));
    CHECK(b.WaitForBreakCount(1));
    CHECK(b.GetBreakCalls().size() == 1);
    CHECK(b.GetBreakCalls()[0] == AgentFixture::kProcH);
}

void TestAgent_CleanDetachUnpatchesClearsTfAndDrainsStaleBpB9() {
    AgentFixture f;
    f.BootToEntry();
    auto& b = f.session.GetBackend();

    // Install user BP and arm TrapFlag on thread
    uint32_t bpId = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, AgentFixture::kCodeAddr, false, bpId));
    auto r = b.PeekRegs(AgentFixture::kThreadH);
    r.eflags |= wdbg::X64Arch::kTrapFlag;
    b.SetRegs(AgentFixture::kThreadH, r);

    // Queue a stale sibling 0xCC hit at kCodeAddr to test Detach drain loop!
    const uint32_t siblingTid = 1001;
    const uint32_t siblingH = 102;
    wdbg::X64Regs sr{};
    sr.rip = AgentFixture::kCodeAddr + 1;
    b.SetRegs(siblingH, sr);

    // Register sibling thread before Detach by resuming briefly? Instead, test main thread stale hit during drain!
    AgentFixture::DebugEvent staleBp{};
    staleBp.kind = wdbg::OsDebugEventKind::Exception;
    staleBp.pid = AgentFixture::kPid;
    staleBp.tid = AgentFixture::kTid;
    staleBp.exceptionCode = wdbg::kExcCodeBreakpoint;
    staleBp.exceptionAddress = AgentFixture::kCodeAddr;
    b.PushEvent(staleBp);

    CHECK(f.session.Detach());

    // Original byte restored, TrapFlag cleared, stale hit rewound RIP to kCodeAddr, KillOnExit(false) & DetachProcess(pid) called
    CHECK(b.PeekRawByte(AgentFixture::kProcH, AgentFixture::kCodeAddr) == 0x48);
    CHECK((b.PeekRegs(AgentFixture::kThreadH).eflags & wdbg::X64Arch::kTrapFlag) == 0);
    CHECK(b.PeekRegs(AgentFixture::kThreadH).rip == AgentFixture::kCodeAddr);
    CHECK(!b.LastKillOnExit());
    CHECK(b.GetDetachCalls().size() == 1 && b.GetDetachCalls()[0] == AgentFixture::kPid);
    CHECK(b.GetTerminateCalls().empty());
}

void TestAgent_FastLauncherChildGracePollB23() {
    AgentFixture f;
    f.BootToEntry("fake_d3d12.dll", /*followChildren=*/true);
    auto& b = f.session.GetBackend();

    // Register child process (pid=200) module
    const uint32_t childPid = 200;
    const uint32_t childTid = 2000;
    const uint32_t childProcH = 20;
    const uint32_t childThreadH = 201;
    wdbg::ModuleInfo childExe{};
    childExe.pid = childPid;
    childExe.baseAddress = 0x140000000ULL;
    childExe.imageSize = 0x20000;
    childExe.dllName = "game_child.exe";
    b.RegisterModule(childProcH, childExe);

    CHECK(f.session.Continue(AgentFixture::kTid));

    // Launcher exits FIRST, then 15ms later child CreateProcess arrives!
    AgentFixture::DebugEvent launcherExit{};
    launcherExit.kind = wdbg::OsDebugEventKind::ProcessExited;
    launcherExit.pid = AgentFixture::kPid;
    launcherExit.tid = AgentFixture::kTid;
    launcherExit.exitCode = 0;
    b.PushEvent(launcherExit);

    std::this_thread::sleep_for(std::chrono::milliseconds(15));

    AgentFixture::DebugEvent childCreate{};
    childCreate.kind = wdbg::OsDebugEventKind::ProcessCreated;
    childCreate.pid = childPid;
    childCreate.tid = childTid;
    childCreate.processHandle = childProcH;
    childCreate.threadHandle = childThreadH;
    childCreate.imageBase = 0x140000000ULL;
    b.PushEvent(childCreate);

    // EvtModuleLoad for child arrives (2nd module load after root exe) and NO premature EvtProcessExit!
    CapturedEvent modEv{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtModuleLoad, 1, modEv));
    CHECK(f.collector.Count(wdbg::MsgType::EvtProcessExit) == 0);
}

void TestAgent_BenignExceptionSuppressionAndDllUnloadPurge() {
    AgentFixture f;
    f.BootToEntry("fake_d3d12.dll");
    auto& b = f.session.GetBackend();

    // Load target DLL -> triggers TargetDllLoaded stop
    CHECK(f.session.Continue(AgentFixture::kTid));
    {
        AgentFixture::DebugEvent evDll{};
        evDll.kind = wdbg::OsDebugEventKind::DllLoaded;
        evDll.pid = AgentFixture::kPid;
        evDll.tid = AgentFixture::kTid;
        evDll.imageBase = AgentFixture::kDllBase;
        b.PushEvent(evDll);
    }
    CapturedEvent dllStop{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 1, dllStop));
    CHECK(ParseStopped(dllStop.payload).reason == wdbg::StopReason::TargetDllLoaded);

    // Set BP inside target DLL
    uint32_t bpId = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, AgentFixture::kCodeAddr, false, bpId));
    CHECK(f.session.Continue(AgentFixture::kTid));

    // First-chance SetThreadName (0x406D1388) and C++ throw (0xE06D7363) MUST be auto-continued!
    for (uint32_t benignCode : {0x406D1388u, 0xE06D7363u}) {
        AgentFixture::DebugEvent exc{};
        exc.kind = wdbg::OsDebugEventKind::Exception;
        exc.pid = AgentFixture::kPid;
        exc.tid = AgentFixture::kTid;
        exc.exceptionCode = benignCode;
        exc.exceptionAddress = AgentFixture::kCodeAddr;
        exc.firstChance = true;
        b.PushEvent(exc);
    }

    // Unload target DLL -> purges BP inside DLL
    {
        AgentFixture::DebugEvent unload{};
        unload.kind = wdbg::OsDebugEventKind::DllUnloaded;
        unload.pid = AgentFixture::kPid;
        unload.tid = AgentFixture::kTid;
        unload.imageBase = AgentFixture::kDllBase;
        b.PushEvent(unload);
    }
    CapturedEvent unloadEv{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtModuleUnload, 0, unloadEv));
    CHECK(f.collector.Count(wdbg::MsgType::EvtStopped) == 2); // still only Entry + TargetDllLoaded!

    // Target-DLL Access Violation (reload DLL first) MUST auto-break!
    {
        AgentFixture::DebugEvent evDll{};
        evDll.kind = wdbg::OsDebugEventKind::DllLoaded;
        evDll.pid = AgentFixture::kPid;
        evDll.tid = AgentFixture::kTid;
        evDll.imageBase = AgentFixture::kDllBase;
        b.PushEvent(evDll);
    }
    CapturedEvent dllStop2{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 2, dllStop2));
    CHECK(f.session.Continue(AgentFixture::kTid));

    {
        AgentFixture::DebugEvent av{};
        av.kind = wdbg::OsDebugEventKind::Exception;
        av.pid = AgentFixture::kPid;
        av.tid = AgentFixture::kTid;
        av.exceptionCode = 0xC0000005u;
        av.exceptionAddress = AgentFixture::kCodeAddr + 4;
        av.firstChance = true;
        av.excParam0 = 1;
        av.excParam1 = 0xDEAD0000ULL;
        b.PushEvent(av);
    }
    CapturedEvent avStop{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 3, avStop));
    auto s = ParseStopped(avStop.payload);
    CHECK(s.reason == wdbg::StopReason::Exception);
    CHECK(s.exceptionCode == 0xC0000005u);
    CHECK(s.excParam1 == 0xDEAD0000ULL);
}

// B28: Proton ARM64EC maps the child .exe into the *launcher* as an image during CreateProcess, which
// arrives as LOAD_DLL_DEBUG_EVENT. It must not be treated as a target (no micro-pause / entry BP).
// B35: NtClose raises STATUS_INVALID_HANDLE / STATUS_HANDLE_NOT_CLOSABLE only when a debugger is attached. The
// first chance must be continued as HANDLED (silently, apart from a capped diag): continuing it as not handled
// made a failed CloseHandle in the debuggee an unhandled second-chance exception that killed it.
void TestAgent_DebuggerOnlyExceptionsContinuedHandledB35() {
    AgentFixture f;
    f.BootToEntry("fake_d3d12.dll");
    auto& b = f.session.GetBackend();
    CHECK(f.session.Continue(AgentFixture::kTid));
    const uint64_t ntdllAddr = 0x7FFFF0001000ULL;  // raised inside ntdll, not in a target DLL
    size_t expected = b.GetContinueHistory().size();
    for (int i = 0; i < 25; ++i) {
        AgentFixture::DebugEvent exc{};
        exc.kind = wdbg::OsDebugEventKind::Exception;
        exc.pid = AgentFixture::kPid;
        exc.tid = AgentFixture::kTid;
        exc.exceptionCode = (i == 3) ? 0xC0000235u : 0xC0000008u;
        exc.exceptionAddress = (i == 4) ? AgentFixture::kCodeAddr : ntdllAddr;  // also from a target DLL
        exc.firstChance = true;
        b.PushEvent(exc);
        CHECK(b.WaitForContinueCount(++expected));
        CHECK(b.GetContinueHistory().back().disp == wdbg::ContinueDisposition::Handled);
    }
    CHECK(f.collector.Count(wdbg::MsgType::EvtStopped) == 1);  // only the entry stop
    size_t reports = 0;
    for (size_t i = 0;; ++i) {
        CapturedEvent d{};
        if (!f.collector.WaitFor(wdbg::MsgType::EvtDiagLog, i, d, 50)) break;
        if (std::string(d.payload.begin(), d.payload.end()).find("debugger_only_exception") != std::string::npos) ++reports;
    }
    CHECK(reports == 20);  // capped
}

// B39: under Wine a console debuggee's conhost.exe is an ordinary debugged child. It must not be announced and
// must be detached right after its create event is continued (a user pause would otherwise freeze it).
void TestAgent_WineConsoleHostChildIsDetachedB39() {
    AgentFixture f;
    f.BootToEntry("fake_d3d12.dll", /*followChildren=*/true);
    auto& b = f.session.GetBackend();
    CHECK(wdbg::IsConsoleHostHelper("C:\\windows\\system32\\ConHost.EXE") && !wdbg::IsConsoleHostHelper("myconhost.exe"));

    auto createChild = [&](uint32_t pid, uint32_t tid, uint32_t procH, uint32_t threadH, const char* name) {
        wdbg::ModuleInfo exe{};
        exe.pid = pid;
        exe.baseAddress = 0x140000000ULL;
        exe.imageSize = 0x20000;
        exe.dllName = name;
        b.RegisterModule(procH, exe);
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::ProcessCreated;
        ev.pid = pid;
        ev.tid = tid;
        ev.processHandle = procH;
        ev.threadHandle = threadH;
        ev.imageBase = 0x140000000ULL;
        b.PushEvent(ev);
    };
    CHECK(f.session.Continue(AgentFixture::kTid));
    const size_t modsBefore = f.collector.Count(wdbg::MsgType::EvtModuleLoad);
    size_t c0 = b.GetContinueHistory().size();
    createChild(300, 3000, 30, 301, "conhost.exe");
    CHECK(b.WaitForContinueCount(c0 + 1));
    for (int i = 0; i < 100 && b.GetDetachCalls().empty(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    CHECK(b.GetDetachCalls().size() == 1 && b.GetDetachCalls()[0] == 300);
    CHECK(f.collector.Count(wdbg::MsgType::EvtModuleLoad) == modsBefore);  // never announced

    c0 = b.GetContinueHistory().size();
    createChild(400, 4000, 40, 401, "game_child.exe");  // a real child is still followed
    CHECK(b.WaitForContinueCount(c0 + 1));
    CapturedEvent modEv{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtModuleLoad, modsBefore, modEv));
    CHECK(b.GetDetachCalls().size() == 1);
}

// Agent window "Kill process": TerminateOne kills just that process; if the debug thread is paused on that
// process's event it resumes so the kill can complete; unknown pids fail.
void TestAgent_TerminateOneProcess() {
    AgentFixture f;
    f.BootToEntry("fake_d3d12.dll", /*followChildren=*/true);  // paused at entry in kPid
    auto& b = f.session.GetBackend();
    wdbg::ModuleInfo exe{};
    exe.pid = 400;
    exe.baseAddress = 0x140000000ULL;
    exe.imageSize = 0x20000;
    exe.dllName = "game_child.exe";
    b.RegisterModule(40, exe);
    CHECK(f.session.Continue(AgentFixture::kTid));
    size_t c0 = b.GetContinueHistory().size();
    AgentFixture::DebugEvent ev{};
    ev.kind = wdbg::OsDebugEventKind::ProcessCreated;
    ev.pid = 400; ev.tid = 4000; ev.processHandle = 40; ev.threadHandle = 401; ev.imageBase = 0x140000000ULL;
    b.PushEvent(ev);
    CHECK(b.WaitForContinueCount(c0 + 1));

    CHECK(!f.session.TerminateOne(999));
    CHECK(f.session.TerminateOne(400));
    CHECK(b.GetTerminateCalls().size() == 1 && b.GetTerminateCalls()[0] == 40);

    // Pause on a breakpoint in kPid, then kill kPid: the pending event must be continued (resume).
    uint32_t bpId = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, AgentFixture::kCodeAddr, false, bpId));
    AgentFixture::DebugEvent bp{};
    bp.kind = wdbg::OsDebugEventKind::Exception;
    bp.pid = AgentFixture::kPid; bp.tid = AgentFixture::kTid;
    bp.exceptionCode = wdbg::kExcCodeBreakpoint; bp.exceptionAddress = AgentFixture::kCodeAddr; bp.firstChance = true;
    b.PushEvent(bp);
    CapturedEvent st{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 1, st));
    c0 = b.GetContinueHistory().size();
    CHECK(f.session.TerminateOne(AgentFixture::kPid));
    CHECK(b.GetTerminateCalls().size() == 2 && b.GetTerminateCalls()[1] == AgentFixture::kProcH);
    CHECK(b.WaitForContinueCount(c0 + 1));  // resumed so the process can die
}

void TestAgent_ExeImageMappedAsDllIsNeverTargetB28() {
    AgentFixture f;
    f.BootToEntry("game_child.exe,fake_d3d12.dll");
    auto& b = f.session.GetBackend();

    const uint64_t phantomBase = 0x100200000ULL;
    wdbg::ModuleInfo phantom{};
    phantom.pid = AgentFixture::kPid;
    phantom.baseAddress = phantomBase;
    phantom.imageSize = 0x20000;
    phantom.dllName = "game_child.exe"; // matches the target filter by name...
    phantom.isExeImage = true;          // ...but it's an EXE image, not a DLL
    b.RegisterModule(AgentFixture::kProcH, phantom);

    CHECK(f.session.Continue(AgentFixture::kTid));
    AgentFixture::DebugEvent ev{};
    ev.kind = wdbg::OsDebugEventKind::DllLoaded;
    ev.pid = AgentFixture::kPid;
    ev.tid = AgentFixture::kTid;
    ev.imageBase = phantomBase;
    b.PushEvent(ev);

    // Module is still reported (for symbols/unwinding), but as a non-target...
    CapturedEvent modEv{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtModuleLoad, 1, modEv));
    wdbg::ByteReader r(modEv.payload);
    wdbg::ModuleInfo got{};
    CHECK(r.ReadModuleInfo(got));
    CHECK(got.baseAddress == phantomBase);
    CHECK(got.isTarget == 0);

    // ...and a real target DLL loaded afterwards is the *next* stop (no stop was emitted for the phantom).
    ev.imageBase = AgentFixture::kDllBase;
    b.PushEvent(ev);
    CapturedEvent dllStop{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 1, dllStop));
    auto s = ParseStopped(dllStop.payload);
    CHECK(s.reason == wdbg::StopReason::TargetDllLoaded);
    CHECK(s.address == AgentFixture::kDllBase);
}

void TestAgent_QueuedSiblingBpDuringStepClearsTrapFlagB26() {
    AgentFixture f;
    f.BootToEntry();
    auto& b = f.session.GetBackend();

    // Add sibling worker thread (tid=1001, handle=102) already at kCodeAddr+1 (queued 0xCC hit!)
    const uint32_t sibTid = 1001;
    const uint32_t sibH = 102;
    wdbg::X64Regs sibRegs{};
    sibRegs.rip = AgentFixture::kCodeAddr + 1;
    sibRegs.rsp = 0x5000002000ULL;
    b.SetRegs(sibH, sibRegs);

    uint32_t bpId = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, AgentFixture::kCodeAddr, false, bpId));
    CHECK(f.session.Continue(AgentFixture::kTid));

    {
        AgentFixture::DebugEvent evTh{};
        evTh.kind = wdbg::OsDebugEventKind::ThreadCreated;
        evTh.pid = AgentFixture::kPid;
        evTh.tid = sibTid;
        evTh.threadHandle = sibH;
        b.PushEvent(evTh);
    }

    // Main worker (kTid) hits BP at kCodeAddr first
    auto rMain = b.PeekRegs(AgentFixture::kThreadH);
    rMain.rip = AgentFixture::kCodeAddr + 1;
    b.SetRegs(AgentFixture::kThreadH, rMain);
    {
        AgentFixture::DebugEvent evBp{};
        evBp.kind = wdbg::OsDebugEventKind::Exception;
        evBp.pid = AgentFixture::kPid;
        evBp.tid = AgentFixture::kTid;
        evBp.exceptionCode = wdbg::kExcCodeBreakpoint;
        evBp.exceptionAddress = AgentFixture::kCodeAddr;
        b.PushEvent(evBp);
    }
    CapturedEvent stop1{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 1, stop1));
    CHECK(ParseStopped(stop1.payload).threadId == AgentFixture::kTid);

    // StepRange on sibling thread (sibTid) sets TF=1 on sibTid, then Windows delivers sibTid's queued 0xCC!
    CHECK(f.session.StepRange(sibTid, AgentFixture::kCodeAddr, AgentFixture::kCodeAddr + 16,
                              AgentFixture::kCodeAddr, AgentFixture::kCodeAddr + 64, true, true));
    CHECK((b.PeekRegs(sibH).eflags & wdbg::X64Arch::kTrapFlag) != 0);

    {
        AgentFixture::DebugEvent evSibBp{};
        evSibBp.kind = wdbg::OsDebugEventKind::Exception;
        evSibBp.pid = AgentFixture::kPid;
        evSibBp.tid = sibTid;
        evSibBp.exceptionCode = wdbg::kExcCodeBreakpoint;
        evSibBp.exceptionAddress = AgentFixture::kCodeAddr;
        b.PushEvent(evSibBp);
    }
    CapturedEvent stop2{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 2, stop2));
    CHECK(ParseStopped(stop2.payload).threadId == sibTid);

    // B26 invariant: sibTid's RIP MUST be rewound to kCodeAddr AND Trap Flag MUST be cleared (0)!
    auto afterSib = b.PeekRegs(sibH);
    CHECK(afterSib.rip == AgentFixture::kCodeAddr);
    CHECK((afterSib.eflags & wdbg::X64Arch::kTrapFlag) == 0);
}

// -----------------------------------------------------------------------------
// ADAPTER UNIT TESTS (DapServerT<TestX64AdapterTraits>)
// -----------------------------------------------------------------------------

struct AdapterFixture {
    using Server = wdbg::DapServerT<wdbg::TestX64AdapterTraits>;
    Server server;
    std::thread runner;

    explicit AdapterFixture(const wdbg::DapServerOptions& opts = {}) : server(opts) {
        runner = std::thread([this] { server.Run(); });
    }

    ~AdapterFixture() {
        server.GetTransport().Close();
        if (runner.joinable()) runner.join();
    }

    wdbg::Json Request(const std::string& cmd, const wdbg::Json& args = wdbg::Json::MakeObject()) {
        int64_t seq = server.GetTransport().PushRequest(cmd, args);
        wdbg::Json resp;
        CHECK(server.GetTransport().WaitForResponse(seq, resp));
        return resp;
    }

    void InitializeAndLaunch(const wdbg::Json& extraLaunchArgs = wdbg::Json::MakeObject()) {
        auto rInit = Request("initialize");
        CHECK(rInit["success"].AsBool());

        wdbg::Json args = extraLaunchArgs.IsObject() ? extraLaunchArgs : wdbg::Json::MakeObject();
        if (!args.Find("program")) args["program"] = "C:\\app\\test_host.exe";
        if (!args.Find("targetDlls")) args["targetDlls"] = "fake_d3d12.dll";
        auto rLaunch = Request("launch", args);
        CHECK(rLaunch["success"].AsBool());

        wdbg::Json initEvt;
        CHECK(server.GetTransport().WaitForEvent("initialized", initEvt));
    }
};

void TestAdapter_HandshakeArgQuotingAndMultiSiteBpLifecycle() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();

    // Launch with array args containing spaces & quotes (B17 Win32 quoting)
    wdbg::Json launchArgs = wdbg::Json::MakeObject();
    launchArgs["program"] = "C:\\app\\test_host.exe";
    wdbg::Json arr = wdbg::Json::MakeArray();
    arr.PushBack("--echo-arg");
    arr.PushBack("hello world");
    arr.PushBack("say \"hi\"");
    launchArgs["args"] = std::move(arr);

    f.InitializeAndLaunch(launchArgs);
    CHECK(client.launchCalls.size() == 1);
    CHECK(client.launchCalls[0].args == "--echo-arg \"hello world\" \"say \\\"hi\\\"\"");

    // Set source BP BEFORE target DLL loads -> unverified initially
    wdbg::Json bpArgs = wdbg::Json::MakeObject();
    wdbg::Json src = wdbg::Json::MakeObject();
    src["path"] = "C:\\src\\shared_inline.hpp";
    bpArgs["source"] = std::move(src);
    wdbg::Json lines = wdbg::Json::MakeArray();
    wdbg::Json l1 = wdbg::Json::MakeObject();
    l1["line"] = 42;
    lines.PushBack(std::move(l1));
    bpArgs["breakpoints"] = std::move(lines);

    auto rBp = f.Request("setBreakpoints", bpArgs);
    CHECK(rBp["success"].AsBool());
    CHECK(!rBp["body"]["breakpoints"].AsArray()[0].Find("verified")->AsBool());

    // Now program multi-site inline BPs (B8) and inject EvtModuleLoad!
    sym.AddSourceLine("C:\\src\\shared_inline.hpp", 42, 100, 0x7FF800001010ULL, 42);
    sym.AddSourceLine("C:\\src\\shared_inline.hpp", 42, 100, 0x7FF800002020ULL, 42);

    wdbg::ModuleInfo mod{};
    mod.pid = 100;
    mod.baseAddress = 0x7FF800000000ULL;
    mod.imageSize = 0x10000;
    mod.dllName = "fake_d3d12.dll";
    mod.pdbPath = "fake_d3d12.pdb";
    mod.isTarget = 1;
    wdbg::ByteWriter mw;
    mw.WriteModuleInfo(mod);
    client.EmitAgentEvent(wdbg::MsgType::EvtModuleLoad, mw);

    wdbg::StoppedInfo dllPause{};
    dllPause.reason = wdbg::StopReason::TargetDllLoaded;
    dllPause.pid = 100;
    dllPause.threadId = 1000;
    dllPause.address = mod.baseAddress;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(dllPause));

    // Wait for verified breakpoint event and verify BOTH inline sites were patched!
    wdbg::Json bpEvt;
    CHECK(f.server.GetTransport().WaitForEvent("breakpoint", bpEvt));
    CHECK(bpEvt["body"]["breakpoint"]["verified"].AsBool());
    CHECK(client.WaitForSetBpCount(2));
    CHECK(client.setBpCalls[0].addr == 0x7FF800001010ULL);
    CHECK(client.setBpCalls[1].addr == 0x7FF800002020ULL);
    CHECK(client.WaitForContinueCount(1));

    // Unload DLL -> reload at new base -> adapter automatically re-binds!
    wdbg::ByteWriter uw;
    uw.WriteU32(100);
    uw.WriteU64(0x7FF800000000ULL);
    uw.WriteU32(0x10000);
    client.EmitAgentEvent(wdbg::MsgType::EvtModuleUnload, uw);

    sym.AddSourceLine("C:\\src\\shared_inline.hpp", 42, 100, 0x7FF900001010ULL, 42);
    mod.baseAddress = 0x7FF900000000ULL;
    wdbg::ByteWriter mw2;
    mw2.WriteModuleInfo(mod);
    client.EmitAgentEvent(wdbg::MsgType::EvtModuleLoad, mw2);
    dllPause.address = mod.baseAddress;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(dllPause));

    CHECK(client.WaitForSetBpCount(3));
    CHECK(client.setBpCalls[2].addr == 0x7FF900001010ULL);
    CHECK(client.WaitForContinueCount(2));
}

void TestAdapter_StopOnEntryEmitsStepAndInternalRemoveB12() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();

    wdbg::Json launchArgs = wdbg::Json::MakeObject();
    launchArgs["stopOnEntry"] = true;
    f.InitializeAndLaunch(launchArgs);

    sym.SetEntryPoint(100, 0x140001500ULL, true);

    // Emit initial Entry stop -> adapter holds until configurationDone
    wdbg::StoppedInfo entryStop{};
    entryStop.reason = wdbg::StopReason::Entry;
    entryStop.pid = 100;
    entryStop.threadId = 1000;
    entryStop.address = 0x7FF900001000ULL;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(entryStop));

    auto rCfg = f.Request("configurationDone");
    CHECK(rCfg["success"].AsBool());

    // Adapter should arm internal entry BP at 0x140001500 and resume loader!
    CHECK(client.WaitForSetBpCount(1));
    CHECK(client.setBpCalls[0].addr == 0x140001500ULL);
    CHECK(client.setBpCalls[0].isInternal == true);
    CHECK(client.WaitForContinueCount(1));

    // Entry BP hits -> must emit DAP stopped reason="step" (VS DebugAdapterHost quirk!) and remove with isInternal=true
    wdbg::StoppedInfo hitEntry{};
    hitEntry.reason = wdbg::StopReason::InternalBreakpoint;
    hitEntry.pid = 100;
    hitEntry.threadId = 1000;
    hitEntry.address = 0x140001500ULL;
    hitEntry.hasRegs = 1;
    hitEntry.regs.rip = 0x140001500ULL;
    hitEntry.regs.rsp = 0x5000001000ULL;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(hitEntry));

    wdbg::Json stopEvt;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", stopEvt));
    CHECK(stopEvt["body"]["reason"].AsString() == "step");
    CHECK(!client.removeBpCalls.empty());
    CHECK(client.removeBpCalls.back().addr == 0x140001500ULL);
    CHECK(client.removeBpCalls.back().isInternal == true);
}

// B28 (adapter side): if the module holding the armed one-shot stopOnEntry BP unloads before it is hit,
// the adapter must forget it so the next target image (the real child) gets an entry BP.
void TestAdapter_EntryBpRearmedAfterItsModuleUnloadsB28() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();

    wdbg::Json launchArgs = wdbg::Json::MakeObject();
    launchArgs["stopOnEntry"] = true;
    f.InitializeAndLaunch(launchArgs);

    // Launcher (pid 100) is not a target exe: Entry stop just continues after configurationDone.
    sym.SetEntryPoint(100, 0x140001000ULL, /*isTargetExe=*/false);
    wdbg::StoppedInfo entryStop{};
    entryStop.reason = wdbg::StopReason::Entry;
    entryStop.pid = 100;
    entryStop.threadId = 1000;
    entryStop.address = 0x7FF900001000ULL;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(entryStop));
    CHECK(f.Request("configurationDone")["success"].AsBool());
    CHECK(client.WaitForContinueCount(1));

    // A transient target-exe image shows up in the launcher -> adapter arms the entry BP there.
    const uint64_t phantomBase = 0x100200000ULL;
    const uint64_t phantomMain = phantomBase + 0x1500ULL;
    sym.SetEntryPoint(100, phantomMain, /*isTargetExe=*/true);
    wdbg::StoppedInfo phantomLoad{};
    phantomLoad.reason = wdbg::StopReason::TargetDllLoaded;
    phantomLoad.pid = 100;
    phantomLoad.threadId = 1000;
    phantomLoad.address = phantomBase;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(phantomLoad));
    CHECK(client.WaitForSetBpCount(1));
    CHECK(client.setBpCalls[0].addr == phantomMain);
    CHECK(client.WaitForContinueCount(2));

    // ...then it is unmapped (the agent purges the BP with it).
    wdbg::ByteWriter unload;
    unload.WriteU32(100);
    unload.WriteU64(phantomBase);
    unload.WriteU32(0x20000);
    client.EmitAgentEvent(wdbg::MsgType::EvtModuleUnload, unload);

    // The real child (pid 200) loads: it MUST get its own entry BP.
    const uint64_t childMain = 0x140001500ULL;
    sym.SetEntryPoint(200, childMain, /*isTargetExe=*/true);
    wdbg::StoppedInfo childLoad{};
    childLoad.reason = wdbg::StopReason::TargetDllLoaded;
    childLoad.pid = 200;
    childLoad.threadId = 2000;
    childLoad.address = 0x140000000ULL;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(childLoad));
    CHECK(client.WaitForSetBpCount(2));
    CHECK(client.setBpCalls[1].addr == childMain);
    CHECK(client.setBpCalls[1].pid == 200);
    CHECK(client.setBpCalls[1].isInternal == true);
}

// B30: an agent built from a different protocol version must be refused at Hello, before any
// Launch/Attach frame is sent, and an auto-started agent must be stopped again.
void TestAdapter_ProtocolVersionMismatchRefusedB30() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    client.helloProtoVer = wdbg::kProtocolVersion - 1;

    CHECK(f.Request("initialize")["success"].AsBool());
    wdbg::Json args = wdbg::Json::MakeObject();
    args["program"] = "C:\\app\\test_host.exe";
    args["autoStartAgent"] = true;
    auto rLaunch = f.Request("launch", args);
    CHECK(!rLaunch["success"].AsBool());
    const wdbg::Json* msg = rLaunch.Find("message");
    CHECK(msg && msg->AsString().find("protocol v" + std::to_string(wdbg::kProtocolVersion - 1)) != std::string::npos);
    CHECK(client.launchCalls.empty());
    CHECK(!client.IsConnected());
    CHECK(!client.localAgentStarted);

    // A matching agent on retry is accepted.
    client.helloProtoVer = wdbg::kProtocolVersion;
    CHECK(f.Request("launch", args)["success"].AsBool());
    CHECK(client.launchCalls.size() == 1);
}

// The agent's `agent_info` diag event (sent after Hello) becomes a Debug Output line naming the agent build and
// host; an x64 agent on an ARM64 host gets a hint to use the native ARM64EC agent.
void TestAdapter_AgentInfoConsoleLine() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    f.InitializeAndLaunch();
    auto emit = [&](const std::string& json) {
        wdbg::ByteWriter w;
        w.WriteU8(static_cast<uint8_t>(wdbg::DiagLevel::Info));
        w.WriteString("agent");
        w.WriteString("agent_info");
        w.WriteString(json);
        client.EmitAgentEvent(wdbg::MsgType::EvtDiagLog, w);
    };
    // n-th output event whose text names the agent
    auto agentLine = [&](size_t n) {
        size_t seen = 0;
        for (size_t k = 0; k < 32; ++k) {
            wdbg::Json e;
            if (!f.server.GetTransport().WaitForEvent("output", e, k, 1000)) break;
            const std::string text = e["body"]["output"].AsString();
            if (text.find("connected to ValkAgent") == std::string::npos) continue;
            CHECK(e["body"]["category"].AsString() == "console");
            if (seen++ == n) return text;
        }
        return std::string();
    };

    emit(R"({"build":"x64","host":"wine","wineVersion":"9.0","hostSystem":"Linux","nativeMachine":"arm64","pid":42,"protocol":4})");
    std::string line = agentLine(0);
    CHECK(line.find("protocol v4") != std::string::npos);
    CHECK(line.find("x64 build (emulated) on Wine 9.0 (Linux, ARM64 host), pid 42") != std::string::npos);
    CHECK(line.find("Native\\ARM64EC\\ValkAgent.exe") != std::string::npos);

    emit(R"({"build":"arm64ec","host":"wine","wineVersion":"9.0","hostSystem":"Linux","nativeMachine":"arm64","pid":43,"protocol":4})");
    line = agentLine(1);
    CHECK(line.find("ARM64EC build (native) on Wine 9.0 (Linux, ARM64 host), pid 43") != std::string::npos);
    CHECK(line.find("faster") == std::string::npos);

    emit(R"({"build":"x64","host":"windows","nativeMachine":"x64","pid":44,"protocol":4})");
    line = agentLine(2);
    CHECK(line.find("x64 build on Windows (x64), pid 44") != std::string::npos);
    CHECK(line.find("faster") == std::string::npos);

    // B35: debugger-only exception report -> console line
    const std::string dbgOnly = wdbg::dap_detail::FormatDebuggerOnlyExceptionLine(*[] {
        static wdbg::Json j;
        wdbg::Json::Parse(R"({"pid":7,"tid":8,"code":"0xc0000008","addr":"0x4ffff2d400","count":20,"last":true})", j);
        return &j;
    }());
    CHECK(dbgOnly.find("0xc0000008 STATUS_INVALID_HANDLE") != std::string::npos);
    CHECK(dbgOnly.find("(pid 7, tid 8)") != std::string::npos);
    CHECK(dbgOnly.find("not reported") != std::string::npos);
}

// B36: exit codes >= 0x80000000 (NTSTATUS/HRESULT) go out as signed Int32; VS's DebugAdapterHost rejects
// 3221225781 (0xC0000135, STATUS_DLL_NOT_FOUND) with "Could not convert to integer".
void TestAdapter_ExitCodeSentAsSignedInt32B36() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    f.InitializeAndLaunch();
    wdbg::ByteWriter w;
    w.WriteU32(0xC0000135u);
    client.EmitAgentEvent(wdbg::MsgType::EvtProcessExit, w);
    wdbg::Json ev;
    CHECK(f.server.GetTransport().WaitForEvent("exited", ev));
    CHECK(ev["body"]["exitCode"].AsInt() == -1073741515);
    CHECK(f.server.GetTransport().WaitForEvent("terminated", ev));
}

void TestAdapter_StackScopesRegistersMemCacheAndDetach() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    // Seed target memory page (4KB) for PID 100 and PID 200 to verify 4KB page cache + expandable PID routing (B18)
    std::vector<uint8_t> page200(4096, 0x5A);
    page200[0x10] = 0x42;
    client.SetMemory(200, 0x200000ULL, page200);

    wdbg::X64Regs regs{};
    regs.rip = 0x7FF800001234ULL;
    regs.rsp = 0x5000001000ULL;
    regs.rbp = 0x5000001080ULL;
    regs.rax = 0x1122334455667788ULL;
    regs.eflags = 0x246u;

    wdbg::SourceLocation loc{};
    loc.valid = true;
    loc.moduleName = "fake_d3d12.dll";
    loc.functionName = "DrawInstanced";
    loc.sourceFile = "C:\\src\\fake_d3d12.cpp";
    loc.line = 120;
    loc.address = regs.rip;
    loc.funcStartVA = 0x7FF800001200ULL;
    loc.funcLength = 0x80;
    sym.SetAddressLocation(100, regs.rip, loc);

    wdbg::UnwoundFrame fr{};
    fr.pid = 100;
    fr.rip = regs.rip;
    fr.rsp = regs.rsp;
    fr.rbp = regs.rbp;
    fr.regs = regs;
    fr.loc = loc;
    sym.SetUnwindStack(100, regs.rip, {fr});
    sym.SetFrameLocals(regs.rip, {wdbg::VariableView{"vertexCount", "uint32_t", "36", 1005, 0x200010ULL}});
    sym.SetExpandable(1005, /*pid=*/200, {wdbg::VariableView{"inner", "int", "99", 0, 0}});
    sym.probeMemOnExpandAddr = 0x200010ULL;
    sym.probeMemOnExpandSize = 4;

    wdbg::StoppedInfo stop{};
    stop.reason = wdbg::StopReason::Breakpoint;
    stop.pid = 100;
    stop.threadId = 1000;
    stop.address = regs.rip;
    stop.hasRegs = 1;
    stop.regs = regs;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(stop));

    wdbg::Json stopEvt;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", stopEvt));

    // stackTrace
    wdbg::Json stArgs = wdbg::Json::MakeObject();
    stArgs["threadId"] = 1000;
    auto rSt = f.Request("stackTrace", stArgs);
    CHECK(rSt["success"].AsBool());
    CHECK(rSt["body"]["stackFrames"].AsArray()[0].Find("name")->AsString() == "DrawInstanced");
    int64_t frameId = rSt["body"]["stackFrames"].AsArray()[0].Find("id")->AsInt();

    // scopes (verifies Arch::ScopeName() = "Registers (x64)")
    wdbg::Json scArgs = wdbg::Json::MakeObject();
    scArgs["frameId"] = frameId;
    auto rSc = f.Request("scopes", scArgs);
    CHECK(rSc["body"]["scopes"].AsArray()[0].Find("name")->AsString() == "Locals");
    CHECK(rSc["body"]["scopes"].AsArray()[1].Find("name")->AsString() == "Registers (x64)");
    int64_t localsRef = rSc["body"]["scopes"].AsArray()[0].Find("variablesReference")->AsInt();
    int64_t regsRef = rSc["body"]["scopes"].AsArray()[1].Find("variablesReference")->AsInt();

    // variables: locals
    wdbg::Json lvArgs = wdbg::Json::MakeObject();
    lvArgs["variablesReference"] = localsRef;
    auto rLv = f.Request("variables", lvArgs);
    CHECK(rLv["body"]["variables"].AsArray()[0].Find("name")->AsString() == "vertexCount");

    // variables: registers (via Arch::ForEachDisplayRegister)
    wdbg::Json rvArgs = wdbg::Json::MakeObject();
    rvArgs["variablesReference"] = regsRef;
    auto rRv = f.Request("variables", rvArgs);
    bool sawRax = false, sawEflags = false;
    for (const auto& v : rRv["body"]["variables"].AsArray()) {
        if (v.Find("name")->AsString() == "RAX" && v.Find("value")->AsString() == "0x1122334455667788") sawRax = true;
        if (v.Find("name")->AsString() == "EFLAGS" && v.Find("value")->AsString() == "0x00000246") sawEflags = true;
    }
    CHECK(sawRax && sawEflags);

    // variables: expandable handle routes to PID 200 and caches 4KB page across repeated reads!
    wdbg::Json exArgs = wdbg::Json::MakeObject();
    exArgs["variablesReference"] = 1005;
    auto rEx1 = f.Request("variables", exArgs);
    CHECK(rEx1["body"]["variables"].AsArray()[0].Find("name")->AsString() == "inner");
    CHECK(!sym.lastExpandedReadData.empty() && sym.lastExpandedReadData[0] == 0x42);
    int readsAfterFirst = client.readMemCalls;
    CHECK(readsAfterFirst == 1);

    auto rEx2 = f.Request("variables", exArgs);
    CHECK(client.readMemCalls == readsAfterFirst); // served from 4KB page cache!

    // Clean disconnect(terminateDebuggee=false) calls Detach(), NOT Terminate()!
    wdbg::Json discArgs = wdbg::Json::MakeObject();
    discArgs["terminateDebuggee"] = false;
    auto rDisc = f.Request("disconnect", discArgs);
    CHECK(rDisc["success"].AsBool());
    CHECK(client.detachCalls == 1);
    CHECK(client.terminateCalls == 0);
}

void TestAdapter_RecursiveMultiThreadStepOutB7B19AndDeadlockPause() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    const uint64_t calleeRip = 0x7FF800003000ULL;
    const uint64_t callerRet = 0x7FF800002050ULL;
    const uint64_t startRsp = 0x5000002000ULL;

    wdbg::X64Regs rTop{};
    rTop.rip = calleeRip;
    rTop.rsp = startRsp;

    wdbg::SourceLocation calleeLoc{};
    calleeLoc.valid = true;
    calleeLoc.functionName = "Recurse";
    calleeLoc.sourceFile = "C:\\src\\fake_d3d12.cpp";
    calleeLoc.line = 50;
    sym.SetAddressLocation(100, calleeRip, calleeLoc);

    wdbg::SourceLocation callerLoc{};
    callerLoc.valid = true;
    callerLoc.functionName = "Caller";
    callerLoc.sourceFile = "C:\\src\\fake_d3d12.cpp";
    callerLoc.line = 70;
    sym.SetAddressLocation(100, callerRet, callerLoc);

    wdbg::UnwoundFrame f0{};
    f0.pid = 100; f0.rip = calleeRip; f0.rsp = startRsp; f0.regs = rTop; f0.loc = calleeLoc;
    wdbg::UnwoundFrame f1{};
    f1.pid = 100; f1.rip = callerRet; f1.rsp = startRsp + 0x40; f1.loc = callerLoc;
    sym.SetUnwindStack(100, calleeRip, {f0, f1});

    // Stop at calleeRip on thread 1000
    wdbg::StoppedInfo bpStop{};
    bpStop.reason = wdbg::StopReason::Breakpoint;
    bpStop.pid = 100; bpStop.threadId = 1000; bpStop.address = calleeRip;
    bpStop.hasRegs = 1; bpStop.regs = rTop;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(bpStop));
    wdbg::Json e0;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", e0, 0));

    // Issue stepOut (Shift+F11)
    wdbg::Json soArgs = wdbg::Json::MakeObject();
    soArgs["threadId"] = 1000;
    CHECK(f.Request("stepOut", soArgs)["success"].AsBool());
    CHECK(client.WaitForSetBpCount(1));
    CHECK(client.setBpCalls[0].addr == callerRet && client.setBpCalls[0].isInternal);

    // Hit 1: WRONG thread (2000) hits callerRet -> must auto-continue & keep temp BP armed!
    wdbg::StoppedInfo wrongTid{};
    wrongTid.reason = wdbg::StopReason::InternalBreakpoint;
    wrongTid.pid = 100; wrongTid.threadId = 2000; wrongTid.address = callerRet;
    wrongTid.hasRegs = 1; wrongTid.regs.rip = callerRet; wrongTid.regs.rsp = startRsp + 0x40;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(wrongTid));
    CHECK(client.WaitForContinueCount(2)); // initial stepOut continue + wrongTid continue

    // Hit 2: Same thread (1000) returns from inner recursion (rsp == startRsp <= startRsp) -> must auto-continue!
    wdbg::StoppedInfo innerRet{};
    innerRet.reason = wdbg::StopReason::InternalBreakpoint;
    innerRet.pid = 100; innerRet.threadId = 1000; innerRet.address = callerRet;
    innerRet.hasRegs = 1; innerRet.regs.rip = callerRet; innerRet.regs.rsp = startRsp;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(innerRet));
    CHECK(client.WaitForContinueCount(3));
    CHECK(f.server.GetTransport().CountEvents("stopped") == 1);

    // Hit 3: Same thread (1000) returns to outer caller (rsp > startRsp) -> removes internal BP & emits stopped!
    wdbg::StoppedInfo outerRet{};
    outerRet.reason = wdbg::StopReason::InternalBreakpoint;
    outerRet.pid = 100; outerRet.threadId = 1000; outerRet.address = callerRet;
    outerRet.hasRegs = 1; outerRet.regs.rip = callerRet; outerRet.regs.rsp = startRsp + 0x40;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(outerRet));

    wdbg::Json stepDoneEvt;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", stepDoneEvt, 1));
    CHECK(stepDoneEvt["body"]["reason"].AsString() == "step");
    CHECK(stepDoneEvt["body"]["threadId"].AsInt() == 1000);

    // Deadlock-aware Pause test: break thread 9999 is in ntdll, worker thread 1000 unwinds through target DLL!
    client.SetThreads({wdbg::ThreadInfo{100, 9999, 0}, wdbg::ThreadInfo{100, 1000, 0}});
    wdbg::X64Regs waitRegs{};
    waitRegs.rip = 0x7FF999990000ULL; // inside ntdll!NtWaitForSingleObject (no source loc)
    waitRegs.rsp = 0x5000003000ULL;
    client.SetRegs(1000, waitRegs);
    wdbg::UnwoundFrame ntFr{}; ntFr.pid = 100; ntFr.rip = waitRegs.rip; ntFr.rsp = waitRegs.rsp;
    wdbg::UnwoundFrame dllFr{}; dllFr.pid = 100; dllFr.rip = callerRet; dllFr.loc = callerLoc;
    sym.SetUnwindStack(100, waitRegs.rip, {ntFr, dllFr});

    wdbg::StoppedInfo pauseStop{};
    pauseStop.reason = wdbg::StopReason::Pause;
    pauseStop.pid = 100; pauseStop.threadId = 9999; pauseStop.address = 0x7FF999991111ULL;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(pauseStop));

    wdbg::Json pauseEvt;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", pauseEvt, 2));
    CHECK(pauseEvt["body"]["reason"].AsString() == "pause");
    CHECK(pauseEvt["body"]["threadId"].AsInt() == 1000); // focused deadlocked worker, NOT synthetic break thread 9999!
}

// B49: on the phone, Break All once never stopped: the adapter waited forever on an agent call while choosing the
// focus thread, so VS never got `stopped`. A GetRegs that doesn't answer must be cut off and `stopped` still sent.
void TestAdapter_PauseFocusAgentTimeoutB49() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    client.SetThreads({wdbg::ThreadInfo{100, 9999, 0}, wdbg::ThreadInfo{100, 2000, 0}, wdbg::ThreadInfo{100, 1000, 0}});
    wdbg::X64Regs r{};
    r.rip = 0x7FF999990000ULL;
    r.rsp = 0x5000003000ULL;
    client.SetRegs(2000, r);
    client.SetRegs(1000, r);
    client.SetGetRegsDelay(2000, 10000);  // the agent never answers for thread 2000

    wdbg::StoppedInfo pauseStop{};
    pauseStop.reason = wdbg::StopReason::Pause;
    pauseStop.pid = 100;
    pauseStop.threadId = 9999;
    pauseStop.address = 0x7FF999991111ULL;
    const auto t0 = std::chrono::steady_clock::now();
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(pauseStop));

    wdbg::Json evt;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", evt, 0, 6000));
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(ms < 3000);
    CHECK(evt["body"]["reason"].AsString() == "pause");
    CHECK(evt["body"]["threadId"].AsInt() == 9999);

    bool sawLine = false;
    for (size_t i = 0; i < 30 && !sawLine; ++i) {
        wdbg::Json o;
        if (!f.server.GetTransport().WaitForEvent("output", o, i, 200)) break;
        sawLine = o["body"]["output"].AsString().find("Break All: the agent didn't answer for thread 2000") !=
                  std::string::npos;
    }
    CHECK(sawLine);
}

void TestAdapter_SymbolLessNextStopsAfterOneStepB27() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    // Stop inside symbol-less system DLL (KERNELBASE.dll, no SourceLocation)
    wdbg::X64Regs r{};
    r.rip = 0x7FFCEFC656CAULL;
    r.rsp = 0x5000004000ULL;
    wdbg::StoppedInfo s0{};
    s0.reason = wdbg::StopReason::Pause;
    s0.pid = 100; s0.threadId = 7988; s0.address = r.rip;
    s0.hasRegs = 1; s0.regs = r;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s0));
    wdbg::Json e0;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", e0, 0));

    wdbg::Json nextArgs = wdbg::Json::MakeObject();
    nextArgs["threadId"] = 7988;
    CHECK(f.Request("next", nextArgs)["success"].AsBool());
    CHECK(client.WaitForSingleStepCount(1)); // response precedes SingleStep() on the server thread
    CHECK(client.singleStepCalls.size() == 1);

    // Agent completes 1 instruction step still inside symbol-less code -> adapter MUST stop immediately (NOT spin 256x)!
    wdbg::StoppedInfo s1{};
    s1.reason = wdbg::StopReason::SingleStep;
    s1.pid = 100; s1.threadId = 7988; s1.address = r.rip + 3;
    s1.hasRegs = 1; s1.regs = r; s1.regs.rip = r.rip + 3;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s1));

    wdbg::Json e1;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", e1, 1));
    CHECK(e1["body"]["reason"].AsString() == "step");
    CHECK(client.singleStepCalls.size() == 1); // exactly 1 step, zero spinning!
}

// B33: `--step-timeout` bounds how long F10 keeps re-issuing StepRange while the thread is still on the
// start line; when it runs out the adapter stops mid-line with a console explanation instead of spinning.
void TestAdapter_LineStepTimeoutStopsMidLineB33() {
    wdbg::DapServerOptions opts{};
    opts.stepTimeoutSec = 1;
    AdapterFixture f(opts);
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    const uint32_t pid = 100, tid = 4242;
    const uint64_t lineStart = 0x180001000ULL, lineEnd = lineStart + 0x40;
    wdbg::SourceLocation loc{};
    loc.valid = true;
    loc.sourceFile = "C:\\src\\spin.cpp";
    loc.functionName = "Spin";
    loc.line = 12;
    loc.funcStartVA = lineStart - 0x20;
    loc.funcLength = 0x100;
    for (uint64_t va = lineStart; va < lineEnd; va += 4) {
        loc.address = va;
        sym.SetAddressLocation(pid, va, loc);
        sym.SetLineRange(pid, va, {lineStart, lineEnd, loc.sourceFile, loc.line});
    }

    wdbg::X64Regs r{};
    r.rip = lineStart;
    r.rsp = 0x5000008000ULL;
    wdbg::StoppedInfo bp{};
    bp.reason = wdbg::StopReason::Breakpoint;
    bp.pid = pid; bp.threadId = tid; bp.address = r.rip; bp.hasRegs = 1; bp.regs = r;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(bp));
    wdbg::Json e0;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", e0, 0));

    wdbg::Json nextArgs = wdbg::Json::MakeObject();
    nextArgs["threadId"] = tid;
    CHECK(f.Request("next", nextArgs)["success"].AsBool());
    auto t0 = std::chrono::steady_clock::now();

    // The agent keeps returning (per-request budget used up) while the thread is still on line 12.
    wdbg::Json stopEvt;
    bool stopped = false;
    for (size_t n = 1; n < 200 && !stopped; ++n) {
        CHECK(client.WaitForStepRangeCount(n));
        wdbg::StoppedInfo s{};
        s.reason = wdbg::StopReason::SingleStep;
        s.pid = pid; s.threadId = tid; s.address = lineStart + 4 * (n % 8);
        s.hasRegs = 1; s.regs = r; s.regs.rip = s.address;
        client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s));
        stopped = f.server.GetTransport().WaitForEvent("stopped", stopEvt, 1, 50);
    }
    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    CHECK(stopped);
    CHECK(stopEvt["body"]["reason"].AsString() == "step");
    CHECK(secs >= 0.95 && secs < 5.0);  // ran ~ the 1 s budget, not the 10 s default and not 256 re-issues

    bool explained = false;
    for (size_t k = 0; k < 64 && !explained; ++k) {
        wdbg::Json out;
        if (!f.server.GetTransport().WaitForEvent("output", out, k, 10)) break;
        explained = out["body"]["output"].AsString().find("still executing") != std::string::npos;
    }
    CHECK(explained);
}

// B38: MSVC's hidden-line markers (0xF00F00 / 0xFEEFEE, compiler-generated code such as the ARM64EC
// `bl __security_push_cookie` right after a prolog) are not a line change: F10/F11 keep stepping through
// them and stop at the next real line instead of showing `file.cpp:15732480`.
void TestAdapter_StepSkipsHiddenLinesB38() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    const uint32_t pid = 100, tid = 5151;
    const uint64_t func = 0x180002000ULL;
    struct Rec { uint64_t start, end; uint32_t line; };
    const Rec recs[] = {{func, func + 0x10, 1522},
                        {func + 0x10, func + 0x18, 0xF00F00u},
                        {func + 0x18, func + 0x20, 0xFEEFEEu},
                        {func + 0x20, func + 0x30, 1523}};
    for (const auto& rc : recs) {
        wdbg::SourceLocation loc{};
        loc.valid = true;
        loc.sourceFile = "C:\\src\\ShimLog.cpp";
        loc.functionName = "Thunk<0>";
        loc.line = rc.line;
        loc.funcStartVA = func;
        loc.funcLength = 0x100;
        for (uint64_t va = rc.start; va < rc.end; va += 4) {
            loc.address = va;
            sym.SetAddressLocation(pid, va, loc);
            sym.SetLineRange(pid, va, {rc.start, rc.end, loc.sourceFile, loc.line});
        }
    }

    wdbg::X64Regs r{};
    r.rip = func;
    r.rsp = 0x5000008000ULL;
    wdbg::StoppedInfo bp{};
    bp.reason = wdbg::StopReason::Breakpoint;
    bp.pid = pid; bp.threadId = tid; bp.address = r.rip; bp.hasRegs = 1; bp.regs = r;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(bp));
    wdbg::Json e0;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", e0, 0));

    wdbg::Json nextArgs = wdbg::Json::MakeObject();
    nextArgs["threadId"] = tid;
    CHECK(f.Request("next", nextArgs)["success"].AsBool());

    // The agent finishes each range at the next record; the adapter must re-issue at both hidden records.
    const uint64_t landings[] = {func + 0x10, func + 0x18, func + 0x20};
    for (size_t n = 0; n < 3; ++n) {
        CHECK(client.WaitForStepRangeCount(n + 1));
        CHECK(client.stepRangeCalls[n].rangeStart == recs[n].start);
        wdbg::Json early;
        CHECK(!f.server.GetTransport().WaitForEvent("stopped", early, 1, 1));
        wdbg::StoppedInfo s{};
        s.reason = wdbg::StopReason::SingleStep;
        s.pid = pid; s.threadId = tid; s.address = landings[n];
        s.hasRegs = 1; s.regs = r; s.regs.rip = s.address;
        client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s));
    }
    wdbg::Json e1;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", e1, 1));
    CHECK(e1["body"]["reason"].AsString() == "step");
    CHECK(client.stepRangeCalls.size() == 3);  // stopped at line 1523, not on either hidden record
    CHECK(wdbg::dap_detail::IsHiddenLine(15732480u) && wdbg::dap_detail::IsHiddenLine(0xFEEFEEu) &&
          !wdbg::dap_detail::IsHiddenLine(1523u));
}

// ValkAgent window core (agent/agent_status_model.hpp): args, host line, and the event-fed status model.
void TestAgentGui_ArgsHostLineAndStatusModel() {
    {
        const char* a1[] = {"ValkAgent.exe"};
        auto a = wdbg::ParseAgentArgs(1, a1);
        CHECK(!a.console && !a.help && !a.portGiven && !a.badPort && a.port == 47110);
        const char* a2[] = {"ValkAgent.exe", "--console", "--quiet", "--port", "47263", "--future-flag"};
        a = wdbg::ParseAgentArgs(6, a2);
        CHECK(a.console && a.quiet && a.portGiven && a.port == 47263 && !a.badPort);
        const char* a3[] = {"ValkAgent.exe", "--port", "70000"};
        a = wdbg::ParseAgentArgs(3, a3);
        CHECK(a.badPort && !a.portGiven && a.port == 47110);
        const char* a4[] = {"ValkAgent.exe", "--port"};
        CHECK(wdbg::ParseAgentArgs(2, a4).badPort);
        const char* a5[] = {"ValkAgent.exe", "/?"};
        CHECK(wdbg::ParseAgentArgs(2, a5).help);
    }
    {
        wdbg::AgentHostInfo h;
        h.build = "arm64ec"; h.wine = true; h.wineVersion = "9.0"; h.hostSystem = "Linux"; h.nativeMachine = "arm64";
        CHECK(wdbg::AgentHostDisplayLine(h) == "ARM64EC build (native) on Wine 9.0 (Linux, ARM64 host)");
        h.build = "x64";
        CHECK(wdbg::AgentHostDisplayLine(h) == "x64 build (emulated) on Wine 9.0 (Linux, ARM64 host)");
        wdbg::AgentHostInfo w;
        w.build = "x64"; w.nativeMachine = "x64";
        CHECK(wdbg::AgentHostDisplayLine(w) == "x64 build on Windows (x64)");
    }

    wdbg::AgentStatusModel model(5, [] { return std::string("t"); });
    std::atomic<int> changes{0};
    model.SetOnChange([&] { ++changes; });
    using K = wdbg::ServerNote::Kind;
    model.OnServerNote(wdbg::ServerNote{K::Listening, 47110});
    wdbg::ServerNote c{K::ClientConnected, 47110};
    c.peer = "127.0.0.1:50000";
    model.OnServerNote(c);
    auto s = model.Snapshot();
    CHECK(s.listening && s.port == 47110 && s.clientConnected && s.clientPeer == "127.0.0.1:50000" && s.connectedSince == "t");

    auto load = [&](uint32_t pid, uint64_t base, const char* name, bool target) {
        wdbg::ModuleInfo m{};
        m.pid = pid; m.baseAddress = base; m.imageSize = 0x1000; m.dllName = name; m.isTarget = target ? 1 : 0;
        wdbg::ByteWriter w;
        w.WriteModuleInfo(m);
        model.OnEvent(wdbg::MsgType::EvtModuleLoad, w.Data());
    };
    auto unload = [&](uint32_t pid, uint64_t base) {
        wdbg::ByteWriter w;
        w.WriteU32(pid); w.WriteU64(base); w.WriteU32(0x1000);
        model.OnEvent(wdbg::MsgType::EvtModuleUnload, w.Data());
    };
    load(100, 0x140000000ULL, "SimpleTri12.exe", false);
    load(100, 0x180000000ULL, "d3d12.dll", true);
    load(100, 0x7ff000000000ULL, "kernel32.dll", false);  // not a target: not listed
    s = model.Snapshot();
    CHECK(s.processes.size() == 1 && s.processes[0].image == "SimpleTri12.exe" && !s.processes[0].exeIsTarget);
    CHECK(s.processes[0].TargetDllList() == "d3d12.dll" && s.processes[0].state == "Running");

    wdbg::StoppedInfo st{};
    st.reason = wdbg::StopReason::Breakpoint; st.pid = 100; st.threadId = 7; st.address = 0x180001234ULL;
    model.OnEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(st).Data());
    CHECK(model.Snapshot().processes[0].state == "Breakpoint");
    wdbg::ServerNote step{K::Request, 47110};
    step.request = wdbg::MsgType::StepRange;
    model.OnServerNote(step);
    CHECK(model.Snapshot().processes[0].state == "Running");
    st.reason = wdbg::StopReason::TargetDllLoaded;  // micro-pause: not a user-visible state
    model.OnEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(st).Data());
    CHECK(model.Snapshot().processes[0].state == "Running");

    unload(100, 0x180000000ULL);
    CHECK(model.Snapshot().processes[0].targetDlls.empty());
    unload(100, 0x140000000ULL);  // EXE base unload = the process went away (CleanupProcess)
    CHECK(model.Snapshot().processes.empty());

    // Log ring holds 5 lines; LogSince reports truncation when the reader fell behind.
    std::vector<std::string> lines;
    bool truncated = false;
    const uint64_t next = model.LogSince(0, lines, truncated);
    CHECK(truncated && lines.size() == 5 && next >= 5);
    CHECK(lines.back() == "t  Process 100 (SimpleTri12.exe) ended");
    bool sawBp = false;
    for (const auto& l : lines) sawBp |= l.find("Breakpoint at 0x180001234 (tid 7)") != std::string::npos;
    CHECK(sawBp);
    lines.clear();
    model.Log("one more");
    CHECK(model.LogSince(next, lines, truncated) == next + 1 && !truncated && lines.size() == 1 && lines[0] == "t  one more");

    wdbg::ByteWriter ex;
    ex.WriteU32(0xC0000135u);
    model.OnEvent(wdbg::MsgType::EvtProcessExit, ex.Data());
    lines.clear();
    model.LogSince(next + 1, lines, truncated);
    CHECK(lines.size() == 1 && lines[0].find("exit code 3221225781 / 0xC0000135") != std::string::npos);
    model.OnServerNote(wdbg::ServerNote{K::ClientDisconnected, 47110});
    CHECK(!model.Snapshot().clientConnected && changes.load() > 8);
}

// B40: If ArmSingleStep fails (e.g. undecodable native branch with lr == 0), StepRange/SingleStep must NOT
// resume the target with frozen siblings and 0 breakpoints — they must restore BP, thaw siblings, and return false.
// On the adapter side, a failed StepRange RPC must clear step mode and emit `stopped` so VS never hangs.
void TestAgentAndAdapter_Arm64SoftStepArmFailureDoesNotHangB40() {
    {
        AgentFixture f;
        f.BootToEntry();
        auto& b = f.session.GetBackend();
        const auto H = AgentFixture::kProcH;
        const uint64_t ecBase = 0x7FF900000000ULL;
        wdbg::ModuleInfo ec{};
        ec.pid = AgentFixture::kPid;
        ec.baseAddress = ecBase;
        ec.imageSize = 0x10000;
        ec.dllName = "hybrid_ec.dll";
        ec.codeRanges = {{0x1000, 0x2000, wdbg::CodeKind::Arm64EC}};
        b.RegisterModule(H, ec);

        const uint64_t A = ecBase + 0x1100;
        // `br x13` (0xD61F01A0): x13 is not representable in ARM64EC_NT_CONTEXT; with lr = 0, 0 successors exist!
        const uint32_t brX13 = 0xD61F01A0u;
        b.WriteRawMemory(H, A, {uint8_t(brX13), uint8_t(brX13 >> 8), uint8_t(brX13 >> 16), uint8_t(brX13 >> 24)});

        const uint32_t sibTid = 1001, sibH = 102;
        b.SetRegs(sibH, wdbg::X64Regs{});

        CHECK(f.session.Continue(AgentFixture::kTid));
        {
            AgentFixture::DebugEvent th{};
            th.kind = wdbg::OsDebugEventKind::ThreadCreated;
            th.pid = AgentFixture::kPid; th.tid = sibTid; th.threadHandle = sibH;
            b.PushEvent(th);
        }
        {
            AgentFixture::DebugEvent ld{};
            ld.kind = wdbg::OsDebugEventKind::DllLoaded;
            ld.pid = AgentFixture::kPid; ld.tid = AgentFixture::kTid; ld.imageBase = ecBase;
            b.PushEvent(ld);
        }
        CapturedEvent modEv{};
        CHECK(f.collector.WaitFor(wdbg::MsgType::EvtModuleLoad, 1, modEv));

        uint32_t bpId = 0;
        CHECK(f.session.SetBreakpoint(AgentFixture::kPid, A, false, bpId));

        auto r = b.PeekRegs(AgentFixture::kThreadH);
        r.rip = A;
        r.x87Low[0] = 0; // lr == 0
        b.SetRegs(AgentFixture::kThreadH, r);
        {
            AgentFixture::DebugEvent ev{};
            ev.kind = wdbg::OsDebugEventKind::Exception;
            ev.pid = AgentFixture::kPid; ev.tid = AgentFixture::kTid;
            ev.exceptionCode = wdbg::kExcCodeBreakpoint; ev.exceptionAddress = A;
            b.PushEvent(ev);
        }
        CapturedEvent st{};
        CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 1, st));

        const size_t contBefore = b.GetContinueHistory().size();
        CHECK(!f.session.StepRange(AgentFixture::kTid, A, A + 16, A, A + 64, true, /*freezeOthers=*/true));
        // Sibling MUST be thawed (not left suspended!), BP at A MUST remain patched, and target stays paused!
        CHECK(b.GetSuspendCount(sibH) == 0);
        CHECK(b.PeekRawByte(H, A) == 0x00 && b.PeekRawByte(H, A + 3) == 0xD4);
        CHECK(b.GetContinueHistory().size() == contBefore);
    }

    // Adapter half: failed StepRange RPC emits `stopped` so VS never hangs waiting for a step completion.
    {
        AdapterFixture f;
        auto& client = f.server.GetClient();
        auto& sym = f.server.GetSymbols();
        f.InitializeAndLaunch();
        CHECK(f.Request("configurationDone")["success"].AsBool());

        const uint64_t rip = 0x7FF900001100ULL;
        wdbg::SourceLocation loc{};
        loc.valid = true; loc.sourceFile = "C:\\src\\ec.cpp"; loc.functionName = "Fn";
        loc.line = 10; loc.address = rip; loc.funcStartVA = rip; loc.funcLength = 0x40;
        sym.SetAddressLocation(100, rip, loc);
        sym.SetLineRange(100, rip, {rip, rip + 16, loc.sourceFile, 10});

        wdbg::StoppedInfo s0{};
        s0.reason = wdbg::StopReason::Breakpoint; s0.pid = 100; s0.threadId = 1000; s0.address = rip;
        s0.hasRegs = 1; s0.regs.rip = rip; s0.regs.rsp = 0x5000001000ULL;
        client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s0));
        wdbg::Json e0;
        CHECK(f.server.GetTransport().WaitForEvent("stopped", e0, 0));

        client.failStepRange = true;
        wdbg::Json nextArgs = wdbg::Json::MakeObject();
        nextArgs["threadId"] = 1000;
        CHECK(f.Request("next", nextArgs)["success"].AsBool());
        wdbg::Json e1;
        CHECK(f.server.GetTransport().WaitForEvent("stopped", e1, 1));
        CHECK(e1["body"]["reason"].AsString() == "step");
    }
}

// B41: A sibling hitting a transient ARM64EC soft-step BRK must be suspended (not livelocked in a 100% CPU loop),
// and cleanly resumed once the stepping thread reaches its successor and CancelSoftStep removes the BRK.
void TestAgent_Arm64SoftStepSiblingSuspendedNotLivelockedB41() {
    AgentFixture f;
    f.BootToEntry();
    auto& b = f.session.GetBackend();
    const auto H = AgentFixture::kProcH;
    const uint64_t ecBase = 0x7FF900000000ULL;
    wdbg::ModuleInfo ec{};
    ec.pid = AgentFixture::kPid;
    ec.baseAddress = ecBase;
    ec.imageSize = 0x10000;
    ec.dllName = "hybrid_ec.dll";
    ec.codeRanges = {{0x1000, 0x2000, wdbg::CodeKind::Arm64EC}};
    b.RegisterModule(H, ec);

    const uint64_t A = ecBase + 0x1200;
    auto put = [&](uint64_t at, uint32_t insn) {
        b.WriteRawMemory(H, at, {uint8_t(insn), uint8_t(insn >> 8), uint8_t(insn >> 16), uint8_t(insn >> 24)});
    };
    put(A, 0xD503201Fu);     // nop
    put(A + 4, 0xD503201Fu); // nop

    const uint32_t sibTid = 1001, sibH = 102;
    wdbg::X64Regs sibRegs{};
    sibRegs.rip = A + 4;
    b.SetRegs(sibH, sibRegs);

    CHECK(f.session.Continue(AgentFixture::kTid));
    {
        AgentFixture::DebugEvent th{};
        th.kind = wdbg::OsDebugEventKind::ThreadCreated;
        th.pid = AgentFixture::kPid; th.tid = sibTid; th.threadHandle = sibH;
        b.PushEvent(th);
    }
    {
        AgentFixture::DebugEvent ld{};
        ld.kind = wdbg::OsDebugEventKind::DllLoaded;
        ld.pid = AgentFixture::kPid; ld.tid = AgentFixture::kTid; ld.imageBase = ecBase;
        b.PushEvent(ld);
    }
    CapturedEvent modEv{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtModuleLoad, 1, modEv));

    uint32_t bpId = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, A, false, bpId));
    auto r = b.PeekRegs(AgentFixture::kThreadH);
    r.rip = A;
    b.SetRegs(AgentFixture::kThreadH, r);
    {
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::Exception;
        ev.pid = AgentFixture::kPid; ev.tid = AgentFixture::kTid;
        ev.exceptionCode = wdbg::kExcCodeBreakpoint; ev.exceptionAddress = A;
        b.PushEvent(ev);
    }
    CapturedEvent st{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 1, st));

    // Remove user BP at A so SingleStep(freezeOthers=false) does NOT suspend siblings upfront.
    CHECK(f.session.RemoveBreakpoint(AgentFixture::kPid, A, false));
    size_t c0 = b.GetContinueHistory().size();
    CHECK(f.session.SingleStep(AgentFixture::kTid, /*freezeOthers=*/false));
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(b.GetSuspendCount(sibH) == 0);

    // Sibling hits the transient soft-step BRK at A+4 before kTid does -> sibling MUST be suspended!
    c0 = b.GetContinueHistory().size();
    {
        AgentFixture::DebugEvent sibEv{};
        sibEv.kind = wdbg::OsDebugEventKind::Exception;
        sibEv.pid = AgentFixture::kPid; sibEv.tid = sibTid;
        sibEv.exceptionCode = wdbg::kExcCodeBreakpoint; sibEv.exceptionAddress = A + 4;
        b.PushEvent(sibEv);
    }
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(b.PeekRegs(sibH).rip == A + 4);
    CHECK(b.GetSuspendCount(sibH) == 1);

    // Now kTid arrives at A+4 -> soft-step completes, BRK is unpatched, and sibling is resumed!
    r.rip = A + 4;
    b.SetRegs(AgentFixture::kThreadH, r);
    {
        AgentFixture::DebugEvent stepEv{};
        stepEv.kind = wdbg::OsDebugEventKind::Exception;
        stepEv.pid = AgentFixture::kPid; stepEv.tid = AgentFixture::kTid;
        stepEv.exceptionCode = wdbg::kExcCodeBreakpoint; stepEv.exceptionAddress = A + 4;
        b.PushEvent(stepEv);
    }
    CapturedEvent st2{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 2, st2));
    CHECK(ParseStopped(st2.payload).reason == wdbg::StopReason::SingleStep);
    CHECK(b.GetSuspendCount(sibH) == 0);
    CHECK(b.PeekRawByte(H, A + 4) == 0x1F);
}

// B42: Stepping in native ARM64EC code onto a pre-existing user BP must stop with StopReason::Breakpoint
// (and re-arm the previous BP if stepping off one), never swallow the user BP as an internal SingleStep.
void TestAgent_Arm64SoftStepPreservesCoLocatedUserBpB42() {
    AgentFixture f;
    f.BootToEntry();
    auto& b = f.session.GetBackend();
    const auto H = AgentFixture::kProcH;
    const uint64_t ecBase = 0x7FF900000000ULL;
    wdbg::ModuleInfo ec{};
    ec.pid = AgentFixture::kPid;
    ec.baseAddress = ecBase;
    ec.imageSize = 0x10000;
    ec.dllName = "hybrid_ec.dll";
    ec.codeRanges = {{0x1000, 0x2000, wdbg::CodeKind::Arm64EC}};
    b.RegisterModule(H, ec);

    const uint64_t A = ecBase + 0x1300;
    auto put = [&](uint64_t at, uint32_t insn) {
        b.WriteRawMemory(H, at, {uint8_t(insn), uint8_t(insn >> 8), uint8_t(insn >> 16), uint8_t(insn >> 24)});
    };
    put(A, 0xD503201Fu);     // nop
    put(A + 4, 0xD503201Fu); // nop (second user BP right inside the same line range!)
    put(A + 8, 0xD503201Fu); // nop

    auto isBrk = [&](uint64_t at) {
        return b.PeekRawByte(H, at) == 0x00 && b.PeekRawByte(H, at + 1) == 0x00 && b.PeekRawByte(H, at + 2) == 0x3E &&
               b.PeekRawByte(H, at + 3) == 0xD4;
    };

    CHECK(f.session.Continue(AgentFixture::kTid));
    {
        AgentFixture::DebugEvent ld{};
        ld.kind = wdbg::OsDebugEventKind::DllLoaded;
        ld.pid = AgentFixture::kPid; ld.tid = AgentFixture::kTid; ld.imageBase = ecBase;
        b.PushEvent(ld);
    }
    CapturedEvent modEv{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtModuleLoad, 1, modEv));

    uint32_t bp1 = 0, bp2 = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, A, false, bp1));
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, A + 4, false, bp2));

    auto r = b.PeekRegs(AgentFixture::kThreadH);
    r.rip = A;
    b.SetRegs(AgentFixture::kThreadH, r);
    {
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::Exception;
        ev.pid = AgentFixture::kPid; ev.tid = AgentFixture::kTid;
        ev.exceptionCode = wdbg::kExcCodeBreakpoint; ev.exceptionAddress = A;
        b.PushEvent(ev);
    }
    CapturedEvent st1{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 1, st1));
    CHECK(ParseStopped(st1.payload).reason == wdbg::StopReason::Breakpoint);

    // StepRange across [A, A+16) where A+4 has user BP2 -> MUST stop with StopReason::Breakpoint at A+4 & re-arm A!
    size_t c0 = b.GetContinueHistory().size();
    CHECK(f.session.StepRange(AgentFixture::kTid, A, A + 16, A, A + 64, true, true));
    CHECK(b.WaitForContinueCount(c0 + 1));

    r.rip = A + 4;
    b.SetRegs(AgentFixture::kThreadH, r);
    {
        AgentFixture::DebugEvent ev2{};
        ev2.kind = wdbg::OsDebugEventKind::Exception;
        ev2.pid = AgentFixture::kPid; ev2.tid = AgentFixture::kTid;
        ev2.exceptionCode = wdbg::kExcCodeBreakpoint; ev2.exceptionAddress = A + 4;
        b.PushEvent(ev2);
    }
    CapturedEvent st2{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 2, st2));
    auto parsed = ParseStopped(st2.payload);
    CHECK(parsed.reason == wdbg::StopReason::Breakpoint);
    CHECK(parsed.address == A + 4);
    CHECK(isBrk(A));     // BP1 re-armed!
    CHECK(isBrk(A + 4)); // BP2 still armed!
}

// B43: When a native ARM64EC soft-step enters dynamic/trampoline code outside every loaded module,
// stepping again from inside that trampoline must stay on software BRK stepping (never set x64 TF!).
void TestAgent_Arm64SoftStepOutsideModulesStaysNativeB43() {
    AgentFixture f;
    f.BootToEntry();
    auto& b = f.session.GetBackend();
    const auto H = AgentFixture::kProcH;
    const uint64_t ecBase = 0x7FF900000000ULL;
    wdbg::ModuleInfo ec{};
    ec.pid = AgentFixture::kPid;
    ec.baseAddress = ecBase;
    ec.imageSize = 0x10000;
    ec.dllName = "hybrid_ec.dll";
    ec.codeRanges = {{0x1000, 0x2000, wdbg::CodeKind::Arm64EC}};
    b.RegisterModule(H, ec);

    const uint64_t A = ecBase + 0x1400;
    const uint64_t jit = 0x00005500001000ULL; // outside every loaded module
    auto put = [&](uint64_t at, uint32_t insn) {
        b.WriteRawMemory(H, at, {uint8_t(insn), uint8_t(insn >> 8), uint8_t(insn >> 16), uint8_t(insn >> 24)});
    };
    put(A, 0xD63F0000u);       // blr x0
    put(jit, 0xD503201Fu);     // nop
    put(jit + 4, 0xD503201Fu); // nop

    auto isBrk = [&](uint64_t at) {
        return b.PeekRawByte(H, at) == 0x00 && b.PeekRawByte(H, at + 1) == 0x00 && b.PeekRawByte(H, at + 2) == 0x3E &&
               b.PeekRawByte(H, at + 3) == 0xD4;
    };

    CHECK(f.session.Continue(AgentFixture::kTid));
    {
        AgentFixture::DebugEvent ld{};
        ld.kind = wdbg::OsDebugEventKind::DllLoaded;
        ld.pid = AgentFixture::kPid; ld.tid = AgentFixture::kTid; ld.imageBase = ecBase;
        b.PushEvent(ld);
    }
    CapturedEvent modEv{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtModuleLoad, 1, modEv));

    uint32_t bpId = 0;
    CHECK(f.session.SetBreakpoint(AgentFixture::kPid, A, false, bpId));
    auto r = b.PeekRegs(AgentFixture::kThreadH);
    r.rip = A;
    r.rcx = jit; // ARM64EC x0 == rcx
    b.SetRegs(AgentFixture::kThreadH, r);
    {
        AgentFixture::DebugEvent ev{};
        ev.kind = wdbg::OsDebugEventKind::Exception;
        ev.pid = AgentFixture::kPid; ev.tid = AgentFixture::kTid;
        ev.exceptionCode = wdbg::kExcCodeBreakpoint; ev.exceptionAddress = A;
        b.PushEvent(ev);
    }
    CapturedEvent st1{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 1, st1));

    // Step 1: blr x0 into dynamic trampoline `jit`
    size_t c0 = b.GetContinueHistory().size();
    CHECK(f.session.SingleStep(AgentFixture::kTid, true));
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK(isBrk(jit));

    r.rip = jit;
    b.SetRegs(AgentFixture::kThreadH, r);
    {
        AgentFixture::DebugEvent ev2{};
        ev2.kind = wdbg::OsDebugEventKind::Exception;
        ev2.pid = AgentFixture::kPid; ev2.tid = AgentFixture::kTid;
        ev2.exceptionCode = wdbg::kExcCodeBreakpoint; ev2.exceptionAddress = jit;
        b.PushEvent(ev2);
    }
    CapturedEvent st2{};
    CHECK(f.collector.WaitFor(wdbg::MsgType::EvtStopped, 2, st2));
    CHECK(ParseStopped(st2.payload).reason == wdbg::StopReason::SingleStep);

    // Step 2: stepping AGAIN from `jit` (outside all modules!) MUST use BRK at jit+4 and NEVER set EFlags.TF!
    c0 = b.GetContinueHistory().size();
    CHECK(f.session.SingleStep(AgentFixture::kTid, true));
    CHECK(b.WaitForContinueCount(c0 + 1));
    CHECK((b.PeekRegs(AgentFixture::kThreadH).eflags & wdbg::X64Arch::kTrapFlag) == 0);
    CHECK(isBrk(jit + 4));
}

// B44: LDXR...STXR with many conditional exit branches must never evict the post-STXR fallthrough successor.
void TestArm64_LdxrStxrManyExitBranchesKeepsFallthroughB44() {
    const uint64_t pc = 0x7FF900001500ULL;
    // ldxr x0, [x1]; 5x cbnz exiting far away; stxr w2, x0, [x1]
    const uint32_t seq[] = {
        0xC85F7C20u, // +0:  ldxr x0, [x1]
        0xB5000400u, // +4:  cbnz x0, +0x80
        0xB5000420u, // +8:  cbnz x0, +0x84
        0xB5000440u, // +12: cbnz x0, +0x88
        0xB5000460u, // +16: cbnz x0, +0x8C
        0xB5000480u, // +20: cbnz x0, +0x90
        0xC8027C20u, // +24: stxr w2, x0, [x1]
    };
    wdbg::arm64::Successors s{};
    auto noReg = [](unsigned, uint64_t&) { return false; };
    CHECK(wdbg::arm64::DecodeSuccessors(pc, seq, noReg, s));
    bool hasFallthrough = false;
    for (uint32_t i = 0; i < s.count; ++i) {
        if (s.addr[i] == pc + 28) hasFallthrough = true;
    }
    CHECK(hasFallthrough);
    CHECK(s.count == 6);
}

// -----------------------------------------------------------------------------
// Test 37 (B45): Adapter StepOver callee fallback uses 2-frame unwind on ARM64EC
// instead of reading x64 [SP] (which holds stack garbage on ARM64).
// -----------------------------------------------------------------------------
void TestAdapter_Arm64StepOverCalleeUsesUnwindNotSpB45() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    const uint32_t pid = 100, tid = 1000;
    const uint64_t callerFunc = 0x7ff800001000ull;
    const uint64_t callerCallSite = 0x7ff800001010ull;
    const uint64_t callerRetAddr = 0x7ff800001014ull;
    const uint64_t calleeFunc = 0x7ff800002000ull;
    const uint64_t calleePc = 0x7ff800002008ull;

    wdbg::X64Regs startRegs{};
    startRegs.rip = callerCallSite;
    startRegs.rsp = 0x9000;
    client.SetRegs(tid, startRegs);

    wdbg::SourceLocation callerLoc{};
    callerLoc.valid = true;
    callerLoc.sourceFile = R"(C:\src\d3d12_proxy.cpp)";
    callerLoc.functionName = "D3D12Proxy::Draw";
    callerLoc.line = 463;
    callerLoc.address = callerCallSite;
    callerLoc.funcStartVA = callerFunc;
    callerLoc.funcLength = 0x100;
    sym.SetAddressLocation(pid, callerCallSite, callerLoc);
    sym.SetLineRange(pid, callerCallSite, {callerCallSite, callerRetAddr, callerLoc.sourceFile, 463});

    // Callee regs after prolog (SP = 0x8FC0 < 0x9000); [SP] contains garbage, NOT retAddr!
    wdbg::X64Regs calleeRegs{};
    calleeRegs.rip = calleePc;
    calleeRegs.rsp = 0x8FC0;
    const uint64_t garbage = 0xDEAD0000BEEFull;
    std::vector<uint8_t> gBytes(8);
    std::memcpy(gBytes.data(), &garbage, 8);
    client.SetMemory(pid, calleeRegs.rsp, gBytes);

    wdbg::SourceLocation calleeLoc{};
    calleeLoc.valid = true;
    calleeLoc.sourceFile = R"(C:\src\vk_shim.cpp)";
    calleeLoc.functionName = "VkShim::Submit";
    calleeLoc.line = 12;
    calleeLoc.address = calleePc;
    calleeLoc.funcStartVA = calleeFunc;
    calleeLoc.funcLength = 0x80;
    sym.SetAddressLocation(pid, calleePc, calleeLoc);

    // 2-frame ARM64EC unwind from calleePc -> callerRetAddr
    wdbg::UnwoundFrame f0{};
    f0.pid = pid; f0.rip = calleePc; f0.rsp = calleeRegs.rsp; f0.regs = calleeRegs; f0.loc = calleeLoc; f0.arm64 = true;
    wdbg::UnwoundFrame f1{};
    f1.pid = pid; f1.rip = callerRetAddr; f1.rsp = startRegs.rsp; f1.regs = startRegs; f1.loc = callerLoc; f1.arm64 = true;
    sym.SetUnwindStack(pid, calleePc, {f0, f1});

    wdbg::StoppedInfo s0{};
    s0.reason = wdbg::StopReason::Breakpoint; s0.pid = pid; s0.threadId = tid; s0.address = callerCallSite;
    s0.hasRegs = 1; s0.regs = startRegs;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s0));
    wdbg::Json e0;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", e0, 0));

    wdbg::Json nextArgs = wdbg::Json::MakeObject();
    nextArgs["threadId"] = tid;
    CHECK(f.Request("next", nextArgs)["success"].AsBool());

    // Simulate StepRange stopping inside the ARM64EC callee
    client.SetRegs(tid, calleeRegs);
    wdbg::StoppedInfo s1{};
    s1.reason = wdbg::StopReason::SingleStep; s1.pid = pid; s1.threadId = tid; s1.address = calleePc;
    s1.hasRegs = 1; s1.regs = calleeRegs;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s1));

    {
        std::unique_lock<std::mutex> lk(client.m_mtx);
        CHECK(client.m_cv.wait_for(lk, std::chrono::seconds(2), [&] {
            return !client.setBpCalls.empty() && !client.continueCalls.empty();
        }));
    }
    CHECK(client.setBpCalls.back().addr == callerRetAddr);
    CHECK(client.setBpCalls.back().addr != garbage);
    CHECK(client.setBpCalls.back().isInternal == true);
}

// -----------------------------------------------------------------------------
// Test 38 (B46): stackTrace never reports MSVC hidden lines 0xF00F00/0xFEEFEE;
// snaps to the preceding real line in the same function, or omits source/line.
// -----------------------------------------------------------------------------
void TestAdapter_StackTraceHidesMsvcHiddenLinesB46() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    const uint32_t pid = 100, tid = 1000;
    const uint64_t f0Start = 0x7ff800010000ull;
    const uint64_t f0RealVa = 0x7ff800010010ull;
    const uint64_t f0HiddenVa = 0x7ff800010020ull;
    const uint64_t f1Start = 0x7ff800020000ull;
    const uint64_t f1HiddenVa = 0x7ff800020004ull;
    const uint64_t f2Start = 0x7ff800030000ull;
    const uint64_t f2RealVa = 0x7ff800030010ull;

    wdbg::X64Regs topRegs{};
    topRegs.rip = f0HiddenVa;
    topRegs.rsp = 0x8000;
    client.SetRegs(tid, topRegs);

    wdbg::SourceLocation f0Real{};
    f0Real.valid = true; f0Real.sourceFile = R"(C:\src\ShimLog.cpp)"; f0Real.functionName = "ShimLog::Thunk";
    f0Real.line = 42; f0Real.address = f0RealVa; f0Real.funcStartVA = f0Start;
    sym.SetAddressLocation(pid, f0RealVa, f0Real);

    wdbg::SourceLocation f0Hidden{};
    f0Hidden.valid = true; f0Hidden.sourceFile = R"(C:\src\ShimLog.cpp)"; f0Hidden.functionName = "ShimLog::Thunk";
    f0Hidden.line = 0xF00F00u; f0Hidden.address = f0HiddenVa; f0Hidden.funcStartVA = f0Start;
    sym.SetAddressLocation(pid, f0HiddenVa, f0Hidden);

    wdbg::SourceLocation f1Hidden{};
    f1Hidden.valid = true; f1Hidden.sourceFile = R"(C:\src\Generated.cpp)"; f1Hidden.functionName = "CompilerStub";
    f1Hidden.line = 0xFEEFEEu; f1Hidden.address = f1HiddenVa; f1Hidden.funcStartVA = f1Start;
    sym.SetAddressLocation(pid, f1HiddenVa, f1Hidden);

    wdbg::SourceLocation f2Real{};
    f2Real.valid = true; f2Real.sourceFile = R"(C:\src\main.cpp)"; f2Real.functionName = "main";
    f2Real.line = 99; f2Real.address = f2RealVa; f2Real.funcStartVA = f2Start;

    wdbg::UnwoundFrame uf0{};
    uf0.pid = pid; uf0.rip = f0HiddenVa; uf0.scopeVA = f0HiddenVa; uf0.loc = f0Hidden;
    wdbg::UnwoundFrame uf1{};
    uf1.pid = pid; uf1.rip = f1HiddenVa + 4; uf1.scopeVA = f1HiddenVa; uf1.loc = f1Hidden;
    wdbg::UnwoundFrame uf2{};
    uf2.pid = pid; uf2.rip = f2RealVa; uf2.scopeVA = f2RealVa; uf2.loc = f2Real;
    sym.SetUnwindStack(pid, f0HiddenVa, {uf0, uf1, uf2});

    wdbg::StoppedInfo s0{};
    s0.reason = wdbg::StopReason::Pause; s0.pid = pid; s0.threadId = tid; s0.address = f0HiddenVa;
    s0.hasRegs = 1; s0.regs = topRegs;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s0));
    wdbg::Json e0;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", e0, 0));

    wdbg::Json stArgs = wdbg::Json::MakeObject();
    stArgs["threadId"] = tid;
    wdbg::Json resp = f.Request("stackTrace", stArgs);
    CHECK(resp["success"].AsBool());

    const auto& frames = resp["body"]["stackFrames"].AsArray();
    CHECK(frames.size() == 3);
    // Frame 0 snapped from 0xF00F00 to previous real line 42
    CHECK(frames[0].Find("line") && frames[0].Find("line")->AsInt() == 42);
    CHECK(frames[0].Find("source") != nullptr);
    CHECK(frames[0].Find("source")->Find("path") &&
          frames[0].Find("source")->Find("path")->AsString() == R"(C:\src\ShimLog.cpp)");
    // Frame 1 had no previous real line -> line 0 and no source
    CHECK(frames[1].Find("line") && frames[1].Find("line")->AsInt() == 0);
    CHECK(frames[1].Find("source") == nullptr);
    // Frame 2 preserved normal line 99
    CHECK(frames[2].Find("line") && frames[2].Find("line")->AsInt() == 99);
    CHECK(frames[2].Find("source") != nullptr);
}

// -----------------------------------------------------------------------------
// Test 39 (§5.2): ARM64EC StepIn inside __os_arm64x_check_icall jumps straight
// to the resolved X11 target via a one-shot internal BP instead of stepping ~20
// thunk instructions.
// -----------------------------------------------------------------------------
void TestAdapter_Arm64EcIcallStepInShortcut() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    const uint32_t pid = 100, tid = 1000;
    const uint64_t callerPc = 0x7ff800001010ull;
    const uint64_t icallThunkPc = 0x7ff800009000ull;
    const uint64_t resolvedTarget = 0x7ff800004000ull;

    wdbg::X64Regs startRegs{};
    startRegs.rip = callerPc;
    startRegs.rsp = 0x9000;
    client.SetRegs(tid, startRegs);

    wdbg::SourceLocation callerLoc{};
    callerLoc.valid = true; callerLoc.sourceFile = R"(C:\src\caller.cpp)";
    callerLoc.functionName = "Caller"; callerLoc.line = 10;
    callerLoc.address = callerPc; callerLoc.funcStartVA = callerPc; callerLoc.funcLength = 0x40;
    sym.SetAddressLocation(pid, callerPc, callerLoc);
    sym.SetLineRange(pid, callerPc, {callerPc, callerPc + 8, callerLoc.sourceFile, 10});

    // Thunk location: no source line, function name = __os_arm64x_check_icall, X11 = resolvedTarget
    wdbg::X64Regs thunkRegs{};
    thunkRegs.rip = icallThunkPc;
    thunkRegs.rsp = 0x9000;
    CHECK(wdbg::X64Arch::Arm64EcSetGpr(thunkRegs, 11u, resolvedTarget));

    wdbg::SourceLocation thunkLoc{};
    thunkLoc.valid = false;
    thunkLoc.functionName = "__os_arm64x_check_icall";
    thunkLoc.address = icallThunkPc;
    sym.SetAddressLocation(pid, icallThunkPc, thunkLoc);

    // Callee target has source line 55
    wdbg::X64Regs targetRegs{};
    targetRegs.rip = resolvedTarget;
    targetRegs.rsp = 0x9000;
    wdbg::SourceLocation targetLoc{};
    targetLoc.valid = true; targetLoc.sourceFile = R"(C:\src\callee.cpp)";
    targetLoc.functionName = "Callee::Impl"; targetLoc.line = 55;
    targetLoc.address = resolvedTarget; targetLoc.funcStartVA = resolvedTarget; targetLoc.funcLength = 0x40;
    sym.SetAddressLocation(pid, resolvedTarget, targetLoc);

    wdbg::StoppedInfo s0{};
    s0.reason = wdbg::StopReason::Breakpoint; s0.pid = pid; s0.threadId = tid; s0.address = callerPc;
    s0.hasRegs = 1; s0.regs = startRegs;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s0));
    wdbg::Json e0;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", e0, 0));

    wdbg::Json stepInArgs = wdbg::Json::MakeObject();
    stepInArgs["threadId"] = tid;
    CHECK(f.Request("stepIn", stepInArgs)["success"].AsBool());

    // Agent stops inside __os_arm64x_check_icall with X11 = resolvedTarget
    client.SetRegs(tid, thunkRegs);
    wdbg::StoppedInfo s1{};
    s1.reason = wdbg::StopReason::SingleStep; s1.pid = pid; s1.threadId = tid; s1.address = icallThunkPc;
    s1.hasRegs = 1; s1.regs = thunkRegs;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s1));

    // Adapter MUST plant an internal BP at resolvedTarget (X11) and Continue
    {
        std::unique_lock<std::mutex> lk(client.m_mtx);
        CHECK(client.m_cv.wait_for(lk, std::chrono::seconds(2), [&] {
            return !client.setBpCalls.empty() && !client.continueCalls.empty();
        }));
    }
    CHECK(client.setBpCalls.back().addr == resolvedTarget);
    CHECK(client.setBpCalls.back().isInternal == true);

    // Simulate hitting the internal BP at resolvedTarget -> adapter removes it and emits DAP `stopped`
    client.SetRegs(tid, targetRegs);
    wdbg::StoppedInfo s2{};
    s2.reason = wdbg::StopReason::InternalBreakpoint; s2.pid = pid; s2.threadId = tid; s2.address = resolvedTarget;
    s2.hasRegs = 1; s2.regs = targetRegs;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s2));

    wdbg::Json e1;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", e1, 1));
    CHECK(e1["body"]["reason"].AsString() == "step");
    {
        std::lock_guard<std::mutex> lk(client.m_mtx);
        CHECK(!client.removeBpCalls.empty());
        CHECK(client.removeBpCalls.back().addr == resolvedTarget);
        CHECK(client.removeBpCalls.back().isInternal == true);
    }
}

} // namespace

// -----------------------------------------------------------------------------
// Hex/decimal display, data-tip helpers, conditional breakpoints
// -----------------------------------------------------------------------------
void TestValueFormat_HexDecimalVectors() {
    using namespace wdbg::valfmt;
    // Decimal mode is the long-standing output
    CHECK(FormatIntegral(static_cast<uint64_t>(-5), 4, true, false) == "-5");
    CHECK(FormatIntegral(123, 4, false, false) == "123 (0x7b)");
    CHECK(FormatIntegral(0xFFFFFFFFull, 4, true, false) == "-1");
    CHECK(FormatIntegral(0x80, 1, true, false) == "-128");
    CHECK(FormatIntegral(0xFFFFFFFFFFFFFFFFull, 8, false, false) == "18446744073709551615 (0xffffffffffffffff)");
    // Hex mode: zero-padded to the type size, two's complement for signed
    CHECK(FormatIntegral(static_cast<uint64_t>(-1), 4, true, true) == "0xffffffff");
    CHECK(FormatIntegral(static_cast<uint64_t>(-1), 2, true, true) == "0xffff");
    CHECK(FormatIntegral(10, 1, false, true) == "0x0a");
    CHECK(FormatIntegral(0x1000, 8, false, true) == "0x0000000000001000");
    CHECK(FormatChar('A', false) == "65 ('A')");
    CHECK(FormatChar('A', true) == "0x41 ('A')");
    CHECK(FormatChar(0x07, false) == "7 ('.')");
    CHECK(FormatEnum("FAKE_TOPO_TRI", 4, 4, true, false) == "FAKE_TOPO_TRI (4)");
    CHECK(FormatEnum("FAKE_TOPO_TRI", 4, 4, true, true) == "FAKE_TOPO_TRI (0x00000004)");
    CHECK(FormatEnum("", static_cast<uint64_t>(-2), 4, true, false) == "-2");
    CHECK(FormatCount(4, false) == "4");
    CHECK(FormatCount(4, true) == "0x0000000000000004");
    {
        ScopedHexDisplay outer(true);
        CHECK(HexDisplayFlag());
        {
            ScopedHexDisplay inner(false);
            CHECK(!HexDisplayFlag());
        }
        CHECK(HexDisplayFlag());
    }
    CHECK(!HexDisplayFlag());
}

void TestMacroScan_InMemoryIncludesAndLiterals() {
    using namespace wdbg::macro;
    std::unordered_map<std::string, std::string> files = {
        {"C:\\src\\main.cpp",
         "#include \"cfg.h\"\n#include <sys.h>\n#define LOCAL_ONE 1 // trailing comment\n"
         "#define FN_LIKE(x) ((x) + 1)\n/* #define IN_COMMENT 5 */\nint main() { return 0; }\n"},
        {"C:\\src\\cfg.h", "#pragma once\n#  define CFG_MAGIC (0xD3D12u)\n#define CFG_ALIAS CFG_MAGIC\n"
                           "#define CFG_MULTI 10 + \\\n   20\n#define CFG_NEG -7\n#define CFG_STR \"hello\"\n"},
        {"C:\\inc\\sys.h", "#define SYS_LIMIT 4096ULL\n"},
    };
    int reads = 0;
    MacroScanner scanner(
        [&](const std::string& path, std::string& text, int64_t& stamp) {
            auto it = files.find(path);
            if (it == files.end()) return false;
            ++reads;
            text = it->second;
            stamp = 1;
            return true;
        },
        [&](const std::string& path, int64_t& stamp) {
            stamp = 1;
            return files.count(path) != 0;
        });
    const std::vector<std::string> dirs = {"C:\\inc"};
    MacroHit h;
    CHECK(scanner.Find("C:\\src\\main.cpp", "LOCAL_ONE", dirs, h));
    CHECK(h.numeric && h.value == 1 && !h.isUnsigned && h.line == 3 && h.file == "C:\\src\\main.cpp");
    CHECK(scanner.Find("C:\\src\\main.cpp", "CFG_MAGIC", dirs, h));
    CHECK(h.numeric && h.value == 0xD3D12 && h.isUnsigned && h.line == 2 && h.file == "C:\\src\\cfg.h");
    CHECK(scanner.Find("C:\\src\\main.cpp", "CFG_ALIAS", dirs, h));
    CHECK(h.numeric && h.value == 0xD3D12 && h.line == 3);  // alias followed, reported at its own definition
    CHECK(scanner.Find("C:\\src\\main.cpp", "CFG_MULTI", dirs, h));
    CHECK(!h.numeric && h.body == "10 +     20");
    CHECK(scanner.Find("C:\\src\\main.cpp", "CFG_NEG", dirs, h));
    CHECK(h.numeric && static_cast<int64_t>(h.value) == -7);
    CHECK(scanner.Find("C:\\src\\main.cpp", "CFG_STR", dirs, h) && !h.numeric && h.body == "\"hello\"");
    CHECK(scanner.Find("C:\\src\\main.cpp", "SYS_LIMIT", dirs, h) && h.numeric && h.value == 4096);
    CHECK(!scanner.Find("C:\\src\\main.cpp", "FN_LIKE", dirs, h));
    CHECK(!scanner.Find("C:\\src\\main.cpp", "IN_COMMENT", dirs, h));
    CHECK(!scanner.Find("C:\\src\\main.cpp", "NOPE", dirs, h));
    CHECK(reads == 3);  // each file scanned once, then served from the stamp-keyed cache

    uint64_t v = 0;
    bool u = false;
    CHECK(ParseIntegerLiteral("0b101", v, u) && v == 5);
    CHECK(ParseIntegerLiteral("0755", v, u) && v == 0755);
    CHECK(ParseIntegerLiteral("1'000", v, u) && v == 1000);
    CHECK(ParseIntegerLiteral("100i64", v, u) && v == 100);
    CHECK(!ParseIntegerLiteral("1.5f", v, u));
    CHECK(!ParseIntegerLiteral("1e5", v, u));
    CHECK(!ParseIntegerLiteral("FOO", v, u));
}

void TestCondExpr_PrecedenceConversionsAndErrors() {
    using namespace wdbg::cond;
    std::unordered_map<std::string, Value> vars = {
        {"i", Value::Int(7)},
        {"negOne", Value::Int(-1)},
        {"u32", Value::UInt(0xFFFFFFFFu)},
        {"u8", Value::UInt(200, 1)},
        {"p", Value::UInt(0, 8)},
        {"f", Value::Float(1.5)},
        {"this->m_count", Value::Int(3)},
        {"FakeMode::On", Value::UInt(1, 1)},
        {"*pi", Value::Int(3)},
        {"**ppi", Value::Int(4)},
        {"&i", Value::UInt(0x1000, 8)},
        {"*this->m_next", Value::Int(5)},
    };
    ResolveFn resolve = [&](const std::string& path, Value& out, std::string& err) {
        auto it = vars.find(path);
        if (it == vars.end()) {
            err = "'" + path + "' not found";
            return false;
        }
        out = it->second;
        return true;
    };
    auto truthy = [&](const char* text) {
        Value v;
        std::string err;
        if (!EvaluateText(text, resolve, v, err)) throw TestFailure(std::string("eval failed: ") + text + ": " + err);
        return v.Truthy();
    };
    auto value = [&](const char* text) {
        Value v;
        std::string err;
        if (!EvaluateText(text, resolve, v, err)) throw TestFailure(std::string("eval failed: ") + text + ": " + err);
        return v;
    };
    auto fails = [&](const char* text, const char* needle) {
        Value v;
        std::string err;
        bool ok = EvaluateText(text, resolve, v, err);
        return !ok && err.find(needle) != std::string::npos;
    };
    CHECK(truthy("i == 7"));
    CHECK(!truthy("i != 7"));
    CHECK(value("1 + 2 * 3").AsI64() == 7);
    CHECK(value("(1 + 2) * 3").AsI64() == 9);
    CHECK(value("10 - 4 - 3").AsI64() == 3);  // left-associative
    CHECK(value("1 << 4 | 1").AsI64() == 17);
    CHECK(truthy("i > 3 && i < 10 || 0"));
    CHECK(truthy("i & 1"));
    CHECK(value("-7 / 2").AsI64() == -3 && value("-7 % 2").AsI64() == -1);
    CHECK(value("~0").AsI64() == -1);
    CHECK(truthy("!p"));
    CHECK(truthy("p == nullptr"));
    // Unary * / & fold into the name path handed to the resolver (EvaluateExpression dereferences it).
    CHECK(truthy("*pi == 3"));
    CHECK(value("2 * *pi").AsI64() == 6);   // binary then unary
    CHECK(value("*pi * 2").AsI64() == 6);
    CHECK(truthy("**ppi == 4"));
    CHECK(truthy("&i == 0x1000"));
    CHECK(truthy("i & 1 && *this->m_next == 5"));  // binary & is still binary
    CHECK(fails("*(i + 1)", "applies only to a name"));
    CHECK(fails("*", "incomplete"));
    CHECK(truthy("this->m_count >= 3"));
    CHECK(truthy("FakeMode::On == 1"));
    CHECK(truthy("f > 1 && f < 2.0"));
    CHECK(truthy("'A' == 65"));
    CHECK(truthy("true && !false"));
    // Usual arithmetic conversions: int -1 vs unsigned int 0xffffffff compare equal; -1 < 1u is false
    CHECK(truthy("negOne == u32"));
    CHECK(truthy("negOne == 0xffffffff"));
    CHECK(!truthy("-1 < 1u"));
    CHECK(truthy("-1 < 1"));
    CHECK(truthy("u8 + 100 == 300"));  // unsigned char promotes to int
    CHECK(value("0x7fffffff + 1").AsI64() == static_cast<int32_t>(0x80000000));  // int wraps in 32 bits
    CHECK(value("2147483648").size == 8);  // decimal literal too big for int is long long
    // Short-circuit: the unknown name is never resolved
    CHECK(!truthy("i == 0 && missing == 1"));
    CHECK(truthy("i == 7 || missing == 1"));
    // Errors
    CHECK(fails("i ==", "incomplete expression"));
    CHECK(fails("i = 3", "assignment"));
    CHECK(fails("missing > 0", "'missing' not found"));
    CHECK(fails("foo(1)", "function calls"));
    CHECK(fails("(i == 7", "missing ')'"));
    CHECK(fails("i / 0", "division by zero"));
    CHECK(fails("i == \"x\"", "string literals"));
    CHECK(fails("08", "bad integer literal"));
    CHECK(fails("i 7", "unexpected"));

    HitCondition hc;
    std::string err;
    CHECK(hc.Parse("5", err) && hc.ShouldStop(5) && !hc.ShouldStop(4) && !hc.ShouldStop(6));
    CHECK(hc.Parse(">= 3", err) && !hc.ShouldStop(2) && hc.ShouldStop(3) && hc.ShouldStop(9));
    CHECK(hc.Parse("%4", err) && !hc.ShouldStop(3) && hc.ShouldStop(4) && hc.ShouldStop(8));
    CHECK(hc.Parse("==2", err) && hc.ShouldStop(2));
    CHECK(hc.Parse("", err) && hc.ShouldStop(1));
    CHECK(!hc.Parse("%0", err));
    CHECK(!hc.Parse("abc", err));

    auto segs = ParseLogMessage("i={i} {{lit}} sum={i + 1}");
    CHECK(segs.size() == 4);
    CHECK(!segs[0].isExpr && segs[0].text == "i=");
    CHECK(segs[1].isExpr && segs[1].text == "i");
    CHECK(!segs[2].isExpr && segs[2].text == " {lit} sum=");
    CHECK(segs[3].isExpr && segs[3].text == "i + 1");
}

namespace {
wdbg::Json MakeSourceBpArgs(const std::string& path, std::vector<wdbg::Json> bps) {
    wdbg::Json args = wdbg::Json::MakeObject();
    wdbg::Json src = wdbg::Json::MakeObject();
    src["path"] = path;
    args["source"] = std::move(src);
    wdbg::Json arr = wdbg::Json::MakeArray();
    for (auto& b : bps) arr.PushBack(std::move(b));
    args["breakpoints"] = std::move(arr);
    return args;
}

wdbg::Json MakeBp(int line, const char* condition = nullptr, const char* hitCondition = nullptr,
                  const char* logMessage = nullptr) {
    wdbg::Json b = wdbg::Json::MakeObject();
    b["line"] = line;
    if (condition) b["condition"] = condition;
    if (hitCondition) b["hitCondition"] = hitCondition;
    if (logMessage) b["logMessage"] = logMessage;
    return b;
}

wdbg::VariableView MakeIntView(const char* name, int64_t v) {
    wdbg::VariableView view{name, "int", std::to_string(v), 0, 0};
    view.hasRaw = true;
    view.isSigned = true;
    view.raw = static_cast<uint64_t>(v);
    view.rawSize = 4;
    return view;
}
} // namespace

void TestAdapter_HexFormatReachesSymbolsAndRecomputesLocals() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();

    auto rInit = f.Request("initialize");
    CHECK(rInit["body"]["supportsValueFormattingOptions"].AsBool());
    CHECK(rInit["body"]["supportsConditionalBreakpoints"].AsBool());
    CHECK(rInit["body"]["supportsHitConditionalBreakpoints"].AsBool());
    CHECK(rInit["body"]["supportsLogPoints"].AsBool());
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    wdbg::X64Regs regs{};
    regs.rip = 0x7FF800001234ULL;
    regs.rsp = 0x5000001000ULL;
    sym.SetFrameLocals(regs.rip, {MakeIntView("negOne", -1)});
    sym.SetEvalResult("negOne", MakeIntView("negOne", -1));

    wdbg::StoppedInfo stop{};
    stop.reason = wdbg::StopReason::Breakpoint;
    stop.pid = 100;
    stop.threadId = 1000;
    stop.address = regs.rip;
    stop.hasRegs = 1;
    stop.regs = regs;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(stop));
    wdbg::Json stopEvt;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", stopEvt));

    wdbg::Json stArgs = wdbg::Json::MakeObject();
    stArgs["threadId"] = 1000;
    int64_t frameId = f.Request("stackTrace", stArgs)["body"]["stackFrames"].AsArray()[0].Find("id")->AsInt();
    wdbg::Json scArgs = wdbg::Json::MakeObject();
    scArgs["frameId"] = frameId;
    int64_t localsRef = f.Request("scopes", scArgs)["body"]["scopes"].AsArray()[0].Find("variablesReference")->AsInt();

    auto vars = [&](int hexMode) {  // -1: no format, 0/1: format.hex
        wdbg::Json a = wdbg::Json::MakeObject();
        a["variablesReference"] = localsRef;
        if (hexMode >= 0) {
            wdbg::Json fmt = wdbg::Json::MakeObject();
            fmt["hex"] = hexMode == 1;
            a["format"] = std::move(fmt);
        }
        CHECK(f.Request("variables", a)["success"].AsBool());
    };
    const int base = sym.frameLocalsCalls.load();
    vars(-1);
    CHECK(sym.frameLocalsCalls.load() == base + 1 && !sym.lastHexDisplay.load());
    vars(-1);
    CHECK(sym.frameLocalsCalls.load() == base + 1);  // cached
    vars(1);
    CHECK(sym.frameLocalsCalls.load() == base + 2 && sym.lastHexDisplay.load());  // mode changed: recomputed in hex
    vars(1);
    CHECK(sym.frameLocalsCalls.load() == base + 2);
    vars(0);
    CHECK(sym.frameLocalsCalls.load() == base + 3 && !sym.lastHexDisplay.load());

    wdbg::Json ev = wdbg::Json::MakeObject();
    ev["frameId"] = frameId;
    ev["expression"] = "negOne";
    wdbg::Json fmt = wdbg::Json::MakeObject();
    fmt["hex"] = true;
    ev["format"] = std::move(fmt);
    CHECK(f.Request("evaluate", ev)["success"].AsBool());
    CHECK(sym.lastHexDisplay.load());
    CHECK(!wdbg::valfmt::HexDisplayFlag());  // the flag is scoped to the request
}

void TestAdapter_ConditionalBpHitCountAndLogpointFilterHits() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    const char* file = "C:\\src\\fake_d3d12.cpp";
    const uint64_t va = 0x7FF800001500ULL;
    sym.AddSourceLine(file, 50, 100, va, 50);
    auto rBp = f.Request("setBreakpoints", MakeSourceBpArgs(file, {MakeBp(50, "i == 3")}));
    CHECK(rBp["body"]["breakpoints"].AsArray()[0].Find("verified")->AsBool());

    wdbg::X64Regs regs{};
    regs.rip = va;
    regs.rsp = 0x5000001000ULL;
    wdbg::StoppedInfo stop{};
    stop.reason = wdbg::StopReason::Breakpoint;
    stop.pid = 100;
    stop.threadId = 1000;
    stop.address = va;
    stop.hasRegs = 1;
    stop.regs = regs;
    auto hit = [&](int64_t iVal) {
        sym.SetEvalResult("i", MakeIntView("i", iVal));
        client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(stop));
    };

    // False condition: resumed silently
    hit(2);
    CHECK(client.WaitForContinueCount(1));
    CHECK(f.server.GetTransport().CountEvents("stopped") == 0);
    // True condition: reported
    hit(3);
    wdbg::Json stopEvt;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", stopEvt));
    CHECK(stopEvt["body"]["reason"].AsString() == "breakpoint");
    CHECK(f.Request("continue")["success"].AsBool());
    CHECK(client.WaitForContinueCount(2));

    // Hit count %2: hits 1 and 3 resume, 2 stops
    f.Request("setBreakpoints", MakeSourceBpArgs(file, {MakeBp(50, nullptr, "%2")}));
    hit(0);
    CHECK(client.WaitForContinueCount(3));
    hit(0);
    CHECK(f.server.GetTransport().WaitForEvent("stopped", stopEvt, 1));
    CHECK(f.Request("continue")["success"].AsBool());
    CHECK(client.WaitForContinueCount(4));
    hit(0);
    CHECK(client.WaitForContinueCount(5));
    CHECK(f.server.GetTransport().CountEvents("stopped") == 2);

    // Logpoint: output, never a stop
    f.Request("setBreakpoints", MakeSourceBpArgs(file, {MakeBp(50, nullptr, nullptr, "i={i} twice={i * 2}")}));
    hit(21);
    CHECK(client.WaitForContinueCount(6));
    bool sawLog = false;
    for (size_t k = 0; k < 16 && !sawLog; ++k) {
        wdbg::Json out;
        if (!f.server.GetTransport().WaitForEvent("output", out, k, 200)) break;
        sawLog = out["body"]["output"].AsString() == "i=21 twice=42\n";
    }
    CHECK(sawLog);
    CHECK(f.server.GetTransport().CountEvents("stopped") == 2);

    // Syntax error: reported on the BP, and a hit stops with the error text
    auto rBad = f.Request("setBreakpoints", MakeSourceBpArgs(file, {MakeBp(50, "i ==")}));
    CHECK(rBad["body"]["breakpoints"].AsArray()[0].Find("message")->AsString().find("Condition error") == 0);
    hit(0);
    CHECK(f.server.GetTransport().WaitForEvent("stopped", stopEvt, 2));
    bool sawErr = false;
    for (size_t k = 0; k < 32 && !sawErr; ++k) {
        wdbg::Json out;
        if (!f.server.GetTransport().WaitForEvent("output", out, k, 200)) break;
        sawErr = out["body"]["output"].AsString().find("Breakpoint condition error at fake_d3d12.cpp:50") !=
                 std::string::npos;
    }
    CHECK(sawErr);
}

void TestAdapter_FalseConditionInsideSteppedOverCallKeepsStep() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& sym = f.server.GetSymbols();
    f.InitializeAndLaunch();
    CHECK(f.Request("configurationDone")["success"].AsBool());

    const char* file = "C:\\src\\fake_d3d12.cpp";
    const uint64_t funcStart = 0x7FF800001000ULL;
    const uint64_t callLineVA = 0x7FF800001040ULL;  // line 60: h = Helper(i);
    const uint64_t retVA = 0x7FF800001049ULL;       // return address, still line 60
    const uint64_t nextLineVA = 0x7FF800001050ULL;  // line 61
    const uint64_t helperVA = 0x7FF800002010ULL;    // BP inside Helper (line 20), condition false
    const uint64_t startRsp = 0x5000001000ULL;

    auto mkLoc = [&](uint64_t ip, uint32_t line, uint64_t fs, const char* fn) {
        wdbg::SourceLocation loc{};
        loc.valid = true;
        loc.moduleName = "fake_d3d12.dll";
        loc.functionName = fn;
        loc.sourceFile = file;
        loc.line = line;
        loc.address = ip;
        loc.funcStartVA = fs;
        loc.funcLength = 0x100;
        sym.SetAddressLocation(100, ip, loc);
        return loc;
    };
    auto callLoc = mkLoc(callLineVA, 60, funcStart, "FakeCondLoop");
    mkLoc(retVA, 60, funcStart, "FakeCondLoop");
    mkLoc(nextLineVA, 61, funcStart, "FakeCondLoop");
    auto helperLoc = mkLoc(helperVA, 20, 0x7FF800002000ULL, "FakeCondHelper");
    sym.SetLineRange(100, callLineVA, {callLineVA, nextLineVA, file, 60});

    wdbg::UnwoundFrame inner{};
    inner.pid = 100;
    inner.rip = helperVA;
    inner.rsp = startRsp - 0x30;
    inner.loc = helperLoc;
    wdbg::UnwoundFrame outer{};
    outer.pid = 100;
    outer.rip = retVA;
    outer.rsp = startRsp;
    outer.loc = callLoc;
    outer.loc.address = retVA;
    sym.SetUnwindStack(100, helperVA, {inner, outer});

    sym.AddSourceLine(file, 20, 100, helperVA, 20);
    f.Request("setBreakpoints", MakeSourceBpArgs(file, {MakeBp(20, "i == 1000")}));
    sym.SetEvalResult("i", MakeIntView("i", 2));
    CHECK(client.WaitForSetBpCount(1));

    // Stopped on the call line (e.g. after an earlier step), then F10.
    wdbg::X64Regs regs{};
    regs.rip = callLineVA;
    regs.rsp = startRsp;
    wdbg::StoppedInfo stop{};
    stop.reason = wdbg::StopReason::Pause;
    stop.pid = 100;
    stop.threadId = 1000;
    stop.address = callLineVA;
    stop.hasRegs = 1;
    stop.regs = regs;
    client.SetThreads({});
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(stop));
    wdbg::Json stopEvt;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", stopEvt));
    client.SetRegs(1000, regs);

    wdbg::Json nArgs = wdbg::Json::MakeObject();
    nArgs["threadId"] = 1000;
    CHECK(f.Request("next", nArgs)["success"].AsBool());
    CHECK(client.WaitForStepRangeCount(1));

    // The callee's false-condition BP traps; the agent dropped its StepRange. The adapter must resume the step
    // with an internal return BP in the stepping frame instead of reporting a stop or letting the thread run.
    wdbg::X64Regs hregs{};
    hregs.rip = helperVA;
    hregs.rsp = startRsp - 0x30;
    wdbg::StoppedInfo bpStop = stop;
    bpStop.reason = wdbg::StopReason::Breakpoint;
    bpStop.address = helperVA;
    bpStop.regs = hregs;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(bpStop));
    CHECK(client.WaitForSetBpCount(2));
    CHECK(client.setBpCalls[1].addr == retVA && client.setBpCalls[1].isInternal);
    CHECK(client.WaitForContinueCount(1));
    CHECK(f.server.GetTransport().CountEvents("stopped") == 1);

    // Return BP hit: still on line 60 -> the line step continues (StepRange from the return address).
    wdbg::X64Regs rregs{};
    rregs.rip = retVA;
    rregs.rsp = startRsp;
    wdbg::StoppedInfo retStop = stop;
    retStop.reason = wdbg::StopReason::InternalBreakpoint;
    retStop.address = retVA;
    retStop.regs = rregs;
    sym.SetLineRange(100, retVA, {callLineVA, nextLineVA, file, 60});
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(retStop));
    CHECK(client.WaitForStepRangeCount(2));
    CHECK(client.stepRangeCalls[1].stepOver);

    // StepRange completes on line 61 -> one "step" stop.
    wdbg::X64Regs nregs{};
    nregs.rip = nextLineVA;
    nregs.rsp = startRsp;
    wdbg::StoppedInfo done = stop;
    done.reason = wdbg::StopReason::SingleStep;
    done.address = nextLineVA;
    done.regs = nregs;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(done));
    CHECK(f.server.GetTransport().WaitForEvent("stopped", stopEvt, 1));
    CHECK(stopEvt["body"]["reason"].AsString() == "step");
}


void TestAdapter_AgentConnectionLostEndsSessionB47() {
    // Stopped (Break All) when the agent connection drops: the session must end with an explanation.
    {
        AdapterFixture f;
        auto& client = f.server.GetClient();
        f.InitializeAndLaunch();
        CHECK(f.Request("configurationDone")["success"].AsBool());
        wdbg::StoppedInfo stop{};
        stop.reason = wdbg::StopReason::Pause;
        stop.pid = 100;
        stop.threadId = 1000;
        stop.address = 0x140001000ULL;
        client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(stop));
        wdbg::Json evt;
        CHECK(f.server.GetTransport().WaitForEvent("stopped", evt));

        client.SimulateConnectionLost();
        wdbg::Json term;
        CHECK(f.server.GetTransport().WaitForEvent("terminated", term));
        bool sawLine = false;
        for (size_t k = 0; k < 16 && !sawLine; ++k) {
            wdbg::Json out;
            if (!f.server.GetTransport().WaitForEvent("output", out, k, 200)) break;
            sawLine = out["body"]["output"].AsString().find("Lost connection to the agent") != std::string::npos;
        }
        CHECK(sawLine);
        CHECK(f.server.GetTransport().CountEvents("exited") == 0);  // exit code unknown

        // VS then sends disconnect: no RPCs on the dead connection, and it still succeeds.
        CHECK(f.Request("disconnect")["success"].AsBool());
    }
    // The agent closing after a normal process exit must not send a second `terminated`.
    {
        AdapterFixture f;
        auto& client = f.server.GetClient();
        f.InitializeAndLaunch();
        CHECK(f.Request("configurationDone")["success"].AsBool());
        wdbg::ByteWriter w;
        w.WriteU32(0);
        client.EmitAgentEvent(wdbg::MsgType::EvtProcessExit, w);
        wdbg::Json term;
        CHECK(f.server.GetTransport().WaitForEvent("terminated", term));
        client.SimulateConnectionLost();
        CHECK(!f.server.GetTransport().WaitForEvent("terminated", term, 1, 300));
        CHECK(f.server.GetTransport().CountEvents("terminated") == 1);
    }
    // A drop before launch succeeded is reported by the failing request, not as a terminated session.
    {
        AdapterFixture f;
        auto& client = f.server.GetClient();
        CHECK(f.Request("initialize")["success"].AsBool());
        client.SimulateConnectionLost();
        wdbg::Json term;
        CHECK(!f.server.GetTransport().WaitForEvent("terminated", term, 0, 300));
    }
}

// B48: the DAP request thread (setBreakpoints) and the event worker (module loads) must never be inside the symbol
// engine at the same time; DapServerT serializes every call through Symbols().
void TestAdapter_SymbolEngineCallsAreSerializedB48() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    auto& symbols = f.server.GetSymbols();
    CHECK(f.Request("initialize")["success"].AsBool());
    wdbg::Json launch = wdbg::Json::MakeObject();
    launch["program"] = "C:\\app\\test.exe";
    launch["autoStartAgent"] = false;
    launch["host"] = "127.0.0.1";
    launch["port"] = 47110;
    CHECK(f.Request("launch", launch)["success"].AsBool());
    wdbg::Json initEv;
    CHECK(f.server.GetTransport().WaitForEvent("initialized", initEv));
    CHECK(f.Request("configurationDone")["success"].AsBool());

    symbols.overlapProbeMs = 2;
    constexpr int kMods = 30;
    std::thread loader([&] {
        for (int i = 0; i < kMods; ++i) {
            wdbg::ModuleInfo mod{};
            mod.pid = 100;
            mod.baseAddress = 0x7ff800000000ULL + static_cast<uint64_t>(i) * 0x100000ULL;
            mod.imageSize = 0x10000;
            mod.dllName = "mod" + std::to_string(i) + ".dll";
            wdbg::ByteWriter w;
            w.WriteModuleInfo(mod);
            client.EmitAgentEvent(wdbg::MsgType::EvtModuleLoad, w);
        }
    });
    for (int i = 0; i < kMods; ++i) {
        wdbg::Json src = wdbg::Json::MakeObject();
        src["path"] = "C:\\src\\b48.cpp";
        wdbg::Json bps = wdbg::Json::MakeArray();
        wdbg::Json bp = wdbg::Json::MakeObject();
        bp["line"] = static_cast<int64_t>(10 + i);
        bps.PushBack(std::move(bp));
        wdbg::Json args = wdbg::Json::MakeObject();
        args["source"] = std::move(src);
        args["breakpoints"] = std::move(bps);
        CHECK(f.Request("setBreakpoints", args)["success"].AsBool());
    }
    loader.join();

    // Wait until the event worker has processed every load (`modules` reads the adapter's own module list).
    int64_t total = 0;
    for (int spin = 0; spin < 400 && total < kMods; ++spin) {
        total = f.Request("modules")["body"]["totalModules"].AsInt(0);
        if (total < kMods) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    symbols.overlapProbeMs = 0;
    CHECK(total == kMods);
    CHECK(symbols.maxInFlight.load() == 1);
}

void TestAdapter_ReadMemoryAndModulesRequests() {
    AdapterFixture f;
    auto& client = f.server.GetClient();
    wdbg::Json initResp = f.Request("initialize");
    CHECK(initResp["success"].AsBool());
    CHECK(initResp["body"]["supportsReadMemoryRequest"].AsBool());
    CHECK(initResp["body"]["supportsModulesRequest"].AsBool());

    wdbg::Json launch = wdbg::Json::MakeObject();
    launch["program"] = "C:\\app\\test.exe";
    launch["autoStartAgent"] = false;
    launch["host"] = "127.0.0.1";
    launch["port"] = 47110;
    CHECK(f.Request("launch", launch)["success"].AsBool());
    wdbg::Json initEv;
    CHECK(f.server.GetTransport().WaitForEvent("initialized", initEv));
    CHECK(f.Request("configurationDone")["success"].AsBool());

    // Emit module load & stop so m_loadedModules and m_lastStoppedPid are populated
    wdbg::ModuleInfo mod{};
    mod.pid = 100;
    mod.baseAddress = 0x7ff800000000ULL;
    mod.imageSize = 0x40000;
    mod.isTarget = 1;
    mod.dllName = "fake_d3d12.dll";
    mod.pdbPath = "C:\\pdb\\fake_d3d12.pdb";
    {
        wdbg::ByteWriter w;
        w.WriteModuleInfo(mod);
        client.EmitAgentEvent(wdbg::MsgType::EvtModuleLoad, w);
    }

    wdbg::StoppedInfo s0{};
    s0.reason = wdbg::StopReason::Breakpoint;
    s0.pid = 100;
    s0.threadId = 1000;
    s0.address = 0x7ff800001000ULL;
    s0.hasRegs = 1;
    s0.regs.rip = s0.address;
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s0));
    wdbg::Json stopEv;
    CHECK(f.server.GetTransport().WaitForEvent("stopped", stopEv));

    // DAP `modules` request returns loaded module metadata
    wdbg::Json modResp = f.Request("modules");
    CHECK(modResp["success"].AsBool());
    const auto& mods = modResp["body"]["modules"].AsArray();
    CHECK(mods.size() == 1);
    CHECK(mods[0].Find("name") && mods[0].Find("name")->AsString() == "fake_d3d12.dll");
    CHECK(mods[0].Find("isUserCode") && mods[0].Find("isUserCode")->AsBool());
    CHECK(mods[0].Find("symbolStatus") != nullptr);

    // DAP `readMemory` request base64-encodes target bytes ("Hi!")
    client.SetMemory(100, 0x10000, {'H', 'i', '!'});
    wdbg::Json rmArgs = wdbg::Json::MakeObject();
    rmArgs["memoryReference"] = "0x10000";
    rmArgs["count"] = 3;
    wdbg::Json rmResp = f.Request("readMemory", rmArgs);
    CHECK(rmResp["success"].AsBool());
    CHECK(rmResp["body"]["data"].AsString() == "SGkh");
    CHECK(rmResp["body"]["unreadableBytes"].AsInt() == 0);

    // B50: shapes VS sent that 1.0.13 rejected with "Invalid memoryReference or count".
    {
        wdbg::Json a = wdbg::Json::MakeObject();  // count 0: an empty successful read, not an error
        a["memoryReference"] = "0x10000";
        a["count"] = 0;
        wdbg::Json r = f.Request("readMemory", a);
        CHECK(r["success"].AsBool());
        CHECK(r["body"]["data"].AsString().empty());
        CHECK(r["body"]["address"].AsString() == "0x0000000000010000");
    }
    {
        wdbg::Json a = wdbg::Json::MakeObject();  // numeric memoryReference + offset
        a["memoryReference"] = static_cast<int64_t>(0x0FFFF);
        a["offset"] = 1;
        a["count"] = 2;
        wdbg::Json r = f.Request("readMemory", a);
        CHECK(r["success"].AsBool());
        CHECK(r["body"]["data"].AsString() == "SGk=");
    }
    {
        wdbg::Json a = wdbg::Json::MakeObject();  // surrounding whitespace
        a["memoryReference"] = " 0x10001 ";
        a["count"] = 2;
        wdbg::Json r = f.Request("readMemory", a);
        CHECK(r["success"].AsBool());
        CHECK(r["body"]["data"].AsString() == "aSE=");
    }
    {
        wdbg::Json a = wdbg::Json::MakeObject();  // an empty reference still fails, and says what it got
        a["memoryReference"] = "";
        a["count"] = 4;
        wdbg::Json r = f.Request("readMemory", a);
        CHECK(!r["success"].AsBool());
        CHECK(r["message"].AsString().find("Could not parse memoryReference") != std::string::npos);
    }

    // Module unload removes it from `modules`
    {
        wdbg::ByteWriter w;
        w.WriteU32(100);
        w.WriteU64(mod.baseAddress);
        w.WriteU32(mod.imageSize);
        client.EmitAgentEvent(wdbg::MsgType::EvtModuleUnload, w);
    }
    // Synchronize event queue via a second stopped event
    client.EmitAgentEvent(wdbg::MsgType::EvtStopped, MakeStoppedPayload(s0));
    CHECK(f.server.GetTransport().WaitForEvent("stopped", stopEv, 1));
    wdbg::Json modResp2 = f.Request("modules");
    CHECK(modResp2["success"].AsBool());
    CHECK(modResp2["body"]["modules"].AsArray().empty());
}

// -----------------------------------------------------------------------------
// Profiler Unit Tests (Track B — HANDOFF §8.6, §8.8)
// -----------------------------------------------------------------------------

void TestProfiler_ClassifierAndPlugInBuckets() {
    using namespace wdbg::prof;
    std::vector<wdbg::ModuleInfo> mods;

    wdbg::ModuleInfo d3d{};
    d3d.pid = 10;
    d3d.baseAddress = 0x7FF800000000ULL;
    d3d.imageSize = 0x20000;
    d3d.dllName = "d3d12.dll";
    d3d.codeRanges = {
        {0x1000, 0x8000, wdbg::CodeKind::Arm64EC},
        {0x9000, 0x10000, wdbg::CodeKind::X64},
    };
    mods.push_back(d3d);

    wdbg::ModuleInfo fex{};
    fex.pid = 10;
    fex.baseAddress = 0x7F0000000000ULL;
    fex.imageSize = 0x10000;
    fex.dllName = "libFEXCore.so";
    mods.push_back(fex);

    wdbg::ModuleInfo vk{};
    vk.pid = 10;
    vk.baseAddress = 0x7F1000000000ULL;
    vk.imageSize = 0x10000;
    vk.dllName = "vulkan.adreno.so";
    mods.push_back(vk);

    wdbg::ModuleInfo wineVkDll{};
    wineVkDll.pid = 10;
    wineVkDll.baseAddress = 0x7F1500000000ULL;
    wineVkDll.imageSize = 0x10000;
    wineVkDll.dllName = "winevulkan.dll";
    mods.push_back(wineVkDll);

    wdbg::ModuleInfo wineVkSo{};
    wineVkSo.pid = 10;
    wineVkSo.baseAddress = 0x7F1800000000ULL;
    wineVkSo.imageSize = 0x10000;
    wineVkSo.dllName = "winevulkan.so";
    mods.push_back(wineVkSo);

    wdbg::ModuleInfo wineSo{};
    wineSo.pid = 10;
    wineSo.baseAddress = 0x7F2000000000ULL;
    wineSo.imageSize = 0x10000;
    wineSo.dllName = "ntdll.so";
    mods.push_back(wineSo);

    // Base x64 table: kernel (x64 + arm64 Linux linear map), PE CodeKind, exact range boundaries, unknown outside
    auto baseCls = ClassifierTable::CreateX64Base();
    wdbg::CodeKind kOut = wdbg::CodeKind::Arm64;
    CHECK(baseCls.Classify(10, 0xFFFFF80001000000ULL, "ntoskrnl", mods, &kOut) == EcBucket::Kernel);
    CHECK(kOut == wdbg::CodeKind::X64);  // does not force Arm64 on x64
    CHECK(baseCls.Classify(10, 0xFFFF000008000000ULL, "el1_irq", mods) == EcBucket::Kernel);
    // Exact module range boundaries: [base, base + imageSize)
    CHECK(baseCls.Classify(10, d3d.baseAddress + 0x1000, "Draw", mods) == EcBucket::NativeArm64EC);
    CHECK(baseCls.Classify(10, d3d.baseAddress + 0x8FFF, "DrawEnd", mods) == EcBucket::NativeArm64EC);
    CHECK(baseCls.Classify(10, d3d.baseAddress + 0x9000, "LegacyX64", mods) == EcBucket::X64Pe);
    CHECK(baseCls.Classify(10, d3d.baseAddress + d3d.imageSize - 1, "Tail", mods) == EcBucket::X64Pe);
    CHECK(baseCls.Classify(10, d3d.baseAddress + d3d.imageSize, "PastEnd", mods) == EcBucket::Unknown);
    CHECK(baseCls.Classify(10, 0x0000000050001000ULL, "", mods) == EcBucket::Unknown);

    // ResolvedFrame::codeKind hint is honored when module has no codeRanges
    ResolvedFrame hintFr{wineVkDll.baseAddress + 0x100, 10, "winevulkan.dll", "vkCmdDraw", "", 0,
                         EcBucket::Unknown, wdbg::CodeKind::Arm64EC};
    CHECK(baseCls.ClassifyFrame(hintFr, 10, mods) == EcBucket::NativeArm64EC);

    // Plug-in ARM64EC table: thunks (NOT #native body!), Wine rules before GPU driver, FEX JIT
    auto ecCls = ClassifierTable::CreateWithArm64EcRules();
    CHECK(ecCls.Classify(10, d3d.baseAddress + 0x2000, "$ientry_thunk$Draw", mods) == EcBucket::EcThunk);
    CHECK(ecCls.Classify(10, d3d.baseAddress + 0x2000, "__os_arm64x_check_icall", mods) == EcBucket::EcThunk);
    CHECK(ecCls.Classify(10, d3d.baseAddress + 0x2000, "#DrawNativeBody", mods) == EcBucket::NativeArm64EC);
    CHECK(ecCls.Classify(10, fex.baseAddress + 0x100, "FEX::Run", mods) == EcBucket::EmulatorRuntime);
    CHECK(ecCls.Classify(10, wineVkDll.baseAddress + 0x100, "vkQueueSubmit", mods) == EcBucket::WinePe);
    CHECK(ecCls.Classify(10, wineVkSo.baseAddress + 0x100, "wine_vkQueueSubmit", mods) == EcBucket::WineUnix);
    CHECK(ecCls.Classify(10, vk.baseAddress + 0x100, "vkQueueSubmit", mods) == EcBucket::GpuDriver);
    CHECK(ecCls.Classify(10, wineSo.baseAddress + 0x100, "unix_call", mods) == EcBucket::WineUnix);
    CHECK(ecCls.Classify(10, 0x0000000050001000ULL, "", mods) == EcBucket::FexJit);
}

void TestProfiler_AggregateHotspotsRecursionAndMetrics() {
    using namespace wdbg::prof;
    ProfileSessionData s{};
    s.targetName = "test_host.exe";
    s.sampleRateHz = 1000;
    s.threads.push_back(ProfThreadInfo{10, 100, 0, 0, 0, "Render"});
    s.threads.push_back(ProfThreadInfo{10, 101, 0, 0, 0, "Waiter"});

    ResolvedFrame mainFr{0x140001000ULL, 10, "test_host.exe", "main", "test_host.cpp", 10, EcBucket::X64Pe};
    ResolvedFrame hotA{0x7FF800001000ULL, 10, "d3d12.dll", "ProfHotA", "fake_d3d12.cpp", 710, EcBucket::NativeArm64EC};
    ResolvedFrame hotAInl{0x7FF800001010ULL, 10, "d3d12.dll", "ProfHotA", "inline_helper.hpp", 10, EcBucket::NativeArm64EC};
    ResolvedFrame hotB{0x7FF800002000ULL, 10, "d3d12.dll", "ProfHotB", "fake_d3d12.cpp", 720, EcBucket::X64Pe};

    // 25 samples in ProfHotA (fake_d3d12.cpp:710) + 5 samples inlined into inline_helper.hpp:10
    // Recursive stack {hotA, hotB, hotA, hotB, mainFr}: neither ProfHotA nor edge hotB->hotA may double-count!
    for (int i = 0; i < 30; ++i) {
        ProfSample ps{};
        ps.pid = 10; ps.tid = 100; ps.weightNs = 1000000ULL; ps.cpuCluster = 2;
        ps.counters = {
            {static_cast<uint16_t>(CounterKind::CpuCycles), 1000},
            {static_cast<uint16_t>(CounterKind::Instructions), 2500},
            {static_cast<uint16_t>(CounterKind::L1dCacheRefill), 10},
            {static_cast<uint16_t>(CounterKind::L1iTlbRefill), 5},
            {static_cast<uint16_t>(CounterKind::L1dTlbRefill), 25},
        };
        const ResolvedFrame& leaf = (i < 25) ? hotA : hotAInl;
        ps.frames = {leaf, hotB, hotA, hotB, mainFr};
        s.samples.push_back(std::move(ps));
    }
    // 10 samples in ProfHotB with NO counters -> pmuByCluster MUST stay empty!
    for (int i = 0; i < 10; ++i) {
        ProfSample ps{};
        ps.pid = 10; ps.tid = 100; ps.weightNs = 1000000ULL; ps.cpuCluster = 0;
        ps.frames = {hotB, mainFr};
        s.samples.push_back(std::move(ps));
    }
    // 6 explicit "futex" + 3 leaf-frame-classified "gpu" off-CPU samples + 1 on-CPU sample on Waiter
    for (int i = 0; i < 6; ++i) {
        ProfSample ps{};
        ps.pid = 10; ps.tid = 101; ps.weightNs = 1000000ULL; ps.isOffCpu = true; ps.waitReason = "futex";
        s.samples.push_back(std::move(ps));
    }
    for (int i = 0; i < 3; ++i) {
        ProfSample ps{};
        ps.pid = 10; ps.tid = 101; ps.weightNs = 1000000ULL; ps.isOffCpu = true;
        ps.frames = {ResolvedFrame{0x7F1000000100ULL, 10, "kgsl.so", "kgsl_ioctl_wait", "", 0, EcBucket::GpuDriver}};
        s.samples.push_back(std::move(ps));
    }
    {
        ProfSample ps{};
        ps.pid = 10; ps.tid = 101; ps.weightNs = 1000000ULL; ps.isOffCpu = false;
        ps.frames = {hotB};
        s.samples.push_back(std::move(ps));
    }

    auto rep = AggregateProfile(s);
    CHECK(rep.totalSamples == 50);
    CHECK(rep.onCpuSamples == 41);
    CHECK(rep.offCpuSamples == 9);
    CHECK(rep.hotspots.size() == 3);

    // Exact hotspot checks: ProfHotA (30 self, 30 total), ProfHotB (11 self, 41 total), main (0 self, 40 total)
    CHECK(rep.hotspots[0].functionName == "ProfHotA");
    CHECK(rep.hotspots[0].selfSamples == 30 && rep.hotspots[0].totalSamples == 30);
    CHECK(rep.hotspots[1].functionName == "ProfHotB");
    CHECK(rep.hotspots[1].selfSamples == 11 && rep.hotspots[1].totalSamples == 41);
    CHECK(rep.hotspots[1].pmuByCluster.empty());  // no counters -> no empty PMU block!
    CHECK(rep.hotspots[2].functionName == "main");
    CHECK(rep.hotspots[2].selfSamples == 0 && rep.hotspots[2].totalSamples == 40);

    // Per-cluster IPC & TLB MPKI on cluster 2: IPC=2.5, L1D=4.0, L1iTLB=2.0, L1dTLB=10.0; cluster 0 absent!
    CHECK(rep.globalPmuByCluster.size() == 1 && rep.globalPmuByCluster.count(2) == 1);
    const auto& pm2 = rep.hotspots[0].pmuByCluster.at(2);
    CHECK(pm2.Ipc() > 2.499 && pm2.Ipc() < 2.501);
    CHECK(pm2.L1dMpki() > 3.999 && pm2.L1dMpki() < 4.001);
    CHECK(pm2.L1iTlbMpki() > 1.999 && pm2.L1iTlbMpki() < 2.001);
    CHECK(pm2.L1dTlbMpki() > 9.999 && pm2.L1dTlbMpki() < 10.001);

    // Exact bucket breakdown: NativeArm64EC = 30 samples, X64Pe = 11 samples
    CHECK(rep.buckets.size() == 2);
    CHECK(rep.buckets[0].bucket == EcBucket::NativeArm64EC && rep.buckets[0].id == "native_arm64ec" && rep.buckets[0].samples == 30);
    CHECK(rep.buckets[1].bucket == EcBucket::X64Pe && rep.buckets[1].id == "x64_pe" && rep.buckets[1].samples == 11);

    // Call edge dedup: d3d12.dll!ProfHotB -> d3d12.dll!ProfHotA appeared twice per recursive stack, MUST equal 30 (<= 100%)!
    bool sawBtoA = false;
    for (const auto& e : rep.callEdges) {
        CHECK(e.samples <= rep.onCpuSamples);
        if (e.caller == "d3d12.dll!ProfHotB" && e.callee == "d3d12.dll!ProfHotA") {
            sawBtoA = true;
            CHECK(e.samples == 30);
        }
    }
    CHECK(sawBtoA);

    // Line heat keyed by (sourceFile, line): fake_d3d12.cpp:710 (25/41) & inline_helper.hpp:10 (5/41) stay separate!
    CHECK(rep.fileLineHeatPct.at("fake_d3d12.cpp").at(710) > 60.9 && rep.fileLineHeatPct.at("fake_d3d12.cpp").at(710) < 61.1);
    CHECK(rep.fileLineHeatPct.at("inline_helper.hpp").at(10) > 12.1 && rep.fileLineHeatPct.at("inline_helper.hpp").at(10) < 12.3);
    CHECK(rep.fileLineHeatPct.at("fake_d3d12.cpp").count(10) == 0);

    // Off-CPU topWaits: futex = 6 samples, gpu (from leaf frame) = 3 samples
    CHECK(rep.topWaits.size() == 2);
    CHECK(rep.topWaits[0].reason == "futex" && rep.topWaits[0].samples == 6);
    CHECK(rep.topWaits[1].reason == "gpu" && rep.topWaits[1].samples == 3);
}

void TestProfiler_ExportValkProfAndSummaryJson() {
    using namespace wdbg::prof;
    ProfileSessionData s{};
    s.targetName = "SimpleTri12.exe";
    s.agentBuild = "arm64ec";
    s.hostDesc = "Android Winlator";
    s.nativeMachine = "arm64";
    s.sampleRateHz = 1000;
    s.startTimeNs = 1000000ULL;
    wdbg::ModuleInfo mod{};
    mod.pid = 42; mod.baseAddress = 0x7FF800000000ULL; mod.imageSize = 0x10000;
    mod.dllName = "d3d12.dll"; mod.pdbPath = "d3d12.pdb";
    mod.codeRanges = {{0x1000, 0x4000, wdbg::CodeKind::Arm64EC}};
    s.modules.push_back(mod);
    s.threads.push_back(ProfThreadInfo{42, 420, 0, 0, 0, "Main"});

    // Deliberately push out-of-order timestamps + an off-CPU wait sample to verify sorting & timeline spans!
    ProfSample sLate{};
    sLate.pid = 42; sLate.tid = 420; sLate.timestampNs = 4000000ULL; sLate.weightNs = 2000000ULL;  // 2.0 ms
    sLate.frames = {
        ResolvedFrame{0x7FF800001000ULL, 42, "d3d12.dll", "Draw", "d3d12_proxy.cpp", 463, EcBucket::NativeArm64EC},
        ResolvedFrame{0x140001000ULL, 42, "SimpleTri12.exe", "main", "main.cpp", 20, EcBucket::X64Pe},
    };
    ProfSample sEarly = sLate;
    sEarly.timestampNs = 2000000ULL;
    sEarly.weightNs = 1000000ULL;  // 1.0 ms
    ProfSample sWait{};
    sWait.pid = 42; sWait.tid = 420; sWait.timestampNs = 3000000ULL; sWait.weightNs = 1000000ULL;
    sWait.isOffCpu = true; sWait.waitReason = "futex";
    s.samples = {sLate, sWait, sEarly};

    auto rep = AggregateProfile(s);
    wdbg::Json sumJson = ExportSummaryJson(s, rep);
    CHECK(sumJson["schema"].AsString() == "valkyrie-prof-summary-v1");
    CHECK(sumJson["hotspots"].AsArray().size() == 2);
    CHECK(sumJson["ecBreakdown"].AsArray().size() == 1);
    CHECK(sumJson["ecBreakdown"].AsArray()[0].Find("id")->AsString() == "native_arm64ec");
    CHECK(sumJson["callEdges"].AsArray().size() == 1);
    CHECK(sumJson["topWaits"].AsArray().size() == 1);
    CHECK(sumJson["topWaits"].AsArray()[0].Find("reason")->AsString() == "futex");
    CHECK(sumJson.Find("globalPmu") == nullptr);  // no counters -> omitted!
    std::string txt = ExportSummaryText(s, rep);
    CHECK(txt.find("SimpleTri12.exe") != std::string::npos);
    CHECK(txt.find("d3d12.dll!Draw") != std::string::npos);

    // Native valkprof-v1 JSON for Visual Studio ValkyrieProf tool window + editor heat margin
    wdbg::Json vp = ExportValkProfJson(s);
    CHECK(vp["schema"].AsString() == "valkprof-v1");
    CHECK(vp["meta"]["target"].AsString() == "SimpleTri12.exe");
    CHECK(vp["meta"]["onCpuSamples"].AsInt() == 2);
    CHECK(vp["meta"]["offCpuSamples"].AsInt() == 1);
    CHECK(vp["meta"]["durationMs"].AsDouble() == 5.0);
    CHECK(vp.Find("globalPmu") == nullptr);

    // EC breakdown carries hex colors for WPF rendering
    const auto& ecArr = vp["ecBreakdown"].AsArray();
    CHECK(ecArr.size() == 1);
    CHECK(ecArr[0].Find("id")->AsString() == "native_arm64ec");
    CHECK(ecArr[0].Find("color")->AsString() == "#00BFA5");

    // Source-line heat table for VS Editor Heat Margin
    const auto& heat = vp["lineHeat"].AsArray();
    CHECK(heat.size() == 1);
    CHECK(heat[0].Find("file")->AsString() == "d3d12_proxy.cpp");
    const auto& hlines = heat[0].Find("lines")->AsArray();
    CHECK(hlines.size() == 1 && hlines[0].Find("line")->AsInt() == 463 && hlines[0].Find("selfSamples")->AsInt() == 2);
    CHECK(hlines[0].Find("selfPct")->AsDouble() == 100.0);

    // Top-down Flame Graph trie: root(2) -> main(2, self=0) -> Draw(2, self=2)
    auto& fg = vp["flameGraph"];
    CHECK(fg["samples"].AsInt() == 2);
    CHECK(fg["children"].AsArray().size() == 1);
    const auto& mainNode = fg["children"].AsArray()[0];
    CHECK(mainNode.Find("name")->AsString() == "main" && mainNode.Find("samples")->AsInt() == 2 &&
          mainNode.Find("selfSamples")->AsInt() == 0);
    const auto& drawNode = mainNode.Find("children")->AsArray()[0];
    CHECK(drawNode.Find("name")->AsString() == "Draw" && drawNode.Find("samples")->AsInt() == 2 &&
          drawNode.Find("selfSamples")->AsInt() == 2 && drawNode.Find("pct")->AsDouble() == 100.0);

    // Per-thread time-sorted timeline spans: Draw [1..2ms], Wait futex [2..3ms], Draw [3..5ms]
    const auto& threads = vp["threads"].AsArray();
    CHECK(threads.size() == 1);
    const auto& spans = threads[0].Find("spans")->AsArray();
    CHECK(spans.size() == 3);
    CHECK(!spans[0].Find("isOffCpu")->AsBool() && spans[0].Find("startMs")->AsDouble() == 1.0 &&
          spans[0].Find("endMs")->AsDouble() == 2.0 && spans[0].Find("label")->AsString() == "Draw");
    CHECK(spans[1].Find("isOffCpu")->AsBool() && spans[1].Find("startMs")->AsDouble() == 2.0 &&
          spans[1].Find("endMs")->AsDouble() == 3.0 && spans[1].Find("label")->AsString() == "futex");
    CHECK(!spans[2].Find("isOffCpu")->AsBool() && spans[2].Find("startMs")->AsDouble() == 3.0 &&
          spans[2].Find("endMs")->AsDouble() == 5.0);
}

void TestProfiler_ValkProfFlameTrieAndTimelineCoalescing() {
    using namespace wdbg::prof;
    ProfileSessionData s{};
    s.targetName = "test_host.exe";
    s.agentBuild = "x64";
    s.nativeMachine = "x64";
    s.startTimeNs = 0;

    ResolvedFrame mainFr{0x140001000ULL, 10, "test_host.exe", "main", "test_host.cpp", 10, EcBucket::X64Pe};
    ResolvedFrame hotA{0x7FF800001000ULL, 10, "fake_d3d12.dll", "ProfHotA", "fake_d3d12.cpp", 710, EcBucket::X64Pe};
    ResolvedFrame hotB{0x7FF800002000ULL, 10, "fake_d3d12.dll", "ProfHotB", "fake_d3d12.cpp", 720, EcBucket::X64Pe};

    // 3 contiguous 1ms samples in ProfHotA (coalesce into one [0..3ms] span) + 1 sample in ProfHotB ([3..4ms])
    for (uint64_t i = 0; i < 3; ++i) {
        ProfSample ps{};
        ps.pid = 10; ps.tid = 100; ps.timestampNs = i * 1000000ULL; ps.weightNs = 1000000ULL;
        ps.frames = {hotA, mainFr};
        s.samples.push_back(std::move(ps));
    }
    {
        ProfSample ps{};
        ps.pid = 10; ps.tid = 100; ps.timestampNs = 3000000ULL; ps.weightNs = 1000000ULL;
        ps.frames = {hotB, mainFr};
        s.samples.push_back(std::move(ps));
    }

    auto cls = SelectClassifier(s);
    wdbg::Json vp = ExportValkProfJson(s, &cls);
    const auto& mainChildren = vp["flameGraph"]["children"].AsArray()[0].Find("children")->AsArray();
    CHECK(mainChildren.size() == 2);
    // Heaviest child first: ProfHotA (3 samples, 75%) before ProfHotB (1 sample, 25%)
    CHECK(mainChildren[0].Find("name")->AsString() == "ProfHotA" && mainChildren[0].Find("samples")->AsInt() == 3 &&
          mainChildren[0].Find("pct")->AsDouble() == 75.0);
    CHECK(mainChildren[1].Find("name")->AsString() == "ProfHotB" && mainChildren[1].Find("samples")->AsInt() == 1 &&
          mainChildren[1].Find("pct")->AsDouble() == 25.0);

    // Adjacent ProfHotA samples coalesced into [0..3ms], followed by ProfHotB [3..4ms]
    const auto& spans = vp["threads"].AsArray()[0].Find("spans")->AsArray();
    CHECK(spans.size() == 2);
    CHECK(spans[0].Find("label")->AsString() == "ProfHotA" && spans[0].Find("startMs")->AsDouble() == 0.0 &&
          spans[0].Find("endMs")->AsDouble() == 3.0);
    CHECK(spans[1].Find("label")->AsString() == "ProfHotB" && spans[1].Find("startMs")->AsDouble() == 3.0 &&
          spans[1].Find("endMs")->AsDouble() == 4.0);
}

void TestProfiler_ClassifierSelectionSoNamesAndWaitReasons() {
    using namespace wdbg::prof;
    // Classifier rules follow the host machine: an x64 agent under FEX on an ARM64 phone gets the ARM64 rules.
    auto mk = [](const char* build, const char* machine, const char* host) {
        ProfileSessionData s{};
        s.agentBuild = build;
        s.nativeMachine = machine;
        s.hostDesc = host;
        return s;
    };
    CHECK(SessionOnArm64Host(mk("x64", "arm64", "")));
    CHECK(!SessionOnArm64Host(mk("x64", "x64", "")));
    CHECK(SessionOnArm64Host(mk("arm64ec", "", "")));
    CHECK(SessionOnArm64Host(mk("x64", "", "x64 build (emulated) on Wine 9.0 (Linux, ARM64 host)")));
    CHECK(!SessionOnArm64Host(mk("x64", "", "Windows 11")));
    const std::vector<wdbg::ModuleInfo> none;
    CHECK(SelectClassifier(mk("x64", "arm64", "")).Classify(10, 0x50001000ULL, "", none) == EcBucket::FexJit);
    CHECK(SelectClassifier(mk("x64", "x64", "")).Classify(10, 0x50001000ULL, "", none) == EcBucket::Unknown);
    CHECK(SelectClassifier(mk("x64", "x64", ""), /*forceArm64Rules=*/true).Classify(10, 0x50001000ULL, "", none) ==
          EcBucket::FexJit);

    // Versioned ELF names and full paths (simpleperf / maps importers).
    CHECK(detail::IsUnixSharedObject("libvulkan.so.1"));
    CHECK(detail::IsUnixSharedObject("libc.so"));
    CHECK(detail::IsUnixSharedObject("libfoo.so.1.2.3"));
    CHECK(!detail::IsUnixSharedObject("fake_d3d12.dll"));
    CHECK(!detail::IsUnixSharedObject("lib.solid"));
    CHECK(!detail::IsUnixSharedObject("libx.so.beta"));
    CHECK(!detail::IsUnixSharedObject(".so"));
    CHECK(detail::ModuleBaseNameLower("/System/Lib64/LibVulkan.so.1") == "libvulkan.so.1");
    CHECK(detail::ModuleBaseNameLower("C:\\windows\\system32\\NTDLL.dll") == "ntdll.dll");
    std::vector<wdbg::ModuleInfo> mods;
    auto add = [&](uint64_t base, const char* name) {
        wdbg::ModuleInfo m{};
        m.pid = 10; m.baseAddress = base; m.imageSize = 0x10000; m.dllName = name;
        mods.push_back(m);
    };
    add(0x7F0000000000ULL, "/vendor/lib64/hw/vulkan.adreno.so");
    add(0x7F1000000000ULL, "/system/lib64/libvulkan.so.1");
    add(0x7F2000000000ULL, "/usr/lib/wine/aarch64-unix/ntdll.so");
    add(0x7F3000000000ULL, "/apex/com.android.runtime/lib64/bionic/libc.so.6");
    add(0x7F4000000000ULL, "/usr/lib/libwine.so.1");
    auto ec = ClassifierTable::CreateWithArm64EcRules();
    CHECK(ec.Classify(10, 0x7F0000000100ULL, "", mods) == EcBucket::GpuDriver);
    CHECK(ec.Classify(10, 0x7F1000000100ULL, "", mods) == EcBucket::GpuDriver);
    CHECK(ec.Classify(10, 0x7F2000000100ULL, "", mods) == EcBucket::WineUnix);
    CHECK(ec.Classify(10, 0x7F3000000100ULL, "", mods) == EcBucket::WineUnix);
    CHECK(ec.Classify(10, 0x7F4000000100ULL, "", mods) == EcBucket::WineUnix);

    // Off-CPU reasons come from the first frames below the scheduler (a simpleperf leaf is `__schedule`).
    auto wait = [](std::vector<const char*> fns) {
        ProfSample s{};
        s.isOffCpu = true;
        for (const char* f : fns) s.frames.push_back(ResolvedFrame{0x1000, 10, "", f});
        return detail::ClassifyWaitReason(s);
    };
    CHECK(wait({"__schedule", "schedule_timeout", "kgsl_wait_event", "kgsl_ioctl"}) == "gpu");
    CHECK(wait({"__schedule", "schedule", "futex_wait_queue", "do_futex"}) == "futex");
    CHECK(wait({"__schedule", "anon_pipe_read", "vfs_read", "wine_server_call"}) == "wineserver");
    CHECK(wait({"__schedule", "do_epoll_wait", "__arm64_sys_epoll_pwait"}) == "do_epoll_wait");
    CHECK(wait({"__schedule", "schedule"}) == "wait");
    CHECK(wait({}) == "wait");
    ProfSample tagged{};
    tagged.waitReason = "Event";
    tagged.frames.push_back(ResolvedFrame{0x1000, 10, "", "futex_wait"});
    CHECK(detail::ClassifyWaitReason(tagged) == "Event");  // an importer-supplied reason wins
}

void TestSymbols_WorktreePathSuffixMatching() {
    // Pure helper: longest trailing path-component suffix match across worktrees
    CHECK(wdbg::CountMatchingPathSuffixComponents(
              "C:\\wtA\\src\\d3d12\\Foo.cpp", "C:\\wtA\\src\\d3d12\\Foo.cpp") == 5);
    CHECK(wdbg::CountMatchingPathSuffixComponents(
              "C:\\wtA\\src\\d3d12\\Foo.cpp", "D:\\other\\wtB\\src\\d3d12\\Foo.cpp") == 3);
    CHECK(wdbg::CountMatchingPathSuffixComponents(
              "C:\\wtA\\src\\d3d12\\Foo.cpp", "D:\\other\\wtB\\src\\dxgi\\Foo.cpp") == 1);
    CHECK(wdbg::CountMatchingPathSuffixComponents(
              "c:/wtA/Src/D3D12/foo.cpp", "D:\\alt\\src\\d3d12\\Foo.cpp") == 3);
    CHECK(wdbg::CountMatchingPathSuffixComponents(
              "C:\\wtA\\src\\d3d12\\Foo.cpp", "C:\\wtA\\src\\d3d12\\Bar.cpp") == 0);

    // Adapter DAP annotation: when a BP binds via worktree path suffix, message notes the PDB path
    AdapterFixture f;
    f.InitializeAndLaunch();
    auto& sym = f.server.GetSymbols();
    sym.AddSourceLine("D:\\wt2\\src\\d3d12\\Foo.cpp", 42, 100, 0x180004200ULL, 42,
                      "C:\\wt1\\src\\d3d12\\Foo.cpp", /*viaPathSuffix=*/true);

    wdbg::Json args = wdbg::Json::MakeObject();
    wdbg::Json src = wdbg::Json::MakeObject();
    src["path"] = std::string("D:\\wt2\\src\\d3d12\\Foo.cpp");
    args["source"] = std::move(src);
    wdbg::Json bps = wdbg::Json::MakeArray();
    wdbg::Json bp = wdbg::Json::MakeObject();
    bp["line"] = 42;
    bps.PushBack(std::move(bp));
    args["breakpoints"] = std::move(bps);

    auto resp = f.Request("setBreakpoints", args);
    CHECK(resp["success"].AsBool());
    const auto& arr = resp["body"]["breakpoints"].AsArray();
    CHECK(arr.size() == 1);
    CHECK(arr[0].Find("verified")->AsBool());
    CHECK(arr[0].Find("message")->AsString() == "bound via path suffix: C:\\wt1\\src\\d3d12\\Foo.cpp");
}

void TestProfiler_SessionSamplingSuspendBalanceAndBatching() {
    using namespace wdbg;

    // 1. Protocol v5 wire round-trip (ProfConfig, ProfThread, ProfSample with full X64Regs x87/MM, ProfStatus)
    {
        ProfConfigWire cfg{};
        cfg.pid = 0;
        cfg.exePath = "C:\\test\\game.exe";
        cfg.args = "--prof hot";
        cfg.cwd = "C:\\test";
        cfg.sampleRateHz = 1000;
        cfg.stackBytesPerSample = 4096;
        cfg.sourceFlags = kProfSourceTimer | kProfSourceOffCpu;
        cfg.maxDurationMs = 2000;
        cfg.counterIds = {1, 2, 3};

        ProfSampleWire sw{};
        sw.timestampNs = 123456789ULL;
        sw.weightNs = 1000000ULL;
        sw.pid = 42;
        sw.tid = 101;
        sw.unixTid = 999;
        sw.cpu = 5;
        sw.cpuCluster = 2;
        sw.source = 1;
        sw.codeKind = static_cast<uint8_t>(CodeKind::Arm64EC);
        sw.flags = kProfSampleHasRegs | kProfSampleOffCpu;
        sw.waitReason = "event";
        sw.regs.rip = 0x7FF800002000ULL;
        sw.regs.rsp = 0xA00000ULL;
        sw.regs.x87Low[0] = 0xDEADBEEF12345678ULL; // ARM64EC lr slot (§8.8 Contract #2)
        sw.regs.x87High[3] = 0xCAFEu;
        sw.stackBaseVa = 0xA00000ULL;
        sw.stackBytes = {0x11, 0x22, 0x33, 0x44};
        sw.counters = {{1, 5000}, {2, 9000}};

        ProfThreadWire tw{42, 101, 999, 0xA10000ULL, 0xA00000ULL, "MainRenderThread"};
        ProfStatusWire st{ProfStatusState::Exited, 42, 0, 1234, 2, "target exited"};

        ByteWriter bw;
        bw.WriteProfConfig(cfg);
        bw.WriteProfThread(tw);
        bw.WriteProfSample(sw);
        bw.WriteProfStatus(st);

        ByteReader br(bw.Data());
        ProfConfigWire cfg2{};
        ProfThreadWire tw2{};
        ProfSampleWire sw2{};
        ProfStatusWire st2{};
        CHECK(br.ReadProfConfig(cfg2));
        CHECK(br.ReadProfThread(tw2));
        CHECK(br.ReadProfSample(sw2));
        CHECK(br.ReadProfStatus(st2));
        CHECK(br.Remaining() == 0);
        CHECK(cfg2.exePath == cfg.exePath && cfg2.counterIds.size() == 3);
        CHECK(tw2.name == "MainRenderThread" && tw2.unixTid == 999);
        CHECK(sw2.regs.x87Low[0] == 0xDEADBEEF12345678ULL && sw2.regs.x87High[3] == 0xCAFEu);
        CHECK(sw2.stackBytes.size() == 4 && sw2.counters.size() == 2 && sw2.waitReason == "event");
        CHECK(st2.state == ProfStatusState::Exited && st2.totalSamples == 1234 && st2.droppedSamples == 2);
    }

    // 2. ProfilerSessionT<TestX64AgentTraits>: monitor-mode launch, suspend/resume balance, batching, off-CPU
    std::mutex evMtx;
    std::vector<ModuleInfo> seenMods;
    std::vector<ProfSampleWire> seenSamples;
    std::vector<ProfStatusWire> seenStatuses;

    ProfilerSessionT<TestX64AgentTraits> prof([&](MsgType type, const std::vector<uint8_t>& payload) {
        std::lock_guard<std::mutex> lk(evMtx);
        ByteReader r(payload);
        if (type == MsgType::EvtProfModules) {
            uint32_t pid = 0, cnt = 0;
            if (r.ReadU32(pid) && r.ReadU32(cnt)) {
                for (uint32_t i = 0; i < cnt; ++i) {
                    ModuleInfo m{};
                    if (r.ReadModuleInfo(m)) seenMods.push_back(std::move(m));
                }
            }
        } else if (type == MsgType::EvtProfSamples) {
            uint32_t cnt = 0;
            if (r.ReadU32(cnt)) {
                for (uint32_t i = 0; i < cnt; ++i) {
                    ProfSampleWire s{};
                    if (r.ReadProfSample(s)) seenSamples.push_back(std::move(s));
                }
            }
        } else if (type == MsgType::EvtProfStatus) {
            ProfStatusWire st{};
            if (r.ReadProfStatus(st)) seenStatuses.push_back(std::move(st));
        }
    });

    auto& backend = prof.GetBackend();
    backend.SetNextLaunchPid(555);

    ModuleInfo ecMod{};
    ecMod.pid = 555;
    ecMod.baseAddress = 0x7FF800000000ULL;
    ecMod.imageSize = 0x10000;
    ecMod.dllName = "fake_d3d12.dll";
    ecMod.codeRanges = {{0x1000, 0x8000, CodeKind::Arm64EC}};
    backend.RegisterModule(555, ecMod);
    backend.WriteRawMemory(555, 0xA00000ULL, {0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44});

    X64Regs regsActive{};
    regsActive.rip = 0x7FF800002000ULL;
    regsActive.rsp = 0xA00000ULL;
    regsActive.x87Low[0] = 0xCAFEBABE11223344ULL;
    backend.AddMockProfileThread(555, 101, ProfThreadWire{555, 101, 0, 0xA01000ULL, 0x9FF000ULL, "RenderThread"},
                                 regsActive, /*cyclesPerQuery=*/5000000);  // a running thread: millions/interval

    X64Regs regsWait{};
    regsWait.rip = 0x7FF800003000ULL;
    regsWait.rsp = 0xA00000ULL;
    backend.AddMockProfileThread(555, 102, ProfThreadWire{555, 102, 0, 0xA01000ULL, 0x9FF000ULL, "WaitThread"},
                                 regsWait, /*cyclesPerQuery=*/0);
    // Prime WaitThread with non-zero initial cycles so cyclesWork=true and delta==0 is detected as off-CPU
    backend.SetMockThreadCyclesStep(102, 100);

    // Reject self-profiling
    {
        ProfConfigWire selfCfg{};
        selfCfg.pid = backend.CurrentProcessId();
        uint32_t outPid = 0;
        std::string err;
        CHECK(!prof.Start(selfCfg, outPid, err));
    }

    ProfConfigWire startCfg{};
    startCfg.pid = 0;
    startCfg.exePath = "test_host.exe";
    startCfg.sampleRateHz = 500;
    startCfg.stackBytesPerSample = 64;
    startCfg.sourceFlags = kProfSourceTimer | kProfSourceOffCpu;

    uint32_t launchedPid = 0;
    std::string err;
    CHECK(prof.Start(startCfg, launchedPid, err));
    CHECK(launchedPid == 555);

    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    // WaitThread now blocks. B51: each suspend still costs a waiting thread a few thousand cycles (the suspend APC;
    // ~10k measured for an idle thread-pool worker), so "unchanged cycles" alone misses it.
    backend.SetMockThreadCyclesStep(102, 10000);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    // Monitor-mode GetModules, GetThreads, ReadMemory all work without DEBUG_PROCESS
    std::vector<ModuleInfo> mods;
    std::vector<ProfThreadWire> threads;
    std::vector<uint8_t> mem;
    CHECK(prof.GetModules(555, mods) && mods.size() == 1 && mods[0].dllName == "fake_d3d12.dll");
    CHECK(prof.GetThreads(555, threads) && threads.size() == 2);
    CHECK(prof.ReadMemory(555, 0xA00000ULL, 4, mem) && mem.size() == 4 && mem[0] == 0xAA);

    uint64_t total = 0, dropped = 0;
    CHECK(prof.Stop(555, true, total, dropped));
    CHECK(total >= 10 && dropped == 0);
    // Strict suspend/resume balance guarantee
    CHECK(backend.GetSuspendCount(101) == 0);
    CHECK(backend.GetSuspendCount(102) == 0);

    std::lock_guard<std::mutex> lk(evMtx);
    CHECK(!seenMods.empty() && seenMods[0].dllName == "fake_d3d12.dll");
    CHECK(seenSamples.size() == total);

    bool sawActiveOnCpu = false;
    bool sawActiveOffCpu = false;
    bool sawWaitOffCpu = false;
    bool sawArm64EcRegsAndStack = false;
    for (const auto& s : seenSamples) {
        if (s.tid == 101 && (s.flags & kProfSampleOffCpu) == 0) {
            sawActiveOnCpu = true;
            if (s.codeKind == static_cast<uint8_t>(CodeKind::Arm64EC) &&
                s.regs.x87Low[0] == 0xCAFEBABE11223344ULL &&
                s.stackBytes.size() >= 4 && s.stackBytes[0] == 0xAA) {
                sawArm64EcRegsAndStack = true;
            }
        }
        if (s.tid == 101 && (s.flags & kProfSampleOffCpu) != 0) {
            sawActiveOffCpu = true;
        }
        if (s.tid == 102 && (s.flags & kProfSampleOffCpu) != 0) {
            sawWaitOffCpu = true;
        }
    }
    CHECK(sawActiveOnCpu);
    CHECK(!sawActiveOffCpu);
    CHECK(sawArm64EcRegsAndStack);
    CHECK(sawWaitOffCpu);
    CHECK(seenStatuses.size() >= 2);
    CHECK(seenStatuses.front().state == ProfStatusState::Running);
    CHECK(seenStatuses.back().state == ProfStatusState::Stopped);
}

// B52: thread discovery (a system-wide Toolhelp snapshot, ~43 ms on a dev PC) ran every 50 ms and starved the sampler
// (1 kHz capture got 60-190 Hz). Refreshes are now paced by their measured cost, so most ticks still sample.
void TestProfiler_SlowThreadDiscoveryDoesNotStarveSamplingB52() {
    using namespace wdbg;
    ProfilerSessionT<TestX64AgentTraits> prof([](MsgType, const std::vector<uint8_t>&) {});
    auto& backend = prof.GetBackend();
    backend.SetNextLaunchPid(556);
    ModuleInfo mod{};
    mod.pid = 556;
    mod.baseAddress = 0x7FF800000000ULL;
    mod.imageSize = 0x10000;
    mod.dllName = "fake_d3d12.dll";
    backend.RegisterModule(556, mod);
    X64Regs regs{};
    regs.rip = 0x7FF800002000ULL;
    regs.rsp = 0xA00000ULL;
    backend.AddMockProfileThread(556, 201, ProfThreadWire{556, 201, 0, 0xA01000ULL, 0x9FF000ULL, "Hot"}, regs, 5000000);
    backend.SetEnumThreadsDelayMs(100);  // slower than the old fixed 50 ms cadence: it refreshed on every tick

    ProfConfigWire cfg{};
    cfg.pid = 0;
    cfg.exePath = "test_host.exe";
    cfg.sampleRateHz = 50;  // the mock's WaitMicros is a coarse sleep_for; 50 Hz keeps the test timer-independent
    cfg.sourceFlags = kProfSourceTimer;
    uint32_t pid = 0;
    std::string err;
    CHECK(prof.Start(cfg, pid, err));
    std::this_thread::sleep_for(std::chrono::milliseconds(1200));
    uint64_t total = 0, dropped = 0;
    CHECK(prof.Stop(556, true, total, dropped));
    // Old cadence: one 100 ms enumeration per sample, <= ~12 samples. Paced: one enumeration, then ~1 sample per tick.
    CHECK(total >= 22);
}

// Helper: builds a minimal valid 64-bit little-endian ELF64 shared object with a PT_LOAD PF_X segment
// and .dynsym / .dynstr containing the given (vaddr, size, name) function symbols.
static std::vector<uint8_t> BuildSyntheticElf64(
    const std::vector<std::tuple<uint64_t, uint64_t, std::string>>& funcs) {
    auto pushU16 = [](std::vector<uint8_t>& v, uint16_t x) {
        uint8_t b[2]; std::memcpy(b, &x, 2); v.insert(v.end(), b, b + 2);
    };
    auto pushU32 = [](std::vector<uint8_t>& v, uint32_t x) {
        uint8_t b[4]; std::memcpy(b, &x, 4); v.insert(v.end(), b, b + 4);
    };
    auto pushU64 = [](std::vector<uint8_t>& v, uint64_t x) {
        uint8_t b[8]; std::memcpy(b, &x, 8); v.insert(v.end(), b, b + 8);
    };

    // Build .dynstr
    std::vector<uint8_t> dynstr = {0};
    std::vector<uint32_t> nameOffs;
    for (const auto& [addr, sz, name] : funcs) {
        nameOffs.push_back(static_cast<uint32_t>(dynstr.size()));
        dynstr.insert(dynstr.end(), name.begin(), name.end());
        dynstr.push_back(0);
    }

    // Build .dynsym (entry 0 = null symbol, 24 bytes each)
    std::vector<uint8_t> dynsym(24, 0);
    for (size_t i = 0; i < funcs.size(); ++i) {
        pushU32(dynsym, nameOffs[i]);
        dynsym.push_back(0x12); // STB_GLOBAL | STT_FUNC
        dynsym.push_back(0);
        pushU16(dynsym, 1);     // st_shndx != 0
        pushU64(dynsym, std::get<0>(funcs[i]));
        pushU64(dynsym, std::get<1>(funcs[i]));
    }

    // Layout: [0..63] Ehdr, [64..119] Phdr (1 PT_LOAD PF_X), [120..] dynsym, dynstr, Shdr[3] (null, dynsym, dynstr)
    std::vector<uint8_t> elf(64 + 56, 0);
    elf[0] = 0x7F; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    uint16_t eType = 3; // ET_DYN
    uint16_t eMachine = 183; // EM_AARCH64
    uint32_t eVersion = 1;
    uint64_t ePhoff = 64;
    uint16_t eEhsize = 64, ePhentsize = 56, ePhnum = 1, eShentsize = 64, eShnum = 3;
    std::memcpy(elf.data() + 16, &eType, 2);
    std::memcpy(elf.data() + 18, &eMachine, 2);
    std::memcpy(elf.data() + 20, &eVersion, 4);
    std::memcpy(elf.data() + 32, &ePhoff, 8);
    std::memcpy(elf.data() + 52, &eEhsize, 2);
    std::memcpy(elf.data() + 54, &ePhentsize, 2);
    std::memcpy(elf.data() + 56, &ePhnum, 2);
    std::memcpy(elf.data() + 58, &eShentsize, 2);
    std::memcpy(elf.data() + 60, &eShnum, 2);

    // PT_LOAD PF_X: p_offset=0x1000, p_vaddr=0x1000 (load bias = 0)
    uint32_t pType = 1, pFlags = 5;
    uint64_t pOff = 0x1000, pVaddr = 0x1000, pSz = 0x10000;
    std::memcpy(elf.data() + 64 + 0, &pType, 4);
    std::memcpy(elf.data() + 64 + 4, &pFlags, 4);
    std::memcpy(elf.data() + 64 + 8, &pOff, 8);
    std::memcpy(elf.data() + 64 + 16, &pVaddr, 8);
    std::memcpy(elf.data() + 64 + 32, &pSz, 8);
    std::memcpy(elf.data() + 64 + 40, &pSz, 8);

    const uint64_t dynsymOff = elf.size();
    elf.insert(elf.end(), dynsym.begin(), dynsym.end());
    const uint64_t dynstrOff = elf.size();
    elf.insert(elf.end(), dynstr.begin(), dynstr.end());
    while (elf.size() % 8 != 0) elf.push_back(0);
    const uint64_t shoff = elf.size();
    std::memcpy(elf.data() + 40, &shoff, 8);

    auto appendShdr = [&](uint32_t shType, uint64_t off, uint64_t sz, uint32_t link, uint64_t entSz) {
        const size_t b = elf.size();
        elf.resize(b + 64, 0);
        std::memcpy(elf.data() + b + 4, &shType, 4);
        std::memcpy(elf.data() + b + 24, &off, 8);
        std::memcpy(elf.data() + b + 32, &sz, 8);
        std::memcpy(elf.data() + b + 40, &link, 4);
        std::memcpy(elf.data() + b + 56, &entSz, 8);
    };
    appendShdr(0, 0, 0, 0, 0);                        // [0] SHT_NULL
    appendShdr(11, dynsymOff, dynsym.size(), 2, 24);  // [1] SHT_DYNSYM -> link 2
    appendShdr(3, dynstrOff, dynstr.size(), 0, 0);    // [2] SHT_STRTAB
    return elf;
}

void TestProfiler_PerfDataReaderPmuGroupsCallchainsAndClusters() {
    using namespace wdbg::prof;
    using namespace wdbg::prof::perf_uapi;

    const uint64_t st = kSampleIdentifier | kSampleIp | kSampleTid | kSampleTime | kSampleCpu |
                        kSamplePeriod | kSampleRead | kSampleCallchain;
    const uint64_t rf = kFormatGroup | kFormatId | kFormatTotalTimeEnabled | kFormatTotalTimeRunning;

    PerfDataBuilder b;
    b.AddAttr(kTypeRaw, 0x11, 1000000, st, rf, "raw-cpu-cycles", {10});
    b.AddAttr(kTypeRaw, 0x08, 0, st, rf, "raw-inst-retired", {11});
    b.AddAttr(kTypeRaw, 0x03, 0, st, rf, "raw-l1d-cache-refill", {12});
    b.AddAttr(kTypeRaw, 0x17, 0, st, rf, "raw-l2d-cache-refill", {13});
    b.AddAttr(kTypeRaw, 0x10, 0, st, rf, "raw-br-mis-pred", {14});
    b.AddAttr(kTypeRaw, 0x23, 0, st, rf, "raw-stall-frontend", {15});
    b.AddAttr(kTypeRaw, 0x24, 0, st, rf, "raw-stall-backend", {16});
    b.AddAttr(kTypeRaw, 0x02, 0, st, rf, "raw-l1i-tlb-refill", {17});
    b.AddAttr(kTypeRaw, 0x05, 0, st, rf, "raw-l1d-tlb-refill", {18});
    b.AddAttr(kTypeTracepoint, 99, 1, kSampleIdentifier | kSampleIp | kSampleTid | kSampleTime | kSampleCpu | kSampleCallchain,
              0, "sched:sched_switch", {20});

    b.AddMmap2(500, 500, 0x7F10000000ULL, 0x20000, 0, "/vendor/lib64/hw/vulkan.adreno.so");
    b.AddMmap2(500, 500, 0x7F20000000ULL, 0x40000, 0, "/data/wine/libarm64ecfex.dll");
    b.AddComm(500, 501, "MainRenderThrea");
    b.AddComm(500, 502, "SyncWaiter");

    // Sample 1 on big core cpu=7: cumulative counters
    b.AddSample(st, rf, 10, 0x7F10001204ULL, 500, 501, 1000000ULL, 7, 1000,
                {{10, 2000}, {11, 5000}, {12, 10}, {13, 2}, {14, 5}, {15, 200}, {16, 400}, {17, 1}, {18, 3}},
                {0xFFFFFFFFFFFFFF80ULL /* PERF_CONTEXT_USER */, 0x7F10001204ULL, 0x7FF800001900ULL});
    // Sample 2 on big core cpu=7: cumulative incremented by (+2000 cyc, +5000 inst, +10 l1d, ...)
    b.AddSample(st, rf, 10, 0x7F10001208ULL, 500, 501, 2000000ULL, 7, 1000,
                {{10, 4000}, {11, 10000}, {12, 20}, {13, 4}, {14, 10}, {15, 400}, {16, 800}, {17, 2}, {18, 6}},
                {0xFFFFFFFFFFFFFF80ULL, 0x7F10001208ULL, 0x7FF800001900ULL});
    // Sample 3 on little core cpu=0 (new thread 502)
    b.AddSample(st, rf, 10, 0x7F20005000ULL, 500, 502, 3000000ULL, 0, 1000,
                {{10, 2000}, {11, 1600}, {12, 40}, {13, 8}, {14, 12}, {15, 300}, {16, 900}, {17, 4}, {18, 5}},
                {0x7F20005000ULL});
    // Sample 4: off-CPU sched:sched_switch with kernel + user frames
    b.AddSample(kSampleIdentifier | kSampleIp | kSampleTid | kSampleTime | kSampleCpu | kSampleCallchain,
                0, 20, 0xFFFF800010001008ULL, 500, 502, 4000000ULL, 0, 1, {},
                {0xFFFFFFFFFFFFFF00ULL /* PERF_CONTEXT_KERNEL */, 0xFFFF800010001008ULL, 0xFFFF800010002010ULL,
                 0xFFFFFFFFFFFFFF80ULL, 0x7F10002204ULL});

    auto blob = b.Build();
    PerfDataFile parsed{};
    std::string err;
    CHECK(PerfDataReader::ParseBuffer(blob.data(), blob.size(), parsed, err));
    CHECK(parsed.attrs.size() == 10);
    CHECK(parsed.mmaps.size() == 2);
    CHECK(parsed.comms.size() == 2);
    CHECK(parsed.samples.size() == 4);

    // Verify PERF_SAMPLE_READ delta computation on sample 2 (must be 2000, NOT cumulative 4000!)
    const auto& s2 = parsed.samples[1];
    CHECK(s2.cpu == 7 && !s2.isOffCpu);
    CHECK(s2.callchain.size() == 2); // PERF_CONTEXT_USER stripped!
    bool checkedCycles = false, checkedTlb = false;
    for (const auto& c : s2.counters) {
        if (c.counterId == static_cast<uint16_t>(CounterKind::CpuCycles)) {
            CHECK(c.value == 2000);
            checkedCycles = true;
        }
        if (c.counterId == static_cast<uint16_t>(CounterKind::L1dTlbRefill)) {
            CHECK(c.value == 3);
            checkedTlb = true;
        }
    }
    CHECK(checkedCycles && checkedTlb);
    CHECK(parsed.samples[3].isOffCpu);
    CHECK(parsed.samples[3].callchain.size() == 3); // both PERF_CONTEXT_* markers stripped
}

void TestProfiler_Elf64SymtabKallsymsAndAndroidPipeline() {
    using namespace wdbg;
    using namespace wdbg::prof;
    using namespace wdbg::prof::perf_uapi;

    // 1. Parse synthetic ELF64 (.dynsym + PT_LOAD)
    auto elfBytes = BuildSyntheticElf64({
        {0x1200ULL, 0x200ULL, "vkQueueSubmit"},
        {0x2200ULL, 0x100ULL, "vkWaitForFences"},
    });
    ElfSymbolTable elfTbl;
    CHECK(elfTbl.ParseFromMemory(elfBytes.data(), elfBytes.size()));
    CHECK(elfTbl.SymbolCount() == 2);
    CHECK(elfTbl.ResolveFileOffset(0x1204ULL) == "vkQueueSubmit");
    CHECK(elfTbl.ResolveFileOffset(0x2210ULL) == "vkWaitForFences");

    // 2. Parse synthetic /proc/kallsyms
    KallsymsTable ks;
    CHECK(ks.ParseText(
        "0000000000000000 T redacted_sym\n"
        "ffff800010001000 T __schedule\n"
        "ffff800010002000 t kgsl_ioctl_wait [msm_kgsl]\n"));
    CHECK(ks.SymbolCount() == 2);
    std::string kName, kMod;
    CHECK(ks.Resolve(0xFFFF800010002010ULL, kName, kMod));
    CHECK(kName == "kgsl_ioctl_wait" && kMod == "msm_kgsl");

    // 3. Full Android pipeline: perf.data + agent PE module (anonymous in maps, §8.7 #2) + ELF64 + kallsyms + clusters
    const uint64_t st = kSampleIdentifier | kSampleIp | kSampleTid | kSampleTime | kSampleCpu |
                        kSamplePeriod | kSampleRead | kSampleCallchain;
    const uint64_t rf = kFormatGroup | kFormatId;
    PerfDataBuilder b;
    b.AddAttr(kTypeRaw, 0x11, 1000, st, rf, "raw-cpu-cycles", {1});
    b.AddAttr(kTypeRaw, 0x08, 0, st, rf, "raw-inst-retired", {2});
    b.AddAttr(kTypeRaw, 0x03, 0, st, rf, "raw-l1d-cache-refill", {3});
    b.AddAttr(kTypeTracepoint, 99, 1, kSampleIdentifier | kSampleIp | kSampleTid | kSampleTime | kSampleCpu | kSampleCallchain,
              0, "sched:sched_switch", {4});

    b.AddMmap2(500, 500, 0x7F10000000ULL, 0x20000, 0, "/vendor/lib64/hw/vulkan.adreno.so");
    b.AddMmap2(500, 500, 0x7F20000000ULL, 0x40000, 0, "/data/wine/libarm64ecfex.dll");
    b.AddComm(500, 501, "MainRenderThrea");

    // GPU driver sample on big core (cluster 2): IPC = 5000/2000 = 2.50
    b.AddSample(st, rf, 1, 0x7F10001204ULL, 500, 501, 1000000ULL, 7, 1000,
                {{1, 2000}, {2, 5000}, {3, 15}}, {0x7F10001204ULL, 0x7FF800001900ULL});
    // FEX emulator runtime sample (libarm64ecfex.dll -> EmulatorRuntime, §8.7 #1) on little core (cluster 0): IPC = 0.80
    b.AddSample(st, rf, 1, 0x7F20005000ULL, 500, 501, 2000000ULL, 0, 1000,
                {{1, 4000}, {2, 6600}, {3, 55}}, {0x7F20005000ULL});
    // Anonymous executable address outside all modules -> FexJit
    b.AddSample(st, rf, 1, 0x000060001234ULL, 500, 501, 3000000ULL, 7, 1000,
                {{1, 6000}, {2, 9600}, {3, 60}}, {0x000060001234ULL});
    // Off-CPU sample: __schedule -> kgsl_ioctl_wait -> vkWaitForFences => waitReason == "gpu"
    b.AddSample(kSampleIdentifier | kSampleIp | kSampleTid | kSampleTime | kSampleCpu | kSampleCallchain,
                0, 4, 0xFFFF800010001008ULL, 500, 501, 4000000ULL, 0, 1, {},
                {0xFFFF800010001008ULL, 0xFFFF800010002010ULL, 0x7F10002208ULL});

    auto blob = b.Build();
    PerfDataFile perf{};
    std::string err;
    CHECK(PerfDataReader::ParseBuffer(blob.data(), blob.size(), perf, err));

    ModuleInfo d3d{};
    d3d.pid = 500;
    d3d.baseAddress = 0x7FF800000000ULL;
    d3d.imageSize = 0x40000;
    d3d.dllName = "d3d12.dll";
    d3d.codeRanges = {{0x1000, 0x20000, CodeKind::Arm64EC}};

    PerfImportOptions opts{};
    opts.targetName = "SimpleTri12.exe";
    opts.cpuToCluster = {{0, 0}, {7, 2}};

    auto resolveElf = [&](const std::string& path, uint64_t off) -> std::string {
        if (path.find("vulkan.adreno.so") != std::string::npos) return elfTbl.ResolveFileOffset(off);
        return {};
    };
    auto resolvePe = [&](uint32_t pid, uint64_t va, ResolvedFrame& rfOut) -> bool {
        if (va == 0x7FF800001900ULL) {
            rfOut.pid = pid;
            rfOut.va = va;
            rfOut.moduleName = "d3d12.dll";
            rfOut.functionName = "MyD3D12CmdQueue::ExecuteCommandLists";
            rfOut.codeKind = CodeKind::Arm64EC;
            return true;
        }
        return false;
    };

    ProfileSessionData sess{};
    ImportPerfDataToSession(perf, opts, &ks, resolveElf, resolvePe, {d3d}, {}, sess);
    CHECK(sess.samples.size() == 4);

    auto cls = SelectClassifier(sess);
    auto rep = AggregateProfile(sess, &cls);
    CHECK(rep.onCpuSamples == 3 && rep.offCpuSamples == 1);

    // Verify per-cluster global PMU IPC (cluster 2 big vs cluster 0 little)
    CHECK(rep.globalPmuByCluster.count(0) == 1 && rep.globalPmuByCluster.count(2) == 1);
    CHECK(rep.globalPmuByCluster.at(0).Ipc() > 0.79 && rep.globalPmuByCluster.at(0).Ipc() < 0.81); // 1600/2000 = 0.80

    // Verify buckets include GpuDriver, EmulatorRuntime (libarm64ecfex.dll), and FexJit
    bool sawGpu = false, sawEmu = false, sawFexJit = false;
    for (const auto& bk : rep.buckets) {
        if (bk.bucket == EcBucket::GpuDriver) sawGpu = true;
        if (bk.bucket == EcBucket::EmulatorRuntime) sawEmu = true;
        if (bk.bucket == EcBucket::FexJit) sawFexJit = true;
    }
    CHECK(sawGpu && sawEmu && sawFexJit);

    // Verify off-CPU wait reason below __schedule classified as "gpu"
    CHECK(!rep.topWaits.empty() && rep.topWaits[0].reason == "gpu");

    // Verify exported valkprof-v1 JSON parses cleanly and contains vkQueueSubmit & globalPmu
    auto exported = ExportValkProfJson(sess, &cls);
    CHECK(exported.Find("schema")->AsString() == "valkprof-v1");
    CHECK(exported.Find("globalPmu") != nullptr);
    std::string dump = exported.Dump();
    CHECK(dump.find("vkQueueSubmit") != std::string::npos);
    CHECK(dump.find("MyD3D12CmdQueue::ExecuteCommandLists") != std::string::npos);
}


// B55: live --android merge. perf.data has the Linux pid/tid and CLOCK_MONOTONIC times; the agent's modules and threads
// carry the Windows pid/tid. Samples of the target must hit the agent's (anonymously mapped) PE module, be re-keyed to
// the Windows ids, and be shifted onto the agent's ProfStart-relative time axis.
void TestProfiler_PerfImportMapsLinuxPidAndClockB55() {
    using namespace wdbg;
    using namespace wdbg::prof;
    constexpr uint32_t kLinuxPid = 13088, kWinPid = 1596, kWinTid = 1600;
    constexpr uint64_t kBase = 0x4FFCFB0000ULL;
    constexpr uint64_t kMono = 165000000000000ULL; // device CLOCK_MONOTONIC ns (~45 h uptime)

    PerfDataFile perf{};
    for (int i = 0; i < 3; ++i) {
        PerfSampleRecord r{};
        r.ip = kBase + 0x27B40 + i * 4;
        r.pid = kLinuxPid;
        r.tid = kLinuxPid;
        r.timeNs = kMono + 200000000ULL + i * 1000000ULL;
        perf.samples.push_back(r);
    }
    PerfSampleRecord other{}; // a different Linux process must stay filtered out
    other.ip = kBase + 0x27B40; other.pid = 999; other.tid = 999; other.timeNs = kMono;
    perf.samples.push_back(other);

    ModuleInfo d3d{};
    d3d.pid = kWinPid;
    d3d.baseAddress = kBase;
    d3d.imageSize = 0x200000;
    d3d.dllName = "fake_d3d12.dll";
    d3d.codeRanges = {{0x1000, 0x100000, CodeKind::Arm64EC}};

    ProfThreadInfo mainThread{kWinPid, kWinTid, kLinuxPid, 0, 0, "main"};

    uint32_t resolvedPid = 0;
    auto resolvePe = [&](uint32_t pid, uint64_t va, ResolvedFrame& rf) -> bool {
        resolvedPid = pid;
        rf.pid = pid; rf.va = va; rf.moduleName = "fake_d3d12.dll"; rf.functionName = "ProfHotA";
        return true;
    };

    PerfImportOptions opts{};
    opts.filterPid = kLinuxPid;
    opts.agentPid = kWinPid;
    opts.hasTimeOffset = true;
    opts.timeOffsetNs = -static_cast<int64_t>(kMono); // agent t=0 == device kMono

    ProfileSessionData sess{};
    ImportPerfDataToSession(perf, opts, nullptr, {}, resolvePe, {d3d}, {mainThread}, sess);
    CHECK(sess.samples.size() == 3);
    CHECK(resolvedPid == kWinPid);
    bool allNamed = true, allRekeyed = true, timesRebased = true;
    for (const auto& ps : sess.samples) {
        if (ps.frames.empty() || ps.frames[0].functionName != "ProfHotA") allNamed = false;
        if (ps.pid != kWinPid || ps.tid != kWinTid) allRekeyed = false;
        if (ps.timestampNs < 200000000ULL || ps.timestampNs > 203000000ULL) timesRebased = false;
    }
    CHECK(allNamed);
    CHECK(allRekeyed);
    CHECK(timesRebased);
    CHECK(sess.threads.size() == 1); // perf's main thread folds into the agent's thread, no "Thread 13088" duplicate
}

// B56: Fold Linux perf threads onto agent Windows threads without a TEB unix_tid:
//   - Linux thread-group leader (tid == filterPid) folds into the agent's main thread
//   - 15-char truncated Linux comm ("MainRenderThrea") folds into the matching named agent thread ("MainRenderThread")
void TestProfiler_PerfThreadFoldingMainAndCommPrefixB56() {
    using namespace wdbg;
    using namespace wdbg::prof;
    constexpr uint32_t kLinuxPid = 20000, kLinuxWorker = 20005;
    constexpr uint32_t kWinPid = 400, kWinMainTid = 404, kWinWorkerTid = 408;

    PerfDataFile perf{};
    perf.comms.push_back(PerfCommRecord{kLinuxPid, kLinuxPid, "test_host.exe"});
    perf.comms.push_back(PerfCommRecord{kLinuxPid, kLinuxWorker, "MainRenderThrea"}); // 15-char Linux comm truncation

    PerfSampleRecord sMain{};
    sMain.pid = kLinuxPid; sMain.tid = kLinuxPid; sMain.ip = 0x7FF800002000ULL; sMain.timeNs = 1000000ULL;
    PerfSampleRecord sWork{};
    sWork.pid = kLinuxPid; sWork.tid = kLinuxWorker; sWork.ip = 0x7FF800003000ULL; sWork.timeNs = 2000000ULL;
    perf.samples = {sMain, sWork};

    // Agent threads have unixTid == 0 (Wine exposes no TEB unix_tid, §8.7 #4)
    std::vector<ProfThreadInfo> agentThreads = {
        ProfThreadInfo{kWinPid, kWinMainTid, 0, 0, 0, ""},
        ProfThreadInfo{kWinPid, kWinWorkerTid, 0, 0, 0, "MainRenderThread"},
    };

    PerfImportOptions opts{};
    opts.filterPid = kLinuxPid;
    opts.agentPid = kWinPid;

    ProfileSessionData sess{};
    ImportPerfDataToSession(perf, opts, nullptr, {}, nullptr, {}, agentThreads, sess);
    CHECK(sess.threads.size() == 2); // No duplicate Linux thread entries created!
    CHECK(sess.samples.size() == 2);
    CHECK(sess.samples[0].pid == kWinPid && sess.samples[0].tid == kWinMainTid);
    CHECK(sess.samples[1].pid == kWinPid && sess.samples[1].tid == kWinWorkerTid);
    CHECK(sess.threads[0].unixTid == kLinuxPid && sess.threads[0].name == "test_host.exe");
    CHECK(sess.threads[1].unixTid == kLinuxWorker && sess.threads[1].name == "MainRenderThread");
}

// B57: Out-of-order per-CPU perf.data ring buffer samples are chronologically sorted before delta computation,
// multiplexed-out intervals (delta time_running == 0) skip stale counters, and stall % is bounded <= 100%.
void TestProfiler_PerfPmuChronoSortMultiplexAndStallBoundB57() {
    using namespace wdbg::prof;
    using namespace wdbg::prof::perf_uapi;

    const uint64_t st = kSampleIdentifier | kSampleIp | kSampleTid | kSampleTime | kSampleCpu |
                        kSamplePeriod | kSampleRead;
    const uint64_t rf = kFormatGroup | kFormatId | kFormatTotalTimeEnabled | kFormatTotalTimeRunning;

    PerfDataBuilder b;
    b.AddAttr(kTypeRaw, 0x11, 1000, st, rf, "raw-cpu-cycles", {1});
    b.AddAttr(kTypeRaw, 0x08, 0, st, rf, "raw-inst-retired", {2});
    b.AddAttr(kTypeRaw, 0x24, 0, st, rf, "raw-stall-backend", {3});

    // Deliberately write t=2ms BEFORE t=1ms (simulating out-of-order per-CPU ring-buffer flush!)
    b.AddSample(st, rf, 1, 0x1000ULL, 500, 501, 2000000ULL, 7, 1000,
                {{1, 4000}, {2, 8000}, {3, 3000}}, {}, 2, 2000000ULL, 2000000ULL);
    b.AddSample(st, rf, 1, 0x1000ULL, 500, 501, 1000000ULL, 7, 1000,
                {{1, 2000}, {2, 4000}, {3, 500}}, {}, 2, 1000000ULL, 1000000ULL);
    // Sample 3 at t=3ms: group was multiplexed out (timeRunning unchanged at 2000000ULL!) -> counters skipped
    b.AddSample(st, rf, 1, 0x1000ULL, 500, 501, 3000000ULL, 7, 1000,
                {{1, 4000}, {2, 8000}, {3, 3000}}, {}, 2, 3000000ULL, 2000000ULL);

    auto blob = b.Build();
    PerfDataFile parsed{};
    std::string err;
    CHECK(PerfDataReader::ParseBuffer(blob.data(), blob.size(), parsed, err));
    CHECK(parsed.samples.size() == 3);
    // Must be sorted chronologically: t=1ms, t=2ms, t=3ms
    CHECK(parsed.samples[0].timeNs == 1000000ULL);
    CHECK(parsed.samples[1].timeNs == 2000000ULL);
    CHECK(parsed.samples[2].timeNs == 3000000ULL);
    // Sample 2 delta: cycles = 4000-2000 = 2000 (NOT wrap-around!), stall_backend raw delta = 2500
    // Sample 3 multiplexed out -> empty counters
    CHECK(parsed.samples[2].counters.empty());

    PerfImportOptions opts{};
    opts.cpuToCluster = {{7, 2}};
    ProfileSessionData sess{};
    ImportPerfDataToSession(parsed, opts, nullptr, {}, nullptr, {}, {}, sess);
    auto cls = SelectClassifier(sess);
    auto rep = AggregateProfile(sess, &cls);
    CHECK(rep.globalPmuByCluster.count(2) == 1);
    const auto& pmu = rep.globalPmuByCluster.at(2);
    CHECK(pmu.cycles == 4000);
    // Sample 2's 2500 stall on 2000 cycles was capped at 2000 -> total stall = 500 + 2000 = 2500 / 4000 = 62.5% <= 100%
    CHECK(pmu.BackendStallPct() <= 100.0 && pmu.BackendStallPct() > 60.0);
}

// B58: Hybrid --android x64 reconciliation eliminates 2x double-counting while preserving guest ProfHotA
// self %, source-line heat, hardware PMU metrics, non-zero FEX JIT bucket, and off-CPU / startup samples.
void TestProfiler_AndroidHybridReconcileNoDoubleCountB58() {
    using namespace wdbg;
    using namespace wdbg::prof;

    ProfileSessionData sess{};
    sess.targetName = "test_host.exe";
    sess.nativeMachine = "arm64";
    sess.sampleRateHz = 1000;

    ModuleInfo dll{};
    dll.pid = 400; dll.baseAddress = 0x7FF800000000ULL; dll.imageSize = 0x40000; dll.dllName = "fake_d3d12.dll";
    sess.modules.push_back(dll);

    ResolvedFrame guestHotA{0x7FF800002000ULL, 400, "fake_d3d12.dll", "ProfHotA", "fake_d3d12.cpp", 751,
                            EcBucket::Unknown, CodeKind::X64};
    ResolvedFrame guestRun{0x7FF800001000ULL, 400, "fake_d3d12.dll", "FakeD3D12ProfRun", "fake_d3d12.cpp", 811,
                           EcBucket::Unknown, CodeKind::X64};

    // 1. Startup Timer x64 sample at t=10ms (outside simpleperf's window t=100..103ms) -> MUST survive!
    {
        ProfSample t0{};
        t0.timestampNs = 10000000ULL; t0.weightNs = 1000000ULL; t0.pid = 400; t0.tid = 404;
        t0.source = SampleSource::Timer; t0.codeKind = CodeKind::X64;
        t0.frames = {guestHotA, guestRun};
        sess.samples.push_back(std::move(t0));
    }
    // 2. Three overlapping Timer x64 + Perf FEX-JIT samples at t=100, 101, 102 ms -> MUST reconcile to 3 (not 6)!
    for (uint64_t i = 0; i < 3; ++i) {
        const uint64_t ts = (100 + i) * 1000000ULL;
        ProfSample tsTimer{};
        tsTimer.timestampNs = ts; tsTimer.weightNs = 1000000ULL; tsTimer.pid = 400; tsTimer.tid = 404;
        tsTimer.source = SampleSource::Timer; tsTimer.codeKind = CodeKind::X64;
        tsTimer.frames = {guestHotA, guestRun};
        sess.samples.push_back(std::move(tsTimer));

        ProfSample tsPerf{};
        tsPerf.timestampNs = ts + 200000ULL; tsPerf.weightNs = 1000000ULL; tsPerf.pid = 400; tsPerf.tid = 404;
        tsPerf.cpuCluster = 2; tsPerf.source = SampleSource::Perf; tsPerf.codeKind = CodeKind::Arm64;
        tsPerf.counters = {{static_cast<uint16_t>(CounterKind::CpuCycles), 2000},
                           {static_cast<uint16_t>(CounterKind::Instructions), 4000}};
        tsPerf.frames = {ResolvedFrame{0x000050001234ULL, 400, "", "0x50001234", "", 0, EcBucket::Unknown, CodeKind::Arm64}};
        sess.samples.push_back(std::move(tsPerf));
    }
    // 3. Off-CPU Timer sample at t=101.5ms -> MUST survive (B54)!
    {
        ProfSample off{};
        off.timestampNs = 101500000ULL; off.weightNs = 1000000ULL; off.pid = 400; off.tid = 404;
        off.source = SampleSource::Timer; off.isOffCpu = true; off.waitReason = "event";
        sess.samples.push_back(std::move(off));
    }

    auto cls = SelectClassifier(sess);
    ReconcileAndroidHybridSamples(sess, cls);

    // 1 startup Timer + 3 reconciled Perf + 1 off-CPU Timer = 5 samples (NOT 8!)
    CHECK(sess.samples.size() == 5);
    auto rep = AggregateProfile(sess, &cls);
    CHECK(rep.onCpuSamples == 4 && rep.offCpuSamples == 1);

    // ProfHotA gets all 4 on-CPU samples (100% self), source-line heat at 751, AND hardware PMU IPC = 2.00!
    CHECK(!rep.hotspots.empty() && rep.hotspots[0].functionName == "ProfHotA");
    CHECK(rep.hotspots[0].selfSamples == 4);
    CHECK(rep.hotspots[0].pmuByCluster.count(2) == 1);
    CHECK(rep.hotspots[0].pmuByCluster.at(2).Ipc() > 1.99 && rep.hotspots[0].pmuByCluster.at(2).Ipc() < 2.01);
    CHECK(rep.fileLineHeatPct["fake_d3d12.cpp"][751] > 99.0);

    // Non-zero FexJit bucket preserved for the 3 reconciled FEX JIT samples!
    bool sawFexJit = false;
    for (const auto& bk : rep.buckets) {
        if (bk.bucket == EcBucket::FexJit && bk.samples == 3) sawFexJit = true;
    }
    CHECK(sawFexJit);
}


int main() {
    struct TestCase {
        const char* name;
        void (*fn)();
    };

    const TestCase cases[] = {
        {"Agent: Breakpoint patch, ReadMemory mask & co-located ref-count (B12)", TestAgent_BreakpointPatchMaskAndRefCount},
        {"Agent: 4-byte SyntheticArm64Arch BRK opcode patch & ReadMemory mask", TestAgent_FourByteArm64BreakpointMasking},
        {"PE: ARM64X CHPE code map parse & CodeKindAtRva", TestPeHybrid_ParseChpeCodeMap},
        {"Agent: hybrid ARM64EC image gets BRK in native code, 0xCC in x64 code", TestAgent_HybridImageBreakpointOpcodePerAddress},
        {"ARM64: successor decoder (B/BL/cond/BR/BLR/RET/PAC/LDXR seq) & ARM64EC GPR view", TestArm64_DecodeSuccessors},
        {"Agent: ARM64EC software single-step (no TF) for Continue-over-BP & F10 over BL", TestAgent_Arm64EcSoftwareSingleStep},
        {"ARM64: unwinder (packed/.xdata/partial prolog/leaf/EC_CONTEXT) & CV_ARM64 regs", TestArm64_UnwinderPackedXdataLeafEcContext},
        {"Agent: StepRange prolog safety & recursive CALL Step Over", TestAgent_StepRangePrologAndRecursiveCallOver},
        {"Agent: Pause() latched during internal micro-pause (B22)", TestAgent_PauseDuringInternalMicroPauseB22},
        {"Agent: Clean Detach unpatches, clears TF & drains stale 0xCC (B9)", TestAgent_CleanDetachUnpatchesClearsTfAndDrainsStaleBpB9},
        {"Agent: Fast-launcher child-spawn 150ms grace poll (B23)", TestAgent_FastLauncherChildGracePollB23},
        {"Agent: Benign first-chance suppression, DLL unload purge & AV break", TestAgent_BenignExceptionSuppressionAndDllUnloadPurge},
        {"Agent: debugger-only 0xC0000008/0xC0000235 continued as handled (B35)", TestAgent_DebuggerOnlyExceptionsContinuedHandledB35},
        {"Agent: Queued sibling 0xCC during StepRange clears Trap Flag (B26)", TestAgent_QueuedSiblingBpDuringStepClearsTrapFlagB26},
        {"Arch: x64 REP string-op length decoder (B33)", TestArch_RepeatedStringOpLengthB33},
        {"Agent: StepRange runs REP string op behind a temp BP (B33)", TestAgent_RepStringOpRunsBehindTempBpB33},
        {"Agent: EXE image mapped via LOAD_DLL is never a target (B28)", TestAgent_ExeImageMappedAsDllIsNeverTargetB28},
        {"Adapter: DAP handshake, Win32 arg quoting (B17) & multi-site BP reload (B8)", TestAdapter_HandshakeArgQuotingAndMultiSiteBpLifecycle},
        {"Adapter: stopOnEntry emits reason='step' & internal BP remove (B12)", TestAdapter_StopOnEntryEmitsStepAndInternalRemoveB12},
        {"Adapter: entry BP re-armed for child after its module unloads (B28)", TestAdapter_EntryBpRearmedAfterItsModuleUnloadsB28},
        {"Adapter: mismatched agent protocol version refused at Hello (B30)", TestAdapter_ProtocolVersionMismatchRefusedB30},
        {"Adapter: --step-timeout stops a still-running line step mid-line (B33)", TestAdapter_LineStepTimeoutStopsMidLineB33},
        {"Adapter: agent_info diag event -> Debug Output agent build/host line", TestAdapter_AgentInfoConsoleLine},
        {"Adapter: exit code 0xC0000135 sent as signed Int32 (B36)", TestAdapter_ExitCodeSentAsSignedInt32B36},
        {"Adapter: F10 steps through MSVC hidden lines 0xF00F00/0xFEEFEE (B38)", TestAdapter_StepSkipsHiddenLinesB38},
        {"Agent GUI: args, host line & event-fed status model", TestAgentGui_ArgsHostLineAndStatusModel},
        {"Agent: Wine conhost.exe child is detached, never announced (B39)", TestAgent_WineConsoleHostChildIsDetachedB39},
        {"Agent: TerminateOne kills one process, resumes if paused on it", TestAgent_TerminateOneProcess},
        {"Adapter: Stack, Arch::ForEachDisplayRegister, 4KB cache, PID routing & Detach", TestAdapter_StackScopesRegistersMemCacheAndDetach},
        {"Adapter: Recursive/multi-thread StepOut (B7/B19) & deadlock-aware Pause", TestAdapter_RecursiveMultiThreadStepOutB7B19AndDeadlockPause},
        {"Adapter: Symbol-less next stops after 1 step without spinning (B27)", TestAdapter_SymbolLessNextStopsAfterOneStepB27},
        {"Adapter: Break All still stops when the agent doesn't answer GetRegs for a thread (B49)", TestAdapter_PauseFocusAgentTimeoutB49},
        {"Agent+Adapter: ARM64EC ArmSingleStep failure thaws siblings & stops cleanly (B40)", TestAgentAndAdapter_Arm64SoftStepArmFailureDoesNotHangB40},
        {"Agent: ARM64EC sibling hitting transient soft-step BRK is suspended, not livelocked (B41)", TestAgent_Arm64SoftStepSiblingSuspendedNotLivelockedB41},
        {"Agent: ARM64EC soft-step onto user BP reports Breakpoint & re-arms prior BP (B42)", TestAgent_Arm64SoftStepPreservesCoLocatedUserBpB42},
        {"Agent: ARM64EC soft-step outside loaded modules stays native BRK (no TF) (B43)", TestAgent_Arm64SoftStepOutsideModulesStaysNativeB43},
        {"ARM64: LDXR..STXR with many exit branches keeps post-STXR fallthrough (B44)", TestArm64_LdxrStxrManyExitBranchesKeepsFallthroughB44},
        {"Adapter: ARM64EC StepOver callee fallback unwinds return addr instead of [SP] (B45)", TestAdapter_Arm64StepOverCalleeUsesUnwindNotSpB45},
        {"Adapter: stackTrace hides MSVC 0xF00F00/0xFEEFEE lines & snaps to prior line (B46)", TestAdapter_StackTraceHidesMsvcHiddenLinesB46},
        {"Adapter: ARM64EC StepIn skips __os_arm64x_check_icall directly to X11 target (§5.2)", TestAdapter_Arm64EcIcallStepInShortcut},
        {"ValueFormat: hex/decimal vectors (signed, unsigned, char, enum, counts)", TestValueFormat_HexDecimalVectors},
        {"MacroScan: #define lookup through includes, aliases, literals, cache", TestMacroScan_InMemoryIncludesAndLiterals},
        {"CondExpr: precedence, C conversions, short-circuit, hit counts, log segments", TestCondExpr_PrecedenceConversionsAndErrors},
        {"Adapter: format.hex reaches the symbol engine; mode change recomputes locals", TestAdapter_HexFormatReachesSymbolsAndRecomputesLocals},
        {"Adapter: conditional BP, hit count %N, logpoint and condition error", TestAdapter_ConditionalBpHitCountAndLogpointFilterHits},
        {"Adapter: false-condition BP inside a stepped-over call keeps the F10 alive", TestAdapter_FalseConditionInsideSteppedOverCallKeepsStep},
        {"Adapter: agent connection lost ends the DAP session (B47)", TestAdapter_AgentConnectionLostEndsSessionB47},
        {"Adapter: DAP readMemory (base64; B50 count 0 / numeric / padded ref) & modules (PDB state) requests (§7)", TestAdapter_ReadMemoryAndModulesRequests},
        {"Adapter: symbol engine calls serialized across DAP and event threads (B48)", TestAdapter_SymbolEngineCallsAreSerializedB48},
        {"Profiler: ClassifierTable x64 base & ARM64EC/FEX/GPU/Wine plug-in buckets (§8)", TestProfiler_ClassifierAndPlugInBuckets},
        {"Profiler: AggregateProfile hotspots, recursion guard, line heat, waits & PMU (§8)", TestProfiler_AggregateHotspotsRecursionAndMetrics},
        {"Profiler: native valkprof-v1 JSON & Summary JSON/text exporters (§8)", TestProfiler_ExportValkProfAndSummaryJson},
        {"Symbols+Adapter: worktree path-suffix BP matching & DAP message (§7 P2)", TestSymbols_WorktreePathSuffixMatching},
        {"Profiler: valkprof-v1 flame trie ordering & timeline span coalescing (§8)", TestProfiler_ValkProfFlameTrieAndTimelineCoalescing},
        {"Profiler: classifier by host machine, .so.N/full-path names, wait reasons below the scheduler (§8)",
         TestProfiler_ClassifierSelectionSoNamesAndWaitReasons},
        {"Profiler: slow thread discovery doesn't starve the sampler (B52)", TestProfiler_SlowThreadDiscoveryDoesNotStarveSamplingB52},
        {"Profiler: perf import maps Linux pid/tid & clock onto the agent session (B55)", TestProfiler_PerfImportMapsLinuxPidAndClockB55},
        {"Profiler: Protocol v5 wire round-trip, ProfilerSessionT sampling, suspend balance & off-CPU incl. suspend-APC noise B51 (§8)",
         TestProfiler_SessionSamplingSuspendBalanceAndBatching},
        {"Profiler: perf.data PERFILE2 reader, ARMv8 PMU group deltas, callchain sentinels & off-CPU (§8 Phase 2)",
         TestProfiler_PerfDataReaderPmuGroupsCallchainsAndClusters},
        {"Profiler: ELF64 .dynsym, /proc/kallsyms, libarm64ecfex & Android simpleperf pipeline (§8 Phase 2)",
         TestProfiler_Elf64SymtabKallsymsAndAndroidPipeline},
        {"Profiler: fold Linux main & 15-char comm threads onto agent Windows threads (B56)",
         TestProfiler_PerfThreadFoldingMainAndCommPrefixB56},
        {"Profiler: perf.data chrono sort, time_running multiplex check & <=100% stall bound (B57)",
         TestProfiler_PerfPmuChronoSortMultiplexAndStallBoundB57},
        {"Profiler: --android hybrid x64 reconciliation eliminates double-counting (B58)",
         TestProfiler_AndroidHybridReconcileNoDoubleCountB58},
    };

    int passed = 0;
    int failed = 0;
    auto t0 = std::chrono::steady_clock::now();

    for (const auto& tc : cases) {
        auto ct0 = std::chrono::steady_clock::now();
        try {
            tc.fn();
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - ct0).count();
            std::printf("[PASS] %s (%lld ms)\n", tc.name, static_cast<long long>(ms));
            ++passed;
        } catch (const std::exception& ex) {
            std::printf("[FAIL] %s -> %s\n", tc.name, ex.what());
            ++failed;
        }
    }

    auto totalMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    std::printf("=== C++20 Traits Unit Tests: %d/%d passed in %lld ms ===\n",
                passed, passed + failed, static_cast<long long>(totalMs));
    return failed == 0 ? 0 : 1;
}
