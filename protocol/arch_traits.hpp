#pragma once

#include "wire_protocol.hpp"

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>

namespace wdbg {

struct RegisterDisplayEntry {
    const char* name = "";
    uint64_t value = 0;
    const char* typeName = "uint64_t";
    uint8_t hexBytes = 8; // 8 -> 16 hex digits, 4 -> 8 hex digits
};

// -----------------------------------------------------------------------------
// Leaf Architecture Concept (bottom of the acyclic traits hierarchy)
// -----------------------------------------------------------------------------
template <typename A>
concept ArchConcept = requires(const typename A::Registers& cregs,
                               typename A::Registers& mregs,
                               uint64_t addr,
                               bool flag) {
    typename A::Registers;
    { A::kTargetArch } -> std::convertible_to<TargetArch>;
    { A::kBreakpointSize } -> std::convertible_to<size_t>;
    { A::BreakpointBytes() } -> std::same_as<std::span<const std::byte>>;
    { A::ScopeName() } -> std::convertible_to<const char*>;
    { A::GetIp(cregs) } -> std::same_as<uint64_t>;
    { A::SetIp(mregs, addr) } -> std::same_as<void>;
    { A::GetSp(cregs) } -> std::same_as<uint64_t>;
    { A::GetFp(cregs) } -> std::same_as<uint64_t>;
    { A::IsSingleStepEnabled(cregs) } -> std::same_as<bool>;
    { A::SetSingleStep(mregs, flag) } -> std::same_as<void>;
    { A::ForEachDisplayRegister(cregs, [](const RegisterDisplayEntry&) {}) };
};

template <typename T>
concept HasArch =
    requires { typename T::Arch; } &&
    ArchConcept<typename T::Arch>;

// -----------------------------------------------------------------------------
// Concrete x86_64 Architecture Trait
// -----------------------------------------------------------------------------
struct X64Arch {
    using Registers = X64Regs;

    static constexpr TargetArch kTargetArch = TargetArch::X64;
    static constexpr size_t kBreakpointSize = 1;
    static constexpr std::array<std::byte, kBreakpointSize> kBreakpointOpcode{std::byte{0xCC}};
    static constexpr uint32_t kTrapFlag = 0x100u;

    static constexpr std::span<const std::byte> BreakpointBytes() noexcept {
        return std::span<const std::byte>(kBreakpointOpcode);
    }

    // Optional hybrid hook (ARM64EC processes on ARM64 hosts): one x64 CONTEXT view, but native
    // ARM64EC/ARM64 code ranges (from the image's CHPE code map) need the 4-byte BRK #0xF000 that
    // Windows uses for __debugbreak on ARM64. A 0xCC there does not trap; it silently rewrites the
    // low byte of an ARM64 instruction.
    static constexpr size_t kNativeBreakpointSize = 4;
    static constexpr std::array<std::byte, kNativeBreakpointSize> kNativeBreakpointOpcode{
        std::byte{0x00}, std::byte{0x00}, std::byte{0x3E}, std::byte{0xD4}};  // 0xD43E0000 little-endian
    static constexpr std::span<const std::byte> NativeBreakpointBytes() noexcept {
        return std::span<const std::byte>(kNativeBreakpointOpcode);
    }

    // Optional hybrid hook: native register Xn of an ARM64EC thread as seen through the x64 CONTEXT
    // (ARM64EC_NT_CONTEXT in winnt.h). n = 31 is SP. x13, x14, x18, x23, x24, x28 are not representable
    // (ARM64EC code may not use them), so the call fails for those.
    static constexpr bool Arm64EcGpr(const Registers& r, unsigned n, uint64_t& out) noexcept {
        auto hi16 = [&](unsigned first) {
            return static_cast<uint64_t>(r.x87High[first]) | (static_cast<uint64_t>(r.x87High[first + 1]) << 16) |
                   (static_cast<uint64_t>(r.x87High[first + 2]) << 32) |
                   (static_cast<uint64_t>(r.x87High[first + 3]) << 48);
        };
        switch (n) {
        case 0: out = r.rcx; return true;
        case 1: out = r.rdx; return true;
        case 2: out = r.r8; return true;
        case 3: out = r.r9; return true;
        case 4: out = r.r10; return true;
        case 5: out = r.r11; return true;
        case 6: out = r.x87Low[1]; return true;
        case 7: out = r.x87Low[2]; return true;
        case 8: out = r.rax; return true;
        case 9: out = r.x87Low[3]; return true;
        case 10: out = r.x87Low[4]; return true;
        case 11: out = r.x87Low[5]; return true;
        case 12: out = r.x87Low[6]; return true;
        case 15: out = r.x87Low[7]; return true;
        case 16: out = hi16(0); return true;
        case 17: out = hi16(4); return true;
        case 19: out = r.r12; return true;
        case 20: out = r.r13; return true;
        case 21: out = r.r14; return true;
        case 22: out = r.r15; return true;
        case 25: out = r.rsi; return true;
        case 26: out = r.rdi; return true;
        case 27: out = r.rbx; return true;
        case 29: out = r.rbp; return true;
        case 30: out = r.x87Low[0]; return true;
        case 31: out = r.rsp; return true;
        default: return false;
        }
    }

    static constexpr bool Arm64EcSetGpr(Registers& r, unsigned n, uint64_t v) noexcept {
        auto setHi16 = [&](unsigned first) {
            for (unsigned i = 0; i < 4; ++i) r.x87High[first + i] = static_cast<uint16_t>(v >> (16 * i));
        };
        switch (n) {
        case 0: r.rcx = v; return true;
        case 1: r.rdx = v; return true;
        case 2: r.r8 = v; return true;
        case 3: r.r9 = v; return true;
        case 4: r.r10 = v; return true;
        case 5: r.r11 = v; return true;
        case 6: r.x87Low[1] = v; return true;
        case 7: r.x87Low[2] = v; return true;
        case 8: r.rax = v; return true;
        case 9: r.x87Low[3] = v; return true;
        case 10: r.x87Low[4] = v; return true;
        case 11: r.x87Low[5] = v; return true;
        case 12: r.x87Low[6] = v; return true;
        case 15: r.x87Low[7] = v; return true;
        case 16: setHi16(0); return true;
        case 17: setHi16(4); return true;
        case 19: r.r12 = v; return true;
        case 20: r.r13 = v; return true;
        case 21: r.r14 = v; return true;
        case 22: r.r15 = v; return true;
        case 25: r.rsi = v; return true;
        case 26: r.rdi = v; return true;
        case 27: r.rbx = v; return true;
        case 29: r.rbp = v; return true;
        case 30: r.x87Low[0] = v; return true;
        case 31: r.rsp = v; return true;
        default: return false;
        }
    }

    // Optional hybrid hook: register view of a frame executing native ARM64EC code.
    template <typename Fn>
    static void ForEachArm64EcDisplayRegister(const Registers& r, Fn&& fn) {
        static constexpr const char* kNames[] = {
            "X0", "X1", "X2", "X3", "X4", "X5", "X6", "X7", "X8", "X9", "X10", "X11", "X12", "X13", "X14", "X15",
            "X16", "X17", "X18", "X19", "X20", "X21", "X22", "X23", "X24", "X25", "X26", "X27", "X28", "FP", "LR", "SP"};
        fn(RegisterDisplayEntry{"PC", r.rip, "uint64_t", 8});
        uint64_t v = 0;
        for (unsigned n : {31u, 29u, 30u}) {
            if (Arm64EcGpr(r, n, v)) fn(RegisterDisplayEntry{kNames[n], v, "uint64_t", 8});
        }
        for (unsigned n = 0; n <= 28; ++n) {
            if (Arm64EcGpr(r, n, v)) fn(RegisterDisplayEntry{kNames[n], v, "uint64_t", 8});
        }
        // NZCV travels in the x64 EFlags image (SF, ZF, CF, OF).
        fn(RegisterDisplayEntry{"EFLAGS(NZCV)", static_cast<uint64_t>(r.eflags), "uint32_t", 4});
    }

    static constexpr const char* ScopeName() noexcept {
        return "Registers (x64)";
    }

    static constexpr uint64_t GetIp(const Registers& r) noexcept { return r.rip; }
    static constexpr void SetIp(Registers& r, uint64_t addr) noexcept { r.rip = addr; }
    static constexpr uint64_t GetSp(const Registers& r) noexcept { return r.rsp; }
    static constexpr uint64_t GetFp(const Registers& r) noexcept { return r.rbp; }

    static constexpr bool IsSingleStepEnabled(const Registers& r) noexcept {
        return (r.eflags & kTrapFlag) != 0;
    }

    static constexpr void SetSingleStep(Registers& r, bool enable) noexcept {
        if (enable) {
            r.eflags |= kTrapFlag;
        } else {
            r.eflags &= ~kTrapFlag;
        }
    }

    // B33 (optional hook, detected with `requires` by the agent): length of a REP/REPNE-prefixed string
    // instruction (movs/cmps/stos/lods/scas/ins/outs) starting at code[0], or 0 if it is not one.
    // Under TF these trap once per iteration, so the agent runs them behind a BP at ip + length instead.
    static constexpr size_t RepeatedStringOpLength(std::span<const std::byte> code) noexcept {
        bool hasRep = false;
        size_t i = 0;
        for (; i < code.size() && i < 4; ++i) {
            const auto b = static_cast<uint8_t>(code[i]);
            if (b == 0xF2 || b == 0xF3) {
                hasRep = true;
            } else if (b != 0x66 && b != 0x67 && b != 0x2E && b != 0x3E && b != 0x26 && b != 0x36 &&
                       b != 0x64 && b != 0x65) {
                break;  // not a legacy prefix
            }
        }
        if (i < code.size() && (static_cast<uint8_t>(code[i]) & 0xF0) == 0x40) {
            ++i;  // REX must immediately precede the opcode
        }
        if (!hasRep || i >= code.size()) return 0;
        const auto op = static_cast<uint8_t>(code[i]);
        const bool isString = (op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF) || (op >= 0x6C && op <= 0x6F);
        return isString ? i + 1 : 0;
    }

    template <typename Fn>
    static void ForEachDisplayRegister(const Registers& r, Fn&& fn) {
        fn(RegisterDisplayEntry{"RIP", r.rip, "uint64_t", 8});
        fn(RegisterDisplayEntry{"RSP", r.rsp, "uint64_t", 8});
        fn(RegisterDisplayEntry{"RBP", r.rbp, "uint64_t", 8});
        fn(RegisterDisplayEntry{"RAX", r.rax, "uint64_t", 8});
        fn(RegisterDisplayEntry{"RBX", r.rbx, "uint64_t", 8});
        fn(RegisterDisplayEntry{"RCX", r.rcx, "uint64_t", 8});
        fn(RegisterDisplayEntry{"RDX", r.rdx, "uint64_t", 8});
        fn(RegisterDisplayEntry{"RSI", r.rsi, "uint64_t", 8});
        fn(RegisterDisplayEntry{"RDI", r.rdi, "uint64_t", 8});
        fn(RegisterDisplayEntry{"R8", r.r8, "uint64_t", 8});
        fn(RegisterDisplayEntry{"R9", r.r9, "uint64_t", 8});
        fn(RegisterDisplayEntry{"R10", r.r10, "uint64_t", 8});
        fn(RegisterDisplayEntry{"R11", r.r11, "uint64_t", 8});
        fn(RegisterDisplayEntry{"R12", r.r12, "uint64_t", 8});
        fn(RegisterDisplayEntry{"R13", r.r13, "uint64_t", 8});
        fn(RegisterDisplayEntry{"R14", r.r14, "uint64_t", 8});
        fn(RegisterDisplayEntry{"R15", r.r15, "uint64_t", 8});
        fn(RegisterDisplayEntry{"EFLAGS", static_cast<uint64_t>(r.eflags), "uint32_t", 4});
    }
};

static_assert(ArchConcept<X64Arch>);

} // namespace wdbg
