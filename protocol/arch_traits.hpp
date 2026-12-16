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
