#pragma once

// Minimal AArch64 control-flow decoder for software single-step (ARM64EC native code under Wine/FEX, where the
// x64 Trap Flag cannot be applied to native code: the thread dies instead of trapping). OS-neutral, header-only.
//
// Given the instruction at `pc`, it returns every address execution can reach next. The debugger plants a
// temporary BRK on each, so conditional branches need no flag evaluation (both successors get a BRK).
// Register-indirect branches (BR/BLR/RET and their pointer-authenticated forms) read the target register
// through a caller-supplied callback; a register the caller cannot see makes the decode fail.
//
// Load-exclusive sequences (LDXR ... STXR + retry branch) are stepped over as one unit, because a BRK
// trap between them clears the exclusive monitor and the STXR would fail forever.

#include <cstdint>
#include <span>

namespace wdbg::arm64 {

struct Successors {
    static constexpr uint32_t kMax = 8;
    uint64_t addr[kMax]{};
    uint32_t count = 0;
    bool isCall = false;     // BL / BLR / BLRA*: addr[0] is the callee, returnAddr is pc + 4
    uint64_t returnAddr = 0;

    void Add(uint64_t a) noexcept {
        for (uint32_t i = 0; i < count; ++i) {
            if (addr[i] == a) return;
        }
        if (count < kMax) addr[count++] = a;
    }
};

// User-mode VAs fit in 48 bits; the top bits of a PAC-signed pointer carry the signature. Kernels configured
// with fewer VA bits (Android: often 39) put the signature lower, so callers that know the address-space
// extent should strip with VaMaskFor(highest mapped address) instead.
inline constexpr uint64_t kVaMask = 0x0000FFFFFFFFFFFFULL;

inline constexpr uint64_t VaMaskFor(uint64_t highestMappedAddr) noexcept {
    unsigned bits = 39;  // smallest arm64 Linux user VA width
    while (bits < 48 && (highestMappedAddr >> bits) != 0) ++bits;
    return (1ULL << bits) - 1;
}

inline constexpr int64_t SignExtend(uint64_t v, unsigned bits) noexcept {
    const uint64_t m = 1ULL << (bits - 1);
    v &= (1ULL << bits) - 1;
    return static_cast<int64_t>((v ^ m) - m);
}

inline constexpr bool IsLoadExclusive(uint32_t insn) noexcept { return (insn & 0x3FC00000u) == 0x08400000u; }
inline constexpr bool IsStoreExclusive(uint32_t insn) noexcept { return (insn & 0x3FC00000u) == 0x08000000u; }

// Direct (pc-relative) branch: B, BL, B.cond/BC.cond, CBZ/CBNZ, TBZ/TBNZ. Returns false for anything else.
inline constexpr bool DirectBranchTarget(uint32_t insn, uint64_t pc, uint64_t& target, bool& conditional,
                                         bool& isCall) noexcept {
    conditional = false;
    isCall = false;
    if ((insn & 0x7C000000u) == 0x14000000u) {  // B / BL
        isCall = (insn & 0x80000000u) != 0;
        target = pc + static_cast<uint64_t>(SignExtend(insn & 0x03FFFFFFu, 26) * 4);
        return true;
    }
    if ((insn & 0xFF000000u) == 0x54000000u) {  // B.cond / BC.cond
        conditional = ((insn & 0xFu) != 0xEu && (insn & 0xFu) != 0xFu);  // AL/NV always branch
        target = pc + static_cast<uint64_t>(SignExtend((insn >> 5) & 0x7FFFFu, 19) * 4);
        return true;
    }
    if ((insn & 0x7E000000u) == 0x34000000u) {  // CBZ / CBNZ
        conditional = true;
        target = pc + static_cast<uint64_t>(SignExtend((insn >> 5) & 0x7FFFFu, 19) * 4);
        return true;
    }
    if ((insn & 0x7E000000u) == 0x36000000u) {  // TBZ / TBNZ
        conditional = true;
        target = pc + static_cast<uint64_t>(SignExtend((insn >> 5) & 0x3FFFu, 14) * 4);
        return true;
    }
    return false;
}

// Register-indirect branch class: returns false if `insn` is not one. `reg` is the register that holds the
// target (RETAA/RETAB use x30), `isCall` marks BLR/BLRAA/BLRAB/BLRAAZ/BLRABZ. ERET/DRPS report unsupported.
inline constexpr bool IndirectBranch(uint32_t insn, unsigned& reg, bool& isCall, bool& supported) noexcept {
    if ((insn & 0xFE000000u) != 0xD6000000u) return false;
    const unsigned opc = (insn >> 21) & 0xFu;
    const unsigned rn = (insn >> 5) & 0x1Fu;
    isCall = (opc == 1 || opc == 9);
    supported = (opc == 0 || opc == 1 || opc == 2 || opc == 8 || opc == 9);
    reg = (opc == 2 && rn == 31) ? 30u : rn;
    return true;
}

// `readReg(n, value) -> bool` must supply X0..X30 (and n == 31 for SP is never needed here).
template <typename ReadReg>
bool DecodeSuccessors(uint64_t pc, std::span<const uint32_t> code, ReadReg&& readReg, Successors& out,
                      uint64_t vaMask = kVaMask) {
    out = Successors{};
    if (code.empty()) return false;
    const uint32_t insn = code[0];

    uint64_t target = 0;
    bool conditional = false;
    bool isCall = false;
    if (DirectBranchTarget(insn, pc, target, conditional, isCall)) {
        out.Add(target);
        if (conditional) out.Add(pc + 4);
        if (isCall) {
            out.isCall = true;
            out.returnAddr = pc + 4;
        }
        return true;
    }

    unsigned reg = 0;
    bool supported = false;
    if (IndirectBranch(insn, reg, isCall, supported)) {
        uint64_t v = 0;
        if (!supported || !readReg(reg, v)) return false;
        out.Add(v & vaMask);
        if (isCall) {
            out.isCall = true;
            out.returnAddr = pc + 4;
        }
        return true;
    }

    if (IsLoadExclusive(insn)) {
        // Run to just past the closing store-exclusive; any branch leaving the sequence is also a successor.
        // Reserve room for the post-STXR fallthrough so conditional exit branches can never evict it.
        for (size_t i = 1; i < code.size() && i <= 16; ++i) {
            const uint64_t ipc = pc + i * 4;
            if (DirectBranchTarget(code[i], ipc, target, conditional, isCall) && !isCall) {
                if (target < pc || target > ipc) {
                    if (!conditional || out.count + 1 < Successors::kMax) out.Add(target);
                }
                if (!conditional) return out.count != 0;  // unconditional exit before the store
                continue;
            }
            if (IsStoreExclusive(code[i])) {
                out.Add(ipc + 4);
                return true;
            }
        }
        out = Successors{};  // no store found within the window: fall through to a plain step
    }

    out.Add(pc + 4);
    return true;
}

} // namespace wdbg::arm64
