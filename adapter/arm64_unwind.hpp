#pragma once

// ARM64 virtual unwinder for native frames of ARM64EC / ARM64X / pure ARM64 images (OS-neutral, header-only).
// Implements the Windows ARM64 exception-data format: packed .pdata (Flag 1/2) and .xdata unwind codes,
// including partially executed prologs/epilogs and the MSFT_OP_* custom frames. ARM64EC native frames are
// unwound through the x64 CONTEXT view (X64Arch::Arm64EcGpr mapping), so the result is again an X64Regs.
//
// Reference: "ARM64 exception handling" (learn.microsoft.com, cpp/build/arm64-exception-handling).

#include "arch_traits.hpp"
#include "arm64_decode.hpp"
#include "wire_protocol.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

namespace wdbg::arm64 {

struct RuntimeFunction {  // IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY
    uint32_t beginRva = 0;
    uint32_t unwindData = 0;  // Flag in bits 0..1: 0 = .xdata RVA, 1/2 = packed unwind data
};
static_assert(sizeof(RuntimeFunction) == 8);

struct UnwindRegs {
    uint64_t x[31]{};  // x0..x30 (x29 = fp, x30 = lr)
    uint64_t sp = 0;
    uint64_t pc = 0;
    uint64_t d[8]{};   // d8..d15 (callee-saved FP)
};

enum class UnwindStatus {
    Ok,           // regs now describe the caller frame
    Leaf,         // no unwind data covers pc: caller = lr, sp unchanged
    EcContext,    // MSFT_OP_EC_CONTEXT: an x64 CONTEXT at `contextAddr` describes the caller (EC -> x64 boundary)
    Failed,
};

struct UnwindOutcome {
    UnwindStatus status = UnwindStatus::Failed;
    uint64_t contextAddr = 0;
};

namespace detail {

template <typename Read>
bool Q(Read& read, uint64_t addr, uint64_t& v) {
    return read(addr, 8u, &v);
}

template <typename Read>
struct Machine {
    Read& read;
    UnwindRegs& r;
    bool pcSet = false;
    bool failed = false;
    uint64_t ecContext = 0;

    // `pos` in 8-byte units relative to sp; negative = pre-indexed save (sp moves up by -pos * 8 afterwards).
    void Regs(int reg, int count, int pos) {
        const int off = std::max(0, pos);
        for (int i = 0; i < count; ++i) {
            uint64_t v = 0;
            if (!Q(read, r.sp + 8ull * static_cast<unsigned>(i + off), v)) {
                failed = true;
                return;
            }
            if (reg + i <= 30) r.x[reg + i] = v;
        }
        if (pos < 0) r.sp += 8ull * static_cast<unsigned>(-pos);
    }
    void FpRegs(int reg, int count, int pos) {
        const int off = std::max(0, pos);
        for (int i = 0; i < count; ++i) {
            uint64_t v = 0;
            if (!Q(read, r.sp + 8ull * static_cast<unsigned>(i + off), v)) {
                failed = true;
                return;
            }
            if (reg + i >= 8 && reg + i <= 15) r.d[reg + i - 8] = v;
        }
        if (pos < 0) r.sp += 8ull * static_cast<unsigned>(-pos);
    }
};

inline constexpr size_t CodeLength(uint8_t b) noexcept {
    if (b < 0xC0) return 1;
    if (b < 0xE0) return 2;  // alloc_m, save_regp(_x), save_reg(_x), save_lrpair, save_f*(_x), alloc_z
    switch (b) {
    case 0xE0: return 4;     // alloc_l
    case 0xE2: return 2;     // add_fp
    case 0xE7: return 3;     // save_any_reg
    case 0xF8: return 2;
    case 0xF9: return 3;
    case 0xFA: return 4;
    case 0xFB: return 5;
    default: return 1;
    }
}

// Unwind codes that stand for a prolog/epilog instruction (end / end_c and the custom frame markers do not).
inline constexpr bool IsInstruction(uint8_t b) noexcept {
    return !(b == 0xE4 || b == 0xE5 || (b >= 0xE8 && b <= 0xEC));
}

// Runs codes from `start`, ignoring the first `skip` instruction codes (not yet executed / already undone).
template <typename Read>
void RunCodes(Machine<Read>& m, std::span<const uint8_t> codes, size_t start, unsigned skip) {
    int saveNext = 2;
    for (size_t i = start; i < codes.size() && !m.failed;) {
        const uint8_t b = codes[i];
        const size_t len = CodeLength(b);
        if (i + len > codes.size()) {
            m.failed = true;
            return;
        }
        const uint8_t b1 = len > 1 ? codes[i + 1] : 0;
        const uint8_t b2 = len > 2 ? codes[i + 2] : 0;
        const uint8_t b3 = len > 3 ? codes[i + 3] : 0;
        const unsigned val = (static_cast<unsigned>(b) << 8) | b1;
        i += len;
        if (b == 0xE4) return;  // end
        if (skip > 0 && IsInstruction(b)) {
            --skip;
            continue;
        }

        if (b < 0x20) {  // alloc_s
            m.r.sp += 16ull * (b & 0x1F);
        } else if (b < 0x40) {  // save_r19r20_x
            m.Regs(19, saveNext, -static_cast<int>(b & 0x1F));
        } else if (b < 0x80) {  // save_fplr
            m.Regs(29, 2, b & 0x3F);
        } else if (b < 0xC0) {  // save_fplr_x
            m.Regs(29, 2, -static_cast<int>((b & 0x3F) + 1));
        } else if (b < 0xC8) {  // alloc_m
            m.r.sp += 16ull * (val & 0x7FF);
        } else if (b < 0xCC) {  // save_regp
            m.Regs(19 + static_cast<int>((val >> 6) & 0xF), saveNext, static_cast<int>(val & 0x3F));
        } else if (b < 0xD0) {  // save_regp_x
            m.Regs(19 + static_cast<int>((val >> 6) & 0xF), saveNext, -static_cast<int>((val & 0x3F) + 1));
        } else if (b < 0xD4) {  // save_reg
            m.Regs(19 + static_cast<int>((val >> 6) & 0xF), 1, static_cast<int>(val & 0x3F));
        } else if (b < 0xD6) {  // save_reg_x
            m.Regs(19 + static_cast<int>((val >> 5) & 0xF), 1, -static_cast<int>((val & 0x1F) + 1));
        } else if (b < 0xD8) {  // save_lrpair
            const int z = static_cast<int>(val & 0x3F);
            m.Regs(19 + 2 * static_cast<int>((val >> 6) & 0x7), 1, z);
            m.Regs(30, 1, z + 1);
        } else if (b < 0xDA) {  // save_fregp
            m.FpRegs(8 + static_cast<int>((val >> 6) & 0x7), saveNext, static_cast<int>(val & 0x3F));
        } else if (b < 0xDC) {  // save_fregp_x
            m.FpRegs(8 + static_cast<int>((val >> 6) & 0x7), saveNext, -static_cast<int>((val & 0x3F) + 1));
        } else if (b < 0xDE) {  // save_freg
            m.FpRegs(8 + static_cast<int>((val >> 6) & 0x7), 1, static_cast<int>(val & 0x3F));
        } else if (b == 0xDE) {  // save_freg_x
            m.FpRegs(8 + static_cast<int>((val >> 5) & 0x7), 1, -static_cast<int>((val & 0x1F) + 1));
        } else if (b == 0xDF) {  // alloc_z (SVE): unsupported
            m.failed = true;
        } else if (b == 0xE0) {  // alloc_l
            m.r.sp += 16ull * ((static_cast<uint64_t>(b1) << 16) | (static_cast<uint64_t>(b2) << 8) | b3);
        } else if (b == 0xE1) {  // set_fp
            m.r.sp = m.r.x[29];
        } else if (b == 0xE2) {  // add_fp
            m.r.sp = m.r.x[29] - 8ull * b1;
        } else if (b == 0xE3 || b == 0xE5 || b == 0xEC || b == 0xFC) {
            // nop, end_c, MSFT_OP_CLEAR_UNWOUND_TO_CALL, pac_sign_lr (the PAC is stripped from the result)
        } else if (b == 0xE6) {  // save_next
            saveNext += 2;
            continue;
        } else if (b == 0xE7) {  // save_any_reg: 0pxrrrrr ffoooooo (ff: 0 = X, 1 = D, 2 = Q)
            const bool pair = (b1 & 0x40) != 0;
            const bool wb = (b1 & 0x20) != 0;
            const int reg = b1 & 0x1F;
            const unsigned kind = (b2 >> 6) & 3u;
            const unsigned o = b2 & 0x3Fu;
            const int count = pair ? saveNext : 1;
            const uint64_t stride = (kind == 2) ? 16 : 8;
            const uint64_t off = wb ? 0 : ((pair || kind == 2) ? o * 16ull : o * 8ull);
            for (int i = 0; i < count && !m.failed && kind <= 2; ++i) {
                uint64_t v = 0;  // Q: the low 64 bits are the d register
                if (!Q(m.read, m.r.sp + off + stride * static_cast<unsigned>(i), v)) {
                    m.failed = true;
                    break;
                }
                const int n = reg + i;
                if (kind == 0 && n <= 30) m.r.x[n] = v;
                if (kind != 0 && n >= 8 && n <= 15) m.r.d[n - 8] = v;
            }
            if (kind == 3) m.failed = true;
            if (wb) m.r.sp += (o + 1) * 16ull;
        } else if (b == 0xE9) {  // MSFT_OP_MACHINE_FRAME: { sp, pc } at sp
            uint64_t sp = 0, pc = 0;
            if (!Q(m.read, m.r.sp, sp) || !Q(m.read, m.r.sp + 8, pc)) {
                m.failed = true;
                return;
            }
            m.r.sp = sp;
            m.r.pc = pc;
            m.pcSet = true;
        } else if (b == 0xEA) {  // MSFT_OP_CONTEXT: ARM64_NT_CONTEXT at sp
            const uint64_t c = m.r.sp;
            for (int n = 0; n <= 30 && !m.failed; ++n) {
                if (!Q(m.read, c + 8 + 8ull * static_cast<unsigned>(n), m.r.x[n])) m.failed = true;
            }
            for (int n = 0; n < 8 && !m.failed; ++n) {
                if (!Q(m.read, c + 0x110 + 16ull * static_cast<unsigned>(8 + n), m.r.d[n])) m.failed = true;
            }
            uint64_t sp = 0, pc = 0;
            if (m.failed || !Q(m.read, c + 0x100, sp) || !Q(m.read, c + 0x108, pc)) {
                m.failed = true;
                return;
            }
            m.r.sp = sp;
            m.r.pc = pc;
            m.pcSet = true;
        } else if (b == 0xEB) {  // MSFT_OP_EC_CONTEXT: x64 CONTEXT at sp
            m.ecContext = m.r.sp;
            return;
        } else {
            m.failed = true;  // trap frame / reserved
        }
        saveNext = 2;
    }
}

// Packed unwind data: rebuild the canonical prolog as a list of instructions, undo the executed ones.
struct PackedInsn {
    enum Kind : uint8_t { Nothing, SaveInt, SaveFp, SaveFpLrPre, SaveFpLr, MovFp, Sub } kind = Nothing;
    int regA = 0, regB = -1;  // SaveInt/SaveFp registers (regB = -1: single)
    uint32_t offset = 0;      // byte offset from sp (non pre-indexed) / sub amount / pre-index amount
    uint32_t preIndex = 0;    // SaveInt/SaveFp/Nothing: sp += preIndex after the restore
    bool homing = false;
};

template <typename Read>
void UndoPacked(Machine<Read>& m, const PackedInsn& in) {
    auto load = [&](uint64_t addr, uint64_t& v) {
        if (!Q(m.read, addr, v)) m.failed = true;
    };
    switch (in.kind) {
    case PackedInsn::Nothing:
        m.r.sp += in.preIndex;
        break;
    case PackedInsn::SaveInt:
    case PackedInsn::SaveFp: {
        const uint64_t base = in.preIndex ? m.r.sp : m.r.sp + in.offset;
        uint64_t a = 0, b = 0;
        load(base, a);
        if (in.regB >= 0) load(base + 8, b);
        if (m.failed) return;
        if (in.kind == PackedInsn::SaveInt) {
            m.r.x[in.regA] = a;
            if (in.regB >= 0) m.r.x[in.regB] = b;
        } else {
            m.r.d[in.regA - 8] = a;
            if (in.regB >= 0) m.r.d[in.regB - 8] = b;
        }
        m.r.sp += in.preIndex;
        break;
    }
    case PackedInsn::SaveFpLrPre:
    case PackedInsn::SaveFpLr:
        load(m.r.sp, m.r.x[29]);
        load(m.r.sp + 8, m.r.x[30]);
        if (in.kind == PackedInsn::SaveFpLrPre) m.r.sp += in.offset;
        break;
    case PackedInsn::MovFp:
        m.r.sp = m.r.x[29];
        break;
    case PackedInsn::Sub:
        m.r.sp += in.offset;
        break;
    }
}

inline std::vector<PackedInsn> BuildPackedProlog(uint32_t data) {
    const unsigned regF = (data >> 13) & 7u, regI = (data >> 16) & 0xFu, h = (data >> 20) & 1u, cr = (data >> 21) & 3u;
    const unsigned frameSize = ((data >> 23) & 0x1FFu) * 16u;
    const unsigned intSize = regI * 8u + (cr == 1 ? 8u : 0u);
    const unsigned fpRegs = regF ? regF + 1u : 0u;
    const unsigned savSz = (intSize + fpRegs * 8u + 64u * h + 15u) & ~15u;
    const unsigned local = frameSize > savSz ? frameSize - savSz : 0u;
    std::vector<PackedInsn> p;
    if (cr == 2) p.push_back({});  // pacibsp
    std::vector<int> ints;
    for (unsigned i = 0; i < regI; ++i) ints.push_back(19 + static_cast<int>(i));
    if (cr == 1) ints.push_back(30);
    // `stp x19,lr` has no pre-indexed form: with RegI = 1 and CR = 1 the save area is allocated first
    // (`sub sp,sp,#savsz ; stp x19,lr,[sp]`), as dumpbin /unwindinfo shows for MSVC output.
    const bool lrPairFirst = ints.size() == 2 && ints[1] == 30;
    if (lrPairFirst) p.push_back({PackedInsn::Sub, 0, -1, savSz, 0});
    for (size_t k = 0; k < ints.size(); k += 2) {
        PackedInsn in{PackedInsn::SaveInt, ints[k], k + 1 < ints.size() ? ints[k + 1] : -1,
                      static_cast<uint32_t>(k * 8), (k == 0 && !lrPairFirst) ? savSz : 0u};
        p.push_back(in);
    }
    for (unsigned k = 0; k < fpRegs; k += 2) {
        PackedInsn in{PackedInsn::SaveFp, 8 + static_cast<int>(k), k + 1 < fpRegs ? 9 + static_cast<int>(k) : -1,
                      intSize + k * 8u, (ints.empty() && k == 0) ? savSz : 0u};
        p.push_back(in);
    }
    for (unsigned k = 0; h && k < 4; ++k) {
        PackedInsn in{};
        in.homing = true;
        in.preIndex = (ints.empty() && fpRegs == 0 && k == 0) ? savSz : 0u;
        p.push_back(in);
    }
    auto subs = [&] {
        if (local > 4088) p.push_back({PackedInsn::Sub, 0, -1, 4088u, 0});
        if (local) p.push_back({PackedInsn::Sub, 0, -1, local > 4088 ? local - 4088 : local, 0});
    };
    if (cr >= 2) {
        if (local <= 512) {
            p.push_back({PackedInsn::SaveFpLrPre, 0, -1, local, 0});
        } else {
            subs();
            p.push_back({PackedInsn::SaveFpLr, 0, -1, 0, 0});
        }
        p.push_back({PackedInsn::MovFp, 0, -1, 0, 0});
    } else {
        subs();
    }
    return p;
}

// The canonical epilog undoes the prolog in reverse order without the parameter homing and without
// `mov fp,sp` (verified against dumpbin /unwindinfo on MSVC 14.44 ARM64EC output), then returns.
inline std::vector<PackedInsn> BuildPackedEpilog(uint32_t data) {
    const auto prolog = BuildPackedProlog(data);
    std::vector<PackedInsn> epi;
    for (auto it = prolog.rbegin(); it != prolog.rend(); ++it) {
        if (!it->homing && it->kind != PackedInsn::MovFp) epi.push_back(*it);
    }
    return epi;
}

// Instruction offset of the epilog in a Flag=1 packed function (its last instruction is the ret).
inline uint32_t PackedEpilogStart(uint32_t data) {
    const unsigned funcLen = (data >> 2) & 0x7FFu;
    const unsigned len = static_cast<unsigned>(BuildPackedEpilog(data).size()) + 1;
    return funcLen >= len ? funcLen - len : 0;
}

template <typename Read>
void UnwindPacked(Machine<Read>& m, uint32_t data, uint32_t offsetInsns) {
    const unsigned flag = data & 3u;
    const auto prolog = BuildPackedProlog(data);
    std::vector<PackedInsn> undo(prolog.rbegin(), prolog.rend());  // reverse execution order
    size_t first = 0;
    if (flag == 1 && offsetInsns < prolog.size()) {
        first = prolog.size() - offsetInsns;  // only `offsetInsns` prolog instructions have run
    } else if (flag == 1 && offsetInsns >= PackedEpilogStart(data)) {
        const auto epi = BuildPackedEpilog(data);
        for (size_t i = offsetInsns - PackedEpilogStart(data); i < epi.size() && !m.failed; ++i) UndoPacked(m, epi[i]);
        return;
    }
    for (size_t i = first; i < undo.size() && !m.failed; ++i) UndoPacked(m, undo[i]);
}

template <typename Read>
void UnwindXdata(Machine<Read>& m, uint64_t xdataVa, uint32_t offsetInsns) {
    uint32_t h0 = 0;
    if (!m.read(xdataVa, 4u, &h0)) {
        m.failed = true;
        return;
    }
    const uint32_t funcLen = h0 & 0x3FFFFu;
    const bool e = (h0 >> 21) & 1u;
    uint32_t epilogCount = (h0 >> 22) & 0x1Fu;
    uint32_t codeWords = (h0 >> 27) & 0x1Fu;
    uint64_t p = xdataVa + 4;
    if (epilogCount == 0 && codeWords == 0) {
        uint32_t h1 = 0;
        if (!m.read(p, 4u, &h1)) {
            m.failed = true;
            return;
        }
        epilogCount = h1 & 0xFFFFu;
        codeWords = (h1 >> 16) & 0xFFu;
        p += 4;
    }
    std::vector<uint32_t> scopes;
    if (!e && epilogCount) {
        scopes.resize(std::min<uint32_t>(epilogCount, 1024));
        if (!m.read(p, static_cast<uint32_t>(scopes.size() * 4), scopes.data())) {
            m.failed = true;
            return;
        }
        p += 4ull * epilogCount;
    }
    std::vector<uint8_t> codes(static_cast<size_t>(codeWords) * 4);
    if (!codes.empty() && !m.read(p, static_cast<uint32_t>(codes.size()), codes.data())) {
        m.failed = true;
        return;
    }
    auto insnsFrom = [&](size_t start) {
        unsigned n = 0;
        for (size_t i = start; i < codes.size();) {
            if (codes[i] == 0xE4) break;
            if (IsInstruction(codes[i])) ++n;
            i += CodeLength(codes[i]);
        }
        return n;
    };

    const unsigned prologLen = insnsFrom(0);
    if (offsetInsns < prologLen) {
        RunCodes(m, codes, 0, prologLen - offsetInsns);
        return;
    }
    auto tryEpilog = [&](uint32_t startInsn, size_t codeIndex) {
        const unsigned len = insnsFrom(codeIndex) + 1;  // + ret
        if (offsetInsns >= startInsn && offsetInsns < startInsn + len) {
            RunCodes(m, codes, codeIndex, offsetInsns - startInsn);
            return true;
        }
        return false;
    };
    if (e) {
        const size_t idx = epilogCount;  // E = 1: the field is the code index of the single end-of-function epilog
        const unsigned len = insnsFrom(idx) + 1;
        if (funcLen >= len && tryEpilog(funcLen - len, idx)) return;
    } else {
        for (uint32_t s : scopes) {
            if (tryEpilog(s & 0x3FFFFu, s >> 22)) return;
        }
    }
    RunCodes(m, codes, 0, 0);
}

} // namespace detail

// Function length (bytes) covered by an ARM64 .pdata entry; 0 if unreadable.
template <typename Read>
uint32_t FunctionLength(Read&& read, uint64_t imageBase, const RuntimeFunction& rf) {
    if ((rf.unwindData & 3u) != 0) return ((rf.unwindData >> 2) & 0x7FFu) * 4u;
    uint32_t h0 = 0;
    if (!read(imageBase + rf.unwindData, 4u, &h0)) return 0;
    return (h0 & 0x3FFFFu) * 4u;
}

// Finds the entry covering `rva` in a BeginAddress-sorted ARM64 .pdata table.
template <typename Read>
const RuntimeFunction* LookupFunction(Read&& read, uint64_t imageBase, std::span<const RuntimeFunction> pdata,
                                      uint32_t rva) {
    auto it = std::upper_bound(pdata.begin(), pdata.end(), rva,
                               [](uint32_t v, const RuntimeFunction& e) { return v < e.beginRva; });
    if (it == pdata.begin()) return nullptr;
    --it;
    const uint32_t len = FunctionLength(read, imageBase, *it);
    return (rva - it->beginRva < len) ? &*it : nullptr;
}

// One virtual-unwind step. `read(addr, size, void* dst) -> bool` reads target memory.
template <typename Read>
UnwindOutcome UnwindFrame(Read&& read, uint64_t imageBase, std::span<const RuntimeFunction> pdata, UnwindRegs& io,
                          uint64_t vaMask = kVaMask) {
    UnwindOutcome out{};
    const uint64_t pc = io.pc;
    const RuntimeFunction* rf =
        (pc >= imageBase && pc - imageBase < 0x100000000ull)
            ? LookupFunction(read, imageBase, pdata, static_cast<uint32_t>(pc - imageBase))
            : nullptr;
    if (!rf) {
        if (io.x[30] == 0) return out;
        io.pc = io.x[30] & vaMask;
        out.status = UnwindStatus::Leaf;
        return out;
    }
    const uint32_t offsetInsns = static_cast<uint32_t>((pc - imageBase - rf->beginRva) / 4);
    detail::Machine<Read> m{read, io};
    if ((rf->unwindData & 3u) != 0) {
        detail::UnwindPacked(m, rf->unwindData, offsetInsns);
    } else {
        detail::UnwindXdata(m, imageBase + rf->unwindData, offsetInsns);
    }
    if (m.failed) return out;
    if (m.ecContext) {
        out.status = UnwindStatus::EcContext;
        out.contextAddr = m.ecContext;
        return out;
    }
    if (!m.pcSet) io.pc = io.x[30] & vaMask;
    out.status = io.pc ? UnwindStatus::Ok : UnwindStatus::Failed;
    return out;
}

// --- ARM64EC glue: native register state carried in the x64 CONTEXT view ----------------------------------

inline UnwindRegs FromEcContext(const X64Regs& r) {
    UnwindRegs u{};
    for (unsigned n = 0; n <= 30; ++n) X64Arch::Arm64EcGpr(r, n, u.x[n]);
    u.sp = r.rsp;
    u.pc = r.rip;
    for (int i = 0; i < 8; ++i) u.d[i] = r.xmmLow[8 + i];
    return u;
}

inline void ToEcContext(const UnwindRegs& u, X64Regs& r) {
    for (unsigned n = 0; n <= 30; ++n) X64Arch::Arm64EcSetGpr(r, n, u.x[n]);
    r.rsp = u.sp;
    r.rip = u.pc;
    for (int i = 0; i < 8; ++i) r.xmmLow[8 + i] = u.d[i];
}

// x64 CONTEXT (as stored by MSFT_OP_EC_CONTEXT) -> X64Regs.
template <typename Read>
bool ReadX64Context(Read&& read, uint64_t ctx, X64Regs& r) {
    uint8_t buf[0x2A0];
    if (!read(ctx, static_cast<uint32_t>(sizeof(buf)), buf)) return false;
    auto u64 = [&](size_t off) {
        uint64_t v = 0;
        std::memcpy(&v, buf + off, 8);
        return v;
    };
    std::memcpy(&r.eflags, buf + 0x44, 4);
    r.rax = u64(0x78); r.rcx = u64(0x80); r.rdx = u64(0x88); r.rbx = u64(0x90);
    r.rsp = u64(0x98); r.rbp = u64(0xA0); r.rsi = u64(0xA8); r.rdi = u64(0xB0);
    r.r8 = u64(0xB8); r.r9 = u64(0xC0); r.r10 = u64(0xC8); r.r11 = u64(0xD0);
    r.r12 = u64(0xD8); r.r13 = u64(0xE0); r.r14 = u64(0xE8); r.r15 = u64(0xF0);
    r.rip = u64(0xF8);
    for (int i = 0; i < 8; ++i) {
        r.x87Low[i] = u64(0x120 + 16 * i);
        std::memcpy(&r.x87High[i], buf + 0x128 + 16 * i, 2);
    }
    for (int i = 0; i < 16; ++i) r.xmmLow[i] = u64(0x1A0 + 16 * i);
    return r.rip != 0;
}

// CodeView CV_ARM64_* register id (cvconst.h) -> value, for locals of native ARM64EC frames. Values are
// hardcoded so this stays usable without the DIA SDK headers.
inline bool CvArm64RegValue(uint32_t cv, const X64Regs& r, uint64_t& out) {
    if (cv >= 10 && cv <= 40) {  // CV_ARM64_W0..W30
        if (!X64Arch::Arm64EcGpr(r, cv - 10, out)) return false;
        out &= 0xFFFFFFFFull;
        return true;
    }
    if (cv == 41 || cv == 82) {  // WZR / ZR
        out = 0;
        return true;
    }
    if (cv >= 50 && cv <= 78) return X64Arch::Arm64EcGpr(r, cv - 50, out);  // X0..X28 (IP0/IP1 = X16/X17)
    switch (cv) {
    case 79: out = r.rbp; return true;                    // FP
    case 80: return X64Arch::Arm64EcGpr(r, 30, out);      // LR
    case 81: out = r.rsp; return true;                    // SP
    case 83: out = r.rip; return true;                    // PC
    default: break;
    }
    auto vec = [&](uint32_t first, uint64_t mask) {
        const uint32_t n = cv - first;
        if (n > 15) return false;  // v16..v31 are not part of the ARM64EC context
        out = r.xmmLow[n] & mask;
        return true;
    };
    if (cv >= 100 && cv <= 131) return vec(100, 0xFFFFFFFFull);  // S0..S31
    if (cv >= 140 && cv <= 171) return vec(140, ~0ull);          // D0..D31
    if (cv >= 180 && cv <= 211) return vec(180, ~0ull);          // Q0..Q31 (low half)
    if (cv >= 310 && cv <= 341) return vec(310, ~0ull);          // V0..V31 (low half)
    return false;
}

} // namespace wdbg::arm64
