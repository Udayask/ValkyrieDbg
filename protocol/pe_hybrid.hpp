#pragma once

// ARM64EC / ARM64X hybrid-image inspection, shared by the agent (breakpoint opcode per address) and the
// adapter (ARM64 unwinding, register naming). Header-only and OS-neutral: it works on any image readable
// through a `read(address, size, dst) -> bool` callback (remote process memory, a file buffer, a test fake).
//
// Layout (validated against dumpbin /loadconfig on MSVC 14.44 ARM64EC output):
//   IMAGE_LOAD_CONFIG_DIRECTORY64 + 0xC8 : CHPEMetadataPointer (VA, relocated in a mapped image)
//   IMAGE_ARM64EC_METADATA        + 0x00 : Version (2)
//                                 + 0x04 : CodeMap (RVA of IMAGE_CHPE_RANGE_ENTRY[])
//                                 + 0x08 : CodeMapCount
//                                 + 0x40 : ExtraRFETable (RVA of ARM64 RUNTIME_FUNCTIONs for native code)
//                                 + 0x44 : ExtraRFETableSize (bytes)
//   IMAGE_CHPE_RANGE_ENTRY        { StartOffset (RVA | kind in bits 0..1), Length }
//                                 kind: 0 = ARM64, 1 = ARM64EC, 2 = x64 (AMD64)
// Plain x64 images have no CHPE metadata, so every lookup reports x64 and nothing else changes.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

namespace wdbg {

enum class CodeKind : uint8_t {
    X64 = 0,      // x64 code (emulated on ARM64 hosts)
    Arm64EC = 1,  // native ARM64EC code (x64-compatible ABI)
    Arm64 = 2,    // classic native ARM64 code (e.g. inside ARM64X system DLLs)
};

inline constexpr bool IsNativeArm64Code(CodeKind k) noexcept { return k == CodeKind::Arm64EC || k == CodeKind::Arm64; }

struct CodeRange {
    uint32_t rva = 0;
    uint32_t length = 0;
    CodeKind kind = CodeKind::X64;
};

struct HybridImageInfo {
    bool isHybrid = false;              // image carries ARM64EC/ARM64X CHPE metadata
    std::vector<CodeRange> codeRanges;  // sorted by rva
    uint32_t extraRfeRva = 0;           // ARM64 .pdata (8-byte RUNTIME_FUNCTIONs) for native code
    uint32_t extraRfeSize = 0;
};

namespace pe_hybrid_detail {
inline constexpr uint32_t kLoadConfigDirIndex = 10;
inline constexpr uint32_t kChpeMetadataPointerOffset = 0xC8;
inline constexpr uint32_t kMaxCodeRanges = 4096;

template <typename T, typename ReadFn>
bool Rd(ReadFn& read, uint64_t addr, T& out) {
    return read(addr, static_cast<uint32_t>(sizeof(T)), reinterpret_cast<uint8_t*>(&out));
}
} // namespace pe_hybrid_detail

// Parses the CHPE code map of the image mapped at `base`. Returns false (and leaves `out` non-hybrid)
// for plain images or unreadable / malformed metadata.
template <typename ReadFn>
bool ParseHybridImage(ReadFn&& read, uint64_t base, uint32_t imageSize, HybridImageInfo& out) {
    using namespace pe_hybrid_detail;
    out = HybridImageInfo{};
    uint32_t lfanew = 0, sig = 0;
    uint16_t magic = 0;
    if (!Rd(read, base + 0x3C, lfanew) || lfanew == 0 || lfanew > 0x10000) return false;
    const uint64_t nt = base + lfanew;
    if (!Rd(read, nt, sig) || sig != 0x00004550u) return false;  // "PE\0\0"
    const uint64_t opt = nt + 4 + 20;
    if (!Rd(read, opt, magic) || magic != 0x20B) return false;   // PE32+ only
    uint16_t machine = 0;
    if (Rd(read, nt + 4, machine) && machine == 0xAA64) {
        // Pure ARM64 image (e.g. Wine's ntdll or the emulator DLL in an ARM64EC process): all native code.
        out.codeRanges.push_back(CodeRange{0, imageSize, CodeKind::Arm64});
        return true;
    }
    uint64_t imageBase = 0;
    uint32_t numDirs = 0;
    if (!Rd(read, opt + 24, imageBase) || !Rd(read, opt + 108, numDirs) || numDirs <= kLoadConfigDirIndex) return false;
    uint32_t lcRva = 0, lcDirSize = 0;
    if (!Rd(read, opt + 112 + kLoadConfigDirIndex * 8, lcRva) || !Rd(read, opt + 116 + kLoadConfigDirIndex * 8, lcDirSize) ||
        lcRva == 0) {
        return false;
    }
    uint32_t lcSize = 0;
    if (!Rd(read, base + lcRva, lcSize) || lcSize < kChpeMetadataPointerOffset + 8) return false;
    uint64_t chpeVa = 0;
    if (!Rd(read, base + lcRva + kChpeMetadataPointerOffset, chpeVa) || chpeVa == 0) return false;

    // Mapped images are relocated; fall back to the preferred base if this one was not.
    uint64_t chpe = 0;
    if (chpeVa >= base && chpeVa < base + imageSize) {
        chpe = chpeVa;
    } else if (chpeVa >= imageBase && chpeVa - imageBase < imageSize) {
        chpe = base + (chpeVa - imageBase);
    } else {
        return false;
    }

    uint32_t version = 0, codeMapRva = 0, codeMapCount = 0, rfeRva = 0, rfeSize = 0;
    if (!Rd(read, chpe + 0x00, version) || !Rd(read, chpe + 0x04, codeMapRva) || !Rd(read, chpe + 0x08, codeMapCount)) {
        return false;
    }
    if (version == 0 || codeMapRva == 0 || codeMapCount == 0 || codeMapCount > kMaxCodeRanges) return false;
    Rd(read, chpe + 0x40, rfeRva);
    Rd(read, chpe + 0x44, rfeSize);

    std::vector<uint8_t> raw(static_cast<size_t>(codeMapCount) * 8);
    if (!read(base + codeMapRva, static_cast<uint32_t>(raw.size()), raw.data())) return false;
    for (uint32_t i = 0; i < codeMapCount; ++i) {
        uint32_t start = 0, len = 0;
        std::memcpy(&start, raw.data() + i * 8, 4);
        std::memcpy(&len, raw.data() + i * 8 + 4, 4);
        CodeRange r{};
        r.rva = start & ~3u;
        r.length = len;
        switch (start & 3u) {
        case 0: r.kind = CodeKind::Arm64; break;
        case 1: r.kind = CodeKind::Arm64EC; break;
        default: r.kind = CodeKind::X64; break;
        }
        if (r.length != 0 && r.rva < imageSize) out.codeRanges.push_back(r);
    }
    std::sort(out.codeRanges.begin(), out.codeRanges.end(),
              [](const CodeRange& a, const CodeRange& b) { return a.rva < b.rva; });
    if (rfeRva != 0 && rfeRva < imageSize && rfeSize != 0 && rfeSize <= imageSize - rfeRva) {
        out.extraRfeRva = rfeRva;
        out.extraRfeSize = rfeSize;
    }
    out.isHybrid = !out.codeRanges.empty();
    return out.isHybrid;
}

// Kind of the code at `rva`. Anything outside the code map (or in a plain image) is x64.
inline CodeKind CodeKindAtRva(const std::vector<CodeRange>& ranges, uint32_t rva) {
    auto it = std::upper_bound(ranges.begin(), ranges.end(), rva,
                               [](uint32_t v, const CodeRange& r) { return v < r.rva; });
    if (it == ranges.begin()) return CodeKind::X64;
    --it;
    return (rva - it->rva < it->length) ? it->kind : CodeKind::X64;
}

} // namespace wdbg
