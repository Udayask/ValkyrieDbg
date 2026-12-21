#pragma once

// OS-free value formatting shared by the DIA symbol engine and the unit tests.
// Decimal mode keeps the long-standing ValkyrieDbg output ("-5", "123 (0x7b)", "65 ('A')", "NAME (4)").
// Hex mode follows the VS native engine: zero-padded to the type size, signed values as two's complement.

#include <cstdint>
#include <cstdio>
#include <string>

namespace wdbg::valfmt {

// Per-thread "Hexadecimal Display" flag. The DAP server sets it (from the request's `format.hex`) around
// variables/evaluate handling; value formatting only runs on that request thread.
inline bool& HexDisplayFlag() {
    thread_local bool flag = false;
    return flag;
}

class ScopedHexDisplay {
public:
    explicit ScopedHexDisplay(bool hex) : m_prev(HexDisplayFlag()) { HexDisplayFlag() = hex; }
    ~ScopedHexDisplay() { HexDisplayFlag() = m_prev; }
    ScopedHexDisplay(const ScopedHexDisplay&) = delete;
    ScopedHexDisplay& operator=(const ScopedHexDisplay&) = delete;

private:
    bool m_prev;
};

inline uint64_t MaskToSize(uint64_t raw, unsigned sizeBytes) {
    if (sizeBytes == 0 || sizeBytes >= 8) return raw;
    return raw & ((1ULL << (sizeBytes * 8)) - 1ULL);
}

inline int64_t SignExtend(uint64_t raw, unsigned sizeBytes) {
    if (sizeBytes == 0 || sizeBytes >= 8) return static_cast<int64_t>(raw);
    const unsigned bits = sizeBytes * 8;
    const uint64_t v = MaskToSize(raw, sizeBytes);
    const uint64_t sign = 1ULL << (bits - 1);
    return static_cast<int64_t>((v ^ sign) - sign);
}

inline std::string HexUnpadded(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

inline std::string HexPadded(uint64_t v, unsigned sizeBytes) {
    if (sizeBytes == 0 || sizeBytes > 8) sizeBytes = 8;
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%0*llx", static_cast<int>(sizeBytes * 2),
                  static_cast<unsigned long long>(MaskToSize(v, sizeBytes)));
    return buf;
}

// Integers (and bitfields, with sizeBytes = storage size).
inline std::string FormatIntegral(uint64_t raw, unsigned sizeBytes, bool isSigned, bool hex) {
    if (hex) return HexPadded(raw, sizeBytes);
    if (isSigned) return std::to_string(SignExtend(raw, sizeBytes));
    const uint64_t v = MaskToSize(raw, sizeBytes);
    return std::to_string(v) + " (" + HexUnpadded(v) + ")";
}

inline std::string FormatChar(uint8_t c, bool hex) {
    const char shown = (c >= 32 && c < 127) ? static_cast<char>(c) : '.';
    char tmp[32];
    if (hex) {
        std::snprintf(tmp, sizeof(tmp), "0x%02x ('%c')", static_cast<unsigned>(c), shown);
    } else {
        std::snprintf(tmp, sizeof(tmp), "%d ('%c')", static_cast<int>(static_cast<signed char>(c)), shown);
    }
    return tmp;
}

// Enum value, optionally with the matching enumerator name.
inline std::string FormatEnum(const std::string& enumeratorName, uint64_t raw, unsigned sizeBytes, bool isSigned,
                              bool hex) {
    std::string num = hex ? HexPadded(raw, sizeBytes)
                          : (isSigned ? std::to_string(SignExtend(raw, sizeBytes))
                                      : std::to_string(MaskToSize(raw, sizeBytes)));
    return enumeratorName.empty() ? num : (enumeratorName + " (" + num + ")");
}

// Element counts (std::vector size/capacity): plain decimal, or a size_t-wide hex value.
inline std::string FormatCount(uint64_t v, bool hex) {
    return hex ? HexPadded(v, 8) : std::to_string(v);
}

} // namespace wdbg::valfmt
