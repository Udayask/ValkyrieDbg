#pragma once

#include "wire_protocol.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace wdbg {

using ReadMemFn = std::function<bool(uint64_t addr, uint32_t size, std::vector<uint8_t>& out)>;

struct SourceLocation {
    bool valid = false;
    std::string moduleName;
    std::string functionName;
    std::string sourceFile;
    uint32_t line = 0;
    uint64_t address = 0;
    uint64_t funcStartVA = 0;
    uint64_t funcLength = 0;
};

struct UnwoundFrame {
    uint32_t pid = 0;
    uint64_t rip = 0;
    uint64_t rsp = 0;
    uint64_t rbp = 0;
    X64Regs regs{};
    SourceLocation loc;
    bool arm64 = false;  // frame executes native ARM64EC/ARM64 code (regs are the ARM64EC CONTEXT view)
    // Address that selects the frame's scope and variable live ranges: rip for the top frame, the call
    // instruction for caller frames (rip - 1 on x64, pc - 4 in native ARM64 code). 0 = use rip.
    // B34: MSVC's ARM64 S_DEFRANGE_REGISTER ranges end right after the BL, so at the return address a caller's
    // d8-d15 / x19-x28 locals looked dead (<unreadable>).
    uint64_t scopeVA = 0;
};

struct VariableView {
    std::string name;
    std::string typeName;
    std::string value;
    uint32_t variablesReference = 0; // non-zero if expandable (struct/pointer/array)
    uint64_t address = 0;
    // Scalar value for breakpoint conditions (set for bool/char/int/enum/float/pointer values and constants).
    bool hasRaw = false;
    bool isFloat = false;
    bool isSigned = false;
    uint64_t raw = 0;   // integer value; sign-extended to 64 bits when isSigned
    double f = 0.0;     // floating value when isFloat
    uint8_t rawSize = 0;  // byte size of the scalar behind `raw` (0 = unknown; conditions then assume 8)
};

struct ExpandableVar {
    uint32_t pid = 0;
    uint64_t moduleBase = 0;
    uint32_t typeSymIndexId = 0;
    uint64_t address = 0;
    bool isPointerDeref = false;
    bool fromPointer = false;
};

struct ResolvedBpSite {
    uint32_t pid = 0;
    uint64_t va = 0;
    uint32_t actualLine = 0;
    std::string matchedSourcePath;
    bool viaPathSuffix = false;
};

// Worktree path-suffix matcher: counts matching trailing path components (case-insensitive,
// '/' and '\' normalized). Returns 0 if the filenames differ, 1 if only the filename matches,
// and >= 2 when parent directories also match (preferred over filename-only fallback).
inline size_t CountMatchingPathSuffixComponents(const std::string& a, const std::string& b) {
    auto splitLower = [](const std::string& s) {
        std::vector<std::string> parts;
        std::string cur;
        for (char ch : s) {
            if (ch == '/' || ch == '\\') {
                if (!cur.empty()) {
                    parts.push_back(std::move(cur));
                    cur.clear();
                }
            } else {
                unsigned char u = static_cast<unsigned char>(ch);
                cur.push_back((u >= 'A' && u <= 'Z') ? static_cast<char>(u + ('a' - 'A')) : ch);
            }
        }
        if (!cur.empty()) parts.push_back(std::move(cur));
        return parts;
    };
    const auto pa = splitLower(a);
    const auto pb = splitLower(b);
    size_t matched = 0;
    size_t ia = pa.size();
    size_t ib = pb.size();
    while (ia > 0 && ib > 0 && pa[ia - 1] == pb[ib - 1]) {
        ++matched;
        --ia;
        --ib;
    }
    return matched;
}

struct PdbLoadReport {
    bool loaded = false;
    std::string resolvedPdbPath;
    std::vector<std::string> searchedPaths;
    uint32_t diaHresult = 0;
    bool guidChecked = false;
    bool guidMatched = true;
    bool ageMatched = true;
    std::string expectedGuid;
    std::string actualGuid;
    uint32_t expectedAge = 0;
    uint32_t actualAge = 0;
    size_t pdataCount = 0;
    uint32_t rejectedPdbs = 0;  // B31: candidates skipped because their GUID/Age did not match the module
};

} // namespace wdbg
