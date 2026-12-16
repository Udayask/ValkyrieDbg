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
};

struct VariableView {
    std::string name;
    std::string typeName;
    std::string value;
    uint32_t variablesReference = 0; // non-zero if expandable (struct/pointer/array)
    uint64_t address = 0;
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
};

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
