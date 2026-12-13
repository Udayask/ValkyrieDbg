#pragma once

#include "wire_protocol.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>
#include <windows.h>

struct IDiaDataSource;
struct IDiaSession;
struct IDiaSymbol;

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
};

class SymbolManager {
public:
    SymbolManager();
    ~SymbolManager();

    SymbolManager(const SymbolManager&) = delete;
    SymbolManager& operator=(const SymbolManager&) = delete;

    bool Init(std::string& outErr);
    const std::string& GetLoadedMsdiaPath() const { return m_loadedMsdiaPath; }
    void SetSymbolSearchPaths(const std::vector<std::string>& paths);

    // Register a loaded module; loads PDB if isTarget or PDB is available, and caches .pdata for unwinding
    bool OnModuleLoad(const ModuleInfo& mod, const ReadMemFn& readMem, PdbLoadReport* outReport = nullptr);
    void OnModuleUnload(uint32_t pid, uint64_t baseAddress);
    void Clear();

    // Breakpoint resolution
    bool ResolveSourceLine(const std::string& filePath, uint32_t line,
                           uint32_t& outPid, uint64_t& outVA, uint32_t& outActualLine);
    std::vector<ResolvedBpSite> ResolveSourceLineAll(const std::string& filePath, uint32_t line);
    bool ResolveFunction(const std::string& funcName, uint32_t& outPid, uint64_t& outVA);
    bool ResolveEntryPoint(uint32_t pid, const ReadMemFn& readMem, uint64_t& outVA, bool& outIsTargetExe);

    // Address -> source/function lookup
    SourceLocation ResolveAddress(uint32_t pid, uint64_t va);
    bool GetLineRangeForAddress(uint32_t pid, uint64_t va, uint64_t& outStartVA, uint64_t& outEndVA,
                                std::string& outFile, uint32_t& outLine);

    // Stack unwinding via remote PE .pdata UNWIND_INFO
    std::vector<UnwoundFrame> UnwindStack(uint32_t pid, const X64Regs& topRegs, const ReadMemFn& readMem, int maxFrames = 32);

    // Frame locals/parameters & expandable variable inspection
    void ResetVariableHandles();
    uint32_t GetExpandableHandlePid(uint32_t handle) const;
    std::vector<VariableView> GetFrameLocals(const UnwoundFrame& frame, const ReadMemFn& readMem);
    std::vector<VariableView> ExpandVariableHandle(uint32_t handle, const ReadMemFn& readMem);
    bool EvaluateExpression(const UnwoundFrame& frame, const std::string& expr,
                            const ReadMemFn& readMem, VariableView& outVar,
                            const std::vector<VariableView>* precomputedLocals = nullptr);

private:
    struct RuntimeFuncEntry {
        uint32_t beginRva;
        uint32_t endRva;
        uint32_t unwindDataRva;
    };

    struct LoadedModule {
        ModuleInfo info;
        IDiaDataSource* diaSource = nullptr;
        IDiaSession* diaSession = nullptr;
        IDiaSymbol* globalScope = nullptr;
        std::vector<RuntimeFuncEntry> pdata;
        std::unordered_map<uint32_t, std::vector<uint8_t>> unwindInfoCache;
        std::unordered_map<uint64_t, SourceLocation> addrLocCache;
        bool pdataLoaded = false;

        ~LoadedModule();
    };

    struct ModuleKey {
        uint32_t pid = 0;
        uint64_t baseAddress = 0;
        bool operator==(const ModuleKey& o) const { return pid == o.pid && baseAddress == o.baseAddress; }
    };
    struct ModuleKeyHash {
        size_t operator()(const ModuleKey& k) const {
            return std::hash<uint64_t>{}(k.baseAddress) ^ (std::hash<uint32_t>{}(k.pid) * 2654435761u);
        }
    };

    bool CreateDiaDataSource(IDiaDataSource** outSource);
    std::string FindPdbFile(const ModuleInfo& mod, std::vector<std::string>* outSearched = nullptr) const;
    void LoadModulePdata(LoadedModule& mod, const ReadMemFn& readMem);
    LoadedModule* FindModuleForVA(uint32_t pid, uint64_t va);
    bool UnwindOneFrame(uint32_t pid, X64Regs& ioRegs, const ReadMemFn& readMem);

    uint32_t RegisterExpandable(uint32_t pid, uint64_t moduleBase, uint32_t typeSymId, uint64_t addr,
                                bool isPtrDeref, bool fromPointer = false);
    bool IndexPointerHandle(uint32_t handle, int64_t index, const ReadMemFn& readMem, VariableView& outVar);
    VariableView FormatTypedValue(LoadedModule& mod, const std::string& name, IDiaSymbol* typeSym,
                                  uint64_t addr, bool hasAddr, uint64_t regVal, bool isEnregistered,
                                  const ReadMemFn& readMem);
    std::string DescribeType(IDiaSymbol* typeSym);
    bool ResolveRegValue(uint32_t cvRegId, const X64Regs& regs, uint64_t& outVal) const;

    HMODULE m_msdiaModule = nullptr;
    std::string m_loadedMsdiaPath;
    bool m_comInitialized = false;
    std::vector<std::string> m_symbolPaths;
    std::unordered_map<ModuleKey, std::unique_ptr<LoadedModule>, ModuleKeyHash> m_modules;

    uint32_t m_nextVarHandle = 1000;
    std::unordered_map<uint32_t, ExpandableVar> m_expandables;
};

} // namespace wdbg
