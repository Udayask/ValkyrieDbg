#pragma once

// Plug-in EC / emulation classification table (HANDOFF §8.3, §8.8 Contract #4).
// The x64 core ships base rules (x64 PE, Kernel, Unknown) plus CHPE CodeRange kind lookup;
// ARM64-specific rules (thunks, FEX JIT, Wine unix, GPU driver) plug in via ClassifierTable without
// touching the aggregator or exporters.

#include "pe_hybrid.hpp"
#include "profile_model.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace wdbg::prof {

struct ClassifyContext {
    uint32_t pid = 0;
    uint64_t va = 0;
    const ModuleInfo* module = nullptr;  // nullptr when outside all known modules
    const std::string& functionName;
    CodeKind codeKind = CodeKind::X64;
    bool hasModule = false;
};

// Returns true and sets `outBucket` if this rule claims the address.
using ClassifyRuleFn = std::function<bool(const ClassifyContext&, EcBucket& outBucket)>;

namespace detail {

inline std::string ToLowerAscii(const std::string& s) {
    std::string out = s;
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

inline bool StartsWith(const std::string& s, const char* prefix) {
    return s.rfind(prefix, 0) == 0;
}

inline bool Contains(const std::string& s, const char* needle) {
    return s.find(needle) != std::string::npos;
}

// Lower-case file name of a module path ("/system/lib64/libvulkan.so.1" -> "libvulkan.so.1"). simpleperf and
// /proc/<pid>/maps importers report full paths; the agent reports PE file names.
inline std::string ModuleBaseNameLower(const std::string& path) {
    const size_t cut = path.find_last_of("/\\");
    return ToLowerAscii(cut == std::string::npos ? path : path.substr(cut + 1));
}

// "x.so", "x.so.1", "x.so.1.2.3" (a versioned ELF shared object). `n` is a lower-case file name.
inline bool IsUnixSharedObject(const std::string& n) {
    const size_t pos = n.rfind(".so");
    if (pos == std::string::npos || pos == 0) return false;
    // The last ".so" must be followed by nothing, or by ".<digits>" groups only.
    size_t i = pos + 3;
    if (i == n.size()) return true;
    // A later ".so" can't exist (rfind), so check that the tail is a version suffix.
    while (i < n.size()) {
        if (n[i] != '.' || i + 1 >= n.size() || !std::isdigit(static_cast<unsigned char>(n[i + 1]))) return false;
        ++i;
        while (i < n.size() && std::isdigit(static_cast<unsigned char>(n[i]))) ++i;
    }
    return true;
}

} // namespace detail

class ClassifierTable {
public:
    // Register a higher-priority custom rule (evaluated before base rules).
    void AddRule(ClassifyRuleFn rule) {
        m_customRules.push_back(std::move(rule));
    }

    // Standard x64 base rules: kernel range, then PE module -> X64Pe (or CHPE CodeKind if present), else Unknown.
    static ClassifierTable CreateX64Base() {
        return ClassifierTable{};
    }

    // Full hybrid ARM64EC / Android / WoA rule set (§8.3 table), registered as plug-in rules on top of the x64 base.
    static ClassifierTable CreateWithArm64EcRules() {
        ClassifierTable tbl;
        // 1. EC thunks (highest priority — inside a PE module with thunk symbol names).
        // Note: `#`-prefixed ARM64EC names (`#MyFunc`) are native ARM64EC function bodies, NOT thunks.
        tbl.AddRule([](const ClassifyContext& ctx, EcBucket& out) {
            if (detail::Contains(ctx.functionName, "$ientry_thunk$") ||
                detail::Contains(ctx.functionName, "$iexit_thunk$") ||
                detail::Contains(ctx.functionName, "__os_arm64x_")) {
                out = EcBucket::EcThunk;
                return true;
            }
            return false;
        });
        // 2. Emulator runtime DLLs / shared libraries (including Winlator Proton 9's libarm64ecfex.dll, §8.7 #1)
        tbl.AddRule([](const ClassifyContext& ctx, EcBucket& out) {
            if (!ctx.hasModule || !ctx.module) return false;
            std::string n = detail::ModuleBaseNameLower(ctx.module->dllName);
            if (detail::Contains(n, "libfexcore") || detail::Contains(n, "libarm64ecfex") ||
                detail::Contains(n, "xtajit64") || detail::Contains(n, "xtajit")) {
                out = EcBucket::EmulatorRuntime;
                return true;
            }
            return false;
        });
        // 3. Wine PE & Wine unix modules BEFORE GPU driver so winevulkan.dll / winevulkan.so
        //    stay in Wine PE / Wine Unix (preserving d3d12 -> winevulkan -> Wine unix -> GPU driver).
        tbl.AddRule([](const ClassifyContext& ctx, EcBucket& out) {
            if (!ctx.hasModule || !ctx.module) return false;
            std::string n = detail::ModuleBaseNameLower(ctx.module->dllName);
            bool isSo = detail::IsUnixSharedObject(n);
            if (detail::StartsWith(n, "wine") || detail::StartsWith(n, "libwine") || n == "ntdll.dll" ||
                n == "ntdll.so") {
                out = isSo ? EcBucket::WineUnix : EcBucket::WinePe;
                return true;
            }
            return false;
        });
        // 4. GPU driver modules (anchored matches — does not swallow winevulkan)
        tbl.AddRule([](const ClassifyContext& ctx, EcBucket& out) {
            if (!ctx.hasModule || !ctx.module) return false;
            std::string n = detail::ModuleBaseNameLower(ctx.module->dllName);
            if (detail::StartsWith(n, "vulkan.") || detail::StartsWith(n, "vulkan_") ||
                detail::StartsWith(n, "libvulkan") || detail::StartsWith(n, "libgles") ||
                detail::Contains(n, "kgsl") || detail::Contains(n, "adreno")) {
                out = EcBucket::GpuDriver;
                return true;
            }
            return false;
        });
        // 5. Remaining Wine / Linux unix .so / .so.N libraries
        tbl.AddRule([](const ClassifyContext& ctx, EcBucket& out) {
            if (!ctx.hasModule || !ctx.module) return false;
            if (detail::IsUnixSharedObject(detail::ModuleBaseNameLower(ctx.module->dllName))) {
                out = EcBucket::WineUnix;
                return true;
            }
            return false;
        });
        // 6. Anonymous executable memory outside any module on ARM64EC/FEX -> FEX/xtajit JIT
        tbl.AddRule([](const ClassifyContext& ctx, EcBucket& out) {
            // ARM64: see HANDOFF §8 — Linux arm64 kernel linear map starts at 0xFFFF000000000000.
            if (!ctx.hasModule && ctx.va != 0 && ctx.va < 0xFFFF000000000000ULL) {
                out = EcBucket::FexJit;
                return true;
            }
            return false;
        });
        return tbl;
    }

    EcBucket Classify(uint32_t pid, uint64_t va, const std::string& functionName,
                      const std::vector<ModuleInfo>& modules, CodeKind* outCodeKind = nullptr,
                      const CodeKind* hintCodeKind = nullptr) const {
        // ARM64: see HANDOFF §8 — x64 canonical kernel space begins at 0xFFFF800000000000, while
        // arm64 Linux kernel linear map begins at 0xFFFF000000000000 (TTBR1).
        if (va >= 0xFFFF000000000000ULL) {
            if (outCodeKind) {
                // ARM64: see HANDOFF §8 — preserve caller hint instead of forcing CodeKind::Arm64 on x64.
                *outCodeKind = hintCodeKind ? *hintCodeKind : CodeKind::X64;
            }
            return EcBucket::Kernel;
        }

        const ModuleInfo* foundMod = nullptr;
        CodeKind kind = hintCodeKind ? *hintCodeKind : CodeKind::X64;
        for (const auto& m : modules) {
            if ((pid == 0 || m.pid == pid) && va >= m.baseAddress && va - m.baseAddress < m.imageSize) {
                foundMod = &m;
                if (!m.codeRanges.empty()) {
                    kind = CodeKindAtRva(m.codeRanges, static_cast<uint32_t>(va - m.baseAddress));
                }
                break;
            }
        }
        if (outCodeKind) *outCodeKind = kind;

        ClassifyContext ctx{pid, va, foundMod, functionName, kind, foundMod != nullptr};
        for (const auto& rule : m_customRules) {
            EcBucket b = EcBucket::Unknown;
            if (rule(ctx, b)) return b;
        }

        // Base classification by PE CodeRange kind (or importer-supplied ResolvedFrame::codeKind)
        if (foundMod) {
            if (kind == CodeKind::Arm64) return EcBucket::NativeArm64;
            if (kind == CodeKind::Arm64EC) return EcBucket::NativeArm64EC;
            return EcBucket::X64Pe;
        }
        return EcBucket::Unknown;
    }

    EcBucket ClassifyFrame(const ResolvedFrame& fr, uint32_t fallbackPid,
                           const std::vector<ModuleInfo>& modules) const {
        return Classify(fr.pid ? fr.pid : fallbackPid, fr.va, fr.functionName, modules, nullptr, &fr.codeKind);
    }

private:
    std::vector<ClassifyRuleFn> m_customRules;
};

// ARM64: see HANDOFF §8 — the FEX/Wine/GPU buckets depend on the *host* machine, not on the agent build: an x64
// agent under FEX on an ARM64 phone (agentBuild "x64", nativeMachine "arm64") samples the same emulated stack as
// the native ARM64EC agent.
inline bool SessionOnArm64Host(const ProfileSessionData& s) {
    const std::string m = detail::ToLowerAscii(s.nativeMachine);
    if (m == "arm64" || m == "aarch64") return true;
    if (!m.empty()) return false;  // known non-ARM host
    if (detail::ToLowerAscii(s.agentBuild) == "arm64ec") return true;
    const std::string h = detail::ToLowerAscii(s.hostDesc);  // older captures: only the host line is known
    return detail::Contains(h, "arm64") || detail::Contains(h, "aarch64");
}

inline ClassifierTable SelectClassifier(const ProfileSessionData& s, bool forceArm64Rules = false) {
    return (forceArm64Rules || SessionOnArm64Host(s)) ? ClassifierTable::CreateWithArm64EcRules()
                                                       : ClassifierTable::CreateX64Base();
}

} // namespace wdbg::prof
