#pragma once

// ValkyrieProf host-side symbolizer & stack unwinder (HANDOFF §8.3, §8.8 Contract #1).
// Wraps SymbolManager (DIA + x64/ARM64 .pdata unwind) with:
//   - 4 KB remote memory page cache (so .pdata / UNWIND_INFO is read over TCP at most once and survives target exit)
//   - PE export table fallback for system DLLs without PDBs (ntdll.dll, kernelbase.dll, kernel32.dll)
//   - Wait-frame off-CPU detection fallback for Wine where QueryThreadCycleTime may return 0

#include "aggregate.hpp"
#include "classify.hpp"
#include "dia_symbols.hpp"
#include "profile_model.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace wdbg::prof {

class ProfileSymbolizer {
public:
    bool Init(const std::vector<std::string>& symbolPaths, std::string& outErr) {
        if (!m_sym.Init(outErr)) return false;
        if (!symbolPaths.empty()) {
            m_sym.SetSymbolSearchPaths(symbolPaths);
        }
        return true;
    }

    // Registers a module from EvtProfModules / ProfModules, loading its PDB (if found),
    // caching .pdata/.xdata unwind tables, and parsing its PE export table as a PDB-less fallback.
    void RegisterModule(const ModuleInfo& mod, const ReadMemFn& liveReadMem) {
        const ModKey key{mod.pid, mod.baseAddress};
        if (m_loadedMods.find(key) != m_loadedMods.end()) return;

        ModuleInfo copy = mod;
        // Enable PDB discovery for every profiled module; FindPdbCandidates skips absent files cheaply.
        copy.isTarget = 1;
        auto cachedRead = MakeCachedReadFn(mod.pid, liveReadMem);
        m_sym.OnModuleLoad(copy, cachedRead);
        m_loadedMods[key] = copy;

        // Parse PE export table for modules without PDBs (e.g., ntdll.dll, kernelbase.dll, kernel32.dll)
        LoadPeExports(copy, cachedRead);
    }

    // Unwinds and symbolizes one captured sample using its raw stack snapshot + cached remote PE pages.
    void SymbolizeSample(ProfSample& sample, const ReadMemFn& liveReadMem) {
        if (!sample.frames.empty()) return;

        auto hybridRead = MakeSampleReadFn(sample, liveReadMem);

        // §8.8 Contract #1: Host-side unwinding via SymbolManager::UnwindStack (handles both x64 & ARM64EC).
        auto unwound = m_sym.UnwindStack(sample.pid, sample.regs, hybridRead, 48);
        if (unwound.empty() && sample.regs.rip != 0) {
            UnwoundFrame f0{};
            f0.pid = sample.pid;
            f0.rip = sample.regs.rip;
            f0.rsp = sample.regs.rsp;
            f0.loc = m_sym.ResolveAddress(sample.pid, sample.regs.rip);
            unwound.push_back(std::move(f0));
        }

        sample.frames.reserve(unwound.size());
        for (const auto& uf : unwound) {
            ResolvedFrame rf{};
            rf.va = uf.rip;
            rf.pid = uf.pid;
            rf.moduleName = uf.loc.moduleName;
            rf.functionName = uf.loc.functionName;
            rf.sourceFile = uf.loc.sourceFile;
            rf.line = uf.loc.line;

            // Resolve module + CodeKind from loaded modules if DIA didn't fill moduleName
            const ModuleInfo* mod = FindModuleForVa(uf.pid, uf.rip);
            if (mod) {
                if (rf.moduleName.empty()) rf.moduleName = mod->dllName;
                if (!mod->codeRanges.empty() && uf.rip >= mod->baseAddress) {
                    rf.codeKind = CodeKindAtRva(mod->codeRanges, static_cast<uint32_t>(uf.rip - mod->baseAddress));
                } else {
                    rf.codeKind = sample.codeKind;
                }
            } else {
                rf.codeKind = sample.codeKind;
            }

            // B53: Wine's ARM64 syscall stubs aren't exported, so a thread blocked in a syscall shows as ntdll+0x...
            // and the wait-frame fallback below can't see it. Name the stub by its syscall number.
            if (mod && (rf.functionName.empty() || IsSyntheticOffsetName(rf.functionName))) {
                std::string sysName = LookupWineArm64SyscallStub(*mod, uf.rip, MakeCachedReadFn(uf.pid, liveReadMem));
                if (!sysName.empty()) {
                    rf.functionName = std::move(sysName);
                }
            }

            // Fallback to PE export table when no PDB symbol resolved (turns ntdll+0x... into NtWaitForSingleObject)
            if (mod && (rf.functionName.empty() || IsSyntheticOffsetName(rf.functionName))) {
                std::string expName = LookupPeExport(mod->pid, mod->baseAddress,
                                                     static_cast<uint32_t>(uf.rip - mod->baseAddress));
                if (!expName.empty()) {
                    rf.functionName = std::move(expName);
                }
            }

            if (rf.functionName.empty()) {
                char buf[64];
                if (mod && !mod->dllName.empty()) {
                    std::snprintf(buf, sizeof(buf), "%s+0x%llx", mod->dllName.c_str(),
                                  static_cast<unsigned long long>(uf.rip - mod->baseAddress));
                } else {
                    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(uf.rip));
                }
                rf.functionName = buf;
            }

            sample.frames.push_back(std::move(rf));
        }

        // Off-CPU fallback for platforms where QueryThreadCycleTime is unavailable (e.g., Wine):
        // if the top frames are in a known OS blocking wait API, classify the sample as off-CPU.
        if (!sample.isOffCpu) {
            std::string detectedReason = DetectBlockingWaitFrame(sample.frames);
            if (!detectedReason.empty()) {
                sample.isOffCpu = true;
                sample.waitReason = std::move(detectedReason);
            }
        } else if (sample.waitReason.empty() || sample.waitReason == "wait") {
            std::string detectedReason = DetectBlockingWaitFrame(sample.frames);
            if (!detectedReason.empty()) {
                sample.waitReason = std::move(detectedReason);
            } else {
                sample.waitReason.clear();
                sample.waitReason = detail::ClassifyWaitReason(sample);
            }
        }
    }

    static std::string DetectBlockingWaitFrame(const std::vector<ResolvedFrame>& frames) {
        const size_t limit = (std::min)(frames.size(), static_cast<size_t>(4));
        for (size_t i = 0; i < limit; ++i) {
            std::string fn = frames[i].functionName;
            for (char& c : fn) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

            if (fn.find("ntdelayexecution") != std::string::npos ||
                fn.find("zwdelayexecution") != std::string::npos ||
                fn == "sleep" || fn == "sleepex") {
                return "sleep";
            }
            if (fn.find("ntwaitforsingleobject") != std::string::npos ||
                fn.find("zwwaitforsingleobject") != std::string::npos ||
                fn.find("ntwaitformultipleobjects") != std::string::npos ||
                fn.find("zwwaitformultipleobjects") != std::string::npos ||
                fn.find("waitforsingleobject") != std::string::npos ||
                fn.find("waitformultipleobjects") != std::string::npos ||
                fn.find("ntsignalandwaitforsingleobject") != std::string::npos) {
                return "event";
            }
            if (fn.find("rtlsleepconditionvariable") != std::string::npos ||
                fn.find("rtlwaitonaddress") != std::string::npos ||
                fn.find("ntwaitforalertbythreadid") != std::string::npos ||
                fn.find("ntwaitforkeyedevent") != std::string::npos ||
                fn.find("futex") != std::string::npos) {
                return "futex";
            }
            if (fn.find("ntremoveiocompletion") != std::string::npos ||
                fn.find("getqueuedcompletionstatus") != std::string::npos) {
                return "io";
            }
            // B51: an idle thread-pool worker parks in the worker factory.
            if (fn.find("waitforworkviaworkerfactory") != std::string::npos) {
                return "threadpool_idle";
            }
            if (fn.find("ntusergetmessage") != std::string::npos ||
                fn.find("ntusermsgwaitformultipleobjects") != std::string::npos) {
                return "ui_msg";
            }
        }
        return {};
    }

private:
    struct ModKey {
        uint32_t pid = 0;
        uint64_t base = 0;
        bool operator==(const ModKey& o) const { return pid == o.pid && base == o.base; }
    };
    struct ModKeyHash {
        size_t operator()(const ModKey& k) const {
            return std::hash<uint64_t>{}(k.base) ^ (std::hash<uint32_t>{}(k.pid) * 2654435761u);
        }
    };
    struct PageKey {
        uint32_t pid = 0;
        uint64_t pageVa = 0;
        bool operator==(const PageKey& o) const { return pid == o.pid && pageVa == o.pageVa; }
    };
    struct PageKeyHash {
        size_t operator()(const PageKey& k) const {
            return std::hash<uint64_t>{}(k.pageVa) ^ (std::hash<uint32_t>{}(k.pid) * 2654435761u);
        }
    };

    static bool IsSyntheticOffsetName(const std::string& fn) {
        if (fn.empty()) return true;
        if (fn.rfind("0x", 0) == 0) return true;
        return fn.find("+0x") != std::string::npos;
    }

    const ModuleInfo* FindModuleForVa(uint32_t pid, uint64_t va) const {
        for (const auto& [k, m] : m_loadedMods) {
            if (m.pid == pid && va >= m.baseAddress && va < m.baseAddress + static_cast<uint64_t>(m.imageSize)) {
                return &m;
            }
        }
        return nullptr;
    }

    // Cached 4 KB page reader for remote PE metadata (.pdata / UNWIND_INFO / exports).
    ReadMemFn MakeCachedReadFn(uint32_t pid, const ReadMemFn& liveReadMem) {
        return [this, pid, liveReadMem](uint64_t addr, uint32_t size, std::vector<uint8_t>& out) -> bool {
            out.clear();
            if (size == 0) return true;
            if (size > 8u * 1024u * 1024u) return false;
            out.resize(size);

            size_t copied = 0;
            uint64_t cur = addr;
            while (copied < size) {
                const uint64_t pageVa = cur & ~4095ULL;
                const size_t pageOff = static_cast<size_t>(cur - pageVa);
                const size_t chunk = (std::min)(static_cast<size_t>(size - copied), static_cast<size_t>(4096u - pageOff));

                const PageKey pk{pid, pageVa};
                auto it = m_pageCache.find(pk);
                if (it == m_pageCache.end()) {
                    std::vector<uint8_t> page;
                    if (!liveReadMem || !liveReadMem(pageVa, 4096u, page) || page.empty()) {
                        // Partial read fallback for non-page-aligned or truncated regions
                        if (liveReadMem && liveReadMem(cur, static_cast<uint32_t>(chunk), page) && page.size() >= chunk) {
                            std::memcpy(out.data() + copied, page.data(), chunk);
                            copied += chunk;
                            cur += chunk;
                            continue;
                        }
                        if (copied == 0) {
                            out.clear();
                            return false;
                        }
                        out.resize(copied);
                        return true;
                    }
                    it = m_pageCache.emplace(pk, std::move(page)).first;
                }

                const auto& cached = it->second;
                if (pageOff >= cached.size()) {
                    if (copied == 0) {
                        out.clear();
                        return false;
                    }
                    out.resize(copied);
                    return true;
                }
                const size_t avail = (std::min)(chunk, cached.size() - pageOff);
                std::memcpy(out.data() + copied, cached.data() + pageOff, avail);
                copied += avail;
                cur += avail;
                if (avail < chunk) {
                    out.resize(copied);
                    return true;
                }
            }
            return true;
        };
    }

    // Hybrid reader: stack reads hit sample.stackBytes in O(1); PE unwind metadata hits cached remote pages.
    ReadMemFn MakeSampleReadFn(const ProfSample& sample, const ReadMemFn& liveReadMem) {
        auto cachedRemote = MakeCachedReadFn(sample.pid, liveReadMem);
        const uint64_t stackLo = sample.stackBaseVa;
        const uint64_t stackHi = sample.stackBaseVa + static_cast<uint64_t>(sample.stackBytes.size());
        return [stackLo, stackHi, &stackBytes = sample.stackBytes, cachedRemote = std::move(cachedRemote)](
                   uint64_t addr, uint32_t size, std::vector<uint8_t>& out) -> bool {
            if (size == 0) {
                out.clear();
                return true;
            }
            if (!stackBytes.empty() && addr >= stackLo && addr < stackHi) {
                const size_t off = static_cast<size_t>(addr - stackLo);
                if (off + size <= stackBytes.size()) {
                    out.assign(stackBytes.begin() + static_cast<std::ptrdiff_t>(off),
                               stackBytes.begin() + static_cast<std::ptrdiff_t>(off + size));
                    return true;
                }
                // Stack read past snapshot end: don't fall back to live target memory (thread has already resumed
                // and moved its stack!), cleanly stop unwinding here.
                return false;
            }
            return cachedRemote(addr, size, out);
        };
    }

    void LoadPeExports(const ModuleInfo& mod, const ReadMemFn& readMem) {
        if (!readMem || mod.baseAddress == 0) return;
        std::vector<uint8_t> hdr;
        if (!readMem(mod.baseAddress, 4096, hdr) || hdr.size() < 0x40) return;
        uint16_t mz = 0;
        std::memcpy(&mz, hdr.data(), 2);
        if (mz != 0x5A4Du) return;
        uint32_t lfanew = 0;
        std::memcpy(&lfanew, hdr.data() + 0x3C, 4);
        if (lfanew + 24 + 120 > hdr.size()) return;
        uint32_t peSig = 0;
        std::memcpy(&peSig, hdr.data() + lfanew, 4);
        if (peSig != 0x00004550u) return;
        uint16_t optMagic = 0;
        std::memcpy(&optMagic, hdr.data() + lfanew + 24, 2);
        if (optMagic != 0x20Bu) return; // PE32+ (64-bit)

        uint32_t expRva = 0, expSize = 0;
        const size_t expDirOff = static_cast<size_t>(lfanew) + 24 + 112; // DataDirectory[0]
        std::memcpy(&expRva, hdr.data() + expDirOff, 4);
        std::memcpy(&expSize, hdr.data() + expDirOff + 4, 4);
        if (expRva == 0 || expSize < 40 || expSize > 4u * 1024u * 1024u) return;

        std::vector<uint8_t> dirBuf;
        if (!readMem(mod.baseAddress + expRva, 40, dirBuf) || dirBuf.size() < 40) return;
        uint32_t numFuncs = 0, numNames = 0, addrFuncs = 0, addrNames = 0, addrOrds = 0;
        std::memcpy(&numFuncs, dirBuf.data() + 20, 4);
        std::memcpy(&numNames, dirBuf.data() + 24, 4);
        std::memcpy(&addrFuncs, dirBuf.data() + 28, 4);
        std::memcpy(&addrNames, dirBuf.data() + 32, 4);
        std::memcpy(&addrOrds, dirBuf.data() + 36, 4);
        if (numNames == 0 || numNames > 32768 || numFuncs == 0 || numFuncs > 65536) return;

        std::vector<uint8_t> funcsBuf, namesBuf, ordsBuf;
        if (!readMem(mod.baseAddress + addrFuncs, numFuncs * 4, funcsBuf) || funcsBuf.size() < numFuncs * 4) return;
        if (!readMem(mod.baseAddress + addrNames, numNames * 4, namesBuf) || namesBuf.size() < numNames * 4) return;
        if (!readMem(mod.baseAddress + addrOrds, numNames * 2, ordsBuf) || ordsBuf.size() < numNames * 2) return;

        std::vector<std::pair<uint32_t, std::string>> entries;
        entries.reserve(numNames);
        for (uint32_t i = 0; i < numNames; ++i) {
            uint16_t ord = 0;
            uint32_t nameRva = 0;
            std::memcpy(&ord, ordsBuf.data() + i * 2, 2);
            std::memcpy(&nameRva, namesBuf.data() + i * 4, 4);
            if (ord >= numFuncs || nameRva == 0) continue;
            uint32_t fnRva = 0;
            std::memcpy(&fnRva, funcsBuf.data() + static_cast<size_t>(ord) * 4, 4);
            // Skip forwarded exports (whose RVA points inside the export directory itself)
            if (fnRva == 0 || (fnRva >= expRva && fnRva < expRva + expSize)) continue;

            std::vector<uint8_t> nameBytes;
            if (!readMem(mod.baseAddress + nameRva, 96, nameBytes) || nameBytes.empty()) continue;
            size_t len = 0;
            while (len < nameBytes.size() && nameBytes[len] != 0) ++len;
            if (len == 0) continue;
            entries.emplace_back(fnRva, std::string(reinterpret_cast<const char*>(nameBytes.data()), len));
        }

        std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) {
            if (a.first != b.first) return a.first < b.first;
            // Prefer Nt* over Zw* when both alias the exact same syscall stub RVA
            const bool aZw = a.second.rfind("Zw", 0) == 0;
            const bool bZw = b.second.rfind("Zw", 0) == 0;
            if (aZw != bZw) return !aZw;
            return a.second < b.second;
        });

        // B53: a thread blocked in a Wine syscall sits in a native ARM64 stub `movz x8, #n; mov x9, x30; ...;
        // blr x16; ret` that isn't exported. The exported Nt*/Zw* stubs carry the same numbers: native ARM64 ones
        // (`movz x8, #n`), or in an ARM64EC process (ARM64X ntdll, EC export table) x64 ones (`mov r10, rcx;
        // mov eax, n` = 4C 8B D1 B8 imm32). They give the number -> name map.
        std::unordered_map<uint32_t, std::string> sysNames;
        for (const auto& [fnRva, name] : entries) {
            if (name.size() < 3 || !(name.rfind("Nt", 0) == 0 || name.rfind("Zw", 0) == 0)) continue;
            std::vector<uint8_t> insn;
            if (!readMem(mod.baseAddress + fnRva, 8, insn) || insn.size() < 8) continue;
            uint32_t w = 0;
            std::memcpy(&w, insn.data(), 4);
            uint32_t num = 0;
            if ((w & 0xFFE0001Fu) == 0xD2800008u) {  // movz x8, #imm16
                num = (w >> 5) & 0xFFFFu;
            } else if (insn[0] == 0x4C && insn[1] == 0x8B && insn[2] == 0xD1 && insn[3] == 0xB8) {  // mov r10,rcx; mov eax
                std::memcpy(&num, insn.data() + 4, 4);
                if (num > 0xFFFFu) continue;
            } else {
                continue;
            }
            auto [it, inserted] = sysNames.emplace(num, name);
            if (!inserted && it->second.rfind("Zw", 0) == 0 && name.rfind("Nt", 0) == 0) it->second = name;
        }
        if (!sysNames.empty()) {
            m_wineSyscalls[ModKey{mod.pid, mod.baseAddress}] = std::move(sysNames);
        }

        m_exports[ModKey{mod.pid, mod.baseAddress}] = std::move(entries);
    }

    // B53: `pc` is just after `blr x16` in a Wine ARM64 syscall stub (the saved context of a thread inside the
    // syscall, or a return address): find `movz x8, #n` up to 8 instructions back and name the stub by n.
    std::string LookupWineArm64SyscallStub(const ModuleInfo& mod, uint64_t pc, const ReadMemFn& readMem) const {
        auto it = m_wineSyscalls.find(ModKey{mod.pid, mod.baseAddress});
        if (it == m_wineSyscalls.end() || !readMem || pc < mod.baseAddress + 36 || (pc & 3) != 0) return {};
        constexpr uint32_t kBack = 8;
        std::vector<uint8_t> code;
        if (!readMem(pc - 4 * kBack, 4 * kBack, code) || code.size() < 4 * kBack) return {};
        auto word = [&](uint32_t i) {
            uint32_t w = 0;
            std::memcpy(&w, code.data() + 4 * i, 4);
            return w;
        };
        if (word(kBack - 1) != 0xD63F0200u) return {};  // blr x16 right before pc
        for (uint32_t i = kBack - 1; i-- > 0;) {
            const uint32_t w = word(i);
            if ((w & 0xFFE0001Fu) == 0xD2800008u) {
                auto n = it->second.find((w >> 5) & 0xFFFFu);
                return n != it->second.end() ? n->second : std::string();
            }
            if (w == 0xD65F03C0u) break;  // ret: the previous stub
        }
        return {};
    }

    std::string LookupPeExport(uint32_t pid, uint64_t base, uint32_t rva) const {
        auto it = m_exports.find(ModKey{pid, base});
        if (it == m_exports.end() || it->second.empty()) return {};
        const auto& vec = it->second;
        auto ub = std::upper_bound(vec.begin(), vec.end(), rva,
                                   [](uint32_t v, const std::pair<uint32_t, std::string>& e) { return v < e.first; });
        if (ub == vec.begin()) return {};
        --ub;
        // Require the address to lie within 16 KB of the exported function start
        if (rva - ub->first > 0x4000u) return {};
        return ub->second;
    }

    SymbolManager m_sym;
    std::unordered_map<ModKey, ModuleInfo, ModKeyHash> m_loadedMods;
    std::unordered_map<PageKey, std::vector<uint8_t>, PageKeyHash> m_pageCache;
    std::unordered_map<ModKey, std::vector<std::pair<uint32_t, std::string>>, ModKeyHash> m_exports;
    std::unordered_map<ModKey, std::unordered_map<uint32_t, std::string>, ModKeyHash> m_wineSyscalls;  // B53
};

} // namespace wdbg::prof
