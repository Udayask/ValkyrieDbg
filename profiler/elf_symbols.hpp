#pragma once

// OS-free ELF64 (.symtab / .dynsym) and Linux /proc/kallsyms symbolizers (HANDOFF §8.4, §8.6).
// Resolves Android Wine unix .so, Vulkan/GLES GPU drivers, and Linux ARM64 kernel symbols offline.

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace wdbg::prof {

struct ElfSymbolEntry {
    uint64_t addr = 0; // Virtual address inside ELF (relative to load bias 0 for ET_DYN)
    uint64_t size = 0;
    std::string name;
};

class ElfSymbolTable {
public:
    bool LoadFromFile(const std::string& path) {
        std::ifstream ifs(path, std::ios::binary | std::ios::ate);
        if (!ifs) return false;
        const auto sz = ifs.tellg();
        if (sz < 64 || sz > 256LL * 1024 * 1024) return false;
        std::vector<uint8_t> buf(static_cast<size_t>(sz));
        ifs.seekg(0, std::ios::beg);
        if (!ifs.read(reinterpret_cast<char*>(buf.data()), sz)) return false;
        return ParseFromMemory(buf.data(), buf.size());
    }

    bool ParseFromMemory(const uint8_t* data, size_t size) {
        m_syms.clear();
        m_execLoadBias = 0;
        m_hasExecLoadBias = false;

        if (!data || size < 64) return false;
        // Verify ELF64 little-endian magic (\x7fELF, class=2, data=1)
        if (data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' ||
            data[4] != 2 || data[5] != 1) {
            return false;
        }

        const uint64_t phoff = RdU64(data + 32);
        const uint64_t shoff = RdU64(data + 40);
        const uint16_t phentsize = RdU16(data + 54);
        const uint16_t phnum = RdU16(data + 56);
        const uint16_t shentsize = RdU16(data + 58);
        const uint16_t shnum = RdU16(data + 60);

        // Inspect PT_LOAD segments to compute virtual address bias for file-offset -> ELF vaddr mapping
        if (phoff != 0 && phentsize >= 56 && phnum > 0 && phnum <= 256 &&
            phoff + static_cast<uint64_t>(phnum) * phentsize <= size) {
            for (uint16_t i = 0; i < phnum; ++i) {
                const uint8_t* ph = data + phoff + static_cast<size_t>(i) * phentsize;
                const uint32_t pType = RdU32(ph + 0);
                const uint32_t pFlags = RdU32(ph + 4);
                const uint64_t pOffset = RdU64(ph + 8);
                const uint64_t pVaddr = RdU64(ph + 16);
                if (pType == 1 /* PT_LOAD */ && (pFlags & 1u /* PF_X */)) {
                    m_execLoadBias = static_cast<int64_t>(pVaddr) - static_cast<int64_t>(pOffset);
                    m_hasExecLoadBias = true;
                    break;
                }
            }
        }

        if (shoff == 0 || shentsize < 64 || shnum == 0 || shnum > 4096 ||
            shoff + static_cast<uint64_t>(shnum) * shentsize > size) {
            return false;
        }

        auto loadSymSection = [&](uint32_t wantShType) {
            for (uint16_t i = 0; i < shnum; ++i) {
                const uint8_t* sh = data + shoff + static_cast<size_t>(i) * shentsize;
                const uint32_t shType = RdU32(sh + 4);
                if (shType != wantShType) continue;
                const uint64_t symOff = RdU64(sh + 24);
                const uint64_t symSize = RdU64(sh + 32);
                const uint32_t strIdx = RdU32(sh + 40); // sh_link
                const uint64_t symEntSize = RdU64(sh + 56);
                if (symEntSize < 24 || strIdx >= shnum || symOff + symSize > size) continue;

                const uint8_t* strSh = data + shoff + static_cast<size_t>(strIdx) * shentsize;
                const uint64_t strOff = RdU64(strSh + 24);
                const uint64_t strSize = RdU64(strSh + 32);
                if (strOff + strSize > size) continue;

                const size_t nSyms = static_cast<size_t>(symSize / symEntSize);
                for (size_t k = 0; k < nSyms; ++k) {
                    const uint8_t* sym = data + symOff + k * static_cast<size_t>(symEntSize);
                    const uint32_t stName = RdU32(sym + 0);
                    const uint8_t stInfo = sym[4];
                    const uint16_t stShndx = RdU16(sym + 6);
                    const uint64_t stValue = RdU64(sym + 8);
                    const uint64_t stSize = RdU64(sym + 16);
                    const uint8_t stType = stInfo & 0x0Fu;

                    if (stShndx == 0 || stValue == 0 || stName >= strSize) continue;
                    if (stType != 2 /* STT_FUNC */ && stType != 0 /* STT_NOTYPE */) continue;

                    const char* rawName = reinterpret_cast<const char*>(data + strOff + stName);
                    size_t maxN = static_cast<size_t>(strSize - stName);
                    size_t nLen = 0;
                    while (nLen < maxN && rawName[nLen] != '\0') ++nLen;
                    if (nLen == 0) continue;
                    // Skip ARM64 mapping symbols ($x, $d, $a)
                    if (rawName[0] == '$' && (nLen == 2 || (nLen > 2 && rawName[2] == '.'))) continue;

                    m_syms.push_back(ElfSymbolEntry{stValue, stSize, std::string(rawName, nLen)});
                }
            }
        };

        // Load full .symtab (2) first, then .dynsym (11)
        loadSymSection(2);
        loadSymSection(11);

        std::sort(m_syms.begin(), m_syms.end(), [](const ElfSymbolEntry& a, const ElfSymbolEntry& b) {
            if (a.addr != b.addr) return a.addr < b.addr;
            if (a.size != b.size) return a.size > b.size;
            return a.name < b.name;
        });
        // Deduplicate identical addresses (keeping .symtab / largest-size entry first)
        m_syms.erase(std::unique(m_syms.begin(), m_syms.end(),
                                 [](const ElfSymbolEntry& a, const ElfSymbolEntry& b) {
                                     return a.addr == b.addr && a.name == b.name;
                                 }),
                     m_syms.end());

        return !m_syms.empty();
    }

    // Resolve using file offset inside the ELF (va - mmap.addr + mmap.pgoff).
    std::string ResolveFileOffset(uint64_t fileOffset) const {
        const uint64_t elfVaddr = m_hasExecLoadBias
            ? static_cast<uint64_t>(static_cast<int64_t>(fileOffset) + m_execLoadBias)
            : fileOffset;
        return ResolveVaddr(elfVaddr);
    }

    std::string ResolveVaddr(uint64_t elfVaddr) const {
        if (m_syms.empty()) return {};
        auto ub = std::upper_bound(m_syms.begin(), m_syms.end(), elfVaddr,
                                   [](uint64_t v, const ElfSymbolEntry& e) { return v < e.addr; });
        if (ub == m_syms.begin()) return {};
        --ub;
        if (ub->size > 0) {
            if (elfVaddr - ub->addr < ub->size) return ub->name;
            // Allow small padding/PLT tail tolerance if within 64 bytes
            if (elfVaddr - ub->addr <= ub->size + 64) return ub->name;
            return {};
        }
        // Unsized symbol (e.g. assembly stub): accept within 16 KB
        if (elfVaddr - ub->addr <= 0x4000u) return ub->name;
        return {};
    }

    size_t SymbolCount() const { return m_syms.size(); }

private:
    static uint16_t RdU16(const uint8_t* p) { uint16_t v = 0; std::memcpy(&v, p, 2); return v; }
    static uint32_t RdU32(const uint8_t* p) { uint32_t v = 0; std::memcpy(&v, p, 4); return v; }
    static uint64_t RdU64(const uint8_t* p) { uint64_t v = 0; std::memcpy(&v, p, 8); return v; }

    std::vector<ElfSymbolEntry> m_syms;
    int64_t m_execLoadBias = 0;
    bool m_hasExecLoadBias = false;
};

struct KallsymsEntry {
    uint64_t addr = 0;
    std::string name;
    std::string moduleName; // optional "[kgsl]" -> "kgsl"
};

class KallsymsTable {
public:
    bool LoadFromFile(const std::string& path) {
        std::ifstream ifs(path);
        if (!ifs) return false;
        std::ostringstream oss;
        oss << ifs.rdbuf();
        return ParseText(oss.str());
    }

    bool ParseText(const std::string& text) {
        m_entries.clear();
        std::istringstream iss(text);
        std::string line;
        while (std::getline(iss, line)) {
            if (line.empty()) continue;
            // Format: "<hex_addr> <type> <name> [module]"
            std::istringstream ls(line);
            std::string addrStr, typeStr, nameStr, modStr;
            if (!(ls >> addrStr >> typeStr >> nameStr)) continue;
            if (typeStr.size() != 1) continue;
            const char tc = typeStr[0];
            // Only keep code symbols (T/t/W/w)
            if (tc != 'T' && tc != 't' && tc != 'W' && tc != 'w') continue;

            char* endPtr = nullptr;
            const uint64_t addr = std::strtoull(addrStr.c_str(), &endPtr, 16);
            if (addr == 0 || endPtr == addrStr.c_str()) continue;

            std::string mod;
            if (ls >> modStr) {
                if (modStr.size() >= 2 && modStr.front() == '[' && modStr.back() == ']') {
                    mod = modStr.substr(1, modStr.size() - 2);
                }
            }
            m_entries.push_back(KallsymsEntry{addr, std::move(nameStr), std::move(mod)});
        }

        std::sort(m_entries.begin(), m_entries.end(),
                  [](const KallsymsEntry& a, const KallsymsEntry& b) { return a.addr < b.addr; });
        return !m_entries.empty();
    }

    bool Resolve(uint64_t kernelVa, std::string& outName, std::string& outModule) const {
        if (m_entries.empty()) return false;
        auto ub = std::upper_bound(m_entries.begin(), m_entries.end(), kernelVa,
                                   [](uint64_t v, const KallsymsEntry& e) { return v < e.addr; });
        if (ub == m_entries.begin()) return false;
        --ub;
        // Kernel functions are rarely > 64 KB
        if (kernelVa - ub->addr > 0x10000u) return false;
        outName = ub->name;
        outModule = ub->moduleName.empty() ? "vmlinux" : ub->moduleName;
        return true;
    }

    size_t SymbolCount() const { return m_entries.size(); }

private:
    std::vector<KallsymsEntry> m_entries;
};

} // namespace wdbg::prof
