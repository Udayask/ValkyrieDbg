#include "dia_symbols.hpp"
#include "value_format.hpp"

#include <cvconst.h>
#include <dia2.h>
#include <objbase.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <sstream>

namespace wdbg {

namespace {

template <typename T>
class ComPtr {
public:
    ComPtr() = default;
    explicit ComPtr(T* p) : m_p(p) {}
    ~ComPtr() { Reset(); }

    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;

    ComPtr(ComPtr&& other) noexcept : m_p(other.m_p) { other.m_p = nullptr; }
    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) {
            Reset();
            m_p = other.m_p;
            other.m_p = nullptr;
        }
        return *this;
    }

    void Reset(T* p = nullptr) {
        if (m_p) {
            m_p->Release();
        }
        m_p = p;
    }

    T* Get() const { return m_p; }
    T** Put() {
        Reset();
        return &m_p;
    }
    T* operator->() const { return m_p; }
    explicit operator bool() const { return m_p != nullptr; }

private:
    T* m_p = nullptr;
};

std::string WideToUtf8(const wchar_t* ws) {
    if (!ws || !ws[0]) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (needed <= 1) return {};
    std::wstring out(static_cast<size_t>(needed - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, out.data(), needed);
    return out;
}

std::string BstrToUtf8(BSTR b) {
    if (!b) return {};
    std::string s = WideToUtf8(b);
    SysFreeString(b);
    return s;
}

std::string NormalizePathLower(std::string p) {
    std::replace(p.begin(), p.end(), '/', '\\');
    std::transform(p.begin(), p.end(), p.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return p;
}

std::string FileNameLower(const std::string& p) {
    std::string n = NormalizePathLower(p);
    size_t pos = n.find_last_of('\\');
    return (pos == std::string::npos) ? n : n.substr(pos + 1);
}

std::string Hex64(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
    return buf;
}

bool ReadU64(const ReadMemFn& readMem, uint64_t addr, uint64_t& out) {
    std::vector<uint8_t> buf;
    if (!readMem(addr, 8, buf) || buf.size() != 8) return false;
    std::memcpy(&out, buf.data(), 8);
    return true;
}

uint64_t* GetX64RegByUnwindIndex(X64Regs& regs, uint8_t idx) {
    switch (idx) {
    case 0: return &regs.rax;
    case 1: return &regs.rcx;
    case 2: return &regs.rdx;
    case 3: return &regs.rbx;
    case 4: return &regs.rsp;
    case 5: return &regs.rbp;
    case 6: return &regs.rsi;
    case 7: return &regs.rdi;
    case 8: return &regs.r8;
    case 9: return &regs.r9;
    case 10: return &regs.r10;
    case 11: return &regs.r11;
    case 12: return &regs.r12;
    case 13: return &regs.r13;
    case 14: return &regs.r14;
    case 15: return &regs.r15;
    default: return nullptr;
    }
}

using PFN_DllGetClassObject = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, LPVOID*);

} // namespace

SymbolManager::LoadedModule::~LoadedModule() {
    if (globalScope) globalScope->Release();
    if (diaSession) diaSession->Release();
    if (diaSource) diaSource->Release();
}

SymbolManager::SymbolManager() = default;

SymbolManager::~SymbolManager() {
    Clear();
    if (m_msdiaModule) {
        FreeLibrary(m_msdiaModule);
        m_msdiaModule = nullptr;
    }
    if (m_comInitialized) {
        CoUninitialize();
    }
}

bool SymbolManager::Init(std::string& outErr) {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (SUCCEEDED(hr)) {
        m_comInitialized = true;
    }

    // Load msdia140.dll from the directory containing dbg_adapter.exe first (zero registration needed)
    wchar_t exePath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::filesystem::path exeDir = std::filesystem::path(exePath).parent_path();
    std::filesystem::path localDia = exeDir / L"msdia140.dll";

    m_msdiaModule = LoadLibraryW(localDia.c_str());
    if (!m_msdiaModule) {
        m_msdiaModule = LoadLibraryW(L"msdia140.dll");
    }
    if (!m_msdiaModule) {
        outErr = "Failed to load msdia140.dll next to dbg_adapter.exe or on PATH";
        return false;
    }
    wchar_t modPath[MAX_PATH]{};
    if (GetModuleFileNameW(m_msdiaModule, modPath, MAX_PATH) > 0) {
        m_loadedMsdiaPath = WideToUtf8(modPath);
    }
    return true;
}

void SymbolManager::SetSymbolSearchPaths(const std::vector<std::string>& paths) {
    m_symbolPaths = paths;
}

bool SymbolManager::CreateDiaDataSource(IDiaDataSource** outSource) {
    *outSource = nullptr;
    if (!m_msdiaModule) return false;
    auto getClassObj = reinterpret_cast<PFN_DllGetClassObject>(GetProcAddress(m_msdiaModule, "DllGetClassObject"));
    if (!getClassObj) return false;

    ComPtr<IClassFactory> factory;
    HRESULT hr = getClassObj(CLSID_DiaSource, IID_IClassFactory, reinterpret_cast<void**>(factory.Put()));
    if (FAILED(hr) || !factory) return false;

    hr = factory->CreateInstance(nullptr, IID_IDiaDataSource, reinterpret_cast<void**>(outSource));
    return SUCCEEDED(hr) && *outSource != nullptr;
}

std::vector<std::string> SymbolManager::FindPdbCandidates(const ModuleInfo& mod, std::vector<std::string>* outSearched) const {
    namespace fs = std::filesystem;
    std::vector<std::string> found;
    auto consider = [&](const std::string& path) {
        if (outSearched) outSearched->push_back(path);
        std::error_code ec;
        if (!fs::exists(path, ec)) return;
        std::string key = NormalizePathLower(path);
        for (const auto& f : found) {
            if (NormalizePathLower(f) == key) return;
        }
        found.push_back(path);
    };

    // 1. Direct path embedded in PE CodeView record (works seamlessly on local Windows / matching paths)
    if (!mod.pdbPath.empty()) {
        consider(mod.pdbPath);
    }

    // Extract PDB filename from CodeView path or derive from DLL name
    std::string pdbFileName;
    if (!mod.pdbPath.empty()) {
        pdbFileName = fs::path(mod.pdbPath).filename().string();
    } else if (!mod.dllName.empty()) {
        pdbFileName = fs::path(mod.dllName).replace_extension(".pdb").filename().string();
    }
    if (pdbFileName.empty()) return found;

    // 2. Search configured symbol directories (essential for Wine Linux / Android ARM64EC where remote path differs).
    //    All existing candidates are returned: a stale copy earlier in the list must not hide a matching one later.
    for (const auto& dir : m_symbolPaths) {
        consider((fs::path(dir) / pdbFileName).string());
    }
    return found;
}

void SymbolManager::LoadModulePdata(LoadedModule& mod, const ReadMemFn& readMem) {
    if (mod.pdataLoaded || !readMem) return;
    mod.pdataLoaded = true;

    // ARM64EC / ARM64X / pure ARM64: native code map and the ARM64 .pdata that covers it.
    {
        auto rd = [&](uint64_t addr, uint32_t size, void* dst) {
            std::vector<uint8_t> b;
            if (!readMem(addr, size, b) || b.size() < size) return false;
            std::memcpy(dst, b.data(), size);
            return true;
        };
        HybridImageInfo hy{};
        ParseHybridImage(rd, mod.info.baseAddress, mod.info.imageSize, hy);
        mod.codeRanges = !hy.codeRanges.empty() ? hy.codeRanges : mod.info.codeRanges;
        uint32_t rfeRva = hy.extraRfeRva, rfeSize = hy.extraRfeSize;
        const bool pureArm64 = mod.codeRanges.size() == 1 && mod.codeRanges[0].rva == 0 &&
                               mod.codeRanges[0].kind == CodeKind::Arm64;
        if (pureArm64) {  // the regular exception directory holds 8-byte ARM64 entries
            std::vector<uint8_t> h;
            if (readMem(mod.info.baseAddress, 4096, h) && h.size() >= 0x40) {
                uint32_t lfanew = 0;
                std::memcpy(&lfanew, h.data() + 0x3C, 4);
                const size_t dirOff = static_cast<size_t>(lfanew) + 24 + 112 + IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8;
                if (dirOff + 8 <= h.size()) {
                    std::memcpy(&rfeRva, h.data() + dirOff, 4);
                    std::memcpy(&rfeSize, h.data() + dirOff + 4, 4);
                }
            }
        }
        std::vector<uint8_t> rfe;
        if (rfeRva && rfeSize >= sizeof(arm64::RuntimeFunction) && rfeSize <= 8u * 1024u * 1024u &&
            readMem(mod.info.baseAddress + rfeRva, rfeSize, rfe)) {
            mod.arm64Pdata.resize(rfe.size() / sizeof(arm64::RuntimeFunction));
            std::memcpy(mod.arm64Pdata.data(), rfe.data(), mod.arm64Pdata.size() * sizeof(arm64::RuntimeFunction));
        }
        if (pureArm64) return;
    }

    std::vector<uint8_t> hdrBuf;
    if (!readMem(mod.info.baseAddress, 4096, hdrBuf) || hdrBuf.size() < sizeof(IMAGE_DOS_HEADER)) {
        return;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, hdrBuf.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return;

    size_t ntOff = static_cast<size_t>(dos.e_lfanew);
    if (ntOff + sizeof(IMAGE_NT_HEADERS64) > hdrBuf.size()) return;

    IMAGE_NT_HEADERS64 nt{};
    std::memcpy(&nt, hdrBuf.data() + ntOff, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return;
    }

    if (nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION) return;
    const auto& excDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (excDir.VirtualAddress == 0 || excDir.Size < sizeof(RuntimeFuncEntry) || excDir.Size > 8u * 1024u * 1024u) {
        return;
    }

    std::vector<uint8_t> pdataBuf;
    if (!readMem(mod.info.baseAddress + excDir.VirtualAddress, excDir.Size, pdataBuf)) {
        return;
    }

    size_t count = pdataBuf.size() / sizeof(RuntimeFuncEntry);
    mod.pdata.resize(count);
    std::memcpy(mod.pdata.data(), pdataBuf.data(), count * sizeof(RuntimeFuncEntry));
}

bool SymbolManager::OnModuleLoad(const ModuleInfo& modInfo, const ReadMemFn& readMem, PdbLoadReport* outReport) {
    auto mod = std::make_unique<LoadedModule>();
    mod->info = modInfo;

    PdbLoadReport report{};
    // Only load PDBs for target DLLs (or if explicitly found in symbolPaths) to keep startup instant
    bool loadedPdb = false;
    if (modInfo.isTarget) {
        bool hasPeGuid = false;
        for (uint8_t gb : modInfo.pdbGuid) {
            if (gb != 0) { hasPeGuid = true; break; }
        }
        GUID expectedG{};
        std::memcpy(&expectedG, modInfo.pdbGuid, sizeof(GUID));
        auto fmtGuid = [](const GUID& g) {
            char buf[64];
            std::snprintf(buf, sizeof(buf),
                          "%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                          static_cast<unsigned long>(g.Data1), g.Data2, g.Data3,
                          g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                          g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
            return std::string(buf);
        };

        // B31: a PDB whose GUID/Age does not match the module's CodeView record describes a different
        // build, so its line table and variable locations would be silently wrong. Never use it: try the
        // next candidate, and if none match, run symbol-less (the mismatch is still reported).
        for (const std::string& pdbFile : FindPdbCandidates(modInfo, &report.searchedPaths)) {
            IDiaDataSource* src = nullptr;
            if (!CreateDiaDataSource(&src)) break;
            std::wstring wPdb = Utf8ToWide(pdbFile);
            HRESULT hr = src->loadDataFromPdb(wPdb.c_str());
            report.diaHresult = static_cast<uint32_t>(hr);
            IDiaSession* sess = nullptr;
            IDiaSymbol* global = nullptr;
            if (SUCCEEDED(hr)) {
                HRESULT hrSess = src->openSession(&sess);
                report.diaHresult = static_cast<uint32_t>(hrSess);
                if (SUCCEEDED(hrSess) && sess) {
                    sess->put_loadAddress(modInfo.baseAddress);
                    sess->get_globalScope(&global);
                }
            }
            if (!global) {
                if (sess) sess->Release();
                src->Release();
                continue;
            }

            bool matched = true;
            if (hasPeGuid) {
                GUID actualG{};
                DWORD actualAge = 0;
                if (SUCCEEDED(global->get_guid(&actualG))) {
                    global->get_age(&actualAge);
                    bool guidOk = (std::memcmp(&expectedG, &actualG, sizeof(GUID)) == 0);
                    bool ageOk = (actualAge == modInfo.pdbAge);
                    matched = guidOk && ageOk;
                    // Report the accepted PDB, or (if none is accepted) the first mismatching one.
                    if (matched || !report.guidChecked) {
                        report.guidChecked = true;
                        report.expectedGuid = fmtGuid(expectedG);
                        report.actualGuid = fmtGuid(actualG);
                        report.expectedAge = modInfo.pdbAge;
                        report.actualAge = actualAge;
                        report.guidMatched = guidOk;
                        report.ageMatched = ageOk;
                        report.resolvedPdbPath = pdbFile;
                    }
                }
            }
            if (!matched) {
                ++report.rejectedPdbs;
                global->Release();
                sess->Release();
                src->Release();
                continue;
            }

            mod->diaSource = src;
            mod->diaSession = sess;
            mod->globalScope = global;
            loadedPdb = true;
            report.loaded = true;
            report.resolvedPdbPath = pdbFile;
            report.diaHresult = 0;
            break;
        }
        LoadModulePdata(*mod, readMem);
        report.pdataCount = mod->pdata.size();
    }

    if (outReport) {
        *outReport = std::move(report);
    }

    m_modules[ModuleKey{modInfo.pid, modInfo.baseAddress}] = std::move(mod);
    return loadedPdb;
}

void SymbolManager::OnModuleUnload(uint32_t pid, uint64_t baseAddress) {
    m_modules.erase(ModuleKey{pid, baseAddress});
}

void SymbolManager::Clear() {
    m_modules.clear();
    m_expandables.clear();
}

SymbolManager::LoadedModule* SymbolManager::FindModuleForVA(uint32_t pid, uint64_t va) {
    for (auto& [key, mod] : m_modules) {
        if ((pid == 0 || key.pid == pid) && va >= key.baseAddress && va < key.baseAddress + mod->info.imageSize) {
            return mod.get();
        }
    }
    return nullptr;
}

std::vector<ResolvedBpSite> SymbolManager::ResolveSourceLineAll(const std::string& filePath, uint32_t line) {
    std::string wantFull = NormalizePathLower(filePath);
    std::string wantName = FileNameLower(filePath);

    std::vector<ResolvedBpSite> results;
    std::unordered_map<uint64_t, bool> seenKey;

    auto collectFromSource = [&](uint32_t pid, IDiaSession* diaSession, IDiaSourceFile* srcFile,
                                 const std::string& rawPdbPath, bool viaSuffix) {
        ComPtr<IDiaEnumSymbols> compilands;
        if (FAILED(srcFile->get_compilands(compilands.Put())) || !compilands) return;

        ComPtr<IDiaSymbol> comp;
        ULONG cf = 0;
        while (SUCCEEDED(compilands->Next(1, comp.Put(), &cf)) && cf == 1) {
            std::vector<ResolvedBpSite> bestSites;
            std::vector<ResolvedBpSite> fallbackSites;
            auto addSite = [&](uint64_t va, uint32_t actLine, std::vector<ResolvedBpSite>& dst) {
                uint64_t dedup = va ^ (static_cast<uint64_t>(pid) * 0x9E3779B97F4A7C15ULL);
                if (!seenKey[dedup]) {
                    seenKey[dedup] = true;
                    dst.push_back(ResolvedBpSite{pid, va, actLine, rawPdbPath, viaSuffix});
                }
            };
            for (uint32_t probe = line; probe <= line + 15; ++probe) {
                bool foundAtProbe = false;
                ComPtr<IDiaEnumLineNumbers> lines;
                if (SUCCEEDED(diaSession->findLinesByLinenum(
                        comp.Get(), srcFile, probe, 0, lines.Put())) &&
                    lines) {
                    ComPtr<IDiaLineNumber> ln;
                    ULONG lf = 0;
                    while (SUCCEEDED(lines->Next(1, ln.Put(), &lf)) && lf == 1) {
                        ULONGLONG va = 0;
                        DWORD actualLine = probe;
                        if (SUCCEEDED(ln->get_virtualAddress(&va)) && va != 0) {
                            ln->get_lineNumber(&actualLine);
                            if (actualLine >= line && actualLine <= line + 15) {
                                addSite(va, actualLine, bestSites);
                                foundAtProbe = true;
                            } else if (fallbackSites.empty() &&
                                       actualLine + 15 >= line && actualLine <= line + 15) {
                                addSite(va, actualLine, fallbackSites);
                            }
                        }
                    }
                }
                // Also resolve /O2 __forceinline & template inline sites via SymTagInlineSite!
                ComPtr<IDiaEnumLineNumbers> inlLines;
                if (SUCCEEDED(diaSession->findInlineeLinesByLinenum(
                        comp.Get(), srcFile, probe, 0, inlLines.Put())) &&
                    inlLines) {
                    ComPtr<IDiaLineNumber> ln;
                    ULONG lf = 0;
                    while (SUCCEEDED(inlLines->Next(1, ln.Put(), &lf)) && lf == 1) {
                        ULONGLONG va = 0;
                        DWORD actualLine = probe;
                        if (SUCCEEDED(ln->get_virtualAddress(&va)) && va != 0) {
                            ln->get_lineNumber(&actualLine);
                            if (actualLine >= line && actualLine <= line + 15) {
                                addSite(va, actualLine, bestSites);
                                foundAtProbe = true;
                            }
                        }
                    }
                }
                if (foundAtProbe) break;
            }
            const auto& chosen = !bestSites.empty() ? bestSites : fallbackSites;
            for (const auto& s : chosen) {
                results.push_back(s);
            }
        }
    };

    // Pass 1: exact full path match (disambiguates duplicate filenames across DLLs)
    // While scanning, track the longest trailing path-component suffix match (>= 2) for worktree binding.
    size_t bestSuffixCount = 0;
    for (auto& [key, mod] : m_modules) {
        if (!mod->diaSession || !mod->globalScope) continue;
        ComPtr<IDiaEnumSourceFiles> enumFiles;
        if (FAILED(mod->diaSession->findFile(nullptr, nullptr, nsNone, enumFiles.Put())) || !enumFiles) continue;
        ComPtr<IDiaSourceFile> srcFile;
        ULONG fetched = 0;
        while (SUCCEEDED(enumFiles->Next(1, srcFile.Put(), &fetched)) && fetched == 1) {
            BSTR bName = nullptr;
            if (SUCCEEDED(srcFile->get_fileName(&bName)) && bName) {
                std::string rawName = BstrToUtf8(bName);
                std::string candidate = NormalizePathLower(rawName);
                if (candidate == wantFull) {
                    collectFromSource(key.pid, mod->diaSession, srcFile.Get(), rawName, false);
                } else {
                    size_t sc = CountMatchingPathSuffixComponents(wantFull, candidate);
                    if (sc > bestSuffixCount) bestSuffixCount = sc;
                }
            }
        }
    }

    // Pass 2: worktree trailing path-component suffix match (>= 2 components, longest match wins)
    if (results.empty() && bestSuffixCount >= 2) {
        for (auto& [key, mod] : m_modules) {
            if (!mod->diaSession || !mod->globalScope) continue;
            ComPtr<IDiaEnumSourceFiles> enumFiles;
            if (FAILED(mod->diaSession->findFile(nullptr, nullptr, nsNone, enumFiles.Put())) || !enumFiles) continue;
            ComPtr<IDiaSourceFile> srcFile;
            ULONG fetched = 0;
            while (SUCCEEDED(enumFiles->Next(1, srcFile.Put(), &fetched)) && fetched == 1) {
                BSTR bName = nullptr;
                if (SUCCEEDED(srcFile->get_fileName(&bName)) && bName) {
                    std::string rawName = BstrToUtf8(bName);
                    std::string candidate = NormalizePathLower(rawName);
                    if (CountMatchingPathSuffixComponents(wantFull, candidate) == bestSuffixCount) {
                        collectFromSource(key.pid, mod->diaSession, srcFile.Get(), rawName, true);
                    }
                }
            }
        }
    }

    // Pass 3: filename-only fallback (essential when Wine / remote path differs completely from local path)
    if (results.empty()) {
        for (auto& [key, mod] : m_modules) {
            if (!mod->diaSession || !mod->globalScope) continue;
            ComPtr<IDiaEnumSourceFiles> enumFiles;
            if (FAILED(mod->diaSession->findFile(nullptr, nullptr, nsNone, enumFiles.Put())) || !enumFiles) continue;
            ComPtr<IDiaSourceFile> srcFile;
            ULONG fetched = 0;
            while (SUCCEEDED(enumFiles->Next(1, srcFile.Put(), &fetched)) && fetched == 1) {
                BSTR bName = nullptr;
                if (SUCCEEDED(srcFile->get_fileName(&bName)) && bName) {
                    std::string rawName = BstrToUtf8(bName);
                    std::string candidate = NormalizePathLower(rawName);
                    if (FileNameLower(candidate) == wantName) {
                        collectFromSource(key.pid, mod->diaSession, srcFile.Get(), rawName, false);
                    }
                }
            }
        }
    }
    return results;
}

bool SymbolManager::ResolveSourceLine(const std::string& filePath, uint32_t line,
                                      uint32_t& outPid, uint64_t& outVA, uint32_t& outActualLine) {
    auto sites = ResolveSourceLineAll(filePath, line);
    if (sites.empty()) return false;
    outPid = sites[0].pid;
    outVA = sites[0].va;
    outActualLine = sites[0].actualLine;
    return true;
}

bool SymbolManager::ResolveFunction(const std::string& funcName, uint32_t& outPid, uint64_t& outVA) {
    std::wstring wName = Utf8ToWide(funcName);
    for (auto& [key, mod] : m_modules) {
        if (!mod->globalScope) continue;

        // Try exact or undecorated match on SymTagFunction
        ComPtr<IDiaEnumSymbols> syms;
        if (SUCCEEDED(mod->globalScope->findChildren(
                SymTagFunction, wName.c_str(), nsfCaseInsensitive | nsfUndecoratedName, syms.Put())) &&
            syms) {
            ComPtr<IDiaSymbol> sym;
            ULONG fetched = 0;
            if (SUCCEEDED(syms->Next(1, sym.Put(), &fetched)) && fetched == 1) {
                ULONGLONG va = 0;
                if (SUCCEEDED(sym->get_virtualAddress(&va)) && va != 0) {
                    outPid = key.pid;
                    outVA = va;
                    return true;
                }
            }
        }

        // Substring fallback (e.g. "DrawInstanced" matching "FakeCommandListImpl::DrawInstanced")
        ComPtr<IDiaEnumSymbols> allFuncs;
        if (SUCCEEDED(mod->globalScope->findChildren(SymTagFunction, nullptr, nsNone, allFuncs.Put())) && allFuncs) {
            ComPtr<IDiaSymbol> sym;
            ULONG fetched = 0;
            std::string lowerNeedle = funcName;
            std::transform(lowerNeedle.begin(), lowerNeedle.end(), lowerNeedle.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            while (SUCCEEDED(allFuncs->Next(1, sym.Put(), &fetched)) && fetched == 1) {
                BSTR bName = nullptr;
                if (SUCCEEDED(sym->get_name(&bName)) && bName) {
                    std::string sName = BstrToUtf8(bName);
                    std::string lowerName = sName;
                    std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(),
                                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                    if (lowerName == lowerNeedle ||
                        (lowerName.size() > lowerNeedle.size() + 2 &&
                         lowerName.ends_with("::" + lowerNeedle))) {
                        ULONGLONG va = 0;
                        if (SUCCEEDED(sym->get_virtualAddress(&va)) && va != 0) {
                            outPid = key.pid;
                            outVA = va;
                            return true;
                        }
                    }
                }
            }
        }
    }
    return false;
}

bool SymbolManager::ResolveEntryPoint(uint32_t pid, const ReadMemFn& readMem, uint64_t& outVA, bool& outIsTargetExe) {
    outVA = 0;
    outIsTargetExe = false;

    LoadedModule* exeMod = nullptr;
    for (auto& [key, mod] : m_modules) {
        if (pid != 0 && key.pid != pid) continue;
        std::string lower = NormalizePathLower(mod->info.dllName);
        if (lower.ends_with(".exe")) {
            exeMod = mod.get();
            break;
        }
    }
    if (!exeMod) return false;

    outIsTargetExe = (exeMod->info.isTarget != 0);

    // 1. Prefer user entry function (main/wmain/WinMain/wWinMain) from PDB so VS lands directly in user source
    if (exeMod->globalScope) {
        static const wchar_t* kEntryNames[] = {L"main", L"wmain", L"WinMain", L"wWinMain"};
        for (const wchar_t* name : kEntryNames) {
            ComPtr<IDiaEnumSymbols> syms;
            if (SUCCEEDED(exeMod->globalScope->findChildren(
                    SymTagFunction, name, nsfCaseSensitive | nsfUndecoratedName, syms.Put())) &&
                syms) {
                ComPtr<IDiaSymbol> sym;
                ULONG fetched = 0;
                if (SUCCEEDED(syms->Next(1, sym.Put(), &fetched)) && fetched == 1) {
                    ULONGLONG va = 0;
                    if (SUCCEEDED(sym->get_virtualAddress(&va)) && va != 0) {
                        outVA = va;
                        return true;
                    }
                }
            }
        }
    }

    // 2. Fallback to PE AddressOfEntryPoint (CRT startup) when no PDB is loaded for the EXE
    if (readMem) {
        std::vector<uint8_t> hdrBuf;
        if (readMem(exeMod->info.baseAddress, 4096, hdrBuf) && hdrBuf.size() >= sizeof(IMAGE_DOS_HEADER)) {
            IMAGE_DOS_HEADER dos{};
            std::memcpy(&dos, hdrBuf.data(), sizeof(dos));
            size_t ntOff = static_cast<size_t>(dos.e_lfanew);
            if (dos.e_magic == IMAGE_DOS_SIGNATURE && ntOff + sizeof(IMAGE_NT_HEADERS64) <= hdrBuf.size()) {
                IMAGE_NT_HEADERS64 nt{};
                std::memcpy(&nt, hdrBuf.data() + ntOff, sizeof(nt));
                if (nt.Signature == IMAGE_NT_SIGNATURE && nt.OptionalHeader.AddressOfEntryPoint != 0) {
                    outVA = exeMod->info.baseAddress + nt.OptionalHeader.AddressOfEntryPoint;
                    return true;
                }
            }
        }
    }

    return false;
}

SourceLocation SymbolManager::ResolveAddress(uint32_t pid, uint64_t va) {
    SourceLocation loc{};
    loc.address = va;

    LoadedModule* mod = FindModuleForVA(pid, va);
    if (!mod) {
        loc.functionName = Hex64(va);
        return loc;
    }

    loc.moduleName = mod->info.dllName;
    if (!mod->diaSession) {
        loc.functionName = mod->info.dllName + "+" + Hex64(va - mod->info.baseAddress);
        return loc;
    }

    if (auto cit = mod->addrLocCache.find(va); cit != mod->addrLocCache.end()) {
        return cit->second;
    }

    ComPtr<IDiaSymbol> funcSym;
    if (SUCCEEDED(mod->diaSession->findSymbolByVA(va, SymTagFunction, funcSym.Put())) && funcSym) {
        BSTR bName = nullptr;
        if (SUCCEEDED(funcSym->get_name(&bName)) && bName) {
            loc.functionName = BstrToUtf8(bName);
        }
        ULONGLONG fStart = 0;
        ULONGLONG fLen = 0;
        if (SUCCEEDED(funcSym->get_virtualAddress(&fStart))) loc.funcStartVA = fStart;
        if (SUCCEEDED(funcSym->get_length(&fLen))) loc.funcLength = fLen;
    } else {
        loc.functionName = mod->info.dllName + "+" + Hex64(va - mod->info.baseAddress);
    }

    ComPtr<IDiaEnumLineNumbers> lines;
    if (SUCCEEDED(mod->diaSession->findLinesByVA(va, 1, lines.Put())) && lines) {
        ComPtr<IDiaLineNumber> ln;
        ULONG fetched = 0;
        if (SUCCEEDED(lines->Next(1, ln.Put(), &fetched)) && fetched == 1) {
            DWORD lineNum = 0;
            ln->get_lineNumber(&lineNum);
            loc.line = lineNum;
            ComPtr<IDiaSourceFile> srcFile;
            if (SUCCEEDED(ln->get_sourceFile(srcFile.Put())) && srcFile) {
                BSTR bFile = nullptr;
                if (SUCCEEDED(srcFile->get_fileName(&bFile)) && bFile) {
                    loc.sourceFile = BstrToUtf8(bFile);
                    loc.valid = (loc.line > 0 && !loc.sourceFile.empty());
                }
            }
        }
    }

    mod->addrLocCache[va] = loc;
    return loc;
}

bool SymbolManager::FindPreviousRealLine(uint32_t pid, uint64_t va, uint64_t funcStartVA,
                                         std::string& outFile, uint32_t& outLine) {
    LoadedModule* mod = FindModuleForVA(pid, va);
    if (!mod || !mod->diaSession || funcStartVA == 0 || va < funcStartVA) return false;

    const uint64_t span = va - funcStartVA + 1;
    if (span > 0x1000000u) return false;

    ComPtr<IDiaEnumLineNumbers> lines;
    if (FAILED(mod->diaSession->findLinesByVA(funcStartVA, static_cast<DWORD>(span), lines.Put())) || !lines) {
        return false;
    }

    uint64_t bestVA = 0;
    uint32_t bestLine = 0;
    std::string bestFile;
    bool found = false;

    ComPtr<IDiaLineNumber> ln;
    ULONG fetched = 0;
    while (SUCCEEDED(lines->Next(1, ln.Put(), &fetched)) && fetched == 1) {
        ULONGLONG lva = 0;
        DWORD lnum = 0;
        ln->get_virtualAddress(&lva);
        ln->get_lineNumber(&lnum);
        if (lva <= va && lnum != 0 && lnum != 0xF00F00u && lnum != 0xFEEFEEu && (!found || lva >= bestVA)) {
            ComPtr<IDiaSourceFile> srcFile;
            if (SUCCEEDED(ln->get_sourceFile(srcFile.Put())) && srcFile) {
                BSTR bFile = nullptr;
                if (SUCCEEDED(srcFile->get_fileName(&bFile)) && bFile) {
                    std::string f = BstrToUtf8(bFile);
                    if (!f.empty()) {
                        bestVA = lva;
                        bestLine = lnum;
                        bestFile = std::move(f);
                        found = true;
                    }
                }
            }
        }
        ln.Reset();
    }

    if (!found) return false;
    outFile = std::move(bestFile);
    outLine = bestLine;
    return true;
}

bool SymbolManager::GetLineRangeForAddress(uint32_t pid, uint64_t va, uint64_t& outStartVA, uint64_t& outEndVA,
                                           std::string& outFile, uint32_t& outLine) {
    LoadedModule* mod = FindModuleForVA(pid, va);
    if (!mod || !mod->diaSession) return false;

    ComPtr<IDiaEnumLineNumbers> lines;
    if (FAILED(mod->diaSession->findLinesByVA(va, 1, lines.Put())) || !lines) return false;

    ComPtr<IDiaLineNumber> ln;
    ULONG fetched = 0;
    if (FAILED(lines->Next(1, ln.Put(), &fetched)) || fetched != 1) return false;

    ULONGLONG startVA = 0;
    DWORD len = 0;
    DWORD lineNum = 0;
    ln->get_virtualAddress(&startVA);
    ln->get_length(&len);
    ln->get_lineNumber(&lineNum);

    ComPtr<IDiaSourceFile> srcFile;
    if (SUCCEEDED(ln->get_sourceFile(srcFile.Put())) && srcFile) {
        BSTR bFile = nullptr;
        if (SUCCEEDED(srcFile->get_fileName(&bFile)) && bFile) {
            outFile = BstrToUtf8(bFile);
        }
    }

    outStartVA = startVA;
    outEndVA = startVA + (len > 0 ? len : 1);
    outLine = lineNum;
    if (outFile.empty() || outLine == 0) return false;

    // B33: /Od often splits one source line into several adjacent line records (e.g. a one-line `for`
    // loop: init / condition / body / increment). Merge contiguous records of the same file+line into one
    // StepRange so the agent steps the whole line itself instead of returning to the adapter at every
    // record boundary (once per loop iteration).
    auto sameLineRecordAt = [&](uint64_t probeVA, uint64_t& recStart, uint64_t& recEnd) {
        ComPtr<IDiaEnumLineNumbers> e;
        if (FAILED(mod->diaSession->findLinesByVA(probeVA, 1, e.Put())) || !e) return false;
        ComPtr<IDiaLineNumber> l;
        ULONG got = 0;
        if (FAILED(e->Next(1, l.Put(), &got)) || got != 1) return false;
        ULONGLONG s = 0;
        DWORD n = 0, num = 0;
        l->get_virtualAddress(&s);
        l->get_length(&n);
        l->get_lineNumber(&num);
        if (num != lineNum || n == 0) return false;
        ComPtr<IDiaSourceFile> sf;
        std::string f;
        if (SUCCEEDED(l->get_sourceFile(sf.Put())) && sf) {
            BSTR b = nullptr;
            if (SUCCEEDED(sf->get_fileName(&b)) && b) f = BstrToUtf8(b);
        }
        if (f != outFile) return false;
        recStart = s;
        recEnd = s + n;
        return true;
    };
    for (int guard = 0; guard < 64; ++guard) {  // forward
        uint64_t s = 0, e = 0;
        if (!sameLineRecordAt(outEndVA, s, e) || s != outEndVA || e <= outEndVA) break;
        outEndVA = e;
    }
    for (int guard = 0; guard < 64 && outStartVA > 0; ++guard) {  // backward
        uint64_t s = 0, e = 0;
        if (!sameLineRecordAt(outStartVA - 1, s, e) || e != outStartVA || s >= outStartVA) break;
        outStartVA = s;
    }
    return true;
}

bool SymbolManager::IsNativeArm64At(uint32_t pid, uint64_t va, const ReadMemFn& readMem) {
    LoadedModule* mod = FindModuleForVA(pid, va);
    if (!mod) return false;
    if (!mod->pdataLoaded) LoadModulePdata(*mod, readMem);
    return IsNativeArm64Code(CodeKindAtRva(mod->codeRanges, static_cast<uint32_t>(va - mod->info.baseAddress)));
}

// Native ARM64EC frame: ARM64 unwind data, applied to the ARM64EC view of the x64 CONTEXT.
bool SymbolManager::UnwindArm64Frame(LoadedModule& mod, X64Regs& ioRegs, const ReadMemFn& readMem) {
    auto rd = [&](uint64_t addr, uint32_t size, void* dst) {
        std::vector<uint8_t> b;
        if (!readMem(addr, size, b) || b.size() < size) return false;
        std::memcpy(dst, b.data(), size);
        return true;
    };
    // PAC signatures (pacibsp-signed lr) start right above the user VA width, which we bound by the highest
    // address mapped in this process.
    uint64_t highest = ioRegs.rsp;
    for (const auto& [key, m] : m_modules) {
        if (key.pid == mod.info.pid && m) highest = std::max<uint64_t>(highest, m->info.baseAddress + m->info.imageSize);
    }
    arm64::UnwindRegs u = arm64::FromEcContext(ioRegs);
    auto res = arm64::UnwindFrame(rd, mod.info.baseAddress,
                                  std::span<const arm64::RuntimeFunction>(mod.arm64Pdata), u, arm64::VaMaskFor(highest));
    switch (res.status) {
    case arm64::UnwindStatus::Ok:
    case arm64::UnwindStatus::Leaf:
        arm64::ToEcContext(u, ioRegs);
        return ioRegs.rip != 0;
    case arm64::UnwindStatus::EcContext: {
        X64Regs x{};
        if (!arm64::ReadX64Context(rd, res.contextAddr, x)) return false;
        ioRegs = x;
        return true;
    }
    default:
        return false;
    }
}

bool SymbolManager::UnwindOneFrame(uint32_t pid, X64Regs& ioRegs, const ReadMemFn& readMem) {
    LoadedModule* mod = FindModuleForVA(pid, ioRegs.rip);
    if (!mod) return false;

    if (!mod->pdataLoaded) {
        LoadModulePdata(*mod, readMem);
    }

    uint32_t rva = static_cast<uint32_t>(ioRegs.rip - mod->info.baseAddress);
    if (IsNativeArm64Code(CodeKindAtRva(mod->codeRanges, rva))) {
        return UnwindArm64Frame(*mod, ioRegs, readMem);
    }

    // Binary search .pdata for RUNTIME_FUNCTION covering rva
    const RuntimeFuncEntry* rf = nullptr;
    if (!mod->pdata.empty()) {
        auto it = std::upper_bound(
            mod->pdata.begin(), mod->pdata.end(), rva,
            [](uint32_t val, const RuntimeFuncEntry& e) { return val < e.beginRva; });
        if (it != mod->pdata.begin()) {
            --it;
            if (rva >= it->beginRva && rva < it->endRva) {
                rf = &(*it);
            }
        }
    }

    // Leaf function (no .pdata entry): return address sits directly at [RSP]
    if (!rf) {
        uint64_t retAddr = 0;
        if (!ReadU64(readMem, ioRegs.rsp, retAddr) || retAddr == 0) return false;
        ioRegs.rip = retAddr;
        ioRegs.rsp += 8;
        return true;
    }

    uint32_t curBeginRva = rf->beginRva;
    uint32_t curUnwindRva = rf->unwindDataRva;
    bool inChained = false;
    bool machineFrameHandled = false;

    for (int chainDepth = 0; chainDepth < 8; ++chainDepth) {
        std::vector<uint8_t> uBuf;
        auto cacheIt = mod->unwindInfoCache.find(curUnwindRva);
        if (cacheIt != mod->unwindInfoCache.end()) {
            uBuf = cacheIt->second;
        } else {
            uint64_t unwindVA = mod->info.baseAddress + curUnwindRva;
            std::vector<uint8_t> uHdr;
            if (!readMem(unwindVA, 4, uHdr) || uHdr.size() < 4) return false;

            uint8_t hdrFlags = (uHdr[0] >> 3) & 0x1F;
            uint8_t hdrCount = uHdr[2];
            size_t hdrAligned = (static_cast<size_t>(hdrCount) + 1) & ~size_t(1);
            size_t totalBytes = 4 + hdrAligned * 2 + ((hdrFlags & 0x04) ? sizeof(RuntimeFuncEntry) : 0);

            if (!readMem(unwindVA, static_cast<uint32_t>(totalBytes), uBuf) || uBuf.size() < 4 + hdrCount * 2) {
                return false;
            }
            mod->unwindInfoCache[curUnwindRva] = uBuf;
        }

        uint8_t flags = (uBuf[0] >> 3) & 0x1F;
        uint8_t prologSize = uBuf[1];
        uint8_t countOfCodes = uBuf[2];
        uint8_t frameReg = uBuf[3] & 0x0F;
        uint8_t frameOff = (uBuf[3] >> 4) & 0x0F;
        size_t alignedCodes = (static_cast<size_t>(countOfCodes) + 1) & ~size_t(1);

        uint32_t prologOffset = inChained ? prologSize : (rva - curBeginRva);
        bool usedFrameReg = false;
        uint64_t fpEstablishRsp = ioRegs.rsp;

        // Pre-compute frame-pointer baseline RSP for UWOP_SAVE_NONVOL without clobbering ioRegs.rsp prematurely
        if (frameReg != 0) {
            for (size_t i = 0; i < countOfCodes; ) {
                uint8_t codeOff = uBuf[4 + i * 2];
                uint8_t opAndInfo = uBuf[4 + i * 2 + 1];
                uint8_t op = opAndInfo & 0x0F;
                uint8_t info = (opAndInfo >> 4) & 0x0F;
                if (op == 3 /* UWOP_SET_FPREG */ && prologOffset >= codeOff) {
                    if (uint64_t* fpPtr = GetX64RegByUnwindIndex(ioRegs, frameReg)) {
                        fpEstablishRsp = *fpPtr - static_cast<uint64_t>(frameOff) * 16;
                        usedFrameReg = true;
                    }
                    break;
                }
                if (op == 1) i += (info == 0 ? 2 : 3);
                else if (op == 4 || op == 8) i += 2;
                else if (op == 5 || op == 9) i += 3;
                else i += 1;
            }
        }

        uint64_t saveBaseRsp = usedFrameReg ? fpEstablishRsp : ioRegs.rsp;

        for (size_t i = 0; i < countOfCodes; ) {
            uint8_t codeOff = uBuf[4 + i * 2];
            uint8_t opAndInfo = uBuf[4 + i * 2 + 1];
            uint8_t op = opAndInfo & 0x0F;
            uint8_t info = (opAndInfo >> 4) & 0x0F;

            size_t slots = 1;
            if (op == 1) slots = (info == 0 ? 2 : 3);
            else if (op == 4 || op == 8) slots = 2;
            else if (op == 5 || op == 9) slots = 3;

            if (prologOffset >= codeOff) {
                switch (op) {
                case 0: { // UWOP_PUSH_NONVOL
                    uint64_t val = 0;
                    if (ReadU64(readMem, ioRegs.rsp, val)) {
                        if (uint64_t* rp = GetX64RegByUnwindIndex(ioRegs, info)) {
                            *rp = val;
                        }
                    }
                    ioRegs.rsp += 8;
                    break;
                }
                case 1: { // UWOP_ALLOC_LARGE
                    uint64_t allocSize = 0;
                    if (info == 0 && i + 1 < countOfCodes) {
                        uint16_t s = 0;
                        std::memcpy(&s, uBuf.data() + 4 + (i + 1) * 2, 2);
                        allocSize = static_cast<uint64_t>(s) * 8;
                    } else if (info == 1 && i + 2 < countOfCodes) {
                        uint32_t s = 0;
                        std::memcpy(&s, uBuf.data() + 4 + (i + 1) * 2, 4);
                        allocSize = s;
                    }
                    ioRegs.rsp += allocSize;
                    break;
                }
                case 2: { // UWOP_ALLOC_SMALL
                    ioRegs.rsp += static_cast<uint64_t>(info) * 8 + 8;
                    break;
                }
                case 3: { // UWOP_SET_FPREG
                    if (usedFrameReg) {
                        ioRegs.rsp = fpEstablishRsp;
                    } else if (uint64_t* fpPtr = GetX64RegByUnwindIndex(ioRegs, frameReg)) {
                        ioRegs.rsp = *fpPtr - static_cast<uint64_t>(frameOff) * 16;
                    }
                    break;
                }
                case 4: { // UWOP_SAVE_NONVOL
                    if (i + 1 < countOfCodes) {
                        uint16_t off = 0;
                        std::memcpy(&off, uBuf.data() + 4 + (i + 1) * 2, 2);
                        uint64_t val = 0;
                        if (ReadU64(readMem, saveBaseRsp + static_cast<uint64_t>(off) * 8, val)) {
                            if (uint64_t* rp = GetX64RegByUnwindIndex(ioRegs, info)) {
                                *rp = val;
                            }
                        }
                    }
                    break;
                }
                case 5: { // UWOP_SAVE_NONVOL_FAR
                    if (i + 2 < countOfCodes) {
                        uint32_t off = 0;
                        std::memcpy(&off, uBuf.data() + 4 + (i + 1) * 2, 4);
                        uint64_t val = 0;
                        if (ReadU64(readMem, saveBaseRsp + off, val)) {
                            if (uint64_t* rp = GetX64RegByUnwindIndex(ioRegs, info)) {
                                *rp = val;
                            }
                        }
                    }
                    break;
                }
                // B32: restore the caller's non-volatile XMM6..XMM15. Without this, a caller frame shows
                // the callee's XMM values, so enregistered float/double locals up the stack read wrong.
                // (Only the low 64 bits travel in X64Regs, which covers scalar float/double.)
                case 8: { // UWOP_SAVE_XMM128: XMM<info> at [base + next_slot * 16]
                    if (i + 1 < countOfCodes && info < 16) {
                        uint16_t off = 0;
                        std::memcpy(&off, uBuf.data() + 4 + (i + 1) * 2, 2);
                        uint64_t val = 0;
                        if (ReadU64(readMem, saveBaseRsp + static_cast<uint64_t>(off) * 16, val)) {
                            ioRegs.xmmLow[info] = val;
                        }
                    }
                    break;
                }
                case 9: { // UWOP_SAVE_XMM128_FAR: XMM<info> at [base + 32-bit unscaled offset]
                    if (i + 2 < countOfCodes && info < 16) {
                        uint32_t off = 0;
                        std::memcpy(&off, uBuf.data() + 4 + (i + 1) * 2, 4);
                        uint64_t val = 0;
                        if (ReadU64(readMem, saveBaseRsp + off, val)) {
                            ioRegs.xmmLow[info] = val;
                        }
                    }
                    break;
                }
                case 10: { // UWOP_PUSH_MACHFRAME
                    uint64_t base = ioRegs.rsp + (info ? 8 : 0);
                    uint64_t newRip = 0, newRsp = 0;
                    if (ReadU64(readMem, base, newRip) && ReadU64(readMem, base + 24, newRsp)) {
                        ioRegs.rip = newRip;
                        ioRegs.rsp = newRsp;
                        machineFrameHandled = true;
                    }
                    break;
                }
                default:
                    break;
                }
            }
            i += slots;
        }

        if ((flags & 0x04) != 0 && uBuf.size() >= 4 + alignedCodes * 2 + sizeof(RuntimeFuncEntry)) {
            RuntimeFuncEntry chained{};
            std::memcpy(&chained, uBuf.data() + 4 + alignedCodes * 2, sizeof(chained));
            curBeginRva = chained.beginRva;
            curUnwindRva = chained.unwindDataRva;
            inChained = true;
            continue;
        }
        break;
    }

    if (!machineFrameHandled) {
        uint64_t retAddr = 0;
        if (!ReadU64(readMem, ioRegs.rsp, retAddr) || retAddr == 0) return false;
        ioRegs.rip = retAddr;
        ioRegs.rsp += 8;
    }
    return ioRegs.rip != 0;
}

std::vector<UnwoundFrame> SymbolManager::UnwindStack(uint32_t pid, const X64Regs& topRegs, const ReadMemFn& readMem, int maxFrames) {
    std::vector<UnwoundFrame> frames;
    X64Regs cur = topRegs;

    for (int i = 0; i < maxFrames; ++i) {
        UnwoundFrame f{};
        f.pid = pid;
        f.rip = cur.rip;
        f.rsp = cur.rsp;
        f.rbp = cur.rbp;
        f.regs = cur;
        // For caller frames (i > 0), RIP points to the instruction AFTER `call`, so look up `rip - 1`
        uint64_t lookupVA = (i == 0) ? cur.rip : (cur.rip > 0 ? cur.rip - 1 : 0);
        f.arm64 = IsNativeArm64At(pid, lookupVA, readMem);
        if (i > 0 && f.arm64 && cur.rip >= 4) lookupVA = cur.rip - 4;  // the BL itself (4-byte instructions)
        f.scopeVA = lookupVA;
        f.loc = ResolveAddress(pid, lookupVA);
        frames.push_back(std::move(f));

        X64Regs next = cur;
        if (!UnwindOneFrame(pid, next, readMem)) {
            break;
        }
        if (next.rsp <= cur.rsp && next.rip == cur.rip) {
            break;
        }
        cur = next;
    }
    return frames;
}

void SymbolManager::ResetVariableHandles() {
    m_expandables.clear();
    m_nextVarHandle = 1000;
}

uint32_t SymbolManager::GetExpandableHandlePid(uint32_t handle) const {
    auto it = m_expandables.find(handle);
    return (it != m_expandables.end()) ? it->second.pid : 0;
}

uint32_t SymbolManager::RegisterExpandable(uint32_t pid, uint64_t moduleBase, uint32_t typeSymId, uint64_t addr,
                                           bool isPtrDeref, bool fromPointer) {
    uint32_t h = m_nextVarHandle++;
    m_expandables[h] = ExpandableVar{pid, moduleBase, typeSymId, addr, isPtrDeref, fromPointer};
    return h;
}

bool SymbolManager::ResolveRegValue(uint32_t cvRegId, const X64Regs& regs, uint64_t& outVal, bool arm64) const {
    if (arm64) return arm64::CvArm64RegValue(cvRegId, regs, outVal);  // CV_ARM64_* ids overlap CV_AMD64_* ones
    switch (cvRegId) {
    case CV_AMD64_RAX: case CV_AMD64_EAX: case CV_AMD64_AX: case CV_AMD64_AL: outVal = regs.rax; return true;
    case CV_AMD64_RBX: case CV_AMD64_EBX: case CV_AMD64_BX: case CV_AMD64_BL: outVal = regs.rbx; return true;
    case CV_AMD64_RCX: case CV_AMD64_ECX: case CV_AMD64_CX: case CV_AMD64_CL: outVal = regs.rcx; return true;
    case CV_AMD64_RDX: case CV_AMD64_EDX: case CV_AMD64_DX: case CV_AMD64_DL: outVal = regs.rdx; return true;
    case CV_AMD64_RSI: case CV_AMD64_ESI: case CV_AMD64_SI: case CV_AMD64_SIL: outVal = regs.rsi; return true;
    case CV_AMD64_RDI: case CV_AMD64_EDI: case CV_AMD64_DI: case CV_AMD64_DIL: outVal = regs.rdi; return true;
    case CV_AMD64_RBP: case CV_AMD64_EBP: case CV_AMD64_BP: case CV_AMD64_BPL: outVal = regs.rbp; return true;
    case CV_AMD64_RSP: case CV_AMD64_ESP: case CV_AMD64_SP: case CV_AMD64_SPL: outVal = regs.rsp; return true;
    case CV_AMD64_R8:  case CV_AMD64_R8D:  case CV_AMD64_R8W:  case CV_AMD64_R8B:  outVal = regs.r8; return true;
    case CV_AMD64_R9:  case CV_AMD64_R9D:  case CV_AMD64_R9W:  case CV_AMD64_R9B:  outVal = regs.r9; return true;
    case CV_AMD64_R10: case CV_AMD64_R10D: case CV_AMD64_R10W: case CV_AMD64_R10B: outVal = regs.r10; return true;
    case CV_AMD64_R11: case CV_AMD64_R11D: case CV_AMD64_R11W: case CV_AMD64_R11B: outVal = regs.r11; return true;
    case CV_AMD64_R12: case CV_AMD64_R12D: case CV_AMD64_R12W: case CV_AMD64_R12B: outVal = regs.r12; return true;
    case CV_AMD64_R13: case CV_AMD64_R13D: case CV_AMD64_R13W: case CV_AMD64_R13B: outVal = regs.r13; return true;
    case CV_AMD64_R14: case CV_AMD64_R14D: case CV_AMD64_R14W: case CV_AMD64_R14B: outVal = regs.r14; return true;
    case CV_AMD64_R15: case CV_AMD64_R15D: case CV_AMD64_R15W: case CV_AMD64_R15B: outVal = regs.r15; return true;
    case CV_AMD64_RIP: outVal = regs.rip; return true;
    case CV_AMD64_XMM0:  case CV_AMD64_XMM0L:  case CV_AMD64_XMM0_0:  outVal = regs.xmmLow[0]; return true;
    case CV_AMD64_XMM1:  case CV_AMD64_XMM1L:  case CV_AMD64_XMM1_0:  outVal = regs.xmmLow[1]; return true;
    case CV_AMD64_XMM2:  case CV_AMD64_XMM2L:  case CV_AMD64_XMM2_0:  outVal = regs.xmmLow[2]; return true;
    case CV_AMD64_XMM3:  case CV_AMD64_XMM3L:  case CV_AMD64_XMM3_0:  outVal = regs.xmmLow[3]; return true;
    case CV_AMD64_XMM4:  case CV_AMD64_XMM4L:  case CV_AMD64_XMM4_0:  outVal = regs.xmmLow[4]; return true;
    case CV_AMD64_XMM5:  case CV_AMD64_XMM5L:  case CV_AMD64_XMM5_0:  outVal = regs.xmmLow[5]; return true;
    case CV_AMD64_XMM6:  case CV_AMD64_XMM6L:  case CV_AMD64_XMM6_0:  outVal = regs.xmmLow[6]; return true;
    case CV_AMD64_XMM7:  case CV_AMD64_XMM7L:  case CV_AMD64_XMM7_0:  outVal = regs.xmmLow[7]; return true;
    case CV_AMD64_XMM8:  case CV_AMD64_XMM8L:  case CV_AMD64_XMM8_0:  outVal = regs.xmmLow[8]; return true;
    case CV_AMD64_XMM9:  case CV_AMD64_XMM9L:  case CV_AMD64_XMM9_0:  outVal = regs.xmmLow[9]; return true;
    case CV_AMD64_XMM10: case CV_AMD64_XMM10L: case CV_AMD64_XMM10_0: outVal = regs.xmmLow[10]; return true;
    case CV_AMD64_XMM11: case CV_AMD64_XMM11L: case CV_AMD64_XMM11_0: outVal = regs.xmmLow[11]; return true;
    case CV_AMD64_XMM12: case CV_AMD64_XMM12L: case CV_AMD64_XMM12_0: outVal = regs.xmmLow[12]; return true;
    case CV_AMD64_XMM13: case CV_AMD64_XMM13L: case CV_AMD64_XMM13_0: outVal = regs.xmmLow[13]; return true;
    case CV_AMD64_XMM14: case CV_AMD64_XMM14L: case CV_AMD64_XMM14_0: outVal = regs.xmmLow[14]; return true;
    case CV_AMD64_XMM15: case CV_AMD64_XMM15L: case CV_AMD64_XMM15_0: outVal = regs.xmmLow[15]; return true;
    default: return false;
    }
}

std::string SymbolManager::DescribeType(IDiaSymbol* typeSym) {
    if (!typeSym) return "<unknown>";

    DWORD tag = 0;
    typeSym->get_symTag(&tag);
    ULONGLONG len = 0;
    typeSym->get_length(&len);

    switch (tag) {
    case SymTagBaseType: {
        DWORD bt = 0;
        typeSym->get_baseType(&bt);
        switch (bt) {
        case btVoid: return "void";
        case btChar: return "char";
        case btWChar: return "wchar_t";
        case btBool: return "bool";
        case btInt: case btLong:
            if (len == 1) return "int8_t";
            if (len == 2) return "int16_t";
            if (len == 4) return "int32_t";
            if (len == 8) return "int64_t";
            return "int";
        case btUInt: case btULong:
            if (len == 1) return "uint8_t";
            if (len == 2) return "uint16_t";
            if (len == 4) return "uint32_t";
            if (len == 8) return "uint64_t";
            return "unsigned int";
        case btFloat:
            return (len == 4) ? "float" : "double";
        default:
            return "base(" + std::to_string(len) + ")";
        }
    }
    case SymTagPointerType: {
        ComPtr<IDiaSymbol> inner;
        if (SUCCEEDED(typeSym->get_type(inner.Put())) && inner) {
            BOOL isRef = FALSE;
            typeSym->get_reference(&isRef);
            return DescribeType(inner.Get()) + (isRef ? "&" : "*");
        }
        return "void*";
    }
    case SymTagUDT:
    case SymTagEnum:
    case SymTagTypedef: {
        BSTR bName = nullptr;
        if (SUCCEEDED(typeSym->get_name(&bName)) && bName) {
            return BstrToUtf8(bName);
        }
        return (tag == SymTagEnum) ? "enum" : "struct";
    }
    case SymTagArrayType: {
        ComPtr<IDiaSymbol> elem;
        DWORD count = 0;
        typeSym->get_count(&count);
        if (SUCCEEDED(typeSym->get_type(elem.Put())) && elem) {
            return DescribeType(elem.Get()) + "[" + std::to_string(count) + "]";
        }
        return "array[" + std::to_string(count) + "]";
    }
    default:
        return "type";
    }
}

namespace {

// Unwrap SymTagTypedef chains on a DIA type symbol (up to 8 hops).
IDiaSymbol* UnwrapTypedef(IDiaSymbol* sym, ComPtr<IDiaSymbol>& holder) {
    IDiaSymbol* cur = sym;
    for (int d = 0; d < 8 && cur; ++d) {
        DWORD t = 0;
        cur->get_symTag(&t);
        if (t != SymTagTypedef) break;
        ComPtr<IDiaSymbol> nxt;
        if (FAILED(cur->get_type(nxt.Put())) || !nxt) break;
        holder = std::move(nxt);
        cur = holder.Get();
    }
    return cur;
}

// Find a member field by exact name on a UDT or any of its base classes (for MSVC STL layouts).
bool FindUdtMember(IDiaSymbol* udt, const wchar_t* fieldName, uint64_t baseAddr,
                   uint64_t& outAddr, ComPtr<IDiaSymbol>& outType, int depth = 0) {
    if (!udt || depth > 6) return false;

    ComPtr<IDiaEnumSymbols> members;
    if (SUCCEEDED(udt->findChildren(SymTagData, fieldName, nsfCaseSensitive, members.Put())) && members) {
        ComPtr<IDiaSymbol> mem;
        ULONG fetched = 0;
        while (SUCCEEDED(members->Next(1, mem.Put(), &fetched)) && fetched == 1) {
            DWORD dk = 0, lt = 0;
            mem->get_dataKind(&dk);
            mem->get_locationType(&lt);
            if (dk == DataIsMember && lt == LocIsThisRel) {
                LONG off = 0;
                mem->get_offset(&off);
                ComPtr<IDiaSymbol> mt;
                if (SUCCEEDED(mem->get_type(mt.Put())) && mt) {
                    ComPtr<IDiaSymbol> unwrapped;
                    IDiaSymbol* eff = UnwrapTypedef(mt.Get(), unwrapped);
                    if (unwrapped) mt = std::move(unwrapped);
                    (void)eff;
                    outAddr = baseAddr + static_cast<uint64_t>(off);
                    outType = std::move(mt);
                    return true;
                }
            }
            mem.Reset();
        }
    }

    ComPtr<IDiaEnumSymbols> bases;
    if (SUCCEEDED(udt->findChildren(SymTagBaseClass, nullptr, nsNone, bases.Put())) && bases) {
        ComPtr<IDiaSymbol> baseSym;
        ULONG fetched = 0;
        while (SUCCEEDED(bases->Next(1, baseSym.Put(), &fetched)) && fetched == 1) {
            LONG off = 0;
            baseSym->get_offset(&off);
            ComPtr<IDiaSymbol> baseType;
            if (SUCCEEDED(baseSym->get_type(baseType.Put())) && baseType) {
                if (FindUdtMember(baseType.Get(), fieldName, baseAddr + static_cast<uint64_t>(off),
                                  outAddr, outType, depth + 1)) {
                    return true;
                }
            }
            baseSym.Reset();
        }
    }
    return false;
}

std::string GetUdtNameUtf8(IDiaSymbol* sym) {
    if (!sym) return {};
    BSTR b = nullptr;
    if (SUCCEEDED(sym->get_name(&b)) && b) {
        return BstrToUtf8(b);
    }
    return {};
}

struct StdVectorView {
    uint64_t firstPtr = 0;
    uint64_t size = 0;
    uint64_t capacity = 0;
    uint64_t elemSize = 0;
    ComPtr<IDiaSymbol> elemType;
};

bool TryReadStdVector(IDiaSymbol* udt, uint64_t addr, const ReadMemFn& readMem, StdVectorView& out) {
    std::string udtName = GetUdtNameUtf8(udt);
    if (udtName.rfind("std::vector<", 0) != 0) return false;

    uint64_t pairAddr = 0, val2Addr = 0, firstFieldAddr = 0, lastFieldAddr = 0, endFieldAddr = 0;
    ComPtr<IDiaSymbol> pairType, val2Type, firstType, lastType, endType;
    if (!FindUdtMember(udt, L"_Mypair", addr, pairAddr, pairType)) return false;
    if (!FindUdtMember(pairType.Get(), L"_Myval2", pairAddr, val2Addr, val2Type)) return false;
    if (!FindUdtMember(val2Type.Get(), L"_Myfirst", val2Addr, firstFieldAddr, firstType)) return false;
    if (!FindUdtMember(val2Type.Get(), L"_Mylast", val2Addr, lastFieldAddr, lastType)) return false;
    if (!FindUdtMember(val2Type.Get(), L"_Myend", val2Addr, endFieldAddr, endType)) return false;

    DWORD ft = 0;
    firstType->get_symTag(&ft);
    if (ft != SymTagPointerType) return false;
    ComPtr<IDiaSymbol> elemType;
    if (FAILED(firstType->get_type(elemType.Put())) || !elemType) return false;
    ComPtr<IDiaSymbol> elemHolder;
    IDiaSymbol* effElem = UnwrapTypedef(elemType.Get(), elemHolder);
    ULONGLONG elemSize = 0;
    effElem->get_length(&elemSize);
    if (elemSize == 0) return false;

    uint64_t firstPtr = 0, lastPtr = 0, endPtr = 0;
    if (!ReadU64(readMem, firstFieldAddr, firstPtr) ||
        !ReadU64(readMem, lastFieldAddr, lastPtr) ||
        !ReadU64(readMem, endFieldAddr, endPtr)) {
        return false;
    }
    if (firstPtr == 0) {
        if (lastPtr != 0 || endPtr != 0) return false;
    } else {
        if (lastPtr < firstPtr || endPtr < lastPtr) return false;
        if (((lastPtr - firstPtr) % elemSize) != 0 || ((endPtr - firstPtr) % elemSize) != 0) return false;
    }

    uint64_t count = (firstPtr == 0) ? 0 : (lastPtr - firstPtr) / elemSize;
    uint64_t cap = (firstPtr == 0) ? 0 : (endPtr - firstPtr) / elemSize;
    if (cap > 100000000ULL) return false; // guard uninitialized stack garbage

    out.firstPtr = firstPtr;
    out.size = count;
    out.capacity = cap;
    out.elemSize = elemSize;
    out.elemType = std::move(elemType);
    return true;
}

bool TryFormatStdString(IDiaSymbol* udt, uint64_t addr, const ReadMemFn& readMem, std::string& outVal) {
    std::string udtName = GetUdtNameUtf8(udt);
    if (udtName.rfind("std::basic_string<", 0) != 0) return false;

    uint64_t pairAddr = 0, val2Addr = 0, sizeAddr = 0, resAddr = 0, bxAddr = 0, bufAddr = 0, ptrAddr = 0;
    ComPtr<IDiaSymbol> pairType, val2Type, sizeType, resType, bxType, bufType, ptrType;
    if (!FindUdtMember(udt, L"_Mypair", addr, pairAddr, pairType)) return false;
    if (!FindUdtMember(pairType.Get(), L"_Myval2", pairAddr, val2Addr, val2Type)) return false;
    if (!FindUdtMember(val2Type.Get(), L"_Mysize", val2Addr, sizeAddr, sizeType)) return false;
    if (!FindUdtMember(val2Type.Get(), L"_Myres", val2Addr, resAddr, resType)) return false;
    if (!FindUdtMember(val2Type.Get(), L"_Bx", val2Addr, bxAddr, bxType)) return false;
    if (!FindUdtMember(bxType.Get(), L"_Buf", bxAddr, bufAddr, bufType)) return false;
    if (!FindUdtMember(bxType.Get(), L"_Ptr", bxAddr, ptrAddr, ptrType)) return false;

    DWORD bufTag = 0, bufCount = 0;
    bufType->get_symTag(&bufTag);
    if (bufTag != SymTagArrayType) return false;
    bufType->get_count(&bufCount);
    if (bufCount == 0 || bufCount > 64) return false;

    ComPtr<IDiaSymbol> charType;
    if (FAILED(bufType->get_type(charType.Put())) || !charType) return false;
    ULONGLONG charSize = 0;
    DWORD charBt = 0;
    charType->get_length(&charSize);
    charType->get_baseType(&charBt);
    bool isWide = (charBt == btWChar || charSize == 2);
    if (!isWide && charSize != 1) return false;

    uint64_t sz = 0, res = 0;
    if (!ReadU64(readMem, sizeAddr, sz) || !ReadU64(readMem, resAddr, res)) return false;
    if (sz > res || res >= (1ULL << 28)) return false; // guard uninitialized garbage

    uint64_t dataAddr = bufAddr;
    if (res >= bufCount) {
        if (!ReadU64(readMem, ptrAddr, dataAddr)) return false;
        if (dataAddr == 0 && sz > 0) return false;
    }

    const size_t maxChars = 128;
    const size_t toRead = static_cast<size_t>(std::min<uint64_t>(sz, maxChars));
    const bool truncated = sz > maxChars;

    if (!isWide) {
        std::string preview;
        if (toRead > 0) {
            std::vector<uint8_t> raw;
            if (!readMem(dataAddr, static_cast<uint32_t>(toRead), raw) || raw.size() < toRead) return false;
            preview.assign(reinterpret_cast<const char*>(raw.data()), toRead);
        }
        outVal = "\"" + preview + (truncated ? "..." : "") + "\" (len=" + std::to_string(sz) + ")";
        return true;
    } else {
        std::wstring ws;
        if (toRead > 0) {
            std::vector<uint8_t> raw;
            if (!readMem(dataAddr, static_cast<uint32_t>(toRead * 2), raw) || raw.size() < toRead * 2) return false;
            ws.reserve(toRead);
            for (size_t i = 0; i < toRead; ++i) {
                wchar_t ch = 0;
                std::memcpy(&ch, raw.data() + i * 2, 2);
                ws.push_back(ch);
            }
        }
        outVal = "L\"" + WideToUtf8(ws.c_str()) + (truncated ? "..." : "") + "\" (len=" + std::to_string(sz) + ")";
        return true;
    }
}

// Raw bits of a DIA constant (S_CONSTANT / enumerator) VARIANT, laid out like the value in memory, so it can be
// fed to FormatTypedValue as an "enregistered" value.
bool VariantToBits(const VARIANT& var, uint64_t& bits) {
    switch (var.vt) {
    case VT_I1: bits = static_cast<uint64_t>(static_cast<int64_t>(var.cVal)); return true;
    case VT_UI1: bits = var.bVal; return true;
    case VT_I2: bits = static_cast<uint64_t>(static_cast<int64_t>(var.iVal)); return true;
    case VT_UI2: bits = var.uiVal; return true;
    case VT_I4: bits = static_cast<uint64_t>(static_cast<int64_t>(var.lVal)); return true;
    case VT_UI4: bits = var.ulVal; return true;
    case VT_INT: bits = static_cast<uint64_t>(static_cast<int64_t>(var.intVal)); return true;
    case VT_UINT: bits = var.uintVal; return true;
    case VT_I8: bits = static_cast<uint64_t>(var.llVal); return true;
    case VT_UI8: bits = var.ullVal; return true;
    case VT_BOOL: bits = var.boolVal ? 1 : 0; return true;
    case VT_R4: {
        uint32_t b = 0;
        std::memcpy(&b, &var.fltVal, 4);
        bits = b;
        return true;
    }
    case VT_R8: std::memcpy(&bits, &var.dblVal, 8); return true;
    default: return false;
    }
}

} // namespace

VariableView SymbolManager::FormatTypedValue(LoadedModule& mod, const std::string& name, IDiaSymbol* typeSym,
                                             uint64_t addr, bool hasAddr, uint64_t regVal, bool isEnregistered,
                                             const ReadMemFn& readMem) {
    VariableView v{};
    v.name = name;
    v.address = addr;
    v.typeName = DescribeType(typeSym);

    if (!typeSym) {
        v.value = "<no type>";
        return v;
    }

    // Unwrap SymTagTypedef chains while preserving the typedef name in v.typeName
    ComPtr<IDiaSymbol> resolvedHolder;
    IDiaSymbol* effType = typeSym;
    for (int depth = 0; depth < 8 && effType; ++depth) {
        DWORD t = 0;
        effType->get_symTag(&t);
        if (t != SymTagTypedef) break;
        ComPtr<IDiaSymbol> next;
        if (FAILED(effType->get_type(next.Put())) || !next) break;
        resolvedHolder = std::move(next);
        effType = resolvedHolder.Get();
    }
    typeSym = effType;

    DWORD tag = 0;
    typeSym->get_symTag(&tag);
    ULONGLONG len = 0;
    typeSym->get_length(&len);

    auto readBytes = [&](size_t sz, std::vector<uint8_t>& out) -> bool {
        if (isEnregistered && sz <= 8) {
            out.resize(sz);
            std::memcpy(out.data(), &regVal, sz);
            return true;
        }
        if (!hasAddr || addr == 0) return false;
        return readMem(addr, static_cast<uint32_t>(sz), out) && out.size() == sz;
    };

    if (tag == SymTagBaseType) {
        DWORD bt = 0;
        typeSym->get_baseType(&bt);
        std::vector<uint8_t> buf;
        if (len == 0 || len > 8 || !readBytes(static_cast<size_t>(len), buf)) {
            v.value = "<unreadable>";
            return v;
        }
        const bool hex = valfmt::HexDisplayFlag();
        const unsigned size = static_cast<unsigned>(len);
        uint64_t rawBits = 0;
        std::memcpy(&rawBits, buf.data(), static_cast<size_t>(len));
        v.hasRaw = true;
        v.rawSize = static_cast<uint8_t>(len);
        if (bt == btBool) {
            v.value = buf[0] ? "true" : "false";
            v.raw = buf[0] ? 1 : 0;
        } else if (bt == btChar) {
            v.value = valfmt::FormatChar(buf[0], hex);
            v.isSigned = true;
            v.raw = static_cast<uint64_t>(valfmt::SignExtend(rawBits, 1));
        } else if (bt == btFloat && len == 4) {
            float f = 0;
            std::memcpy(&f, buf.data(), 4);
            char tmp[64];
            std::snprintf(tmp, sizeof(tmp), "%.6g", f);
            v.value = tmp;
            v.isFloat = true;
            v.f = f;
        } else if (bt == btFloat && len == 8) {
            double d = 0;
            std::memcpy(&d, buf.data(), 8);
            char tmp[64];
            std::snprintf(tmp, sizeof(tmp), "%.12g", d);
            v.value = tmp;
            v.isFloat = true;
            v.f = d;
        } else if (bt == btFloat) {
            v.hasRaw = false;
            v.value = "<unsupported float size>";
        } else if (bt == btInt || bt == btLong) {
            v.value = valfmt::FormatIntegral(rawBits, size, /*isSigned=*/true, hex);
            v.isSigned = true;
            v.raw = static_cast<uint64_t>(valfmt::SignExtend(rawBits, size));
        } else {
            v.value = valfmt::FormatIntegral(rawBits, size, /*isSigned=*/false, hex);
            v.raw = valfmt::MaskToSize(rawBits, size);
        }
        return v;
    }

    if (tag == SymTagEnum) {
        std::vector<uint8_t> buf;
        if (len == 0 || len > 8 || !readBytes(static_cast<size_t>(len), buf)) {
            v.value = "<unreadable>";
            return v;
        }
        uint64_t rawBits = 0;
        std::memcpy(&rawBits, buf.data(), static_cast<size_t>(len));
        DWORD enumBt = btInt;
        typeSym->get_baseType(&enumBt);
        const bool enumSigned = (enumBt == btInt || enumBt == btLong || enumBt == btChar);
        const unsigned enumSize = static_cast<unsigned>(len);
        const int64_t val = enumSigned ? valfmt::SignExtend(rawBits, enumSize)
                                       : static_cast<int64_t>(valfmt::MaskToSize(rawBits, enumSize));
        v.hasRaw = true;
        v.rawSize = static_cast<uint8_t>(len);
        v.isSigned = enumSigned;
        v.raw = static_cast<uint64_t>(val);

        // Look up enumerator name
        std::string enumMatch;
        ComPtr<IDiaEnumSymbols> children;
        if (SUCCEEDED(typeSym->findChildren(SymTagData, nullptr, nsNone, children.Put())) && children) {
            ComPtr<IDiaSymbol> child;
            ULONG fetched = 0;
            while (SUCCEEDED(children->Next(1, child.Put(), &fetched)) && fetched == 1) {
                VARIANT var{};
                VariantInit(&var);
                if (SUCCEEDED(child->get_value(&var))) {
                    int64_t ev = 0;
                    bool ok = false;
                    switch (var.vt) {
                    case VT_I1: ev = var.cVal; ok = true; break;
                    case VT_UI1: ev = var.bVal; ok = true; break;
                    case VT_I2: ev = var.iVal; ok = true; break;
                    case VT_UI2: ev = var.uiVal; ok = true; break;
                    case VT_I4: ev = var.lVal; ok = true; break;
                    case VT_UI4: ev = var.ulVal; ok = true; break;
                    case VT_INT: ev = var.intVal; ok = true; break;
                    case VT_UINT: ev = var.uintVal; ok = true; break;
                    case VT_I8: ev = var.llVal; ok = true; break;
                    case VT_UI8: ev = static_cast<int64_t>(var.ullVal); ok = true; break;
                    default: break;
                    }
                    VariantClear(&var);
                    if (ok && ev == val) {
                        BSTR bn = nullptr;
                        if (SUCCEEDED(child->get_name(&bn)) && bn) {
                            enumMatch = BstrToUtf8(bn);
                            break;
                        }
                    }
                }
            }
        }
        v.value = valfmt::FormatEnum(enumMatch, static_cast<uint64_t>(val), enumSize, enumSigned,
                                     valfmt::HexDisplayFlag());
        return v;
    }

    if (tag == SymTagPointerType) {
        std::vector<uint8_t> buf;
        if (!readBytes(8, buf)) {
            v.value = "<unreadable>";
            return v;
        }
        uint64_t ptrVal = 0;
        std::memcpy(&ptrVal, buf.data(), 8);
        v.value = Hex64(ptrVal);
        {
            BOOL isRefPtr = FALSE;
            typeSym->get_reference(&isRefPtr);
            if (!isRefPtr) {  // a pointer's scalar value is its address; references stay non-scalar
                v.hasRaw = true;
                v.rawSize = 8;
                v.raw = ptrVal;
            }
        }

        if (ptrVal != 0) {
            ComPtr<IDiaSymbol> inner;
            if (SUCCEEDED(typeSym->get_type(inner.Put())) && inner) {
                // Unwrap typedef on pointee type too (e.g. typedef const wchar_t* LPCWSTR)
                ComPtr<IDiaSymbol> innerResolved;
                IDiaSymbol* effInner = inner.Get();
                for (int d = 0; d < 8 && effInner; ++d) {
                    DWORD t = 0;
                    effInner->get_symTag(&t);
                    if (t != SymTagTypedef) break;
                    ComPtr<IDiaSymbol> nxt;
                    if (FAILED(effInner->get_type(nxt.Put())) || !nxt) break;
                    innerResolved = std::move(nxt);
                    effInner = innerResolved.Get();
                }
                DWORD innerTag = 0;
                effInner->get_symTag(&innerTag);
                if (innerTag == SymTagBaseType) {
                    DWORD bt = 0;
                    effInner->get_baseType(&bt);
                    if (bt == btChar) {
                        std::vector<uint8_t> strBuf;
                        if (readMem(ptrVal, 128, strBuf) && !strBuf.empty()) {
                            size_t slen = 0;
                            while (slen < strBuf.size() && strBuf[slen] != 0) ++slen;
                            std::string preview(reinterpret_cast<const char*>(strBuf.data()), slen);
                            v.value += " \"" + preview + "\"";
                        }
                    } else if (bt == btWChar) {
                        std::vector<uint8_t> wBuf;
                        if (readMem(ptrVal, 256, wBuf) && wBuf.size() >= 2) {
                            size_t wCount = wBuf.size() / 2;
                            std::wstring ws;
                            ws.reserve(std::min<size_t>(wCount, 128));
                            for (size_t wi = 0; wi < wCount; ++wi) {
                                wchar_t ch = 0;
                                std::memcpy(&ch, wBuf.data() + wi * 2, 2);
                                if (ch == 0) break;
                                ws.push_back(ch);
                            }
                            v.value += " L\"" + WideToUtf8(ws.c_str()) + "\"";
                        }
                    }
                }
                if (innerTag == SymTagUDT || innerTag == SymTagPointerType || innerTag == SymTagBaseType || innerTag == SymTagEnum) {
                    BOOL isRef = FALSE;
                    typeSym->get_reference(&isRef);
                    DWORD innerSymId = 0;
                    if (SUCCEEDED(effInner->get_symIndexId(&innerSymId))) {
                        v.variablesReference = RegisterExpandable(mod.info.pid, mod.info.baseAddress, innerSymId, ptrVal,
                                                                  innerTag != SymTagUDT, /*fromPointer=*/(isRef == FALSE));
                    }
                }
            }
        }
        return v;
    }

    if (tag == SymTagUDT || tag == SymTagArrayType) {
        v.value = "{" + v.typeName + "} @ " + Hex64(addr);
        if (tag == SymTagUDT && hasAddr && addr != 0) {
            // Built-in MSVC STL pretty-printers (§5.2): std::string/wstring, std::vector<T>, std::atomic<T>
            std::string prettyStr;
            StdVectorView vecView{};
            std::string udtName = GetUdtNameUtf8(typeSym);
            if (TryFormatStdString(typeSym, addr, readMem, prettyStr)) {
                v.value = std::move(prettyStr);
            } else if (TryReadStdVector(typeSym, addr, readMem, vecView)) {
                v.value = "{ size=" + valfmt::FormatCount(vecView.size, valfmt::HexDisplayFlag()) +
                          ", capacity=" + valfmt::FormatCount(vecView.capacity, valfmt::HexDisplayFlag()) + " }";
            } else if (udtName.rfind("std::atomic<", 0) == 0) {
                uint64_t valAddr = 0;
                ComPtr<IDiaSymbol> valType;
                bool foundAtomic = FindUdtMember(typeSym, L"_Storage", addr, valAddr, valType);
                if (foundAtomic && valType) {
                    DWORD stTag = 0;
                    valType->get_symTag(&stTag);
                    if (stTag == SymTagUDT) {
                        uint64_t innerAddr = 0;
                        ComPtr<IDiaSymbol> innerType;
                        if (FindUdtMember(valType.Get(), L"_Value", valAddr, innerAddr, innerType)) {
                            valAddr = innerAddr;
                            valType = std::move(innerType);
                        }
                    }
                } else {
                    foundAtomic = FindUdtMember(typeSym, L"_My_val", addr, valAddr, valType);
                }
                if (foundAtomic && valType) {
                    VariableView inner = FormatTypedValue(mod, name, valType.Get(), valAddr, true, 0, false, readMem);
                    v.value = inner.value + " (atomic)";
                }
            }
        }
        DWORD symId = 0;
        if (hasAddr && addr != 0 && SUCCEEDED(typeSym->get_symIndexId(&symId))) {
            v.variablesReference = RegisterExpandable(mod.info.pid, mod.info.baseAddress, symId, addr, false);
        }
        return v;
    }

    v.value = Hex64(addr);
    return v;
}

std::vector<VariableView> SymbolManager::GetFrameLocals(const UnwoundFrame& frame, const ReadMemFn& readMem) {
    std::vector<VariableView> vars;
    const uint64_t scopeVA = frame.scopeVA ? frame.scopeVA : frame.rip;
    LoadedModule* mod = FindModuleForVA(frame.pid, scopeVA);
    if (!mod || !mod->diaSession) return vars;

    ComPtr<IDiaSymbol> funcSym;
    if (FAILED(mod->diaSession->findSymbolByVA(scopeVA, SymTagFunction, funcSym.Put())) || !funcSym) {
        return vars;
    }

    std::unordered_map<std::string, bool> seenNames;

    auto collectDataInScope = [&](IDiaSymbol* scope) {
        // Use findChildrenExByVA so /O2 live-range register locations (e.g. XMM0/R8D) take precedence over dead/unwritten slots!
        ComPtr<IDiaEnumSymbols> children;
        if (FAILED(scope->findChildrenExByVA(SymTagData, nullptr, nsNone, scopeVA, children.Put())) || !children) {
            if (FAILED(scope->findChildren(SymTagData, nullptr, nsNone, children.Put())) || !children) return;
        }

        ComPtr<IDiaSymbol> sym;
        ULONG fetched = 0;
        while (SUCCEEDED(children->Next(1, sym.Put(), &fetched)) && fetched == 1) {
            DWORD dataKind = 0;
            sym->get_dataKind(&dataKind);
            if (dataKind != DataIsLocal && dataKind != DataIsParam && dataKind != DataIsObjectPtr &&
                dataKind != DataIsConstant) {
                continue;
            }

            BSTR bName = nullptr;
            if (FAILED(sym->get_name(&bName)) || !bName) continue;
            std::string vName = BstrToUtf8(bName);
            if (seenNames[vName]) continue;
            seenNames[vName] = true;

            DWORD locType = 0;
            sym->get_locationType(&locType);

            uint64_t varAddr = 0;
            bool hasAddr = false;
            uint64_t regVal = 0;
            bool isEnreg = false;

            if (locType == LocIsRegRel) {
                DWORD regId = 0;
                LONG offset = 0;
                sym->get_registerId(&regId);
                sym->get_offset(&offset);
                uint64_t baseReg = 0;
                if (ResolveRegValue(regId, frame.regs, baseReg, frame.arm64)) {
                    varAddr = static_cast<uint64_t>(static_cast<int64_t>(baseReg) + offset);
                    hasAddr = true;
                }
            } else if (locType == LocIsEnregistered) {
                DWORD regId = 0;
                sym->get_registerId(&regId);
                if (ResolveRegValue(regId, frame.regs, regVal, frame.arm64)) {
                    isEnreg = true;
                }
            } else if (locType == LocIsStatic) {
                ULONGLONG va = 0;
                if (SUCCEEDED(sym->get_virtualAddress(&va))) {
                    varAddr = va;
                    hasAddr = true;
                }
            } else if (locType == LocIsConstant) {
                // Folded `const`/`constexpr` local (S_CONSTANT): the value lives in the PDB, not the target.
                VARIANT var{};
                VariantInit(&var);
                if (SUCCEEDED(sym->get_value(&var))) isEnreg = VariantToBits(var, regVal);
                VariantClear(&var);
            }

            ComPtr<IDiaSymbol> typeSym;
            sym->get_type(typeSym.Put());
            vars.push_back(FormatTypedValue(*mod, vName, typeSym.Get(), varAddr, hasAddr, regVal, isEnreg, readMem));
        }
    };

    // Collect innermost lexical sub-blocks FIRST so shadowed inner variables take precedence over outer ones!
    std::function<void(IDiaSymbol*)> walkBlocks = [&](IDiaSymbol* parent) {
        ComPtr<IDiaEnumSymbols> blocks;
        if (FAILED(parent->findChildren(SymTagBlock, nullptr, nsNone, blocks.Put())) || !blocks) return;
        ComPtr<IDiaSymbol> blk;
        ULONG fetched = 0;
        while (SUCCEEDED(blocks->Next(1, blk.Put(), &fetched)) && fetched == 1) {
            ULONGLONG bStart = 0, bLen = 0;
            blk->get_virtualAddress(&bStart);
            blk->get_length(&bLen);
            if (scopeVA >= bStart && scopeVA < bStart + bLen) {
                walkBlocks(blk.Get());
                collectDataInScope(blk.Get());
            }
        }
    };
    walkBlocks(funcSym.Get());
    collectDataInScope(funcSym.Get());

    return vars;
}

std::vector<VariableView> SymbolManager::ExpandVariableHandle(uint32_t handle, const ReadMemFn& readMem) {
    std::vector<VariableView> out;
    auto it = m_expandables.find(handle);
    if (it == m_expandables.end()) return out;

    const ExpandableVar exp = it->second;
    auto modIt = m_modules.find(ModuleKey{exp.pid, exp.moduleBase});
    if (modIt == m_modules.end() || !modIt->second->diaSession) return out;
    LoadedModule& mod = *modIt->second;

    ComPtr<IDiaSymbol> typeSym;
    if (FAILED(mod.diaSession->symbolById(exp.typeSymIndexId, typeSym.Put())) || !typeSym) return out;

    // Unwrap SymTagTypedef if present
    for (int d = 0; d < 8 && typeSym; ++d) {
        DWORD t = 0;
        typeSym->get_symTag(&t);
        if (t != SymTagTypedef) break;
        ComPtr<IDiaSymbol> nxt;
        if (FAILED(typeSym->get_type(nxt.Put())) || !nxt) break;
        typeSym = std::move(nxt);
    }

    DWORD tag = 0;
    typeSym->get_symTag(&tag);

    if (exp.isPointerDeref) {
        out.push_back(FormatTypedValue(mod, "*", typeSym.Get(), exp.address, true, 0, false, readMem));
        return out;
    }

    if (tag == SymTagArrayType) {
        DWORD count = 0;
        typeSym->get_count(&count);
        ComPtr<IDiaSymbol> elemType;
        if (FAILED(typeSym->get_type(elemType.Put())) || !elemType) return out;
        ULONGLONG elemSize = 0;
        elemType->get_length(&elemSize);
        if (elemSize == 0) return out;

        uint32_t limit = std::min<uint32_t>(count, 64);
        for (uint32_t i = 0; i < limit; ++i) {
            out.push_back(FormatTypedValue(mod, "[" + std::to_string(i) + "]", elemType.Get(),
                                           exp.address + i * elemSize, true, 0, false, readMem));
        }
        return out;
    }

    if (tag == SymTagUDT) {
        // Built-in std::vector<T> Natvis-style expansion: [size], [capacity], [0]..[N-1]
        StdVectorView vecView{};
        if (exp.address != 0 && TryReadStdVector(typeSym.Get(), exp.address, readMem, vecView)) {
            VariableView szVar{};
            szVar.name = "[size]";
            szVar.typeName = "size_t";
            szVar.value = valfmt::FormatCount(vecView.size, valfmt::HexDisplayFlag());
            szVar.hasRaw = true;
            szVar.rawSize = 8;
            szVar.raw = vecView.size;
            out.push_back(std::move(szVar));

            VariableView capVar{};
            capVar.name = "[capacity]";
            capVar.typeName = "size_t";
            capVar.value = valfmt::FormatCount(vecView.capacity, valfmt::HexDisplayFlag());
            capVar.hasRaw = true;
            capVar.rawSize = 8;
            capVar.raw = vecView.capacity;
            out.push_back(std::move(capVar));

            uint64_t limit = std::min<uint64_t>(vecView.size, 64);
            for (uint64_t i = 0; i < limit; ++i) {
                out.push_back(FormatTypedValue(mod, "[" + std::to_string(i) + "]", vecView.elemType.Get(),
                                               vecView.firstPtr + i * vecView.elemSize, true, 0, false, readMem));
            }
            return out;
        }

        // Base classes
        ComPtr<IDiaEnumSymbols> bases;
        if (SUCCEEDED(typeSym->findChildren(SymTagBaseClass, nullptr, nsNone, bases.Put())) && bases) {
            ComPtr<IDiaSymbol> baseSym;
            ULONG fetched = 0;
            while (SUCCEEDED(bases->Next(1, baseSym.Put(), &fetched)) && fetched == 1) {
                LONG off = 0;
                baseSym->get_offset(&off);
                ComPtr<IDiaSymbol> baseType;
                if (SUCCEEDED(baseSym->get_type(baseType.Put())) && baseType) {
                    std::string bName = "[" + DescribeType(baseType.Get()) + "]";
                    out.push_back(FormatTypedValue(mod, bName, baseType.Get(),
                                                   exp.address + static_cast<uint64_t>(off), true, 0, false, readMem));
                }
            }
        }

        // Data members
        ComPtr<IDiaEnumSymbols> members;
        if (SUCCEEDED(typeSym->findChildren(SymTagData, nullptr, nsNone, members.Put())) && members) {
            ComPtr<IDiaSymbol> mem;
            ULONG fetched = 0;
            while (SUCCEEDED(members->Next(1, mem.Put(), &fetched)) && fetched == 1) {
                DWORD dataKind = 0;
                mem->get_dataKind(&dataKind);
                if (dataKind != DataIsMember) continue;

                DWORD locType = 0;
                mem->get_locationType(&locType);
                if (locType != LocIsThisRel && locType != LocIsBitField) continue;

                LONG off = 0;
                mem->get_offset(&off);
                BSTR bName = nullptr;
                std::string mName = (SUCCEEDED(mem->get_name(&bName)) && bName) ? BstrToUtf8(bName) : "<member>";

                ComPtr<IDiaSymbol> memType;
                mem->get_type(memType.Put());

                if (locType == LocIsBitField) {
                    DWORD bitPos = 0;
                    ULONGLONG bitLen = 0;
                    mem->get_bitPosition(&bitPos);
                    mem->get_length(&bitLen);
                    ULONGLONG storageBytes = 4;
                    DWORD baseType = btUInt;
                    if (memType) {
                        memType->get_length(&storageBytes);
                        memType->get_baseType(&baseType);
                    }
                    if (storageBytes == 0 || storageBytes > 8) storageBytes = 4;

                    VariableView bv{};
                    bv.name = mName;
                    bv.address = exp.address + static_cast<uint64_t>(off);
                    bv.typeName = DescribeType(memType.Get()) + " : " + std::to_string(bitLen);
                    std::vector<uint8_t> rawBuf;
                    if (bitLen > 0 && bitLen <= 64 &&
                        readMem(bv.address, static_cast<uint32_t>(storageBytes), rawBuf) &&
                        rawBuf.size() == storageBytes) {
                        uint64_t raw = 0;
                        std::memcpy(&raw, rawBuf.data(), static_cast<size_t>(storageBytes));
                        uint64_t mask = (bitLen == 64) ? ~0ULL : ((1ULL << bitLen) - 1ULL);
                        uint64_t extracted = (raw >> bitPos) & mask;
                        const bool hex = valfmt::HexDisplayFlag();
                        bv.hasRaw = true;
                        bv.rawSize = static_cast<uint8_t>(storageBytes);
                        if ((baseType == btInt || baseType == btLong) && bitLen < 64 &&
                            (extracted & (1ULL << (bitLen - 1)))) {
                            int64_t signedVal = static_cast<int64_t>(extracted | ~mask);
                            bv.value = hex ? valfmt::HexPadded(extracted, static_cast<unsigned>((bitLen + 7) / 8))
                                           : std::to_string(signedVal);
                            bv.isSigned = true;
                            bv.raw = static_cast<uint64_t>(signedVal);
                        } else {
                            bv.value = hex ? valfmt::HexPadded(extracted, static_cast<unsigned>((bitLen + 7) / 8))
                                           : std::to_string(extracted) + " (" + Hex64(extracted) + ")";
                            bv.raw = extracted;
                        }
                    } else {
                        bv.value = "<unreadable>";
                    }
                    out.push_back(std::move(bv));
                } else {
                    out.push_back(FormatTypedValue(mod, mName, memType.Get(),
                                                   exp.address + static_cast<uint64_t>(off), true, 0, false, readMem));
                }
            }
        }
    }

    return out;
}

bool SymbolManager::IndexPointerHandle(uint32_t handle, int64_t index, const ReadMemFn& readMem, VariableView& outVar) {
    auto it = m_expandables.find(handle);
    if (it == m_expandables.end() || !it->second.fromPointer) return false;

    const ExpandableVar exp = it->second;
    if (exp.address == 0) return false;
    auto modIt = m_modules.find(ModuleKey{exp.pid, exp.moduleBase});
    if (modIt == m_modules.end() || !modIt->second->diaSession) return false;
    LoadedModule& mod = *modIt->second;

    ComPtr<IDiaSymbol> elemType;
    if (FAILED(mod.diaSession->symbolById(exp.typeSymIndexId, elemType.Put())) || !elemType) return false;
    ULONGLONG elemSize = 0;
    elemType->get_length(&elemSize);
    if (elemSize == 0) return false;

    uint64_t elemAddr = static_cast<uint64_t>(static_cast<int64_t>(exp.address) + index * static_cast<int64_t>(elemSize));
    outVar = FormatTypedValue(mod, "[" + std::to_string(index) + "]", elemType.Get(), elemAddr, true, 0, false, readMem);
    return true;
}

bool SymbolManager::LookupGlobalOrConstant(LoadedModule& mod, const std::string& name, const ReadMemFn& readMem,
                                           VariableView& out) {
    if (!mod.globalScope) return false;
    auto tryScope = [&](IDiaSymbol* scope, const std::wstring& wName) -> bool {
        ComPtr<IDiaEnumSymbols> syms;
        if (FAILED(scope->findChildren(SymTagData, wName.c_str(), nsfCaseSensitive, syms.Put())) || !syms) {
            return false;
        }
        ComPtr<IDiaSymbol> sym;
        ULONG fetched = 0;
        while (SUCCEEDED(syms->Next(1, sym.Put(), &fetched)) && fetched == 1) {
            DWORD locType = 0;
            sym->get_locationType(&locType);
            if (locType == LocIsStatic) {
                ULONGLONG va = 0;
                if (SUCCEEDED(sym->get_virtualAddress(&va)) && va != 0) {
                    ComPtr<IDiaSymbol> tSym;
                    sym->get_type(tSym.Put());
                    out = FormatTypedValue(mod, name, tSym.Get(), va, true, 0, false, readMem);
                    return true;
                }
            } else if (locType == LocIsConstant) {
                // constexpr / static const / class-scope static constexpr folded into S_CONSTANT
                VARIANT var{};
                VariantInit(&var);
                uint64_t bits = 0;
                bool ok = SUCCEEDED(sym->get_value(&var)) && VariantToBits(var, bits);
                VariantClear(&var);
                if (ok) {
                    ComPtr<IDiaSymbol> tSym;
                    sym->get_type(tSym.Put());
                    out = FormatTypedValue(mod, name, tSym.Get(), 0, false, bits, true, readMem);
                    out.address = 0;
                    return true;
                }
            }
        }
        return false;
    };
    if (tryScope(mod.globalScope, Utf8ToWide(name))) return true;

    // `Cls::kX` declared in-class only lives under the UDT.
    const size_t sep = name.rfind("::");
    if (sep != std::string::npos && sep > 0 && sep + 2 < name.size()) {
        const std::wstring wCls = Utf8ToWide(name.substr(0, sep));
        const std::wstring wMem = Utf8ToWide(name.substr(sep + 2));
        ComPtr<IDiaEnumSymbols> udts;
        if (SUCCEEDED(mod.globalScope->findChildren(SymTagUDT, wCls.c_str(), nsfCaseSensitive, udts.Put())) && udts) {
            ComPtr<IDiaSymbol> udt;
            ULONG fetched = 0;
            while (SUCCEEDED(udts->Next(1, udt.Put(), &fetched)) && fetched == 1) {
                if (tryScope(udt.Get(), wMem)) return true;
            }
        }
    }
    return false;
}

void SymbolManager::IndexEnumerators(LoadedModule& mod) {
    mod.enumeratorsIndexed = true;
    if (!mod.globalScope) return;
    ComPtr<IDiaEnumSymbols> enums;
    if (FAILED(mod.globalScope->findChildren(SymTagEnum, nullptr, nsNone, enums.Put())) || !enums) return;
    ComPtr<IDiaSymbol> en;
    ULONG fetched = 0;
    while (SUCCEEDED(enums->Next(1, en.Put(), &fetched)) && fetched == 1) {
        DWORD enumId = 0;
        if (FAILED(en->get_symIndexId(&enumId))) continue;
        std::string enumName;
        BSTR bName = nullptr;
        if (SUCCEEDED(en->get_name(&bName)) && bName) enumName = BstrToUtf8(bName);
        if (!enumName.empty() && enumName.front() == '<') enumName.clear();  // <unnamed-enum-...>
        std::string shortName;
        if (size_t p = enumName.rfind("::"); p != std::string::npos) shortName = enumName.substr(p + 2);

        ComPtr<IDiaEnumSymbols> kids;
        if (FAILED(en->findChildren(SymTagData, nullptr, nsNone, kids.Put())) || !kids) continue;
        ComPtr<IDiaSymbol> kid;
        ULONG kf = 0;
        while (SUCCEEDED(kids->Next(1, kid.Put(), &kf)) && kf == 1) {
            BSTR bk = nullptr;
            if (FAILED(kid->get_name(&bk)) || !bk) continue;
            std::string kname = BstrToUtf8(bk);
            VARIANT var{};
            VariantInit(&var);
            uint64_t bits = 0;
            bool ok = SUCCEEDED(kid->get_value(&var)) && VariantToBits(var, bits);
            VariantClear(&var);
            if (!ok || kname.empty()) continue;
            const LoadedModule::EnumeratorEntry e{static_cast<uint32_t>(enumId), bits};
            mod.enumerators.try_emplace(kname, e);
            if (!enumName.empty()) mod.enumerators.try_emplace(enumName + "::" + kname, e);
            if (!shortName.empty()) mod.enumerators.try_emplace(shortName + "::" + kname, e);
        }
    }
}

bool SymbolManager::LookupEnumerator(LoadedModule& mod, const std::string& name, const ReadMemFn& readMem,
                                     VariableView& out) {
    if (!mod.diaSession) return false;
    if (!mod.enumeratorsIndexed) IndexEnumerators(mod);
    auto it = mod.enumerators.find(name);
    if (it == mod.enumerators.end()) return false;
    ComPtr<IDiaSymbol> enumType;
    if (FAILED(mod.diaSession->symbolById(it->second.enumTypeId, enumType.Put())) || !enumType) return false;
    out = FormatTypedValue(mod, name, enumType.Get(), 0, false, it->second.bits, true, readMem);
    out.address = 0;
    return true;
}

bool SymbolManager::LookupMacro(const UnwoundFrame& frame, LoadedModule& mod, const std::string& name,
                                VariableView& out) {
    const uint64_t va = frame.scopeVA ? frame.scopeVA : frame.rip;
    const SourceLocation loc = ResolveAddress(frame.pid, va);
    if (loc.sourceFile.empty()) return false;

    if (!mod.sourceDirsLoaded) {
        mod.sourceDirsLoaded = true;
        std::unordered_map<std::string, bool> seen;
        ComPtr<IDiaEnumSourceFiles> files;
        if (mod.diaSession && SUCCEEDED(mod.diaSession->findFile(nullptr, nullptr, nsNone, files.Put())) && files) {
            ComPtr<IDiaSourceFile> sf;
            ULONG fetched = 0;
            while (SUCCEEDED(files->Next(1, sf.Put(), &fetched)) && fetched == 1 && mod.sourceDirs.size() < 256) {
                BSTR b = nullptr;
                if (FAILED(sf->get_fileName(&b)) || !b) continue;
                std::string f = BstrToUtf8(b);
                size_t slash = f.find_last_of("\\/");
                if (slash == std::string::npos) continue;
                std::string dir = f.substr(0, slash);
                if (!seen[NormalizePathLower(dir)]) {
                    seen[NormalizePathLower(dir)] = true;
                    mod.sourceDirs.push_back(dir);
                }
            }
        }
    }

    macro::MacroHit hit;
    if (!m_macros.Find(loc.sourceFile, name, mod.sourceDirs, hit)) return false;

    std::string where = hit.file;
    if (size_t slash = where.find_last_of("\\/"); slash != std::string::npos) where = where.substr(slash + 1);
    where += ":" + std::to_string(hit.line);

    out = VariableView{};
    out.name = name;
    out.typeName = "#define";
    if (hit.numeric) {
        const bool isSigned = !hit.isUnsigned;
        const int64_t sv = static_cast<int64_t>(hit.value);
        const bool fits32 = isSigned ? (sv >= INT32_MIN && sv <= INT32_MAX) : (hit.value <= UINT32_MAX);
        const unsigned size = fits32 ? 4u : 8u;
        out.value = valfmt::FormatIntegral(hit.value, size, isSigned, valfmt::HexDisplayFlag());
        out.hasRaw = true;
        out.isSigned = isSigned;
        out.raw = hit.value;
        out.rawSize = static_cast<uint8_t>(size);
    } else {
        out.value = hit.body.empty() ? std::string("<empty>") : hit.body;
    }
    out.value += "  (macro, " + where + ")";
    return true;
}

bool SymbolManager::EvaluateExpression(const UnwoundFrame& frame, const std::string& expr,
                                       const ReadMemFn& readMem, VariableView& outVar,
                                       const std::vector<VariableView>* precomputedLocals) {
    auto trimWs = [](std::string s) {
        size_t a = 0;
        while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
        size_t b = s.size();
        while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
        return s.substr(a, b - a);
    };
    auto findMatchingParen = [](const std::string& s, size_t openPos) -> size_t {
        if (openPos >= s.size() || s[openPos] != '(') return std::string::npos;
        int depth = 0;
        for (size_t k = openPos; k < s.size(); ++k) {
            if (s[k] == '(') ++depth;
            else if (s[k] == ')') {
                --depth;
                if (depth == 0) return k;
            }
        }
        return std::string::npos;
    };

    std::string rawTrim = trimWs(expr);
    if (rawTrim.empty()) return false;

    // Strip redundant outer parentheses: e.g. `(*p)` -> `*p` (but NOT `(Foo*)addr` or `(*p).x`).
    while (rawTrim.size() >= 2 && rawTrim.front() == '(' && findMatchingParen(rawTrim, 0) == rawTrim.size() - 1) {
        rawTrim = trimWs(rawTrim.substr(1, rawTrim.size() - 2));
    }
    if (rawTrim.empty()) return false;

    // Helper: walk trailing `.field`, `->field`, `[i]` chain starting from an already-evaluated `cur`.
    auto walkSuffix = [&](VariableView cur, const std::string& suffix, VariableView& out) -> bool {
        std::string compact;
        for (char c : suffix) {
            if (!std::isspace(static_cast<unsigned char>(c))) compact.push_back(c);
        }
        std::vector<std::string> toks;
        size_t i = 0;
        while (i < compact.size()) {
            if (compact[i] == '.') { ++i; continue; }
            if (i + 1 < compact.size() && compact[i] == '-' && compact[i + 1] == '>') { i += 2; continue; }
            if (compact[i] == '[') {
                size_t close = compact.find(']', i + 1);
                if (close == std::string::npos) return false;
                toks.push_back(compact.substr(i, close - i + 1));
                i = close + 1;
                continue;
            }
            size_t st = i;
            while (i < compact.size() && compact[i] != '.' && compact[i] != '[' &&
                   !(i + 1 < compact.size() && compact[i] == '-' && compact[i + 1] == '>')) {
                ++i;
            }
            if (i > st) toks.push_back(compact.substr(st, i - st));
        }
        for (const auto& tok : toks) {
            if (cur.variablesReference == 0) return false;
            if (tok.size() >= 3 && tok.front() == '[' && tok.back() == ']') {
                std::string idxStr = tok.substr(1, tok.size() - 2);
                char* endPtr = nullptr;
                long long idx = std::strtoll(idxStr.c_str(), &endPtr, 0);
                if (endPtr && *endPtr == '\0') {
                    VariableView indexed{};
                    if (IndexPointerHandle(cur.variablesReference, static_cast<int64_t>(idx), readMem, indexed)) {
                        cur = std::move(indexed);
                        continue;
                    }
                }
            }
            auto children = ExpandVariableHandle(cur.variablesReference, readMem);
            if (children.size() == 1 && children[0].name == "*" && children[0].variablesReference != 0) {
                children = ExpandVariableHandle(children[0].variablesReference, readMem);
            }
            bool matched = false;
            for (const auto& ch : children) {
                if (ch.name == tok) { cur = ch; matched = true; break; }
            }
            if (!matched) {
                for (const auto& ch : children) {
                    if (!ch.name.empty() && ch.name.front() == '[' && ch.name.back() == ']' && ch.variablesReference != 0) {
                        auto baseKids = ExpandVariableHandle(ch.variablesReference, readMem);
                        for (const auto& bk : baseKids) {
                            if (bk.name == tok) { cur = bk; matched = true; break; }
                        }
                        if (matched) break;
                    }
                }
            }
            if (!matched) return false;
        }
        out = std::move(cur);
        return true;
    };

    // Case 1: Parenthesized prefix followed by `.`, `->`, or `[` — e.g. `(*p).width`, `((FakeViewport*)addr)->width`.
    if (rawTrim.front() == '(') {
        size_t closePos = findMatchingParen(rawTrim, 0);
        if (closePos != std::string::npos && closePos + 1 < rawTrim.size()) {
            std::string rest = trimWs(rawTrim.substr(closePos + 1));
            if (!rest.empty() && (rest[0] == '.' || rest[0] == '[' || (rest.size() >= 2 && rest[0] == '-' && rest[1] == '>'))) {
                VariableView baseVar{};
                if (!EvaluateExpression(frame, rawTrim.substr(1, closePos - 1), readMem, baseVar, precomputedLocals)) {
                    return false;
                }
                if (!walkSuffix(std::move(baseVar), rest, outVar)) return false;
                outVar.name = expr;
                return true;
            }

            // Case 2: Leading C pointer cast `(TypeName*)rhs` (e.g. `(FakeViewport*)0x1234`, `(uint32_t*)ptr`).
            std::string castText = trimWs(rawTrim.substr(1, closePos - 1));
            if (!castText.empty() && castText.back() == '*') {
                std::string baseTypeName = trimWs(castText.substr(0, castText.size() - 1));
                for (const char* kw : {"const ", "struct ", "class ", "volatile "}) {
                    size_t klen = std::strlen(kw);
                    while (baseTypeName.size() > klen && baseTypeName.compare(0, klen, kw) == 0) {
                        baseTypeName = trimWs(baseTypeName.substr(klen));
                    }
                }
                if (!baseTypeName.empty() && !rest.empty()) {
                    uint64_t ptrVal = 0;
                    bool gotPtr = false;
                    {
                        char* endp = nullptr;
                        unsigned long long parsed = std::strtoull(rest.c_str(), &endp, 0);
                        if (endp && *endp == '\0') {
                            ptrVal = static_cast<uint64_t>(parsed);
                            gotPtr = true;
                        }
                    }
                    if (!gotPtr) {
                        VariableView rhsVar{};
                        if (EvaluateExpression(frame, rest, readMem, rhsVar, precomputedLocals)) {
                            if (rhsVar.hasRaw) {
                                ptrVal = rhsVar.raw;
                                gotPtr = true;
                            } else {
                                char* endp = nullptr;
                                unsigned long long parsed = std::strtoull(rhsVar.value.c_str(), &endp, 0);
                                if (endp != rhsVar.value.c_str()) {
                                    ptrVal = static_cast<uint64_t>(parsed);
                                    gotPtr = true;
                                }
                            }
                        }
                    }
                    if (!gotPtr) return false;

                    // Look up UDT/Enum/Typedef in loaded modules for `frame.pid`
                    const uint64_t scopeVA = frame.scopeVA ? frame.scopeVA : frame.rip;
                    LoadedModule* curMod = FindModuleForVA(frame.pid, scopeVA);
                    std::vector<LoadedModule*> order;
                    if (curMod) order.push_back(curMod);
                    for (auto& [k, m] : m_modules) {
                        if (k.pid == frame.pid && m.get() != curMod) order.push_back(m.get());
                    }
                    std::wstring wType = Utf8ToWide(baseTypeName);
                    for (LoadedModule* m : order) {
                        if (!m || !m->globalScope) continue;
                        for (enum SymTagEnum st : {SymTagUDT, SymTagTypedef, SymTagEnum}) {
                            ComPtr<IDiaEnumSymbols> syms;
                            if (FAILED(m->globalScope->findChildren(st, wType.c_str(), nsfCaseSensitive, syms.Put())) || !syms) {
                                continue;
                            }
                            ComPtr<IDiaSymbol> sym;
                            ULONG fetched = 0;
                            if (SUCCEEDED(syms->Next(1, sym.Put(), &fetched)) && fetched == 1 && sym) {
                                ComPtr<IDiaSymbol> holder;
                                IDiaSymbol* eff = UnwrapTypedef(sym.Get(), holder);
                                DWORD effTag = 0;
                                eff->get_symTag(&effTag);
                                DWORD symId = 0;
                                if (SUCCEEDED(eff->get_symIndexId(&symId))) {
                                    VariableView pv{};
                                    pv.name = expr;
                                    pv.typeName = baseTypeName + "*";
                                    pv.value = Hex64(ptrVal);
                                    pv.hasRaw = true;
                                    pv.isSigned = false;
                                    pv.raw = ptrVal;
                                    pv.rawSize = 8;
                                    if (ptrVal != 0) {
                                        pv.variablesReference = RegisterExpandable(
                                            m->info.pid, m->info.baseAddress, symId, ptrVal,
                                            effTag != SymTagUDT, /*fromPointer=*/true);
                                    }
                                    outVar = std::move(pv);
                                    return true;
                                }
                            }
                        }
                    }

                    // Built-in C/C++ scalar pointer cast (e.g. `(uint32_t*)0x...`, `(int*)p`, `(float*)p`, `(void*)p`)
                    VariableView pv{};
                    pv.name = expr;
                    pv.typeName = baseTypeName + "*";
                    pv.value = Hex64(ptrVal);
                    pv.hasRaw = true;
                    pv.isSigned = false;
                    pv.raw = ptrVal;
                    pv.rawSize = 8;
                    outVar = std::move(pv);
                    return true;
                }
            }
        }
    }

    // Case 3: Leading unary address-of `&rhs`
    if (rawTrim.front() == '&' && rawTrim.size() > 1) {
        VariableView inner{};
        if (!EvaluateExpression(frame, rawTrim.substr(1), readMem, inner, precomputedLocals) || inner.address == 0) {
            return false;
        }
        VariableView av{};
        av.name = expr;
        av.typeName = inner.typeName.empty() ? "void*" : (inner.typeName + "*");
        av.value = Hex64(inner.address);
        av.address = 0;
        av.hasRaw = true;
        av.isSigned = false;
        av.raw = inner.address;
        av.rawSize = 8;
        outVar = std::move(av);
        return true;
    }

    // Case 4: Leading unary dereference `*rhs` (e.g. `*p`, `**pp`, `*job.syncObj->m_pMirror`, `*(uint32_t*)addr`)
    if (rawTrim.front() == '*' && rawTrim.size() > 1) {
        VariableView inner{};
        if (!EvaluateExpression(frame, rawTrim.substr(1), readMem, inner, precomputedLocals)) {
            return false;
        }
        if (inner.variablesReference != 0) {
            auto eit = m_expandables.find(inner.variablesReference);
            if (eit != m_expandables.end()) {
                const ExpandableVar exp = eit->second;
                if (exp.isPointerDeref) {
                    auto kids = ExpandVariableHandle(inner.variablesReference, readMem);
                    if (!kids.empty()) {
                        outVar = std::move(kids[0]);
                        outVar.name = expr;
                        return true;
                    }
                } else if (exp.fromPointer && exp.address != 0) {
                    auto modIt = m_modules.find(ModuleKey{exp.pid, exp.moduleBase});
                    if (modIt != m_modules.end() && modIt->second->diaSession) {
                        ComPtr<IDiaSymbol> typeSym;
                        if (SUCCEEDED(modIt->second->diaSession->symbolById(exp.typeSymIndexId, typeSym.Put())) && typeSym) {
                            outVar = FormatTypedValue(*modIt->second, expr, typeSym.Get(), exp.address, true, 0, false, readMem);
                            return true;
                        }
                    }
                }
            }
        }
        // Fallback: dereferencing a built-in scalar pointer cast such as `*(uint32_t*)addr` or `*(float*)addr`
        if (inner.hasRaw && inner.raw != 0 && !inner.typeName.empty() && inner.typeName.back() == '*') {
            std::string elem = trimWs(inner.typeName.substr(0, inner.typeName.size() - 1));
            auto readScalar = [&](uint32_t sz, bool isSigned, bool isFloat) -> bool {
                std::vector<uint8_t> buf;
                if (!readMem(inner.raw, sz, buf) || buf.size() != sz) return false;
                VariableView dv{};
                dv.name = expr;
                dv.typeName = elem;
                dv.address = inner.raw;
                dv.hasRaw = true;
                dv.isSigned = isSigned;
                dv.isFloat = isFloat;
                dv.rawSize = static_cast<uint8_t>(sz);
                uint64_t bits = 0;
                std::memcpy(&bits, buf.data(), sz);
                dv.raw = bits;
                if (isFloat && sz == 4) {
                    float f = 0; std::memcpy(&f, buf.data(), 4);
                    char tmp[64]; std::snprintf(tmp, sizeof(tmp), "%.6g", f);
                    dv.value = tmp;
                } else if (isFloat && sz == 8) {
                    double d = 0; std::memcpy(&d, buf.data(), 8);
                    char tmp[64]; std::snprintf(tmp, sizeof(tmp), "%.12g", d);
                    dv.value = tmp;
                } else if (elem == "bool") {
                    dv.value = (buf[0] != 0) ? "true" : "false";
                } else {
                    dv.value = valfmt::FormatIntegral(bits, sz, isSigned, valfmt::HexDisplayFlag());
                }
                outVar = std::move(dv);
                return true;
            };
            if (elem == "uint8_t" || elem == "unsigned char" || elem == "BYTE") return readScalar(1, false, false);
            if (elem == "int8_t" || elem == "char" || elem == "signed char") return readScalar(1, true, false);
            if (elem == "bool") return readScalar(1, false, false);
            if (elem == "uint16_t" || elem == "unsigned short" || elem == "WORD" || elem == "wchar_t") return readScalar(2, false, false);
            if (elem == "int16_t" || elem == "short") return readScalar(2, true, false);
            if (elem == "uint32_t" || elem == "unsigned int" || elem == "unsigned" || elem == "DWORD" || elem == "unsigned long") return readScalar(4, false, false);
            if (elem == "int32_t" || elem == "int" || elem == "long" || elem == "LONG") return readScalar(4, true, false);
            if (elem == "uint64_t" || elem == "unsigned long long" || elem == "size_t" || elem == "uintptr_t") return readScalar(8, false, false);
            if (elem == "int64_t" || elem == "long long" || elem == "intptr_t") return readScalar(8, true, false);
            if (elem == "float") return readScalar(4, true, true);
            if (elem == "double") return readScalar(8, true, true);
        }
        return false;
    }

    // Support chained path expressions like: `var`, `this->m_activePso.sampleCount`, `rec.vertexCount`, `pso->rtvFormats[0]`
    std::string trimmed;
    for (char c : rawTrim) {
        if (!std::isspace(static_cast<unsigned char>(c))) trimmed.push_back(c);
    }
    if (trimmed.empty()) return false;

    // Split on '.', '->', '[', ']'
    std::vector<std::string> tokens;
    size_t i = 0;
    while (i < trimmed.size()) {
        if (trimmed[i] == '.') {
            ++i;
            continue;
        }
        if (i + 1 < trimmed.size() && trimmed[i] == '-' && trimmed[i + 1] == '>') {
            i += 2;
            continue;
        }
        if (trimmed[i] == '[') {
            size_t close = trimmed.find(']', i + 1);
            if (close == std::string::npos) return false;
            tokens.push_back(trimmed.substr(i, close - i + 1));
            i = close + 1;
            continue;
        }
        size_t start = i;
        while (i < trimmed.size() && trimmed[i] != '.' && trimmed[i] != '[' &&
               !(i + 1 < trimmed.size() && trimmed[i] == '-' && trimmed[i + 1] == '>')) {
            ++i;
        }
        if (i > start) {
            tokens.push_back(trimmed.substr(start, i - start));
        }
    }
    if (tokens.empty()) return false;

    // Look up root token in frame locals (reusing precomputed locals when available!)
    std::vector<VariableView> ownedLocals;
    const std::vector<VariableView>& locals =
        precomputedLocals ? *precomputedLocals : (ownedLocals = GetFrameLocals(frame, readMem));
    VariableView cur{};
    bool found = false;
    size_t tokIdx = 0;

    for (const auto& lv : locals) {
        if (lv.name == tokens[0]) {
            cur = lv;
            found = true;
            tokIdx = 1;
            break;
        }
    }

    // Implicit `this->member` lookup (including inherited [BaseClass] members!)
    if (!found) {
        std::function<bool(uint32_t, int)> searchThisRef = [&](uint32_t ref, int depth) -> bool {
            if (ref == 0 || depth > 4) return false;
            auto fields = ExpandVariableHandle(ref, readMem);
            for (const auto& f : fields) {
                if (f.name == tokens[0]) {
                    cur = f;
                    return true;
                }
            }
            for (const auto& f : fields) {
                if (!f.name.empty() && f.name.front() == '[' && f.name.back() == ']' && f.variablesReference != 0) {
                    if (searchThisRef(f.variablesReference, depth + 1)) return true;
                }
            }
            return false;
        };
        for (const auto& lv : locals) {
            if (lv.name == "this" && lv.variablesReference != 0) {
                if (searchThisRef(lv.variablesReference, 0)) {
                    found = true;
                    tokIdx = 1;
                    break;
                }
            }
        }
    }

    // Global / file-static / static-member / compile-time constant lookup in the active module, then any other
    // loaded module of the process. Then enumerators (`VALUE`, `Enum::VALUE`), then a best-effort #define scan.
    if (!found) {
        const std::string& root = tokens[0];
        const uint64_t scopeVA = frame.scopeVA ? frame.scopeVA : frame.rip;
        LoadedModule* curMod = FindModuleForVA(frame.pid, scopeVA);
        std::vector<LoadedModule*> order;
        if (curMod) order.push_back(curMod);
        for (auto& [k, m] : m_modules) {
            if (k.pid == frame.pid && m.get() != curMod) order.push_back(m.get());
        }
        for (LoadedModule* m : order) {
            if (LookupGlobalOrConstant(*m, root, readMem, cur)) {
                found = true;
                break;
            }
        }
        for (size_t mi = 0; !found && mi < order.size(); ++mi) {
            found = LookupEnumerator(*order[mi], root, readMem, cur);
        }
        if (!found && curMod) found = LookupMacro(frame, *curMod, root, cur);
        if (found) tokIdx = 1;
    }
    if (!found) return false;

    while (tokIdx < tokens.size()) {
        if (cur.variablesReference == 0) return false;
        const std::string& tok = tokens[tokIdx];

        // Support raw pointer indexing: ptr[i]
        if (tok.size() >= 3 && tok.front() == '[' && tok.back() == ']') {
            std::string idxStr = tok.substr(1, tok.size() - 2);
            char* endPtr = nullptr;
            long long idx = std::strtoll(idxStr.c_str(), &endPtr, 0);
            if (endPtr && *endPtr == '\0') {
                VariableView indexed{};
                if (IndexPointerHandle(cur.variablesReference, static_cast<int64_t>(idx), readMem, indexed)) {
                    cur = std::move(indexed);
                    ++tokIdx;
                    continue;
                }
            }
        }

        auto children = ExpandVariableHandle(cur.variablesReference, readMem);
        // If pointer-to-primitive wrapped in "*", unwrap automatically if needed
        if (children.size() == 1 && children[0].name == "*" && children[0].variablesReference != 0) {
            children = ExpandVariableHandle(children[0].variablesReference, readMem);
        }
        bool matched = false;
        for (const auto& ch : children) {
            if (ch.name == tok) {
                cur = ch;
                matched = true;
                break;
            }
        }
        // Also search inherited [BaseClass] children transparently (e.g. derived.baseField!)
        if (!matched) {
            for (const auto& ch : children) {
                if (!ch.name.empty() && ch.name.front() == '[' && ch.name.back() == ']' && ch.variablesReference != 0) {
                    auto baseKids = ExpandVariableHandle(ch.variablesReference, readMem);
                    for (const auto& bk : baseKids) {
                        if (bk.name == tok) {
                            cur = bk;
                            matched = true;
                            break;
                        }
                    }
                    if (matched) break;
                }
            }
        }
        if (!matched) return false;
        ++tokIdx;
    }

    outVar = cur;
    return true;
}

} // namespace wdbg
