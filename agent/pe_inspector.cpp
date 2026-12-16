#include "pe_inspector.hpp"

#define PSAPI_VERSION 2
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <psapi.h>
#include <vector>

namespace wdbg {

namespace {

template <typename T>
bool ReadRemoteStruct(HANDLE hProcess, uint64_t addr, T& out) {
    SIZE_T bytesRead = 0;
    return ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(addr), &out, sizeof(T), &bytesRead) != 0 &&
           bytesRead == sizeof(T);
}

bool ReadRemoteCString(HANDLE hProcess, uint64_t addr, std::string& out, size_t maxLen = 512) {
    out.clear();
    char buf[512];
    size_t toRead = std::min(maxLen, sizeof(buf) - 1);
    SIZE_T bytesRead = 0;
    if (!ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(addr), buf, toRead, &bytesRead) || bytesRead == 0) {
        return false;
    }
    buf[bytesRead] = '\0';
    out.assign(buf);
    return !out.empty();
}

std::string ExtractFileName(const std::string& path) {
    size_t pos = path.find_last_of("\\/");
    return (pos == std::string::npos) ? path : path.substr(pos + 1);
}

#pragma pack(push, 1)
struct CvInfoPdb70 {
    uint32_t cvSignature; // 'SDSR' (0x53445352)
    uint8_t signature[16];
    uint32_t age;
    // Followed by null-terminated UTF-8 PDB path
};
#pragma pack(pop)

} // namespace

bool InspectRemotePeModule(HANDLE hProcess, uint64_t baseAddress, HANDLE hFileFallback, ModuleInfo& outInfo) {
    outInfo = ModuleInfo{};
    outInfo.baseAddress = baseAddress;

    IMAGE_DOS_HEADER dos{};
    if (!ReadRemoteStruct(hProcess, baseAddress, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }

    uint64_t ntAddr = baseAddress + static_cast<uint64_t>(dos.e_lfanew);
    uint32_t ntSig = 0;
    if (!ReadRemoteStruct(hProcess, ntAddr, ntSig) || ntSig != IMAGE_NT_SIGNATURE) {
        return false;
    }

    IMAGE_FILE_HEADER fileHdr{};
    if (!ReadRemoteStruct(hProcess, ntAddr + sizeof(uint32_t), fileHdr)) {
        return false;
    }
    outInfo.timeDateStamp = fileHdr.TimeDateStamp;
    outInfo.isExeImage = (fileHdr.Characteristics & IMAGE_FILE_DLL) == 0;

    uint64_t optAddr = ntAddr + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER);
    uint16_t optMagic = 0;
    if (!ReadRemoteStruct(hProcess, optAddr, optMagic)) {
        return false;
    }

    IMAGE_DATA_DIRECTORY exportDir{};
    IMAGE_DATA_DIRECTORY debugDir{};

    if (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 opt64{};
        if (!ReadRemoteStruct(hProcess, optAddr, opt64)) {
            return false;
        }
        outInfo.imageSize = opt64.SizeOfImage;
        if (opt64.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            exportDir = opt64.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        }
        if (opt64.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG) {
            debugDir = opt64.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
        }
    } else if (optMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 opt32{};
        if (!ReadRemoteStruct(hProcess, optAddr, opt32)) {
            return false;
        }
        outInfo.imageSize = opt32.SizeOfImage;
        if (opt32.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT) {
            exportDir = opt32.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        }
        if (opt32.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG) {
            debugDir = opt32.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
        }
    } else {
        return false;
    }

    // 1. Try Export Directory Name first (most reliable for DLLs on Wine & Windows)
    if (exportDir.VirtualAddress != 0 && exportDir.Size >= sizeof(IMAGE_EXPORT_DIRECTORY)) {
        IMAGE_EXPORT_DIRECTORY exp{};
        if (ReadRemoteStruct(hProcess, baseAddress + exportDir.VirtualAddress, exp) && exp.Name != 0) {
            std::string name;
            if (ReadRemoteCString(hProcess, baseAddress + exp.Name, name)) {
                outInfo.dllName = ExtractFileName(name);
            }
        }
    }

    // 2. Fallback to file handle path or mapped image name if Export Directory was absent (e.g., EXE or zero-export DLL)
    if (outInfo.dllName.empty() && hFileFallback && hFileFallback != INVALID_HANDLE_VALUE) {
        char pathBuf[MAX_PATH * 2]{};
        DWORD len = GetFinalPathNameByHandleA(hFileFallback, pathBuf, static_cast<DWORD>(sizeof(pathBuf) - 1),
                                              FILE_NAME_NORMALIZED);
        if (len > 0 && len < sizeof(pathBuf)) {
            outInfo.dllName = ExtractFileName(std::string(pathBuf, len));
        }
    }
    if (outInfo.dllName.empty()) {
        char mappedBuf[MAX_PATH * 2]{};
        DWORD len = GetMappedFileNameA(hProcess, reinterpret_cast<LPVOID>(baseAddress), mappedBuf,
                                       static_cast<DWORD>(sizeof(mappedBuf) - 1));
        if (len > 0 && len < sizeof(mappedBuf)) {
            outInfo.dllName = ExtractFileName(std::string(mappedBuf, len));
        }
    }

    // 3. Parse Debug Directory for CodeView RSDS PDB GUID/Age/Path
    if (debugDir.VirtualAddress != 0 && debugDir.Size >= sizeof(IMAGE_DEBUG_DIRECTORY)) {
        uint32_t count = debugDir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
        count = std::min<uint32_t>(count, 16);
        for (uint32_t i = 0; i < count; ++i) {
            IMAGE_DEBUG_DIRECTORY dbgEntry{};
            uint64_t entryAddr = baseAddress + debugDir.VirtualAddress + i * sizeof(IMAGE_DEBUG_DIRECTORY);
            if (!ReadRemoteStruct(hProcess, entryAddr, dbgEntry)) {
                break;
            }
            if (dbgEntry.Type == IMAGE_DEBUG_TYPE_CODEVIEW &&
                dbgEntry.AddressOfRawData != 0 &&
                dbgEntry.SizeOfData > sizeof(CvInfoPdb70) &&
                dbgEntry.SizeOfData < 4096) {
                std::vector<uint8_t> cvData(dbgEntry.SizeOfData);
                SIZE_T bytesRead = 0;
                if (ReadProcessMemory(hProcess,
                                      reinterpret_cast<LPCVOID>(baseAddress + dbgEntry.AddressOfRawData),
                                      cvData.data(), cvData.size(), &bytesRead) &&
                    bytesRead > sizeof(CvInfoPdb70)) {
                    CvInfoPdb70 hdr{};
                    std::memcpy(&hdr, cvData.data(), sizeof(hdr));
                    if (hdr.cvSignature == 0x53445352u) { // "RSDS"
                        std::memcpy(outInfo.pdbGuid, hdr.signature, 16);
                        outInfo.pdbAge = hdr.age;
                        const char* pathStart = reinterpret_cast<const char*>(cvData.data() + sizeof(CvInfoPdb70));
                        size_t maxPath = bytesRead - sizeof(CvInfoPdb70);
                        size_t pathLen = 0;
                        while (pathLen < maxPath && pathStart[pathLen] != '\0') {
                            ++pathLen;
                        }
                        outInfo.pdbPath.assign(pathStart, pathLen);
                        break;
                    }
                }
            }
        }
    }

    // 4. ARM64EC / ARM64X code map: which ranges are native ARM64 code (BRK breakpoints, ARM64 unwind)
    {
        static_assert(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, CHPEMetadataPointer) ==
                      pe_hybrid_detail::kChpeMetadataPointerOffset);
        HybridImageInfo hybrid{};
        auto readRemote = [hProcess](uint64_t addr, uint32_t size, uint8_t* dst) {
            SIZE_T got = 0;
            return ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(addr), dst, size, &got) != 0 && got == size;
        };
        if (ParseHybridImage(readRemote, baseAddress, outInfo.imageSize, hybrid)) {
            outInfo.codeRanges = std::move(hybrid.codeRanges);
        }
    }

    // 5. Final fallback for zero-export DLLs on Wine if both GetFinalPathNameByHandleA & GetMappedFileNameA failed:
    // derive `<stem>.dll` from CodeView PDB filename!
    if (outInfo.dllName.empty() && !outInfo.pdbPath.empty()) {
        std::string pdbFile = ExtractFileName(outInfo.pdbPath);
        if (pdbFile.size() > 4) {
            std::string ext = pdbFile.substr(pdbFile.size() - 4);
            std::transform(ext.begin(), ext.end(), ext.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (ext == ".pdb") {
                outInfo.dllName = pdbFile.substr(0, pdbFile.size() - 4) + ".dll";
            }
        }
    }

    return true;
}

} // namespace wdbg
