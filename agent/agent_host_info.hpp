#pragma once
// Which dbg_agent build is running, and where. Sent once per connection as the `agent_info` diag event right
// after the Hello response, so the adapter can say which agent it talks to (the x64 and the native ARM64EC
// agent are otherwise identical on the wire). Win32-only: used by the production TcpServerT, not by the
// OS-neutral DebugSessionT.

#include <windows.h>

#include <cstdio>
#include <string>

#include "../protocol/wire_protocol.hpp"

namespace wdbg {

namespace agent_host_detail {

inline std::string JsonEscape(const char* s) {
    std::string out;
    for (; s && *s; ++s) {
        const unsigned char c = static_cast<unsigned char>(*s);
        if (c == '"' || c == '\\') {
            out += '\\';
            out += static_cast<char>(c);
        } else if (c >= 0x20) {
            out += static_cast<char>(c);
        }
    }
    return out;
}

inline const char* MachineName(USHORT m) {
    switch (m) {
    case IMAGE_FILE_MACHINE_ARM64: return "arm64";
    case IMAGE_FILE_MACHINE_AMD64: return "x64";
    case IMAGE_FILE_MACHINE_I386: return "x86";
    default: return "unknown";
    }
}

// IsWow64Process2 reports the real host machine even for an emulated x64 process (Windows on ARM, Wine
// ARM64EC). It needs Windows 10 1709+, so resolve it at run time and fall back to GetNativeSystemInfo.
inline const char* NativeMachine() {
    using PfnIsWow64Process2 = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
    if (HMODULE k32 = GetModuleHandleW(L"kernel32.dll")) {
        if (auto fn = reinterpret_cast<PfnIsWow64Process2>(GetProcAddress(k32, "IsWow64Process2"))) {
            USHORT processMachine = 0, nativeMachine = 0;
            if (fn(GetCurrentProcess(), &processMachine, &nativeMachine) && nativeMachine != 0) {
                return MachineName(nativeMachine);
            }
        }
    }
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_ARM64: return "arm64";
    case PROCESSOR_ARCHITECTURE_AMD64: return "x64";
    case PROCESSOR_ARCHITECTURE_INTEL: return "x86";
    default: return "unknown";
    }
}

} // namespace agent_host_detail

// {"build":"x64"|"arm64ec","host":"windows"|"wine","wineVersion":..,"hostSystem":..,"hostRelease":..,
//  "nativeMachine":"x64"|"arm64"|..,"pid":N,"protocol":N}
inline std::string AgentHostInfoJson() {
    using namespace agent_host_detail;
#if defined(_M_ARM64EC)
    const char* build = "arm64ec";
#elif defined(_M_X64)
    const char* build = "x64";
#else
    const char* build = "unknown";
#endif
    std::string wineVersion, hostSystem, hostRelease;
    if (HMODULE ntdll = GetModuleHandleW(L"ntdll.dll")) {
        using PfnWineGetVersion = const char*(__cdecl*)();
        using PfnWineGetHostVersion = void(__cdecl*)(const char**, const char**);
        if (auto getVersion = reinterpret_cast<PfnWineGetVersion>(GetProcAddress(ntdll, "wine_get_version"))) {
            wineVersion = JsonEscape(getVersion());
        }
        if (auto getHost = reinterpret_cast<PfnWineGetHostVersion>(GetProcAddress(ntdll, "wine_get_host_version"))) {
            const char* sys = nullptr;
            const char* rel = nullptr;
            getHost(&sys, &rel);
            hostSystem = JsonEscape(sys);
            hostRelease = JsonEscape(rel);
        }
    }
    const bool wine = !wineVersion.empty();
    std::string json = "{\"build\":\"";
    json += build;
    json += "\",\"host\":\"";
    json += wine ? "wine" : "windows";
    json += "\"";
    if (wine) {
        json += ",\"wineVersion\":\"" + wineVersion + "\"";
        if (!hostSystem.empty()) json += ",\"hostSystem\":\"" + hostSystem + "\"";
        if (!hostRelease.empty()) json += ",\"hostRelease\":\"" + hostRelease + "\"";
    }
    char tail[128];
    std::snprintf(tail, sizeof(tail), ",\"nativeMachine\":\"%s\",\"pid\":%lu,\"protocol\":%u}", NativeMachine(),
                  static_cast<unsigned long>(GetCurrentProcessId()), static_cast<unsigned>(kProtocolVersion));
    json += tail;
    return json;
}

} // namespace wdbg
