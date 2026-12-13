#include <cstdint>
#include <windows.h>

// Zero-export DLL (no PE Export Directory) — tests PE name fallback on Windows & Wine!
static volatile uint32_t g_noExpAttachCount = 0;

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID /*lpReserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        uint32_t count = g_noExpAttachCount + 1u;
        g_noExpAttachCount = count; // NOEXP_DLLMAIN_ATTACH_BP
    }
    return TRUE;
}
