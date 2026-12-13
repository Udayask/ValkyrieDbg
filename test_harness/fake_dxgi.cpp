#include "fake_dxgi.hpp"
#include "shared_inline.hpp"

#include <windows.h>

extern "C" uint32_t DxgiSharedUtilCompute(uint32_t x);

namespace {

uint32_t g_dxgiPresentCount = 0;

__declspec(noinline) uint32_t DxgiInternalFlip(uint32_t swapChainId, uint32_t syncInterval) {
    uint32_t frameNum = ++g_dxgiPresentCount;
    uint32_t utilVal = DxgiSharedUtilCompute(swapChainId);
    uint32_t hdrTag = wdbg_test::SharedHeaderComputeTag(0xD81u, syncInterval);
    uint32_t combined = frameNum + utilVal + hdrTag; // DXGI_INTERNAL_FLIP_BP
    return combined;
}

} // namespace

extern "C" FAKE_DXGI_API uint32_t __cdecl FakeDxgiPresent(uint32_t swapChainId, uint32_t syncInterval) {
    uint32_t out = DxgiInternalFlip(swapChainId, syncInterval); // DXGI_PRESENT_BP
    return out;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID /*lpReserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
    }
    return TRUE;
}
