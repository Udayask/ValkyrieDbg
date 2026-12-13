#pragma once

#include <cstdint>

#ifdef FAKE_DXGI_EXPORTS
#define FAKE_DXGI_API __declspec(dllexport)
#else
#define FAKE_DXGI_API __declspec(dllimport)
#endif

extern "C" {
FAKE_DXGI_API uint32_t __cdecl FakeDxgiPresent(uint32_t swapChainId, uint32_t syncInterval);
typedef uint32_t(__cdecl* PFN_FakeDxgiPresent)(uint32_t swapChainId, uint32_t syncInterval);
}
