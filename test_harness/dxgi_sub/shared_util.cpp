#include <cstdint>

// Duplicate filename `shared_util.cpp` inside dxgi_sub/ (same filename as d3d12_sub/shared_util.cpp!)
extern "C" uint32_t DxgiSharedUtilCompute(uint32_t x) {
    uint32_t result = x * 20u + 2u; // SHARED_UTIL_DXGI_BP
    return result;
}
