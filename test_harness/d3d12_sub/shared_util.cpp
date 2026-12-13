#include <cstdint>

// Duplicate filename `shared_util.cpp` inside d3d12_sub/ (tests exact full-path BP disambiguation vs dxgi_sub/shared_util.cpp!)
extern "C" uint32_t D3D12SharedUtilCompute(uint32_t x) {
    uint32_t result = x * 10u + 1u; // SHARED_UTIL_D3D12_BP
    return result;
}
