#pragma once

#include <cstdint>

namespace wdbg_test {

// Shared header inline function instantiated in multiple DLLs/compilands (tests multi-site .hpp BP binding!)
__declspec(noinline) inline uint32_t SharedHeaderComputeTag(uint32_t moduleTag, uint32_t value) {
    uint32_t mixed = (moduleTag << 16) ^ (value * 31u); // SHARED_HEADER_INLINE_BP
    return mixed + 7u;
}

} // namespace wdbg_test
