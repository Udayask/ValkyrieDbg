add_library(fake_d3d12 SHARED
    fake_d3d12.hpp
    fake_d3d12.cpp
)
target_compile_definitions(fake_d3d12 PRIVATE FAKE_D3D12_EXPORTS)
# Disable optimizations even in RelWithDebInfo if needed; Debug uses /Od naturally
target_compile_options(fake_d3d12 PRIVATE $<$<CONFIG:Debug>:/Od>)

add_executable(test_host
    test_host.cpp
)
target_include_directories(test_host PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")

add_executable(test_launcher
    test_launcher.cpp
)
