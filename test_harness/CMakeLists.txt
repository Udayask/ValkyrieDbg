add_library(fake_d3d12 SHARED
    fake_d3d12.hpp
    fake_d3d12.cpp
    shared_inline.hpp
    d3d12_sub/shared_util.cpp
)
target_compile_definitions(fake_d3d12 PRIVATE FAKE_D3D12_EXPORTS)
target_compile_options(fake_d3d12 PRIVATE $<$<CONFIG:Debug>:/Od>)

add_library(fake_dxgi SHARED
    fake_dxgi.hpp
    fake_dxgi.cpp
    shared_inline.hpp
    dxgi_sub/shared_util.cpp
)
target_compile_definitions(fake_dxgi PRIVATE FAKE_DXGI_EXPORTS)
target_compile_options(fake_dxgi PRIVATE $<$<CONFIG:Debug>:/Od>)

add_library(fake_noexp SHARED
    fake_noexp.cpp
)

add_library(fake_d3d12_opt SHARED
    fake_d3d12_opt.cpp
)

add_executable(test_host
    test_host.cpp
)
target_include_directories(test_host PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")

add_executable(test_launcher
    test_launcher.cpp
)
