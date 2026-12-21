add_executable(unit_tests
    unit_tests.cpp
    mock_process_backend.hpp
    mock_adapter_components.hpp
)

target_include_directories(unit_tests PRIVATE
    "${CMAKE_SOURCE_DIR}/agent"
    "${CMAKE_SOURCE_DIR}/adapter"
    "${CMAKE_SOURCE_DIR}/profiler"
)

target_link_libraries(unit_tests PRIVATE wire_protocol)

# Both template cores (agent + adapter) plus the profiler headers are instantiated in one TU; the Debug build
# exceeds the default 65,279 COFF sections (C1128).
if(MSVC)
    target_compile_options(unit_tests PRIVATE /bigobj)
endif()
