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
