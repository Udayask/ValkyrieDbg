# Reusable DIA symbolization, ARM64/x64 unwinding, and WDBG TCP client library
# shared by dbg_adapter and valk_prof (HANDOFF §8.8).
add_library(valk_symbols STATIC
    symbol_types.hpp
    arm64_unwind.hpp
    value_format.hpp
    macro_scan.hpp
    cond_expr.hpp
    json.hpp
    tcp_client.hpp
    tcp_client.cpp
    dia_symbols.hpp
    dia_symbols.cpp
)

target_include_directories(valk_symbols PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${DIA_SDK_DIR}/include"
)

target_link_libraries(valk_symbols PUBLIC
    wire_protocol
    ws2_32
    ole32
    oleaut32
    "${DIA_SDK_DIR}/lib/amd64/diaguids.lib"
)

add_executable(dbg_adapter
    main.cpp
    adapter_traits.hpp
    win32_adapter_traits.hpp
    dap_transport.hpp
    diag_log.hpp
    dap_server.hpp
    dap_server.inl
)

target_link_libraries(dbg_adapter PRIVATE
    valk_symbols
)

# Copy msdia140.dll next to dbg_adapter.exe so NoRegCoCreate/DllGetClassObject works with zero COM registration
set(_msdia_dll "${DIA_SDK_DIR}/bin/amd64/msdia140.dll")
if(EXISTS "${_msdia_dll}")
    add_custom_command(TARGET dbg_adapter POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${_msdia_dll}"
            "$<TARGET_FILE_DIR:dbg_adapter>/msdia140.dll"
        COMMENT "Copying msdia140.dll alongside dbg_adapter.exe"
    )
endif()
