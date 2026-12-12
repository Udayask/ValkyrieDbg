add_executable(dbg_adapter
    main.cpp
    json.hpp
    tcp_client.hpp
    tcp_client.cpp
    dia_symbols.hpp
    dia_symbols.cpp
    dap_server.hpp
    dap_server.cpp
)

target_include_directories(dbg_adapter PRIVATE
    "${DIA_SDK_DIR}/include"
)

target_link_libraries(dbg_adapter PRIVATE
    wire_protocol
    ws2_32
    ole32
    oleaut32
    "${DIA_SDK_DIR}/lib/amd64/diaguids.lib"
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
