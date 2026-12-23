add_executable(ValkAgent
    main.cpp
    agent_gui.hpp
    agent_gui.cpp
    agent_status_model.hpp
    agent_host_info.hpp
    agent_traits.hpp
    win32_process_backend.hpp
    pe_inspector.hpp
    pe_inspector.cpp
    debug_session.hpp
    debug_session.inl
    profiler_session.hpp
    profiler_session.inl
    tcp_server.hpp
    tcp_server.cpp
    ValkAgent_res.h
    ValkAgent.rc
    ValkAgent.manifest
)
# Windows subsystem (no console window when double-clicked; the window is the default UI) with the regular
# main(): --console runs the classic console agent. See main.cpp.
set_target_properties(ValkAgent PROPERTIES WIN32_EXECUTABLE TRUE)
target_link_options(ValkAgent PRIVATE /ENTRY:mainCRTStartup)
target_link_libraries(ValkAgent PRIVATE wire_protocol ws2_32 comctl32 iphlpapi)
