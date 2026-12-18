add_executable(dbg_agent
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
    tcp_server.hpp
    tcp_server.cpp
    dbg_agent_res.h
    dbg_agent.rc
    dbg_agent.manifest
)
# Windows subsystem (no console window when double-clicked; the window is the default UI) with the regular
# main(): --console runs the classic console agent. See main.cpp.
set_target_properties(dbg_agent PROPERTIES WIN32_EXECUTABLE TRUE)
target_link_options(dbg_agent PRIVATE /ENTRY:mainCRTStartup)
target_link_libraries(dbg_agent PRIVATE wire_protocol ws2_32 comctl32 iphlpapi)
