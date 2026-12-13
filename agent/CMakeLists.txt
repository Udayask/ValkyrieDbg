add_executable(dbg_agent
    main.cpp
    agent_traits.hpp
    win32_process_backend.hpp
    pe_inspector.hpp
    pe_inspector.cpp
    debug_session.hpp
    debug_session.inl
    tcp_server.hpp
    tcp_server.cpp
)
target_link_libraries(dbg_agent PRIVATE wire_protocol ws2_32)
