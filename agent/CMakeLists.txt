add_executable(dbg_agent
    main.cpp
    pe_inspector.hpp
    pe_inspector.cpp
    debug_session.hpp
    debug_session.cpp
    tcp_server.hpp
    tcp_server.cpp
)
target_link_libraries(dbg_agent PRIVATE wire_protocol ws2_32)
