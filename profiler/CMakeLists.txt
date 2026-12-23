add_executable(valk_prof
    main.cpp
    profile_model.hpp
    classify.hpp
    aggregate.hpp
    export_summary.hpp
    export_valkprof.hpp
)

target_link_libraries(valk_prof PRIVATE
    valk_symbols
)
