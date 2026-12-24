add_executable(ValkProf
    main.cpp
    profile_model.hpp
    classify.hpp
    aggregate.hpp
    perf_data_reader.hpp
    elf_symbols.hpp
    perf_import.hpp
    adb_runner.hpp
    android_simpleperf.hpp
    symbolize.hpp
    capture_agent.hpp
    export_summary.hpp
    export_valkprof.hpp
)

target_link_libraries(ValkProf PRIVATE
    valk_symbols
)
