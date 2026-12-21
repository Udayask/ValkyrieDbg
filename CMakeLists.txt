cmake_minimum_required(VERSION 3.24)
if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()
if(POLICY CMP0141)
    cmake_policy(SET CMP0141 NEW)
endif()
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>" CACHE STRING "" FORCE)
set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "Embedded" CACHE STRING "" FORCE)
project(wine_dll_debugger LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Put all built executables/DLLs/PDBs in one clean directory per config
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")

if(MSVC)
    add_compile_options(/W3 /utf-8 /EHsc)
    # Always emit full PDBs (required for Wine dbghelp & DIA)
    add_link_options(/DEBUG:FULL)
    add_compile_definitions(
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _CRT_SECURE_NO_WARNINGS
    )
endif()

# Locate Visual Studio DIA SDK
set(DIA_SDK_DIR "" CACHE PATH "Path to Visual Studio DIA SDK directory")
if(NOT DIA_SDK_DIR)
    set(_dia_candidates
        "$ENV{VSINSTALLDIR}/DIA SDK"
        "C:/Program Files/Microsoft Visual Studio/18/Community/DIA SDK"
        "C:/Program Files/Microsoft Visual Studio/18/Professional/DIA SDK"
        "C:/Program Files/Microsoft Visual Studio/18/Enterprise/DIA SDK"
        "C:/Program Files/Microsoft Visual Studio/2022/Community/DIA SDK"
        "C:/Program Files/Microsoft Visual Studio/2022/Professional/DIA SDK"
        "C:/Program Files/Microsoft Visual Studio/2022/Enterprise/DIA SDK"
    )
    foreach(_cand IN LISTS _dia_candidates)
        if(EXISTS "${_cand}/include/dia2.h")
            set(DIA_SDK_DIR "${_cand}" CACHE PATH "Path to Visual Studio DIA SDK directory" FORCE)
            break()
        endif()
    endforeach()
endif()

if(NOT EXISTS "${DIA_SDK_DIR}/include/dia2.h")
    message(FATAL_ERROR "DIA SDK not found. Pass -DDIA_SDK_DIR=\".../DIA SDK\"")
endif()
message(STATUS "Using DIA SDK: ${DIA_SDK_DIR}")

# Shared protocol header-only library
add_library(wire_protocol INTERFACE)
target_include_directories(wire_protocol INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/protocol")

add_subdirectory(test_harness)
add_subdirectory(agent)
add_subdirectory(adapter)
add_subdirectory(profiler)
add_subdirectory(tests)
