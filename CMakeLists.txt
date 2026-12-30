cmake_minimum_required(VERSION 3.24)
project(vmp_fusion C CXX)

# vmp-fusion: the VTIL engines of the fusion in one executable.
#
#   x64 build -> vmpfuse-vtil.exe   : NoVmp (VMProtect 3.0 - 3.5, x64) + thresh (x64) + thresh's reduction passes
#                                      applied to NoVmp's routines (`reduce`) + scan + dump
#   x86 build -> vmpfuse-vtil32.exe : NoVmp32 (Fathom's x86 port) + scan + dump
#
# VTIL picks its native architecture when it is compiled (_M_IX86), hence two builds; both use the single patched
# VTIL of third_party/VTIL-Core. MogVMP (remill / LLVM) is built apart, by mog/CMakeLists.txt, into vmpfuse-mog.exe;
# both builds start it through `vmpfuse-vtil mog` (src/vtil/mog_cmd.cpp).

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

include(FetchContent)

# linux-pe at the commit NoVmp's submodule pins (header-only)
FetchContent_Declare(linuxpe
    URL https://github.com/can1357/linux-pe/archive/30aae563eda7c6808ed4a376abee6bfd1a46f00a.zip
    URL_HASH SHA256=f59faea2b5095c380737846dba82144d4e1ab8a9769dd50ff38daff00703e16a
)
FetchContent_GetProperties(linuxpe)
if(NOT linuxpe_POPULATED)
    FetchContent_Populate(linuxpe)
endif()

if(NOT MSVC)
    # GCC and Clang do not macro-expand the operand of #pragma pack(...), unlike MSVC (which linux-pe targets), so
    # `#pragma pack(push, COFF_STRUCT_PACKING)` is silently ignored and linux-pe's COFF structs keep their natural
    # 4-byte alignment -- sizeof(symbol_t) becomes 20, not 18, and its static_asserts fail. Substitute the literal
    # packing values (identical meaning) throughout the fetched headers; idempotent, runs at configure time.
    file(GLOB_RECURSE _lpe_headers "${linuxpe_SOURCE_DIR}/includes/*")
    foreach(_lpe_h ${_lpe_headers})
        file(READ "${_lpe_h}" _lpe_c)
        string(REPLACE "pack(push, COFF_STRUCT_PACKING)" "pack(push, 1)" _lpe_c "${_lpe_c}")
        string(REPLACE "pack(push, WIN_STRUCT_PACKING)" "pack(push, 4)" _lpe_c "${_lpe_c}")
        file(WRITE "${_lpe_h}" "${_lpe_c}")
    endforeach()
endif()

if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND MSVC)
    # x86: keep the frame pointers, so that NOVMP_TRACE=1 can walk the call stack of an error (src/vtil/novmp_cmd.cpp)
    add_compile_options(/Oy-)
endif()

if(NOT MSVC)
    # GCC 15+ no longer pulls <cstdint> in transitively; keystone's bundled old LLVM (and other legacy third-party
    # code) use intptr_t/uint*_t without including it. Force-include it for every C++ target built below (not C:
    # <cstdint> is a C++ header, and capstone compiles as C).
    add_compile_options($<$<COMPILE_LANGUAGE:CXX>:-include> $<$<COMPILE_LANGUAGE:CXX>:cstdint>)
endif()

set(VTIL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/VTIL-Core)

set(VMPFUSE_X86 OFF)
if(CMAKE_SIZEOF_VOID_P EQUAL 4)
    set(VMPFUSE_X86 ON)
endif()

# ---- NoVmp (its main.cpp is replaced by src/vtil/novmp_cmd.cpp) ----
file(GLOB_RECURSE NOVMP_SOURCES CONFIGURE_DEPENDS
    third_party/NoVmp/NoVmp/vmprotect/*.cpp third_party/NoVmp/NoVmp/emulator/*.cpp)

set(VMPFUSE_SOURCES
    src/vtil/main.cpp
    src/vtil/novmp_cmd.cpp
    src/vtil/scan_cmd.cpp
    src/vtil/vmenter.cpp
    src/vtil/vmenter_cmd.cpp
    src/vtil/dump_cmd.cpp
    src/vtil/peel_cmd.cpp
    src/vtil/mog_cmd.cpp
    ${NOVMP_SOURCES})

if(NOT VMPFUSE_X86)
    # ---- thresh (x64: its lifter, CFG walker and passes; PE/PDB readers use a small compat header off Windows) ----
    set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
    set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(zydis
        GIT_REPOSITORY https://github.com/zyantific/zydis.git
        GIT_TAG v4.1.0
        GIT_SHALLOW TRUE)
    FetchContent_Declare(spdlog
        URL https://github.com/gabime/spdlog/archive/refs/tags/v1.14.1.zip)
    # thresh follows raw_pdb's main branch: pinned to the commit of main on 2026-06-24
    FetchContent_Declare(raw_pdb
        URL https://github.com/MolecularMatters/raw_pdb/archive/43cc59b7037238ad84e1d5abe10711a06d998fa0.zip)
    FetchContent_MakeAvailable(zydis spdlog raw_pdb)

    file(GLOB_RECURSE THRESH_SOURCES CONFIGURE_DEPENDS third_party/thresh/src/*.cpp)
    list(FILTER THRESH_SOURCES EXCLUDE REGEX "third_party/thresh/src/main\\.cpp$")
    list(APPEND VMPFUSE_SOURCES src/vtil/thresh_cmd.cpp src/vtil/reduce_cmd.cpp ${THRESH_SOURCES})
endif()

add_executable(vmpfuse-vtil ${VMPFUSE_SOURCES})
target_include_directories(vmpfuse-vtil PRIVATE
    "${linuxpe_SOURCE_DIR}/includes" third_party/NoVmp/NoVmp src/vtil)
target_link_libraries(vmpfuse-vtil PRIVATE VTIL)
# vmenter.cpp opens capstone itself (VTIL's capstone-static), in the image's mode
# the source tree (vmpfuse.py, .venv) as built in; a release build leaves it out and finds them next to distoption(VMPFUSE_EMBED_SOURCE_DIR "compile the source tree's path into vmpfuse-vtil" ON)
target_compile_definitions(vmpfuse-vtil PRIVATE _SILENCE_ALL_CXX23_DEPRECATION_WARNINGS NOMINMAX)
if(VMPFUSE_EMBED_SOURCE_DIR)
    target_compile_definitions(vmpfuse-vtil PRIVATE "VMPFUSE_SOURCE_DIR=\"${CMAKE_CURRENT_SOURCE_DIR}\"")
endif()
if(MSVC)
    target_compile_options(vmpfuse-vtil PRIVATE /bigobj /W0 /utf-8 /EHsc)
endif()
if(VMPFUSE_X86)
    set_target_properties(vmpfuse-vtil PROPERTIES OUTPUT_NAME vmpfuse-vtil32)
    # the map file names the functions of NOVMP_TRACE=1's call stacks
    target_link_options(vmpfuse-vtil PRIVATE /MAP)
    target_compile_options(vmpfuse-vtil PRIVATE /wd4731)
    target_link_options(vmpfuse-vtil PRIVATE /STACK:268435456)
else()
    # thresh (x64): its PE/PDB readers use <Windows.h> on Windows and a small compat header (pe/win_pe_compat.hpp)
    # off it, so it builds with MSVC and with a GNU toolchain alike.
    target_include_directories(vmpfuse-vtil PRIVATE third_party/thresh/src)
    target_compile_definitions(vmpfuse-vtil PRIVATE VMPFUSE_THRESH=1)
    target_link_libraries(vmpfuse-vtil PRIVATE Zydis spdlog::spdlog_header_only raw_pdb)
    if(MSVC)
        # NoVmp's recursion is deep: 32 GB reserved at link time (address space only).
        target_link_options(vmpfuse-vtil PRIVATE /STACK:34359738368)
    endif()
    # On a GNU toolchain the main-thread stack is governed by `ulimit -s` at run time (no link-time reserve).
endif()

# the native emulator's test (NoVmp's decryption blocks run natively)
add_executable(emulator_test tests/novmp/emulator_test.cpp
    third_party/NoVmp/NoVmp/emulator/emulator.cpp third_party/NoVmp/NoVmp/emulator/rwx_allocator.cpp)
target_link_libraries(emulator_test PRIVATE VTIL)
if(MSVC)
    target_compile_options(emulator_test PRIVATE /bigobj /W0 /utf-8 /wd4731)
endif()
