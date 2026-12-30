cmake_minimum_required(VERSION 3.24)
project(vmpfuse_mog CXX)

# vmpfuse-mog: MogVMP (eversinc33/MogVMP), the static devirtualizer of VMProtect 3.0 - 3.5 x86 that lifts each
# handler to LLVM IR with remill and lets LLVM's optimizer fold the VM away.
#
# remill is obtained one of two ways:
#  - Windows (MSVC): link the remill already built by fathom-remill's build.ps1 -- its LLVM 17 superbuild in
#    CMAKE_PREFIX_PATH, remill's libraries in REMILL_BUILD_DIR, its headers in REMILL_SOURCE_DIR (the build tree
#    exports no targets, so the `remill` interface target is rebuilt here), with the clang-cl of that LLVM.
#  - GNU/Linux: build remill from source as a subdirectory (REMILL_DIR), with its dependency superbuild
#    (LLVM 17.0.6, XED, glog, gflags, sleigh) prebuilt and installed in REMILL_DIR/dependencies/install. This is
#    MogVMP's own upstream build shape; scripts/build-mog-linux.sh sets the superbuild up and drives this file.

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()
include(FetchContent)

if(MSVC)
    if(NOT REMILL_BUILD_DIR OR NOT REMILL_SOURCE_DIR)
        message(FATAL_ERROR "set REMILL_BUILD_DIR (remill-build) and REMILL_SOURCE_DIR (remill's sources)")
    endif()

    find_package(LLVM CONFIG REQUIRED)
    find_package(XED CONFIG REQUIRED)
    # as remill does: gflags' config names its target gflags::gflags only with the namespace on, and glog's config
    # (which pulls gflags in) needs that name, so this comes before find_package(glog)
    set(GFLAGS_USE_TARGET_NAMESPACE ON)
    find_package(gflags CONFIG REQUIRED)
    find_package(glog CONFIG REQUIRED)
    find_package(sleigh CONFIG REQUIRED COMPONENTS Support Specs)
    message(STATUS "LLVM ${LLVM_PACKAGE_VERSION}")

    # remill's `remill` interface target, rebuilt from its built libraries (the build tree exports no targets)
    llvm_map_components_to_libnames(remill_llvm_libs
        support core irreader bitreader bitwriter passes asmprinter
        aarch64info aarch64desc aarch64codegen aarch64asmparser
        armcodegen armasmparser interpreter mcjit
        x86info x86codegen x86asmparser sparccodegen sparcasmparser)
    add_library(remill INTERFACE)
    foreach(lib bc os arch arch_x86 arch_aarch64 arch_sparc32 arch_sparc64 arch_sleigh version)
        file(GLOB_RECURSE found "${REMILL_BUILD_DIR}/lib/remill_${lib}.lib")
        if(NOT found)
            message(FATAL_ERROR "remill_${lib}.lib not found in ${REMILL_BUILD_DIR}")
        endif()
        target_link_libraries(remill INTERFACE ${found})
    endforeach()
    target_include_directories(remill INTERFACE "${REMILL_SOURCE_DIR}/include" ${LLVM_INCLUDE_DIRS})
    target_compile_definitions(remill INTERFACE ${LLVM_DEFINITIONS} _CRT_SECURE_NO_WARNINGS GOOGLE_PROTOBUF_NO_RTTI)
    target_link_libraries(remill INTERFACE ${remill_llvm_libs} XED::XED glog::glog gflags::gflags
        sleigh::sla sleigh::decomp sleigh::support)
else()
    # GNU/Linux: remill built from source as a subdirectory, its dependency superbuild installed in the prefix.
    # add_subdirectory provides a real `remill` target, so the rest of this file is shared with the MSVC branch.
    if(NOT REMILL_DIR OR NOT EXISTS "${REMILL_DIR}/CMakeLists.txt")
        message(FATAL_ERROR "set REMILL_DIR to a remill source tree whose dependency superbuild is installed in "
                            "${REMILL_DIR}/dependencies/install -- run scripts/build-mog-linux.sh, which does this")
    endif()
    if(NOT EXISTS "${REMILL_DIR}/dependencies/install")
        message(FATAL_ERROR "no dependency superbuild at ${REMILL_DIR}/dependencies/install -- "
                            "build it first (scripts/build-mog-linux.sh --deps)")
    endif()
    list(APPEND CMAKE_PREFIX_PATH "${REMILL_DIR}/dependencies/install")
    set(REMILL_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(REMILL_ENABLE_INSTALL_TARGET OFF CACHE BOOL "" FORCE)
    # use the sleigh already installed in the prefix; left ON, remill fetches a second copy and its targets collide
    set(REMILL_FETCH_SLEIGH OFF CACHE BOOL "" FORCE)
    add_subdirectory("${REMILL_DIR}" remill-build)
endif()

set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
FetchContent_Declare(zydis
    GIT_REPOSITORY https://github.com/zyantific/zydis.git
    GIT_TAG v4.1.0
    GIT_SHALLOW TRUE)
FetchContent_MakeAvailable(zydis)

set(MOG ${CMAKE_CURRENT_SOURCE_DIR}/../third_party/MogVMP/src)
add_executable(vmpfuse-mog
    ${MOG}/main.cpp
    ${MOG}/vmp_lifter.cpp
    ${MOG}/handler_discovery.cpp
    ${MOG}/instruction_decoder.cpp
    ${MOG}/peload.cpp
    ${MOG}/passes/concrete_alloca_prop.cpp
    ${MOG}/passes/readable_register_names.cpp
    ${MOG}/passes/readable_block_names.cpp
    ${MOG}/passes/strip_rdtsc_sideeffects.cpp)
# Zydis 4.1.0 as a subproject defines the target `Zydis` (no Zydis::Zydis alias)
target_link_libraries(vmpfuse-mog PRIVATE remill Zydis)
if(MSVC)
    target_compile_options(vmpfuse-mog PRIVATE /EHsc /bigobj -Wno-everything)
    # LLVM's passes recurse deeply on the long handler chains
    target_link_options(vmpfuse-mog PRIVATE /STACK:268435456)
else()
    target_compile_options(vmpfuse-mog PRIVATE -w)
    # the deep recursion is governed at run time by `ulimit -s unlimited` (no link-time stack reserve on GNU)
endif()

# ---- MogVMP's golden tests (tests/mog/lifter_golden_test.cpp, the Windows port of MogVMP's own) ----
# Two runs of the same expectations: MogVMP directly, and through vmp-fusion's `vmpfuse-vtil32 mog` (the
# executable of VMPFUSE_VTIL32, dist\ by default; that test is left out when it does not exist). Cases whose
# sample is not in tests/data/mogvmp skip themselves (the Project*/Branch0 samples are not vendored).
option(VMPFUSE_MOG_TESTS "build MogVMP's golden tests" ON)
if(VMPFUSE_MOG_TESTS)
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip)
    FetchContent_MakeAvailable(googletest)

    add_executable(mog_golden_test ${CMAKE_CURRENT_SOURCE_DIR}/../tests/mog/lifter_golden_test.cpp)
    target_link_libraries(mog_golden_test PRIVATE GTest::gtest_main)
    if(MSVC)
        target_compile_options(mog_golden_test PRIVATE /EHsc)
        target_compile_definitions(mog_golden_test PRIVATE _CRT_SECURE_NO_WARNINGS)
    endif()
    # the lifter binary the test drives: on Windows dist\vmpfuse-mog.exe (remill's semantics sit next to it, put
    # there by build.ps1); on GNU the just-built target (it finds its semantics through its own build tree)
    if(MSVC)
        set(_mog_lifter_bin "${CMAKE_CURRENT_SOURCE_DIR}/../dist/vmpfuse-mog.exe")
    else()
        set(_mog_lifter_bin "$<TARGET_FILE:vmpfuse-mog>")
    endif()
    target_compile_definitions(mog_golden_test PRIVATE
        "LIFTER_BIN=\"${_mog_lifter_bin}\""
        "TEST_DATA_DIR=\"${CMAKE_CURRENT_SOURCE_DIR}/../tests/data/mogvmp\"")

    set(VMPFUSE_VTIL32 "${CMAKE_CURRENT_SOURCE_DIR}/../dist/vmpfuse-vtil32.exe" CACHE FILEPATH
        "vmpfuse-vtil32.exe for the `mog` command's run of the golden tests")
    enable_testing()
    # LIFTER_BIN is dist\vmpfuse-mog.exe: remill's semantics (semantics\x86*.bc) must sit next to it, and
    # build.ps1 copies them there with it
    add_test(NAME mog_golden_direct COMMAND mog_golden_test)
    set_tests_properties(mog_golden_direct PROPERTIES TIMEOUT 3600)
    if(EXISTS "${VMPFUSE_VTIL32}")
        add_test(NAME mog_golden_vtil COMMAND mog_golden_test)
        set_tests_properties(mog_golden_vtil PROPERTIES TIMEOUT 3600
            ENVIRONMENT "VMPFUSE_MOG_VIA_VTIL=${VMPFUSE_VTIL32}")
    endif()
endif()
