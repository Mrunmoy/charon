# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

cmake_minimum_required(VERSION 3.20)

project(charon
    VERSION 0.2.1
    DESCRIPTION "Native modern C++20 embedded networking stack"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(CHARON_BUILD_TESTS "Build host GoogleTest unit and integration tests" ON)
option(CHARON_BUILD_EXAMPLES "Build example applications" ON)
option(CHARON_BUILD_BENCHMARKS "Build Google Benchmark charon vs lwIP 2.2.0 suite" OFF)
option(CHARON_ENABLE_SANITIZERS "Enable ASan and UBSan on host builds" OFF)
option(CHARON_ENABLE_TSAN "Enable ThreadSanitizer (TSan) on host builds" OFF)
option(CHARON_ENABLE_LINUX_ADAPTER "Build Linux TAP platform adapter" ON)
option(CHARON_ENABLE_LIBFUZZER "Build standalone libFuzzer parser target (requires Clang)" OFF)
option(CHARON_ENABLE_MBEDTLS "Build Mbed TLS 3.6 LTS backend adapter (charon::tls_mbedtls)" OFF)
option(CHARON_ENABLE_WOLFSSL "DEPRECATED (removal in v0.3.0): Build unpatched wolfSSL v5.7.6 backend adapter" OFF)
option(CHARON_ALLOW_VULNERABLE_WOLFSSL "Explicitly acknowledge known unpatched vulnerabilities and deprecation of in-tree wolfSSL v5.7.6" OFF)
option(CHARON_BUILD_NETLAB "Build NetLab standalone virtual device and Linux interop harness" ON)
option(CHARON_INSTALL "Generate CMake install and export rules for charon" ON)

if(CHARON_ENABLE_SANITIZERS AND CHARON_ENABLE_TSAN)
    message(FATAL_ERROR "CHARON_ENABLE_SANITIZERS (ASan/UBSan) and CHARON_ENABLE_TSAN cannot be enabled together")
endif()

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(CHARON_ROOT_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

include(charon)

if(CHARON_BUILD_TESTS AND NOT CMAKE_CROSSCOMPILING)
    enable_testing()
    include(GoogleTest)

    find_package(GTest QUIET)
    if(NOT GTest_FOUND)
        include(FetchContent)
        FetchContent_Declare(
            googletest
            GIT_REPOSITORY https://github.com/google/googletest.git
            GIT_TAG v1.14.0
            GIT_SHALLOW TRUE
        )
        set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
        set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
        FetchContent_MakeAvailable(googletest)
    endif()
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/CMakeLists.txt")
    add_subdirectory(src)
endif()

if(CHARON_BUILD_EXAMPLES AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/examples/CMakeLists.txt")
    add_subdirectory(examples)
endif()

if(CHARON_BUILD_BENCHMARKS AND NOT CMAKE_CROSSCOMPILING
   AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/CMakeLists.txt")
    add_subdirectory(benchmarks)
endif()

if(CHARON_BUILD_NETLAB AND CHARON_ENABLE_LINUX_ADAPTER AND CMAKE_SYSTEM_NAME STREQUAL "Linux"
   AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/netlab/CMakeLists.txt")
    add_subdirectory(netlab)
endif()

charon_tests_enabled(conformance _conformance_tests_on)
if(_conformance_tests_on AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/conformance/CMakeLists.txt")
    add_subdirectory(tests/conformance)
endif()

charon_tests_enabled(fuzz _fuzz_tests_on)
if((_fuzz_tests_on OR (CHARON_ENABLE_LIBFUZZER AND NOT CMAKE_CROSSCOMPILING))
   AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/CMakeLists.txt")
    add_subdirectory(fuzz)
endif()

# Static allocation verification and footprint targets for all compiled charon libraries.
get_property(_charon_libs GLOBAL PROPERTY CHARON_LIBRARY_TARGETS)
if(_charon_libs)
    set(_lib_files "")
    foreach(_lib IN LISTS _charon_libs)
        list(APPEND _lib_files "$<TARGET_FILE:${_lib}>")
    endforeach()

    set(_nm_args "")
    if(CMAKE_NM)
        list(APPEND _nm_args --nm "${CMAKE_NM}")
    endif()

    set(_size_args "")
    if(CMAKE_SIZE)
        list(APPEND _size_args --size "${CMAKE_SIZE}")
    endif()
    if(CMAKE_SYSTEM_PROCESSOR)
        list(APPEND _size_args --arch "${CMAKE_SYSTEM_PROCESSOR}")
    endif()

    if(CMAKE_CROSSCOMPILING)
        add_custom_target(charon_verify_no_alloc ALL
            COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tools/check_no_alloc.py" ${_nm_args} ${_lib_files}
            DEPENDS ${_charon_libs}
            COMMENT "Verifying zero dynamic allocation symbols in charon static libraries"
        )
    else()
        add_custom_target(charon_verify_no_alloc
            COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tools/check_no_alloc.py" ${_nm_args} ${_lib_files}
            DEPENDS ${_charon_libs}
            COMMENT "Verifying zero dynamic allocation symbols in charon static libraries"
        )
    endif()

    add_custom_target(charon_report_footprint
        COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tools/report_footprint.py" ${_size_args} ${_lib_files}
        DEPENDS ${_charon_libs}
        COMMENT "Reporting static code and RAM footprint for charon libraries"
    )

    if(CHARON_BUILD_TESTS AND NOT CMAKE_CROSSCOMPILING)
        add_test(
            NAME charon_no_dynamic_allocation
            COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tools/check_no_alloc.py" ${_nm_args} ${_lib_files}
        )
        add_test(
            NAME charon_check_no_alloc_self_test
            COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tools/test_check_no_alloc.py"
        )
    endif()
endif()

if(CHARON_INSTALL)
    get_property(_charon_export_targets GLOBAL PROPERTY CHARON_EXPORT_TARGETS)
    if(_charon_export_targets)
        install(TARGETS ${_charon_export_targets}
            EXPORT charonTargets
            ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
            LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
            RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
            INCLUDES DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
        )

        install(EXPORT charonTargets
            FILE charonTargets.cmake
            NAMESPACE charon::
            DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/charon"
        )

        configure_package_config_file(
            "${CMAKE_CURRENT_SOURCE_DIR}/cmake/charonConfig.cmake.in"
            "${CMAKE_CURRENT_BINARY_DIR}/charonConfig.cmake"
            INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/charon"
        )

        write_basic_package_version_file(
            "${CMAKE_CURRENT_BINARY_DIR}/charonConfigVersion.cmake"
            VERSION "${PROJECT_VERSION}"
            COMPATIBILITY SameMajorVersion
        )

        install(FILES
            "${CMAKE_CURRENT_BINARY_DIR}/charonConfig.cmake"
            "${CMAKE_CURRENT_BINARY_DIR}/charonConfigVersion.cmake"
            DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/charon"
        )
    endif()
endif()
