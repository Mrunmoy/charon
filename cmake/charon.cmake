# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Reusable CMake helpers for charon modules and per-module tests/ directories.

include_guard(GLOBAL)

function(charon_apply_warnings target)
    target_compile_options(${target} PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wsign-conversion
        -Wshadow
        -Werror
    )
endfunction()

function(charon_apply_embedded_flags target)
    target_compile_options(${target} PRIVATE
        -fno-exceptions
        -fno-rtti
        -ffunction-sections
        -fdata-sections
    )
    if(CHARON_ENABLE_SANITIZERS AND NOT CMAKE_CROSSCOMPILING)
        target_compile_options(${target} PRIVATE -fsanitize=address,undefined -fno-sanitize=vptr -fno-omit-frame-pointer)
        target_link_options(${target} PRIVATE -fsanitize=address,undefined -fno-sanitize=vptr)
    endif()
    if(CHARON_ENABLE_TSAN AND NOT CMAKE_CROSSCOMPILING)
        target_compile_options(${target} PRIVATE -fsanitize=thread -fno-omit-frame-pointer)
        target_link_options(${target} PRIVATE -fsanitize=thread)
    endif()
endfunction()

function(charon_add_module name)
    cmake_parse_arguments(ARG
        "INTERFACE"
        "ALIAS"
        "SOURCES;PUBLIC_DEPS;PRIVATE_DEPS"
        ${ARGN}
    )

    if(NOT ARG_ALIAS)
        message(FATAL_ERROR "charon_add_module(${name}): ALIAS is required")
    endif()

    set(_inc_dir "${CMAKE_CURRENT_SOURCE_DIR}/include")
    set(_has_inc FALSE)
    if(EXISTS "${_inc_dir}")
        set(_has_inc TRUE)
    endif()

    if(ARG_INTERFACE)
        add_library(${name} INTERFACE)
        if(_has_inc)
            target_include_directories(${name} INTERFACE
                $<BUILD_INTERFACE:${_inc_dir}>
                $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
            )
        endif()
        target_compile_features(${name} INTERFACE cxx_std_20)
        if(ARG_PUBLIC_DEPS)
            target_link_libraries(${name} INTERFACE ${ARG_PUBLIC_DEPS})
        endif()
    else()
        add_library(${name} STATIC ${ARG_SOURCES})
        if(_has_inc)
            target_include_directories(${name} PUBLIC
                $<BUILD_INTERFACE:${_inc_dir}>
                $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
            )
        endif()
        target_compile_features(${name} PUBLIC cxx_std_20)
        charon_apply_warnings(${name})
        charon_apply_embedded_flags(${name})
        if(ARG_PUBLIC_DEPS)
            target_link_libraries(${name} PUBLIC ${ARG_PUBLIC_DEPS})
        endif()
        if(ARG_PRIVATE_DEPS)
            target_link_libraries(${name} PRIVATE ${ARG_PRIVATE_DEPS})
        endif()
        set_property(GLOBAL APPEND PROPERTY CHARON_LIBRARY_TARGETS ${name})
    endif()

    string(REGEX REPLACE "^charon::" "" _export_name "${ARG_ALIAS}")
    set_target_properties(${name} PROPERTIES EXPORT_NAME "${_export_name}")
    set_property(GLOBAL APPEND PROPERTY CHARON_EXPORT_TARGETS ${name})

    if(CHARON_INSTALL AND _has_inc)
        install(DIRECTORY "${_inc_dir}/"
            DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
            FILES_MATCHING
                PATTERN "*.hpp"
                PATTERN "*.h"
        )
    endif()

    add_library(${ARG_ALIAS} ALIAS ${name})
endfunction()

function(charon_tests_enabled module_name out_var)
    if(CMAKE_CROSSCOMPILING)
        set(${out_var} OFF PARENT_SCOPE)
        return()
    endif()

    string(TOUPPER "${module_name}" _mod_upper)
    set(_override_var "CHARON_BUILD_TESTS_${_mod_upper}")
    if(DEFINED ${_override_var})
        set(${out_var} ${${_override_var}} PARENT_SCOPE)
    else()
        set(${out_var} ${CHARON_BUILD_TESTS} PARENT_SCOPE)
    endif()
endfunction()

function(charon_add_tests module_name)
    charon_tests_enabled("${module_name}" _enabled)
    if(NOT _enabled)
        return()
    endif()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt")
        add_subdirectory(tests)
    endif()
endfunction()

function(charon_add_test_executable name)
    cmake_parse_arguments(ARG
        ""
        ""
        "SOURCES;DEPS"
        ${ARGN}
    )

    add_executable(${name} ${ARG_SOURCES})
    target_compile_features(${name} PRIVATE cxx_std_20)
    charon_apply_warnings(${name})
    if(CHARON_ENABLE_SANITIZERS AND NOT CMAKE_CROSSCOMPILING)
        target_compile_options(${name} PRIVATE -fsanitize=address,undefined -fno-sanitize=vptr -fno-omit-frame-pointer)
        target_link_options(${name} PRIVATE -fsanitize=address,undefined -fno-sanitize=vptr)
    endif()
    if(CHARON_ENABLE_TSAN AND NOT CMAKE_CROSSCOMPILING)
        target_compile_options(${name} PRIVATE -fsanitize=thread -fno-omit-frame-pointer)
        target_link_options(${name} PRIVATE -fsanitize=thread)
    endif()
    target_link_libraries(${name} PRIVATE ${ARG_DEPS} GTest::gtest_main GTest::gmock)
    gtest_discover_tests(${name} DISCOVERY_TIMEOUT 30)
endfunction()
