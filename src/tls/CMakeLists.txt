# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

add_library(charon_tls INTERFACE)
add_library(charon::tls ALIAS charon_tls)
target_include_directories(charon_tls
    INTERFACE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_link_libraries(charon_tls
    INTERFACE
        charon::core
        charon::netif
        charon::tcp
)

# ── Optional Mbed TLS 3.6 LTS backend ────────────────────────────────────────
if(CHARON_ENABLE_MBEDTLS)
    enable_language(C)
    include(FetchContent)

    set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
    set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
    set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)

    set(CHARON_MBEDTLS_SOURCE_DIR "" CACHE PATH "Optional local path to Mbed TLS 3.6 source tree")
    if(CHARON_MBEDTLS_SOURCE_DIR)
        add_subdirectory("${CHARON_MBEDTLS_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/mbedtls" EXCLUDE_FROM_ALL)
    else()
        FetchContent_Declare(
            mbedtls
            GIT_REPOSITORY https://github.com/Mbed-TLS/mbedtls.git
            GIT_TAG v3.6.2
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(mbedtls)
    endif()

    add_library(charon_tls_mbedtls STATIC
        backends/mbedtls/mbedtls_session.cpp
    )
    add_library(charon::tls_mbedtls ALIAS charon_tls_mbedtls)
    target_compile_features(charon_tls_mbedtls PUBLIC cxx_std_20)
    charon_apply_warnings(charon_tls_mbedtls)
    target_include_directories(charon_tls_mbedtls
        PUBLIC
            "${CMAKE_CURRENT_SOURCE_DIR}/backends/mbedtls/include"
    )
    target_link_libraries(charon_tls_mbedtls
        PUBLIC
            charon::tls
            mbedtls
    )
endif()

# ── Optional wolfSSL backend ─────────────────────────────────────────────────
if(CHARON_ENABLE_WOLFSSL)
    enable_language(C)
    include(FetchContent)

    set(WOLFSSL_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(WOLFSSL_CRYPT_TESTS OFF CACHE BOOL "" FORCE)
    set(WOLFSSL_TLS13 "yes" CACHE STRING "" FORCE)
    set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

    set(CHARON_WOLFSSL_SOURCE_DIR "" CACHE PATH "Optional local path to wolfSSL source tree")
    if(CHARON_WOLFSSL_SOURCE_DIR)
        add_subdirectory("${CHARON_WOLFSSL_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/wolfssl" EXCLUDE_FROM_ALL)
    else()
        FetchContent_Declare(
            wolfssl
            GIT_REPOSITORY https://github.com/wolfSSL/wolfssl.git
            GIT_TAG v5.7.6-stable
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(wolfssl)
    endif()

    add_library(charon_tls_wolfssl STATIC
        backends/wolfssl/wolfssl_session.cpp
    )
    add_library(charon::tls_wolfssl ALIAS charon_tls_wolfssl)
    target_compile_features(charon_tls_wolfssl PUBLIC cxx_std_20)
    charon_apply_warnings(charon_tls_wolfssl)
    target_include_directories(charon_tls_wolfssl
        PUBLIC
            "${CMAKE_CURRENT_SOURCE_DIR}/backends/wolfssl/include"
    )
    target_link_libraries(charon_tls_wolfssl
        PUBLIC
            charon::tls
            wolfssl
    )
endif()

charon_add_tests(tls)
