# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

# Transport-agnostic TLS boundary (no dependency on TCP or netif).
add_library(charon_tls INTERFACE)
add_library(charon::tls ALIAS charon_tls)
target_include_directories(charon_tls
    INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_compile_features(charon_tls INTERFACE cxx_std_20)
target_link_libraries(charon_tls
    INTERFACE
        charon::core
)
set_target_properties(charon_tls PROPERTIES EXPORT_NAME tls)
set_property(GLOBAL APPEND PROPERTY CHARON_EXPORT_TARGETS charon_tls)
if(CHARON_INSTALL)
    install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include/"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
        FILES_MATCHING
            PATTERN "*.hpp"
            PATTERN "*.h"
    )
endif()

# Optional TCP ciphertext_transport adapter layered over charon::tcp.
add_library(charon_tls_tcp INTERFACE)
add_library(charon::tls_tcp ALIAS charon_tls_tcp)
target_compile_features(charon_tls_tcp INTERFACE cxx_std_20)
target_link_libraries(charon_tls_tcp
    INTERFACE
        charon::tls
        charon::netif
        charon::tcp
)
set_target_properties(charon_tls_tcp PROPERTIES EXPORT_NAME tls_tcp)
set_property(GLOBAL APPEND PROPERTY CHARON_EXPORT_TARGETS charon_tls_tcp)

# Shared header-only test & benchmark harness (certs + 2-peer TCP/TLS bridge).
add_library(charon_tls_test_support INTERFACE)
add_library(charon::tls_test_support ALIAS charon_tls_test_support)
target_include_directories(charon_tls_test_support
    INTERFACE
        "${CMAKE_CURRENT_SOURCE_DIR}/tests"
)
target_link_libraries(charon_tls_test_support
    INTERFACE
        charon::arp
        charon::core
        charon::eth
        charon::ipv4
        charon::netif
        charon::pal
        charon::tcp
        charon::tls_tcp
)

# ── Optional Mbed TLS 3.6 LTS backend ────────────────────────────────────────
if(CHARON_ENABLE_MBEDTLS)
    enable_language(C)
    include(FetchContent)

    set(_charon_saved_cmp0077 "${CMAKE_POLICY_DEFAULT_CMP0077}")
    set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
    set(ENABLE_TESTING OFF)
    set(ENABLE_PROGRAMS OFF)
    set(USE_STATIC_MBEDTLS_LIBRARY ON)
    set(USE_SHARED_MBEDTLS_LIBRARY OFF)
    set(MBEDTLS_FATAL_WARNINGS OFF)

    set(CHARON_MBEDTLS_SOURCE_DIR "" CACHE PATH "Optional local path to Mbed TLS 3.6 source tree")
    if(CHARON_MBEDTLS_SOURCE_DIR)
        add_subdirectory("${CHARON_MBEDTLS_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/mbedtls" EXCLUDE_FROM_ALL)
    else()
        FetchContent_Declare(
            mbedtls
            GIT_REPOSITORY https://github.com/Mbed-TLS/mbedtls.git
            GIT_TAG v3.6.3
            GIT_SHALLOW TRUE
        )
        FetchContent_MakeAvailable(mbedtls)
    endif()
    set(CMAKE_POLICY_DEFAULT_CMP0077 "${_charon_saved_cmp0077}")

    add_library(charon_tls_mbedtls STATIC
        backends/mbedtls/mbedtls_session.cpp
    )
    add_library(charon::tls_mbedtls ALIAS charon_tls_mbedtls)
    target_compile_features(charon_tls_mbedtls PUBLIC cxx_std_20)
    charon_apply_warnings(charon_tls_mbedtls)
    charon_apply_embedded_flags(charon_tls_mbedtls)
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

    set(_charon_saved_cmp0077 "${CMAKE_POLICY_DEFAULT_CMP0077}")
    set(_charon_saved_shared "${BUILD_SHARED_LIBS}")
    set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
    set(WOLFSSL_EXAMPLES OFF)
    set(WOLFSSL_CRYPT_TESTS OFF)
    set(WOLFSSL_TLS13 "yes")
    set(BUILD_SHARED_LIBS OFF)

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
    # Third-party wolfSSL 5.7.6 enables -Werror internally, which trips false-positive
    # -Werror=stringop-overflow in src/tls.c (Hmac_UpdateFinal_CT) on GCC 13+.
    if(TARGET wolfssl AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(wolfssl PRIVATE -Wno-error)
    endif()
    set(BUILD_SHARED_LIBS "${_charon_saved_shared}")
    set(CMAKE_POLICY_DEFAULT_CMP0077 "${_charon_saved_cmp0077}")

    add_library(charon_tls_wolfssl STATIC
        backends/wolfssl/wolfssl_session.cpp
    )
    add_library(charon::tls_wolfssl ALIAS charon_tls_wolfssl)
    target_compile_features(charon_tls_wolfssl PUBLIC cxx_std_20)
    charon_apply_warnings(charon_tls_wolfssl)
    charon_apply_embedded_flags(charon_tls_wolfssl)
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
