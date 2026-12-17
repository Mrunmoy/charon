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

    # Pinned Mbed TLS 3.6 LTS security-patched release provenance:
    #   Release:        v3.6.8 / mbedtls-3.6.8 (published 2026-11-16)
    #   Source commit:  82e69999f91126589a28b70dd75b69fbcabe2711
    #   License:        Apache-2.0 OR GPL-2.0-or-later
    set(CHARON_MBEDTLS_VERSION "3.6.8")
    set(CHARON_MBEDTLS_MIN_VERSION "3.6.8")
    set(CHARON_MBEDTLS_MAX_VERSION_EXCLUSIVE "4.0.0")
    set(CHARON_MBEDTLS_GIT_TAG "v3.6.8")
    set(CHARON_MBEDTLS_GIT_COMMIT "82e69999f91126589a28b70dd75b69fbcabe2711")
    set(CHARON_MBEDTLS_TARBALL_URL
        "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2")
    set(CHARON_MBEDTLS_TARBALL_SHA256
        "bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b")

    function(_charon_verify_mbedtls_version source_dir)
        set(_ver_header "${source_dir}/include/mbedtls/build_info.h")
        if(NOT EXISTS "${_ver_header}")
            message(FATAL_ERROR
                "Charon: Mbed TLS source tree '${source_dir}' is missing 'include/mbedtls/build_info.h'. "
                "Supported range: ${CHARON_MBEDTLS_MIN_VERSION} <= version < ${CHARON_MBEDTLS_MAX_VERSION_EXCLUSIVE} (3.6 LTS).")
        endif()
        file(STRINGS "${_ver_header}" _ver_line REGEX "^#define MBEDTLS_VERSION_STRING[ \t]+\"")
        if(NOT _ver_line)
            message(FATAL_ERROR
                "Charon: unable to parse MBEDTLS_VERSION_STRING from '${_ver_header}'.")
        endif()
        string(REGEX REPLACE "^#define MBEDTLS_VERSION_STRING[ \t]+\"([^\"]+)\".*" "\\1" _detected_ver "${_ver_line}")
        message(STATUS "Charon: detected Mbed TLS version ${_detected_ver} (supported: >= ${CHARON_MBEDTLS_MIN_VERSION}, < ${CHARON_MBEDTLS_MAX_VERSION_EXCLUSIVE})")
        if(_detected_ver VERSION_LESS "${CHARON_MBEDTLS_MIN_VERSION}")
            message(FATAL_ERROR
                "Charon: Mbed TLS version ${_detected_ver} in '${source_dir}' is below minimum supported security version "
                "${CHARON_MBEDTLS_MIN_VERSION} (earlier 3.6.x releases have known high-severity vulnerabilities such as "
                "CVE-2026-115490 and CVE-2026-49300). Supply Mbed TLS ${CHARON_MBEDTLS_MIN_VERSION} or a newer 3.6 LTS release.")
        endif()
        if(_detected_ver VERSION_GREATER_EQUAL "${CHARON_MBEDTLS_MAX_VERSION_EXCLUSIVE}")
            message(FATAL_ERROR
                "Charon: Mbed TLS version ${_detected_ver} in '${source_dir}' is not supported by Charon v0.2.x "
                "(supported range: ${CHARON_MBEDTLS_MIN_VERSION} <= version < ${CHARON_MBEDTLS_MAX_VERSION_EXCLUSIVE}; "
                "Mbed TLS 4.x / TF-PSA-Crypto migration is planned for v0.3.0).")
        endif()
    endfunction()

    set(CHARON_MBEDTLS_SOURCE_DIR "" CACHE PATH "Optional local path to Mbed TLS 3.6.8+ source tree")
    if(CHARON_MBEDTLS_SOURCE_DIR)
        _charon_verify_mbedtls_version("${CHARON_MBEDTLS_SOURCE_DIR}")
        add_subdirectory("${CHARON_MBEDTLS_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/mbedtls" EXCLUDE_FROM_ALL)
    else()
        set(_charon_mbedtls_fetch_extra "")
        if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.24")
            list(APPEND _charon_mbedtls_fetch_extra DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
        endif()
        FetchContent_Declare(
            mbedtls
            URL "${CHARON_MBEDTLS_TARBALL_URL}"
            URL_HASH "SHA256=${CHARON_MBEDTLS_TARBALL_SHA256}"
            ${_charon_mbedtls_fetch_extra}
        )
        FetchContent_MakeAvailable(mbedtls)
        _charon_verify_mbedtls_version("${mbedtls_SOURCE_DIR}")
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

# ── Optional wolfSSL backend (DEPRECATED — scheduled for removal in v0.3.0) ──
if(CHARON_ENABLE_WOLFSSL)
    if(NOT CHARON_ALLOW_VULNERABLE_WOLFSSL)
        message(FATAL_ERROR
            "Charon: CHARON_ENABLE_WOLFSSL is deprecated (scheduled for removal in v0.3.0) and "
            "pins wolfSSL v5.7.6-stable, which has known unpatched vulnerabilities reachable in "
            "Charon's default configuration (including CVE-2026-5194, CVE-2026-5263, X.509 "
            "NameConstraints bypasses, CVE-2025-11936, and CVE-2026-5187). Deprecation does NOT "
            "remediate these vulnerabilities. Migrate to CHARON_ENABLE_MBEDTLS=ON (Mbed TLS 3.6.8+ LTS) "
            "or implement an external charon::tls::tls_session adapter. To acknowledge this risk "
            "temporarily during migration, pass -DCHARON_ALLOW_VULNERABLE_WOLFSSL=ON.")
    endif()
    message(DEPRECATION
        "Charon: CHARON_ENABLE_WOLFSSL is deprecated and scheduled for removal in v0.3.0. "
        "The in-tree wolfSSL v5.7.6-stable backend is unpatched and must NOT be deployed on "
        "untrusted networks (see docs/SECURITY_ADVISORIES.md). Migrate to charon::tls_mbedtls "
        "or an external charon::tls::tls_session adapter.")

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
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(charon_tls_wolfssl PRIVATE -Wno-deprecated-declarations)
    endif()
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
