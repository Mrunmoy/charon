# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_tls
    SOURCES
        test_tls.cpp
    DEPS
        charon::core
        charon::tls
)

if(CHARON_ENABLE_MBEDTLS)
    charon_add_test_executable(test_tls_mbedtls
        SOURCES
            test_tls_mbedtls.cpp
        DEPS
            charon::arp
            charon::core
            charon::eth
            charon::ipv4
            charon::netif
            charon::pal
            charon::tcp
            charon::tls_mbedtls
    )
endif()

if(CHARON_ENABLE_WOLFSSL)
    charon_add_test_executable(test_tls_wolfssl
        SOURCES
            test_tls_wolfssl.cpp
        DEPS
            charon::arp
            charon::core
            charon::eth
            charon::ipv4
            charon::netif
            charon::pal
            charon::tcp
            charon::tls_wolfssl
    )
endif()

if(CHARON_ENABLE_MBEDTLS AND CHARON_ENABLE_WOLFSSL)
    charon_add_test_executable(test_tls_interop
        SOURCES
            test_tls_interop.cpp
        DEPS
            charon::arp
            charon::core
            charon::eth
            charon::ipv4
            charon::netif
            charon::pal
            charon::tcp
            charon::tls_mbedtls
            charon::tls_wolfssl
    )
endif()
