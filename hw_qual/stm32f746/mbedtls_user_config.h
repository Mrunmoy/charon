/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com> */
/* Bare-metal STM32F746ZG user configuration for Mbed TLS 3.6 LTS. */

#ifndef CHARON_STM32F746_MBEDTLS_USER_CONFIG_H
#define CHARON_STM32F746_MBEDTLS_USER_CONFIG_H

/* Static buffer allocator: zero OS heap allocations. */
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_MEMORY_BUFFER_ALLOC_C

/* Hardware TRNG entropy via STM32F746 RNG peripheral (mbedtls_hardware_poll). */
#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_ENTROPY_HARDWARE_ALT

/* Disable OS/filesystem/network/time dependencies on bare-metal Cortex-M7. */
#undef MBEDTLS_FS_IO
#undef MBEDTLS_NET_C
#undef MBEDTLS_TIMING_C
#undef MBEDTLS_HAVE_TIME
#undef MBEDTLS_HAVE_TIME_DATE
#undef MBEDTLS_PSA_ITS_FILE_C
#undef MBEDTLS_PSA_CRYPTO_STORAGE_C
#undef MBEDTLS_PLATFORM_NV_SEED_ALT

/* Conserve static RAM while supporting full TLS 1.2/1.3 ECDSA P-256 handshakes. */
#define MBEDTLS_SSL_IN_CONTENT_LEN  8192
#define MBEDTLS_SSL_OUT_CONTENT_LEN 4096

#endif /* CHARON_STM32F746_MBEDTLS_USER_CONFIG_H */
