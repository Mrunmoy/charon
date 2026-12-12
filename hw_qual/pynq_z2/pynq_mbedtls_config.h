// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file pynq_mbedtls_config.h
/// @brief Bare-metal Cortex-A9 Mbed TLS 3.6 user configuration overlay.
///
/// Routes all Mbed TLS allocations through the static buffer allocator
/// (mbedtls_memory_buffer_alloc_init) so libc heap (_sbrk) is never invoked,
/// and provides hardware entropy via mbedtls_hardware_poll.

#ifndef PYNQ_MBEDTLS_CONFIG_H
#define PYNQ_MBEDTLS_CONFIG_H

// Disable OS/POSIX-only modules unavailable on bare-metal Zynq-7000.
#undef MBEDTLS_NET_C
#undef MBEDTLS_FS_IO
#undef MBEDTLS_TIMING_C
#undef MBEDTLS_HAVE_TIME
#undef MBEDTLS_HAVE_TIME_DATE

// Use custom bare-metal hardware entropy poll instead of /dev/urandom.
#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_ENTROPY_HARDWARE_ALT

// Route all mbedtls_calloc/mbedtls_free through static buffer pool (0 heap allocs).
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_MEMORY_BUFFER_ALLOC_C

// Disable PSA storage/ITS (no filesystem on bare-metal).
#undef MBEDTLS_PSA_ITS_FILE_C
#undef MBEDTLS_PSA_CRYPTO_STORAGE_C

#endif // PYNQ_MBEDTLS_CONFIG_H
