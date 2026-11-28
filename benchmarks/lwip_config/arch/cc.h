/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
 */

#ifndef CHARON_BENCH_LWIP_ARCH_CC_H
#define CHARON_BENCH_LWIP_ARCH_CC_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define LWIP_PLATFORM_DIAG(x)   do { printf x; } while (0)
#define LWIP_PLATFORM_ASSERT(x) do { fprintf(stderr, "lwIP assert: %s\n", x); abort(); } while (0)

#define LWIP_RAND() ((u32_t)0x12345678U)

#endif /* CHARON_BENCH_LWIP_ARCH_CC_H */
