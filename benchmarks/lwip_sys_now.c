/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
 */

#include "lwip/sys.h"

static u32_t g_bench_lwip_now_ms = 0U;

void charon_bench_lwip_set_now_ms(u32_t now_ms)
{
    g_bench_lwip_now_ms = now_ms;
}

u32_t sys_now(void)
{
    return g_bench_lwip_now_ms;
}
