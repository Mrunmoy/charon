// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "tx_api.h"

#include "board_stm32f746.hpp"
#include "charon_rtos_qual_app.hpp"

#include <cstdint>

namespace
{

constexpr uint32_t k_net_stack_bytes = 8192U;
constexpr uint32_t k_hb_stack_bytes = 1024U;

TX_THREAD g_net_thread;
__attribute__((section(".dtcm_bss"), aligned(8))) uint8_t g_net_stack[k_net_stack_bytes];

TX_THREAD g_hb_thread;
__attribute__((section(".dtcm_bss"), aligned(8))) uint8_t g_hb_stack[k_hb_stack_bytes];

uint64_t threadx_now_ms(void* /*ctx*/)
{
    static uint32_t s_last = 0U;
    static uint64_t s_high = 0U;
    const uint32_t cur = static_cast<uint32_t>(tx_time_get());
    if (cur < s_last)
    {
        s_high += (1ULL << 32U);
    }
    s_last = cur;
    return s_high + static_cast<uint64_t>(cur);
}

uint32_t threadx_net_stack_hwm_bytes()
{
    // Scan ThreadX's 0xEF stack fill pattern (TX_ENABLE_STACK_CHECKING) for exact peak usage.
    const uint8_t* p = static_cast<const uint8_t*>(g_net_thread.tx_thread_stack_start);
    const uint8_t* const end = static_cast<const uint8_t*>(g_net_thread.tx_thread_stack_end);
    // Skip first 4 bytes (ThreadX stack guard word).
    p += 4U;
    while (p < end && *p == 0xEFU)
    {
        ++p;
    }
    const uintptr_t used = reinterpret_cast<uintptr_t>(end) - reinterpret_cast<uintptr_t>(p);
    return static_cast<uint32_t>(used);
}

void threadx_sleep_1ms()
{
    tx_thread_sleep(1U);
}

void net_thread_entry(ULONG /*arg*/)
{
    const charon_rtos_qual::rtos_hooks hooks{
        "threadx",
        threadx_now_ms,
        nullptr,
        threadx_net_stack_hwm_bytes,
        k_net_stack_bytes,
        stm32f746::heap_alloc_count,
        threadx_sleep_1ms,
    };
    charon_rtos_qual::run_net_task(hooks);
}

void hb_thread_entry(ULONG /*arg*/)
{
    bool state = false;
    while (true)
    {
        state = !state;
        stm32f746::led_set(1U, state);
        tx_thread_sleep(500U);
    }
}

} // namespace

extern "C" void tx_application_define(void* /*first_unused_memory*/)
{
    (void)tx_thread_create(&g_net_thread, const_cast<CHAR*>("charon_net"), net_thread_entry, 0U,
                           g_net_stack, k_net_stack_bytes, 4U, 4U, TX_NO_TIME_SLICE,
                           TX_AUTO_START);

    (void)tx_thread_create(&g_hb_thread, const_cast<CHAR*>("heartbeat"), hb_thread_entry, 0U,
                           g_hb_stack, k_hb_stack_bytes, 10U, 10U, TX_NO_TIME_SLICE,
                           TX_AUTO_START);
}

int main()
{
    stm32f746::board_init();
    tx_kernel_enter();
    while (true)
    {
    }
}
