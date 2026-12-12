// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "FreeRTOS.h"
#include "task.h"

#include "board_stm32f746.hpp"
#include "charon_rtos_qual_app.hpp"

#include <cstdint>

extern "C" {
extern volatile uint64_t g_systick_ms;
}

namespace
{

constexpr uint32_t k_net_stack_words = 2048U; // 8192 bytes static task stack in DTCM
constexpr uint32_t k_hb_stack_words = 256U;   // 1024 bytes static heartbeat task stack

__attribute__((section(".dtcm_bss"), aligned(8))) StackType_t g_net_stack[k_net_stack_words];
StaticTask_t g_net_tcb;

__attribute__((section(".dtcm_bss"), aligned(8))) StackType_t g_hb_stack[k_hb_stack_words];
StaticTask_t g_hb_tcb;

StaticTask_t g_idle_tcb;
StackType_t g_idle_stack[configMINIMAL_STACK_SIZE];

uint64_t freertos_now_ms(void* /*ctx*/)
{
    static uint32_t s_last = 0U;
    static uint64_t s_high = 0U;
    const uint32_t cur = static_cast<uint32_t>(xTaskGetTickCount());
    if (cur < s_last)
    {
        s_high += (1ULL << 32U);
    }
    s_last = cur;
    return s_high + static_cast<uint64_t>(cur);
}

uint32_t freertos_net_stack_hwm_bytes()
{
    const UBaseType_t min_free_words = uxTaskGetStackHighWaterMark(nullptr);
    const uint32_t free_bytes = static_cast<uint32_t>(min_free_words) * sizeof(StackType_t);
    const uint32_t total_bytes = k_net_stack_words * sizeof(StackType_t);
    return (free_bytes < total_bytes) ? (total_bytes - free_bytes) : 0U;
}

void freertos_sleep_1ms()
{
    vTaskDelay(1);
}

void net_task_entry(void* /*arg*/)
{
    const charon_rtos_qual::rtos_hooks hooks{
        "freertos",
        freertos_now_ms,
        nullptr,
        freertos_net_stack_hwm_bytes,
        k_net_stack_words * static_cast<uint32_t>(sizeof(StackType_t)),
        stm32f746::heap_alloc_count,
        freertos_sleep_1ms,
    };
    charon_rtos_qual::run_net_task(hooks);
}

void heartbeat_task_entry(void* /*arg*/)
{
    bool state = false;
    while (true)
    {
        state = !state;
        stm32f746::led_set(1U, state);
        vTaskDelay(pdMS_TO_TICKS(500));
    }
}

} // namespace

extern "C" {

void vApplicationGetIdleTaskMemory(StaticTask_t** ppxIdleTaskTCBBuffer,
                                   StackType_t** ppxIdleTaskStackBuffer,
                                   uint32_t* pulIdleTaskStackSize)
{
    *ppxIdleTaskTCBBuffer = &g_idle_tcb;
    *ppxIdleTaskStackBuffer = g_idle_stack;
    *pulIdleTaskStackSize = configMINIMAL_STACK_SIZE;
}

void vApplicationTickHook(void)
{
    g_systick_ms = g_systick_ms + 1U;
}

void vApplicationStackOverflowHook(TaskHandle_t /*xTask*/, char* pcTaskName)
{
    stm32f746::led_set(2U, true);
    stm32f746::uart_printf("\n[FREERTOS] STACK OVERFLOW in task '%s'\n",
                           pcTaskName != nullptr ? pcTaskName : "?");
    while (true)
    {
        asm volatile("nop");
    }
}

} // extern "C"

int main()
{
    stm32f746::board_init();

    (void)xTaskCreateStatic(net_task_entry, "charon_net", k_net_stack_words, nullptr, 3,
                            g_net_stack, &g_net_tcb);
    (void)xTaskCreateStatic(heartbeat_task_entry, "heartbeat", k_hb_stack_words, nullptr, 1,
                            g_hb_stack, &g_hb_tcb);

    vTaskStartScheduler();
    while (true)
    {
    }
}
