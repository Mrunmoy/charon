// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "board_stm32f746.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <sys/stat.h>

extern "C" {

extern uint32_t _sidata;
extern uint32_t _sdata;
extern uint32_t _edata;
extern uint32_t _sbss;
extern uint32_t _ebss;
extern uint32_t _sdtcm_bss;
extern uint32_t _edtcm_bss;
extern uint32_t _sdma_buf;
extern uint32_t _edma_buf;
extern uint32_t _sdma_nc;
extern uint32_t _edma_nc;
extern uint32_t _stack_start;
extern uint32_t _estack;

void __libc_init_array(void);
int main(void);

volatile uint64_t g_systick_ms = 0U;
volatile uint32_t g_heap_alloc_count = 0U;

void Default_Handler(void)
{
    while (true)
    {
        asm volatile("bkpt #0");
    }
}

void HardFault_Handler(void)
{
    const uint32_t cfsr = *reinterpret_cast<volatile uint32_t*>(0xE000ED28U);
    const uint32_t hfsr = *reinterpret_cast<volatile uint32_t*>(0xE000ED2CU);
    const uint32_t mmfar = *reinterpret_cast<volatile uint32_t*>(0xE000ED34U);
    const uint32_t bfar = *reinterpret_cast<volatile uint32_t*>(0xE000ED38U);
    stm32f746::led_set(2U, true); // Red LED on
    stm32f746::uart_printf("\n[HARDFAULT] CFSR=0x%08lX HFSR=0x%08lX MMFAR=0x%08lX BFAR=0x%08lX\n",
                           static_cast<unsigned long>(cfsr), static_cast<unsigned long>(hfsr),
                           static_cast<unsigned long>(mmfar), static_cast<unsigned long>(bfar));
    while (true)
    {
        asm volatile("nop");
    }
}

__attribute__((weak)) void SVC_Handler(void)
{
    Default_Handler();
}

__attribute__((weak)) void PendSV_Handler(void)
{
    Default_Handler();
}

__attribute__((weak)) void SysTick_Handler(void)
{
    g_systick_ms = g_systick_ms + 1U;
}

void Reset_Handler(void)
{
    // Paint stack canary from _stack_start up to safely below current SP.
    uint32_t* sp_now = nullptr;
    asm volatile("mov %0, sp" : "=r"(sp_now));
    uint32_t* p = &_stack_start;
    while (p < (sp_now - 8))
    {
        *p++ = 0xA5A55A5AU;
    }

    // Copy .data from Flash to SRAM1.
    uint32_t* src = &_sidata;
    uint32_t* dst = &_sdata;
    while (dst < &_edata)
    {
        *dst++ = *src++;
    }

    // Zero .bss, .dma_buf, .dtcm_bss, and .dma_nc.
    for (dst = &_sbss; dst < &_ebss; ++dst)
    {
        *dst = 0U;
    }
    for (dst = &_sdma_buf; dst < &_edma_buf; ++dst)
    {
        *dst = 0U;
    }
    for (dst = &_sdtcm_bss; dst < &_edtcm_bss; ++dst)
    {
        *dst = 0U;
    }
    for (dst = &_sdma_nc; dst < &_edma_nc; ++dst)
    {
        *dst = 0U;
    }

    // Run static C++ constructors and enter main().
    __libc_init_array();
    (void)main();

    while (true)
    {
        asm volatile("wfi");
    }
}

// Minimal Cortex-M7 vector table (16 core vectors + 98 STM32F746 peripheral IRQs).
__attribute__((section(".isr_vector"), used))
void (*const g_isr_vector[16 + 98])(void) = {
    reinterpret_cast<void (*)(void)>(&_estack),
    Reset_Handler,
    Default_Handler,   // NMI
    HardFault_Handler, // HardFault
    HardFault_Handler, // MemManage
    HardFault_Handler, // BusFault
    HardFault_Handler, // UsageFault
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    SVC_Handler,       // SVCall
    Default_Handler,   // DebugMonitor
    nullptr,
    PendSV_Handler,    // PendSV
    SysTick_Handler,   // SysTick
    // Peripheral IRQs default to nullptr/unused (we poll ETH DMA deterministically).
};

// Dynamic heap allocation trap: fail every _sbrk call and record count.
void* _sbrk(ptrdiff_t /*incr*/)
{
    g_heap_alloc_count = g_heap_alloc_count + 1U;
    errno = ENOMEM;
    return reinterpret_cast<void*>(-1);
}

int _write(int /*fd*/, const char* ptr, int len)
{
    if (ptr != nullptr && len > 0)
    {
        stm32f746::uart_write(ptr, static_cast<size_t>(len));
    }
    return len;
}

int _read(int /*fd*/, char* /*ptr*/, int /*len*/)
{
    return 0;
}

int _close(int /*fd*/)
{
    return -1;
}

int _fstat(int /*fd*/, struct stat* st)
{
    if (st != nullptr)
    {
        st->st_mode = S_IFCHR;
    }
    return 0;
}

int _isatty(int /*fd*/)
{
    return 1;
}

int _lseek(int /*fd*/, int /*ptr*/, int /*dir*/)
{
    return 0;
}

int _kill(int /*pid*/, int /*sig*/)
{
    errno = EINVAL;
    return -1;
}

int _getpid(void)
{
    return 1;
}

void _exit(int /*status*/)
{
    while (true)
    {
        asm volatile("wfi");
    }
}

} // extern "C"
