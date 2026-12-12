// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include <zephyr/cache.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include "board_stm32f746.hpp"
#include "charon_rtos_qual_app.hpp"

#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace stm32f746
{

namespace
{

inline volatile uint32_t& reg32(const uint32_t addr) noexcept
{
    return *reinterpret_cast<volatile uint32_t*>(addr);
}

constexpr uint32_t k_rcc_ahb1enr = 0x40023830U;
constexpr uint32_t k_rcc_ahb2enr = 0x40023834U;
constexpr uint32_t k_gpiob_base = 0x40020400U;
constexpr uint32_t k_rng_cr = 0x50060800U;
constexpr uint32_t k_rng_sr = 0x50060804U;
constexpr uint32_t k_rng_dr = 0x50060808U;

} // namespace

void board_init() noexcept
{
    // Unlock and enable Cortex-M7 DWT CYCCNT for hardware cycle telemetry.
    reg32(0xE000EDFCU) |= (1U << 24U); // DEMCR TRCENA
    reg32(0xE0001FB0U) = 0xC5ACCE55U;  // DWT LAR
    reg32(0xE0001004U) = 0U;           // DWT CYCCNT
    reg32(0xE0001000U) |= 1U;          // DWT CTRL CYCCNTENA

    // Enable STM32F746 hardware RNG.
    reg32(k_rcc_ahb2enr) |= (1U << 6U);
    const uint32_t rng_rb = reg32(k_rcc_ahb2enr);
    (void)rng_rb;
    reg32(k_rng_cr) = (1U << 2U);

    // Enable NUCLEO-F746ZG user LEDs (PB0, PB7, PB14).
    reg32(k_rcc_ahb1enr) |= (1U << 1U);
    const uint32_t led_rb = reg32(k_rcc_ahb1enr);
    (void)led_rb;
    constexpr uint32_t moder = k_gpiob_base + 0x00U;
    reg32(moder) = (reg32(moder) & ~((3U << 0U) | (3U << 14U) | (3U << 28U))) |
                   (1U << 0U) | (1U << 14U) | (1U << 28U);
}

uint64_t systick_ms() noexcept
{
    return static_cast<uint64_t>(k_uptime_get());
}

void delay_ms(const uint32_t ms) noexcept
{
    k_msleep(static_cast<int32_t>(ms));
}

uint32_t dcache_clean_by_addr(const void* const addr, const size_t len) noexcept
{
    const uint32_t t0 = dwt_cycles();
    if (len > 0U)
    {
        (void)sys_cache_data_flush_range(const_cast<void*>(addr), len);
    }
    return dwt_cycles() - t0;
}

uint32_t dcache_invalidate_by_addr(void* const addr, const size_t len) noexcept
{
    const uint32_t t0 = dwt_cycles();
    if (len > 0U)
    {
        (void)sys_cache_data_invd_range(addr, len);
    }
    return dwt_cycles() - t0;
}

void uart_write(const char* const data, const size_t len) noexcept
{
    for (size_t i = 0U; i < len; ++i)
    {
        printk("%c", data[i]);
    }
}

void uart_puts(const char* const s) noexcept
{
    if (s != nullptr)
    {
        printk("%s", s);
    }
}

void uart_printf(const char* fmt, ...) noexcept
{
    char buf[512];
    va_list args;
    va_start(args, fmt);
    const int n = std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    if (n > 0)
    {
        buf[sizeof(buf) - 1U] = '\0';
        printk("%s", buf);
    }
}

bool rng_fill(const std::span<uint8_t> out) noexcept
{
    size_t pos = 0U;
    while (pos < out.size())
    {
        uint32_t tries = 0U;
        while ((reg32(k_rng_sr) & 1U) == 0U)
        {
            const uint32_t sr = reg32(k_rng_sr);
            if ((sr & ((1U << 6U) | (1U << 5U))) != 0U)
            {
                reg32(k_rng_sr) = ~((1U << 6U) | (1U << 5U));
                reg32(k_rng_cr) = 0U;
                reg32(k_rng_cr) = (1U << 2U);
            }
            if (++tries > 100000U)
            {
                return false;
            }
        }
        const uint32_t val = reg32(k_rng_dr);
        for (size_t b = 0U; b < 4U && pos < out.size(); ++b, ++pos)
        {
            out[pos] = static_cast<uint8_t>((val >> (b * 8U)) & 0xFFU);
        }
    }
    return true;
}

void led_set(const uint8_t idx, const bool on) noexcept
{
    constexpr uint32_t bsrr = k_gpiob_base + 0x18U;
    const uint32_t pin = (idx == 0U) ? 0U : (idx == 1U ? 7U : 14U);
    reg32(bsrr) = on ? (1U << pin) : (1U << (pin + 16U));
}

uint32_t stack_hwm_bytes() noexcept { return 0U; }
uint32_t stack_total_bytes() noexcept { return 0U; }
uint32_t heap_alloc_count() noexcept { return 0U; }

} // namespace stm32f746

namespace
{

constexpr size_t k_net_stack_size = 8192U;
K_THREAD_STACK_DEFINE(g_net_stack, k_net_stack_size);
struct k_thread g_net_thread;

uint64_t zephyr_now_ms(void* /*ctx*/)
{
    return static_cast<uint64_t>(k_uptime_get());
}

uint32_t zephyr_net_stack_hwm_bytes()
{
    size_t unused = 0U;
    if (k_thread_stack_space_get(k_current_get(), &unused) == 0 && unused <= k_net_stack_size)
    {
        return static_cast<uint32_t>(k_net_stack_size - unused);
    }
    return 0U;
}

void zephyr_sleep_1ms()
{
    k_msleep(1);
}

void net_thread_entry(void*, void*, void*)
{
    const charon_rtos_qual::rtos_hooks hooks{
        "zephyr",
        zephyr_now_ms,
        nullptr,
        zephyr_net_stack_hwm_bytes,
        static_cast<uint32_t>(k_net_stack_size),
        stm32f746::heap_alloc_count,
        zephyr_sleep_1ms,
    };
    charon_rtos_qual::run_net_task(hooks);
}

} // namespace

int main()
{
    stm32f746::board_init();

    (void)k_thread_create(&g_net_thread, g_net_stack, K_THREAD_STACK_SIZEOF(g_net_stack),
                          net_thread_entry, nullptr, nullptr, nullptr, 5, 0, K_NO_WAIT);
    k_thread_name_set(&g_net_thread, "charon_net");

    bool hb = false;
    while (true)
    {
        hb = !hb;
        stm32f746::led_set(1U, hb);
        k_msleep(500);
    }
}
