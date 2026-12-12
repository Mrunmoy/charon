// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "board_stm32f746.hpp"

#include <cstdarg>
#include <cstdio>
#include <cstring>

extern "C" {
extern uint32_t _stack_start;
extern uint32_t _estack;
extern volatile uint64_t g_systick_ms;
extern volatile uint32_t g_heap_alloc_count;
}

namespace stm32f746
{

namespace
{

constexpr uint32_t k_stack_canary = 0xA5A55A5AU;

inline volatile uint32_t& reg32(const uint32_t addr) noexcept
{
    return *reinterpret_cast<volatile uint32_t*>(addr);
}

// Cortex-M7 Core / SCB / MPU / DWT / SysTick registers
constexpr uint32_t k_scb_ccr = 0xE000ED14U;
constexpr uint32_t k_scb_cpacr = 0xE000ED88U;
constexpr uint32_t k_scb_ccsidr = 0xE000ED80U;
constexpr uint32_t k_scb_csselr = 0xE000ED84U;
constexpr uint32_t k_scb_iciallu = 0xE000EF50U;
constexpr uint32_t k_scb_dcimvac = 0xE000EF5CU;
constexpr uint32_t k_scb_dcisw = 0xE000EF60U;
constexpr uint32_t k_scb_dccmvac = 0xE000EF68U;

constexpr uint32_t k_mpu_ctrl = 0xE000ED94U;
constexpr uint32_t k_mpu_rnr = 0xE000ED98U;
constexpr uint32_t k_mpu_rbar = 0xE000ED9CU;
constexpr uint32_t k_mpu_rasr = 0xE000EDA0U;

constexpr uint32_t k_coredebug_demcr = 0xE000EDFCU;
constexpr uint32_t k_dwt_ctrl = 0xE0001000U;
constexpr uint32_t k_dwt_cyccnt = 0xE0001004U;
constexpr uint32_t k_dwt_lar = 0xE0001FB0U;

constexpr uint32_t k_systick_ctrl = 0xE000E010U;
constexpr uint32_t k_systick_load = 0xE000E014U;
constexpr uint32_t k_systick_val = 0xE000E018U;

// STM32F746 Peripheral Bases
constexpr uint32_t k_rcc_base = 0x40023800U;
constexpr uint32_t k_flash_base = 0x40023C00U;
constexpr uint32_t k_pwr_base = 0x40007000U;
constexpr uint32_t k_gpiob_base = 0x40020400U;
constexpr uint32_t k_gpiod_base = 0x40020C00U;
constexpr uint32_t k_usart3_base = 0x40004800U;
constexpr uint32_t k_rng_base = 0x50060800U;

// RCC offsets
constexpr uint32_t k_rcc_cr = k_rcc_base + 0x00U;
constexpr uint32_t k_rcc_pllcfgr = k_rcc_base + 0x04U;
constexpr uint32_t k_rcc_cfgr = k_rcc_base + 0x08U;
constexpr uint32_t k_rcc_ahb1enr = k_rcc_base + 0x30U;
constexpr uint32_t k_rcc_ahb2enr = k_rcc_base + 0x34U;
constexpr uint32_t k_rcc_apb1enr = k_rcc_base + 0x40U;

// FLASH / PWR offsets
constexpr uint32_t k_flash_acr = k_flash_base + 0x00U;
constexpr uint32_t k_pwr_cr1 = k_pwr_base + 0x00U;
constexpr uint32_t k_pwr_csr1 = k_pwr_base + 0x04U;

// USART3 offsets (STM32F7 v2 USART)
constexpr uint32_t k_usart3_cr1 = k_usart3_base + 0x00U;
constexpr uint32_t k_usart3_brr = k_usart3_base + 0x0CU;
constexpr uint32_t k_usart3_isr = k_usart3_base + 0x1CU;
constexpr uint32_t k_usart3_tdr = k_usart3_base + 0x28U;

// RNG offsets
constexpr uint32_t k_rng_cr = k_rng_base + 0x00U;
constexpr uint32_t k_rng_sr = k_rng_base + 0x04U;
constexpr uint32_t k_rng_dr = k_rng_base + 0x08U;

inline void dsb() noexcept
{
    asm volatile("dsb 0xF" ::: "memory");
}

inline void isb() noexcept
{
    asm volatile("isb 0xF" ::: "memory");
}

void enable_icache_and_dcache() noexcept
{
    // Invalidate and enable I-Cache.
    dsb();
    isb();
    reg32(k_scb_iciallu) = 0U;
    dsb();
    isb();
    reg32(k_scb_ccr) |= (1U << 17U); // SCB_CCR_IC
    dsb();
    isb();

    // Invalidate all L1 D-Cache sets/ways before enabling D-Cache.
    reg32(k_scb_csselr) = 0U; // Level 1 data cache
    dsb();
    const uint32_t ccsidr = reg32(k_scb_ccsidr);
    const uint32_t sets = ((ccsidr >> 13U) & 0x7FFFU);
    const uint32_t ways = ((ccsidr >> 3U) & 0x3FFU);
    for (uint32_t s = 0U; s <= sets; ++s)
    {
        for (uint32_t w = 0U; w <= ways; ++w)
        {
            reg32(k_scb_dcisw) = ((w << 30U) | (s << 5U));
        }
    }
    dsb();
    reg32(k_scb_ccr) |= (1U << 16U); // SCB_CCR_DC
    dsb();
    isb();
}

void configure_mpu() noexcept
{
    dsb();
    // Disable MPU during configuration.
    reg32(k_mpu_ctrl) = 0U;

    // Region 0: SRAM2 (0x2004C000, 16 KB) -> Normal Non-Cacheable (TEX=001, C=0, B=0, S=0),
    // Full RW access (AP=011), Execute Never (XN=1). Used exclusively for .dma_nc descriptors.
    reg32(k_mpu_rnr) = 0U;
    reg32(k_mpu_rbar) = 0x2004C000U;
    reg32(k_mpu_rasr) = (1U << 28U) | // XN = 1
                        (3U << 24U) | // AP = 0b011 (Full RW)
                        (1U << 19U) | // TEX = 0b001, C=0, B=0 -> Normal Non-Cacheable
                        (13U << 1U) | // SIZE = 13 -> 2^(13+1) = 16 KB
                        1U;           // ENABLE = 1

    // Enable MPU with PRIVDEFENA=1 (background default memory map for all other regions,
    // including cacheable SRAM1, DTCM, Flash, and Device peripherals).
    reg32(k_mpu_ctrl) = (1U << 2U) | 1U;
    dsb();
    isb();
}

void configure_clocks_216mhz() noexcept
{
    // Enable PWR clock and select Voltage Scale 1.
    reg32(k_rcc_apb1enr) |= (1U << 28U); // PWREN
    const uint32_t pwr_rb = reg32(k_rcc_apb1enr);
    (void)pwr_rb;
    reg32(k_pwr_cr1) |= (3U << 14U); // VOS = Scale 1

    // Enable 8 MHz HSE in bypass mode (ST-LINK MCO on NUCLEO-F746ZG).
    reg32(k_rcc_cr) |= (1U << 18U) | (1U << 16U); // HSEBYP | HSEON
    while ((reg32(k_rcc_cr) & (1U << 17U)) == 0U) // HSERDY
    {
    }

    // Configure PLL: 8 MHz / PLLM(4) = 2 MHz -> * PLLN(216) = 432 MHz VCO
    // SYSCLK = 432 / PLLP(2) = 216 MHz, PLL48CLK (RNG) = 432 / PLLQ(9) = 48 MHz.
    reg32(k_rcc_pllcfgr) = (4U << 0U) |   // PLLM = 4
                           (216U << 6U) | // PLLN = 216
                           (0U << 16U) |  // PLLP = 0 (/2)
                           (1U << 22U) |  // PLLSRC = HSE
                           (9U << 24U);   // PLLQ = 9

    // Enable PLL and wait for lock.
    reg32(k_rcc_cr) |= (1U << 24U); // PLLON
    while ((reg32(k_rcc_cr) & (1U << 25U)) == 0U) // PLLRDY
    {
    }

    // Enable Over-Drive mode (required for 216 MHz on STM32F746).
    reg32(k_pwr_cr1) |= (1U << 16U); // ODEN
    while ((reg32(k_pwr_csr1) & (1U << 16U)) == 0U) // ODRDY
    {
    }
    reg32(k_pwr_cr1) |= (1U << 17U); // ODSWEN
    while ((reg32(k_pwr_csr1) & (1U << 17U)) == 0U) // ODSWRDY
    {
    }

    // Flash 7 wait states + Prefetch + ART Accelerator for 216 MHz at 3.3V.
    reg32(k_flash_acr) = (7U << 0U) | (1U << 8U) | (1U << 9U);

    // Bus prescalers: AHB=/1 (216 MHz), APB1=/4 (54 MHz), APB2=/2 (108 MHz).
    reg32(k_rcc_cfgr) = (0U << 4U) | (5U << 10U) | (4U << 13U);

    // Switch SYSCLK to PLL.
    reg32(k_rcc_cfgr) = (reg32(k_rcc_cfgr) & ~3U) | 2U;
    while ((reg32(k_rcc_cfgr) & (3U << 2U)) != (2U << 2U))
    {
    }
}

void init_usart3() noexcept
{
    // Enable GPIOD and USART3 clocks.
    reg32(k_rcc_ahb1enr) |= (1U << 3U);  // GPIODEN
    reg32(k_rcc_apb1enr) |= (1U << 18U); // USART3EN
    const uint32_t usart_rb = reg32(k_rcc_apb1enr);
    (void)usart_rb;

    // PD8 (TX) and PD9 (RX) -> Alternate Function 7, Very High Speed.
    constexpr uint32_t moder = k_gpiod_base + 0x00U;
    constexpr uint32_t ospeedr = k_gpiod_base + 0x08U;
    constexpr uint32_t afrh = k_gpiod_base + 0x24U;

    reg32(moder) = (reg32(moder) & ~((3U << 16U) | (3U << 18U))) | (2U << 16U) | (2U << 18U);
    reg32(ospeedr) |= (3U << 16U) | (3U << 18U);
    reg32(afrh) = (reg32(afrh) & ~((0xFU << 0U) | (0xFU << 4U))) | (7U << 0U) | (7U << 4U);

    // 115200 baud at APB1 = 54 MHz -> BRR = 54000000 / 115200 = 469.
    reg32(k_usart3_cr1) = 0U;
    reg32(k_usart3_brr) = (k_apb1_hz + 57600U) / 115200U;
    reg32(k_usart3_cr1) = (1U << 3U) | (1U << 2U) | (1U << 0U); // TE | RE | UE
}

void init_rng() noexcept
{
    reg32(k_rcc_ahb2enr) |= (1U << 6U); // RNGEN
    const uint32_t rng_rb = reg32(k_rcc_ahb2enr);
    (void)rng_rb;
    reg32(k_rng_cr) = (1U << 2U); // RNG_CR_RNGEN
}

void init_leds() noexcept
{
    reg32(k_rcc_ahb1enr) |= (1U << 1U); // GPIOBEN
    const uint32_t led_rb = reg32(k_rcc_ahb1enr);
    (void)led_rb;
    constexpr uint32_t moder = k_gpiob_base + 0x00U;
    // PB0 (Green), PB7 (Blue), PB14 (Red) -> General Purpose Output (0b01).
    reg32(moder) = (reg32(moder) & ~((3U << 0U) | (3U << 14U) | (3U << 28U))) |
                   (1U << 0U) | (1U << 14U) | (1U << 28U);
}

void init_dwt_and_systick() noexcept
{
    // Unlock and enable Cortex-M7 DWT CYCCNT.
    reg32(k_coredebug_demcr) |= (1U << 24U); // TRCENA
    reg32(k_dwt_lar) = 0xC5ACCE55U;          // Cortex-M7 DWT Lock Access Key
    reg32(k_dwt_cyccnt) = 0U;
    reg32(k_dwt_ctrl) |= 1U; // CYCCNTENA

    // Configure 1 kHz SysTick (strictly real-time millisecond clock).
    reg32(k_systick_load) = (k_sysclk_hz / 1000U) - 1U;
    reg32(k_systick_val) = 0U;
    reg32(k_systick_ctrl) = (1U << 2U) | (1U << 1U) | (1U << 0U); // CLKSOURCE | TICKINT | ENABLE
}

} // namespace

void board_init() noexcept
{
    // Enable FPU (CP10 and CP11 full access).
    reg32(k_scb_cpacr) |= (0xFU << 20U);
    dsb();
    isb();

    configure_clocks_216mhz();
    configure_mpu();
    enable_icache_and_dcache();
    init_dwt_and_systick();
    init_usart3();
    init_rng();
    init_leds();
}

uint64_t systick_ms() noexcept
{
    // Atomic 64-bit read on 32-bit Cortex-M7 using double-read consistency check.
    while (true)
    {
        const uint64_t a = g_systick_ms;
        const uint64_t b = g_systick_ms;
        if (a == b)
        {
            return a;
        }
    }
}

void delay_ms(const uint32_t ms) noexcept
{
    constexpr uint32_t k_cycles_per_ms = k_sysclk_hz / 1000U;
    for (uint32_t i = 0U; i < ms; ++i)
    {
        const uint32_t start = dwt_cycles();
        while ((dwt_cycles() - start) < k_cycles_per_ms)
        {
            asm volatile("nop");
        }
    }
}

uint32_t dcache_clean_by_addr(const void* const addr, const size_t len) noexcept
{
    const uint32_t t0 = dwt_cycles();
    if (len == 0U)
    {
        return 0U;
    }
    const uintptr_t start = reinterpret_cast<uintptr_t>(addr) & ~static_cast<uintptr_t>(31U);
    const uintptr_t end =
        (reinterpret_cast<uintptr_t>(addr) + len + 31U) & ~static_cast<uintptr_t>(31U);
    dsb();
    for (uintptr_t p = start; p < end; p += k_dcache_line_bytes)
    {
        reg32(k_scb_dccmvac) = static_cast<uint32_t>(p);
    }
    dsb();
    isb();
    return dwt_cycles() - t0;
}

uint32_t dcache_invalidate_by_addr(void* const addr, const size_t len) noexcept
{
    const uint32_t t0 = dwt_cycles();
    if (len == 0U)
    {
        return 0U;
    }
    const uintptr_t start = reinterpret_cast<uintptr_t>(addr) & ~static_cast<uintptr_t>(31U);
    const uintptr_t end =
        (reinterpret_cast<uintptr_t>(addr) + len + 31U) & ~static_cast<uintptr_t>(31U);
    dsb();
    for (uintptr_t p = start; p < end; p += k_dcache_line_bytes)
    {
        reg32(k_scb_dcimvac) = static_cast<uint32_t>(p);
    }
    dsb();
    isb();
    return dwt_cycles() - t0;
}

void uart_write(const char* const data, const size_t len) noexcept
{
    for (size_t i = 0U; i < len; ++i)
    {
        if (data[i] == '\n')
        {
            while ((reg32(k_usart3_isr) & (1U << 7U)) == 0U) // TXE
            {
            }
            reg32(k_usart3_tdr) = '\r';
        }
        while ((reg32(k_usart3_isr) & (1U << 7U)) == 0U) // TXE
        {
        }
        reg32(k_usart3_tdr) = static_cast<uint8_t>(data[i]);
    }
}

void uart_puts(const char* const s) noexcept
{
    if (s != nullptr)
    {
        uart_write(s, std::strlen(s));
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
        const size_t len =
            (static_cast<size_t>(n) < sizeof(buf)) ? static_cast<size_t>(n) : (sizeof(buf) - 1U);
        uart_write(buf, len);
    }
}

bool rng_fill(const std::span<uint8_t> out) noexcept
{
    size_t pos = 0U;
    while (pos < out.size())
    {
        uint32_t tries = 0U;
        while ((reg32(k_rng_sr) & 1U) == 0U) // DRDY
        {
            const uint32_t sr = reg32(k_rng_sr);
            if ((sr & ((1U << 6U) | (1U << 5U))) != 0U) // SEIS | CEIS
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
    uint32_t pin = 0U;
    if (idx == 0U)
    {
        pin = 0U; // PB0 Green
    }
    else if (idx == 1U)
    {
        pin = 7U; // PB7 Blue
    }
    else if (idx == 2U)
    {
        pin = 14U; // PB14 Red
    }
    else
    {
        return;
    }
    reg32(bsrr) = on ? (1U << pin) : (1U << (pin + 16U));
}

uint32_t stack_total_bytes() noexcept
{
    return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&_estack) -
                                 reinterpret_cast<uintptr_t>(&_stack_start));
}

uint32_t stack_hwm_bytes() noexcept
{
    const uint32_t* p = &_stack_start;
    const uint32_t* const end = &_estack;
    while (p < end && *p == k_stack_canary)
    {
        ++p;
    }
    return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(end) -
                                 reinterpret_cast<uintptr_t>(p));
}

uint32_t heap_alloc_count() noexcept
{
    return g_heap_alloc_count;
}

} // namespace stm32f746

// Mbed TLS 3.6 hardware entropy callback (MBEDTLS_ENTROPY_HARDWARE_ALT).
extern "C" int mbedtls_hardware_poll(void* /*data*/, unsigned char* output, size_t len,
                                     size_t* olen)
{
    if (output == nullptr || olen == nullptr)
    {
        return -1;
    }
    if (!stm32f746::rng_fill(std::span<uint8_t>(output, len)))
    {
        *olen = 0U;
        return -1;
    }
    *olen = len;
    return 0;
}
