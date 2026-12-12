// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file platform_pynq.cpp
/// @brief Bare-metal PYNQ-Z2 (Zynq-7020) platform implementation.

#include "platform_pynq.hpp"

#include "hephaestus/hal/cache_a9.hpp"
#include "hephaestus/hal/clock_us.hpp"
#include "hephaestus/hal/error.hpp"
#include "hephaestus/hal/gem.hpp"
#include "hephaestus/hal/gem_phy.hpp"
#include "hephaestus/hal/timer.hpp"
#include "hephaestus/hal/uart.hpp"

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>

extern "C"
{
    extern std::uint32_t __sys_stack_start;
    extern std::uint32_t __sys_stack_end;
}

namespace
{

constexpr std::uint32_t k_stack_canary = 0xA5A5A5A5U;
volatile std::uint32_t g_heap_alloc_count = 0U;

pynq_qual::pynq_entropy* g_hw_entropy = nullptr;

// MDIO register constants for RTL8211E link bounce.
constexpr std::uint8_t k_reg_bmcr = 0U;
constexpr std::uint16_t k_bmcr_pdown = 1U << 11U;
constexpr std::uint16_t k_bmcr_an_enable = 1U << 12U;
constexpr std::uint16_t k_bmcr_an_restart = 1U << 9U;

} // namespace

// Required by -nostartfiles for C++ static object registration.
extern "C"
{
    void* __dso_handle = nullptr;
}

// Trap all libc dynamic heap allocations (_sbrk) and count them.
extern "C" void* _sbrk(int /*incr*/)
{
    g_heap_alloc_count = g_heap_alloc_count + 1U;
    errno = ENOMEM;
    return reinterpret_cast<void*>(-1);
}

// Bare-metal hardware entropy source for Mbed TLS 3.6 CTR-DRBG.
extern "C" int mbedtls_hardware_poll(void* /*data*/, unsigned char* output, std::size_t len,
                                     std::size_t* olen)
{
    if (output == nullptr || olen == nullptr)
    {
        return -1;
    }
    std::uint64_t state = static_cast<std::uint64_t>(pynq_qual::pmu_cycles()) ^
                          (static_cast<std::uint64_t>(hephaestus::hal::clock_us()) << 32U) ^
                          0xA0761D6478BD642FULL;
    for (std::size_t i = 0U; i < len; ++i)
    {
        if (g_hw_entropy != nullptr)
        {
            state ^= g_hw_entropy->next_u64();
        }
        else
        {
            state += 0x9E3779B97F4A7C15ULL;
            std::uint64_t z = state;
            z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
            state = z ^ (z >> 31U);
        }
        state ^= static_cast<std::uint64_t>(pynq_qual::pmu_cycles());
        output[i] = static_cast<unsigned char>(state & 0xFFU);
    }
    *olen = len;
    return 0;
}

namespace pynq_qual
{

// ── Cortex-A9 PMU ────────────────────────────────────────────────────────────

void pmu_init() noexcept
{
    // Enable user-mode access to PMU registers.
    std::uint32_t userenr = 1U;
    __asm volatile("mcr p15, 0, %0, c9, c14, 0" ::"r"(userenr));
    // PMCR: E=1 (enable), P=1 (reset event counters), C=1 (reset cycle counter), D=0 (1:1 clock).
    std::uint32_t pmcr = (1U << 0U) | (1U << 1U) | (1U << 2U);
    __asm volatile("mcr p15, 0, %0, c9, c12, 0" ::"r"(pmcr));
    // PMCNTENSET: enable PMCCNTR (bit 31).
    std::uint32_t cntenset = (1U << 31U);
    __asm volatile("mcr p15, 0, %0, c9, c12, 1" ::"r"(cntenset));
    __asm volatile("isb" ::: "memory");
}

// ── Stack Canary & Heap Trap ─────────────────────────────────────────────────

void stack_paint_canary() noexcept
{
    std::uintptr_t sp_val = 0U;
    __asm volatile("mov %0, sp" : "=r"(sp_val));

    const std::uintptr_t start = reinterpret_cast<std::uintptr_t>(&__sys_stack_start);
    const std::uintptr_t guard_limit = (sp_val > 256U) ? (sp_val - 256U) : start;
    if (guard_limit <= start)
    {
        return;
    }
    auto* ptr = reinterpret_cast<volatile std::uint32_t*>(start);
    auto* end = reinterpret_cast<volatile std::uint32_t*>(guard_limit & ~std::uintptr_t{3U});
    while (ptr < end)
    {
        *ptr++ = k_stack_canary;
    }
}

std::uint32_t stack_total_bytes() noexcept
{
    const std::uintptr_t start = reinterpret_cast<std::uintptr_t>(&__sys_stack_start);
    const std::uintptr_t end = reinterpret_cast<std::uintptr_t>(&__sys_stack_end);
    return (end > start) ? static_cast<std::uint32_t>(end - start) : 0U;
}

std::uint32_t stack_hwm_bytes() noexcept
{
    const std::uintptr_t start = reinterpret_cast<std::uintptr_t>(&__sys_stack_start);
    const std::uintptr_t end = reinterpret_cast<std::uintptr_t>(&__sys_stack_end);
    if (end <= start)
    {
        return 0U;
    }
    const auto* ptr = reinterpret_cast<const volatile std::uint32_t*>(start);
    const auto* stop = reinterpret_cast<const volatile std::uint32_t*>(end);
    while (ptr < stop && *ptr == k_stack_canary)
    {
        ++ptr;
    }
    const std::uintptr_t lowest_used = reinterpret_cast<std::uintptr_t>(ptr);
    return static_cast<std::uint32_t>(end - lowest_used);
}

std::uint32_t heap_alloc_count() noexcept
{
    return g_heap_alloc_count;
}

// ── UART0 Logging ────────────────────────────────────────────────────────────

void uart_console_init() noexcept
{
    hephaestus::hal::uart_config cfg{};
    cfg.id = hephaestus::hal::uart_id::uart0;
    cfg.baud_rate = 115200U;
    cfg.word_length = 8U;
    cfg.stop_bits = 1U;
    cfg.parity_enable = false;
    cfg.local_loopback = false;
    hephaestus::hal::uart_init(cfg);
}

void uart_puts(const char* s) noexcept
{
    if (s != nullptr)
    {
        hephaestus::hal::uart_write_string(hephaestus::hal::uart_id::uart0, s);
    }
}

void uart_write_bytes(const char* data, std::size_t len) noexcept
{
    if (data != nullptr && len > 0U)
    {
        hephaestus::hal::uart_write(hephaestus::hal::uart_id::uart0, data, len);
    }
}

void uart_printf(const char* fmt, ...) noexcept
{
    static char s_buf[2048U];
    va_list ap;
    va_start(ap, fmt);
    const int n = std::vsnprintf(s_buf, sizeof(s_buf), fmt, ap);
    va_end(ap);
    if (n > 0)
    {
        const std::size_t len =
            (static_cast<std::size_t>(n) < sizeof(s_buf)) ? static_cast<std::size_t>(n) : (sizeof(s_buf) - 1U);
        uart_write_bytes(s_buf, len);
    }
}

// ── Real-Time Monotonic Clock ────────────────────────────────────────────────

void pynq_clock::init() noexcept
{
    hephaestus::hal::clock_us_init();
    m_last_us = hephaestus::hal::clock_us();
    m_total_us = 0ULL;
}

std::uint64_t pynq_clock::now_us() noexcept
{
    const std::uint32_t cur = hephaestus::hal::clock_us();
    const std::uint32_t delta = cur - m_last_us;
    m_total_us += static_cast<std::uint64_t>(delta);
    m_last_us = cur;
    return m_total_us;
}

charon::core::timestamp_ms pynq_clock::now_ms() const noexcept
{
    const std::uint32_t cur = hephaestus::hal::clock_us();
    const std::uint32_t delta = cur - m_last_us;
    m_total_us += static_cast<std::uint64_t>(delta);
    m_last_us = cur;
    return m_total_us / 1000ULL;
}

// ── Entropy Source ───────────────────────────────────────────────────────────

void pynq_entropy::seed(std::uint64_t extra_seed) noexcept
{
    m_state ^= extra_seed ^ (static_cast<std::uint64_t>(pmu_cycles()) << 32U) ^
               static_cast<std::uint64_t>(hephaestus::hal::clock_us());
    if (m_state == 0ULL)
    {
        m_state = 0x9E3779B97F4A7C15ULL;
    }
    g_hw_entropy = this;
}

std::uint64_t pynq_entropy::next_u64() noexcept
{
    m_state += 0x9E3779B97F4A7C15ULL ^ static_cast<std::uint64_t>(pmu_cycles());
    std::uint64_t z = m_state;
    z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31U);
}

charon::core::error pynq_entropy::fill_bytes(std::span<std::uint8_t> out) noexcept
{
    std::size_t idx = 0U;
    while (idx < out.size())
    {
        const std::uint64_t v = next_u64();
        const std::size_t rem = out.size() - idx;
        const std::size_t take = (rem < sizeof(v)) ? rem : sizeof(v);
        std::memcpy(out.data() + idx, &v, take);
        idx += take;
    }
    return charon::core::error::ok;
}

// ── Tracked Packet Pool ──────────────────────────────────────────────────────

charon::core::result<charon::core::packet_buffer*>
tracked_packet_pool::acquire_raw(std::size_t headroom) noexcept
{
    auto res = m_pool.acquire_raw(headroom);
    if (!res)
    {
        ++m_exhausted;
        return res;
    }
    const auto avail = static_cast<std::uint32_t>(m_pool.available());
    if (avail < m_min_free)
    {
        m_min_free = avail;
    }
    return res;
}

void tracked_packet_pool::release_raw(charon::core::packet_buffer* buf) noexcept
{
    m_pool.release_raw(buf);
}

// ── GEM0 Frame Driver ────────────────────────────────────────────────────────

bool pynq_gem_driver::init(pynq_clock& clock) noexcept
{
    const std::int32_t rc = hephaestus::hal::gem_init(0U);
    if (rc != hephaestus::hal::error::k_ok)
    {
        return false;
    }
    m_phy_addr = hephaestus::hal::gem_phy_addr();
    hephaestus::hal::gem_get_mac(m_mac.data());
    m_link_up = hephaestus::hal::gem_link_up(0U);
    m_last_link_poll_ms = clock.now_ms();
    return true;
}

charon::core::error pynq_gem_driver::send_frame(std::span<const std::uint8_t> frame) noexcept
{
    if (frame.size() < 14U || frame.size() > m_tx_stage.size())
    {
        return charon::core::error::invalid_length;
    }

    // Copy to 32-byte-aligned staging buffer and time explicit DCCMVAC cache clean.
    std::memcpy(m_tx_stage.data(), frame.data(), frame.size());
    const std::uint32_t aligned_len = static_cast<std::uint32_t>((frame.size() + 31U) & ~std::size_t{31U});
    const std::uint32_t c0 = pmu_cycles();
    hephaestus::hal::cache_clean_data(
        static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(m_tx_stage.data())), aligned_len);
    const std::uint32_t c1 = pmu_cycles();
    m_tel.cache_maint_total_cycles += static_cast<std::uint64_t>(c1 - c0);
    ++m_tel.cache_maint_samples;

    const std::int32_t rc =
        hephaestus::hal::gem_send_raw(0U, m_tx_stage.data(), static_cast<std::uint32_t>(frame.size()));
    if (rc == hephaestus::hal::error::k_busy)
    {
        ++m_tel.tx_busy;
        return charon::core::error::would_block;
    }
    if (rc != hephaestus::hal::error::k_ok)
    {
        return charon::core::error::io_error;
    }
    ++m_tel.tx_frames;
    m_tel.tx_bytes += static_cast<std::uint64_t>(frame.size());
    return charon::core::error::ok;
}

charon::core::result<std::size_t>
pynq_gem_driver::recv_frame(std::span<std::uint8_t> out_buffer) noexcept
{
    std::uint32_t out_len = 0U;
    const std::uint32_t t0 = pmu_cycles();
    const std::int32_t rc = hephaestus::hal::gem_recv_raw(
        0U, out_buffer.data(), static_cast<std::uint32_t>(out_buffer.size()), &out_len);
    const std::uint32_t t1 = pmu_cycles();

    if (rc == hephaestus::hal::error::k_again)
    {
        return charon::core::error::would_block;
    }
    if (rc != hephaestus::hal::error::k_ok)
    {
        ++m_tel.rx_drops;
        return charon::core::error::io_error;
    }

    m_tel.dma_rx_total_cycles += static_cast<std::uint64_t>(t1 - t0);
    ++m_tel.dma_rx_samples;
    ++m_tel.rx_frames;
    m_tel.rx_bytes += static_cast<std::uint64_t>(out_len);
    return static_cast<std::size_t>(out_len);
}

void pynq_gem_driver::poll_link(std::uint64_t now_ms) noexcept
{
    if (now_ms - m_last_link_poll_ms < 100ULL)
    {
        return;
    }
    m_last_link_poll_ms = now_ms;

    const bool up = hephaestus::hal::gem_link_up(0U);
    if (m_link_up && !up)
    {
        m_link_up = false;
        m_link_down_ms = now_ms;
        ++m_tel.link_drops;
    }
    else if (!m_link_up && up)
    {
        m_link_up = true;
        if (m_link_down_ms != 0ULL)
        {
            m_tel.last_link_recovery_ms = static_cast<std::uint32_t>(now_ms - m_link_down_ms);
        }
    }
}

std::uint32_t pynq_gem_driver::bounce_link(pynq_clock& clock) noexcept
{
    if (m_phy_addr == 0xFFU)
    {
        return 0U;
    }

    std::uint16_t bmcr = 0U;
    if (hephaestus::hal::gem_phy_read(m_phy_addr, k_reg_bmcr, &bmcr) != hephaestus::hal::error::k_ok)
    {
        bmcr = k_bmcr_an_enable;
    }

    const std::uint64_t t_down = clock.now_ms();
    m_link_up = false;
    m_link_down_ms = t_down;
    ++m_tel.link_drops;

    // Power-down PHY via MDIO BMCR.PDOWN for 500 ms.
    (void)hephaestus::hal::gem_phy_write(m_phy_addr, k_reg_bmcr,
                                         static_cast<std::uint16_t>(bmcr | k_bmcr_pdown));

    while ((clock.now_ms() - t_down) < 500ULL)
    {
        hephaestus::hal::timer_delay_us(5000U);
    }

    // Restore power and restart autonegotiation.
    const std::uint16_t restore =
        static_cast<std::uint16_t>((bmcr & ~k_bmcr_pdown) | k_bmcr_an_enable | k_bmcr_an_restart);
    (void)hephaestus::hal::gem_phy_write(m_phy_addr, k_reg_bmcr, restore);

    // Wait up to 5000 ms for link to recover.
    const std::uint64_t t_restore = clock.now_ms();
    while ((clock.now_ms() - t_restore) < 5000ULL)
    {
        if (hephaestus::hal::gem_link_up(0U))
        {
            m_link_up = true;
            const std::uint32_t rec_ms = static_cast<std::uint32_t>(clock.now_ms() - t_down);
            m_tel.last_link_recovery_ms = rec_ms;
            return rec_ms;
        }
        hephaestus::hal::timer_delay_us(10000U);
    }
    return 0U;
}

std::uint32_t pynq_gem_driver::dma_ownership_errors() const noexcept
{
    hephaestus::hal::gem_rx_probe probe{};
    hephaestus::hal::read_gem_rx_probe(&probe);
    return probe.rx_resource_errors + probe.rx_buf_na_hits + probe.rx_overrun_hits;
}

} // namespace pynq_qual
