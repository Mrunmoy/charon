// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file platform_pynq.hpp
/// @brief Bare-metal PYNQ-Z2 (Zynq-7020) platform services for Charon qualification.

#pragma once

#include "charon/core/packet_buffer.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/frame_driver.hpp"
#include "charon/pal/monotonic_clock.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace pynq_qual
{

// ── Cortex-A9 PMU Cycle Counter ──────────────────────────────────────────────

void pmu_init() noexcept;

[[nodiscard]] inline std::uint32_t pmu_cycles() noexcept
{
    std::uint32_t val = 0U;
    __asm volatile("mrc p15, 0, %0, c9, c13, 0" : "=r"(val));
    return val;
}

// ── Stack Canary & Heap Trap ─────────────────────────────────────────────────

void stack_paint_canary() noexcept;
[[nodiscard]] std::uint32_t stack_hwm_bytes() noexcept;
[[nodiscard]] std::uint32_t stack_total_bytes() noexcept;
[[nodiscard]] std::uint32_t heap_alloc_count() noexcept;

// ── UART0 Logging (115200 8N1) ───────────────────────────────────────────────

void uart_console_init() noexcept;
void uart_puts(const char* s) noexcept;
void uart_write_bytes(const char* data, std::size_t len) noexcept;
void uart_printf(const char* fmt, ...) noexcept __attribute__((format(printf, 1, 2)));

// ── Real-Time Monotonic Clock (Zynq A9 Global Timer via Hephaestus clock_us) ─

class pynq_clock final : public charon::pal::monotonic_clock
{
public:
    void init() noexcept;

    [[nodiscard]] std::uint64_t now_us() noexcept;
    [[nodiscard]] charon::core::timestamp_ms now_ms() const noexcept override;

private:
    mutable std::uint32_t m_last_us{0U};
    mutable std::uint64_t m_total_us{0U};
};

// ── Hardware-Mixed Entropy Source ────────────────────────────────────────────

class pynq_entropy final : public charon::pal::entropy_source
{
public:
    void seed(std::uint64_t extra_seed) noexcept;
    [[nodiscard]] charon::core::error fill_bytes(std::span<std::uint8_t> out) noexcept override;
    [[nodiscard]] std::uint64_t next_u64() noexcept;

private:
    std::uint64_t m_state{0x9E3779B97F4A7C15ULL};
};

// ── Tracked Packet Pool (4224 B buffers for 4096 B IPv4 reassembly) ──────────

class tracked_packet_pool final : public charon::core::packet_allocator
{
public:
    static constexpr std::size_t k_buffer_size = 4224U;
    static constexpr std::size_t k_headroom = 64U;
    static constexpr std::size_t k_pool_count = 64U;

    tracked_packet_pool() noexcept = default;

    [[nodiscard]] charon::core::result<charon::core::packet_buffer*>
    acquire_raw(std::size_t headroom = k_headroom) noexcept override;

    void release_raw(charon::core::packet_buffer* buf) noexcept override;

    [[nodiscard]] std::size_t available() const noexcept override
    {
        return m_pool.available();
    }

    [[nodiscard]] std::size_t capacity() const noexcept override
    {
        return m_pool.capacity();
    }

    [[nodiscard]] std::uint32_t min_free() const noexcept
    {
        return m_min_free;
    }

    [[nodiscard]] std::uint32_t exhausted_count() const noexcept
    {
        return m_exhausted;
    }

private:
    charon::core::packet_pool<k_buffer_size, k_headroom, k_pool_count> m_pool{};
    std::uint32_t m_min_free{static_cast<std::uint32_t>(k_pool_count)};
    std::uint32_t m_exhausted{0U};
};

// ── GEM0 + RTL8211E Frame Driver ─────────────────────────────────────────────

struct driver_telemetry
{
    std::uint32_t rx_frames{0U};
    std::uint32_t tx_frames{0U};
    std::uint64_t rx_bytes{0U};
    std::uint64_t tx_bytes{0U};
    std::uint32_t rx_drops{0U};
    std::uint32_t tx_busy{0U};
    std::uint32_t link_drops{0U};
    std::uint32_t last_link_recovery_ms{0U};
    std::uint64_t dma_rx_total_cycles{0U};
    std::uint32_t dma_rx_samples{0U};
    std::uint64_t cache_maint_total_cycles{0U};
    std::uint32_t cache_maint_samples{0U};
};

class pynq_gem_driver final : public charon::pal::frame_driver
{
public:
    [[nodiscard]] bool init(pynq_clock& clock) noexcept;

    [[nodiscard]] std::array<std::uint8_t, 6U> mac_address() const noexcept override
    {
        return m_mac;
    }

    [[nodiscard]] std::uint16_t mtu() const noexcept override
    {
        return 1500U;
    }

    [[nodiscard]] bool link_up() const noexcept override
    {
        return m_link_up;
    }

    [[nodiscard]] charon::core::error send_frame(std::span<const std::uint8_t> frame) noexcept override;
    [[nodiscard]] charon::core::result<std::size_t>
    recv_frame(std::span<std::uint8_t> out_buffer) noexcept override;

    /// @brief Poll PHY BMSR link state (~50-100ms cadence) and track drops/recovery.
    void poll_link(std::uint64_t now_ms) noexcept;

    /// @brief Force MDIO BMCR power-down for 500ms, restore autoneg, and wait for link up.
    /// @return Recovery time in milliseconds (or 0 if failed to recover within 5000ms).
    std::uint32_t bounce_link(pynq_clock& clock) noexcept;

    [[nodiscard]] std::uint8_t phy_addr() const noexcept
    {
        return m_phy_addr;
    }

    [[nodiscard]] const driver_telemetry& telemetry() const noexcept
    {
        return m_tel;
    }

    [[nodiscard]] std::uint32_t dma_ownership_errors() const noexcept;

private:
    std::array<std::uint8_t, 6U> m_mac{0x2AU, 0x2AU, 0xE0U, 0x00U, 0x15U, 0x15U};
    std::uint8_t m_phy_addr{0xFFU};
    bool m_link_up{false};
    std::uint64_t m_link_down_ms{0U};
    std::uint64_t m_last_link_poll_ms{0U};
    driver_telemetry m_tel{};
    alignas(32) std::array<std::uint8_t, 1600U> m_tx_stage{};
};

} // namespace pynq_qual
