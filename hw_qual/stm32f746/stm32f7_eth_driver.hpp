// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#pragma once

#include "charon/pal/frame_driver.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace stm32f746
{

struct eth_driver_stats
{
    uint32_t rx_frames{0U};
    uint32_t tx_frames{0U};
    uint64_t rx_bytes{0U};
    uint64_t tx_bytes{0U};
    uint32_t rx_drops{0U};
    uint32_t tx_busy{0U};
    uint32_t link_drops{0U};
    uint32_t dma_ownership_errors{0U};
    uint32_t last_link_recovery_ms{0U};
    uint64_t cache_maint_cycles_total{0U};
    uint32_t cache_maint_ops{0U};
    uint64_t dma_rx_cycles_total{0U};
    uint32_t dma_rx_ops{0U};
    uint16_t phy_id1{0U};
    uint16_t phy_id2{0U};
    uint16_t speed_mbps{0U};
    bool full_duplex{false};
};

/// @brief Bare-metal STM32F746ZG Ethernet MAC + DMA + LAN8742A RMII driver implementing
///        @ref charon::pal::frame_driver with MPU non-cacheable descriptors and explicit
///        D-Cache maintenance on cacheable packet buffers.
class stm32f7_eth_driver final : public charon::pal::frame_driver
{
public:
    explicit stm32f7_eth_driver(std::array<uint8_t, 6U> mac) noexcept;

    /// @brief Initialize RMII GPIOs, SYSCFG, ETH MAC/DMA, descriptor rings, and verify LAN8742A.
    [[nodiscard]] bool init() noexcept;

    /// @brief Poll LAN8742A PHY link/speed/duplex status and synchronize MACCR.
    /// @return True if link state changed.
    bool poll_phy() noexcept;

    /// @brief Force a physical link bounce via MDIO BMCR power-down (500 ms) then restore.
    void phy_link_bounce() noexcept;

    /// @brief Read a 16-bit PHY register via MDIO.
    [[nodiscard]] bool phy_read(uint8_t reg, uint16_t& out) noexcept;

    /// @brief Write a 16-bit PHY register via MDIO.
    [[nodiscard]] bool phy_write(uint8_t reg, uint16_t val) noexcept;

    [[nodiscard]] const eth_driver_stats& stats() const noexcept
    {
        return m_stats;
    }

    // ── charon::pal::frame_driver interface ──────────────────
    [[nodiscard]] charon::core::error
    send_frame(std::span<const uint8_t> frame) noexcept override;

    [[nodiscard]] charon::core::result<size_t>
    recv_frame(std::span<uint8_t> dst) noexcept override;

    [[nodiscard]] bool link_up() const noexcept override
    {
        return m_link_up;
    }

    [[nodiscard]] std::array<uint8_t, 6U> mac_address() const noexcept override
    {
        return m_mac;
    }

private:
    void init_rmii_gpio() noexcept;
    void init_descriptors() noexcept;
    void apply_mac_speed_duplex(bool speed_100m, bool full_duplex) noexcept;

    std::array<uint8_t, 6U> m_mac;
    uint8_t m_phy_addr{0U};
    uint32_t m_rx_idx{0U};
    uint32_t m_tx_idx{0U};
    bool m_link_up{false};
    uint64_t m_link_down_since_ms{0U};
    bool m_had_link_once{false};
    eth_driver_stats m_stats{};
};

} // namespace stm32f746
