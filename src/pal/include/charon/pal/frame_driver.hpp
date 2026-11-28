// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file frame_driver.hpp
/// @brief Layer-2 hardware/platform frame driver abstraction.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::pal
{

/// @brief Hardware/platform Ethernet frame driver contract.
/// @note Designed to align directly with ms-os IFrameDriver (sendFrame/recvFrame/linkUp/getMac)
///       as well as Linux TAP and in-memory mock drivers.
class frame_driver
{
public:
    /// @brief Hardware checksum offloading capabilities reported by the driver.
    struct offload_caps
    {
        bool tx_ipv4_checksum{false}; ///< MAC inserts IPv4 header checksum on TX.
        bool tx_udp_checksum{false};  ///< MAC inserts UDP checksum on TX.
        bool tx_tcp_checksum{false};  ///< MAC inserts TCP checksum on TX.
        bool rx_ipv4_checksum{false}; ///< MAC verifies IPv4 header checksum on RX.
        bool rx_l4_checksum{false};   ///< MAC verifies TCP/UDP checksum on RX.
    };

    /// @brief Transmit a complete Layer-2 frame.
    /// @param frame Frame bytes (without FCS).
    /// @return @ref core::error::ok, @ref core::error::link_down, @ref core::error::would_block,
    ///         or @ref core::error::io_error.
    [[nodiscard]] virtual core::error send_frame(std::span<const uint8_t> frame) noexcept = 0;

    /// @brief Non-blocking poll for the next received Layer-2 frame.
    /// @param[out] dst Destination buffer to receive the frame bytes.
    /// @return Number of bytes written (>0), @ref core::error::would_block if no frame is ready,
    ///         @ref core::error::invalid_length if @p dst is too small, or @ref
    ///         core::error::io_error.
    [[nodiscard]] virtual core::result<size_t> recv_frame(std::span<uint8_t> dst) noexcept = 0;

    /// @brief Query whether the physical link is currently up.
    [[nodiscard]] virtual bool link_up() const noexcept = 0;

    /// @brief Return the interface's 48-bit MAC address.
    [[nodiscard]] virtual std::array<uint8_t, 6> mac_address() const noexcept = 0;

    /// @brief Return the maximum transmission unit (payload bytes, typically 1500).
    [[nodiscard]] virtual uint16_t mtu() const noexcept
    {
        return 1500U;
    }

    /// @brief Return hardware checksum offload capabilities.
    [[nodiscard]] virtual offload_caps capabilities() const noexcept
    {
        return {};
    }

protected:
    ~frame_driver() noexcept = default;
};

} // namespace charon::pal
