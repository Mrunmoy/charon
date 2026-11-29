// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file linux_platform.hpp
/// @brief Linux host PAL adapters (CLOCK_MONOTONIC, getrandom, non-blocking TAP).

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/frame_driver.hpp"
#include "charon/pal/monotonic_clock.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace charon::pal::linux_adapter
{

/// @brief Monotonic clock backed by Linux @c CLOCK_MONOTONIC.
class linux_clock final : public monotonic_clock
{
public:
    [[nodiscard]] core::timestamp_ms now_ms() const noexcept override;
};

/// @brief Entropy source backed by Linux @c getrandom(2).
class linux_entropy final : public entropy_source
{
public:
    [[nodiscard]] core::error fill_bytes(std::span<uint8_t> out) noexcept override;
};

/// @brief Non-blocking Layer-2 Ethernet driver backed by Linux @c /dev/net/tun (TAP).
class linux_tap_driver final : public frame_driver
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct an unopened TAP driver with the given MAC address.
    explicit linux_tap_driver(std::array<uint8_t, 6> mac = {0x02U, 0x43U, 0x48U, 0x41U, 0x52U,
                                                            0x01U}) noexcept;

    /// @brief Close the TAP file descriptor if open.
    ~linux_tap_driver() noexcept;

    linux_tap_driver(const linux_tap_driver&) = delete;
    linux_tap_driver& operator=(const linux_tap_driver&) = delete;
    linux_tap_driver(linux_tap_driver&&) = delete;
    linux_tap_driver& operator=(linux_tap_driver&&) = delete;

    // ── lifecycle ────────────────────────────────────────────

    /// @brief Open and attach to the named TAP interface (e.g., "tap0").
    /// @param if_name Interface name (max 15 characters).
    /// @return @ref core::error::ok or an error code on failure.
    [[nodiscard]] core::error open(std::string_view if_name) noexcept;

    /// @brief Close the TAP file descriptor.
    void close() noexcept;

    /// @brief Return true if the TAP device is currently open.
    [[nodiscard]] bool is_open() const noexcept;

    /// @brief Return the underlying TAP file descriptor (-1 when closed) for @c poll(2).
    [[nodiscard]] int fd() const noexcept
    {
        return m_fd;
    }

    // ── frame_driver interface ───────────────────────────────

    [[nodiscard]] core::error send_frame(std::span<const uint8_t> frame) noexcept override;
    [[nodiscard]] core::result<size_t> recv_frame(std::span<uint8_t> dst) noexcept override;
    [[nodiscard]] bool link_up() const noexcept override;
    [[nodiscard]] std::array<uint8_t, 6> mac_address() const noexcept override;

private:
    std::array<uint8_t, 6> m_mac;
    int m_fd{-1};
};

} // namespace charon::pal::linux_adapter
