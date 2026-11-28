// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file checksum.hpp
/// @brief RFC 1071 Internet checksum computation and incremental accumulation.

#pragma once

#include <cstdint>
#include <span>

namespace charon::core
{

/// @brief Streaming RFC 1071 one's-complement checksum accumulator.
/// @note Handles arbitrary chunk boundaries, including odd-length chunks.
class checksum_accumulator
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct a zero-initialized accumulator.
    constexpr checksum_accumulator() noexcept = default;

    // ── accumulation ─────────────────────────────────────────

    /// @brief Accumulate a span of bytes in network byte order.
    /// @param data Input bytes to include in the checksum.
    void add_bytes(std::span<const uint8_t> data) noexcept;

    /// @brief Accumulate a 16-bit value already in host byte order.
    /// @param value 16-bit unsigned integer to add.
    void add_u16(uint16_t value) noexcept;

    /// @brief Accumulate a 32-bit value already in host byte order.
    /// @param value 32-bit unsigned integer to add.
    void add_u32(uint32_t value) noexcept;

    /// @brief Fold carries and return the one's-complement 16-bit checksum.
    /// @return 16-bit Internet checksum in host byte order (ready for @ref store_be16).
    [[nodiscard]] uint16_t finalize() const noexcept;

private:
    uint32_t m_sum{0};
    bool m_odd_pending{false};
};

// ── free helpers ─────────────────────────────────────────────

/// @brief Compute the RFC 1071 16-bit Internet checksum over @p data.
/// @param data Input buffer in network byte order.
/// @return 16-bit checksum in host byte order.
[[nodiscard]] uint16_t internet_checksum(std::span<const uint8_t> data) noexcept;

/// @brief Verify that @p data (including its embedded checksum) sums to zero.
/// @param data Complete header or packet span containing its checksum field.
/// @return True if the checksum is valid.
[[nodiscard]] bool verify_checksum(std::span<const uint8_t> data) noexcept;

} // namespace charon::core
