// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file checksum.hpp
/// @brief RFC 1071 Internet checksum computation and incremental accumulation.

#pragma once

#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <span>

namespace charon::core
{

// ── detail ───────────────────────────────────────────────────

namespace detail
{

/// @brief Fold a 32-bit one's-complement sum with end-around carries into 16 bits.
/// @param sum Accumulated 32-bit sum.
/// @return Folded 16-bit one's-complement sum.
[[nodiscard]] constexpr uint16_t fold_to_u16(uint32_t sum) noexcept
{
    sum = (sum & 0xFFFFU) + (sum >> 16U);
    sum = (sum & 0xFFFFU) + (sum >> 16U);
    return static_cast<uint16_t>(sum);
}

/// @brief Fold a 64-bit one's-complement sum with end-around carries into 32 bits.
/// @param sum Accumulated 64-bit sum.
/// @return Folded 32-bit one's-complement sum.
[[nodiscard]] constexpr uint32_t fold_u64_to_u32(const uint64_t sum) noexcept
{
    const uint64_t folded32 = (sum & 0xFFFFFFFFULL) + (sum >> 32U);
    return static_cast<uint32_t>((folded32 & 0xFFFFFFFFULL) + (folded32 >> 32U));
}

/// @brief Swap the two bytes of a 16-bit folded checksum word.
/// @param value 16-bit value to byte-swap.
/// @return Byte-swapped 16-bit value.
[[nodiscard]] constexpr uint16_t swap16_checksum(const uint16_t value) noexcept
{
    return static_cast<uint16_t>((value << 8U) | (value >> 8U));
}

} // namespace detail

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
    void add_u16(const uint16_t value) noexcept
    {
        if (!m_odd_pending)
        {
            m_sum = detail::fold_to_u16(m_sum + static_cast<uint32_t>(value));
            return;
        }
        const std::array<uint8_t, 2> bytes = {
            static_cast<uint8_t>((value >> 8U) & 0xFFU),
            static_cast<uint8_t>(value & 0xFFU),
        };
        add_bytes(bytes);
    }

    /// @brief Accumulate a 32-bit value already in host byte order.
    /// @param value 32-bit unsigned integer to add.
    void add_u32(const uint32_t value) noexcept
    {
        if (!m_odd_pending)
        {
            m_sum = detail::fold_to_u16(m_sum + (value >> 16U) + (value & 0xFFFFU));
            return;
        }
        const std::array<uint8_t, 4> bytes = {
            static_cast<uint8_t>((value >> 24U) & 0xFFU),
            static_cast<uint8_t>((value >> 16U) & 0xFFU),
            static_cast<uint8_t>((value >> 8U) & 0xFFU),
            static_cast<uint8_t>(value & 0xFFU),
        };
        add_bytes(bytes);
    }

    /// @brief Fold carries and return the one's-complement 16-bit checksum.
    /// @return 16-bit Internet checksum in host byte order (ready for @ref store_be16).
    [[nodiscard]] constexpr uint16_t finalize() const noexcept
    {
        return static_cast<uint16_t>(~detail::fold_to_u16(m_sum));
    }

private:
    uint32_t m_sum{0};
    bool m_odd_pending{false};
};

// ── free helpers ─────────────────────────────────────────────

/// @brief Fold a pre-accumulated 32-bit host-order word sum and return its 16-bit one's complement.
/// @param sum Accumulated 32-bit sum of 16-bit host-order words.
/// @return 16-bit Internet checksum in host byte order.
[[nodiscard]] constexpr uint16_t finalize_word_sum(const uint32_t sum) noexcept
{
    return static_cast<uint16_t>(~detail::fold_to_u16(sum));
}

/// @brief Compute the RFC 1071 16-bit Internet checksum over @p data.
/// @param data Input buffer in network byte order.
/// @return 16-bit checksum in host byte order.
[[nodiscard]] uint16_t internet_checksum(std::span<const uint8_t> data) noexcept;

/// @brief Compute the RFC 1071 16-bit Internet checksum over @p data with an initial word sum.
/// @param seed_sum Pre-accumulated 16-bit host-order word sum (e.g. pseudo-header words).
/// @param data Input buffer in network byte order, starting on an even 16-bit boundary.
/// @return 16-bit checksum in host byte order.
[[nodiscard]] uint16_t internet_checksum_seeded(uint32_t seed_sum,
                                                std::span<const uint8_t> data) noexcept;

/// @brief Verify that @p data (including its embedded checksum) sums to zero.
/// @param data Complete header or packet span containing its checksum field.
/// @return True if the checksum is valid.
[[nodiscard]] bool verify_checksum(std::span<const uint8_t> data) noexcept;

/// @brief Fast inline RFC 1071 checksum verification for fixed 20-byte headers (e.g. IPv4).
/// @param header20 Exact 20-byte header span in network byte order.
/// @return True if the header checksum is valid.
[[nodiscard]] inline bool verify_checksum_20(const std::span<const uint8_t, 20> header20) noexcept
{
    uint32_t w0 = 0U;
    uint32_t w1 = 0U;
    uint32_t w2 = 0U;
    uint32_t w3 = 0U;
    uint32_t w4 = 0U;
    std::memcpy(&w0, header20.data(), 4U);
    std::memcpy(&w1, header20.data() + 4U, 4U);
    std::memcpy(&w2, header20.data() + 8U, 4U);
    std::memcpy(&w3, header20.data() + 12U, 4U);
    std::memcpy(&w4, header20.data() + 16U, 4U);
    const uint64_t sum = static_cast<uint64_t>(w0) + static_cast<uint64_t>(w1) +
                         static_cast<uint64_t>(w2) + static_cast<uint64_t>(w3) +
                         static_cast<uint64_t>(w4);
    // The one's-complement sum is byte-order independent (RFC 1071 §2(B)), and a sum of 0xFFFF
    // is byte-swap invariant, so no swap is needed.
    return detail::fold_to_u16(detail::fold_u64_to_u32(sum)) == 0xFFFFU;
}

/// @brief Incrementally update an RFC 1071 checksum when one 16-bit word changes (RFC 1624 Eq. 3).
/// @param old_csum Existing 16-bit checksum in host byte order.
/// @param old_word Previous 16-bit data word in host byte order.
/// @param new_word Replacement 16-bit data word in host byte order.
/// @return Updated 16-bit checksum in host byte order.
[[nodiscard]] constexpr uint16_t checksum_adjust(const uint16_t old_csum, const uint16_t old_word,
                                                 const uint16_t new_word) noexcept
{
    const uint32_t sum = static_cast<uint32_t>(static_cast<uint16_t>(~old_csum)) +
                         static_cast<uint32_t>(static_cast<uint16_t>(~old_word)) +
                         static_cast<uint32_t>(new_word);
    return static_cast<uint16_t>(~detail::fold_to_u16(sum));
}

} // namespace charon::core
