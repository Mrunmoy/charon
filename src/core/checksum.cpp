// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/checksum.hpp"

#include <bit>
#include <cstddef>
#include <cstring>

namespace charon::core
{

// ── file-local ───────────────────────────────────────────────

namespace
{

/// @brief Sum an even-aligned byte span into a 32-bit host-order 16-bit-word sum.
[[nodiscard]] inline uint32_t sum_bytes_be(const uint8_t* ptr, size_t remaining) noexcept
{
    // RFC 1071 §2(B): 1's-complement addition is endian-independent. Summing 16-bit native words
    // into two independent 32-bit accumulators in <= 64 KiB blocks (max 16384 * 0xFFFF per lane =
    // 0x3FFFC000) cannot overflow uint32_t, breaks the loop-carried dependency chain for 4-lane
    // SSE2 paddd on x86_64, and uses single-cycle 32-bit adds on ARM Cortex-M4.
    constexpr size_t k_max_block_pairs = 16384U;

    uint32_t acc = 0U;
    size_t pairs_left = remaining >> 2U;
    while (pairs_left > 0U)
    {
        const size_t block_pairs =
            (pairs_left > k_max_block_pairs) ? k_max_block_pairs : pairs_left;
        uint32_t s0 = 0U;
        uint32_t s1 = 0U;
        for (size_t i = 0U; i < block_pairs; ++i)
        {
            uint16_t w0 = 0U;
            uint16_t w1 = 0U;
            std::memcpy(&w0, ptr + (i * 4U), 2U);
            std::memcpy(&w1, ptr + (i * 4U) + 2U, 2U);
            s0 += static_cast<uint32_t>(w0);
            s1 += static_cast<uint32_t>(w1);
        }
        acc += static_cast<uint32_t>(detail::fold_to_u16(s0)) +
               static_cast<uint32_t>(detail::fold_to_u16(s1));
        ptr += block_pairs * 4U;
        pairs_left -= block_pairs;
    }

    if ((remaining & 2U) != 0U)
    {
        uint16_t tail_word = 0U;
        std::memcpy(&tail_word, ptr, 2U);
        acc += static_cast<uint32_t>(tail_word);
        ptr += 2U;
    }

    uint16_t folded = detail::fold_to_u16(acc);
    if constexpr (std::endian::native == std::endian::little)
    {
        folded = detail::swap16_checksum(folded);
    }

    uint32_t total = static_cast<uint32_t>(folded);
    if ((remaining & 1U) != 0U)
    {
        // RFC 1071 Section 1: trailing odd octet is high byte of 16-bit word.
        total += static_cast<uint32_t>(*ptr) << 8U;
    }
    return total;
}

} // namespace

// ── accumulation ─────────────────────────────────────────────

void checksum_accumulator::add_bytes(const std::span<const uint8_t> data) noexcept
{
    size_t idx = 0U;

    // If a previous chunk ended on an odd byte, complete that 16-bit word first.
    if (m_odd_pending && !data.empty())
    {
        m_sum += static_cast<uint32_t>(data[0]);
        m_odd_pending = false;
        idx = 1U;
    }

    const size_t remaining = data.size() - idx;
    m_sum += sum_bytes_be(data.data() + idx, remaining);
    if ((remaining & 1U) != 0U)
    {
        m_odd_pending = true;
    }
    m_sum = detail::fold_to_u16(m_sum);
}

// ── free helpers ─────────────────────────────────────────────

uint16_t internet_checksum_seeded(const uint32_t seed_sum,
                                  const std::span<const uint8_t> data) noexcept
{
    const uint32_t body = sum_bytes_be(data.data(), data.size());
    return static_cast<uint16_t>(~detail::fold_to_u16(detail::fold_to_u16(seed_sum) + body));
}

uint16_t internet_checksum(const std::span<const uint8_t> data) noexcept
{
    return internet_checksum_seeded(0U, data);
}

bool verify_checksum(const std::span<const uint8_t> data) noexcept
{
    return internet_checksum_seeded(0U, data) == 0U;
}

} // namespace charon::core
