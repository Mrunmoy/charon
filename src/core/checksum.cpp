// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/checksum.hpp"

#include <bit>
#include <cstddef>
#include <cstring>

namespace charon::core
{

// ── accumulation ─────────────────────────────────────────────

void checksum_accumulator::add_bytes(const std::span<const uint8_t> data) noexcept
{
    size_t idx = 0;

    // If a previous chunk ended on an odd byte, complete that 16-bit word first.
    if (m_odd_pending && !data.empty())
    {
        m_sum += static_cast<uint32_t>(data[0]);
        m_odd_pending = false;
        idx = 1U;
    }

    // RFC 1071 §2(B): 1's-complement addition is endian-independent. Accumulating 32-bit native
    // words into 64-bit registers needs zero carry branches in the hot loop (cannot overflow until
    // >16 GiB per call) and lets the compiler pipeline/vectorize freely on both x86_64 and ARM.
    const uint8_t* ptr = data.data() + idx;
    size_t remaining = data.size() - idx;

    uint64_t s0 = 0ULL;
    uint64_t s1 = 0ULL;
    const size_t pairs = remaining >> 3U;
    for (size_t i = 0U; i < pairs; ++i)
    {
        uint32_t w0 = 0U;
        uint32_t w1 = 0U;
        std::memcpy(&w0, ptr + (i * 8U), 4U);
        std::memcpy(&w1, ptr + (i * 8U) + 4U, 4U);
        s0 += static_cast<uint64_t>(w0);
        s1 += static_cast<uint64_t>(w1);
    }
    ptr += pairs * 8U;
    remaining &= 7U;

    uint64_t chunk_sum = s0 + s1;
    if (remaining >= 4U)
    {
        uint32_t word = 0U;
        std::memcpy(&word, ptr, 4U);
        chunk_sum += static_cast<uint64_t>(word);
        ptr += 4U;
        remaining -= 4U;
    }

    if (remaining >= 2U)
    {
        uint16_t half = 0U;
        std::memcpy(&half, ptr, 2U);
        chunk_sum += static_cast<uint64_t>(half);
        ptr += 2U;
        remaining -= 2U;
    }

    uint16_t chunk_folded = detail::fold_checksum32(detail::fold_checksum64(chunk_sum));
    if constexpr (std::endian::native == std::endian::little)
    {
        chunk_folded = detail::swap16_checksum(chunk_folded);
    }
    m_sum += static_cast<uint32_t>(chunk_folded);

    if (remaining == 1U)
    {
        // RFC 1071 Section 1: trailing odd octet is high byte of 16-bit word.
        m_sum += static_cast<uint32_t>(*ptr) << 8U;
        m_odd_pending = true;
    }

    m_sum = detail::fold_checksum32(m_sum);
}

// ── free helpers ─────────────────────────────────────────────

uint16_t internet_checksum(const std::span<const uint8_t> data) noexcept
{
    checksum_accumulator acc;
    acc.add_bytes(data);
    return acc.finalize();
}

bool verify_checksum(const std::span<const uint8_t> data) noexcept
{
    return internet_checksum(data) == 0U;
}

} // namespace charon::core
