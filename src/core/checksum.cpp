// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/checksum.hpp"

#include "charon/core/byte_order.hpp"

#include <cstddef>

namespace charon::core
{

// ── file-local ───────────────────────────────────────────────

namespace
{

[[nodiscard]] constexpr uint16_t fold_sum(uint32_t sum) noexcept
{
    while ((sum >> 16U) != 0U)
    {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }
    return static_cast<uint16_t>(sum);
}

} // namespace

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

    while (idx + 1U < data.size())
    {
        m_sum += static_cast<uint32_t>(load_be16(data.data() + idx));
        idx += 2U;
    }

    if (idx < data.size())
    {
        // RFC 1071 Section 1: trailing odd octet is high byte of 16-bit word.
        m_sum += static_cast<uint32_t>(data[idx]) << 8U;
        m_odd_pending = true;
    }
}

void checksum_accumulator::add_u16(const uint16_t value) noexcept
{
    uint8_t bytes[2];
    store_be16(bytes, value);
    add_bytes(bytes);
}

void checksum_accumulator::add_u32(const uint32_t value) noexcept
{
    uint8_t bytes[4];
    store_be32(bytes, value);
    add_bytes(bytes);
}

uint16_t checksum_accumulator::finalize() const noexcept
{
    return static_cast<uint16_t>(~fold_sum(m_sum));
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
