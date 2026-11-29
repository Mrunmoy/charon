// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/icmp/packet.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"

namespace charon::icmp
{

// ── file-local ───────────────────────────────────────────────

namespace
{

inline constexpr size_t k_checksum_offset = 2U;
inline constexpr size_t k_id_offset = 4U;
inline constexpr size_t k_seq_offset = 6U;

} // namespace

// ── codec ────────────────────────────────────────────────────

core::error write_message_header(const header& hdr, const std::span<uint8_t> full_message) noexcept
{
    if (full_message.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    const std::span<uint8_t, k_header_size> hdr_bytes = full_message.first<k_header_size>();
    hdr_bytes[0] = hdr.type;
    hdr_bytes[1] = hdr.code;
    core::store_be16(hdr_bytes.subspan<k_checksum_offset, 2U>(), 0U);
    core::store_be16(hdr_bytes.subspan<k_id_offset, 2U>(), hdr.id);
    core::store_be16(hdr_bytes.subspan<k_seq_offset, 2U>(), hdr.seq);

    const uint16_t cksum = core::internet_checksum(full_message);
    core::store_be16(hdr_bytes.subspan<k_checksum_offset, 2U>(), cksum);
    return core::error::ok;
}

} // namespace charon::icmp
