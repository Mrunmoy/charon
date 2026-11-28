// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/icmp/packet.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"

namespace charon::icmp
{

// ── codec ────────────────────────────────────────────────────

core::result<header> parse_header(const std::span<const uint8_t> message) noexcept
{
    if (message.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    if (!core::verify_checksum(message))
    {
        return core::error::bad_checksum;
    }

    const std::span<const uint8_t, k_header_size> h = message.first<k_header_size>();
    header hdr{};
    hdr.type = h[0];
    hdr.code = h[1];
    hdr.checksum = core::load_be16(h.subspan<2U, 2U>());
    hdr.id = core::load_be16(h.subspan<4U, 2U>());
    hdr.seq = core::load_be16(h.subspan<6U, 2U>());
    return hdr;
}

core::error write_message_header(const header& hdr, const std::span<uint8_t> full_message) noexcept
{
    if (full_message.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    const std::span<uint8_t, k_header_size> h = full_message.first<k_header_size>();
    h[0] = hdr.type;
    h[1] = hdr.code;
    core::store_be16(h.subspan<2U, 2U>(), 0U);
    core::store_be16(h.subspan<4U, 2U>(), hdr.id);
    core::store_be16(h.subspan<6U, 2U>(), hdr.seq);

    const uint16_t cksum = core::internet_checksum(full_message);
    core::store_be16(h.subspan<2U, 2U>(), cksum);
    return core::error::ok;
}

} // namespace charon::icmp
