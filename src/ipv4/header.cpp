// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/ipv4/header.hpp"

#include "charon/core/byte_order.hpp"

namespace charon::ipv4
{

// ── codec ────────────────────────────────────────────────────

core::result<header> parse_header(const std::span<const uint8_t> datagram) noexcept
{
    if (datagram.size() < k_min_header_size)
    {
        return core::error::invalid_length;
    }

    const uint8_t ver_ihl = datagram[0];
    const uint8_t version = static_cast<uint8_t>(ver_ihl >> 4U);
    const uint8_t ihl_words = static_cast<uint8_t>(ver_ihl & 0x0FU);
    if (version != k_version || ihl_words < 5U)
    {
        return core::error::malformed_packet;
    }

    const uint8_t ihl_bytes = static_cast<uint8_t>(ihl_words * 4U);
    if (datagram.size() < static_cast<size_t>(ihl_bytes))
    {
        return core::error::invalid_length;
    }

    // RFC 1122 Section 3.2.1.2: silently discard datagrams with invalid header checksum.
    const bool cksum_ok = (ihl_bytes == k_min_header_size)
                              ? core::verify_checksum_20(datagram.first<k_min_header_size>())
                              : core::verify_checksum(datagram.subspan(0U, ihl_bytes));
    if (!cksum_ok)
    {
        return core::error::bad_checksum;
    }

    const uint16_t total_length = core::load_be16(datagram.subspan<2U, 2U>());
    if (total_length < static_cast<uint16_t>(ihl_bytes))
    {
        return core::error::malformed_packet;
    }
    if (static_cast<size_t>(total_length) > datagram.size())
    {
        return core::error::invalid_length;
    }

    header hdr{};
    hdr.ihl_bytes = ihl_bytes;
    hdr.dscp_ecn = datagram[1];
    hdr.total_length = total_length;
    hdr.identification = core::load_be16(datagram.subspan<4U, 2U>());
    hdr.flags_fragment = core::load_be16(datagram.subspan<6U, 2U>());
    hdr.ttl = datagram[8];
    hdr.proto = datagram[9];
    hdr.checksum = core::load_be16(datagram.subspan<10U, 2U>());
    hdr.src = netif::ipv4_address{core::load_be32(datagram.subspan<12U, 4U>())};
    hdr.dst = netif::ipv4_address{core::load_be32(datagram.subspan<16U, 4U>())};
    return hdr;
}

core::error write_header(const header& hdr, const std::span<uint8_t> out) noexcept
{
    if (out.size() < k_min_header_size)
    {
        return core::error::invalid_length;
    }
    if (hdr.ihl_bytes != k_min_header_size || hdr.total_length < k_min_header_size)
    {
        return core::error::invalid_argument;
    }

    constexpr uint8_t k_ver_ihl = static_cast<uint8_t>((k_version << 4U) | 5U);
    const std::span<uint8_t, k_min_header_size> h = out.first<k_min_header_size>();
    h[0] = k_ver_ihl;
    h[1] = hdr.dscp_ecn;
    core::store_be16(h.subspan<2U, 2U>(), hdr.total_length);
    core::store_be16(h.subspan<4U, 2U>(), hdr.identification);
    core::store_be16(h.subspan<6U, 2U>(), hdr.flags_fragment);
    h[8] = hdr.ttl;
    h[9] = hdr.proto;
    core::store_be32(h.subspan<12U, 4U>(), hdr.src.value);
    core::store_be32(h.subspan<16U, 4U>(), hdr.dst.value);

    // Compute the 20-byte IPv4 header checksum directly from in-register fields.
    // Max sum of 9 x 16-bit words is 9 * 0xFFFF = 0x8FFF7, which cannot overflow uint32_t.
    const uint16_t w0 = static_cast<uint16_t>((static_cast<uint16_t>(k_ver_ihl) << 8U) |
                                              static_cast<uint16_t>(hdr.dscp_ecn));
    const uint16_t w4 = static_cast<uint16_t>((static_cast<uint16_t>(hdr.ttl) << 8U) |
                                              static_cast<uint16_t>(hdr.proto));
    const uint32_t sum = static_cast<uint32_t>(w0) + static_cast<uint32_t>(hdr.total_length) +
                         static_cast<uint32_t>(hdr.identification) +
                         static_cast<uint32_t>(hdr.flags_fragment) + static_cast<uint32_t>(w4) +
                         (hdr.src.value >> 16U) + (hdr.src.value & 0xFFFFU) +
                         (hdr.dst.value >> 16U) + (hdr.dst.value & 0xFFFFU);
    core::store_be16(h.subspan<10U, 2U>(), static_cast<uint16_t>(~core::detail::fold_to_u16(sum)));
    return core::error::ok;
}

void add_pseudo_header(core::checksum_accumulator& acc, const netif::ipv4_address src,
                       const netif::ipv4_address dst, const protocol proto,
                       const uint16_t payload_len) noexcept
{
    acc.add_u32(src.value);
    acc.add_u32(dst.value);
    acc.add_u16(static_cast<uint16_t>(proto));
    acc.add_u16(payload_len);
}

} // namespace charon::ipv4
