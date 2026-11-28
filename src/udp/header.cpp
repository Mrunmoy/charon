// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/udp/header.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"
#include "charon/ipv4/header.hpp"

#include <limits>

namespace charon::udp
{

uint16_t compute_ipv4_checksum(const ipv4_pseudo_header& pseudo,
                               const std::span<const uint8_t> udp_segment) noexcept
{
    core::checksum_accumulator acc;
    acc.add_u32(pseudo.src.value);
    acc.add_u32(pseudo.dst.value);
    acc.add_u16(static_cast<uint16_t>(ipv4::protocol::udp));
    acc.add_u16(pseudo.udp_length);
    acc.add_bytes(udp_segment);
    return acc.finalize();
}

core::result<header> parse_header(const ipv4_endpoints& endpoints,
                                  const std::span<const uint8_t> udp_segment) noexcept
{
    if (udp_segment.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    header hdr{};
    hdr.src_port = core::load_be16(udp_segment.subspan<0U, 2U>());
    hdr.dst_port = core::load_be16(udp_segment.subspan<2U, 2U>());
    hdr.length = core::load_be16(udp_segment.subspan<4U, 2U>());
    hdr.checksum = core::load_be16(udp_segment.subspan<6U, 2U>());

    if (hdr.length < k_header_size || hdr.length > udp_segment.size())
    {
        return core::error::invalid_length;
    }

    // RFC 768: A transmitted checksum of 0x0000 means the sender omitted the checksum over IPv4.
    if (hdr.checksum != 0U)
    {
        const ipv4_pseudo_header verify_pseudo{endpoints.src, endpoints.dst, hdr.length};
        if (compute_ipv4_checksum(verify_pseudo, udp_segment.first(hdr.length)) != 0U)
        {
            return core::error::bad_checksum;
        }
    }

    return hdr;
}

core::error write_segment_header(const port_pair& ports, const ipv4_endpoints& endpoints,
                                 const std::span<uint8_t> udp_segment) noexcept
{
    if (udp_segment.size() < k_header_size ||
        udp_segment.size() > std::numeric_limits<uint16_t>::max())
    {
        return core::error::invalid_length;
    }

    const uint16_t seg_len = static_cast<uint16_t>(udp_segment.size());
    core::store_be16(udp_segment.subspan<0U, 2U>(), ports.src);
    core::store_be16(udp_segment.subspan<2U, 2U>(), ports.dst);
    core::store_be16(udp_segment.subspan<4U, 2U>(), seg_len);
    core::store_be16(udp_segment.subspan<6U, 2U>(), 0U);

    const ipv4_pseudo_header tx_pseudo{endpoints.src, endpoints.dst, seg_len};
    uint16_t csum = compute_ipv4_checksum(tx_pseudo, udp_segment);
    // RFC 768: If the computed checksum is zero, it is transmitted as all ones (0xFFFF).
    if (csum == 0U)
    {
        csum = 0xFFFFU;
    }
    core::store_be16(udp_segment.subspan<6U, 2U>(), csum);
    return core::error::ok;
}

} // namespace charon::udp
