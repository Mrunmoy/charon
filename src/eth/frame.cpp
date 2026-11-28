// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/eth/frame.hpp"

#include "charon/core/byte_order.hpp"

#include <cstring>

namespace charon::eth
{

// ── codec ────────────────────────────────────────────────────

core::result<frame_header> parse_header(const std::span<const uint8_t> frame) noexcept
{
    if (frame.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    frame_header hdr{};
    const std::span<const uint8_t, k_header_size> base = frame.first<k_header_size>();
    const uint16_t eth_type = core::load_be16(base.subspan<12U, 2U>());

    if (eth_type == static_cast<uint16_t>(ethertype::vlan))
    {
        if (frame.size() < k_vlan_header_size)
        {
            return core::error::invalid_length;
        }
        const std::span<const uint8_t, k_vlan_header_size> vbase =
            frame.first<k_vlan_header_size>();
        const uint16_t tci = core::load_be16(vbase.subspan<14U, 2U>());
        const uint16_t inner_type = core::load_be16(vbase.subspan<16U, 2U>());
        const uint16_t vid = static_cast<uint16_t>(tci & 0x0FFFU);
        if (vid > k_max_vlan_id)
        {
            return core::error::malformed_packet;
        }
        // Single-tag 802.1Q only: reject 802.3 length fields and nested 0x8100 / 0x88A8 QinQ tags.
        if (inner_type < k_min_ethertype || inner_type == static_cast<uint16_t>(ethertype::vlan) ||
            inner_type == 0x88A8U)
        {
            return core::error::unsupported_protocol;
        }
        hdr.has_vlan = true;
        hdr.vlan.vid = vid;
        hdr.vlan.pcp = static_cast<uint8_t>((tci >> 13U) & 0x07U);
        hdr.vlan.dei = ((tci >> 12U) & 0x01U) != 0U;
        hdr.type = inner_type;
    }
    else
    {
        // RFC 894 / IEEE 802.3: values below 0x0600 denote 802.3 payload length, not Ethernet II.
        if (eth_type < k_min_ethertype)
        {
            return core::error::unsupported_protocol;
        }
        hdr.type = eth_type;
    }

    std::memcpy(hdr.dst.octets.data(), base.data(), 6U);
    std::memcpy(hdr.src.octets.data(), base.data() + 6U, 6U);
    return hdr;
}

core::error write_header(const frame_header& header, const std::span<uint8_t> out) noexcept
{
    if (header.type < k_min_ethertype)
    {
        return core::error::invalid_argument;
    }
    if (header.has_vlan && (header.vlan.vid > k_max_vlan_id || header.vlan.pcp > k_max_vlan_pcp))
    {
        return core::error::invalid_argument;
    }

    const size_t needed = header.has_vlan ? k_vlan_header_size : k_header_size;
    if (out.size() < needed)
    {
        return core::error::invalid_length;
    }

    std::memcpy(out.data(), header.dst.octets.data(), 6U);
    std::memcpy(out.data() + 6U, header.src.octets.data(), 6U);
    if (header.has_vlan)
    {
        const std::span<uint8_t, k_vlan_header_size> vout = out.first<k_vlan_header_size>();
        core::store_be16(vout.subspan<12U, 2U>(), static_cast<uint16_t>(ethertype::vlan));
        const uint16_t tci =
            static_cast<uint16_t>((static_cast<uint16_t>(header.vlan.pcp) << 13U) |
                                  (header.vlan.dei ? 0x1000U : 0U) | (header.vlan.vid & 0x0FFFU));
        core::store_be16(vout.subspan<14U, 2U>(), tci);
        core::store_be16(vout.subspan<16U, 2U>(), header.type);
    }
    else
    {
        core::store_be16(out.first<k_header_size>().subspan<12U, 2U>(), header.type);
    }
    return core::error::ok;
}

} // namespace charon::eth
