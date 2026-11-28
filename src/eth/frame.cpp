// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/eth/frame.hpp"

#include "charon/core/byte_order.hpp"

#include <algorithm>

namespace charon::eth
{

// ── codec ────────────────────────────────────────────────────

core::result<frame_header> parse_header(const std::span<const uint8_t> frame) noexcept
{
    frame_header hdr{};
    constexpr size_t k_mac_len = hdr.dst.octets.size();

    core::byte_reader reader(frame);
    core::result<std::span<const uint8_t>> dst_bytes = reader.read_bytes(k_mac_len);
    if (!dst_bytes)
    {
        return dst_bytes.err();
    }
    core::result<std::span<const uint8_t>> src_bytes = reader.read_bytes(k_mac_len);
    if (!src_bytes)
    {
        return src_bytes.err();
    }
    core::result<uint16_t> eth_type = reader.read_be16();
    if (!eth_type)
    {
        return eth_type.err();
    }

    if (eth_type.value() == static_cast<uint16_t>(ethertype::vlan))
    {
        core::result<uint16_t> tci = reader.read_be16();
        if (!tci)
        {
            return tci.err();
        }
        core::result<uint16_t> inner_type = reader.read_be16();
        if (!inner_type)
        {
            return inner_type.err();
        }
        const uint16_t vid = static_cast<uint16_t>(tci.value() & 0x0FFFU);
        if (vid > k_max_vlan_id)
        {
            return core::error::malformed_packet;
        }
        // Single-tag 802.1Q only: reject 802.3 length fields and nested 0x8100 / 0x88A8 QinQ tags.
        if (inner_type.value() < k_min_ethertype ||
            inner_type.value() == static_cast<uint16_t>(ethertype::vlan) ||
            inner_type.value() == 0x88A8U)
        {
            return core::error::unsupported_protocol;
        }
        hdr.has_vlan = true;
        hdr.vlan.vid = vid;
        hdr.vlan.pcp = static_cast<uint8_t>((tci.value() >> 13U) & 0x07U);
        hdr.vlan.dei = ((tci.value() >> 12U) & 0x01U) != 0U;
        hdr.type = inner_type.value();
    }
    else
    {
        // RFC 894 / IEEE 802.3: values below 0x0600 denote 802.3 payload length, not Ethernet II.
        if (eth_type.value() < k_min_ethertype)
        {
            return core::error::unsupported_protocol;
        }
        hdr.type = eth_type.value();
    }

    std::copy(dst_bytes.value().begin(), dst_bytes.value().end(), hdr.dst.octets.begin());
    std::copy(src_bytes.value().begin(), src_bytes.value().end(), hdr.src.octets.begin());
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

    core::byte_writer writer(out);
    core::error err = writer.write_bytes(header.dst.octets);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_bytes(header.src.octets);
    if (err != core::error::ok)
    {
        return err;
    }
    if (header.has_vlan)
    {
        err = writer.write_be16(static_cast<uint16_t>(ethertype::vlan));
        if (err != core::error::ok)
        {
            return err;
        }
        const uint16_t tci =
            static_cast<uint16_t>((static_cast<uint16_t>(header.vlan.pcp) << 13U) |
                                  (header.vlan.dei ? 0x1000U : 0U) | (header.vlan.vid & 0x0FFFU));
        err = writer.write_be16(tci);
        if (err != core::error::ok)
        {
            return err;
        }
    }
    return writer.write_be16(header.type);
}

} // namespace charon::eth
