// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/packet.hpp"

#include "charon/core/byte_order.hpp"

#include <algorithm>

namespace charon::arp
{

// ── codec ────────────────────────────────────────────────────

core::result<packet> parse_packet(const std::span<const uint8_t> payload) noexcept
{
    if (payload.size() < k_packet_size)
    {
        return core::error::invalid_length;
    }

    core::byte_reader reader(payload);

    const core::result<uint16_t> htype = reader.read_be16();
    if (!htype)
    {
        return htype.err();
    }
    const core::result<uint16_t> ptype = reader.read_be16();
    if (!ptype)
    {
        return ptype.err();
    }
    const core::result<uint8_t> hlen = reader.read_u8();
    if (!hlen)
    {
        return hlen.err();
    }
    const core::result<uint8_t> plen = reader.read_u8();
    if (!plen)
    {
        return plen.err();
    }
    const core::result<uint16_t> raw_op = reader.read_be16();
    if (!raw_op)
    {
        return raw_op.err();
    }

    if (htype.value() != k_htype_ethernet || ptype.value() != k_ptype_ipv4 ||
        hlen.value() != k_hlen_ethernet || plen.value() != k_plen_ipv4)
    {
        return core::error::unsupported_protocol;
    }

    if (raw_op.value() != static_cast<uint16_t>(opcode::request) &&
        raw_op.value() != static_cast<uint16_t>(opcode::reply))
    {
        return core::error::malformed_packet;
    }

    packet pkt{};
    pkt.op = static_cast<opcode>(raw_op.value());

    const core::result<std::span<const uint8_t>> sha =
        reader.read_bytes(pkt.sender_mac.octets.size());
    if (!sha)
    {
        return sha.err();
    }
    const core::result<uint32_t> spa = reader.read_be32();
    if (!spa)
    {
        return spa.err();
    }
    const core::result<std::span<const uint8_t>> tha =
        reader.read_bytes(pkt.target_mac.octets.size());
    if (!tha)
    {
        return tha.err();
    }
    const core::result<uint32_t> tpa = reader.read_be32();
    if (!tpa)
    {
        return tpa.err();
    }

    std::copy(sha.value().begin(), sha.value().end(), pkt.sender_mac.octets.begin());
    pkt.sender_ip = netif::ipv4_address{spa.value()};
    std::copy(tha.value().begin(), tha.value().end(), pkt.target_mac.octets.begin());
    pkt.target_ip = netif::ipv4_address{tpa.value()};
    return pkt;
}

core::error write_packet(const packet& pkt, const std::span<uint8_t> out) noexcept
{
    core::byte_writer writer(out);

    core::error err = writer.write_be16(k_htype_ethernet);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_be16(k_ptype_ipv4);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_u8(k_hlen_ethernet);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_u8(k_plen_ipv4);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_be16(static_cast<uint16_t>(pkt.op));
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_bytes(pkt.sender_mac.octets);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_be32(pkt.sender_ip.value);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_bytes(pkt.target_mac.octets);
    if (err != core::error::ok)
    {
        return err;
    }
    return writer.write_be32(pkt.target_ip.value);
}

} // namespace charon::arp
