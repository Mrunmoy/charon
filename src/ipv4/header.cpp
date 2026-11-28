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

    core::byte_reader reader(datagram);
    const core::result<uint8_t> ver_ihl = reader.read_u8();
    if (!ver_ihl)
    {
        return ver_ihl.err();
    }

    const uint8_t version = static_cast<uint8_t>(ver_ihl.value() >> 4U);
    const uint8_t ihl_words = static_cast<uint8_t>(ver_ihl.value() & 0x0FU);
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
    if (!core::verify_checksum(datagram.subspan(0U, ihl_bytes)))
    {
        return core::error::bad_checksum;
    }

    const core::result<uint8_t> dscp_ecn = reader.read_u8();
    if (!dscp_ecn)
    {
        return dscp_ecn.err();
    }
    const core::result<uint16_t> total_length = reader.read_be16();
    if (!total_length)
    {
        return total_length.err();
    }
    if (total_length.value() < static_cast<uint16_t>(ihl_bytes))
    {
        return core::error::malformed_packet;
    }
    if (static_cast<size_t>(total_length.value()) > datagram.size())
    {
        return core::error::invalid_length;
    }

    const core::result<uint16_t> identification = reader.read_be16();
    if (!identification)
    {
        return identification.err();
    }
    const core::result<uint16_t> flags_fragment = reader.read_be16();
    if (!flags_fragment)
    {
        return flags_fragment.err();
    }
    const core::result<uint8_t> ttl = reader.read_u8();
    if (!ttl)
    {
        return ttl.err();
    }
    const core::result<uint8_t> proto = reader.read_u8();
    if (!proto)
    {
        return proto.err();
    }
    const core::result<uint16_t> checksum = reader.read_be16();
    if (!checksum)
    {
        return checksum.err();
    }
    const core::result<uint32_t> src = reader.read_be32();
    if (!src)
    {
        return src.err();
    }
    const core::result<uint32_t> dst = reader.read_be32();
    if (!dst)
    {
        return dst.err();
    }

    header hdr{};
    hdr.ihl_bytes = ihl_bytes;
    hdr.dscp_ecn = dscp_ecn.value();
    hdr.total_length = total_length.value();
    hdr.identification = identification.value();
    hdr.flags_fragment = flags_fragment.value();
    hdr.ttl = ttl.value();
    hdr.proto = proto.value();
    hdr.checksum = checksum.value();
    hdr.src = netif::ipv4_address{src.value()};
    hdr.dst = netif::ipv4_address{dst.value()};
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

    core::byte_writer writer(out);
    constexpr uint8_t k_ver_ihl = static_cast<uint8_t>((k_version << 4U) | 5U);

    core::error err = writer.write_u8(k_ver_ihl);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_u8(hdr.dscp_ecn);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_be16(hdr.total_length);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_be16(hdr.identification);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_be16(hdr.flags_fragment);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_u8(hdr.ttl);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_u8(hdr.proto);
    if (err != core::error::ok)
    {
        return err;
    }
    // Checksum placeholder (offset 10..11) zeroed prior to calculation.
    err = writer.write_be16(0U);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_be32(hdr.src.value);
    if (err != core::error::ok)
    {
        return err;
    }
    err = writer.write_be32(hdr.dst.value);
    if (err != core::error::ok)
    {
        return err;
    }

    const uint16_t cksum = core::internet_checksum(out.subspan(0U, k_min_header_size));
    core::store_be16(out.first<k_min_header_size>().subspan<10U, 2U>(), cksum);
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
