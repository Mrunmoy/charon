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

    // RFC 894 / IEEE 802.3: values below 0x0600 denote 802.3 payload length, not Ethernet II.
    if (eth_type.value() < k_min_ethertype)
    {
        return core::error::unsupported_protocol;
    }

    std::copy(dst_bytes.value().begin(), dst_bytes.value().end(), hdr.dst.octets.begin());
    std::copy(src_bytes.value().begin(), src_bytes.value().end(), hdr.src.octets.begin());
    hdr.type = eth_type.value();
    return hdr;
}

core::error write_header(const frame_header& header, const std::span<uint8_t> out) noexcept
{
    if (header.type < k_min_ethertype)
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
    return writer.write_be16(header.type);
}

} // namespace charon::eth
