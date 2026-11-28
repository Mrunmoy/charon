// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/ipv6/header.hpp"

#include "charon/core/byte_order.hpp"

#include <algorithm>
#include <array>

namespace charon::ipv6
{

namespace
{

/// @brief Validate TLV options inside a Hop-by-Hop or Destination Options extension header
///        (RFC 8200 Section 4.2).
[[nodiscard]] core::error validate_tlv_options(const std::span<const uint8_t> opts) noexcept
{
    size_t pos = 0U;
    while (pos < opts.size())
    {
        const uint8_t opt_type = opts[pos];
        if (opt_type == 0U)
        {
            // Pad1: single zero byte.
            ++pos;
            continue;
        }
        if ((opts.size() - pos) < 2U)
        {
            return core::error::invalid_length;
        }
        const uint8_t opt_len = opts[pos + 1U];
        const size_t total = 2U + static_cast<size_t>(opt_len);
        if (total > (opts.size() - pos))
        {
            return core::error::invalid_length;
        }
        if (opt_type != 1U) // PadN = 1 is always recognized.
        {
            // RFC 8200 Section 4.2: high 2 bits specify unrecognized option action:
            //   00 = skip and continue
            //   01 = discard silently
            //   10 = discard + ICMPv6 Parameter Problem
            //   11 = discard + ICMPv6 Parameter Problem if dst is not multicast
            const uint8_t action = static_cast<uint8_t>((opt_type >> 6U) & 0x03U);
            if (action != 0U)
            {
                return core::error::unsupported_protocol;
            }
        }
        pos += total;
    }
    return core::error::ok;
}

} // namespace

// ── parse / write ────────────────────────────────────────────

core::result<header> parse_header(const std::span<const uint8_t> data) noexcept
{
    if (data.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    const uint32_t vtf = core::load_be32(data.first<4U>());
    const uint8_t version = static_cast<uint8_t>((vtf >> 28U) & 0x0FU);
    if (version != k_version)
    {
        return core::error::malformed_packet;
    }

    header hdr{};
    hdr.traffic_class = static_cast<uint8_t>((vtf >> 20U) & 0xFFU);
    hdr.flow_label = vtf & 0x000FFFFFU;
    hdr.payload_length = core::load_be16(data.subspan<4U, 2U>());
    hdr.next_hdr = data[6];
    hdr.hop_limit = data[7];

    if ((data.size() - k_header_size) < static_cast<size_t>(hdr.payload_length))
    {
        return core::error::invalid_length;
    }

    std::copy_n(data.begin() + 8, 16, hdr.src.octets.begin());
    std::copy_n(data.begin() + 24, 16, hdr.dst.octets.begin());
    return hdr;
}

core::error write_header(const header& hdr, const std::span<uint8_t> out) noexcept
{
    if (out.size() < k_header_size)
    {
        return core::error::invalid_length;
    }
    if (hdr.flow_label > 0x000FFFFFU)
    {
        return core::error::invalid_argument;
    }

    const uint32_t vtf = (static_cast<uint32_t>(k_version) << 28U) |
                         (static_cast<uint32_t>(hdr.traffic_class) << 20U) |
                         (hdr.flow_label & 0x000FFFFFU);
    core::store_be32(out.first<4U>(), vtf);
    core::store_be16(out.subspan<4U, 2U>(), hdr.payload_length);
    out[6] = hdr.next_hdr;
    out[7] = hdr.hop_limit;
    std::copy_n(hdr.src.octets.begin(), 16, out.begin() + 8);
    std::copy_n(hdr.dst.octets.begin(), 16, out.begin() + 24);
    return core::error::ok;
}

// ── extension headers ────────────────────────────────────────

core::result<parsed_chain> walk_extension_headers(const uint8_t first_next_hdr,
                                                  const std::span<const uint8_t> payload) noexcept
{
    uint8_t cur_nh = first_next_hdr;
    size_t offset = 0U;
    size_t count = 0U;

    while (true)
    {
        if (cur_nh == static_cast<uint8_t>(next_header::hop_by_hop) ||
            cur_nh == static_cast<uint8_t>(next_header::destination_options) ||
            cur_nh == static_cast<uint8_t>(next_header::routing))
        {
            // RFC 8200 Section 4.1: Hop-by-Hop Options MUST only appear immediately after base hdr.
            if (cur_nh == static_cast<uint8_t>(next_header::hop_by_hop) && count > 0U)
            {
                return core::error::malformed_packet;
            }
            if (count >= k_max_extension_headers)
            {
                return core::error::malformed_packet;
            }
            if ((payload.size() - offset) < 8U)
            {
                return core::error::invalid_length;
            }

            const uint8_t next_nh = payload[offset];
            const size_t ext_len = (static_cast<size_t>(payload[offset + 1U]) + 1U) * 8U;
            if (ext_len > (payload.size() - offset))
            {
                return core::error::invalid_length;
            }

            if (cur_nh == static_cast<uint8_t>(next_header::routing))
            {
                // RFC 8200 Section 4.4 / RFC 5095: Reject non-zero Segments Left on unrecognized
                // routing header types (host does not forward source-routed packets).
                const uint8_t segments_left = payload[offset + 3U];
                if (segments_left != 0U)
                {
                    return core::error::unsupported_protocol;
                }
            }
            else
            {
                const core::error opt_err =
                    validate_tlv_options(payload.subspan(offset + 2U, ext_len - 2U));
                if (opt_err != core::error::ok)
                {
                    return opt_err;
                }
            }

            offset += ext_len;
            cur_nh = next_nh;
            ++count;
            continue;
        }

        if (cur_nh == static_cast<uint8_t>(next_header::fragment))
        {
            if (count >= k_max_extension_headers)
            {
                return core::error::malformed_packet;
            }
            if ((payload.size() - offset) < 8U)
            {
                return core::error::invalid_length;
            }
            const uint8_t next_nh = payload[offset];
            const uint16_t off_flags =
                core::load_be16(payload.subspan(offset + 2U, 2U).first<2U>());
            const uint16_t frag_offset = static_cast<uint16_t>((off_flags >> 3U) & 0x1FFFU);
            const bool more_fragments = (off_flags & 0x0001U) != 0U;
            // RFC 6946: Atomic fragments (offset == 0 and M == 0) are processed without reassembly.
            if (frag_offset == 0U && !more_fragments)
            {
                offset += 8U;
                cur_nh = next_nh;
                ++count;
                continue;
            }
            return parsed_chain{cur_nh, offset, true};
        }

        return parsed_chain{cur_nh, offset, false};
    }
}

// ── pseudo-header checksum ───────────────────────────────────

void add_pseudo_header(core::checksum_accumulator& acc, const netif::ipv6_address& src,
                       const netif::ipv6_address& dst, const uint8_t next_hdr,
                       const uint32_t upper_layer_len) noexcept
{
    acc.add_bytes(src.octets);
    acc.add_bytes(dst.octets);

    std::array<uint8_t, 8> tail{};
    core::store_be32(std::span<uint8_t>(tail).first<4U>(), upper_layer_len);
    tail[7] = next_hdr;
    acc.add_bytes(tail);
}

} // namespace charon::ipv6
