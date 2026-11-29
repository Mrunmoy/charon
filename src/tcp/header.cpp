// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/tcp/header.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"
#include "charon/ipv4/header.hpp"
#include "charon/ipv6/header.hpp"

#include <algorithm>
#include <limits>

namespace charon::tcp
{

// ── file-local ───────────────────────────────────────────────

namespace
{

[[nodiscard]] core::error parse_options(const std::span<const uint8_t> raw_opts,
                                        tcp_options& out) noexcept
{
    size_t pos = 0U;
    while (pos < raw_opts.size())
    {
        const uint8_t kind = raw_opts[pos++];
        if (kind == static_cast<uint8_t>(option_kind::eol))
        {
            return core::error::ok;
        }
        if (kind == static_cast<uint8_t>(option_kind::nop))
        {
            continue;
        }
        if (pos >= raw_opts.size())
        {
            return core::error::malformed_packet;
        }
        const uint8_t len = raw_opts[pos++];
        if (len < 2U || static_cast<size_t>(len - 2U) > (raw_opts.size() - pos))
        {
            return core::error::malformed_packet;
        }

        const size_t val_len = static_cast<size_t>(len - 2U);
        const std::span<const uint8_t> val = raw_opts.subspan(pos, val_len);
        pos += val_len;

        switch (static_cast<option_kind>(kind))
        {
            case option_kind::mss:
                if (len != 4U)
                {
                    return core::error::malformed_packet;
                }
                out.has_mss = true;
                out.mss = core::load_be16(val.first<2U>());
                break;
            case option_kind::window_scale:
                if (len != 3U)
                {
                    return core::error::malformed_packet;
                }
                out.has_window_scale = true;
                // RFC 7323 Section 2.3: Shift counts > 14 MUST be silently limited to 14.
                out.window_scale = std::min(val[0], k_max_window_scale);
                break;
            case option_kind::sack_permitted:
                if (len != 2U)
                {
                    return core::error::malformed_packet;
                }
                out.sack_permitted = true;
                break;
            case option_kind::sack:
                if (val_len == 0U || (val_len % 8U) != 0U)
                {
                    return core::error::malformed_packet;
                }
                for (size_t off = 0U; off + 8U <= val_len && out.sack_count < k_max_sack_blocks;
                     off += 8U)
                {
                    const uint32_t left = core::load_be32(val.subspan(off, 4U).first<4U>());
                    const uint32_t right = core::load_be32(val.subspan(off + 4U, 4U).first<4U>());
                    out.sack_blocks[out.sack_count++] = sack_block{left, right};
                }
                break;
            case option_kind::timestamps:
                if (len != 10U)
                {
                    return core::error::malformed_packet;
                }
                out.has_timestamps = true;
                out.ts_val = core::load_be32(val.subspan<0U, 4U>());
                out.ts_ecr = core::load_be32(val.subspan<4U, 4U>());
                break;
            default:
                // RFC 9293 Section 3.1: Unknown options with valid length are ignored.
                break;
        }
    }
    return core::error::ok;
}

[[nodiscard]] size_t raw_options_size(const tcp_options& opts) noexcept
{
    size_t n = 0U;
    if (opts.has_mss)
    {
        n += 4U;
    }
    if (opts.has_window_scale)
    {
        n += 3U;
    }
    if (opts.sack_permitted)
    {
        n += 2U;
    }
    if (opts.has_timestamps)
    {
        n += 10U;
    }
    if (opts.sack_count > 0U)
    {
        const size_t blocks = std::min<size_t>(opts.sack_count, k_max_sack_blocks);
        n += 2U + (blocks * 8U);
    }
    return n;
}

} // namespace

// ── checksum & options helpers ───────────────────────────────

uint16_t compute_ipv4_checksum(const ipv4_endpoints& endpoints,
                               const std::span<const uint8_t> tcp_segment) noexcept
{
    const uint32_t seed = ipv4::pseudo_header_sum(endpoints.src, endpoints.dst, ipv4::protocol::tcp,
                                                  static_cast<uint16_t>(tcp_segment.size()));
    return core::internet_checksum_seeded(seed, tcp_segment);
}

uint16_t compute_ipv6_checksum(const ipv6_endpoints& endpoints,
                               const std::span<const uint8_t> tcp_segment) noexcept
{
    core::checksum_accumulator acc;
    ipv6::add_pseudo_header(acc, endpoints.src, endpoints.dst,
                            static_cast<uint8_t>(ipv6::next_header::tcp),
                            static_cast<uint32_t>(tcp_segment.size()));
    acc.add_bytes(tcp_segment);
    return acc.finalize();
}

size_t encoded_options_size(const tcp_options& opts) noexcept
{
    const size_t raw = raw_options_size(opts);
    // Round up to a 4-byte boundary.
    return (raw + 3U) & ~size_t{3U};
}

// ── segment header codec ─────────────────────────────────────

namespace
{

[[nodiscard]] core::result<header> parse_header_verified(const std::span<const uint8_t> tcp_segment,
                                                         const size_t header_len) noexcept
{
    header hdr{};
    hdr.src_port = core::load_be16(tcp_segment.subspan<0U, 2U>());
    hdr.dst_port = core::load_be16(tcp_segment.subspan<2U, 2U>());
    hdr.seq_num = core::load_be32(tcp_segment.subspan<4U, 4U>());
    hdr.ack_num = core::load_be32(tcp_segment.subspan<8U, 4U>());
    hdr.header_bytes = static_cast<uint8_t>(header_len);
    hdr.flags = tcp_segment[13];
    hdr.window = core::load_be16(tcp_segment.subspan<14U, 2U>());
    hdr.checksum = core::load_be16(tcp_segment.subspan<16U, 2U>());
    hdr.urgent_ptr = core::load_be16(tcp_segment.subspan<18U, 2U>());

    if (header_len > k_min_header_size)
    {
        const core::error opt_err = parse_options(
            tcp_segment.subspan(k_min_header_size, header_len - k_min_header_size), hdr.options);
        if (opt_err != core::error::ok)
        {
            return opt_err;
        }
    }

    return hdr;
}

[[nodiscard]] core::result<size_t>
write_header_fields(const header& hdr, const std::span<uint8_t> tcp_segment) noexcept
{
    const size_t opt_len = encoded_options_size(hdr.options);
    if (opt_len > k_max_options_size)
    {
        return core::error::invalid_length;
    }

    const size_t header_len = k_min_header_size + opt_len;
    if (tcp_segment.size() < header_len ||
        tcp_segment.size() > std::numeric_limits<uint16_t>::max())
    {
        return core::error::invalid_length;
    }

    core::store_be16(tcp_segment.subspan<0U, 2U>(), hdr.src_port);
    core::store_be16(tcp_segment.subspan<2U, 2U>(), hdr.dst_port);
    core::store_be32(tcp_segment.subspan<4U, 4U>(), hdr.seq_num);
    core::store_be32(tcp_segment.subspan<8U, 4U>(), hdr.ack_num);
    tcp_segment[12] = static_cast<uint8_t>((header_len / 4U) << 4U);
    tcp_segment[13] = hdr.flags;
    core::store_be16(tcp_segment.subspan<14U, 2U>(), hdr.window);
    core::store_be16(tcp_segment.subspan<16U, 2U>(), 0U);
    core::store_be16(tcp_segment.subspan<18U, 2U>(), hdr.urgent_ptr);

    if (opt_len > 0U)
    {
        size_t pos = k_min_header_size;
        if (hdr.options.has_mss)
        {
            tcp_segment[pos++] = static_cast<uint8_t>(option_kind::mss);
            tcp_segment[pos++] = 4U;
            core::store_be16(tcp_segment.subspan(pos, 2U).first<2U>(), hdr.options.mss);
            pos += 2U;
        }
        if (hdr.options.has_window_scale)
        {
            tcp_segment[pos++] = static_cast<uint8_t>(option_kind::window_scale);
            tcp_segment[pos++] = 3U;
            tcp_segment[pos++] = std::min(hdr.options.window_scale, k_max_window_scale);
        }
        if (hdr.options.sack_permitted)
        {
            tcp_segment[pos++] = static_cast<uint8_t>(option_kind::sack_permitted);
            tcp_segment[pos++] = 2U;
        }
        if (hdr.options.has_timestamps)
        {
            tcp_segment[pos++] = static_cast<uint8_t>(option_kind::timestamps);
            tcp_segment[pos++] = 10U;
            core::store_be32(tcp_segment.subspan(pos, 4U).first<4U>(), hdr.options.ts_val);
            pos += 4U;
            core::store_be32(tcp_segment.subspan(pos, 4U).first<4U>(), hdr.options.ts_ecr);
            pos += 4U;
        }
        if (hdr.options.sack_count > 0U)
        {
            const size_t blocks = std::min<size_t>(hdr.options.sack_count, k_max_sack_blocks);
            tcp_segment[pos++] = static_cast<uint8_t>(option_kind::sack);
            tcp_segment[pos++] = static_cast<uint8_t>(2U + (blocks * 8U));
            for (size_t i = 0U; i < blocks; ++i)
            {
                core::store_be32(tcp_segment.subspan(pos, 4U).first<4U>(),
                                 hdr.options.sack_blocks[i].left_edge);
                pos += 4U;
                core::store_be32(tcp_segment.subspan(pos, 4U).first<4U>(),
                                 hdr.options.sack_blocks[i].right_edge);
                pos += 4U;
            }
        }

        // Pad remaining option bytes with EOL (0x00) to the 4-byte boundary.
        while (pos < header_len)
        {
            tcp_segment[pos++] = static_cast<uint8_t>(option_kind::eol);
        }
    }

    return header_len;
}

} // namespace

core::result<header> parse_header(const ipv4_endpoints& endpoints,
                                  const std::span<const uint8_t> tcp_segment) noexcept
{
    if (tcp_segment.size() < k_min_header_size ||
        tcp_segment.size() > std::numeric_limits<uint16_t>::max())
    {
        return core::error::invalid_length;
    }

    const uint8_t data_offset_words = static_cast<uint8_t>(tcp_segment[12] >> 4U);
    const size_t header_len = static_cast<size_t>(data_offset_words) * 4U;
    if (header_len < k_min_header_size || header_len > tcp_segment.size())
    {
        return core::error::invalid_length;
    }

    if (compute_ipv4_checksum(endpoints, tcp_segment) != 0U)
    {
        return core::error::bad_checksum;
    }

    return parse_header_verified(tcp_segment, header_len);
}

core::result<header> parse_header(const ipv6_endpoints& endpoints,
                                  const std::span<const uint8_t> tcp_segment) noexcept
{
    if (tcp_segment.size() < k_min_header_size ||
        tcp_segment.size() > std::numeric_limits<uint16_t>::max())
    {
        return core::error::invalid_length;
    }

    const uint8_t data_offset_words = static_cast<uint8_t>(tcp_segment[12] >> 4U);
    const size_t header_len = static_cast<size_t>(data_offset_words) * 4U;
    if (header_len < k_min_header_size || header_len > tcp_segment.size())
    {
        return core::error::invalid_length;
    }

    if (compute_ipv6_checksum(endpoints, tcp_segment) != 0U)
    {
        return core::error::bad_checksum;
    }

    return parse_header_verified(tcp_segment, header_len);
}

core::result<size_t> write_segment_header(const header& hdr, const ipv4_endpoints& endpoints,
                                          const std::span<uint8_t> tcp_segment) noexcept
{
    const core::result<size_t> header_len = write_header_fields(hdr, tcp_segment);
    if (!header_len.has_value())
    {
        return header_len.err();
    }
    const uint16_t csum = compute_ipv4_checksum(endpoints, tcp_segment);
    core::store_be16(tcp_segment.subspan<16U, 2U>(), csum);
    return header_len.value();
}

core::result<size_t> write_segment_header(const header& hdr, const ipv6_endpoints& endpoints,
                                          const std::span<uint8_t> tcp_segment) noexcept
{
    const core::result<size_t> header_len = write_header_fields(hdr, tcp_segment);
    if (!header_len.has_value())
    {
        return header_len.err();
    }
    const uint16_t csum = compute_ipv6_checksum(endpoints, tcp_segment);
    core::store_be16(tcp_segment.subspan<16U, 2U>(), csum);
    return header_len.value();
}

} // namespace charon::tcp
