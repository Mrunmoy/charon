// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/icmpv6/message.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"
#include "charon/ipv6/header.hpp"

#include <algorithm>
#include <array>

namespace charon::icmpv6
{

// ── checksum ─────────────────────────────────────────────────

uint16_t compute_checksum(const netif::ipv6_address& src, const netif::ipv6_address& dst,
                          const std::span<const uint8_t> message) noexcept
{
    core::checksum_accumulator acc;
    ipv6::add_pseudo_header(acc, src, dst, static_cast<uint8_t>(ipv6::next_header::icmpv6),
                            static_cast<uint32_t>(message.size()));

    if (message.size() >= k_header_size)
    {
        const std::array<uint8_t, 4> zeroed_hdr = {message[0], message[1], 0U, 0U};
        acc.add_bytes(zeroed_hdr);
        acc.add_bytes(message.subspan(k_header_size));
    }
    else
    {
        acc.add_bytes(message);
    }

    return acc.finalize();
}

bool verify_checksum(const netif::ipv6_address& src, const netif::ipv6_address& dst,
                     const std::span<const uint8_t> message) noexcept
{
    if (message.size() < k_header_size)
    {
        return false;
    }

    core::checksum_accumulator acc;
    ipv6::add_pseudo_header(acc, src, dst, static_cast<uint8_t>(ipv6::next_header::icmpv6),
                            static_cast<uint32_t>(message.size()));
    acc.add_bytes(message);
    return acc.finalize() == 0U;
}

// ── header & options ─────────────────────────────────────────

core::result<header> parse_header(const std::span<const uint8_t> data) noexcept
{
    if (data.size() < k_header_size)
    {
        return core::error::invalid_length;
    }

    header hdr{};
    hdr.type = data[0];
    hdr.code = data[1];
    hdr.checksum = core::load_be16(data.subspan<2U, 2U>());
    return hdr;
}

core::result<ndp_options> parse_ndp_options(const std::span<const uint8_t> opts) noexcept
{
    ndp_options out{};
    size_t pos = 0U;

    while (pos < opts.size())
    {
        if ((opts.size() - pos) < 2U)
        {
            return core::error::invalid_length;
        }
        const uint8_t opt_type = opts[pos];
        const uint8_t len_units = opts[pos + 1U];
        // RFC 4861 Section 4.6: Length == 0 MUST cause the entire NDP packet to be silently
        // discarded.
        if (len_units == 0U)
        {
            return core::error::malformed_packet;
        }
        const size_t opt_bytes = static_cast<size_t>(len_units) * 8U;
        if (opt_bytes > (opts.size() - pos))
        {
            return core::error::invalid_length;
        }

        if (opt_type == static_cast<uint8_t>(ndp_option_type::source_link_layer_addr) &&
            opt_bytes == k_lla_option_size)
        {
            std::copy_n(opts.begin() + static_cast<std::ptrdiff_t>(pos + 2U), 6,
                        out.sllao.octets.begin());
            out.has_sllao = true;
        }
        else if (opt_type == static_cast<uint8_t>(ndp_option_type::target_link_layer_addr) &&
                 opt_bytes == k_lla_option_size)
        {
            std::copy_n(opts.begin() + static_cast<std::ptrdiff_t>(pos + 2U), 6,
                        out.tllao.octets.begin());
            out.has_tllao = true;
        }
        else if (opt_type == static_cast<uint8_t>(ndp_option_type::prefix_information) &&
                 opt_bytes == 32U && !out.has_prefix_info)
        {
            prefix_info_option pio{};
            pio.prefix_len = opts[pos + 2U];
            const uint8_t flags = opts[pos + 3U];
            pio.on_link = (flags & k_pio_flag_on_link) != 0U;
            pio.autonomous = (flags & k_pio_flag_autonomous) != 0U;
            pio.valid_lifetime = core::load_be32(opts.subspan(pos + 4U, 4U).first<4U>());
            pio.preferred_lifetime = core::load_be32(opts.subspan(pos + 8U, 4U).first<4U>());
            std::copy_n(opts.begin() + static_cast<std::ptrdiff_t>(pos + 16U), 16,
                        pio.prefix.octets.begin());
            out.prefix_info = pio;
            out.has_prefix_info = true;
        }
        else if (opt_type == static_cast<uint8_t>(ndp_option_type::mtu) &&
                 opt_bytes == k_lla_option_size)
        {
            out.mtu = core::load_be32(opts.subspan(pos + 4U, 4U).first<4U>());
            out.has_mtu = true;
        }

        pos += opt_bytes;
    }

    return out;
}

core::error write_lla_option(const ndp_option_type type, const netif::mac_address mac,
                             const std::span<uint8_t> out) noexcept
{
    if (type != ndp_option_type::source_link_layer_addr &&
        type != ndp_option_type::target_link_layer_addr)
    {
        return core::error::invalid_argument;
    }
    if (out.size() < k_lla_option_size)
    {
        return core::error::invalid_length;
    }
    out[0] = static_cast<uint8_t>(type);
    out[1] = 1U; // 1 unit = 8 bytes
    std::copy_n(mac.octets.begin(), 6, out.begin() + 2);
    return core::error::ok;
}

} // namespace charon::icmpv6
