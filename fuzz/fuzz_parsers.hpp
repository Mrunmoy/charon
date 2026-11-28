// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file fuzz_parsers.hpp
/// @brief Shared entry point exercising all charon wire parsers on arbitrary byte spans.

#pragma once

#include "charon/arp/packet.hpp"
#include "charon/dhcp/message.hpp"
#include "charon/dns/packet.hpp"
#include "charon/eth/frame.hpp"
#include "charon/http/codec.hpp"
#include "charon/icmpv6/message.hpp"
#include "charon/igmp/igmp_layer.hpp"
#include "charon/ipv4/header.hpp"
#include "charon/ipv6/header.hpp"
#include "charon/netif/address.hpp"
#include "charon/sntp/sntp_client.hpp"
#include "charon/tcp/header.hpp"
#include "charon/udp/header.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::fuzz
{

/// @brief Total number of parser invocations performed by @ref fuzz_all_parsers.
inline constexpr size_t k_parser_count = 15U;

/// @brief Exercise every charon wire parser on arbitrary untrusted byte input.
/// @return Count of parsers that accepted the input (`0..k_parser_count`).
[[nodiscard]] inline size_t fuzz_all_parsers(const std::span<const uint8_t> data) noexcept
{
    const charon::netif::ipv4_address src4 =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address dst4 =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);

    // Every result is inspected (never discarded via (void)) to verify crash/UB freedom.
    size_t ok_count = 0U;

    if (charon::eth::parse_header(data).has_value())
    {
        ++ok_count;
    }
    if (charon::arp::parse_packet(data).has_value())
    {
        ++ok_count;
    }
    if (charon::ipv4::parse_header(data).has_value())
    {
        ++ok_count;
    }
    if (charon::udp::parse_header({src4, dst4}, data).has_value())
    {
        ++ok_count;
    }
    if (charon::tcp::parse_header({src4, dst4}, data).has_value())
    {
        ++ok_count;
    }
    if (charon::dhcp::parse_message(data).has_value())
    {
        ++ok_count;
    }
    if (charon::dns::parse_response(data).has_value())
    {
        ++ok_count;
    }
    const charon::core::result<charon::ipv6::header> v6 = charon::ipv6::parse_header(data);
    if (v6.has_value())
    {
        ++ok_count;
        if (charon::ipv6::walk_extension_headers(v6.value().next_hdr,
                                                 data.subspan(charon::ipv6::k_header_size))
                .has_value())
        {
            ++ok_count;
        }
    }
    if (!data.empty())
    {
        if (charon::ipv6::walk_extension_headers(data[0], data.subspan(1U)).has_value())
        {
            ++ok_count;
        }
    }
    if (charon::icmpv6::parse_header(data).has_value())
    {
        ++ok_count;
    }
    if (charon::icmpv6::parse_ndp_options(data).has_value())
    {
        ++ok_count;
    }
    if (charon::igmp::parse_message(data).has_value())
    {
        ++ok_count;
    }
    if (charon::sntp::parse_packet(data).has_value())
    {
        ++ok_count;
    }
    if (charon::http::parse_response(data).has_value())
    {
        ++ok_count;
    }

    return ok_count;
}

} // namespace charon::fuzz
