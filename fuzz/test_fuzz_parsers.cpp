// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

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

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace
{

/// @brief Exercise every charon wire parser on arbitrary untrusted byte input.
void fuzz_all_parsers(const std::span<const uint8_t> data) noexcept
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
        if (data.size() >= charon::ipv6::k_header_size)
        {
            if (charon::ipv6::walk_extension_headers(v6.value().next_hdr,
                                                     data.subspan(charon::ipv6::k_header_size))
                    .has_value())
            {
                ++ok_count;
            }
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

    // Prevent the optimizer from eliding pure parser calls.
    volatile size_t sink = ok_count;
    if (sink > 1000U)
    {
        FAIL();
    }
}

/// @brief Deterministic xorshift64* PRNG for reproducible fuzz runs in CI.
uint64_t xorshift64(uint64_t& state) noexcept
{
    state ^= state >> 12U;
    state ^= state << 25U;
    state ^= state >> 27U;
    return state * 0x2545F4914F6CDD1DULL;
}

} // namespace

TEST(fuzz_parsers, ten_thousand_mutated_inputs_across_all_wire_parsers)
{
    // Edge-case empty and all-zero / all-FF inputs.
    std::array<uint8_t, 512> buf{};
    fuzz_all_parsers({});
    fuzz_all_parsers(buf);
    buf.fill(0xFFU);
    fuzz_all_parsers(buf);

    // 10,000 deterministic pseudo-random inputs across lengths 0..512.
    uint64_t seed = 0xC0FFEE1234567890ULL;
    for (size_t iter = 0U; iter < 10000U; ++iter)
    {
        const size_t len = static_cast<size_t>(xorshift64(seed) % (buf.size() + 1U));
        for (size_t i = 0U; i < len; ++i)
        {
            buf[i] = static_cast<uint8_t>(xorshift64(seed) & 0xFFU);
        }
        fuzz_all_parsers(std::span<const uint8_t>(buf).first(len));
    }
}
