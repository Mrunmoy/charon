// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/checksum.hpp"
#include "fuzz_parsers.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

namespace
{

/// @brief Deterministic xorshift64* PRNG for reproducible fuzz runs in CI.
uint64_t xorshift64(uint64_t& state) noexcept
{
    state ^= state >> 12U;
    state ^= state << 25U;
    state ^= state >> 27U;
    return state * 0x2545F4914F6CDD1DULL;
}

/// @brief Recompute IPv4 header checksum in-place if buffer is at least 20 bytes.
void fixup_ipv4_checksum(std::span<uint8_t> pkt) noexcept
{
    if (pkt.size() < 20U)
    {
        return;
    }
    const size_t ihl = static_cast<size_t>(pkt[0] & 0x0FU) * 4U;
    if (ihl < 20U || ihl > pkt.size())
    {
        return;
    }
    pkt[10] = 0U;
    pkt[11] = 0U;
    const uint16_t csum = charon::core::internet_checksum(pkt.first(ihl));
    pkt[10] = static_cast<uint8_t>((csum >> 8U) & 0xFFU);
    pkt[11] = static_cast<uint8_t>(csum & 0xFFU);
}

/// @brief Recompute IPv4 pseudo-header transport checksum (UDP or TCP) in-place.
void fixup_l4_checksum(std::span<uint8_t> pkt, const uint8_t proto, const size_t csum_off) noexcept
{
    if (pkt.size() < csum_off + 2U)
    {
        return;
    }
    pkt[csum_off] = 0U;
    pkt[csum_off + 1U] = 0U;
    const std::array<uint8_t, 12> pseudo = {
        10U,
        0U,
        0U,
        1U,
        10U,
        0U,
        0U,
        2U,
        0U,
        proto,
        static_cast<uint8_t>((pkt.size() >> 8U) & 0xFFU),
        static_cast<uint8_t>(pkt.size() & 0xFFU),
    };
    charon::core::checksum_accumulator acc;
    acc.add_bytes(pseudo);
    acc.add_bytes(pkt);
    const uint16_t csum = acc.finalize();
    pkt[csum_off] = static_cast<uint8_t>((csum >> 8U) & 0xFFU);
    pkt[csum_off + 1U] = static_cast<uint8_t>(csum & 0xFFU);
}

/// @brief Build valid protocol seeds so mutations reach deep option/body/compression branches.
std::vector<std::vector<uint8_t>> build_seed_corpus()
{
    std::vector<std::vector<uint8_t>> seeds;

    // 1. Valid IPv4 header + payload.
    {
        std::vector<uint8_t> v4 = {0x45U, 0x00U, 0x00U, 0x1CU, 0x12U, 0x34U, 0x00U,
                                   0x00U, 0x40U, 0x11U, 0x00U, 0x00U, 10U,   0U,
                                   0U,    1U,    10U,   0U,    0U,    2U,    1U,
                                   2U,    3U,    4U,    5U,    6U,    7U,    8U};
        fixup_ipv4_checksum(v4);
        seeds.push_back(v4);
    }

    // 2. Valid TCP segment with MSS + NOP + Window Scale options.
    {
        std::vector<uint8_t> tcp = {0x04U, 0xD2U, 0x00U, 0x50U, 0x00U, 0x00U, 0x00U,
                                    0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x70U, 0x02U,
                                    0x10U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U,
                                    0x04U, 0x05U, 0xB4U, 0x01U, 0x03U, 0x03U, 0x02U};
        fixup_l4_checksum(tcp, 6U, 16U);
        seeds.push_back(tcp);
    }

    // 3. Valid UDP datagram.
    {
        std::vector<uint8_t> udp = {0x13U, 0x88U, 0x00U, 0x35U, 0x00U, 0x0CU,
                                    0x00U, 0x00U, 0xAAU, 0xBBU, 0xCCU, 0xDDU};
        fixup_l4_checksum(udp, 17U, 6U);
        seeds.push_back(udp);
    }

    // 4. Valid DHCPv4 OFFER with magic cookie (0x63825363) and options.
    {
        std::vector<uint8_t> dhcp(260U, 0U);
        dhcp[0] = 2U; // BOOTREPLY
        dhcp[1] = 1U; // Ethernet
        dhcp[2] = 6U; // HLEN
        dhcp[236] = 0x63U;
        dhcp[237] = 0x82U;
        dhcp[238] = 0x53U;
        dhcp[239] = 0x63U;
        // Option 53: DHCP Offer, Option 1: Subnet Mask, Option 51: Lease Time, Option 255: End.
        const std::array<uint8_t, 16> opts = {53U, 1U,  2U, 1U, 4U, 255U,  255U,  255U,
                                              0U,  51U, 4U, 0U, 0U, 0x0EU, 0x10U, 255U};
        std::copy(opts.begin(), opts.end(), dhcp.begin() + 240);
        seeds.push_back(dhcp);
    }

    // 5. Valid DNS response with compressed A-record answer (pointer 0xC0 0x0C).
    {
        std::vector<uint8_t> dns = {0x12U, 0x34U, 0x81U, 0x80U, 0x00U, 0x01U, 0x00U, 0x01U, 0x00U,
                                    0x00U, 0x00U, 0x00U, 0x04U, 't',   'e',   's',   't',   0x03U,
                                    'c',   'o',   'm',   0x00U, 0x00U, 0x01U, 0x00U, 0x01U, 0xC0U,
                                    0x0CU, 0x00U, 0x01U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x3CU,
                                    0x00U, 0x04U, 93U,   184U,  216U,  34U};
        seeds.push_back(dns);
    }

    // 6. Valid IPv6 header + Hop-by-Hop + Fragment extension headers.
    {
        std::vector<uint8_t> v6(56U, 0U);
        v6[0] = 0x60U; // Version 6
        v6[5] = 16U;   // Payload length
        v6[6] = 0U;    // Hop-by-Hop next header
        v6[7] = 64U;   // Hop limit
        v6[8] = 0xFEU;
        v6[9] = 0x80U;
        v6[23] = 1U;
        v6[24] = 0xFEU;
        v6[25] = 0x80U;
        v6[39] = 2U;
        // Hop-by-Hop (8 bytes) -> Fragment (44) -> ICMPv6 (58).
        v6[40] = 44U;
        v6[41] = 0U;
        v6[48] = 58U;
        seeds.push_back(v6);
    }

    // 7. Valid NDP options (SLLA + MTU + Prefix Info).
    {
        std::vector<uint8_t> ndp = {
            1U,    1U,    0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, // SLLA
            5U,    1U,    0x00U, 0x00U, 0x00U, 0x00U, 0x05U, 0xDCU, // MTU 1500
            3U,    4U,    64U,   0xC0U, 0x00U, 0x00U, 0x0EU, 0x10U, // Prefix Info (32 bytes)
            0x00U, 0x00U, 0x07U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x20U, 0x01U, 0x0DU, 0xB8U,
            0U,    0U,    0U,    0U,    0U,    0U,    0U,    0U,    0U,    0U,    0U,    0U};
        seeds.push_back(ndp);
    }

    // 8. Valid IGMPv2 Membership Query with checksum.
    {
        std::vector<uint8_t> igmp = {0x11U, 0x64U, 0x00U, 0x00U, 224U, 0U, 0U, 1U};
        const uint16_t csum = charon::core::internet_checksum(igmp);
        igmp[2] = static_cast<uint8_t>((csum >> 8U) & 0xFFU);
        igmp[3] = static_cast<uint8_t>(csum & 0xFFU);
        seeds.push_back(igmp);
    }

    // 9. Valid HTTP/1.1 response with Content-Length.
    {
        const char* const raw =
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
        const size_t len = std::strlen(raw);
        std::vector<uint8_t> http(len);
        std::memcpy(http.data(), raw, len);
        seeds.push_back(http);
    }

    // 10. Valid HTTP/1.1 response with Transfer-Encoding: chunked.
    {
        const char* const raw =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        const size_t len = std::strlen(raw);
        std::vector<uint8_t> http(len);
        std::memcpy(http.data(), raw, len);
        seeds.push_back(http);
    }

    return seeds;
}

} // namespace

TEST(fuzz_parsers, structure_aware_seed_mutations_reach_deep_parser_paths)
{
    const std::vector<std::vector<uint8_t>> seeds = build_seed_corpus();
    ASSERT_FALSE(seeds.empty());

    // First verify every unmutated seed is accepted by at least one parser.
    size_t total_seed_accepts = 0U;
    for (const std::vector<uint8_t>& seed : seeds)
    {
        const size_t ok = charon::fuzz::fuzz_all_parsers(seed);
        EXPECT_LE(ok, charon::fuzz::k_parser_count);
        total_seed_accepts += ok;
    }
    EXPECT_GE(total_seed_accepts, seeds.size());

    // Mutate each seed 500 times (bit flips, byte overwrites, truncations, checksum fixups).
    uint64_t prng = 0x5EEDCAFE12345678ULL;
    for (size_t s = 0U; s < seeds.size(); ++s)
    {
        for (size_t iter = 0U; iter < 500U; ++iter)
        {
            std::vector<uint8_t> mutated = seeds[s];
            const size_t mutations = 1U + static_cast<size_t>(xorshift64(prng) % 4U);
            for (size_t m = 0U; m < mutations && !mutated.empty(); ++m)
            {
                const size_t pos = static_cast<size_t>(xorshift64(prng) % mutated.size());
                const uint64_t op = xorshift64(prng) % 3U;
                if (op == 0U)
                {
                    mutated[pos] ^= static_cast<uint8_t>(1U << (xorshift64(prng) % 8U));
                }
                else if (op == 1U)
                {
                    mutated[pos] = static_cast<uint8_t>(xorshift64(prng) & 0xFFU);
                }
                else
                {
                    mutated.resize(pos);
                }
            }

            // Recompute checksums on IPv4/TCP/UDP/IGMP seeds half the time so mutations bypass
            // early checksum rejection and reach option/header parsing.
            if ((iter & 1U) == 0U)
            {
                if (s == 0U)
                {
                    fixup_ipv4_checksum(mutated);
                }
                else if (s == 1U)
                {
                    fixup_l4_checksum(mutated, 6U, 16U);
                }
                else if (s == 2U)
                {
                    fixup_l4_checksum(mutated, 17U, 6U);
                }
                else if (s == 7U && mutated.size() >= 8U)
                {
                    mutated[2] = 0U;
                    mutated[3] = 0U;
                    const uint16_t csum = charon::core::internet_checksum(mutated);
                    mutated[2] = static_cast<uint8_t>((csum >> 8U) & 0xFFU);
                    mutated[3] = static_cast<uint8_t>(csum & 0xFFU);
                }
            }

            const size_t ok = charon::fuzz::fuzz_all_parsers(mutated);
            EXPECT_LE(ok, charon::fuzz::k_parser_count);
        }
    }
}

TEST(fuzz_parsers, ten_thousand_random_inputs_across_all_wire_parsers)
{
    // Edge-case empty and all-zero / all-FF inputs.
    std::array<uint8_t, 512> buf{};
    EXPECT_LE(charon::fuzz::fuzz_all_parsers({}), charon::fuzz::k_parser_count);
    EXPECT_LE(charon::fuzz::fuzz_all_parsers(buf), charon::fuzz::k_parser_count);
    buf.fill(0xFFU);
    EXPECT_LE(charon::fuzz::fuzz_all_parsers(buf), charon::fuzz::k_parser_count);

    // 10,000 deterministic pseudo-random inputs across lengths 0..512.
    uint64_t seed = 0xC0FFEE1234567890ULL;
    for (size_t iter = 0U; iter < 10000U; ++iter)
    {
        const size_t len = static_cast<size_t>(xorshift64(seed) % (buf.size() + 1U));
        for (size_t i = 0U; i < len; ++i)
        {
            buf[i] = static_cast<uint8_t>(xorshift64(seed) & 0xFFU);
        }
        const size_t ok = charon::fuzz::fuzz_all_parsers(std::span<const uint8_t>(buf).first(len));
        EXPECT_LE(ok, charon::fuzz::k_parser_count);
    }
}
