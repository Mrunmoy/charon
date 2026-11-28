// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/checksum.hpp"
#include "charon/ipv6/header.hpp"
#include "charon/netif/address.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>

TEST(ipv6_address, eui64_solicited_node_multicast_mac_and_predicates)
{
    const charon::netif::mac_address mac{{0x02U, 0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU}};
    const charon::netif::ipv6_address ll = charon::netif::ipv6_address::from_eui64_link_local(mac);

    EXPECT_TRUE(ll.is_link_local());
    EXPECT_FALSE(ll.is_multicast());
    EXPECT_FALSE(ll.is_unspecified());
    EXPECT_FALSE(ll.is_loopback());

    // U/L bit inverted: 0x02 ^ 0x02 == 0x00.
    EXPECT_EQ(ll.octets[0], 0xFEU);
    EXPECT_EQ(ll.octets[1], 0x80U);
    EXPECT_EQ(ll.octets[8], 0x00U);
    EXPECT_EQ(ll.octets[9], 0xAAU);
    EXPECT_EQ(ll.octets[10], 0xBBU);
    EXPECT_EQ(ll.octets[11], 0xFFU);
    EXPECT_EQ(ll.octets[12], 0xFEU);
    EXPECT_EQ(ll.octets[13], 0xCCU);
    EXPECT_EQ(ll.octets[14], 0xDDU);
    EXPECT_EQ(ll.octets[15], 0xEEU);

    // Solicited-node multicast ff02::1:ffcc:ddee and Ethernet MAC 33:33:ff:cc:dd:ee.
    const charon::netif::ipv6_address sn = ll.solicited_node_multicast();
    EXPECT_TRUE(sn.is_multicast());
    EXPECT_TRUE(sn.is_solicited_node_multicast());
    EXPECT_EQ(sn.octets[13], 0xCCU);
    EXPECT_EQ(sn.octets[14], 0xDDU);
    EXPECT_EQ(sn.octets[15], 0xEEU);

    const charon::netif::mac_address mmac = sn.multicast_mac();
    const charon::netif::mac_address expected_mac{{0x33U, 0x33U, 0xFFU, 0xCCU, 0xDDU, 0xEEU}};
    EXPECT_EQ(mmac, expected_mac);

    // Prefix matching including non-byte-aligned prefix length.
    charon::netif::ipv6_address a{};
    a.octets = {0x20U, 0x01U, 0x0DU, 0xB8U, 0x00U, 0x00U, 0x00U, 0x00U,
                0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U};
    charon::netif::ipv6_address b = a;
    b.octets[7] = 0x0FU;
    EXPECT_TRUE(a.same_prefix(b, 60U));
    EXPECT_FALSE(a.same_prefix(b, 64U));
}

TEST(ipv6_header, round_trip_pseudo_header_and_validation)
{
    charon::ipv6::header hdr{};
    hdr.traffic_class = 0x2AU;
    hdr.flow_label = 0xABCDEU;
    hdr.payload_length = 4U;
    hdr.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::icmpv6);
    hdr.hop_limit = 255U;
    hdr.src = charon::netif::ipv6_address::loopback();
    hdr.dst = charon::netif::ipv6_address::all_nodes_link_local();

    std::array<uint8_t, charon::ipv6::k_header_size + 4U> buf{};
    ASSERT_EQ(charon::ipv6::write_header(hdr, buf), charon::core::error::ok);
    buf[40] = 0xDEU;
    buf[41] = 0xADU;
    buf[42] = 0xBEU;
    buf[43] = 0xEFU;

    const charon::core::result<charon::ipv6::header> parsed = charon::ipv6::parse_header(buf);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value(), hdr);

    // Reject truncated buffer, wrong version, and oversized flow_label.
    EXPECT_EQ(charon::ipv6::parse_header(std::span<const uint8_t>(buf).first(39U)).err(),
              charon::core::error::invalid_length);
    EXPECT_EQ(charon::ipv6::parse_header(std::span<const uint8_t>(buf).first(42U)).err(),
              charon::core::error::invalid_length);

    buf[0] = 0x40U; // IPv4 version
    EXPECT_EQ(charon::ipv6::parse_header(buf).err(), charon::core::error::malformed_packet);

    hdr.flow_label = 0x100000U;
    EXPECT_EQ(charon::ipv6::write_header(hdr, buf), charon::core::error::invalid_argument);

    // Pseudo-header checksum is deterministic and non-zero.
    charon::core::checksum_accumulator acc;
    charon::ipv6::add_pseudo_header(acc, hdr.src, hdr.dst, hdr.next_hdr, 4U);
    EXPECT_NE(acc.finalize(), 0U);
}

TEST(ipv6_header, extension_header_walker_skips_valid_and_rejects_bad)
{
    charon::ipv6::header base{};
    base.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::hop_by_hop);

    // Hop-by-Hop (8B: PadN(4)) -> Destination Options (8B: Pad1 x 6) -> UDP (17) + 4B payload.
    const std::array<uint8_t, 20> payload = {
        static_cast<uint8_t>(charon::ipv6::next_header::destination_options),
        0U, // Hdr Ext Len = 0 -> 8 bytes
        1U, // PadN
        4U, // 4 zero bytes
        0U,
        0U,
        0U,
        0U,
        static_cast<uint8_t>(charon::ipv6::next_header::udp),
        0U, // 8 bytes
        0U, // Pad1 x 6
        0U,
        0U,
        0U,
        0U,
        0U,
        0x11U,
        0x22U,
        0x33U,
        0x44U,
    };

    const charon::core::result<charon::ipv6::parsed_chain> chain =
        charon::ipv6::walk_extension_headers(base, payload);
    ASSERT_TRUE(chain.has_value());
    EXPECT_EQ(chain.value().upper_next_header,
              static_cast<uint8_t>(charon::ipv6::next_header::udp));
    EXPECT_EQ(chain.value().payload_offset, 16U);
    EXPECT_FALSE(chain.value().fragmented);

    // Unknown option with high bits 01 -> unsupported.
    std::array<uint8_t, 8> bad_opt = {static_cast<uint8_t>(charon::ipv6::next_header::udp),
                                      0U,
                                      0x42U, // action = 01 (discard)
                                      4U,
                                      0U,
                                      0U,
                                      0U,
                                      0U};
    EXPECT_EQ(charon::ipv6::walk_extension_headers(base, bad_opt).err(),
              charon::core::error::unsupported_protocol);

    // Routing header with non-zero Segments Left -> unsupported.
    charon::ipv6::header rh_base{};
    rh_base.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::routing);
    const std::array<uint8_t, 8> bad_rh = {static_cast<uint8_t>(charon::ipv6::next_header::udp),
                                           0U,
                                           0U, // Routing Type 0
                                           1U, // Segments Left = 1
                                           0U,
                                           0U,
                                           0U,
                                           0U};
    EXPECT_EQ(charon::ipv6::walk_extension_headers(rh_base, bad_rh).err(),
              charon::core::error::unsupported_protocol);

    // Fragment header -> flagged as fragmented.
    charon::ipv6::header frag_base{};
    frag_base.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::fragment);
    const std::array<uint8_t, 8> frag_hdr = {
        static_cast<uint8_t>(charon::ipv6::next_header::udp), 0U, 0U, 1U, 0U, 0U, 0U, 1U};
    const charon::core::result<charon::ipv6::parsed_chain> frag_chain =
        charon::ipv6::walk_extension_headers(frag_base, frag_hdr);
    ASSERT_TRUE(frag_chain.has_value());
    EXPECT_TRUE(frag_chain.value().fragmented);
}
