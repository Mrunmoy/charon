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

TEST(ipv6_header, round_trip_pseudo_header_vector_and_validation)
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

    // Fixed RFC 8200 §8.1 pseudo-header + ICMPv6 Echo Request (fe80::1 -> fe80::2, id=1, seq=1):
    // 0xFE81 + 0xFE82 + 0x0008 + 0x003A + 0x8000 + 0x0001 + 0x0001 = 0x27D47 -> ~0x7D49 = 0x82B6.
    charon::netif::ipv6_address src{};
    src.octets[0] = 0xFEU;
    src.octets[1] = 0x80U;
    src.octets[15] = 0x01U;
    charon::netif::ipv6_address dst = src;
    dst.octets[15] = 0x02U;
    const std::array<uint8_t, 8> icmpv6_echo = {128U, 0U, 0U, 0U, 0U, 1U, 0U, 1U};

    charon::core::checksum_accumulator acc;
    charon::ipv6::add_pseudo_header(acc, src, dst,
                                    static_cast<uint8_t>(charon::ipv6::next_header::icmpv6),
                                    static_cast<uint32_t>(icmpv6_echo.size()));
    acc.add_bytes(icmpv6_echo);
    EXPECT_EQ(acc.finalize(), 0x82B6U);
}

TEST(ipv6_header, extension_header_walker_atomic_fragments_and_error_paths)
{
    const uint8_t nh_hbh = static_cast<uint8_t>(charon::ipv6::next_header::hop_by_hop);
    const uint8_t nh_dst = static_cast<uint8_t>(charon::ipv6::next_header::destination_options);
    const uint8_t nh_rt = static_cast<uint8_t>(charon::ipv6::next_header::routing);
    const uint8_t nh_frag = static_cast<uint8_t>(charon::ipv6::next_header::fragment);
    const uint8_t nh_udp = static_cast<uint8_t>(charon::ipv6::next_header::udp);

    // Hop-by-Hop (8B: PadN(4)) -> Destination Options (8B: Pad1 x 6) -> UDP (17) + 4B payload.
    const std::array<uint8_t, 20> payload = {nh_dst, 0U, 1U, 4U, 0U, 0U, 0U, 0U, nh_udp, 0U,
                                             0U,     0U, 0U, 0U, 0U, 0U, 1U, 2U, 3U,     4U};
    const charon::core::result<charon::ipv6::parsed_chain> chain =
        charon::ipv6::walk_extension_headers(nh_hbh, payload);
    ASSERT_TRUE(chain.has_value());
    EXPECT_EQ(chain.value().upper_next_header, nh_udp);
    EXPECT_EQ(chain.value().payload_offset, 16U);
    EXPECT_FALSE(chain.value().fragmented);

    // RFC 6946 atomic fragment (offset=0, M=0) is bypassed without reassembly.
    const std::array<uint8_t, 12> atomic_frag = {nh_udp, 0U, 0U, 0U, 0U, 0U,
                                                 0U,     1U, 9U, 8U, 7U, 6U};
    const charon::core::result<charon::ipv6::parsed_chain> atomic_res =
        charon::ipv6::walk_extension_headers(nh_frag, atomic_frag);
    ASSERT_TRUE(atomic_res.has_value());
    EXPECT_FALSE(atomic_res.value().fragmented);
    EXPECT_EQ(atomic_res.value().upper_next_header, nh_udp);
    EXPECT_EQ(atomic_res.value().payload_offset, 8U);

    // Non-atomic fragment (M=1) is flagged as fragmented.
    const std::array<uint8_t, 8> real_frag = {nh_udp, 0U, 0U, 1U, 0U, 0U, 0U, 1U};
    const charon::core::result<charon::ipv6::parsed_chain> frag_res =
        charon::ipv6::walk_extension_headers(nh_frag, real_frag);
    ASSERT_TRUE(frag_res.has_value());
    EXPECT_TRUE(frag_res.value().fragmented);

    // Hop-by-Hop appearing after another extension header -> malformed_packet.
    const std::array<uint8_t, 16> late_hbh = {nh_hbh, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
                                              nh_udp, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    EXPECT_EQ(charon::ipv6::walk_extension_headers(nh_dst, late_hbh).err(),
              charon::core::error::malformed_packet);

    // Chain exceeding k_max_extension_headers -> malformed_packet.
    std::array<uint8_t, (charon::ipv6::k_max_extension_headers + 1U) * 8U> long_chain{};
    for (size_t i = 0U; i <= charon::ipv6::k_max_extension_headers; ++i)
    {
        long_chain[i * 8U] = nh_dst;
    }
    EXPECT_EQ(charon::ipv6::walk_extension_headers(nh_dst, long_chain).err(),
              charon::core::error::malformed_packet);

    // Unknown option with high bits 01 -> unsupported_protocol.
    const std::array<uint8_t, 8> bad_opt = {nh_udp, 0U, 0x42U, 4U, 0U, 0U, 0U, 0U};
    EXPECT_EQ(charon::ipv6::walk_extension_headers(nh_hbh, bad_opt).err(),
              charon::core::error::unsupported_protocol);

    // TLV whose length runs past the extension header -> invalid_length.
    const std::array<uint8_t, 8> overrun_tlv = {nh_udp, 0U, 1U, 10U, 0U, 0U, 0U, 0U};
    EXPECT_EQ(charon::ipv6::walk_extension_headers(nh_dst, overrun_tlv).err(),
              charon::core::error::invalid_length);

    // 1-byte trailing non-Pad1 TLV fragment at end of extension header -> invalid_length.
    const std::array<uint8_t, 8> trailing_tlv = {nh_udp, 0U, 0U, 0U, 0U, 0U, 0U, 1U};
    EXPECT_EQ(charon::ipv6::walk_extension_headers(nh_dst, trailing_tlv).err(),
              charon::core::error::invalid_length);

    // Extension header shorter than 8 bytes -> invalid_length.
    const std::array<uint8_t, 6> short_ext = {nh_udp, 0U, 0U, 0U, 0U, 0U};
    EXPECT_EQ(charon::ipv6::walk_extension_headers(nh_dst, short_ext).err(),
              charon::core::error::invalid_length);

    // Hdr Ext Len exceeding payload -> invalid_length.
    const std::array<uint8_t, 8> oversize_ext = {nh_udp, 2U, 0U, 0U, 0U, 0U, 0U, 0U};
    EXPECT_EQ(charon::ipv6::walk_extension_headers(nh_dst, oversize_ext).err(),
              charon::core::error::invalid_length);

    // Routing header with non-zero Segments Left -> unsupported_protocol.
    const std::array<uint8_t, 8> bad_rh = {nh_udp, 0U, 0U, 1U, 0U, 0U, 0U, 0U};
    EXPECT_EQ(charon::ipv6::walk_extension_headers(nh_rt, bad_rh).err(),
              charon::core::error::unsupported_protocol);
}
