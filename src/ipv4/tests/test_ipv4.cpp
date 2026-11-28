// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv4/header.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <utility>

namespace
{

class ipv4_capture_handler final : public charon::ipv4::protocol_handler
{
public:
    [[nodiscard]] charon::core::error
    on_ipv4_payload(charon::netif::network_interface& /*nif*/, const charon::ipv4::header& hdr,
                    charon::core::packet_lease payload) noexcept override
    {
        ++m_calls;
        m_last_hdr = hdr;
        m_last_len = payload->length();
        if (m_last_len > 0U)
        {
            m_first_byte = payload->data()[0];
        }
        return charon::core::error::ok;
    }

    size_t m_calls{0};
    charon::ipv4::header m_last_hdr{};
    size_t m_last_len{0};
    uint8_t m_first_byte{0};
};

} // namespace

TEST(ipv4_header, round_trip_checksum_and_validation)
{
    charon::ipv4::header expected{};
    expected.total_length = 24U;
    expected.identification = 0x1234U;
    expected.flags_fragment = charon::ipv4::k_flag_df;
    expected.ttl = 64U;
    expected.proto = static_cast<uint8_t>(charon::ipv4::protocol::icmp);
    expected.src = charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 10U);
    expected.dst = charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 20U);

    std::array<uint8_t, 24> raw{};
    ASSERT_EQ(charon::ipv4::write_header(expected, raw), charon::core::error::ok);

    const charon::core::result<charon::ipv4::header> parsed = charon::ipv4::parse_header(raw);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value().ihl_bytes, 20U);
    EXPECT_EQ(parsed.value().total_length, 24U);
    EXPECT_EQ(parsed.value().identification, 0x1234U);
    EXPECT_TRUE(parsed.value().dont_fragment());
    EXPECT_FALSE(parsed.value().is_fragment());
    EXPECT_EQ(parsed.value().src, expected.src);
    EXPECT_EQ(parsed.value().dst, expected.dst);

    // Corrupted header fails checksum (RFC 1122 Section 3.2.1.2).
    std::array<uint8_t, 24> bad_cksum = raw;
    bad_cksum[8] ^= 0x01U;
    EXPECT_EQ(charon::ipv4::parse_header(bad_cksum).err(), charon::core::error::bad_checksum);

    // Truncated buffer fails with invalid_length.
    const std::array<uint8_t, 19> short_buf{};
    EXPECT_EQ(charon::ipv4::parse_header(short_buf).err(), charon::core::error::invalid_length);

    // Wrong version fails with malformed_packet.
    std::array<uint8_t, 24> bad_ver = raw;
    bad_ver[0] = 0x65U;
    EXPECT_EQ(charon::ipv4::parse_header(bad_ver).err(), charon::core::error::malformed_packet);

    // Multicast MAC mapping per RFC 1112: 224.128.1.2 -> 01:00:5E:00:01:02.
    const charon::netif::mac_address mcast_mac = charon::ipv4::multicast_mac_for(
        charon::netif::ipv4_address::from_octets(224U, 128U, 1U, 2U));
    const charon::netif::mac_address expected_mac{{0x01U, 0x00U, 0x5EU, 0x00U, 0x01U, 0x02U}};
    EXPECT_EQ(mcast_mac, expected_mac);
}

TEST(ipv4_layer, two_peer_tx_via_arp_padding_trim_and_routing)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_b = {0x02U, 0xBBU, 0x00U, 0x00U, 0x00U, 0x02U};
    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address ip_b =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<8U> drv_a(mac_a);
    charon::pal::mock::mock_frame_driver<8U> drv_b(mac_b);
    charon::core::packet_pool<1600U, 8U, 64U> pool_a;
    charon::core::packet_pool<1600U, 8U, 64U> pool_b;
    charon::core::event_bus<4U, 8U> bus_a;
    charon::core::event_bus<4U, 8U> bus_b;

    charon::netif::network_interface nif_a(0U, {drv_a, pool_a, bus_a});
    charon::netif::network_interface nif_b(1U, {drv_b, pool_b, bus_b});
    ASSERT_EQ(nif_a.set_ipv4_config({ip_a, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);
    ASSERT_EQ(nif_b.set_ipv4_config({ip_b, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    charon::arp::arp_layer arp_a({eth_a, bus_a, clk});
    charon::arp::arp_layer arp_b({eth_b, bus_b, clk});
    charon::ipv4::ipv4_layer ip_layer_a({eth_a, arp_a});
    charon::ipv4::ipv4_layer ip_layer_b({eth_b, arp_b});

    ipv4_capture_handler icmp_b;
    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::arp, arp_a), charon::core::error::ok);
    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::ipv4, ip_layer_a),
              charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::arp, arp_b), charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, ip_layer_b),
              charon::core::error::ok);
    ASSERT_EQ(ip_layer_b.register_handler(charon::ipv4::protocol::icmp, icmp_b),
              charon::core::error::ok);

    // Off-subnet destination without a configured gateway returns unreachable.
    charon::core::result<charon::core::packet_lease> unreach = pool_a.acquire(64U);
    ASSERT_TRUE(unreach.has_value());
    const charon::ipv4::tx_params off_subnet{
        charon::netif::ipv4_address::from_octets(8U, 8U, 8U, 8U),
        charon::ipv4::protocol::icmp,
    };
    EXPECT_EQ(ip_layer_a.transmit(nif_a, off_subnet, std::move(unreach.value())),
              charon::core::error::unreachable);

    // Transmit a 5-byte payload from A to B; ARP triggers automatically and queues the datagram.
    charon::core::result<charon::core::packet_lease> pkt = pool_a.acquire(64U);
    ASSERT_TRUE(pkt.has_value());
    const std::array<uint8_t, 5> body = {0x08U, 0x00U, 0xAAU, 0xBBU, 0xCCU};
    ASSERT_EQ(pkt.value()->append_bytes(body), charon::core::error::ok);
    ASSERT_EQ(
        ip_layer_a.transmit(nif_a, {ip_b, charon::ipv4::protocol::icmp}, std::move(pkt.value())),
        charon::core::error::ok);
    EXPECT_EQ(ip_layer_a.stats().tx_queued_arp, 1U);

    // Pump ARP request A -> B, ARP reply B -> A, and flushed IPv4 datagram A -> B.
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_a, drv_b), 1U);
    charon::core::result<charon::core::packet_lease> f1 = nif_b.poll_rx();
    ASSERT_TRUE(f1.has_value());
    ASSERT_EQ(eth_b.on_rx(nif_b, std::move(f1.value())), charon::core::error::ok);

    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_b, drv_a), 1U);
    charon::core::result<charon::core::packet_lease> f2 = nif_a.poll_rx();
    ASSERT_TRUE(f2.has_value());
    ASSERT_EQ(eth_a.on_rx(nif_a, std::move(f2.value())), charon::core::error::ok);

    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_a, drv_b), 1U);
    charon::core::result<charon::core::packet_lease> f3 = nif_b.poll_rx();
    ASSERT_TRUE(f3.has_value());
    ASSERT_EQ(eth_b.on_rx(nif_b, std::move(f3.value())), charon::core::error::ok);

    // Verify B received the exact 5-byte payload with Ethernet trailing padding trimmed away.
    EXPECT_EQ(icmp_b.m_calls, 1U);
    EXPECT_EQ(icmp_b.m_last_hdr.src, ip_a);
    EXPECT_EQ(icmp_b.m_last_hdr.dst, ip_b);
    EXPECT_EQ(icmp_b.m_last_len, 5U);
    EXPECT_EQ(icmp_b.m_first_byte, 0x08U);
}

TEST(ipv4_layer, drops_fragments_martian_sources_and_foreign_destinations)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<4U> drv(mac_a);
    charon::core::packet_pool<256U, 4U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    ASSERT_EQ(nif.set_ipv4_config({ip_a, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp({eth, bus, clk});
    charon::ipv4::ipv4_layer ip_layer({eth, arp});
    const charon::eth::frame_header dummy_eth{};

    // Fragmented datagram is dropped with unsupported_protocol.
    charon::core::result<charon::core::packet_lease> frag = pool.acquire(0U);
    ASSERT_TRUE(frag.has_value());
    charon::core::result<std::span<uint8_t>> frag_span = frag.value()->append(24U);
    ASSERT_TRUE(frag_span.has_value());
    charon::ipv4::header frag_hdr{};
    frag_hdr.total_length = 24U;
    frag_hdr.flags_fragment = charon::ipv4::k_flag_mf;
    frag_hdr.proto = static_cast<uint8_t>(charon::ipv4::protocol::icmp);
    frag_hdr.src = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    frag_hdr.dst = ip_a;
    ASSERT_EQ(charon::ipv4::write_header(frag_hdr, frag_span.value()), charon::core::error::ok);
    EXPECT_EQ(ip_layer.on_eth_payload(nif, dummy_eth, std::move(frag.value())),
              charon::core::error::unsupported_protocol);
    EXPECT_EQ(ip_layer.stats().rx_fragments_dropped, 1U);

    // Martian broadcast source is rejected as malformed_packet.
    charon::core::result<charon::core::packet_lease> martian = pool.acquire(0U);
    ASSERT_TRUE(martian.has_value());
    charon::core::result<std::span<uint8_t>> m_span = martian.value()->append(20U);
    ASSERT_TRUE(m_span.has_value());
    charon::ipv4::header m_hdr{};
    m_hdr.total_length = 20U;
    m_hdr.proto = static_cast<uint8_t>(charon::ipv4::protocol::icmp);
    m_hdr.src = charon::netif::ipv4_address::broadcast();
    m_hdr.dst = ip_a;
    ASSERT_EQ(charon::ipv4::write_header(m_hdr, m_span.value()), charon::core::error::ok);
    EXPECT_EQ(ip_layer.on_eth_payload(nif, dummy_eth, std::move(martian.value())),
              charon::core::error::malformed_packet);

    // Foreign unicast destination is silently filtered.
    charon::core::result<charon::core::packet_lease> foreign = pool.acquire(0U);
    ASSERT_TRUE(foreign.has_value());
    charon::core::result<std::span<uint8_t>> f_span = foreign.value()->append(20U);
    ASSERT_TRUE(f_span.has_value());
    charon::ipv4::header f_hdr{};
    f_hdr.total_length = 20U;
    f_hdr.proto = static_cast<uint8_t>(charon::ipv4::protocol::icmp);
    f_hdr.src = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    f_hdr.dst = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 99U);
    ASSERT_EQ(charon::ipv4::write_header(f_hdr, f_span.value()), charon::core::error::ok);
    EXPECT_EQ(ip_layer.on_eth_payload(nif, dummy_eth, std::move(foreign.value())),
              charon::core::error::ok);
    EXPECT_EQ(ip_layer.stats().rx_filtered, 1U);
}
