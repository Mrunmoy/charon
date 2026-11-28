// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"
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
#include <cstddef>
#include <cstdint>
#include <span>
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

    // Non-20 ihl_bytes rejected by write_header.
    charon::ipv4::header bad_ihl = expected;
    bad_ihl.ihl_bytes = 24U;
    EXPECT_EQ(charon::ipv4::write_header(bad_ihl, raw), charon::core::error::invalid_argument);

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

    // Wrong version and IHL < 5 fail with malformed_packet.
    std::array<uint8_t, 24> bad_ver = raw;
    bad_ver[0] = 0x65U;
    EXPECT_EQ(charon::ipv4::parse_header(bad_ver).err(), charon::core::error::malformed_packet);
    bad_ver[0] = 0x44U;
    EXPECT_EQ(charon::ipv4::parse_header(bad_ver).err(), charon::core::error::malformed_packet);

    // total_length < IHL fails with malformed_packet; total_length > buffer fails invalid_length.
    std::array<uint8_t, 24> small_tot = raw;
    small_tot[2] = 0x00U;
    small_tot[3] = 0x10U; // 16 < 20
    small_tot[10] = 0x00U;
    small_tot[11] = 0x00U;
    const uint16_t c1 =
        charon::core::internet_checksum(std::span<const uint8_t>(small_tot.data(), 20U));
    charon::core::store_be16(std::span<uint8_t, 2>(small_tot.data() + 10U, 2U), c1);
    EXPECT_EQ(charon::ipv4::parse_header(small_tot).err(), charon::core::error::malformed_packet);

    std::array<uint8_t, 24> big_tot = raw;
    big_tot[2] = 0x00U;
    big_tot[3] = 0x40U; // 64 > 24
    big_tot[10] = 0x00U;
    big_tot[11] = 0x00U;
    const uint16_t c2 =
        charon::core::internet_checksum(std::span<const uint8_t>(big_tot.data(), 20U));
    charon::core::store_be16(std::span<uint8_t, 2>(big_tot.data() + 10U, 2U), c2);
    EXPECT_EQ(charon::ipv4::parse_header(big_tot).err(), charon::core::error::invalid_length);

    // All-0xFF header fields exercise double carry folding in write_header checksum.
    charon::ipv4::header max_hdr{};
    max_hdr.ihl_bytes = charon::ipv4::k_min_header_size;
    max_hdr.dscp_ecn = 0xFFU;
    max_hdr.total_length = 0xFFFFU;
    max_hdr.identification = 0xFFFFU;
    max_hdr.flags_fragment = 0xFFFFU;
    max_hdr.ttl = 0xFFU;
    max_hdr.proto = 0xFFU;
    max_hdr.src = charon::netif::ipv4_address{0xFFFFFFFFU};
    max_hdr.dst = charon::netif::ipv4_address{0xFFFFFFFFU};
    std::array<uint8_t, 20> max_raw{};
    ASSERT_EQ(charon::ipv4::write_header(max_hdr, max_raw), charon::core::error::ok);
    EXPECT_TRUE(charon::core::verify_checksum(max_raw));

    // Multicast MAC mapping per RFC 1112: 224.128.1.2 -> 01:00:5E:00:01:02.
    const charon::netif::mac_address mcast_mac = charon::ipv4::multicast_mac_for(
        charon::netif::ipv4_address::from_octets(224U, 128U, 1U, 2U));
    const charon::netif::mac_address expected_mac{{0x01U, 0x00U, 0x5EU, 0x00U, 0x01U, 0x02U}};
    EXPECT_EQ(mcast_mac, expected_mac);
}

TEST(ipv4_layer, two_peer_tx_via_arp_gateway_broadcast_and_multicast)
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
    charon::pal::mock::mock_frame_driver<16U> drv_a(mac_a);
    charon::pal::mock::mock_frame_driver<16U> drv_b(mac_b);
    charon::core::packet_pool<1600U, 8U, 64U> pool_a;
    charon::core::packet_pool<1600U, 8U, 64U> pool_b;
    charon::core::event_bus<4U, 16U> bus_a;
    charon::core::event_bus<4U, 16U> bus_b;

    charon::netif::network_interface nif_a(0U, {drv_a, pool_a, bus_a});
    charon::netif::network_interface nif_b(1U, {drv_b, pool_b, bus_b});

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    charon::arp::arp_layer arp_a({eth_a, bus_a, clk});
    charon::arp::arp_layer arp_b({eth_b, bus_b, clk});
    charon::ipv4::ipv4_layer ip_layer_a({eth_a, arp_a});
    charon::ipv4::ipv4_layer ip_layer_b({eth_b, arp_b});

    // Unconfigured interface rejects unicast TX, but allows limited broadcast (for DHCP).
    charon::core::result<charon::core::packet_lease> uncfg = pool_a.acquire(64U);
    ASSERT_TRUE(uncfg.has_value());
    EXPECT_EQ(
        ip_layer_a.transmit(nif_a, {ip_b, charon::ipv4::protocol::icmp}, std::move(uncfg.value())),
        charon::core::error::unreachable);

    charon::core::result<charon::core::packet_lease> dhcp_bcast = pool_a.acquire(64U);
    ASSERT_TRUE(dhcp_bcast.has_value());
    EXPECT_EQ(ip_layer_a.transmit(
                  nif_a, {charon::netif::ipv4_address::broadcast(), charon::ipv4::protocol::udp},
                  std::move(dhcp_bcast.value())),
              charon::core::error::ok);
    charon::pal::mock::captured_frame bcast_cap{};
    ASSERT_TRUE(drv_a.pop_tx(bcast_cap));
    EXPECT_EQ(charon::eth::parse_header(bcast_cap.span()).value().dst,
              charon::netif::mac_address::broadcast());

    // Configure both interfaces.
    ASSERT_EQ(nif_a.set_ipv4_config({ip_a, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);
    ASSERT_EQ(nif_b.set_ipv4_config({ip_b, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    ipv4_capture_handler icmp_b;
    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::arp, arp_a), charon::core::error::ok);
    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::ipv4, ip_layer_a),
              charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::arp, arp_b), charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, ip_layer_b),
              charon::core::error::ok);
    ASSERT_EQ(ip_layer_b.register_handler(charon::ipv4::protocol::icmp, icmp_b),
              charon::core::error::ok);

    // Off-subnet without gateway -> unreachable.
    charon::core::result<charon::core::packet_lease> unreach = pool_a.acquire(64U);
    ASSERT_TRUE(unreach.has_value());
    const charon::ipv4::tx_params off_subnet{
        charon::netif::ipv4_address::from_octets(8U, 8U, 8U, 8U),
        charon::ipv4::protocol::icmp,
    };
    EXPECT_EQ(ip_layer_a.transmit(nif_a, off_subnet, std::move(unreach.value())),
              charon::core::error::unreachable);

    // Payload > MTU -> invalid_length.
    charon::core::result<charon::core::packet_lease> oversize = pool_a.acquire(64U);
    ASSERT_TRUE(oversize.has_value());
    ASSERT_TRUE(oversize.value()->append(1481U).has_value());
    EXPECT_EQ(ip_layer_a.transmit(nif_a, {ip_b, charon::ipv4::protocol::icmp},
                                  std::move(oversize.value())),
              charon::core::error::invalid_length);

    // Multicast TX uses 01:00:5E MAC without ARP.
    charon::core::result<charon::core::packet_lease> mcast_pkt = pool_a.acquire(64U);
    ASSERT_TRUE(mcast_pkt.has_value());
    const charon::netif::ipv4_address mcast_ip =
        charon::netif::ipv4_address::from_octets(224U, 0U, 0U, 1U);
    EXPECT_EQ(ip_layer_a.transmit(nif_a, {mcast_ip, charon::ipv4::protocol::udp},
                                  std::move(mcast_pkt.value())),
              charon::core::error::ok);
    charon::pal::mock::captured_frame mcast_cap{};
    ASSERT_TRUE(drv_a.pop_tx(mcast_cap));
    EXPECT_EQ(charon::eth::parse_header(mcast_cap.span()).value().dst,
              charon::ipv4::multicast_mac_for(mcast_ip));

    // Unicast TX A -> B triggers ARP, flushes, and trims Ethernet padding on B.
    charon::core::result<charon::core::packet_lease> pkt = pool_a.acquire(64U);
    ASSERT_TRUE(pkt.has_value());
    const std::array<uint8_t, 5> body = {0x08U, 0x00U, 0xAAU, 0xBBU, 0xCCU};
    ASSERT_EQ(pkt.value()->append_bytes(body), charon::core::error::ok);
    ASSERT_EQ(
        ip_layer_a.transmit(nif_a, {ip_b, charon::ipv4::protocol::icmp}, std::move(pkt.value())),
        charon::core::error::ok);
    EXPECT_EQ(ip_layer_a.stats().tx_queued_arp, 1U);

    EXPECT_EQ(charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_a, drv_b), 1U);
    charon::core::result<charon::core::packet_lease> f1 = nif_b.poll_rx();
    ASSERT_TRUE(f1.has_value());
    ASSERT_EQ(eth_b.on_rx(nif_b, std::move(f1.value())), charon::core::error::ok);

    EXPECT_EQ(charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_b, drv_a), 1U);
    charon::core::result<charon::core::packet_lease> f2 = nif_a.poll_rx();
    ASSERT_TRUE(f2.has_value());
    ASSERT_EQ(eth_a.on_rx(nif_a, std::move(f2.value())), charon::core::error::ok);

    EXPECT_EQ(charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_a, drv_b), 1U);
    charon::core::result<charon::core::packet_lease> f3 = nif_b.poll_rx();
    ASSERT_TRUE(f3.has_value());
    ASSERT_EQ(eth_b.on_rx(nif_b, std::move(f3.value())), charon::core::error::ok);

    EXPECT_EQ(icmp_b.m_calls, 1U);
    EXPECT_EQ(icmp_b.m_last_hdr.src, ip_a);
    EXPECT_EQ(icmp_b.m_last_hdr.dst, ip_b);
    EXPECT_EQ(icmp_b.m_last_len, 5U);
    EXPECT_EQ(icmp_b.m_first_byte, 0x08U);

    // Off-subnet with gateway = ip_b routes directly to ip_b's cached MAC.
    ASSERT_EQ(nif_a.set_ipv4_config({ip_a, mask, ip_b}), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> gw_pkt = pool_a.acquire(64U);
    ASSERT_TRUE(gw_pkt.has_value());
    ASSERT_EQ(gw_pkt.value()->append_bytes(body), charon::core::error::ok);
    ASSERT_EQ(ip_layer_a.transmit(nif_a, off_subnet, std::move(gw_pkt.value())),
              charon::core::error::ok);
    charon::pal::mock::captured_frame gw_cap{};
    ASSERT_TRUE(drv_a.pop_tx(gw_cap));
    EXPECT_EQ(charon::eth::parse_header(gw_cap.span()).value().dst,
              charon::netif::mac_address{mac_b});
}

TEST(ipv4_layer, rx_options_martians_fragments_and_handler_table)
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

    // Handler table registration, duplicate, table_full, and unregister.
    ipv4_capture_handler h;
    for (uint8_t i = 0U; i < charon::ipv4::ipv4_layer::k_max_handlers; ++i)
    {
        EXPECT_EQ(ip_layer.register_handler(static_cast<charon::ipv4::protocol>(100U + i), h),
                  charon::core::error::ok);
    }
    EXPECT_EQ(ip_layer.register_handler(static_cast<charon::ipv4::protocol>(100U), h),
              charon::core::error::already_exists);
    EXPECT_EQ(ip_layer.register_handler(charon::ipv4::protocol::icmp, h),
              charon::core::error::table_full);
    EXPECT_EQ(ip_layer.unregister_handler(charon::ipv4::protocol::icmp),
              charon::core::error::not_found);
    EXPECT_EQ(ip_layer.unregister_handler(static_cast<charon::ipv4::protocol>(100U)),
              charon::core::error::ok);

    // Unhandled protocol returns unsupported_protocol.
    charon::core::result<charon::core::packet_lease> unhand = pool.acquire(0U);
    ASSERT_TRUE(unhand.has_value());
    charon::core::result<std::span<uint8_t>> u_span = unhand.value()->append(20U);
    ASSERT_TRUE(u_span.has_value());
    charon::ipv4::header u_hdr{};
    u_hdr.total_length = 20U;
    u_hdr.proto = static_cast<uint8_t>(charon::ipv4::protocol::icmp);
    u_hdr.src = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    u_hdr.dst = ip_a;
    ASSERT_EQ(charon::ipv4::write_header(u_hdr, u_span.value()), charon::core::error::ok);
    EXPECT_EQ(ip_layer.on_eth_payload(nif, dummy_eth, std::move(unhand.value())),
              charon::core::error::unsupported_protocol);
    EXPECT_EQ(ip_layer.stats().rx_unhandled, 1U);

    // Register ICMP handler and test IHL = 6 (24-byte header with 4-byte option) + 2-byte payload.
    ASSERT_EQ(ip_layer.register_handler(charon::ipv4::protocol::icmp, h), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> opt_pkt = pool.acquire(0U);
    ASSERT_TRUE(opt_pkt.has_value());
    charon::core::result<std::span<uint8_t>> opt_span = opt_pkt.value()->append(26U);
    ASSERT_TRUE(opt_span.has_value());
    u_hdr.total_length = 26U;
    ASSERT_EQ(charon::ipv4::write_header(u_hdr, opt_span.value()), charon::core::error::ok);
    opt_span.value()[0] = 0x46U; // Version 4, IHL = 6 (24 bytes)
    opt_span.value()[10] = 0x00U;
    opt_span.value()[11] = 0x00U;
    opt_span.value()[20] = 0x01U; // NOP options
    opt_span.value()[21] = 0x01U;
    opt_span.value()[22] = 0x01U;
    opt_span.value()[23] = 0x00U;
    opt_span.value()[24] = 0xABU; // Payload starts at offset 24
    opt_span.value()[25] = 0xCDU;
    const uint16_t opt_ck = charon::core::internet_checksum(opt_span.value().subspan(0U, 24U));
    charon::core::store_be16(opt_span.value().subspan<10U, 2U>(), opt_ck);
    EXPECT_EQ(ip_layer.on_eth_payload(nif, dummy_eth, std::move(opt_pkt.value())),
              charon::core::error::ok);
    EXPECT_EQ(h.m_calls, 1U);
    EXPECT_EQ(h.m_last_len, 2U);
    EXPECT_EQ(h.m_first_byte, 0xABU);

    // Fragmented datagram dropped.
    charon::core::result<charon::core::packet_lease> frag = pool.acquire(0U);
    ASSERT_TRUE(frag.has_value());
    charon::core::result<std::span<uint8_t>> frag_span = frag.value()->append(24U);
    ASSERT_TRUE(frag_span.has_value());
    charon::ipv4::header frag_hdr = u_hdr;
    frag_hdr.total_length = 24U;
    frag_hdr.flags_fragment = charon::ipv4::k_flag_mf;
    ASSERT_EQ(charon::ipv4::write_header(frag_hdr, frag_span.value()), charon::core::error::ok);
    EXPECT_EQ(ip_layer.on_eth_payload(nif, dummy_eth, std::move(frag.value())),
              charon::core::error::unsupported_protocol);
    EXPECT_EQ(ip_layer.stats().rx_fragments_dropped, 1U);

    // Martian subnet-directed broadcast source rejected (RFC 1122 Section 3.2.1.3).
    charon::core::result<charon::core::packet_lease> martian = pool.acquire(0U);
    ASSERT_TRUE(martian.has_value());
    charon::core::result<std::span<uint8_t>> m_span = martian.value()->append(20U);
    ASSERT_TRUE(m_span.has_value());
    charon::ipv4::header m_hdr = u_hdr;
    m_hdr.total_length = 20U;
    m_hdr.src = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 255U);
    ASSERT_EQ(charon::ipv4::write_header(m_hdr, m_span.value()), charon::core::error::ok);
    EXPECT_EQ(ip_layer.on_eth_payload(nif, dummy_eth, std::move(martian.value())),
              charon::core::error::malformed_packet);
    EXPECT_EQ(ip_layer.stats().rx_malformed, 1U);
}

TEST(ipv4_layer, cached_protocol_handlers_invalidate_and_reregister)
{
    const std::array<uint8_t, 6> mac = {0x02U, 0x33U, 0x00U, 0x00U, 0x00U, 0x01U};
    charon::pal::mock::mock_frame_driver<4U> drv(mac);
    charon::pal::mock::mock_clock clock;
    charon::core::packet_pool<1600U, 8U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    ASSERT_EQ(nif.set_ipv4_config({
                  charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U),
                  charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
                  charon::netif::ipv4_address::any(),
              }),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth_layer;
    charon::arp::arp_layer arp_layer({eth_layer, bus, clock});
    charon::ipv4::ipv4_layer ip_layer({eth_layer, arp_layer});
    const charon::eth::frame_header dummy_eth{
        {mac},
        {{0x02U, 0x33U, 0x00U, 0x00U, 0x00U, 0x02U}},
        static_cast<uint16_t>(charon::eth::ethertype::ipv4),
    };

    const auto make_datagram = [&](const charon::ipv4::protocol proto) -> charon::core::packet_lease
    {
        charon::core::result<charon::core::packet_lease> pkt = pool.acquire(0U);
        EXPECT_TRUE(pkt.has_value());
        charon::core::result<std::span<uint8_t>> span = pkt.value()->append(24U);
        EXPECT_TRUE(span.has_value());
        charon::ipv4::header hdr{};
        hdr.total_length = 24U;
        hdr.ttl = 64U;
        hdr.proto = static_cast<uint8_t>(proto);
        hdr.src = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
        hdr.dst = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
        EXPECT_EQ(charon::ipv4::write_header(hdr, span.value()), charon::core::error::ok);
        return std::move(pkt.value());
    };

    const std::array<charon::ipv4::protocol, 3> cached_protos = {
        charon::ipv4::protocol::icmp,
        charon::ipv4::protocol::tcp,
        charon::ipv4::protocol::udp,
    };

    uint32_t expected_unknown = 0U;
    for (const charon::ipv4::protocol proto : cached_protos)
    {
        ipv4_capture_handler first;
        ipv4_capture_handler second;

        ASSERT_EQ(ip_layer.register_handler(proto, first), charon::core::error::ok);
        EXPECT_EQ(ip_layer.on_eth_payload(nif, dummy_eth, make_datagram(proto)),
                  charon::core::error::ok);
        EXPECT_EQ(first.m_calls, 1U);

        // Unregister must invalidate the cached slot so no stale dispatch occurs.
        ASSERT_EQ(ip_layer.unregister_handler(proto), charon::core::error::ok);
        EXPECT_EQ(ip_layer.on_eth_payload(nif, dummy_eth, make_datagram(proto)),
                  charon::core::error::unsupported_protocol);
        ++expected_unknown;
        EXPECT_EQ(first.m_calls, 1U);
        EXPECT_EQ(ip_layer.stats().rx_unhandled, expected_unknown);

        // Re-register with a new handler and confirm dispatch resumes.
        ASSERT_EQ(ip_layer.register_handler(proto, second), charon::core::error::ok);
        EXPECT_EQ(ip_layer.on_eth_payload(nif, dummy_eth, make_datagram(proto)),
                  charon::core::error::ok);
        EXPECT_EQ(first.m_calls, 1U);
        EXPECT_EQ(second.m_calls, 1U);

        ASSERT_EQ(ip_layer.unregister_handler(proto), charon::core::error::ok);
    }
}
