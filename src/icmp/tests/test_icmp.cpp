// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/icmp/packet.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace
{

class reply_recorder final : public charon::icmp::echo_reply_observer
{
public:
    void on_echo_reply(const charon::icmp::echo_reply_info& reply) noexcept override
    {
        ++m_count;
        m_src = reply.src;
        m_id = reply.id;
        m_seq = reply.seq;
        m_payload_len = std::min(reply.payload.size(), m_payload.size());
        std::copy_n(reply.payload.begin(), m_payload_len, m_payload.begin());
    }

    size_t m_count{0};
    charon::netif::ipv4_address m_src{};
    uint16_t m_id{0};
    uint16_t m_seq{0};
    std::array<uint8_t, 64> m_payload{};
    size_t m_payload_len{0};
};

} // namespace

TEST(icmp_packet, round_trip_checksum_and_truncation)
{
    std::array<uint8_t, 12> msg{};
    msg[8] = 0x11U;
    msg[9] = 0x22U;
    msg[10] = 0x33U;
    msg[11] = 0x44U;

    const charon::icmp::header expected{
        static_cast<uint8_t>(charon::icmp::message_type::echo_request), 0U, 0U, 0x1234U, 0x0007U,
    };
    ASSERT_EQ(charon::icmp::write_message_header(expected, msg), charon::core::error::ok);

    const charon::core::result<charon::icmp::header> parsed = charon::icmp::parse_header(msg);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value().type, expected.type);
    EXPECT_EQ(parsed.value().code, 0U);
    EXPECT_EQ(parsed.value().id, 0x1234U);
    EXPECT_EQ(parsed.value().seq, 0x0007U);

    // Bit flip in payload invalidates ICMP checksum.
    msg[11] ^= 0x01U;
    EXPECT_EQ(charon::icmp::parse_header(msg).err(), charon::core::error::bad_checksum);

    // Truncated buffer rejected.
    const std::array<uint8_t, 7> short_msg{};
    EXPECT_EQ(charon::icmp::parse_header(short_msg).err(), charon::core::error::invalid_length);
}

TEST(icmp_layer, end_to_end_two_peer_arp_and_ping_round_trip)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_b = {0x02U, 0xBBU, 0x00U, 0x00U, 0x00U, 0x02U};
    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(192U, 168U, 10U, 1U);
    const charon::netif::ipv4_address ip_b =
        charon::netif::ipv4_address::from_octets(192U, 168U, 10U, 2U);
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
    charon::icmp::icmp_layer icmp_a(ip_layer_a);
    charon::icmp::icmp_layer icmp_b(ip_layer_b);

    reply_recorder rec_a;
    icmp_a.set_echo_reply_observer(&rec_a);

    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::arp, arp_a), charon::core::error::ok);
    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::ipv4, ip_layer_a),
              charon::core::error::ok);
    ASSERT_EQ(ip_layer_a.register_handler(charon::ipv4::protocol::icmp, icmp_a),
              charon::core::error::ok);

    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::arp, arp_b), charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, ip_layer_b),
              charon::core::error::ok);
    ASSERT_EQ(ip_layer_b.register_handler(charon::ipv4::protocol::icmp, icmp_b),
              charon::core::error::ok);

    // Peer A pings Peer B with an 11-byte payload.
    const std::array<uint8_t, 11> ping_data = {'h', 'e', 'l', 'l', 'o', ' ',
                                               'w', 'o', 'r', 'l', 'd'};
    ASSERT_EQ(icmp_a.send_echo_request(nif_a, {ip_b, 0xCAFEU, 1U}, ping_data),
              charon::core::error::ok);
    EXPECT_EQ(icmp_a.stats().tx_echo_requests, 1U);

    // Pump virtual wire until both sides settle (ARP req -> ARP rep -> Echo req -> Echo rep).
    size_t total_frames_moved = 0U;
    for (int round = 0; round < 4; ++round)
    {
        total_frames_moved +=
            charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_a, drv_b);
        while (true)
        {
            charon::core::result<charon::core::packet_lease> rx = nif_b.poll_rx();
            if (!rx)
            {
                EXPECT_EQ(rx.err(), charon::core::error::would_block);
                break;
            }
            EXPECT_EQ(eth_b.on_rx(nif_b, std::move(rx.value())), charon::core::error::ok);
        }

        total_frames_moved +=
            charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_b, drv_a);
        while (true)
        {
            charon::core::result<charon::core::packet_lease> rx = nif_a.poll_rx();
            if (!rx)
            {
                EXPECT_EQ(rx.err(), charon::core::error::would_block);
                break;
            }
            EXPECT_EQ(eth_a.on_rx(nif_a, std::move(rx.value())), charon::core::error::ok);
        }
    }
    EXPECT_EQ(total_frames_moved, 4U);

    EXPECT_EQ(icmp_b.stats().rx_echo_requests, 1U);
    EXPECT_EQ(icmp_b.stats().tx_echo_replies, 1U);
    EXPECT_EQ(icmp_a.stats().rx_echo_replies, 1U);
    EXPECT_EQ(rec_a.m_count, 1U);
    EXPECT_EQ(rec_a.m_src, ip_b);
    EXPECT_EQ(rec_a.m_id, 0xCAFEU);
    EXPECT_EQ(rec_a.m_seq, 1U);
    ASSERT_EQ(rec_a.m_payload_len, ping_data.size());
    EXPECT_TRUE(std::equal(ping_data.begin(), ping_data.end(), rec_a.m_payload.begin()));
    EXPECT_EQ(pool_a.available(), 8U);
    EXPECT_EQ(pool_b.available(), 8U);
}

TEST(icmp_layer, ignores_source_quench_and_broadcast_echo_requests)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address peer_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<8U> drv(mac_a);
    charon::core::packet_pool<256U, 4U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    ASSERT_EQ(nif.set_ipv4_config({ip_a, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp({eth, bus, clk});
    charon::ipv4::ipv4_layer ip_layer({eth, arp});
    charon::icmp::icmp_layer icmp(ip_layer);

    charon::ipv4::header ip_hdr{};
    ip_hdr.src = peer_ip;
    ip_hdr.dst = ip_a;
    ip_hdr.proto = static_cast<uint8_t>(charon::ipv4::protocol::icmp);

    // RFC 6633: Source Quench silently ignored.
    charon::core::result<charon::core::packet_lease> sq = pool.acquire(0U);
    ASSERT_TRUE(sq.has_value());
    charon::core::result<std::span<uint8_t>> sq_span = sq.value()->append(8U);
    ASSERT_TRUE(sq_span.has_value());
    const charon::icmp::header sq_hdr{
        static_cast<uint8_t>(charon::icmp::message_type::source_quench), 0U, 0U, 0U, 0U};
    ASSERT_EQ(charon::icmp::write_message_header(sq_hdr, sq_span.value()), charon::core::error::ok);
    EXPECT_EQ(icmp.on_ipv4_payload(nif, ip_hdr, std::move(sq.value())), charon::core::error::ok);
    EXPECT_EQ(icmp.stats().rx_deprecated_ignored, 1U);
    EXPECT_EQ(drv.tx_pending(), 0U);

    // RFC 1122 Section 3.2.2.6: Broadcast Echo Request receives no reply.
    charon::ipv4::header bcast_ip = ip_hdr;
    bcast_ip.dst = charon::netif::ipv4_address::broadcast();
    charon::core::result<charon::core::packet_lease> eq = pool.acquire(0U);
    ASSERT_TRUE(eq.has_value());
    charon::core::result<std::span<uint8_t>> eq_span = eq.value()->append(8U);
    ASSERT_TRUE(eq_span.has_value());
    const charon::icmp::header eq_hdr{
        static_cast<uint8_t>(charon::icmp::message_type::echo_request), 0U, 0U, 1U, 1U};
    ASSERT_EQ(charon::icmp::write_message_header(eq_hdr, eq_span.value()), charon::core::error::ok);
    EXPECT_EQ(icmp.on_ipv4_payload(nif, bcast_ip, std::move(eq.value())), charon::core::error::ok);
    EXPECT_EQ(icmp.stats().rx_echo_requests, 1U);
    EXPECT_EQ(icmp.stats().tx_echo_replies, 0U);
    EXPECT_EQ(drv.tx_pending(), 0U);

    // Non-zero code on Echo Request is rejected as malformed_packet.
    charon::core::result<charon::core::packet_lease> bad_code = pool.acquire(0U);
    ASSERT_TRUE(bad_code.has_value());
    charon::core::result<std::span<uint8_t>> bc_span = bad_code.value()->append(8U);
    ASSERT_TRUE(bc_span.has_value());
    const charon::icmp::header bc_hdr{
        static_cast<uint8_t>(charon::icmp::message_type::echo_request), 5U, 0U, 1U, 1U};
    ASSERT_EQ(charon::icmp::write_message_header(bc_hdr, bc_span.value()), charon::core::error::ok);
    EXPECT_EQ(icmp.on_ipv4_payload(nif, ip_hdr, std::move(bad_code.value())),
              charon::core::error::malformed_packet);
    EXPECT_EQ(icmp.stats().rx_malformed, 1U);
}
