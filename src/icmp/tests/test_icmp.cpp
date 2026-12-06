// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/icmp/packet.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/ipv4/reassembly.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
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

    // Subnet-directed broadcast, multicast dst, and 0.0.0.0 src Echo Requests receive no reply.
    const std::array<std::pair<charon::netif::ipv4_address, charon::netif::ipv4_address>, 3>
        suppressed_pairs = {{
            {peer_ip, charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 255U)},
            {peer_ip, charon::netif::ipv4_address::from_octets(224U, 0U, 0U, 1U)},
            {charon::netif::ipv4_address::any(), ip_a},
        }};
    for (const std::pair<charon::netif::ipv4_address, charon::netif::ipv4_address>& pair :
         suppressed_pairs)
    {
        charon::ipv4::header hdr = ip_hdr;
        hdr.src = pair.first;
        hdr.dst = pair.second;
        charon::core::result<charon::core::packet_lease> pkt = pool.acquire(0U);
        ASSERT_TRUE(pkt.has_value());
        charon::core::result<std::span<uint8_t>> span = pkt.value()->append(8U);
        ASSERT_TRUE(span.has_value());
        ASSERT_EQ(charon::icmp::write_message_header(eq_hdr, span.value()),
                  charon::core::error::ok);
        EXPECT_EQ(icmp.on_ipv4_payload(nif, hdr, std::move(pkt.value())), charon::core::error::ok);
    }
    EXPECT_EQ(icmp.stats().rx_echo_requests, 4U);
    EXPECT_EQ(icmp.stats().tx_echo_replies, 0U);
    EXPECT_EQ(drv.tx_pending(), 0U);

    // Non-zero code on Echo Reply is rejected as malformed_packet.
    charon::core::result<charon::core::packet_lease> bad_rep = pool.acquire(0U);
    ASSERT_TRUE(bad_rep.has_value());
    charon::core::result<std::span<uint8_t>> br_span = bad_rep.value()->append(8U);
    ASSERT_TRUE(br_span.has_value());
    const charon::icmp::header br_hdr{static_cast<uint8_t>(charon::icmp::message_type::echo_reply),
                                      2U, 0U, 1U, 1U};
    ASSERT_EQ(charon::icmp::write_message_header(br_hdr, br_span.value()), charon::core::error::ok);
    EXPECT_EQ(icmp.on_ipv4_payload(nif, ip_hdr, std::move(bad_rep.value())),
              charon::core::error::malformed_packet);
    EXPECT_EQ(icmp.stats().rx_malformed, 2U);

    // Error messages (dest_unreachable, time_exceeded, parameter_problem) increment rx_errors.
    const std::array<charon::icmp::message_type, 3> err_types = {
        charon::icmp::message_type::dest_unreachable,
        charon::icmp::message_type::time_exceeded,
        charon::icmp::message_type::parameter_problem,
    };
    for (const charon::icmp::message_type type : err_types)
    {
        charon::core::result<charon::core::packet_lease> pkt = pool.acquire(0U);
        ASSERT_TRUE(pkt.has_value());
        charon::core::result<std::span<uint8_t>> span = pkt.value()->append(8U);
        ASSERT_TRUE(span.has_value());
        const charon::icmp::header hdr{static_cast<uint8_t>(type), 0U, 0U, 0U, 0U};
        ASSERT_EQ(charon::icmp::write_message_header(hdr, span.value()), charon::core::error::ok);
        EXPECT_EQ(icmp.on_ipv4_payload(nif, ip_hdr, std::move(pkt.value())),
                  charon::core::error::ok);
    }
    EXPECT_EQ(icmp.stats().rx_errors, 3U);

    // RFC 6918 deprecated query/reply types (15..18) are silently ignored.
    const std::array<charon::icmp::message_type, 4> deprecated_types = {
        charon::icmp::message_type::info_request,
        charon::icmp::message_type::info_reply,
        charon::icmp::message_type::address_mask_request,
        charon::icmp::message_type::address_mask_reply,
    };
    for (const charon::icmp::message_type type : deprecated_types)
    {
        charon::core::result<charon::core::packet_lease> pkt = pool.acquire(0U);
        ASSERT_TRUE(pkt.has_value());
        charon::core::result<std::span<uint8_t>> span = pkt.value()->append(8U);
        ASSERT_TRUE(span.has_value());
        const charon::icmp::header hdr{static_cast<uint8_t>(type), 0U, 0U, 0U, 0U};
        ASSERT_EQ(charon::icmp::write_message_header(hdr, span.value()), charon::core::error::ok);
        EXPECT_EQ(icmp.on_ipv4_payload(nif, ip_hdr, std::move(pkt.value())),
                  charon::core::error::ok);
    }
    EXPECT_EQ(icmp.stats().rx_deprecated_ignored, 5U);

    // RFC 1122 Section 3.2.2: Unknown ICMP types are silently ignored with error::ok.
    charon::core::result<charon::core::packet_lease> unk = pool.acquire(0U);
    ASSERT_TRUE(unk.has_value());
    charon::core::result<std::span<uint8_t>> unk_span = unk.value()->append(8U);
    ASSERT_TRUE(unk_span.has_value());
    const charon::icmp::header unk_hdr{200U, 0U, 0U, 0U, 0U};
    ASSERT_EQ(charon::icmp::write_message_header(unk_hdr, unk_span.value()),
              charon::core::error::ok);
    EXPECT_EQ(icmp.on_ipv4_payload(nif, ip_hdr, std::move(unk.value())), charon::core::error::ok);
    EXPECT_EQ(icmp.stats().rx_unknown_ignored, 1U);

    // TX pool exhaustion increments tx_errors and propagates error::no_buffer.
    std::array<charon::core::packet_lease, 4> held{};
    for (charon::core::packet_lease& lease : held)
    {
        charon::core::result<charon::core::packet_lease> got = pool.acquire(0U);
        ASSERT_TRUE(got.has_value());
        lease = std::move(got.value());
    }
    EXPECT_EQ(icmp.send_echo_request(nif, {peer_ip, 1U, 1U}, {}), charon::core::error::no_buffer);
    EXPECT_EQ(icmp.stats().tx_errors, 1U);
}

TEST(icmp_layer, in_place_echo_reply_fallback_and_no_double_tx_error_counting)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x11U};
    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address peer_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<8U> drv(mac_a);
    charon::core::packet_pool<1600U, 4U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    ASSERT_EQ(nif.set_ipv4_config({ip_a, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp({eth, bus, clk});
    charon::ipv4::ipv4_layer ipv4({eth, arp});
    charon::icmp::icmp_layer icmp(ipv4);

    charon::ipv4::header ip_hdr{};
    ip_hdr.ihl_bytes = 20U;
    ip_hdr.total_length = 28U;
    ip_hdr.ttl = 64U;
    ip_hdr.proto = static_cast<uint8_t>(charon::ipv4::protocol::icmp);
    ip_hdr.src = peer_ip;
    ip_hdr.dst = ip_a;

    // 1. Fast path (headroom >= 34 B) with wrap-around checksum (id=1, seq=2 -> orig >= 0xF700).
    {
        charon::core::result<charon::core::packet_lease> req = pool.acquire(64U);
        ASSERT_TRUE(req.has_value());
        charon::core::result<std::span<uint8_t>> span = req.value()->append(8U);
        ASSERT_TRUE(span.has_value());
        const charon::icmp::header req_hdr{
            static_cast<uint8_t>(charon::icmp::message_type::echo_request), 0U, 0U, 1U, 2U};
        ASSERT_EQ(charon::icmp::write_message_header(req_hdr, span.value()),
                  charon::core::error::ok);
        EXPECT_EQ(icmp.on_ipv4_payload(nif, ip_hdr, std::move(req.value())),
                  charon::core::error::ok);
        EXPECT_EQ(icmp.stats().tx_echo_replies, 1U);
        EXPECT_EQ(icmp.stats().tx_errors, 0U);
    }

    // 2. Slow-path fallback (headroom == 0 < 34 B) succeeds cleanly.
    {
        charon::core::result<charon::core::packet_lease> req = pool.acquire(0U);
        ASSERT_TRUE(req.has_value());
        charon::core::result<std::span<uint8_t>> span = req.value()->append(8U);
        ASSERT_TRUE(span.has_value());
        const charon::icmp::header req_hdr{
            static_cast<uint8_t>(charon::icmp::message_type::echo_request), 0U, 0U, 3U, 4U};
        ASSERT_EQ(charon::icmp::write_message_header(req_hdr, span.value()),
                  charon::core::error::ok);
        EXPECT_EQ(icmp.on_ipv4_payload(nif, ip_hdr, std::move(req.value())),
                  charon::core::error::ok);
        EXPECT_EQ(icmp.stats().tx_echo_replies, 2U);
        EXPECT_EQ(icmp.stats().tx_errors, 0U);
    }

    // 3. Slow-path failure (pool exhausted) must increment tx_errors exactly ONCE (no double
    // count).
    {
        charon::core::result<charon::core::packet_lease> req = pool.acquire(0U);
        ASSERT_TRUE(req.has_value());
        charon::core::result<std::span<uint8_t>> span = req.value()->append(8U);
        ASSERT_TRUE(span.has_value());
        const charon::icmp::header req_hdr{
            static_cast<uint8_t>(charon::icmp::message_type::echo_request), 0U, 0U, 5U, 6U};
        ASSERT_EQ(charon::icmp::write_message_header(req_hdr, span.value()),
                  charon::core::error::ok);

        // Drain all remaining pool slots so transmit_echo() fails with no_buffer.
        std::array<charon::core::packet_lease, 4> held{};
        for (charon::core::packet_lease& h : held)
        {
            charon::core::result<charon::core::packet_lease> got = pool.acquire(0U);
            if (!got.has_value())
            {
                break;
            }
            h = std::move(got.value());
        }
        EXPECT_EQ(icmp.on_ipv4_payload(nif, ip_hdr, std::move(req.value())),
                  charon::core::error::no_buffer);
        EXPECT_EQ(icmp.stats().tx_errors, 1U);
    }

    // 4. Fast-path failure (unreachable off-subnet with no gateway) increments tx_errors ONCE.
    {
        charon::ipv4::header off_subnet = ip_hdr;
        off_subnet.src = charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 5U);
        charon::core::result<charon::core::packet_lease> req = pool.acquire(64U);
        ASSERT_TRUE(req.has_value());
        charon::core::result<std::span<uint8_t>> span = req.value()->append(8U);
        ASSERT_TRUE(span.has_value());
        const charon::icmp::header req_hdr{
            static_cast<uint8_t>(charon::icmp::message_type::echo_request), 0U, 0U, 7U, 8U};
        ASSERT_EQ(charon::icmp::write_message_header(req_hdr, span.value()),
                  charon::core::error::ok);
        EXPECT_EQ(icmp.on_ipv4_payload(nif, off_subnet, std::move(req.value())),
                  charon::core::error::unreachable);
        EXPECT_EQ(icmp.stats().tx_errors, 2U);
    }
}

TEST(icmp_layer, echo_reply_sets_df_within_mtu_and_fragments_above_mtu)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_b = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U};
    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address ip_b =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<16U> drv_a(mac_a);
    charon::pal::mock::mock_frame_driver<16U> drv_b(mac_b);
    charon::core::packet_pool<2560U, 16U, 64U> pool_a;
    charon::core::packet_pool<2560U, 16U, 64U> pool_b;
    charon::core::event_bus<4U, 8U> bus_a;
    charon::core::event_bus<4U, 8U> bus_b;
    charon::netif::network_interface nif_a(0U, {drv_a, pool_a, bus_a});
    charon::netif::network_interface nif_b(0U, {drv_b, pool_b, bus_b});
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
    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::arp, arp_a), charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::arp, arp_b), charon::core::error::ok);
    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::ipv4, ip_layer_a),
              charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, ip_layer_b),
              charon::core::error::ok);
    ASSERT_EQ(ip_layer_a.register_handler(charon::ipv4::protocol::icmp, icmp_a),
              charon::core::error::ok);
    ASSERT_EQ(ip_layer_b.register_handler(charon::ipv4::protocol::icmp, icmp_b),
              charon::core::error::ok);

    // Prime ARP so B knows A's MAC before fragmented TX.
    ASSERT_EQ(icmp_a.send_echo_request(nif_a, {ip_b, 1U, 1U}, {}), charon::core::error::ok);
    for (size_t round = 0U; round < 6U; ++round)
    {
        charon::pal::mock::captured_frame f{};
        while (drv_a.pop_tx(f))
        {
            ASSERT_EQ(drv_b.inject_rx(f.span()), charon::core::error::ok);
            charon::core::result<charon::core::packet_lease> rx = nif_b.poll_rx();
            ASSERT_TRUE(rx.has_value());
            EXPECT_EQ(eth_b.on_rx(nif_b, std::move(rx.value())), charon::core::error::ok);
        }
        while (drv_b.pop_tx(f))
        {
            ASSERT_EQ(drv_a.inject_rx(f.span()), charon::core::error::ok);
            charon::core::result<charon::core::packet_lease> rx = nif_a.poll_rx();
            ASSERT_TRUE(rx.has_value());
            EXPECT_EQ(eth_a.on_rx(nif_a, std::move(rx.value())), charon::core::error::ok);
        }
    }

    charon::ipv4::header ip_hdr{};
    ip_hdr.src = ip_a;
    ip_hdr.dst = ip_b;
    ip_hdr.proto = static_cast<uint8_t>(charon::ipv4::protocol::icmp);

    // 1. Reply within MTU (64 B ICMP) keeps DF=1 and emits 1 unfragmented frame.
    {
        charon::core::result<charon::core::packet_lease> req = pool_b.acquire(64U);
        ASSERT_TRUE(req.has_value());
        ASSERT_TRUE(req.value()->append(64U).has_value());
        const charon::icmp::header h{static_cast<uint8_t>(charon::icmp::message_type::echo_request),
                                     0U, 0U, 10U, 1U};
        ASSERT_EQ(charon::icmp::write_message_header(h, req.value()->data()),
                  charon::core::error::ok);
        ASSERT_EQ(icmp_b.on_ipv4_payload(nif_b, ip_hdr, std::move(req.value())),
                  charon::core::error::ok);
        charon::pal::mock::captured_frame f{};
        ASSERT_TRUE(drv_b.pop_tx(f));
        EXPECT_FALSE(drv_b.pop_tx(f));
        const charon::core::result<charon::ipv4::header> out_ip =
            charon::ipv4::parse_header(f.span().subspan(charon::eth::k_header_size));
        ASSERT_TRUE(out_ip.has_value());
        EXPECT_TRUE(out_ip.value().dont_fragment());
        EXPECT_FALSE(out_ip.value().is_fragment());
    }

    // 2. Oversized reply above 1500 B MTU (2000 B ICMP) clears DF=0 and emits 2 IPv4 fragments.
    {
        charon::core::result<charon::core::packet_lease> req = pool_b.acquire(64U);
        ASSERT_TRUE(req.has_value());
        ASSERT_TRUE(req.value()->append(2000U).has_value());
        const charon::icmp::header h{static_cast<uint8_t>(charon::icmp::message_type::echo_request),
                                     0U, 0U, 10U, 2U};
        ASSERT_EQ(charon::icmp::write_message_header(h, req.value()->data()),
                  charon::core::error::ok);
        ASSERT_EQ(icmp_b.on_ipv4_payload(nif_b, ip_hdr, std::move(req.value())),
                  charon::core::error::ok);
        size_t frag_count = 0U;
        charon::pal::mock::captured_frame f{};
        while (drv_b.pop_tx(f))
        {
            const charon::core::result<charon::ipv4::header> out_ip =
                charon::ipv4::parse_header(f.span().subspan(charon::eth::k_header_size));
            ASSERT_TRUE(out_ip.has_value());
            EXPECT_FALSE(out_ip.value().dont_fragment());
            EXPECT_TRUE(out_ip.value().is_fragment());
            ++frag_count;
        }
        EXPECT_EQ(frag_count, 2U);
    }
}

TEST(icmp_layer, oversized_3000b_fragmented_icmp_echo_round_trip)
{
    static_assert(charon::ipv4::fragment_reassembler::k_max_datagram_size >= 3008U,
                  "Default CHARON_IPV4_REASSEMBLY_MAX_SIZE must support 3000 B ICMP echo");

    constexpr size_t k_pool_buf = charon::ipv4::fragment_reassembler::k_max_datagram_size + 64U;
    charon::pal::mock::mock_clock clk{1000U};
    charon::core::event_bus<8U, 16U> bus_a;
    charon::core::event_bus<8U, 16U> bus_b;
    charon::core::packet_pool<k_pool_buf, 16U, 64U> pool_a;
    charon::core::packet_pool<k_pool_buf, 16U, 64U> pool_b;
    charon::pal::mock::mock_frame_driver<16U> drv_a(
        std::array<uint8_t, 6>{0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0xA1U});
    charon::pal::mock::mock_frame_driver<16U> drv_b(
        std::array<uint8_t, 6>{0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0xB2U});

    charon::netif::network_interface nif_a(0U, {drv_a, pool_a, bus_a});
    charon::netif::network_interface nif_b(1U, {drv_b, pool_b, bus_b});

    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(10U, 10U, 0U, 1U);
    const charon::netif::ipv4_address ip_b =
        charon::netif::ipv4_address::from_octets(10U, 10U, 0U, 2U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
    ASSERT_EQ(nif_a.set_ipv4_config({ip_a, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);
    ASSERT_EQ(nif_b.set_ipv4_config({ip_b, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    charon::arp::arp_layer arp_a({eth_a, bus_a, clk});
    charon::arp::arp_layer arp_b({eth_b, bus_b, clk});
    charon::ipv4::ipv4_layer ipv4_a({eth_a, arp_a});
    charon::ipv4::ipv4_layer ipv4_b({eth_b, arp_b});
    charon::ipv4::fragment_reassembler reasm_a(clk);
    charon::ipv4::fragment_reassembler reasm_b(clk);
    ipv4_a.set_reassembler(&reasm_a);
    ipv4_b.set_reassembler(&reasm_b);

    struct full_echo_recorder final : charon::icmp::echo_reply_observer
    {
        size_t count{0U};
        uint16_t last_id{0U};
        uint16_t last_seq{0U};
        size_t last_len{0U};
        std::array<uint8_t, 3000U> last_payload{};

        void on_echo_reply(const charon::icmp::echo_reply_info& reply) noexcept override
        {
            ++count;
            last_id = reply.id;
            last_seq = reply.seq;
            last_len = reply.payload.size();
            const size_t n = std::min(reply.payload.size(), last_payload.size());
            std::copy_n(reply.payload.begin(), n, last_payload.begin());
        }
    };

    charon::icmp::icmp_layer icmp_a(ipv4_a);
    charon::icmp::icmp_layer icmp_b(ipv4_b);
    full_echo_recorder rec_a;
    icmp_a.set_echo_reply_observer(&rec_a);

    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::arp, arp_a), charon::core::error::ok);
    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::ipv4, ipv4_a),
              charon::core::error::ok);
    ASSERT_EQ(ipv4_a.register_handler(charon::ipv4::protocol::icmp, icmp_a),
              charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::arp, arp_b), charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, ipv4_b),
              charon::core::error::ok);
    ASSERT_EQ(ipv4_b.register_handler(charon::ipv4::protocol::icmp, icmp_b),
              charon::core::error::ok);

    auto pump = [&]()
    {
        for (size_t round = 0U; round < 8U; ++round)
        {
            bool moved = false;
            charon::pal::mock::captured_frame f{};
            while (drv_a.pop_tx(f))
            {
                moved = true;
                ASSERT_EQ(drv_b.inject_rx(f.span()), charon::core::error::ok);
                charon::core::result<charon::core::packet_lease> rx = nif_b.poll_rx();
                ASSERT_TRUE(rx.has_value());
                ASSERT_EQ(eth_b.on_rx(nif_b, std::move(rx.value())), charon::core::error::ok);
            }
            while (drv_b.pop_tx(f))
            {
                moved = true;
                ASSERT_EQ(drv_a.inject_rx(f.span()), charon::core::error::ok);
                charon::core::result<charon::core::packet_lease> rx = nif_a.poll_rx();
                ASSERT_TRUE(rx.has_value());
                ASSERT_EQ(eth_a.on_rx(nif_a, std::move(rx.value())), charon::core::error::ok);
            }
            EXPECT_EQ(reasm_a.expire_timeouts(), 0U);
            EXPECT_EQ(reasm_b.expire_timeouts(), 0U);
            if (!moved)
            {
                break;
            }
        }
    };

    // Prime ARP in both directions via a small ping first.
    const std::array<uint8_t, 8U> warm{1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
    ASSERT_EQ(icmp_a.send_echo_request(nif_a, {ip_b, 0x1234U, 1U}, warm), charon::core::error::ok);
    ASSERT_NO_FATAL_FAILURE(pump());
    ASSERT_EQ(rec_a.count, 1U);

    // Send a 3000-byte ICMP echo payload (3008 B ICMP -> 3 IPv4 fragments each way).
    std::array<uint8_t, 3000U> payload{};
    for (size_t i = 0U; i < payload.size(); ++i)
    {
        payload[i] = static_cast<uint8_t>((i * 37U + 11U) & 0xFFU);
    }
    charon::core::result<charon::core::packet_lease> req = pool_a.acquire(64U);
    ASSERT_TRUE(req.has_value());
    ASSERT_TRUE(req.value()->append(charon::icmp::k_header_size + payload.size()).has_value());
    std::memcpy(req.value()->data().data() + charon::icmp::k_header_size, payload.data(),
                payload.size());
    const charon::icmp::header eq_hdr{
        static_cast<uint8_t>(charon::icmp::message_type::echo_request), 0U, 0U, 0x1234U, 2U};
    ASSERT_EQ(charon::icmp::write_message_header(eq_hdr, req.value()->data()),
              charon::core::error::ok);

    charon::ipv4::tx_params params{};
    params.dst = ip_b;
    params.proto = charon::ipv4::protocol::icmp;
    params.dont_fragment = false;
    ASSERT_EQ(ipv4_a.transmit(nif_a, params, std::move(req.value())), charon::core::error::ok);
    ASSERT_NO_FATAL_FAILURE(pump());

    EXPECT_EQ(ipv4_b.stats().rx_reassembled, 1U);
    EXPECT_EQ(ipv4_a.stats().rx_reassembled, 1U);
    EXPECT_EQ(icmp_b.stats().tx_echo_replies, 2U);
    EXPECT_EQ(rec_a.count, 2U);
    EXPECT_EQ(rec_a.last_id, 0x1234U);
    EXPECT_EQ(rec_a.last_seq, 2U);
    EXPECT_EQ(rec_a.last_len, payload.size());
    EXPECT_EQ(rec_a.last_payload, payload);
    EXPECT_EQ(pool_a.available(), pool_a.capacity());
    EXPECT_EQ(pool_b.available(), pool_b.capacity());
}
