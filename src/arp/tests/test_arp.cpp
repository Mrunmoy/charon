// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/arp/packet.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <utility>
#include <variant>

namespace
{

class arp_event_recorder final : public charon::core::event_observer
{
public:
    void on_event(const charon::core::network_event& event) noexcept override
    {
        if (const charon::core::arp_resolved_event* ev =
                std::get_if<charon::core::arp_resolved_event>(&event))
        {
            ++m_count;
            m_last = *ev;
        }
    }

    size_t m_count{0};
    charon::core::arp_resolved_event m_last{};
};

class payload_counter final : public charon::eth::ethertype_handler
{
public:
    [[nodiscard]] charon::core::error
    on_eth_payload(charon::netif::network_interface& /*nif*/,
                   const charon::eth::frame_header& /*header*/,
                   charon::core::packet_lease /*payload*/) noexcept override
    {
        ++m_received;
        return charon::core::error::ok;
    }

    size_t m_received{0};
};

} // namespace

TEST(arp_packet, round_trip_and_validation)
{
    const charon::arp::packet expected{
        charon::arp::opcode::request,
        {{0x02U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U}},
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U),
        charon::netif::mac_address::zero(),
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U),
    };

    std::array<uint8_t, charon::arp::k_packet_size> raw{};
    EXPECT_EQ(charon::arp::write_packet(expected, raw), charon::core::error::ok);

    const charon::core::result<charon::arp::packet> parsed = charon::arp::parse_packet(raw);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value().op, expected.op);
    EXPECT_EQ(parsed.value().sender_mac, expected.sender_mac);
    EXPECT_EQ(parsed.value().sender_ip, expected.sender_ip);
    EXPECT_EQ(parsed.value().target_ip, expected.target_ip);

    // Truncated packet rejected.
    const std::array<uint8_t, 27> short_buf{};
    EXPECT_EQ(charon::arp::parse_packet(short_buf).err(), charon::core::error::invalid_length);

    // Non-Ethernet htype rejected.
    std::array<uint8_t, 28> bad_htype = raw;
    bad_htype[1] = 6U;
    EXPECT_EQ(charon::arp::parse_packet(bad_htype).err(),
              charon::core::error::unsupported_protocol);

    // Invalid opcode rejected.
    std::array<uint8_t, 28> bad_op = raw;
    bad_op[7] = 9U;
    EXPECT_EQ(charon::arp::parse_packet(bad_op).err(), charon::core::error::malformed_packet);
}

TEST(arp_layer, two_peer_resolution_and_pending_tx_flush)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_b = {0x02U, 0xBBU, 0x00U, 0x00U, 0x00U, 0x02U};
    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 10U);
    const charon::netif::ipv4_address ip_b =
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 20U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_frame_driver<8U> drv_a(mac_a);
    charon::pal::mock::mock_frame_driver<8U> drv_b(mac_b);
    charon::core::packet_pool<1600U, 8U, 64U> pool_a;
    charon::core::packet_pool<1600U, 8U, 64U> pool_b;
    charon::core::event_bus<4U, 8U> bus_a;
    charon::core::event_bus<4U, 8U> bus_b;

    arp_event_recorder rec_a;
    ASSERT_TRUE(bus_a.subscribe(rec_a).has_value());

    charon::netif::network_interface nif_a(0U, {drv_a, pool_a, bus_a});
    charon::netif::network_interface nif_b(1U, {drv_b, pool_b, bus_b});
    ASSERT_EQ(nif_a.set_ipv4_config({ip_a, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);
    ASSERT_EQ(nif_b.set_ipv4_config({ip_b, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);
    EXPECT_EQ(bus_a.dispatch(), 1U);
    EXPECT_EQ(bus_b.dispatch(), 1U);

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    charon::arp::arp_layer arp_a({eth_a, bus_a, clk});
    charon::arp::arp_layer arp_b({eth_b, bus_b, clk});
    payload_counter ipv4_b;

    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::arp, arp_a), charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::arp, arp_b), charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, ipv4_b),
              charon::core::error::ok);

    // Peer A tries to resolve Peer B -> sends ARP request, returns would_block.
    EXPECT_EQ(arp_a.resolve(nif_a, ip_b).err(), charon::core::error::would_block);
    EXPECT_EQ(arp_a.stats().tx_requests, 1U);

    // Queue a pending IPv4 packet on A while awaiting ARP reply.
    charon::core::result<charon::core::packet_lease> pending_pkt = pool_a.acquire(64U);
    ASSERT_TRUE(pending_pkt.has_value());
    const std::array<uint8_t, 4> dummy_ipv4 = {0x45U, 0x00U, 0x00U, 0x14U};
    ASSERT_EQ(pending_pkt.value()->append_bytes(dummy_ipv4), charon::core::error::ok);
    ASSERT_EQ(arp_a.enqueue_pending(
                  nif_a, {ip_b, charon::eth::ethertype::ipv4, std::move(pending_pkt.value())}),
              charon::core::error::ok);
    EXPECT_EQ(arp_a.pending_count(), 1U);

    // Deliver ARP request A -> B; B caches A and transmits ARP reply.
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_a, drv_b), 1U);
    charon::core::result<charon::core::packet_lease> req_frame = nif_b.poll_rx();
    ASSERT_TRUE(req_frame.has_value());
    ASSERT_EQ(eth_b.on_rx(nif_b, std::move(req_frame.value())), charon::core::error::ok);
    EXPECT_EQ(arp_b.stats().rx_requests, 1U);
    EXPECT_EQ(arp_b.stats().tx_replies, 1U);
    EXPECT_EQ(arp_b.lookup(ip_a).value(), charon::netif::mac_address{mac_a});

    // Deliver ARP reply B -> A; A resolves B, publishes event, and flushes pending IPv4 packet.
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_b, drv_a), 1U);
    charon::core::result<charon::core::packet_lease> rep_frame = nif_a.poll_rx();
    ASSERT_TRUE(rep_frame.has_value());
    ASSERT_EQ(eth_a.on_rx(nif_a, std::move(rep_frame.value())), charon::core::error::ok);
    EXPECT_EQ(arp_a.lookup(ip_b).value(), charon::netif::mac_address{mac_b});
    EXPECT_EQ(arp_a.pending_count(), 0U);
    EXPECT_EQ(arp_a.stats().pending_flushed, 1U);

    EXPECT_EQ(bus_a.dispatch(), 1U);
    EXPECT_EQ(rec_a.m_count, 1U);
    EXPECT_TRUE(rec_a.m_last.resolved);

    // Transfer flushed IPv4 packet A -> B and verify B receives it.
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_a, drv_b), 1U);
    charon::core::result<charon::core::packet_lease> ipv4_frame = nif_b.poll_rx();
    ASSERT_TRUE(ipv4_frame.has_value());
    ASSERT_EQ(eth_b.on_rx(nif_b, std::move(ipv4_frame.value())), charon::core::error::ok);
    EXPECT_EQ(ipv4_b.m_received, 1U);
}

TEST(arp_layer, retries_timeout_expiry_and_queue_limits)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address target =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 99U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<16U> drv(mac_a);
    charon::core::packet_pool<256U, 8U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    arp_event_recorder rec;
    ASSERT_TRUE(bus.subscribe(rec).has_value());

    charon::netif::network_interface nif(0U, {drv, pool, bus});
    ASSERT_EQ(nif.set_ipv4_config({ip_a, charon::netif::ipv4_address::from_octets(255U, 0U, 0U, 0U),
                                   charon::netif::ipv4_address::any()}),
              charon::core::error::ok);
    EXPECT_EQ(bus.dispatch(), 1U);

    charon::eth::ethernet_layer eth;
    const charon::arp::arp_config cfg{5000U, 500U, 2U};
    charon::arp::arp_layer arp({eth, bus, clk}, cfg);

    EXPECT_EQ(arp.resolve(nif, target).err(), charon::core::error::would_block);
    // Repeated resolve while incomplete does not re-send immediately.
    EXPECT_EQ(arp.resolve(nif, target).err(), charon::core::error::would_block);
    EXPECT_EQ(arp.stats().tx_requests, 1U);

    // Fill all k_max_pending slots and verify queue_full on the next packet.
    for (size_t i = 0U; i < charon::arp::arp_layer::k_max_pending; ++i)
    {
        charon::core::result<charon::core::packet_lease> p = pool.acquire(64U);
        ASSERT_TRUE(p.has_value());
        EXPECT_EQ(
            arp.enqueue_pending(nif, {target, charon::eth::ethertype::ipv4, std::move(p.value())}),
            charon::core::error::ok);
    }
    charon::core::result<charon::core::packet_lease> extra = pool.acquire(64U);
    ASSERT_TRUE(extra.has_value());
    EXPECT_EQ(
        arp.enqueue_pending(nif, {target, charon::eth::ethertype::ipv4, std::move(extra.value())}),
        charon::core::error::queue_full);

    // Advance through 2 retries (500ms each) then final expiration at 1500ms.
    clk.advance_ms(500U);
    EXPECT_EQ(arp.service(nif), charon::core::error::ok);
    EXPECT_EQ(arp.stats().tx_requests, 2U);

    clk.advance_ms(500U);
    EXPECT_EQ(arp.service(nif), charon::core::error::ok);
    EXPECT_EQ(arp.stats().tx_requests, 3U);

    clk.advance_ms(500U);
    EXPECT_EQ(arp.service(nif), charon::core::error::ok);
    EXPECT_EQ(arp.entry_count(), 0U);
    EXPECT_EQ(arp.pending_count(), 0U);
    EXPECT_EQ(bus.dispatch(), 1U);
    EXPECT_EQ(rec.m_count, 1U);
    EXPECT_FALSE(rec.m_last.resolved);
}
