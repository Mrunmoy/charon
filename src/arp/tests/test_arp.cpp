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

[[nodiscard]] charon::core::packet_lease make_arp_payload(charon::core::packet_allocator& pool,
                                                          const charon::arp::packet& pkt)
{
    charon::core::result<charon::core::packet_lease> lease = charon::core::acquire_packet(pool, 0U);
    EXPECT_TRUE(lease.has_value());
    charon::core::result<std::span<uint8_t>> body =
        lease.value()->append(charon::arp::k_packet_size);
    EXPECT_TRUE(body.has_value());
    EXPECT_EQ(charon::arp::write_packet(pkt, body.value()), charon::core::error::ok);
    return std::move(lease.value());
}

} // namespace

TEST(arp_packet, round_trip_and_validation)
{
    const charon::arp::packet expected{
        charon::arp::opcode::reply,
        {{0x02U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U}},
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U),
        {{0x02U, 0x66U, 0x77U, 0x88U, 0x99U, 0xAAU}},
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U),
    };

    std::array<uint8_t, charon::arp::k_packet_size> raw{};
    EXPECT_EQ(charon::arp::write_packet(expected, raw), charon::core::error::ok);

    const charon::core::result<charon::arp::packet> parsed = charon::arp::parse_packet(raw);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value().op, expected.op);
    EXPECT_EQ(parsed.value().sender_mac, expected.sender_mac);
    EXPECT_EQ(parsed.value().sender_ip, expected.sender_ip);
    EXPECT_EQ(parsed.value().target_mac, expected.target_mac);
    EXPECT_EQ(parsed.value().target_ip, expected.target_ip);

    // Truncated packet rejected before header field checks.
    const std::array<uint8_t, 27> short_buf{};
    EXPECT_EQ(charon::arp::parse_packet(short_buf).err(), charon::core::error::invalid_length);

    // Invalid htype, ptype, hlen, plen rejected.
    std::array<uint8_t, 28> bad_htype = raw;
    bad_htype[1] = 6U;
    EXPECT_EQ(charon::arp::parse_packet(bad_htype).err(),
              charon::core::error::unsupported_protocol);

    std::array<uint8_t, 28> bad_ptype = raw;
    bad_ptype[2] = 0x86U;
    EXPECT_EQ(charon::arp::parse_packet(bad_ptype).err(),
              charon::core::error::unsupported_protocol);

    std::array<uint8_t, 28> bad_hlen = raw;
    bad_hlen[4] = 8U;
    EXPECT_EQ(charon::arp::parse_packet(bad_hlen).err(), charon::core::error::unsupported_protocol);

    std::array<uint8_t, 28> bad_plen = raw;
    bad_plen[5] = 16U;
    EXPECT_EQ(charon::arp::parse_packet(bad_plen).err(), charon::core::error::unsupported_protocol);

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

    // Enqueueing before resolve returns not_found and does not strand the buffer.
    charon::core::result<charon::core::packet_lease> early = pool_a.acquire(64U);
    ASSERT_TRUE(early.has_value());
    EXPECT_EQ(arp_a.enqueue_pending(nif_a,
                                    {ip_b, charon::eth::ethertype::ipv4, std::move(early.value())}),
              charon::core::error::not_found);
    EXPECT_EQ(arp_a.pending_count(), 0U);
    EXPECT_EQ(pool_a.available(), 8U);

    // Peer A resolves Peer B -> sends ARP request, returns would_block.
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
    EXPECT_EQ(arp_b.lookup(nif_b.id(), ip_a).value(), charon::netif::mac_address{mac_a});

    // Deliver ARP reply B -> A; A resolves B, publishes event, and flushes pending IPv4 packet.
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_b, drv_a), 1U);
    charon::core::result<charon::core::packet_lease> rep_frame = nif_a.poll_rx();
    ASSERT_TRUE(rep_frame.has_value());
    ASSERT_EQ(eth_a.on_rx(nif_a, std::move(rep_frame.value())), charon::core::error::ok);
    EXPECT_EQ(arp_a.lookup(nif_a.id(), ip_b).value(), charon::netif::mac_address{mac_b});
    EXPECT_EQ(arp_a.pending_count(), 0U);
    EXPECT_EQ(arp_a.stats().pending_flushed, 1U);

    EXPECT_EQ(bus_a.dispatch(), 1U);
    EXPECT_EQ(rec_a.m_count, 1U);
    EXPECT_TRUE(rec_a.m_last.resolved);

    // Enqueueing once reachable transmits immediately without occupying a pending slot.
    charon::core::result<charon::core::packet_lease> immediate = pool_a.acquire(64U);
    ASSERT_TRUE(immediate.has_value());
    ASSERT_EQ(immediate.value()->append_bytes(dummy_ipv4), charon::core::error::ok);
    ASSERT_EQ(arp_a.enqueue_pending(
                  nif_a, {ip_b, charon::eth::ethertype::ipv4, std::move(immediate.value())}),
              charon::core::error::ok);
    EXPECT_EQ(arp_a.pending_count(), 0U);

    // Transfer both IPv4 packets A -> B and verify B receives both.
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<8U>::transfer_wire(drv_a, drv_b), 2U);
    for (int i = 0; i < 2; ++i)
    {
        charon::core::result<charon::core::packet_lease> ipv4_frame = nif_b.poll_rx();
        ASSERT_TRUE(ipv4_frame.has_value());
        ASSERT_EQ(eth_b.on_rx(nif_b, std::move(ipv4_frame.value())), charon::core::error::ok);
    }
    EXPECT_EQ(ipv4_b.m_received, 2U);
}

TEST(arp_layer, retries_timeout_expiry_lru_and_malformed_packets)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address target =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 99U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<32U> drv(mac_a);
    charon::core::packet_pool<256U, 8U, 64U> pool;
    charon::core::event_bus<4U, 32U> bus;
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

    // Incomplete resolution retries and queue_full -> pending_rejected.
    EXPECT_EQ(arp.resolve(nif, target).err(), charon::core::error::would_block);
    EXPECT_EQ(arp.resolve(nif, target).err(), charon::core::error::would_block);
    EXPECT_EQ(arp.stats().tx_requests, 1U);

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
    EXPECT_EQ(arp.stats().pending_rejected, 1U);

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
    EXPECT_EQ(arp.stats().pending_dropped, charon::arp::arp_layer::k_max_pending);
    EXPECT_EQ(bus.dispatch(), 1U);
    EXPECT_FALSE(rec.m_last.resolved);

    // Reject multicast and all-zero sender MACs.
    const charon::eth::frame_header dummy_eth{};
    const charon::arp::packet mcast_sender{
        charon::arp::opcode::request,
        {{0x01U, 0x00U, 0x5EU, 0x00U, 0x00U, 0x01U}},
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 5U),
        charon::netif::mac_address::zero(),
        ip_a,
    };
    EXPECT_EQ(arp.on_eth_payload(nif, dummy_eth, make_arp_payload(pool, mcast_sender)),
              charon::core::error::malformed_packet);

    const charon::arp::packet zero_sender{
        charon::arp::opcode::request,
        charon::netif::mac_address::zero(),
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 5U),
        charon::netif::mac_address::zero(),
        ip_a,
    };
    EXPECT_EQ(arp.on_eth_payload(nif, dummy_eth, make_arp_payload(pool, zero_sender)),
              charon::core::error::malformed_packet);
    EXPECT_EQ(arp.stats().rx_malformed, 2U);

    // Foreign-target ARP request is ignored (no reply, no new cache entry).
    const charon::arp::packet foreign_req{
        charon::arp::opcode::request,
        {{0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x55U}},
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 55U),
        charon::netif::mac_address::zero(),
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 77U),
    };
    EXPECT_EQ(arp.on_eth_payload(nif, dummy_eth, make_arp_payload(pool, foreign_req)),
              charon::core::error::ok);
    EXPECT_EQ(arp.stats().tx_replies, 0U);
    EXPECT_EQ(arp.entry_count(), 0U);

    // Fill cache beyond k_max_entries to exercise LRU eviction + reachable TTL expiration.
    for (uint8_t i = 0U; i < charon::arp::arp_layer::k_max_entries + 1U; ++i)
    {
        clk.advance_ms(10U);
        const charon::arp::packet req{
            charon::arp::opcode::request,
            {{0x02U, 0x00U, 0x00U, 0x00U, 0x01U, static_cast<uint8_t>(i + 1U)}},
            charon::netif::ipv4_address::from_octets(10U, 0U, 1U, static_cast<uint8_t>(i + 1U)),
            charon::netif::mac_address::zero(),
            ip_a,
        };
        EXPECT_EQ(arp.on_eth_payload(nif, dummy_eth, make_arp_payload(pool, req)),
                  charon::core::error::ok);
    }
    EXPECT_EQ(arp.entry_count(), charon::arp::arp_layer::k_max_entries);
    // Exercise last-hit cache hint: hit slot, verify different if_id misses, then verify eviction.
    const charon::netif::ipv4_address first_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 1U, 1U);
    EXPECT_EQ(arp.lookup(nif.id(), first_ip).err(), charon::core::error::not_found);
    const charon::netif::ipv4_address newest_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 1U, 17U);
    ASSERT_TRUE(arp.lookup(nif.id(), newest_ip).has_value());
    // Second lookup hits m_last_hit directly; same IP on a different interface ID must miss.
    ASSERT_TRUE(arp.lookup(nif.id(), newest_ip).has_value());
    EXPECT_EQ(arp.lookup(static_cast<charon::core::interface_id>(nif.id() + 1U), newest_ip).err(),
              charon::core::error::not_found);

    // Advance past entry_ttl_ms (5000ms) -> reachable entries expire (cached slot must not hit).
    clk.advance_ms(5001U);
    EXPECT_EQ(arp.service(nif), charon::core::error::ok);
    EXPECT_EQ(arp.entry_count(), 0U);
    EXPECT_EQ(arp.lookup(nif.id(), newest_ip).err(), charon::core::error::not_found);
}

TEST(arp_layer, in_place_arp_reply_succeeds_when_pool_drained)
{
    const charon::netif::mac_address local_mac{{0x02U, 0x10U, 0x00U, 0x00U, 0x00U, 0x01U}};
    const charon::netif::mac_address peer_mac{{0x02U, 0x10U, 0x00U, 0x00U, 0x00U, 0x02U}};
    const charon::netif::ipv4_address local_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address peer_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);

    charon::pal::mock::mock_frame_driver<4U> drv(local_mac.octets);
    charon::pal::mock::mock_clock clk;
    charon::core::packet_pool<256U, 1U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    ASSERT_EQ(nif.set_ipv4_config({local_ip,
                                   charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
                                   charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp({eth, bus, clk});
    ASSERT_EQ(eth.register_handler(charon::eth::ethertype::arp, arp), charon::core::error::ok);

    // Build an Ethernet+ARP request into the sole 1-slot pool buffer so 0 free slots remain.
    charon::core::result<charon::core::packet_lease> req = pool.acquire(0U);
    ASSERT_TRUE(req.has_value());
    EXPECT_EQ(pool.available(), 0U);
    charon::core::result<std::span<uint8_t>> raw =
        req.value()->append(charon::eth::k_header_size + charon::arp::k_packet_size);
    ASSERT_TRUE(raw.has_value());

    const charon::eth::frame_header eth_hdr{
        charon::netif::mac_address::broadcast(),
        peer_mac,
        static_cast<uint16_t>(charon::eth::ethertype::arp),
    };
    ASSERT_EQ(charon::eth::write_header(eth_hdr, raw.value().first(charon::eth::k_header_size)),
              charon::core::error::ok);
    const charon::arp::packet arp_req{
        charon::arp::opcode::request,       peer_mac, peer_ip,
        charon::netif::mac_address::zero(), local_ip,
    };
    ASSERT_EQ(charon::arp::write_packet(arp_req, raw.value().subspan(charon::eth::k_header_size)),
              charon::core::error::ok);

    // In-place reply reuses the inbound lease without needing a second buffer from the pool.
    EXPECT_EQ(eth.on_rx(nif, std::move(req.value())), charon::core::error::ok);
    EXPECT_EQ(arp.stats().tx_replies, 1U);
    EXPECT_EQ(pool.available(), 1U);

    charon::pal::mock::captured_frame reply_frame{};
    ASSERT_TRUE(drv.pop_tx(reply_frame));
    const charon::core::result<charon::eth::frame_header> parsed_eth =
        charon::eth::parse_header(reply_frame.span());
    ASSERT_TRUE(parsed_eth.has_value());
    EXPECT_EQ(parsed_eth.value().dst, peer_mac);
    const charon::core::result<charon::arp::packet> parsed_arp =
        charon::arp::parse_packet(reply_frame.span().subspan(charon::eth::k_header_size));
    ASSERT_TRUE(parsed_arp.has_value());
    EXPECT_EQ(parsed_arp.value().op, charon::arp::opcode::reply);
    EXPECT_EQ(parsed_arp.value().sender_ip, local_ip);
    EXPECT_EQ(parsed_arp.value().target_ip, peer_ip);

    // Fallback branch: inbound lease with 0 headroom (< eth::k_header_size) acquires a fresh
    // buffer via send_reply when a second slot is available in the pool.
    charon::core::packet_pool<256U, 2U, 64U> pool2;
    charon::netif::network_interface nif2(1U, {drv, pool2, bus});
    ASSERT_EQ(nif2.set_ipv4_config({local_ip,
                                    charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
                                    charon::netif::ipv4_address::any()}),
              charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> no_hr = pool2.acquire(0U);
    ASSERT_TRUE(no_hr.has_value());
    charon::core::result<std::span<uint8_t>> arp_only =
        no_hr.value()->append(charon::arp::k_packet_size);
    ASSERT_TRUE(arp_only.has_value());
    ASSERT_EQ(charon::arp::write_packet(arp_req, arp_only.value()), charon::core::error::ok);
    EXPECT_EQ(no_hr.value()->headroom(), 0U);
    EXPECT_EQ(arp.on_eth_payload(nif2, eth_hdr, std::move(no_hr.value())), charon::core::error::ok);
    EXPECT_EQ(arp.stats().tx_replies, 2U);
    ASSERT_TRUE(drv.pop_tx(reply_frame));
    const charon::core::result<charon::arp::packet> fb_arp =
        charon::arp::parse_packet(reply_frame.span().subspan(charon::eth::k_header_size));
    ASSERT_TRUE(fb_arp.has_value());
    EXPECT_EQ(fb_arp.value().op, charon::arp::opcode::reply);
}
