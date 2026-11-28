// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <utility>

namespace
{

class recording_handler final : public charon::ipv6::protocol_handler
{
public:
    [[nodiscard]] charon::core::error
    on_ipv6_payload(charon::netif::network_interface& /*nif*/, const charon::ipv6::header& hdr,
                    const uint8_t upper_next_hdr,
                    charon::core::packet_lease payload) noexcept override
    {
        ++rx_count;
        last_hdr = hdr;
        last_next_hdr = upper_next_hdr;
        last_len = std::min(payload->length(), last_payload.size());
        std::copy_n(payload->data().begin(), last_len, last_payload.begin());
        return charon::core::error::ok;
    }

    size_t rx_count{0};
    charon::ipv6::header last_hdr{};
    uint8_t last_next_hdr{0};
    size_t last_len{0};
    std::array<uint8_t, 64> last_payload{};
};

class static_neighbor_resolver final : public charon::ipv6::neighbor_resolver
{
public:
    [[nodiscard]] charon::core::result<charon::netif::mac_address>
    lookup(const charon::core::interface_id /*if_id*/,
           const charon::netif::ipv6_address& addr) noexcept override
    {
        if (has_entry && addr == cached_addr)
        {
            return cached_mac;
        }
        return charon::core::error::not_found;
    }

    [[nodiscard]] charon::core::error
    resolve_or_queue(charon::netif::network_interface& /*nif*/,
                     const charon::netif::ipv6_address& next_hop,
                     charon::core::packet_lease /*ipv6_packet*/) noexcept override
    {
        ++queued_count;
        last_queried = next_hop;
        return charon::core::error::ok;
    }

    bool has_entry{false};
    charon::netif::ipv6_address cached_addr{};
    charon::netif::mac_address cached_mac{};
    size_t queued_count{0};
    charon::netif::ipv6_address last_queried{};
};

} // namespace

TEST(ipv6_layer, two_peer_unicast_multicast_and_destination_filtering)
{
    const charon::netif::mac_address mac_a{{0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U}};
    const charon::netif::mac_address mac_b{{0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U}};
    const charon::netif::ipv6_address ll_a =
        charon::netif::ipv6_address::from_eui64_link_local(mac_a);
    const charon::netif::ipv6_address ll_b =
        charon::netif::ipv6_address::from_eui64_link_local(mac_b);

    charon::pal::mock::mock_frame_driver<16U> drv_a(mac_a.octets);
    charon::pal::mock::mock_frame_driver<16U> drv_b(mac_b.octets);
    charon::core::packet_pool<1600U, 8U, 64U> pool_a;
    charon::core::packet_pool<1600U, 8U, 64U> pool_b;
    charon::core::event_bus<4U, 8U> bus_a;
    charon::core::event_bus<4U, 8U> bus_b;

    charon::netif::network_interface nif_a(0U, {drv_a, pool_a, bus_a});
    charon::netif::network_interface nif_b(1U, {drv_b, pool_b, bus_b});

    charon::netif::ipv6_config cfg_a{};
    cfg_a.link_local = ll_a;
    cfg_a.link_local_valid = true;
    ASSERT_EQ(nif_a.set_ipv6_config(cfg_a), charon::core::error::ok);

    charon::netif::ipv6_config cfg_b{};
    cfg_b.link_local = ll_b;
    cfg_b.link_local_valid = true;
    ASSERT_EQ(nif_b.set_ipv6_config(cfg_b), charon::core::error::ok);

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    static_neighbor_resolver resolver_a;
    resolver_a.has_entry = true;
    resolver_a.cached_addr = ll_b;
    resolver_a.cached_mac = mac_b;

    charon::ipv6::ipv6_layer ipv6_a({eth_a, &resolver_a});
    charon::ipv6::ipv6_layer ipv6_b({eth_b, nullptr});

    recording_handler rx_b;
    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::ipv6, ipv6_a),
              charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv6, ipv6_b),
              charon::core::error::ok);
    ASSERT_EQ(ipv6_b.register_handler(charon::ipv6::next_header::icmpv6, rx_b),
              charon::core::error::ok);

    // 1. Unicast link-local packet from A -> B.
    charon::core::result<charon::core::packet_lease> pkt1 = charon::core::acquire_packet(
        pool_a, charon::eth::k_header_size + charon::ipv6::k_header_size);
    ASSERT_TRUE(pkt1.has_value());
    const std::array<uint8_t, 5> body = {'h', 'e', 'l', 'l', 'o'};
    charon::core::result<std::span<uint8_t>> dst_span = pkt1.value()->append(body.size());
    ASSERT_TRUE(dst_span.has_value());
    std::copy(body.begin(), body.end(), dst_span.value().begin());

    charon::ipv6::tx_params tx1{};
    tx1.dst = ll_b;
    tx1.next_hdr = charon::ipv6::next_header::icmpv6;
    ASSERT_EQ(ipv6_a.transmit(nif_a, tx1, std::move(pkt1.value())), charon::core::error::ok);
    EXPECT_EQ(ipv6_a.stats().tx_sent, 1U);

    ASSERT_EQ(charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_a, drv_b), 1U);
    charon::core::result<charon::core::packet_lease> wire_rx = nif_b.poll_rx();
    ASSERT_TRUE(wire_rx.has_value());
    ASSERT_EQ(eth_b.on_rx(nif_b, std::move(wire_rx.value())), charon::core::error::ok);

    EXPECT_EQ(rx_b.rx_count, 1U);
    EXPECT_EQ(rx_b.last_hdr.src, ll_a);
    EXPECT_EQ(rx_b.last_hdr.dst, ll_b);
    EXPECT_EQ(rx_b.last_len, body.size());
    EXPECT_TRUE(std::equal(body.begin(), body.end(), rx_b.last_payload.begin()));

    // 2. Multicast packet (ff02::1) bypasses neighbor_resolver and maps to 33:33:00:00:00:01.
    charon::core::result<charon::core::packet_lease> pkt2 = charon::core::acquire_packet(
        pool_a, charon::eth::k_header_size + charon::ipv6::k_header_size);
    ASSERT_TRUE(pkt2.has_value());
    ASSERT_TRUE(pkt2.value()->append(4U).has_value());
    charon::ipv6::tx_params tx2{};
    tx2.dst = charon::netif::ipv6_address::all_nodes_link_local();
    tx2.next_hdr = charon::ipv6::next_header::icmpv6;
    ASSERT_EQ(ipv6_a.transmit(nif_a, tx2, std::move(pkt2.value())), charon::core::error::ok);

    ASSERT_EQ(charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_a, drv_b), 1U);
    wire_rx = nif_b.poll_rx();
    ASSERT_TRUE(wire_rx.has_value());
    ASSERT_EQ(eth_b.on_rx(nif_b, std::move(wire_rx.value())), charon::core::error::ok);
    EXPECT_EQ(rx_b.rx_count, 2U);

    // 3. Uncached off-link destination routes via gateway and queues in neighbor_resolver.
    cfg_a.gateway = ll_b;
    ASSERT_EQ(nif_a.set_ipv6_config(cfg_a), charon::core::error::ok);
    resolver_a.has_entry = false;

    charon::core::result<charon::core::packet_lease> pkt3 = charon::core::acquire_packet(
        pool_a, charon::eth::k_header_size + charon::ipv6::k_header_size);
    ASSERT_TRUE(pkt3.has_value());
    ASSERT_TRUE(pkt3.value()->append(4U).has_value());
    charon::ipv6::tx_params tx3{};
    tx3.dst.octets = {0x20U, 0x01U, 0x0DU, 0xB8U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 9U};
    tx3.next_hdr = charon::ipv6::next_header::udp;
    ASSERT_EQ(ipv6_a.transmit(nif_a, tx3, std::move(pkt3.value())), charon::core::error::ok);
    EXPECT_EQ(ipv6_a.stats().tx_queued_ndp, 1U);
    EXPECT_EQ(resolver_a.queued_count, 1U);
    EXPECT_EQ(resolver_a.last_queried, ll_b);

    EXPECT_EQ(pool_a.available(), 8U);
    EXPECT_EQ(pool_b.available(), 8U);
}

TEST(ipv6_layer, rejects_multicast_source_and_drops_fragments)
{
    const charon::netif::mac_address mac{{0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x03U}};
    charon::pal::mock::mock_frame_driver<8U> drv(mac.octets);
    charon::core::packet_pool<1600U, 8U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});

    charon::eth::ethernet_layer eth;
    charon::ipv6::ipv6_layer ipv6({eth, nullptr});

    // Multicast source address MUST be rejected (RFC 4291 Section 2.7).
    charon::core::result<charon::core::packet_lease> pkt = charon::core::acquire_packet(pool, 0U);
    ASSERT_TRUE(pkt.has_value());
    charon::core::result<std::span<uint8_t>> raw = pkt.value()->append(charon::ipv6::k_header_size);
    ASSERT_TRUE(raw.has_value());

    charon::ipv6::header h{};
    h.src = charon::netif::ipv6_address::all_nodes_link_local();
    h.dst = charon::netif::ipv6_address::all_nodes_link_local();
    h.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::no_next_header);
    ASSERT_EQ(charon::ipv6::write_header(h, raw.value()), charon::core::error::ok);

    const charon::eth::frame_header dummy_eth{};
    EXPECT_EQ(ipv6.on_eth_payload(nif, dummy_eth, std::move(pkt.value())),
              charon::core::error::malformed_packet);
    EXPECT_EQ(ipv6.stats().rx_malformed, 1U);

    // Fragmented packet is counted and dropped cleanly.
    charon::core::result<charon::core::packet_lease> fpkt = charon::core::acquire_packet(pool, 0U);
    ASSERT_TRUE(fpkt.has_value());
    charon::core::result<std::span<uint8_t>> fraw =
        fpkt.value()->append(charon::ipv6::k_header_size + 8U);
    ASSERT_TRUE(fraw.has_value());

    charon::ipv6::header fh{};
    fh.src = charon::netif::ipv6_address::from_eui64_link_local(mac);
    fh.dst = charon::netif::ipv6_address::all_nodes_link_local();
    fh.payload_length = 8U;
    fh.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::fragment);
    ASSERT_EQ(charon::ipv6::write_header(fh, fraw.value()), charon::core::error::ok);
    fraw.value()[40] = static_cast<uint8_t>(charon::ipv6::next_header::udp);

    EXPECT_EQ(ipv6.on_eth_payload(nif, dummy_eth, std::move(fpkt.value())),
              charon::core::error::ok);
    EXPECT_EQ(ipv6.stats().rx_fragments_dropped, 1U);
    EXPECT_EQ(pool.available(), 8U);
}
