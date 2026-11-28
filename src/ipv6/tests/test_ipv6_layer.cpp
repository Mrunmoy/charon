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
                    charon::core::packet_lease payload) noexcept override
    {
        ++rx_count;
        last_hdr = hdr;
        last_len = std::min(payload->length(), last_payload.size());
        std::copy_n(payload->data().begin(), last_len, last_payload.begin());
        return charon::core::error::ok;
    }

    size_t rx_count{0};
    charon::ipv6::header last_hdr{};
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

TEST(ipv6_layer, two_peer_unicast_multicast_gateway_and_destination_filtering)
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

    // 3. Unrelated destination address is filtered without invoking handler.
    charon::core::result<charon::core::packet_lease> pkt_other =
        charon::core::acquire_packet(pool_b, 0U);
    ASSERT_TRUE(pkt_other.has_value());
    charon::core::result<std::span<uint8_t>> raw_other =
        pkt_other.value()->append(charon::ipv6::k_header_size + 4U);
    ASSERT_TRUE(raw_other.has_value());
    charon::ipv6::header h_other{};
    h_other.src = ll_a;
    h_other.dst.octets = {0xFEU, 0x80U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x99U};
    h_other.payload_length = 4U;
    h_other.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::icmpv6);
    ASSERT_EQ(charon::ipv6::write_header(h_other, raw_other.value()), charon::core::error::ok);
    const charon::eth::frame_header dummy_eth{};
    ASSERT_EQ(ipv6_b.on_eth_payload(nif_b, dummy_eth, std::move(pkt_other.value())),
              charon::core::error::ok);
    EXPECT_EQ(ipv6_b.stats().rx_filtered, 1U);
    EXPECT_EQ(rx_b.rx_count, 2U);

    // 4. Uncached off-link destination routes via gateway and queues in neighbor_resolver.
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

TEST(ipv6_layer, tentative_dad_filtering_padding_trim_loopback_and_config_validation)
{
    const charon::netif::mac_address mac{{0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x03U}};
    const charon::netif::ipv6_address ll = charon::netif::ipv6_address::from_eui64_link_local(mac);
    charon::netif::ipv6_address global{};
    global.octets = {0x20U, 0x01U, 0x0DU, 0xB8U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x42U};

    charon::pal::mock::mock_frame_driver<8U> drv(mac.octets);
    charon::core::packet_pool<1600U, 8U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});

    // set_ipv6_config validation rejects invalid prefix_len, non-link-local, and multicast.
    charon::netif::ipv6_config bad_cfg{};
    bad_cfg.prefix_len = 129U;
    EXPECT_EQ(nif.set_ipv6_config(bad_cfg), charon::core::error::invalid_argument);
    bad_cfg = {};
    bad_cfg.link_local = global;
    EXPECT_EQ(nif.set_ipv6_config(bad_cfg), charon::core::error::invalid_argument);
    bad_cfg = {};
    bad_cfg.gateway = charon::netif::ipv6_address::all_routers_link_local();
    EXPECT_EQ(nif.set_ipv6_config(bad_cfg), charon::core::error::invalid_argument);

    // Configure tentative (valid == false) link-local and global addresses for DAD testing.
    charon::netif::ipv6_config tent_cfg{};
    tent_cfg.link_local = ll;
    tent_cfg.global = global;
    tent_cfg.link_local_valid = false;
    tent_cfg.global_valid = false;
    ASSERT_EQ(nif.set_ipv6_config(tent_cfg), charon::core::error::ok);

    charon::eth::ethernet_layer eth;
    charon::ipv6::ipv6_layer ipv6({eth, nullptr});
    recording_handler rx_icmp;
    ASSERT_EQ(ipv6.register_handler(charon::ipv6::next_header::icmpv6, rx_icmp),
              charon::core::error::ok);

    const charon::eth::frame_header dummy_eth{};
    const auto inject_pkt = [&](const charon::netif::ipv6_address& src,
                                const charon::netif::ipv6_address& dst, const uint16_t declared_len,
                                const size_t actual_body_len,
                                const charon::ipv6::next_header nh) -> charon::core::error
    {
        charon::core::result<charon::core::packet_lease> pkt =
            charon::core::acquire_packet(pool, 0U);
        EXPECT_TRUE(pkt.has_value());
        charon::core::result<std::span<uint8_t>> raw =
            pkt.value()->append(charon::ipv6::k_header_size + actual_body_len);
        EXPECT_TRUE(raw.has_value());
        charon::ipv6::header h{};
        h.src = src;
        h.dst = dst;
        h.payload_length = declared_len;
        h.next_hdr = static_cast<uint8_t>(nh);
        EXPECT_EQ(charon::ipv6::write_header(h, raw.value()), charon::core::error::ok);
        return ipv6.on_eth_payload(nif, dummy_eth, std::move(pkt.value()));
    };

    // 1. Tentative unicast addresses are filtered, while solicited-node multicast is accepted.
    EXPECT_EQ(inject_pkt(ll, ll, 4U, 4U, charon::ipv6::next_header::icmpv6),
              charon::core::error::ok);
    EXPECT_EQ(inject_pkt(ll, global, 4U, 4U, charon::ipv6::next_header::icmpv6),
              charon::core::error::ok);
    EXPECT_EQ(rx_icmp.rx_count, 0U);
    EXPECT_EQ(ipv6.stats().rx_filtered, 2U);

    // Solicited-node multicast accepted with Ethernet padding trimmed to exact payload_length (5B).
    EXPECT_EQ(
        inject_pkt(ll, ll.solicited_node_multicast(), 5U, 18U, charon::ipv6::next_header::icmpv6),
        charon::core::error::ok);
    EXPECT_EQ(rx_icmp.rx_count, 1U);
    EXPECT_EQ(rx_icmp.last_len, 5U);

    EXPECT_EQ(inject_pkt(ll, global.solicited_node_multicast(), 4U, 4U,
                         charon::ipv6::next_header::icmpv6),
              charon::core::error::ok);
    EXPECT_EQ(rx_icmp.rx_count, 2U);

    // 2. Truncated packet (payload_length > buffer) rejected with invalid_length.
    EXPECT_EQ(inject_pkt(ll, charon::netif::ipv6_address::all_nodes_link_local(), 20U, 4U,
                         charon::ipv6::next_header::icmpv6),
              charon::core::error::invalid_length);
    EXPECT_EQ(ipv6.stats().rx_malformed, 1U);

    // 3. RFC 4291 §2.5.3 & §2.7: Multicast source and loopback src/dst rejected on RX & TX.
    EXPECT_EQ(inject_pkt(charon::netif::ipv6_address::all_nodes_link_local(),
                         charon::netif::ipv6_address::all_nodes_link_local(), 0U, 0U,
                         charon::ipv6::next_header::no_next_header),
              charon::core::error::malformed_packet);
    EXPECT_EQ(inject_pkt(charon::netif::ipv6_address::loopback(),
                         charon::netif::ipv6_address::all_nodes_link_local(), 0U, 0U,
                         charon::ipv6::next_header::no_next_header),
              charon::core::error::malformed_packet);
    EXPECT_EQ(inject_pkt(ll, charon::netif::ipv6_address::loopback(), 0U, 0U,
                         charon::ipv6::next_header::no_next_header),
              charon::core::error::malformed_packet);
    EXPECT_EQ(ipv6.stats().rx_malformed, 4U);

    charon::core::result<charon::core::packet_lease> tx_loop = charon::core::acquire_packet(
        pool, charon::eth::k_header_size + charon::ipv6::k_header_size);
    ASSERT_TRUE(tx_loop.has_value());
    charon::ipv6::tx_params loop_dst{};
    loop_dst.dst = charon::netif::ipv6_address::loopback();
    EXPECT_EQ(ipv6.transmit(nif, loop_dst, std::move(tx_loop.value())),
              charon::core::error::invalid_argument);

    charon::ipv6::tx_params loop_src{};
    loop_src.src = charon::netif::ipv6_address::loopback();
    loop_src.dst = charon::netif::ipv6_address::all_nodes_link_local();
    EXPECT_EQ(ipv6.select_source(nif, loop_src).err(), charon::core::error::invalid_argument);

    // 4. Non-atomic fragment dropped cleanly.
    charon::core::result<charon::core::packet_lease> fpkt = charon::core::acquire_packet(pool, 0U);
    ASSERT_TRUE(fpkt.has_value());
    charon::core::result<std::span<uint8_t>> fraw =
        fpkt.value()->append(charon::ipv6::k_header_size + 8U);
    ASSERT_TRUE(fraw.has_value());
    charon::ipv6::header fh{};
    fh.src = ll;
    fh.dst = charon::netif::ipv6_address::all_nodes_link_local();
    fh.payload_length = 8U;
    fh.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::fragment);
    ASSERT_EQ(charon::ipv6::write_header(fh, fraw.value()), charon::core::error::ok);
    fraw.value()[40] = static_cast<uint8_t>(charon::ipv6::next_header::udp);
    fraw.value()[43] = 0x01U; // M=1 (non-atomic fragment)
    EXPECT_EQ(ipv6.on_eth_payload(nif, dummy_eth, std::move(fpkt.value())),
              charon::core::error::ok);
    EXPECT_EQ(ipv6.stats().rx_fragments_dropped, 1U);
    EXPECT_EQ(pool.available(), 8U);
}
