// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/eth/frame.hpp"
#include "charon/igmp/igmp_layer.hpp"
#include "charon/ipv4/header.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>
#include <utility>

namespace
{

struct igmp_fixture
{
    static constexpr std::array<uint8_t, 6> k_mac = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    static constexpr std::array<uint8_t, 6> k_router_mac = {0x02U, 0xBBU, 0x00U,
                                                            0x00U, 0x00U, 0x02U};

    charon::netif::ipv4_address ip{charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 10U)};
    charon::netif::ipv4_address router_ip{
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U)};
    charon::netif::ipv4_address mask{
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U)};

    charon::pal::mock::mock_clock clk{0U};
    charon::pal::mock::mock_entropy rng{0x12345678U};
    charon::pal::mock::mock_frame_driver<16U> drv{k_mac};
    charon::core::packet_pool<1600U, 8U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif{0U, {drv, pool, bus}};

    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp{{eth, bus, clk}};
    charon::ipv4::ipv4_layer ipv4{{eth, arp}};
    charon::igmp::igmp_layer igmp{{ipv4, clk, &rng}};

    void wire_up()
    {
        ASSERT_EQ(nif.set_ipv4_config({ip, mask, charon::netif::ipv4_address::any()}),
                  charon::core::error::ok);
        ASSERT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, ipv4),
                  charon::core::error::ok);
        ASSERT_EQ(ipv4.register_handler(charon::ipv4::protocol::igmp, igmp),
                  charon::core::error::ok);
        ipv4.set_multicast_filter(&igmp);
    }

    // Build and inject a full Ethernet + IPv4 + IGMPv2 frame through eth.on_rx() -> ipv4 -> igmp.
    charon::core::error inject_wire_igmp(const charon::igmp::message_type type,
                                         const uint8_t max_resp,
                                         const charon::netif::ipv4_address ip_dst,
                                         const charon::netif::ipv4_address grp)
    {
        charon::core::result<charon::core::packet_lease> pkt =
            charon::core::acquire_packet(pool, 0U);
        EXPECT_TRUE(pkt.has_value());
        const size_t total = charon::eth::k_header_size + charon::ipv4::k_min_header_size +
                             charon::igmp::k_message_size;
        charon::core::result<std::span<uint8_t>> raw = pkt.value()->append(total);
        EXPECT_TRUE(raw.has_value());

        const charon::netif::mac_address dst_mac{{0x01U, 0x00U, 0x5EU,
                                                  static_cast<uint8_t>(ip_dst.octet(1U) & 0x7FU),
                                                  ip_dst.octet(2U), ip_dst.octet(3U)}};
        const charon::eth::frame_header eh{
            dst_mac, {k_router_mac}, static_cast<uint16_t>(charon::eth::ethertype::ipv4)};
        EXPECT_EQ(charon::eth::write_header(eh, raw.value()), charon::core::error::ok);

        charon::ipv4::header iph{};
        iph.ihl_bytes = charon::ipv4::k_min_header_size;
        iph.total_length =
            static_cast<uint16_t>(charon::ipv4::k_min_header_size + charon::igmp::k_message_size);
        iph.ttl = 1U;
        iph.proto = static_cast<uint8_t>(charon::ipv4::protocol::igmp);
        iph.src = router_ip;
        iph.dst = ip_dst;
        EXPECT_EQ(charon::ipv4::write_header(iph, raw.value().subspan(charon::eth::k_header_size)),
                  charon::core::error::ok);

        charon::igmp::message m{static_cast<uint8_t>(type), max_resp, 0U, grp};
        EXPECT_EQ(
            charon::igmp::write_message(m, raw.value().subspan(charon::eth::k_header_size +
                                                               charon::ipv4::k_min_header_size)),
            charon::core::error::ok);

        return eth.on_rx(nif, std::move(pkt.value()));
    }
};

} // namespace

TEST(igmp_message, round_trip_and_checksum_validation)
{
    charon::igmp::message msg{};
    msg.type = static_cast<uint8_t>(charon::igmp::message_type::v2_membership_report);
    msg.max_resp_time = 0U;
    msg.group = charon::netif::ipv4_address::from_octets(239U, 1U, 2U, 3U);

    std::array<uint8_t, charon::igmp::k_message_size> wire{};
    ASSERT_EQ(charon::igmp::write_message(msg, wire), charon::core::error::ok);

    const charon::core::result<charon::igmp::message> parsed = charon::igmp::parse_message(wire);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed.value().type, msg.type);
    EXPECT_EQ(parsed.value().group, msg.group);

    wire[7] ^= 0x01U;
    EXPECT_EQ(charon::igmp::parse_message(wire).err(), charon::core::error::bad_checksum);
    EXPECT_EQ(charon::igmp::parse_message(std::span<const uint8_t>(wire).first(7U)).err(),
              charon::core::error::invalid_length);
}

TEST(igmp_layer, join_repeat_and_leave_wire_format_verification)
{
    igmp_fixture f;
    f.wire_up();
    const charon::netif::ipv4_address group =
        charon::netif::ipv4_address::from_octets(239U, 255U, 1U, 1U);

    // 224.0.0.1 is implicitly joined; unicast and 224.0.0.1 rejected on explicit join.
    EXPECT_TRUE(f.igmp.is_member(f.nif.id(), charon::igmp::k_all_systems_group));
    EXPECT_EQ(f.igmp.join_group(f.nif, charon::igmp::k_all_systems_group),
              charon::core::error::invalid_argument);
    EXPECT_EQ(f.igmp.join_group(f.nif, f.ip), charon::core::error::invalid_argument);

    // Join 239.255.1.1 -> verify exact Ethernet MAC, IPv4 TTL=1/proto=2/dst, and IGMP checksum.
    ASSERT_EQ(f.igmp.join_group(f.nif, group), charon::core::error::ok);
    EXPECT_EQ(f.igmp.join_group(f.nif, group), charon::core::error::already_exists);

    charon::pal::mock::captured_frame rep_frame{};
    ASSERT_TRUE(f.drv.pop_tx(rep_frame));
    const charon::core::result<charon::eth::frame_header> eh =
        charon::eth::parse_header(rep_frame.span());
    ASSERT_TRUE(eh.has_value());
    const charon::netif::mac_address expected_rep_mac{{0x01U, 0x00U, 0x5EU, 0x7FU, 0x01U, 0x01U}};
    EXPECT_EQ(eh.value().dst, expected_rep_mac);

    const charon::core::result<charon::ipv4::header> iph =
        charon::ipv4::parse_header(rep_frame.span().subspan(charon::eth::k_header_size));
    ASSERT_TRUE(iph.has_value());
    EXPECT_EQ(iph.value().ttl, 1U);
    EXPECT_EQ(iph.value().proto, static_cast<uint8_t>(charon::ipv4::protocol::igmp));
    EXPECT_EQ(iph.value().dst, group);

    const charon::core::result<charon::igmp::message> igmp_msg = charon::igmp::parse_message(
        rep_frame.span().subspan(charon::eth::k_header_size + charon::ipv4::k_min_header_size,
                                 charon::igmp::k_message_size));
    ASSERT_TRUE(igmp_msg.has_value());
    EXPECT_EQ(igmp_msg.value().type,
              static_cast<uint8_t>(charon::igmp::message_type::v2_membership_report));
    EXPECT_EQ(igmp_msg.value().group, group);

    // Unsolicited repeat report after 1000 ms.
    f.clk.advance_ms(1000U);
    ASSERT_EQ(f.igmp.service(f.nif), charon::core::error::ok);
    EXPECT_EQ(f.igmp.stats().tx_reports, 2U);
    ASSERT_TRUE(f.drv.pop_tx(rep_frame));

    // Leave as last reporter -> verify Leave Group sent to 224.0.0.2 (01:00:5e:00:00:02), TTL=1.
    ASSERT_EQ(f.igmp.leave_group(f.nif, group), charon::core::error::ok);
    EXPECT_FALSE(f.igmp.is_member(f.nif.id(), group));
    EXPECT_EQ(f.igmp.stats().tx_leaves, 1U);

    charon::pal::mock::captured_frame leave_frame{};
    ASSERT_TRUE(f.drv.pop_tx(leave_frame));
    const charon::core::result<charon::eth::frame_header> leh =
        charon::eth::parse_header(leave_frame.span());
    ASSERT_TRUE(leh.has_value());
    const charon::netif::mac_address expected_leave_mac{{0x01U, 0x00U, 0x5EU, 0x00U, 0x00U, 0x02U}};
    EXPECT_EQ(leh.value().dst, expected_leave_mac);

    const charon::core::result<charon::ipv4::header> liph =
        charon::ipv4::parse_header(leave_frame.span().subspan(charon::eth::k_header_size));
    ASSERT_TRUE(liph.has_value());
    EXPECT_EQ(liph.value().ttl, 1U);
    EXPECT_EQ(liph.value().proto, static_cast<uint8_t>(charon::ipv4::protocol::igmp));
    EXPECT_EQ(liph.value().dst, charon::igmp::k_all_routers_group);

    const charon::core::result<charon::igmp::message> lmsg = charon::igmp::parse_message(
        leave_frame.span().subspan(charon::eth::k_header_size + charon::ipv4::k_min_header_size,
                                   charon::igmp::k_message_size));
    ASSERT_TRUE(lmsg.has_value());
    EXPECT_EQ(lmsg.value().type, static_cast<uint8_t>(charon::igmp::message_type::leave_group));
    EXPECT_EQ(lmsg.value().group, group);
    EXPECT_EQ(f.pool.available(), 8U);
}

TEST(igmp_layer, query_driven_report_timer_shortening_and_suppression_over_wire)
{
    igmp_fixture f;
    f.wire_up();
    const charon::netif::ipv4_address group =
        charon::netif::ipv4_address::from_octets(239U, 10U, 20U, 30U);

    ASSERT_EQ(f.igmp.join_group(f.nif, group), charon::core::error::ok);
    f.clk.advance_ms(1000U);
    ASSERT_EQ(f.igmp.service(f.nif), charon::core::error::ok);
    EXPECT_EQ(f.igmp.stats().tx_reports, 2U);

    // 1. General Query (max_resp = 100 -> 10,000 ms) via full eth -> ipv4 -> igmp RX path,
    // followed by a shorter Group-Specific Query (max_resp = 5 -> 500 ms) that shortens timer.
    ASSERT_EQ(f.inject_wire_igmp(charon::igmp::message_type::membership_query, 100U,
                                 charon::igmp::k_all_systems_group,
                                 charon::netif::ipv4_address::any()),
              charon::core::error::ok);
    ASSERT_EQ(f.inject_wire_igmp(charon::igmp::message_type::membership_query, 5U, group, group),
              charon::core::error::ok);
    EXPECT_EQ(f.igmp.stats().rx_queries, 2U);

    // Advance 500 ms (shortened window) -> unsuppressed delayed report MUST be transmitted!
    f.clk.advance_ms(500U);
    ASSERT_EQ(f.igmp.service(f.nif), charon::core::error::ok);
    EXPECT_EQ(f.igmp.stats().tx_reports, 3U);

    // 2. Next General Query suppressed by peer report -> no TX and no Leave on leave_group().
    ASSERT_EQ(f.inject_wire_igmp(charon::igmp::message_type::membership_query, 20U,
                                 charon::igmp::k_all_systems_group,
                                 charon::netif::ipv4_address::any()),
              charon::core::error::ok);
    ASSERT_EQ(
        f.inject_wire_igmp(charon::igmp::message_type::v2_membership_report, 0U, group, group),
        charon::core::error::ok);
    EXPECT_EQ(f.igmp.stats().suppressed, 1U);

    f.clk.advance_ms(2500U);
    ASSERT_EQ(f.igmp.service(f.nif), charon::core::error::ok);
    EXPECT_EQ(f.igmp.stats().tx_reports, 3U); // Suppressed!

    ASSERT_EQ(f.igmp.leave_group(f.nif, group), charon::core::error::ok);
    EXPECT_EQ(f.igmp.stats().tx_leaves, 0U); // Not last_reporter!
    EXPECT_EQ(f.pool.available(), 8U);
}

TEST(igmp_layer, table_full_mismatched_dst_and_tx_failure_retry)
{
    igmp_fixture f;
    f.wire_up();

    // Fill all 8 group slots -> 9th returns table_full.
    for (uint8_t i = 1U; i <= charon::igmp::igmp_layer::k_max_groups; ++i)
    {
        const charon::netif::ipv4_address g =
            charon::netif::ipv4_address::from_octets(239U, 1U, 1U, i);
        ASSERT_EQ(f.igmp.join_group(f.nif, g), charon::core::error::ok);
    }
    EXPECT_EQ(f.igmp.join_group(f.nif, charon::netif::ipv4_address::from_octets(239U, 1U, 1U, 9U)),
              charon::core::error::table_full);

    // Misdirected Group-Specific Query (IP dst != group) rejected as malformed_packet.
    const charon::netif::ipv4_address g1 =
        charon::netif::ipv4_address::from_octets(239U, 1U, 1U, 1U);
    const charon::netif::ipv4_address g2 =
        charon::netif::ipv4_address::from_octets(239U, 1U, 1U, 2U);
    EXPECT_EQ(f.inject_wire_igmp(charon::igmp::message_type::membership_query, 10U, g2, g1),
              charon::core::error::malformed_packet);

    // Transient TX failure during service() keeps timer armed and retries after backoff.
    f.drv.set_link_up(false);
    const uint32_t reports_before = f.igmp.stats().tx_reports;
    f.clk.advance_ms(1000U);
    EXPECT_EQ(f.igmp.service(f.nif), charon::core::error::link_down);
    EXPECT_EQ(f.igmp.stats().tx_reports, reports_before);

    f.drv.set_link_up(true);
    f.clk.advance_ms(100U);
    ASSERT_EQ(f.igmp.service(f.nif), charon::core::error::ok);
    EXPECT_EQ(f.igmp.stats().tx_reports, reports_before + 8U);
    EXPECT_EQ(f.pool.available(), 8U);
}
