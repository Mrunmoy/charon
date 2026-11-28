// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/igmp/igmp_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>
#include <utility>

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

TEST(igmp_layer, join_repeat_query_report_suppression_and_leave)
{
    const std::array<uint8_t, 6> mac = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::ipv4_address ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 10U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
    const charon::netif::ipv4_address group =
        charon::netif::ipv4_address::from_octets(239U, 255U, 1U, 1U);

    charon::pal::mock::mock_clock clk{0U};
    charon::pal::mock::mock_entropy rng{0x12345678U};
    charon::pal::mock::mock_frame_driver<16U> drv(mac);
    charon::core::packet_pool<1600U, 8U, 64U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    ASSERT_EQ(nif.set_ipv4_config({ip, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp({eth, bus, clk});
    charon::ipv4::ipv4_layer ipv4({eth, arp});
    charon::igmp::igmp_layer igmp({ipv4, clk, &rng});
    ASSERT_EQ(ipv4.register_handler(charon::ipv4::protocol::igmp, igmp), charon::core::error::ok);

    // 224.0.0.1 is implicitly joined and cannot be explicitly joined.
    EXPECT_TRUE(igmp.is_member(nif.id(), charon::igmp::k_all_systems_group));
    EXPECT_EQ(igmp.join_group(nif, charon::igmp::k_all_systems_group),
              charon::core::error::invalid_argument);
    EXPECT_EQ(igmp.join_group(nif, ip), charon::core::error::invalid_argument);

    // Join 239.255.1.1 -> immediate unsolicited report + 1 repeat after 1000 ms.
    ASSERT_EQ(igmp.join_group(nif, group), charon::core::error::ok);
    EXPECT_TRUE(igmp.is_member(nif.id(), group));
    EXPECT_EQ(igmp.stats().tx_reports, 1U);
    EXPECT_EQ(igmp.join_group(nif, group), charon::core::error::already_exists);

    clk.advance_ms(1000U);
    ASSERT_EQ(igmp.service(nif), charon::core::error::ok);
    EXPECT_EQ(igmp.stats().tx_reports, 2U);

    // General Query (max_resp_time = 20 -> 2000 ms) schedules delayed report.
    const auto inject_igmp = [&](const charon::igmp::message_type type, const uint8_t max_resp,
                                 const charon::netif::ipv4_address grp)
    {
        charon::core::result<charon::core::packet_lease> pkt =
            charon::core::acquire_packet(pool, 0U);
        ASSERT_TRUE(pkt.has_value());
        charon::core::result<std::span<uint8_t>> body =
            pkt.value()->append(charon::igmp::k_message_size);
        ASSERT_TRUE(body.has_value());
        charon::igmp::message m{static_cast<uint8_t>(type), max_resp, 0U, grp};
        ASSERT_EQ(charon::igmp::write_message(m, body.value()), charon::core::error::ok);
        charon::ipv4::header iph{};
        iph.src = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
        iph.dst = charon::igmp::k_all_systems_group;
        iph.proto = static_cast<uint8_t>(charon::ipv4::protocol::igmp);
        ASSERT_EQ(igmp.on_ipv4_payload(nif, iph, std::move(pkt.value())), charon::core::error::ok);
    };

    inject_igmp(charon::igmp::message_type::membership_query, 20U,
                charon::netif::ipv4_address::any());
    EXPECT_EQ(igmp.stats().rx_queries, 1U);

    // Peer report for same group suppresses our pending report and clears last_reporter!
    inject_igmp(charon::igmp::message_type::v2_membership_report, 0U, group);
    EXPECT_EQ(igmp.stats().suppressed, 1U);

    clk.advance_ms(2500U);
    ASSERT_EQ(igmp.service(nif), charon::core::error::ok);
    EXPECT_EQ(igmp.stats().tx_reports, 2U); // Suppressed!

    // Leave when NOT last_reporter sends NO Leave Group message.
    ASSERT_EQ(igmp.leave_group(nif, group), charon::core::error::ok);
    EXPECT_FALSE(igmp.is_member(nif.id(), group));
    EXPECT_EQ(igmp.stats().tx_leaves, 0U);

    // Re-join (now last_reporter == true) and leave -> sends Leave Group to 224.0.0.2!
    ASSERT_EQ(igmp.join_group(nif, group), charon::core::error::ok);
    ASSERT_EQ(igmp.leave_group(nif, group), charon::core::error::ok);
    EXPECT_EQ(igmp.stats().tx_leaves, 1U);
    EXPECT_EQ(pool.available(), 8U);
}
