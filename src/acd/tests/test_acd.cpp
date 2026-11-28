// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/acd/acd_client.hpp"
#include "charon/arp/arp_layer.hpp"
#include "charon/arp/packet.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/eth/frame.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/mock_platform.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <utility>

namespace
{

class event_recorder final : public charon::acd::acd_observer
{
public:
    void on_acd_event(const charon::acd::acd_event event,
                      const charon::netif::ipv4_address addr) noexcept override
    {
        ++count;
        last_event = event;
        last_addr = addr;
        if (event == charon::acd::acd_event::bound)
        {
            ++bound_count;
        }
        else if (event == charon::acd::acd_event::conflict)
        {
            ++conflict_count;
        }
        else if (event == charon::acd::acd_event::defended)
        {
            ++defended_count;
        }
    }

    size_t count{0};
    size_t bound_count{0};
    size_t conflict_count{0};
    size_t defended_count{0};
    charon::acd::acd_event last_event{charon::acd::acd_event::bound};
    charon::netif::ipv4_address last_addr{};
};

class failing_entropy final : public charon::pal::entropy_source
{
public:
    [[nodiscard]] charon::core::error fill_bytes(std::span<uint8_t> /*out*/) noexcept override
    {
        return charon::core::error::io_error;
    }
};

} // namespace

TEST(acd_client, clean_probe_announce_defend_lifecycle)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::ipv4_address cand_ip =
        charon::netif::ipv4_address::from_octets(169U, 254U, 10U, 42U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<16U> drv(mac_a);
    charon::core::packet_pool<256U, 8U, 32U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});

    charon::eth::ethernet_layer eth;
    charon::acd::acd_client acd({eth, clk, nullptr});
    event_recorder rec;

    ASSERT_EQ(acd.start(nif, cand_ip, &rec), charon::core::error::ok);
    EXPECT_EQ(acd.state(), charon::acd::acd_state::probing);
    EXPECT_EQ(acd.target_ip(), cand_ip);

    // Midpoint fallback: initial delay = 500ms, probe interval = 1500ms, announce_wait = 2000ms.
    EXPECT_EQ(acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(acd.stats().probes_sent, 0U);

    // T = 500ms: Probe 1.
    clk.advance_ms(500U);
    EXPECT_EQ(acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(acd.stats().probes_sent, 1U);

    // Inspect Probe 1 wire format: broadcast Ethernet, SPA = 0.0.0.0, THA = 0, TPA = cand_ip.
    charon::pal::mock::captured_frame frame{};
    ASSERT_TRUE(drv.pop_tx(frame));
    const charon::core::result<charon::eth::frame_header> eh1 =
        charon::eth::parse_header(frame.span());
    ASSERT_TRUE(eh1.has_value());
    EXPECT_EQ(eh1.value().dst, charon::netif::mac_address::broadcast());
    EXPECT_EQ(eh1.value().type, static_cast<uint16_t>(charon::eth::ethertype::arp));
    const charon::core::result<charon::arp::packet> ap1 =
        charon::arp::parse_packet(frame.span().subspan(charon::eth::k_header_size));
    ASSERT_TRUE(ap1.has_value());
    EXPECT_EQ(ap1.value().op, charon::arp::opcode::request);
    EXPECT_EQ(ap1.value().sender_mac, nif.mac());
    EXPECT_TRUE(ap1.value().sender_ip.is_unspecified());
    EXPECT_TRUE(ap1.value().target_mac.is_zero());
    EXPECT_EQ(ap1.value().target_ip, cand_ip);

    // Probe 2 at T = 2000ms, Probe 3 at T = 3500ms.
    clk.advance_ms(1500U);
    EXPECT_EQ(acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(acd.stats().probes_sent, 2U);
    EXPECT_TRUE(drv.pop_tx(frame));

    clk.advance_ms(1500U);
    EXPECT_EQ(acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(acd.stats().probes_sent, 3U);
    EXPECT_TRUE(drv.pop_tx(frame));
    EXPECT_EQ(rec.bound_count, 0U);

    // ANNOUNCE_WAIT (2000ms) elapses at T = 5500ms: claims address and sends Announcement 1.
    clk.advance_ms(2000U);
    EXPECT_EQ(acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(acd.state(), charon::acd::acd_state::announcing);
    EXPECT_EQ(acd.stats().announcements_sent, 1U);
    EXPECT_EQ(rec.bound_count, 1U);
    EXPECT_EQ(rec.last_addr, cand_ip);

    // Verify Announcement 1 wire format: SPA = TPA = cand_ip, THA = 0.
    ASSERT_TRUE(drv.pop_tx(frame));
    const charon::core::result<charon::arp::packet> ann1 =
        charon::arp::parse_packet(frame.span().subspan(charon::eth::k_header_size));
    ASSERT_TRUE(ann1.has_value());
    EXPECT_EQ(ann1.value().sender_ip, cand_ip);
    EXPECT_EQ(ann1.value().target_ip, cand_ip);
    EXPECT_TRUE(ann1.value().target_mac.is_zero());

    // ANNOUNCE_INTERVAL (2000ms) elapses at T = 7500ms: Announcement 2 -> defending.
    clk.advance_ms(2000U);
    EXPECT_EQ(acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(acd.state(), charon::acd::acd_state::defending);
    EXPECT_EQ(acd.stats().announcements_sent, 2U);
    EXPECT_TRUE(drv.pop_tx(frame));
    EXPECT_EQ(pool.available(), 8U);
}

TEST(acd_client, detects_conflict_over_wire_during_probing)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0x10U, 0x00U, 0x00U, 0x00U, 0x01U};
    const std::array<uint8_t, 6> mac_b = {0x02U, 0x20U, 0x00U, 0x00U, 0x00U, 0x02U};
    const charon::netif::ipv4_address shared_ip =
        charon::netif::ipv4_address::from_octets(192U, 168U, 1U, 50U);
    const charon::netif::ipv4_address mask =
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_entropy rng(0x42U);
    charon::pal::mock::mock_frame_driver<16U> drv_a(mac_a);
    charon::pal::mock::mock_frame_driver<16U> drv_b(mac_b);
    charon::core::packet_pool<256U, 8U, 32U> pool_a;
    charon::core::packet_pool<256U, 8U, 32U> pool_b;
    charon::core::event_bus<4U, 8U> bus_a;
    charon::core::event_bus<4U, 8U> bus_b;

    charon::netif::network_interface nif_a(0U, {drv_a, pool_a, bus_a});
    charon::netif::network_interface nif_b(1U, {drv_b, pool_b, bus_b});
    ASSERT_EQ(nif_b.set_ipv4_config({shared_ip, mask, charon::netif::ipv4_address::any()}),
              charon::core::error::ok);

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    charon::arp::arp_layer arp_a({eth_a, bus_a, clk});
    charon::arp::arp_layer arp_b({eth_b, bus_b, clk});
    ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::arp, arp_a), charon::core::error::ok);
    ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::arp, arp_b), charon::core::error::ok);

    charon::acd::acd_client acd_a({eth_a, clk, &rng});
    arp_a.set_observer(&acd_a);
    event_recorder rec_a;

    ASSERT_EQ(acd_a.start(nif_a, shared_ip, &rec_a), charon::core::error::ok);

    clk.advance_ms(1000U);
    ASSERT_EQ(acd_a.service(nif_a), charon::core::error::ok);
    EXPECT_EQ(acd_a.stats().probes_sent, 1U);

    // Deliver Probe 1 from A -> B; B's arp_layer replies because B owns shared_ip.
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_a, drv_b), 1U);
    charon::core::result<charon::core::packet_lease> rx_b = nif_b.poll_rx();
    ASSERT_TRUE(rx_b.has_value());
    EXPECT_EQ(eth_b.on_rx(nif_b, std::move(rx_b.value())), charon::core::error::ok);

    // Deliver ARP Reply from B -> A; A's ACD immediately detects conflict.
    EXPECT_EQ(charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_b, drv_a), 1U);
    charon::core::result<charon::core::packet_lease> rx_a = nif_a.poll_rx();
    ASSERT_TRUE(rx_a.has_value());
    EXPECT_EQ(eth_a.on_rx(nif_a, std::move(rx_a.value())), charon::core::error::ok);

    EXPECT_EQ(acd_a.state(), charon::acd::acd_state::conflict);
    EXPECT_EQ(acd_a.stats().conflicts_detected, 1U);
    EXPECT_EQ(rec_a.conflict_count, 1U);
    EXPECT_EQ(rec_a.bound_count, 0U);
    EXPECT_EQ(pool_a.available(), 8U);
    EXPECT_EQ(pool_b.available(), 8U);
}

TEST(acd_client, validates_arguments_config_and_entropy_jitter)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::ipv4_address ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 99U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_entropy good_rng(0x9E3779B9U);
    failing_entropy bad_rng;
    charon::pal::mock::mock_frame_driver<8U> drv(mac_a);
    charon::core::packet_pool<256U, 4U, 32U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    charon::eth::ethernet_layer eth;

    charon::acd::acd_client acd({eth, clk, &bad_rng});
    EXPECT_EQ(acd.start(nif, charon::netif::ipv4_address::any()),
              charon::core::error::invalid_argument);
    EXPECT_EQ(acd.start(nif, charon::netif::ipv4_address::broadcast()),
              charon::core::error::invalid_argument);
    EXPECT_EQ(acd.start(nif, charon::netif::ipv4_address::from_octets(224U, 0U, 0U, 1U)),
              charon::core::error::invalid_argument);

    charon::acd::acd_config bad_cfg{};
    bad_cfg.probe_min_ms = 2000U;
    bad_cfg.probe_max_ms = 1000U;
    charon::acd::acd_client bad_acd({eth, clk, nullptr}, bad_cfg);
    EXPECT_EQ(bad_acd.start(nif, ip), charon::core::error::invalid_argument);

    // Failing entropy falls back to midpoint and increments entropy_failures.
    ASSERT_EQ(acd.start(nif, ip), charon::core::error::ok);
    EXPECT_EQ(acd.stats().entropy_failures, 1U);

    // Full uint32_t range does not trigger divide-by-zero UB.
    charon::acd::acd_config max_span_cfg{};
    max_span_cfg.probe_wait_ms = std::numeric_limits<uint32_t>::max();
    charon::acd::acd_client max_acd({eth, clk, &good_rng}, max_span_cfg);
    ASSERT_EQ(max_acd.start(nif, ip), charon::core::error::ok);

    // Successful mock_entropy schedules first probe within [0, probe_wait_ms].
    charon::acd::acd_client rng_acd({eth, clk, &good_rng});
    ASSERT_EQ(rng_acd.start(nif, ip), charon::core::error::ok);
    EXPECT_EQ(rng_acd.stats().entropy_failures, 0U);
    clk.advance_ms(1000U);
    EXPECT_EQ(rng_acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(rng_acd.stats().probes_sent, 1U);
}

TEST(acd_client, detects_probe_collision_and_ignores_self_mac)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::mac_address other_mac{{0x02U, 0xBBU, 0x00U, 0x00U, 0x00U, 0x02U}};
    const charon::netif::ipv4_address ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 99U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<8U> drv(mac_a);
    charon::core::packet_pool<256U, 4U, 32U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    charon::eth::ethernet_layer eth;

    charon::acd::acd_client acd({eth, clk, nullptr});
    event_recorder rec;
    ASSERT_EQ(acd.start(nif, ip, &rec), charon::core::error::ok);

    // Reflected self-MAC probe is ignored.
    const charon::arp::packet self_probe{charon::arp::opcode::request, nif.mac(),
                                         charon::netif::ipv4_address::any(),
                                         charon::netif::mac_address{}, ip};
    EXPECT_EQ(acd.on_arp_packet(nif, self_probe), charon::core::error::ok);
    EXPECT_EQ(acd.state(), charon::acd::acd_state::probing);

    // Foreign simultaneous probe triggers immediate conflict.
    const charon::arp::packet foreign_probe{charon::arp::opcode::request, other_mac,
                                            charon::netif::ipv4_address::any(),
                                            charon::netif::mac_address{}, ip};
    EXPECT_EQ(acd.on_arp_packet(nif, foreign_probe), charon::core::error::ok);
    EXPECT_EQ(acd.state(), charon::acd::acd_state::conflict);
    EXPECT_EQ(rec.conflict_count, 1U);

    acd.stop();
    EXPECT_EQ(acd.state(), charon::acd::acd_state::idle);
}

TEST(acd_client, defends_once_per_interval_and_handles_announcing_conflict)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::mac_address other_mac{{0x02U, 0xBBU, 0x00U, 0x00U, 0x00U, 0x02U}};
    const charon::netif::ipv4_address ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 99U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<16U> drv(mac_a);
    charon::core::packet_pool<256U, 4U, 32U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp({eth, bus, clk});

    charon::acd::acd_config cfg{};
    cfg.probe_wait_ms = 0U;
    cfg.probe_num = 1U;
    cfg.probe_min_ms = 0U;
    cfg.probe_max_ms = 0U;
    cfg.announce_wait_ms = 10U;
    cfg.announce_num = 2U;
    cfg.announce_interval_ms = 2000U;
    cfg.defend_interval_ms = 10000U;

    charon::acd::acd_client acd({eth, clk, nullptr}, cfg);
    arp.set_observer(&acd);
    event_recorder rec;
    ASSERT_EQ(acd.start(nif, ip, &rec), charon::core::error::ok);
    EXPECT_EQ(acd.service(nif), charon::core::error::ok); // Probe 1
    clk.advance_ms(10U);
    EXPECT_EQ(acd.service(nif), charon::core::error::ok); // Announcement 1 -> announcing
    EXPECT_EQ(acd.state(), charon::acd::acd_state::announcing);
    EXPECT_EQ(rec.bound_count, 1U);

    // Conflict during announcing defends once and stays announcing.
    const charon::arp::packet conflict_pkt{charon::arp::opcode::request, other_mac, ip,
                                           charon::netif::mac_address{}, ip};
    EXPECT_EQ(acd.on_arp_packet(nif, conflict_pkt), charon::core::error::ok);
    EXPECT_EQ(acd.state(), charon::acd::acd_state::announcing);
    EXPECT_EQ(acd.stats().defenses_sent, 1U);
    EXPECT_EQ(rec.defended_count, 1U);

    // Announcement 2 transitions to defending.
    clk.advance_ms(2000U);
    EXPECT_EQ(acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(acd.state(), charon::acd::acd_state::defending);

    // Conflict after DEFEND_INTERVAL elapses defends again.
    clk.advance_ms(10000U);
    EXPECT_EQ(acd.on_arp_packet(nif, conflict_pkt), charon::core::error::ok);
    EXPECT_EQ(acd.state(), charon::acd::acd_state::defending);
    EXPECT_EQ(acd.stats().defenses_sent, 2U);

    // Observer TX failure during defense is surfaced through arp_layer::on_eth_payload AND
    // still records conflict arrival time so a follow-up conflict within DEFEND_INTERVAL retreats.
    clk.advance_ms(10000U);
    charon::core::result<charon::core::packet_lease> rx_pkt = pool.acquire(0U);
    ASSERT_TRUE(rx_pkt.has_value());
    charon::core::result<std::span<uint8_t>> rx_span =
        rx_pkt.value()->append(charon::arp::k_packet_size);
    ASSERT_TRUE(rx_span.has_value());
    ASSERT_EQ(charon::arp::write_packet(conflict_pkt, rx_span.value()), charon::core::error::ok);
    // Exhaust remaining 3 pool buffers so ACD's defensive send_arp fails with no_buffer.
    std::array<charon::core::packet_lease, 3> held{};
    for (charon::core::packet_lease& h : held)
    {
        charon::core::result<charon::core::packet_lease> got = pool.acquire(0U);
        ASSERT_TRUE(got.has_value());
        h = std::move(got.value());
    }
    const charon::eth::frame_header dummy_eth{charon::netif::mac_address::broadcast(), other_mac,
                                              static_cast<uint16_t>(charon::eth::ethertype::arp)};
    EXPECT_EQ(arp.on_eth_payload(nif, dummy_eth, std::move(rx_pkt.value())),
              charon::core::error::no_buffer);
    EXPECT_EQ(acd.stats().tx_errors, 1U);
    // Release pool; another conflict 1s later (< DEFEND_INTERVAL) must retreat immediately.
    held = {};
    clk.advance_ms(1000U);
    EXPECT_EQ(acd.on_arp_packet(nif, conflict_pkt), charon::core::error::ok);
    EXPECT_EQ(acd.state(), charon::acd::acd_state::conflict);
    EXPECT_EQ(rec.conflict_count, 1U);

    // retreat_immediately policy retreats on the first conflict without defending.
    cfg.announce_num = 1U;
    cfg.policy = charon::acd::defense_policy::retreat_immediately;
    charon::acd::acd_client retreat_acd({eth, clk, nullptr}, cfg);
    event_recorder retreat_rec;
    ASSERT_EQ(retreat_acd.start(nif, ip, &retreat_rec), charon::core::error::ok);
    EXPECT_EQ(retreat_acd.service(nif), charon::core::error::ok);
    clk.advance_ms(10U);
    EXPECT_EQ(retreat_acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(retreat_acd.state(), charon::acd::acd_state::defending);
    EXPECT_EQ(retreat_acd.on_arp_packet(nif, conflict_pkt), charon::core::error::ok);
    EXPECT_EQ(retreat_acd.state(), charon::acd::acd_state::conflict);
    EXPECT_EQ(retreat_acd.stats().defenses_sent, 0U);
    EXPECT_EQ(retreat_rec.conflict_count, 1U);
}

TEST(acd_client, retries_first_announcement_after_tx_pool_exhaustion)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::ipv4_address ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 55U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<8U> drv(mac_a);
    charon::core::packet_pool<256U, 2U, 32U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    charon::eth::ethernet_layer eth;

    charon::acd::acd_config cfg{};
    cfg.probe_wait_ms = 0U;
    cfg.probe_num = 1U;
    cfg.probe_min_ms = 0U;
    cfg.probe_max_ms = 0U;
    cfg.announce_wait_ms = 10U;
    cfg.announce_num = 2U;

    charon::acd::acd_client acd({eth, clk, nullptr}, cfg);
    event_recorder rec;
    ASSERT_EQ(acd.start(nif, ip, &rec), charon::core::error::ok);

    // Exhaust pool during Probe 1 -> returns no_buffer and increments tx_errors.
    std::array<charon::core::packet_lease, 2> held{};
    for (charon::core::packet_lease& h : held)
    {
        charon::core::result<charon::core::packet_lease> got = pool.acquire(0U);
        ASSERT_TRUE(got.has_value());
        h = std::move(got.value());
    }
    EXPECT_EQ(acd.service(nif), charon::core::error::no_buffer);
    EXPECT_EQ(acd.stats().probes_sent, 0U);
    EXPECT_EQ(acd.stats().tx_errors, 1U);

    // Release pool -> Probe 1 succeeds.
    held = {};
    EXPECT_EQ(acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(acd.stats().probes_sent, 1U);

    // Exhaust pool when first announcement is due -> state stays probing, bound not yet emitted.
    clk.advance_ms(10U);
    for (charon::core::packet_lease& h : held)
    {
        charon::core::result<charon::core::packet_lease> got = pool.acquire(0U);
        ASSERT_TRUE(got.has_value());
        h = std::move(got.value());
    }
    EXPECT_EQ(acd.service(nif), charon::core::error::no_buffer);
    EXPECT_EQ(acd.state(), charon::acd::acd_state::probing);
    EXPECT_EQ(rec.bound_count, 0U);
    EXPECT_EQ(acd.stats().tx_errors, 2U);

    // Release pool -> retry succeeds, transitions to announcing, AND emits bound!
    held = {};
    EXPECT_EQ(acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(acd.state(), charon::acd::acd_state::announcing);
    EXPECT_EQ(acd.stats().announcements_sent, 1U);
    EXPECT_EQ(rec.bound_count, 1U);
}

TEST(acd_client, rate_limits_probing_after_max_conflicts)
{
    const std::array<uint8_t, 6> mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    const charon::netif::mac_address other_mac{{0x02U, 0xBBU, 0x00U, 0x00U, 0x00U, 0x02U}};
    const charon::netif::ipv4_address ip =
        charon::netif::ipv4_address::from_octets(169U, 254U, 1U, 1U);

    charon::pal::mock::mock_clock clk(0U);
    charon::pal::mock::mock_frame_driver<8U> drv(mac_a);
    charon::core::packet_pool<256U, 4U, 32U> pool;
    charon::core::event_bus<4U, 8U> bus;
    charon::netif::network_interface nif(0U, {drv, pool, bus});
    charon::eth::ethernet_layer eth;

    charon::acd::acd_config cfg{};
    cfg.probe_wait_ms = 100U;
    cfg.max_conflicts = 2U;
    cfg.rate_limit_interval_ms = 60000U;

    charon::acd::acd_client acd({eth, clk, nullptr}, cfg);
    const charon::arp::packet conflict_pkt{charon::arp::opcode::reply, other_mac, ip, nif.mac(),
                                           ip};

    // Trigger 2 consecutive conflicts to reach max_conflicts.
    for (uint8_t i = 0U; i < 2U; ++i)
    {
        ASSERT_EQ(acd.start(nif, ip), charon::core::error::ok);
        EXPECT_EQ(acd.on_arp_packet(nif, conflict_pkt), charon::core::error::ok);
        EXPECT_EQ(acd.state(), charon::acd::acd_state::conflict);
    }

    // Third start() is rate-limited to 60,000 ms instead of probe_wait_ms (100 ms).
    ASSERT_EQ(acd.start(nif, ip), charon::core::error::ok);
    clk.advance_ms(59999U);
    EXPECT_EQ(acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(acd.stats().probes_sent, 0U);

    clk.advance_ms(1U);
    EXPECT_EQ(acd.service(nif), charon::core::error::ok);
    EXPECT_EQ(acd.stats().probes_sent, 1U);
}
