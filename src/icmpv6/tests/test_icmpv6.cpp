// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/byte_order.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/icmpv6/message.hpp"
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

class recording_observer final : public charon::icmpv6::icmpv6_observer
{
public:
    void on_echo_reply(const charon::netif::ipv6_address& src, const uint16_t id,
                       const uint16_t seq, const std::span<const uint8_t> payload) noexcept override
    {
        ++reply_count;
        last_src = src;
        last_id = id;
        last_seq = seq;
        last_len = std::min(payload.size(), last_payload.size());
        std::copy_n(payload.begin(), last_len, last_payload.begin());
    }

    void on_slaac_address_ready(const charon::core::interface_id /*if_id*/,
                                const charon::netif::ipv6_address& addr) noexcept override
    {
        ++ready_count;
        last_ready_addr = addr;
    }

    void on_dad_conflict(const charon::core::interface_id /*if_id*/,
                         const charon::netif::ipv6_address& addr) noexcept override
    {
        ++conflict_count;
        last_conflict_addr = addr;
    }

    size_t reply_count{0};
    charon::netif::ipv6_address last_src{};
    uint16_t last_id{0};
    uint16_t last_seq{0};
    size_t last_len{0};
    std::array<uint8_t, 64> last_payload{};

    size_t ready_count{0};
    charon::netif::ipv6_address last_ready_addr{};
    size_t conflict_count{0};
    charon::netif::ipv6_address last_conflict_addr{};
};

struct two_peer_v6
{
    static constexpr std::array<uint8_t, 6> k_mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    static constexpr std::array<uint8_t, 6> k_mac_b = {0x02U, 0xBBU, 0x00U, 0x00U, 0x00U, 0x02U};

    charon::pal::mock::mock_clock clk{0U};
    charon::pal::mock::mock_frame_driver<16U> drv_a{k_mac_a};
    charon::pal::mock::mock_frame_driver<16U> drv_b{k_mac_b};
    charon::core::packet_pool<1600U, 12U, 64U> pool_a;
    charon::core::packet_pool<1600U, 12U, 64U> pool_b;
    charon::core::event_bus<4U, 8U> bus_a;
    charon::core::event_bus<4U, 8U> bus_b;

    charon::netif::network_interface nif_a{0U, {drv_a, pool_a, bus_a}};
    charon::netif::network_interface nif_b{1U, {drv_b, pool_b, bus_b}};

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    charon::ipv6::ipv6_layer ipv6_a{{eth_a, nullptr}};
    charon::ipv6::ipv6_layer ipv6_b{{eth_b, nullptr}};

    recording_observer obs_a;
    recording_observer obs_b;
    charon::icmpv6::icmpv6_layer icmp_a{{eth_a, ipv6_a, clk, &obs_a}};
    charon::icmpv6::icmpv6_layer icmp_b{{eth_b, ipv6_b, clk, &obs_b}};

    void wire_up()
    {
        ipv6_a.set_neighbor_resolver(&icmp_a);
        ipv6_b.set_neighbor_resolver(&icmp_b);
        ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::ipv6, ipv6_a),
                  charon::core::error::ok);
        ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv6, ipv6_b),
                  charon::core::error::ok);
        ASSERT_EQ(ipv6_a.register_handler(charon::ipv6::next_header::icmpv6, icmp_a),
                  charon::core::error::ok);
        ASSERT_EQ(ipv6_b.register_handler(charon::ipv6::next_header::icmpv6, icmp_b),
                  charon::core::error::ok);
    }

    void activate_both_link_local()
    {
        ASSERT_EQ(icmp_a.start_slaac(nif_a), charon::core::error::ok);
        ASSERT_EQ(icmp_b.start_slaac(nif_b), charon::core::error::ok);
        pump();
        clk.advance_ms(1000U);
        ASSERT_EQ(icmp_a.service(nif_a), charon::core::error::ok);
        ASSERT_EQ(icmp_b.service(nif_b), charon::core::error::ok);
        pump();
    }

    void pump(const int max_rounds = 6)
    {
        for (int r = 0; r < max_rounds; ++r)
        {
            const size_t ab =
                charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_a, drv_b);
            if (ab > 0U)
            {
                while (true)
                {
                    charon::core::result<charon::core::packet_lease> rx = nif_b.poll_rx();
                    if (!rx)
                    {
                        break;
                    }
                    EXPECT_EQ(eth_b.on_rx(nif_b, std::move(rx.value())), charon::core::error::ok);
                }
            }

            const size_t ba =
                charon::pal::mock::mock_frame_driver<16U>::transfer_wire(drv_b, drv_a);
            if (ba > 0U)
            {
                while (true)
                {
                    charon::core::result<charon::core::packet_lease> rx = nif_a.poll_rx();
                    if (!rx)
                    {
                        break;
                    }
                    EXPECT_EQ(eth_a.on_rx(nif_a, std::move(rx.value())), charon::core::error::ok);
                }
            }

            if (ab == 0U && ba == 0U)
            {
                break;
            }
        }
    }
};

charon::netif::ipv6_address make_ll(const uint8_t last_octet) noexcept
{
    charon::netif::ipv6_address addr{};
    addr.octets[0] = 0xFEU;
    addr.octets[1] = 0x80U;
    addr.octets[15] = last_octet;
    return addr;
}

} // namespace

TEST(icmpv6_message, checksum_and_ndp_option_parsing)
{
    const charon::netif::ipv6_address src = make_ll(1U);
    const charon::netif::ipv6_address dst = make_ll(2U);

    std::array<uint8_t, 8> echo = {128U, 0U, 0U, 0U, 0U, 1U, 0U, 1U};
    const uint16_t csum = charon::icmpv6::compute_checksum(src, dst, echo);
    EXPECT_EQ(csum, 0x82B6U);
    charon::core::store_be16(std::span<uint8_t>(echo).subspan<2U, 2U>(), csum);
    EXPECT_TRUE(charon::icmpv6::verify_checksum(src, dst, echo));
    echo[7] ^= 0x01U;
    EXPECT_FALSE(charon::icmpv6::verify_checksum(src, dst, echo));

    // Zero-length NDP option MUST be rejected per RFC 4861 Section 4.6.
    const std::array<uint8_t, 8> zero_len_opt = {1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    EXPECT_EQ(charon::icmpv6::parse_ndp_options(zero_len_opt).err(),
              charon::core::error::malformed_packet);
}

TEST(icmpv6_layer, ndp_resolution_and_echo_over_wire)
{
    two_peer_v6 f;
    f.wire_up();
    f.activate_both_link_local();

    const std::array<uint8_t, 6> ping_body = {'p', 'i', 'n', 'g', '6', '!'};
    ASSERT_EQ(
        f.icmp_a.send_echo_request(f.nif_a, f.nif_b.ipv6().link_local, 0x1234U, 1U, ping_body),
        charon::core::error::ok);
    EXPECT_EQ(f.ipv6_a.stats().tx_queued_ndp, 1U);

    f.pump();

    EXPECT_EQ(f.icmp_a.stats().tx_ns, 2U); // 1 DAD + 1 neighbor resolution
    EXPECT_EQ(f.icmp_b.stats().tx_na, 1U);
    EXPECT_EQ(f.obs_a.reply_count, 1U);
    EXPECT_EQ(f.obs_a.last_id, 0x1234U);
    EXPECT_EQ(f.obs_a.last_seq, 1U);
    EXPECT_EQ(f.obs_a.last_len, ping_body.size());
    EXPECT_TRUE(std::equal(ping_body.begin(), ping_body.end(), f.obs_a.last_payload.begin()));
    EXPECT_EQ(f.pool_a.available(), 12U);
    EXPECT_EQ(f.pool_b.available(), 12U);
}

TEST(icmpv6_layer, slaac_ra_global_autoconfig_and_router_lifetime_zero)
{
    two_peer_v6 f;
    f.wire_up();
    f.activate_both_link_local();

    const auto inject_ra = [&](const uint16_t router_lifetime,
                               const uint8_t hop_limit) -> charon::core::error
    {
        charon::core::result<charon::core::packet_lease> ra_pkt =
            charon::core::acquire_packet(f.pool_a, 0U);
        EXPECT_TRUE(ra_pkt.has_value());
        charon::core::result<std::span<uint8_t>> ra_body = ra_pkt.value()->append(56U);
        EXPECT_TRUE(ra_body.has_value());
        std::span<uint8_t> ra = ra_body.value();
        std::fill(ra.begin(), ra.end(), 0U);
        ra[0] = static_cast<uint8_t>(charon::icmpv6::message_type::router_advertisement);
        ra[4] = 64U;
        charon::core::store_be16(ra.subspan<6U, 2U>(), router_lifetime);
        EXPECT_EQ(charon::icmpv6::write_lla_option(
                      charon::icmpv6::ndp_option_type::source_link_layer_addr,
                      charon::netif::mac_address{two_peer_v6::k_mac_b}, ra.subspan(16U, 8U)),
                  charon::core::error::ok);
        ra[24] = static_cast<uint8_t>(charon::icmpv6::ndp_option_type::prefix_information);
        ra[25] = 4U;
        ra[26] = 64U;
        ra[27] = charon::icmpv6::k_pio_flag_on_link | charon::icmpv6::k_pio_flag_autonomous;
        charon::core::store_be32(ra.subspan<28U, 4U>(), 86400U);
        charon::core::store_be32(ra.subspan<32U, 4U>(), 14400U);
        ra[40] = 0x20U;
        ra[41] = 0x01U;
        ra[42] = 0x0DU;
        ra[43] = 0xB8U;
        ra[44] = 0xCAU;
        ra[45] = 0xFEU;

        charon::ipv6::header ra_ip{};
        ra_ip.src = f.nif_b.ipv6().link_local;
        ra_ip.dst = charon::netif::ipv6_address::all_nodes_link_local();
        ra_ip.hop_limit = hop_limit;
        ra_ip.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::icmpv6);
        const uint16_t ra_csum = charon::icmpv6::compute_checksum(ra_ip.src, ra_ip.dst, ra);
        charon::core::store_be16(ra.subspan<2U, 2U>(), ra_csum);
        return f.icmp_a.on_ipv6_payload(f.nif_a, ra_ip, std::move(ra_pkt.value()));
    };

    // RA with hop_limit != 255 MUST be rejected.
    EXPECT_EQ(inject_ra(1800U, 64U), charon::core::error::malformed_packet);
    EXPECT_TRUE(f.nif_a.ipv6().gateway.is_unspecified());

    // Valid RA configures gateway and starts global DAD.
    ASSERT_EQ(inject_ra(1800U, 255U), charon::core::error::ok);
    EXPECT_EQ(f.icmp_a.state(), charon::icmpv6::slaac_state::probing_global);
    EXPECT_EQ(f.nif_a.ipv6().gateway, f.nif_b.ipv6().link_local);
    f.clk.advance_ms(1000U);
    ASSERT_EQ(f.icmp_a.service(f.nif_a), charon::core::error::ok);
    EXPECT_TRUE(f.nif_a.ipv6().global_valid);
    EXPECT_EQ(f.obs_a.ready_count, 2U);

    // RA with router_lifetime == 0 removes default router (RFC 4861 §6.3.4).
    ASSERT_EQ(inject_ra(0U, 255U), charon::core::error::ok);
    EXPECT_TRUE(f.nif_a.ipv6().gateway.is_unspecified());
}

TEST(icmpv6_layer, dad_conflict_unicast_ns_ignore_and_security_guards)
{
    two_peer_v6 f;
    f.wire_up();

    // Start SLAAC on A (link_local is tentative).
    ASSERT_EQ(f.icmp_a.start_slaac(f.nif_a), charon::core::error::ok);
    const charon::netif::ipv6_address tentative_ll = f.nif_a.ipv6().link_local;

    // 1. RFC 4862 §5.4.3: Unicast-sourced NS targeting our tentative address MUST be silently
    // discarded (no DAD conflict, no SLLAO cache update).
    {
        charon::core::result<charon::core::packet_lease> ns_pkt =
            charon::core::acquire_packet(f.pool_a, 0U);
        ASSERT_TRUE(ns_pkt.has_value());
        charon::core::result<std::span<uint8_t>> body = ns_pkt.value()->append(
            charon::icmpv6::k_ns_na_min_size + charon::icmpv6::k_lla_option_size);
        ASSERT_TRUE(body.has_value());
        std::fill(body.value().begin(), body.value().end(), 0U);
        body.value()[0] = static_cast<uint8_t>(charon::icmpv6::message_type::neighbor_solicitation);
        std::copy_n(tentative_ll.octets.begin(), 16, body.value().begin() + 8);
        ASSERT_EQ(charon::icmpv6::write_lla_option(
                      charon::icmpv6::ndp_option_type::source_link_layer_addr,
                      charon::netif::mac_address{two_peer_v6::k_mac_b},
                      body.value().subspan(charon::icmpv6::k_ns_na_min_size,
                                           charon::icmpv6::k_lla_option_size)),
                  charon::core::error::ok);
        charon::ipv6::header iph{};
        iph.src = make_ll(0x55U);
        iph.dst = tentative_ll.solicited_node_multicast();
        iph.hop_limit = 255U;
        const uint16_t csum = charon::icmpv6::compute_checksum(iph.src, iph.dst, body.value());
        charon::core::store_be16(body.value().subspan<2U, 2U>(), csum);

        EXPECT_EQ(f.icmp_a.on_ipv6_payload(f.nif_a, iph, std::move(ns_pkt.value())),
                  charon::core::error::ok);
        EXPECT_EQ(f.icmp_a.state(), charon::icmpv6::slaac_state::probing_link_local);
        EXPECT_EQ(f.obs_a.conflict_count, 0U);
        EXPECT_FALSE(f.icmp_a.lookup(f.nif_a.id(), make_ll(0x55U)).has_value());
    }

    // 2. Peer owning the same address defends via NA -> DAD conflict detected!
    charon::netif::ipv6_config cfg_b{};
    cfg_b.link_local = tentative_ll;
    cfg_b.link_local_valid = true;
    ASSERT_EQ(f.nif_b.set_ipv6_config(cfg_b), charon::core::error::ok);
    f.pump();
    EXPECT_EQ(f.icmp_a.state(), charon::icmpv6::slaac_state::conflict);
    EXPECT_EQ(f.obs_a.conflict_count, 1U);
    EXPECT_TRUE(f.nif_a.ipv6().link_local.is_unspecified());

    // 3. RFC 4861 §7.1.2: NA with S=1 sent to multicast dst MUST be rejected.
    {
        charon::core::result<charon::core::packet_lease> bad_na =
            charon::core::acquire_packet(f.pool_a, 0U);
        ASSERT_TRUE(bad_na.has_value());
        charon::core::result<std::span<uint8_t>> body =
            bad_na.value()->append(charon::icmpv6::k_ns_na_min_size);
        ASSERT_TRUE(body.has_value());
        std::fill(body.value().begin(), body.value().end(), 0U);
        body.value()[0] =
            static_cast<uint8_t>(charon::icmpv6::message_type::neighbor_advertisement);
        charon::core::store_be32(body.value().subspan<4U, 4U>(),
                                 charon::icmpv6::k_na_flag_solicited);
        std::copy_n(make_ll(9U).octets.begin(), 16, body.value().begin() + 8);
        charon::ipv6::header iph{};
        iph.src = make_ll(9U);
        iph.dst = charon::netif::ipv6_address::all_nodes_link_local();
        iph.hop_limit = 255U;
        const uint16_t csum = charon::icmpv6::compute_checksum(iph.src, iph.dst, body.value());
        charon::core::store_be16(body.value().subspan<2U, 2U>(), csum);
        EXPECT_EQ(f.icmp_a.on_ipv6_payload(f.nif_a, iph, std::move(bad_na.value())),
                  charon::core::error::malformed_packet);
    }

    // 4. RFC 4861 §7.2.5: Unsolicited NA with no cache entry or pending entry MUST NOT create one.
    {
        const charon::netif::ipv6_address stranger = make_ll(0x77U);
        charon::core::result<charon::core::packet_lease> unsol_na =
            charon::core::acquire_packet(f.pool_a, 0U);
        ASSERT_TRUE(unsol_na.has_value());
        charon::core::result<std::span<uint8_t>> body = unsol_na.value()->append(
            charon::icmpv6::k_ns_na_min_size + charon::icmpv6::k_lla_option_size);
        ASSERT_TRUE(body.has_value());
        std::fill(body.value().begin(), body.value().end(), 0U);
        body.value()[0] =
            static_cast<uint8_t>(charon::icmpv6::message_type::neighbor_advertisement);
        charon::core::store_be32(body.value().subspan<4U, 4U>(),
                                 charon::icmpv6::k_na_flag_override);
        std::copy_n(stranger.octets.begin(), 16, body.value().begin() + 8);
        ASSERT_EQ(charon::icmpv6::write_lla_option(
                      charon::icmpv6::ndp_option_type::target_link_layer_addr,
                      charon::netif::mac_address{{0x02U, 0xDEU, 0xADU, 0xBEU, 0xEFU, 0x01U}},
                      body.value().subspan(charon::icmpv6::k_ns_na_min_size,
                                           charon::icmpv6::k_lla_option_size)),
                  charon::core::error::ok);
        charon::ipv6::header iph{};
        iph.src = stranger;
        iph.dst = charon::netif::ipv6_address::all_nodes_link_local();
        iph.hop_limit = 255U;
        const uint16_t csum = charon::icmpv6::compute_checksum(iph.src, iph.dst, body.value());
        charon::core::store_be16(body.value().subspan<2U, 2U>(), csum);
        EXPECT_EQ(f.icmp_a.on_ipv6_payload(f.nif_a, iph, std::move(unsol_na.value())),
                  charon::core::error::ok);
        EXPECT_FALSE(f.icmp_a.lookup(f.nif_a.id(), stranger).has_value());
    }
}

TEST(icmpv6_layer, neighbor_cache_lru_eviction_and_pending_queue_timeout)
{
    two_peer_v6 f;
    f.wire_up();
    f.activate_both_link_local();

    // 1. Fill all 16 Neighbor Cache slots via inbound NS with SLLAO at increasing timestamps.
    const auto inject_ns_sllao = [&](const uint8_t id_octet)
    {
        charon::core::result<charon::core::packet_lease> pkt =
            charon::core::acquire_packet(f.pool_a, 0U);
        ASSERT_TRUE(pkt.has_value());
        charon::core::result<std::span<uint8_t>> body = pkt.value()->append(
            charon::icmpv6::k_ns_na_min_size + charon::icmpv6::k_lla_option_size);
        ASSERT_TRUE(body.has_value());
        std::fill(body.value().begin(), body.value().end(), 0U);
        body.value()[0] = static_cast<uint8_t>(charon::icmpv6::message_type::neighbor_solicitation);
        std::copy_n(make_ll(0xFEU).octets.begin(), 16, body.value().begin() + 8);
        ASSERT_EQ(charon::icmpv6::write_lla_option(
                      charon::icmpv6::ndp_option_type::source_link_layer_addr,
                      charon::netif::mac_address{{0x02U, 0x11U, 0x22U, 0x33U, 0x44U, id_octet}},
                      body.value().subspan(charon::icmpv6::k_ns_na_min_size,
                                           charon::icmpv6::k_lla_option_size)),
                  charon::core::error::ok);
        charon::ipv6::header iph{};
        iph.src = make_ll(id_octet);
        iph.dst = charon::netif::ipv6_address::all_nodes_link_local();
        iph.hop_limit = 255U;
        const uint16_t csum = charon::icmpv6::compute_checksum(iph.src, iph.dst, body.value());
        charon::core::store_be16(body.value().subspan<2U, 2U>(), csum);
        ASSERT_EQ(f.icmp_a.on_ipv6_payload(f.nif_a, iph, std::move(pkt.value())),
                  charon::core::error::ok);
    };

    for (uint8_t i = 1U; i <= 16U; ++i)
    {
        f.clk.advance_ms(10U);
        inject_ns_sllao(i);
    }
    // Touch entry #1 so entry #2 is now the least recently used.
    f.clk.advance_ms(10U);
    EXPECT_TRUE(f.icmp_a.lookup(f.nif_a.id(), make_ll(1U)).has_value());

    // Insert entry #17 -> MUST evict #2 (LRU), keeping #1 and #16!
    f.clk.advance_ms(10U);
    inject_ns_sllao(17U);
    EXPECT_TRUE(f.icmp_a.lookup(f.nif_a.id(), make_ll(1U)).has_value());
    EXPECT_FALSE(f.icmp_a.lookup(f.nif_a.id(), make_ll(2U)).has_value());
    EXPECT_TRUE(f.icmp_a.lookup(f.nif_a.id(), make_ll(17U)).has_value());

    // 2. Pending queue exhaustion (4 slots) and NS retransmit / timeout release.
    const std::array<uint8_t, 4> dummy = {1U, 2U, 3U, 4U};
    for (uint8_t i = 0U; i < 4U; ++i)
    {
        EXPECT_EQ(f.icmp_a.send_echo_request(f.nif_a, make_ll(static_cast<uint8_t>(0xA0U + i)), 1U,
                                             i, dummy),
                  charon::core::error::ok);
    }
    // 5th pending destination returns queue_full.
    EXPECT_EQ(f.icmp_a.send_echo_request(f.nif_a, make_ll(0xA4U), 1U, 4U, dummy),
              charon::core::error::queue_full);

    // Advance through MAX_MULTICAST_SOLICIT (3) retries -> all 4 pending leases are released!
    for (int step = 0; step < 3; ++step)
    {
        f.clk.advance_ms(1000U);
        ASSERT_EQ(f.icmp_a.service(f.nif_a), charon::core::error::ok);
    }
    EXPECT_EQ(f.icmp_a.stats().pending_expired, 4U);
    EXPECT_EQ(f.pool_a.available(), 12U);
}
