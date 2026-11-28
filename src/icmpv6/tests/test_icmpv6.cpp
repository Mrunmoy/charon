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

} // namespace

TEST(icmpv6_message, checksum_and_ndp_option_parsing)
{
    charon::netif::ipv6_address src{};
    src.octets[0] = 0xFEU;
    src.octets[1] = 0x80U;
    src.octets[15] = 0x01U;
    charon::netif::ipv6_address dst = src;
    dst.octets[15] = 0x02U;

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

TEST(icmpv6_layer, slaac_dad_ra_global_autoconfig_and_ndp_echo_over_wire)
{
    two_peer_v6 f;
    f.wire_up();

    // Start SLAAC on both peers -> DAD NS probes sent.
    ASSERT_EQ(f.icmp_a.start_slaac(f.nif_a), charon::core::error::ok);
    ASSERT_EQ(f.icmp_b.start_slaac(f.nif_b), charon::core::error::ok);
    EXPECT_EQ(f.icmp_a.state(), charon::icmpv6::slaac_state::probing_link_local);
    EXPECT_FALSE(f.nif_a.ipv6().link_local_valid);

    f.pump();
    // Advance past DAD wait (1000 ms) -> both link-local addresses become valid, RS sent.
    f.clk.advance_ms(1000U);
    ASSERT_EQ(f.icmp_a.service(f.nif_a), charon::core::error::ok);
    ASSERT_EQ(f.icmp_b.service(f.nif_b), charon::core::error::ok);

    EXPECT_TRUE(f.nif_a.ipv6().link_local_valid);
    EXPECT_TRUE(f.nif_b.ipv6().link_local_valid);
    EXPECT_EQ(f.obs_a.ready_count, 1U);
    EXPECT_EQ(f.icmp_a.stats().tx_rs, 1U);

    // Ping6 from A -> B: triggers automatic NDP NS/NA resolution, flushes Echo Request, gets Reply!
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

    // Inject a Router Advertisement from B advertising 2001:db8:cafe::/64 (A=1, L=1).
    charon::core::result<charon::core::packet_lease> ra_pkt =
        charon::core::acquire_packet(f.pool_a, 0U);
    ASSERT_TRUE(ra_pkt.has_value());
    // RA (16B) + SLLAO (8B) + PIO (32B) = 56 bytes.
    charon::core::result<std::span<uint8_t>> ra_body = ra_pkt.value()->append(56U);
    ASSERT_TRUE(ra_body.has_value());
    std::span<uint8_t> ra = ra_body.value();
    std::fill(ra.begin(), ra.end(), 0U);
    ra[0] = static_cast<uint8_t>(charon::icmpv6::message_type::router_advertisement);
    ra[4] = 64U;                                           // Cur Hop Limit
    charon::core::store_be16(ra.subspan<6U, 2U>(), 1800U); // Router Lifetime
    ASSERT_EQ(charon::icmpv6::write_lla_option(
                  charon::icmpv6::ndp_option_type::source_link_layer_addr,
                  charon::netif::mac_address{two_peer_v6::k_mac_b}, ra.subspan(16U, 8U)),
              charon::core::error::ok);
    // PIO at offset 24 (32 bytes).
    ra[24] = static_cast<uint8_t>(charon::icmpv6::ndp_option_type::prefix_information);
    ra[25] = 4U;  // 32 bytes
    ra[26] = 64U; // /64
    ra[27] = charon::icmpv6::k_pio_flag_on_link | charon::icmpv6::k_pio_flag_autonomous;
    charon::core::store_be32(ra.subspan<28U, 4U>(), 86400U); // Valid lifetime
    charon::core::store_be32(ra.subspan<32U, 4U>(), 14400U); // Preferred lifetime
    ra[40] = 0x20U;
    ra[41] = 0x01U;
    ra[42] = 0x0DU;
    ra[43] = 0xB8U;
    ra[44] = 0xCAU;
    ra[45] = 0xFEU;

    charon::ipv6::header ra_ip{};
    ra_ip.src = f.nif_b.ipv6().link_local;
    ra_ip.dst = charon::netif::ipv6_address::all_nodes_link_local();
    ra_ip.hop_limit = 255U;
    ra_ip.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::icmpv6);
    const uint16_t ra_csum = charon::icmpv6::compute_checksum(ra_ip.src, ra_ip.dst, ra);
    charon::core::store_be16(ra.subspan<2U, 2U>(), ra_csum);

    ASSERT_EQ(f.icmp_a.on_ipv6_payload(f.nif_a, ra_ip, std::move(ra_pkt.value())),
              charon::core::error::ok);
    EXPECT_EQ(f.icmp_a.state(), charon::icmpv6::slaac_state::probing_global);
    EXPECT_EQ(f.nif_a.ipv6().gateway, f.nif_b.ipv6().link_local);
    EXPECT_FALSE(f.nif_a.ipv6().global_valid);

    // Advance past global DAD -> global address becomes valid!
    f.clk.advance_ms(1000U);
    ASSERT_EQ(f.icmp_a.service(f.nif_a), charon::core::error::ok);
    EXPECT_TRUE(f.nif_a.ipv6().global_valid);
    EXPECT_EQ(f.obs_a.ready_count, 2U);
    EXPECT_EQ(f.nif_a.ipv6().global.octets[0], 0x20U);
    EXPECT_EQ(f.nif_a.ipv6().global.octets[5], 0xFEU);
    EXPECT_EQ(f.nif_a.ipv6().global.octets[15], 0x01U);

    EXPECT_EQ(f.pool_a.available(), 12U);
    EXPECT_EQ(f.pool_b.available(), 12U);
}

TEST(icmpv6_layer, dad_detects_conflict_and_rejects_invalid_ndp_packets)
{
    two_peer_v6 f;
    f.wire_up();

    // Give B the exact same link-local address as A (already valid on B).
    const charon::netif::ipv6_address contested_ll =
        charon::netif::ipv6_address::from_eui64_link_local(
            charon::netif::mac_address{two_peer_v6::k_mac_a});
    charon::netif::ipv6_config cfg_b{};
    cfg_b.link_local = contested_ll;
    cfg_b.link_local_valid = true;
    ASSERT_EQ(f.nif_b.set_ipv6_config(cfg_b), charon::core::error::ok);

    // A starts SLAAC -> sends DAD NS -> B defends with NA to ff02::1 -> A detects DAD conflict!
    ASSERT_EQ(f.icmp_a.start_slaac(f.nif_a), charon::core::error::ok);
    f.pump();

    EXPECT_EQ(f.icmp_a.state(), charon::icmpv6::slaac_state::conflict);
    EXPECT_EQ(f.icmp_a.stats().dad_conflicts, 1U);
    EXPECT_EQ(f.obs_a.conflict_count, 1U);
    EXPECT_TRUE(f.nif_a.ipv6().link_local.is_unspecified());
    EXPECT_FALSE(f.nif_a.ipv6().link_local_valid);

    // RFC 4861 security guard: NS with hop_limit != 255 MUST be dropped as malformed.
    charon::core::result<charon::core::packet_lease> bad_ns =
        charon::core::acquire_packet(f.pool_a, 0U);
    ASSERT_TRUE(bad_ns.has_value());
    charon::core::result<std::span<uint8_t>> ns_body =
        bad_ns.value()->append(charon::icmpv6::k_ns_na_min_size);
    ASSERT_TRUE(ns_body.has_value());
    std::fill(ns_body.value().begin(), ns_body.value().end(), 0U);
    ns_body.value()[0] = static_cast<uint8_t>(charon::icmpv6::message_type::neighbor_solicitation);
    charon::ipv6::header iph{};
    iph.src = contested_ll;
    iph.dst = contested_ll.solicited_node_multicast();
    iph.hop_limit = 64U; // Invalid for NDP!
    const uint16_t csum = charon::icmpv6::compute_checksum(iph.src, iph.dst, ns_body.value());
    charon::core::store_be16(ns_body.value().subspan<2U, 2U>(), csum);

    EXPECT_EQ(f.icmp_a.on_ipv6_payload(f.nif_a, iph, std::move(bad_ns.value())),
              charon::core::error::malformed_packet);
    EXPECT_EQ(f.icmp_a.stats().rx_malformed, 1U);
}
