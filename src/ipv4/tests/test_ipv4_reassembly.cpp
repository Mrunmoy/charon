// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/eth/frame.hpp"
#include "charon/ipv4/header.hpp"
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
#include <span>
#include <vector>

namespace
{

constexpr std::array<uint8_t, 6> k_mac_a = {0x02U, 0x99U, 0x00U, 0x00U, 0x00U, 0x01U};
constexpr std::array<uint8_t, 6> k_mac_b = {0x02U, 0x99U, 0x00U, 0x00U, 0x00U, 0x02U};

class payload_sink final : public charon::ipv4::protocol_handler
{
public:
    uint32_t rx_count{0U};
    std::vector<uint8_t> last_payload{};
    charon::ipv4::header last_hdr{};

    charon::core::error on_ipv4_payload(charon::netif::network_interface& /*nif*/,
                                        const charon::ipv4::header& hdr,
                                        charon::core::packet_lease payload) noexcept override
    {
        ++rx_count;
        last_hdr = hdr;
        const std::span<const uint8_t> bytes = payload->data();
        last_payload.assign(bytes.begin(), bytes.end());
        return charon::core::error::ok;
    }
};

class configurable_mtu_driver final : public charon::pal::frame_driver
{
public:
    configurable_mtu_driver(const std::array<uint8_t, 6> mac, const uint16_t mtu_val) noexcept
        : m_inner(mac, true)
        , m_mtu(mtu_val)
    {
    }

    [[nodiscard]] charon::core::error
    send_frame(const std::span<const uint8_t> frame) noexcept override
    {
        return m_inner.send_frame(frame);
    }

    [[nodiscard]] charon::core::result<size_t>
    recv_frame(const std::span<uint8_t> dst) noexcept override
    {
        return m_inner.recv_frame(dst);
    }

    [[nodiscard]] bool link_up() const noexcept override
    {
        return m_inner.link_up();
    }

    [[nodiscard]] std::array<uint8_t, 6> mac_address() const noexcept override
    {
        return m_inner.mac_address();
    }

    [[nodiscard]] uint16_t mtu() const noexcept override
    {
        return m_mtu;
    }

    [[nodiscard]] charon::core::error inject_rx(const std::span<const uint8_t> frame) noexcept
    {
        return m_inner.inject_rx(frame);
    }

    [[nodiscard]] size_t tx_pending() const noexcept
    {
        return m_inner.tx_pending();
    }

    [[nodiscard]] bool pop_tx(charon::pal::mock::captured_frame& out) noexcept
    {
        return m_inner.pop_tx(out);
    }

private:
    charon::pal::mock::mock_frame_driver<32U> m_inner;
    uint16_t m_mtu;
};

struct reasm_node
{
    charon::pal::mock::mock_clock& clk;
    configurable_mtu_driver drv;
    charon::core::packet_pool<1600U, 32U, 64U> pool;
    charon::core::event_bus<8U, 16U> bus;
    charon::netif::network_interface nif;
    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp;
    charon::ipv4::ipv4_layer ipv4;
    charon::ipv4::fragment_reassembler reasm;
    payload_sink sink;

    reasm_node(charon::pal::mock::mock_clock& clock_ref, const std::array<uint8_t, 6> mac,
               const charon::netif::ipv4_address ip, const uint16_t mtu = 1500U,
               const uint32_t timeout_ms = 30000U)
        : clk(clock_ref)
        , drv(mac, mtu)
        , nif(0U, {drv, pool, bus})
        , arp({eth, bus, clk})
        , ipv4({eth, arp})
        , reasm(clk, {timeout_ms})
    {
        const charon::netif::ipv4_address mask =
            charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
        EXPECT_EQ(nif.set_ipv4_config({ip, mask, charon::netif::ipv4_address::any()}),
                  charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::arp, arp), charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, ipv4),
                  charon::core::error::ok);
        EXPECT_EQ(ipv4.register_handler(charon::ipv4::protocol::udp, sink),
                  charon::core::error::ok);
        ipv4.set_reassembler(&reasm);
    }
};

std::vector<uint8_t> build_fragment_frame(const std::array<uint8_t, 6> dst_mac,
                                          const std::array<uint8_t, 6> src_mac,
                                          const charon::netif::ipv4_address src_ip,
                                          const charon::netif::ipv4_address dst_ip,
                                          const uint16_t id, const uint16_t offset_bytes,
                                          const bool more_frags,
                                          const std::span<const uint8_t> body)
{
    std::vector<uint8_t> frame(
        charon::eth::k_header_size + charon::ipv4::k_min_header_size + body.size(), 0U);
    const charon::eth::frame_header eh{
        {dst_mac}, {src_mac}, static_cast<uint16_t>(charon::eth::ethertype::ipv4)};
    EXPECT_EQ(charon::eth::write_header(eh, frame), charon::core::error::ok);

    charon::ipv4::header h{};
    h.ihl_bytes = charon::ipv4::k_min_header_size;
    h.total_length = static_cast<uint16_t>(charon::ipv4::k_min_header_size + body.size());
    h.identification = id;
    h.flags_fragment = static_cast<uint16_t>((more_frags ? charon::ipv4::k_flag_mf : 0U) |
                                             static_cast<uint16_t>(offset_bytes / 8U));
    h.ttl = 64U;
    h.proto = static_cast<uint8_t>(charon::ipv4::protocol::udp);
    h.src = src_ip;
    h.dst = dst_ip;
    EXPECT_EQ(charon::ipv4::write_header(
                  h, std::span<uint8_t>(frame).subspan(charon::eth::k_header_size)),
              charon::core::error::ok);
    std::copy(body.begin(), body.end(),
              frame.begin() + static_cast<std::ptrdiff_t>(charon::eth::k_header_size +
                                                          charon::ipv4::k_min_header_size));
    return frame;
}

charon::core::error inject_frame(reasm_node& n, const std::span<const uint8_t> raw)
{
    const charon::core::error push_err = n.drv.inject_rx(raw);
    if (push_err != charon::core::error::ok)
    {
        return push_err;
    }
    charon::core::result<charon::core::packet_lease> rx = n.nif.poll_rx();
    if (!rx.has_value())
    {
        return rx.err();
    }
    return n.eth.on_rx(n.nif, std::move(rx.value()));
}

} // namespace

TEST(ipv4_reassembly, out_of_order_three_fragment_reassembly_through_ipv4_layer)
{
    charon::pal::mock::mock_clock clk{1000U};
    const charon::netif::ipv4_address local_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 2U, 1U);
    const charon::netif::ipv4_address peer_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 2U, 2U);
    reasm_node n{clk, k_mac_a, local_ip};

    std::array<uint8_t, 53U> full{};
    for (size_t i = 0U; i < full.size(); ++i)
    {
        full[i] = static_cast<uint8_t>(i + 1U);
    }

    const std::vector<uint8_t> f0 =
        build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, 0x1111U, 0U, true,
                             std::span<const uint8_t>(full).subspan(0U, 24U));
    const std::vector<uint8_t> f1 =
        build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, 0x1111U, 24U, true,
                             std::span<const uint8_t>(full).subspan(24U, 16U));
    const std::vector<uint8_t> f2 =
        build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, 0x1111U, 40U, false,
                             std::span<const uint8_t>(full).subspan(40U, 13U));

    // Deliver out of order: f2 (final), f0 (first), f1 (middle).
    EXPECT_EQ(inject_frame(n, f2), charon::core::error::ok);
    EXPECT_EQ(n.sink.rx_count, 0U);
    EXPECT_EQ(n.reasm.active_slots(), 1U);

    EXPECT_EQ(inject_frame(n, f0), charon::core::error::ok);
    EXPECT_EQ(n.sink.rx_count, 0U);

    EXPECT_EQ(inject_frame(n, f1), charon::core::error::ok);
    ASSERT_EQ(n.sink.rx_count, 1U);
    EXPECT_EQ(n.reasm.active_slots(), 0U);
    EXPECT_EQ(n.ipv4.stats().rx_reassembled, 1U);
    EXPECT_EQ(n.sink.last_payload.size(), full.size());
    EXPECT_TRUE(std::equal(full.begin(), full.end(), n.sink.last_payload.begin()));
}

TEST(ipv4_reassembly, tx_fragmentation_and_rx_reassembly_over_small_mtu)
{
    charon::pal::mock::mock_clock clk{1000U};
    const charon::netif::ipv4_address ip_a =
        charon::netif::ipv4_address::from_octets(10U, 0U, 3U, 1U);
    const charon::netif::ipv4_address ip_b =
        charon::netif::ipv4_address::from_octets(10U, 0U, 3U, 2U);

    // Node A has a small 300-byte MTU so a 700-byte payload must fragment into 3 packets.
    reasm_node a{clk, k_mac_a, ip_a, 300U};
    reasm_node b{clk, k_mac_b, ip_b, 1500U};

    // Prime ARP via broadcast or direct transmit.
    charon::core::result<charon::core::packet_lease> lease =
        charon::core::acquire_packet(a.nif.allocator());
    ASSERT_TRUE(lease.has_value());
    charon::core::result<std::span<uint8_t>> body = lease.value()->append(700U);
    ASSERT_TRUE(body.has_value());
    for (size_t i = 0U; i < 700U; ++i)
    {
        body.value()[i] = static_cast<uint8_t>((i * 7U) & 0xFFU);
    }

    // With DF=true, 700 B payload over 300 B MTU must fail with invalid_length.
    {
        charon::core::result<charon::core::packet_lease> df_lease =
            charon::core::acquire_packet(a.nif.allocator());
        ASSERT_TRUE(df_lease.has_value());
        ASSERT_TRUE(df_lease.value()->append(700U).has_value());
        EXPECT_EQ(a.ipv4.transmit(a.nif,
                                  {charon::netif::ipv4_address::broadcast(),
                                   charon::ipv4::protocol::udp, 64U, 0U, true},
                                  std::move(df_lease.value())),
                  charon::core::error::invalid_length);
    }

    // With DF=false, broadcast 700 B payload fragments cleanly into 3 packets (272 + 272 + 156).
    ASSERT_EQ(a.ipv4.transmit(a.nif,
                              {charon::netif::ipv4_address::broadcast(),
                               charon::ipv4::protocol::udp, 64U, 0U, false},
                              std::move(lease.value())),
              charon::core::error::ok);
    EXPECT_EQ(a.ipv4.stats().tx_fragments, 3U);
    ASSERT_EQ(a.drv.tx_pending(), 3U);

    // Feed all 3 fragments into node B.
    charon::pal::mock::captured_frame f{};
    while (a.drv.pop_tx(f))
    {
        EXPECT_EQ(inject_frame(b, f.span()), charon::core::error::ok);
    }

    ASSERT_EQ(b.sink.rx_count, 1U);
    ASSERT_EQ(b.sink.last_payload.size(), 700U);
    for (size_t i = 0U; i < 700U; ++i)
    {
        EXPECT_EQ(b.sink.last_payload[i], static_cast<uint8_t>((i * 7U) & 0xFFU));
    }
}

TEST(ipv4_reassembly, overlap_malformed_and_oversize_attacks_rejected)
{
    charon::pal::mock::mock_clock clk{1000U};
    const charon::netif::ipv4_address local_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 4U, 1U);
    const charon::netif::ipv4_address peer_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 4U, 2U);
    reasm_node n{clk, k_mac_a, local_ip};

    // 1. Overlapping fragment (Teardrop): [0, 24) then [16, 32) -> slot discarded.
    const std::array<uint8_t, 24U> b0{};
    const std::array<uint8_t, 16U> b1{};
    EXPECT_EQ(inject_frame(n, build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, 0x2222U, 0U,
                                                   true, b0)),
              charon::core::error::ok);
    EXPECT_EQ(inject_frame(n, build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, 0x2222U,
                                                   16U, false, b1)),
              charon::core::error::malformed_packet);
    EXPECT_EQ(n.reasm.active_slots(), 0U);
    EXPECT_EQ(n.reasm.stats().fragments_dropped_overlap, 1U);

    // 2. Forged final fragment ending before already-received bytes: [48, 64) then MF=0 [16, 32).
    EXPECT_EQ(inject_frame(n, build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, 0x3333U,
                                                   48U, true, b1)),
              charon::core::error::ok);
    EXPECT_EQ(inject_frame(n, build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, 0x3333U,
                                                   16U, false, b1)),
              charon::core::error::malformed_packet);
    EXPECT_EQ(n.reasm.active_slots(), 0U);
    EXPECT_EQ(n.reasm.stats().fragments_dropped_overlap, 2U);

    // 3. Non-final fragment with length not a multiple of 8 bytes (13 B with MF=1) -> malformed.
    const std::array<uint8_t, 13U> unaligned{};
    EXPECT_EQ(inject_frame(n, build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, 0x4444U, 0U,
                                                   true, unaligned)),
              charon::core::error::malformed_packet);
    EXPECT_EQ(n.reasm.stats().fragments_dropped_malformed, 1U);

    // 4. Oversize fragment extending past k_max_datagram_size (offset 1496 + 16 = 1512 > 1500).
    EXPECT_EQ(inject_frame(n, build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, 0x5555U,
                                                   1496U, false, b1)),
              charon::core::error::no_buffer);
    EXPECT_EQ(n.reasm.stats().fragments_dropped_oversize, 1U);
}

TEST(ipv4_reassembly, timeout_eviction_and_table_full_bounds)
{
    charon::pal::mock::mock_clock clk{1000U};
    const charon::netif::ipv4_address local_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 5U, 1U);
    const charon::netif::ipv4_address peer_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 5U, 2U);
    reasm_node n{clk, k_mac_a, local_ip, 1500U, 5000U};

    const std::array<uint8_t, 16U> chunk{};
    for (uint16_t id = 1U; id <= charon::ipv4::fragment_reassembler::k_max_slots; ++id)
    {
        EXPECT_EQ(inject_frame(n, build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, id, 0U,
                                                       true, chunk)),
                  charon::core::error::ok);
    }
    EXPECT_EQ(n.reasm.active_slots(), charon::ipv4::fragment_reassembler::k_max_slots);

    // 5th concurrent incomplete datagram returns table_full.
    EXPECT_EQ(inject_frame(n, build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, 99U, 0U,
                                                   true, chunk)),
              charon::core::error::table_full);
    EXPECT_EQ(n.reasm.stats().fragments_dropped_table_full, 1U);

    // Advance clock past timeout_ms (5000 ms) -> slots expire automatically on next feed.
    clk.advance_ms(5000U);
    EXPECT_EQ(inject_frame(n, build_fragment_frame(k_mac_a, k_mac_b, peer_ip, local_ip, 99U, 0U,
                                                   true, chunk)),
              charon::core::error::ok);
    EXPECT_EQ(n.reasm.stats().reassembly_timeouts, charon::ipv4::fragment_reassembler::k_max_slots);
    EXPECT_EQ(n.reasm.active_slots(), 1U);
}
