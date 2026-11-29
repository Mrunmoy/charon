// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/arp/packet.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/eth/frame.hpp"
#include "charon/ipv4/header.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/tcp/header.hpp"
#include "charon/tcp/tcp_layer.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace
{

constexpr std::array<uint8_t, 6> k_host_mac = {0x02U, 0xCCU, 0x00U, 0x00U, 0x00U, 0x01U};
constexpr std::array<uint8_t, 6> k_peer_mac = {0x02U, 0xCCU, 0x00U, 0x00U, 0x00U, 0x02U};

class tcp_stream_sink final : public charon::tcp::tcp_observer
{
public:
    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        ++connected_count;
        last_handle = handle;
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        last_handle = handle;
        received.insert(received.end(), data.begin(), data.end());
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error reason) noexcept override
    {
        ++closed_count;
        last_handle = handle;
        close_reason = reason;
    }

    size_t connected_count{0};
    size_t closed_count{0};
    charon::tcp::connection_handle last_handle{};
    charon::core::error close_reason{charon::core::error::ok};
    std::vector<uint8_t> received;
};

struct tcp_drill_fixture
{
    const charon::netif::ipv4_address local_ip{
        charon::netif::ipv4_address::from_octets(10U, 77U, 0U, 1U)};
    const charon::netif::ipv4_address peer_ip{
        charon::netif::ipv4_address::from_octets(10U, 77U, 0U, 2U)};
    const charon::netif::ipv4_address mask{
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U)};

    charon::pal::mock::mock_clock clk{1000U};
    charon::pal::mock::mock_entropy rng{0x12345678U};
    charon::pal::mock::mock_frame_driver<32U> drv{k_host_mac};
    charon::core::packet_pool<1600U, 16U, 64U> pool;
    charon::core::event_bus<4U, 16U> bus;
    charon::netif::network_interface nif{0U, {drv, pool, bus}};
    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp{{eth, bus, clk}};
    charon::ipv4::ipv4_layer ipv4{{eth, arp}};
    charon::tcp::tcp_layer tcp{{ipv4, clk, &rng}};

    tcp_drill_fixture()
    {
        EXPECT_EQ(nif.set_ipv4_config({local_ip, mask, charon::netif::ipv4_address::any()}),
                  charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::arp, arp), charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, ipv4),
                  charon::core::error::ok);
        EXPECT_EQ(ipv4.register_handler(charon::ipv4::protocol::tcp, tcp), charon::core::error::ok);
        prime_arp();
    }

    void prime_arp()
    {
        std::array<uint8_t, charon::eth::k_header_size + charon::arp::k_packet_size> frame{};
        const charon::eth::frame_header eh{
            {k_host_mac}, {k_peer_mac}, static_cast<uint16_t>(charon::eth::ethertype::arp)};
        ASSERT_EQ(charon::eth::write_header(eh, frame), charon::core::error::ok);
        const charon::arp::packet req{charon::arp::opcode::request,
                                      {k_peer_mac},
                                      peer_ip,
                                      charon::netif::mac_address::zero(),
                                      local_ip};
        ASSERT_EQ(charon::arp::write_packet(
                      req, std::span<uint8_t>(frame).subspan(charon::eth::k_header_size)),
                  charon::core::error::ok);
        ASSERT_EQ(inject_raw(frame), charon::core::error::ok);
        ASSERT_EQ(drv.tx_pending(), 1U);
        charon::pal::mock::captured_frame discard{};
        ASSERT_TRUE(drv.pop_tx(discard));
    }

    [[nodiscard]] charon::core::error inject_raw(const std::span<const uint8_t> frame) noexcept
    {
        const charon::core::error push_err = drv.inject_rx(frame);
        if (push_err != charon::core::error::ok)
        {
            return push_err;
        }
        charon::core::result<charon::core::packet_lease> rx = nif.poll_rx();
        if (!rx)
        {
            return rx.err();
        }
        return eth.on_rx(nif, std::move(rx.value()));
    }

    [[nodiscard]] charon::core::error inject_tcp(const uint16_t src_port, const uint16_t dst_port,
                                                 const uint32_t seq, const uint32_t ack,
                                                 const uint8_t flags, const uint16_t window,
                                                 const std::span<const uint8_t> payload = {})
    {
        const size_t tcp_len = charon::tcp::k_min_header_size + payload.size();
        const size_t ip_len = charon::ipv4::k_min_header_size + tcp_len;
        std::vector<uint8_t> frame(charon::eth::k_header_size + ip_len, 0U);

        const charon::eth::frame_header eh{
            {k_host_mac}, {k_peer_mac}, static_cast<uint16_t>(charon::eth::ethertype::ipv4)};
        EXPECT_EQ(charon::eth::write_header(eh, frame), charon::core::error::ok);

        charon::ipv4::header iph{};
        iph.ihl_bytes = charon::ipv4::k_min_header_size;
        iph.total_length = static_cast<uint16_t>(ip_len);
        iph.ttl = 64U;
        iph.proto = static_cast<uint8_t>(charon::ipv4::protocol::tcp);
        iph.src = peer_ip;
        iph.dst = local_ip;
        const std::span<uint8_t> ip_span =
            std::span<uint8_t>(frame).subspan(charon::eth::k_header_size);
        EXPECT_EQ(charon::ipv4::write_header(iph, ip_span), charon::core::error::ok);

        const std::span<uint8_t> tcp_span = ip_span.subspan(charon::ipv4::k_min_header_size);
        std::copy(payload.begin(), payload.end(),
                  tcp_span.begin() + static_cast<std::ptrdiff_t>(charon::tcp::k_min_header_size));

        charon::tcp::header th{};
        th.src_port = src_port;
        th.dst_port = dst_port;
        th.seq_num = seq;
        th.ack_num = ack;
        th.header_bytes = charon::tcp::k_min_header_size;
        th.flags = flags;
        th.window = window;
        const charon::core::result<size_t> wrote =
            charon::tcp::write_segment_header(th, {peer_ip, local_ip}, tcp_span);
        EXPECT_TRUE(wrote.has_value());
        return inject_raw(frame);
    }

    [[nodiscard]] charon::core::result<charon::tcp::header> pop_tx_tcp_header() noexcept
    {
        charon::pal::mock::captured_frame tx{};
        if (!drv.pop_tx(tx))
        {
            return charon::core::error::not_found;
        }
        const std::span<const uint8_t> raw = tx.span();
        const charon::core::result<charon::ipv4::header> iph =
            charon::ipv4::parse_header(raw.subspan(charon::eth::k_header_size));
        if (!iph)
        {
            return iph.err();
        }
        const std::span<const uint8_t> tcp_span =
            raw.subspan(charon::eth::k_header_size + iph.value().ihl_bytes,
                        static_cast<size_t>(iph.value().total_length) - iph.value().ihl_bytes);
        return charon::tcp::parse_header({iph.value().src, iph.value().dst}, tcp_span);
    }
};

} // namespace

// ── RFC 9293 §3.5.2: Closed port RST and no RST-to-RST ───────

TEST(conformance_tcp, rfc9293_closed_port_sends_rst_and_never_replies_to_rst)
{
    tcp_drill_fixture f;

    // 1. SYN to a closed port MUST elicit RST|ACK with ack = seq + 1.
    ASSERT_EQ(f.inject_tcp(44000U, 9999U, 0x00010000U, 0U, charon::tcp::k_flag_syn, 4096U),
              charon::core::error::ok);
    ASSERT_EQ(f.drv.tx_pending(), 1U);
    const charon::core::result<charon::tcp::header> rst = f.pop_tx_tcp_header();
    ASSERT_TRUE(rst.has_value());
    EXPECT_EQ(rst.value().flags,
              static_cast<uint8_t>(charon::tcp::k_flag_rst | charon::tcp::k_flag_ack));
    EXPECT_EQ(rst.value().ack_num, 0x00010001U);

    // 2. RST to a closed port MUST NOT elicit any segment (RFC 9293 §3.5.2).
    ASSERT_EQ(f.inject_tcp(44000U, 9999U, 0x00010001U, 0U, charon::tcp::k_flag_rst, 0U),
              charon::core::error::ok);
    EXPECT_EQ(f.drv.tx_pending(), 0U);
}

// ── RFC 9293: Sequence number 32-bit wraparound ──────────────

TEST(conformance_tcp, rfc9293_sequence_wraparound_handshake_data_and_fin)
{
    tcp_drill_fixture f;
    tcp_stream_sink sink;
    ASSERT_TRUE(f.tcp.listen({80U, sink}).has_value());

    // Peer starts at ISN = 0xFFFFFFF0 so data crosses 0xFFFFFFFF -> 0x00000000 cleanly.
    constexpr uint32_t k_peer_isn = 0xFFFFFFF0U;
    ASSERT_EQ(f.inject_tcp(50000U, 80U, k_peer_isn, 0U, charon::tcp::k_flag_syn, 4096U),
              charon::core::error::ok);
    ASSERT_EQ(f.drv.tx_pending(), 1U);
    const charon::core::result<charon::tcp::header> syn_ack = f.pop_tx_tcp_header();
    ASSERT_TRUE(syn_ack.has_value());
    ASSERT_EQ(syn_ack.value().flags,
              static_cast<uint8_t>(charon::tcp::k_flag_syn | charon::tcp::k_flag_ack));
    EXPECT_EQ(syn_ack.value().ack_num, k_peer_isn + 1U); // 0xFFFFFFF1

    // Complete 3-way handshake.
    ASSERT_EQ(f.inject_tcp(50000U, 80U, k_peer_isn + 1U, syn_ack.value().seq_num + 1U,
                           charon::tcp::k_flag_ack, 4096U),
              charon::core::error::ok);
    EXPECT_EQ(sink.connected_count, 1U);

    // Send 32 bytes spanning 0xFFFFFFF1 .. 0x00000011.
    std::array<uint8_t, 32U> payload{};
    for (size_t i = 0U; i < payload.size(); ++i)
    {
        payload[i] = static_cast<uint8_t>(0x40U + i);
    }
    ASSERT_EQ(f.inject_tcp(50000U, 80U, k_peer_isn + 1U, syn_ack.value().seq_num + 1U,
                           static_cast<uint8_t>(charon::tcp::k_flag_ack | charon::tcp::k_flag_psh),
                           4096U, payload),
              charon::core::error::ok);
    ASSERT_EQ(sink.received.size(), 32U);
    EXPECT_EQ(sink.received[0], 0x40U);
    EXPECT_EQ(sink.received[31], 0x5FU);

    ASSERT_EQ(f.drv.tx_pending(), 1U);
    const charon::core::result<charon::tcp::header> data_ack = f.pop_tx_tcp_header();
    ASSERT_TRUE(data_ack.has_value());
    EXPECT_EQ(data_ack.value().ack_num, 0x00000011U); // Wrapped past 2^32 cleanly.

    // Peer sends FIN after wraparound.
    ASSERT_EQ(f.inject_tcp(50000U, 80U, 0x00000011U, syn_ack.value().seq_num + 1U,
                           static_cast<uint8_t>(charon::tcp::k_flag_fin | charon::tcp::k_flag_ack),
                           4096U),
              charon::core::error::ok);
    EXPECT_EQ(sink.closed_count, 1U);
    EXPECT_EQ(sink.close_reason, charon::core::error::ok);
    ASSERT_EQ(f.drv.tx_pending(), 1U);
    const charon::core::result<charon::tcp::header> fin_ack = f.pop_tx_tcp_header();
    ASSERT_TRUE(fin_ack.has_value());
    EXPECT_EQ(fin_ack.value().ack_num, 0x00000012U);
}

// ── RFC 9293: Out-of-order dup-ACK & duplicate suppression ───

TEST(conformance_tcp, rfc9293_out_of_order_dup_ack_and_duplicate_suppression)
{
    tcp_drill_fixture f;
    tcp_stream_sink sink;
    ASSERT_TRUE(f.tcp.listen({8080U, sink}).has_value());

    constexpr uint32_t k_peer_isn = 1000U;
    ASSERT_EQ(f.inject_tcp(51000U, 8080U, k_peer_isn, 0U, charon::tcp::k_flag_syn, 4096U),
              charon::core::error::ok);
    ASSERT_EQ(f.drv.tx_pending(), 1U);
    const charon::core::result<charon::tcp::header> syn_ack = f.pop_tx_tcp_header();
    ASSERT_TRUE(syn_ack.has_value());
    ASSERT_EQ(f.inject_tcp(51000U, 8080U, k_peer_isn + 1U, syn_ack.value().seq_num + 1U,
                           charon::tcp::k_flag_ack, 4096U),
              charon::core::error::ok);
    ASSERT_EQ(sink.connected_count, 1U);

    const std::array<uint8_t, 8U> seg1 = {'0', '1', '2', '3', '4', '5', '6', '7'};
    const std::array<uint8_t, 8U> seg2 = {'8', '9', 'A', 'B', 'C', 'D', 'E', 'F'};

    // 1. Out-of-order segment 2 (seq = 1009, gap at 1001..1008) MUST NOT be delivered early and
    //    MUST emit an immediate duplicate ACK for RCV.NXT (1001).
    ASSERT_EQ(f.inject_tcp(51000U, 8080U, k_peer_isn + 9U, syn_ack.value().seq_num + 1U,
                           charon::tcp::k_flag_ack, 4096U, seg2),
              charon::core::error::ok);
    EXPECT_EQ(sink.received.size(), 0U);
    ASSERT_EQ(f.drv.tx_pending(), 1U);
    const charon::core::result<charon::tcp::header> dup_ack = f.pop_tx_tcp_header();
    ASSERT_TRUE(dup_ack.has_value());
    EXPECT_EQ(dup_ack.value().ack_num, k_peer_isn + 1U);

    // 2. Deliver missing segment 1 -> delivers seg1 + buffered seg2 contiguously (16 B) and ACKs
    //    1017 (or delivers seg1 and ACKs 1009 when OOO buffering is disabled at compile time).
    ASSERT_EQ(f.inject_tcp(51000U, 8080U, k_peer_isn + 1U, syn_ack.value().seq_num + 1U,
                           charon::tcp::k_flag_ack, 4096U, seg1),
              charon::core::error::ok);
    if constexpr (charon::tcp::tcp_layer::k_ooo_slots > 0U)
    {
        ASSERT_EQ(sink.received.size(), 16U);
        ASSERT_EQ(f.drv.tx_pending(), 1U);
        const charon::core::result<charon::tcp::header> ack1 = f.pop_tx_tcp_header();
        ASSERT_TRUE(ack1.has_value());
        EXPECT_EQ(ack1.value().ack_num, k_peer_isn + 17U);
    }
    else
    {
        ASSERT_EQ(sink.received.size(), 8U);
        ASSERT_EQ(f.drv.tx_pending(), 1U);
        const charon::core::result<charon::tcp::header> ack1 = f.pop_tx_tcp_header();
        ASSERT_TRUE(ack1.has_value());
        EXPECT_EQ(ack1.value().ack_num, k_peer_isn + 9U);
    }

    // 3. Re-inject segment 2 -> either suppressed as duplicate (OOO enabled) or delivered (OOO=0),
    //    leaving 16 contiguous bytes and cumulative ACK 1017 in both cases.
    ASSERT_EQ(f.inject_tcp(51000U, 8080U, k_peer_isn + 9U, syn_ack.value().seq_num + 1U,
                           charon::tcp::k_flag_ack, 4096U, seg2),
              charon::core::error::ok);
    ASSERT_EQ(sink.received.size(), 16U);
    EXPECT_EQ(sink.received[0], '0');
    EXPECT_EQ(sink.received[7], '7');
    EXPECT_EQ(sink.received[8], '8');
    EXPECT_EQ(sink.received[15], 'F');
    ASSERT_EQ(f.drv.tx_pending(), 1U);
    const charon::core::result<charon::tcp::header> ack2 = f.pop_tx_tcp_header();
    ASSERT_TRUE(ack2.has_value());
    EXPECT_EQ(ack2.value().ack_num, k_peer_isn + 17U);

    // 4. Re-inject duplicate segment 1 -> MUST NOT deliver duplicate bytes and MUST ACK 1017.
    ASSERT_EQ(f.inject_tcp(51000U, 8080U, k_peer_isn + 1U, syn_ack.value().seq_num + 1U,
                           charon::tcp::k_flag_ack, 4096U, seg1),
              charon::core::error::ok);
    EXPECT_EQ(sink.received.size(), 16U);
    ASSERT_EQ(f.drv.tx_pending(), 1U);
    const charon::core::result<charon::tcp::header> ack3 = f.pop_tx_tcp_header();
    ASSERT_TRUE(ack3.has_value());
    EXPECT_EQ(ack3.value().ack_num, k_peer_isn + 17U);
}

// ── RFC 5961 §3.2 & §4.2: Blind RST & SYN mitigations ────────

TEST(conformance_tcp, rfc5961_in_window_blind_rst_and_syn_emit_challenge_acks)
{
    tcp_drill_fixture f;
    tcp_stream_sink sink;
    ASSERT_TRUE(f.tcp.listen({443U, sink}).has_value());

    constexpr uint32_t k_peer_isn = 5000U;
    ASSERT_EQ(f.inject_tcp(52000U, 443U, k_peer_isn, 0U, charon::tcp::k_flag_syn, 4096U),
              charon::core::error::ok);
    ASSERT_EQ(f.drv.tx_pending(), 1U);
    const charon::core::result<charon::tcp::header> syn_ack = f.pop_tx_tcp_header();
    ASSERT_TRUE(syn_ack.has_value());
    ASSERT_EQ(f.inject_tcp(52000U, 443U, k_peer_isn + 1U, syn_ack.value().seq_num + 1U,
                           charon::tcp::k_flag_ack, 4096U),
              charon::core::error::ok);
    ASSERT_EQ(sink.connected_count, 1U);

    // 1. In-window non-exact RST (seq = RCV.NXT + 10) -> challenge ACK, stay ESTABLISHED.
    ASSERT_EQ(f.inject_tcp(52000U, 443U, k_peer_isn + 11U, syn_ack.value().seq_num + 1U,
                           charon::tcp::k_flag_rst, 0U),
              charon::core::error::ok);
    EXPECT_EQ(sink.closed_count, 0U);
    ASSERT_EQ(f.drv.tx_pending(), 1U);
    const charon::core::result<charon::tcp::header> chal1 = f.pop_tx_tcp_header();
    ASSERT_TRUE(chal1.has_value());
    EXPECT_EQ(chal1.value().flags, charon::tcp::k_flag_ack);
    EXPECT_EQ(chal1.value().ack_num, k_peer_isn + 1U);

    // 2. In-window SYN in ESTABLISHED -> challenge ACK, stay ESTABLISHED.
    ASSERT_EQ(f.inject_tcp(52000U, 443U, k_peer_isn + 5U, syn_ack.value().seq_num + 1U,
                           charon::tcp::k_flag_syn, 4096U),
              charon::core::error::ok);
    EXPECT_EQ(sink.closed_count, 0U);
    ASSERT_EQ(f.drv.tx_pending(), 1U);
    const charon::core::result<charon::tcp::header> chal2 = f.pop_tx_tcp_header();
    ASSERT_TRUE(chal2.has_value());
    EXPECT_EQ(chal2.value().flags, charon::tcp::k_flag_ack);
    EXPECT_EQ(chal2.value().ack_num, k_peer_isn + 1U);

    // 3. Exact RCV.NXT RST -> MUST abort connection with core::error::not_connected.
    ASSERT_EQ(f.inject_tcp(52000U, 443U, k_peer_isn + 1U, syn_ack.value().seq_num + 1U,
                           charon::tcp::k_flag_rst, 0U),
              charon::core::error::ok);
    EXPECT_EQ(sink.closed_count, 1U);
    EXPECT_EQ(sink.close_reason, charon::core::error::not_connected);
}
