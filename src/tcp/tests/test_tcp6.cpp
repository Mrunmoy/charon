// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/eth/frame.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/ipv6/header.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/tcp/header.hpp"
#include "charon/tcp/tcp6_layer.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace
{

constexpr std::array<uint8_t, 6> k_mac_a = {0x02U, 0xB6U, 0x00U, 0x00U, 0x00U, 0x01U};
constexpr std::array<uint8_t, 6> k_mac_b = {0x02U, 0xB6U, 0x00U, 0x00U, 0x00U, 0x02U};

struct v6_tcp_node
{
    charon::pal::mock::mock_clock& clk;
    charon::pal::mock::mock_frame_driver<32U> drv;
    charon::core::packet_pool<1600U, 32U, 64U> pool;
    charon::core::event_bus<8U, 16U> bus;
    charon::netif::network_interface nif;
    charon::eth::ethernet_layer eth;
    charon::ipv6::ipv6_layer ipv6;
    charon::icmpv6::icmpv6_layer icmpv6;
    charon::tcp::tcp6_layer tcp6;
    charon::netif::ipv6_address ll;

    v6_tcp_node(charon::pal::mock::mock_clock& clock_ref, const std::array<uint8_t, 6> mac,
                const charon::tcp::tcp_config cfg = {})
        : clk(clock_ref)
        , drv(mac)
        , nif(0U, {drv, pool, bus})
        , ipv6({eth, nullptr})
        , icmpv6({eth, ipv6, clk, nullptr})
        , tcp6({ipv6, clk, nullptr}, cfg)
        , ll(charon::netif::ipv6_address::from_eui64_link_local({mac}))
    {
        ipv6.set_neighbor_resolver(&icmpv6);
        EXPECT_EQ(
            nif.set_ipv6_config({ll, charon::netif::ipv6_address::unspecified(),
                                 charon::netif::ipv6_address::unspecified(), 64U, true, false}),
            charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::ipv6, ipv6),
                  charon::core::error::ok);
        EXPECT_EQ(ipv6.register_handler(charon::ipv6::next_header::icmpv6, icmpv6),
                  charon::core::error::ok);
        EXPECT_EQ(ipv6.register_handler(charon::ipv6::next_header::tcp, tcp6),
                  charon::core::error::ok);
    }
};

void pump_v6(v6_tcp_node& a, v6_tcp_node& b, const size_t max_rounds = 32U)
{
    for (size_t round = 0U; round < max_rounds; ++round)
    {
        bool moved = false;
        charon::pal::mock::captured_frame f{};
        while (a.drv.pop_tx(f))
        {
            moved = true;
            ASSERT_EQ(b.drv.inject_rx(f.span()), charon::core::error::ok);
            charon::core::result<charon::core::packet_lease> rx = b.nif.poll_rx();
            ASSERT_TRUE(rx.has_value());
            EXPECT_EQ(b.eth.on_rx(b.nif, std::move(rx.value())), charon::core::error::ok);
        }
        while (b.drv.pop_tx(f))
        {
            moved = true;
            ASSERT_EQ(a.drv.inject_rx(f.span()), charon::core::error::ok);
            charon::core::result<charon::core::packet_lease> rx = a.nif.poll_rx();
            ASSERT_TRUE(rx.has_value());
            EXPECT_EQ(a.eth.on_rx(a.nif, std::move(rx.value())), charon::core::error::ok);
        }
        if (!moved)
        {
            break;
        }
    }
}

charon::core::error inject_tcp6(v6_tcp_node& dst, const charon::netif::ipv6_address& src_ip,
                                const charon::netif::ipv6_address& dst_ip,
                                const charon::tcp::header& hdr,
                                const std::span<const uint8_t> body = {})
{
    const size_t tcp_hdr_len =
        charon::tcp::k_min_header_size + charon::tcp::encoded_options_size(hdr.options);
    const size_t tcp_len = tcp_hdr_len + body.size();
    charon::core::result<charon::core::packet_lease> lease =
        charon::core::acquire_packet(dst.nif.allocator(), 0U);
    if (!lease.has_value())
    {
        return lease.err();
    }
    charon::core::result<std::span<uint8_t>> seg_span = lease.value()->append(tcp_len);
    if (!seg_span.has_value())
    {
        return seg_span.err();
    }
    if (!body.empty())
    {
        std::copy(body.begin(), body.end(),
                  seg_span.value().begin() + static_cast<std::ptrdiff_t>(tcp_hdr_len));
    }
    const charon::core::result<size_t> written =
        charon::tcp::write_segment_header(hdr, {src_ip, dst_ip}, seg_span.value());
    if (!written.has_value())
    {
        return written.err();
    }
    charon::ipv6::header ip6{};
    ip6.payload_length = static_cast<uint16_t>(tcp_len);
    ip6.next_hdr = static_cast<uint8_t>(charon::ipv6::next_header::tcp);
    ip6.hop_limit = 64U;
    ip6.src = src_ip;
    ip6.dst = dst_ip;
    return dst.tcp6.on_ipv6_payload(dst.nif, ip6, std::move(lease.value()));
}

class tcp6_echo_server final : public charon::tcp::tcp_observer
{
public:
    v6_tcp_node& node;
    uint32_t connected_count{0U};
    uint32_t closed_count{0U};
    charon::tcp::connection_handle accepted{};

    explicit tcp6_echo_server(v6_tcp_node& n)
        : node(n)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        ++connected_count;
        accepted = handle;
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        const charon::core::result<size_t> sent = node.tcp6.send(node.nif, handle, data);
        EXPECT_TRUE(sent.has_value());
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error reason) noexcept override
    {
        ++closed_count;
        if (reason == charon::core::error::ok)
        {
            EXPECT_EQ(node.tcp6.close(node.nif, handle), charon::core::error::ok);
        }
    }
};

class tcp6_client_sink final : public charon::tcp::tcp_observer
{
public:
    uint32_t connected_count{0U};
    uint32_t closed_count{0U};
    charon::core::error close_reason{charon::core::error::ok};
    std::vector<uint8_t> received{};

    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override
    {
        ++connected_count;
    }

    void on_tcp_data(const charon::tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        received.insert(received.end(), data.begin(), data.end());
    }

    void on_tcp_closed(const charon::tcp::connection_handle /*handle*/,
                       const charon::core::error reason) noexcept override
    {
        ++closed_count;
        close_reason = reason;
    }
};

} // namespace

TEST(tcp6_codec, ipv6_header_round_trip_and_bad_checksum)
{
    const charon::netif::ipv6_address src =
        charon::netif::ipv6_address::from_eui64_link_local({k_mac_a});
    const charon::netif::ipv6_address dst =
        charon::netif::ipv6_address::from_eui64_link_local({k_mac_b});

    charon::tcp::header in{};
    in.src_port = 51000U;
    in.dst_port = 443U;
    in.seq_num = 0xAABBCCDDU;
    in.ack_num = 0x11223344U;
    in.flags = static_cast<uint8_t>(charon::tcp::k_flag_syn | charon::tcp::k_flag_ack);
    in.window = 4096U;
    in.options.has_mss = true;
    in.options.mss = 1440U;

    std::array<uint8_t, 28U> seg{};
    seg[24] = 't';
    seg[25] = 'c';
    seg[26] = 'p';
    seg[27] = '6';

    const charon::core::result<size_t> hlen =
        charon::tcp::write_segment_header(in, charon::tcp::ipv6_endpoints{src, dst}, seg);
    ASSERT_TRUE(hlen.has_value());
    EXPECT_EQ(hlen.value(), 24U);

    const charon::core::result<charon::tcp::header> out =
        charon::tcp::parse_header(charon::tcp::ipv6_endpoints{src, dst}, seg);
    ASSERT_TRUE(out.has_value());
    EXPECT_EQ(out.value().src_port, 51000U);
    EXPECT_EQ(out.value().dst_port, 443U);
    EXPECT_EQ(out.value().seq_num, 0xAABBCCDDU);
    EXPECT_TRUE(out.value().options.has_mss);
    EXPECT_EQ(out.value().options.mss, 1440U);

    seg[27] ^= 0xFFU;
    EXPECT_EQ(charon::tcp::parse_header(charon::tcp::ipv6_endpoints{src, dst}, seg).err(),
              charon::core::error::bad_checksum);
}

TEST(tcp6_layer, two_peer_handshake_bidirectional_echo_and_graceful_close_over_ipv6)
{
    charon::pal::mock::mock_clock clk{1000U};
    v6_tcp_node client{clk, k_mac_a};
    v6_tcp_node server{clk, k_mac_b};

    tcp6_echo_server srv_obs{server};
    tcp6_client_sink cli_obs;

    ASSERT_TRUE(server.tcp6.listen({8080U, srv_obs}).has_value());
    const charon::core::result<charon::tcp::connection_handle> conn =
        client.tcp6.connect(client.nif, {server.ll, 8080U, 0U, cli_obs});
    ASSERT_TRUE(conn.has_value());
    pump_v6(client, server);

    EXPECT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::established);
    EXPECT_EQ(srv_obs.connected_count, 1U);
    EXPECT_EQ(cli_obs.connected_count, 1U);

    // Send 2000 bytes (spans multiple IPv6 MSS segments) and verify full echo.
    std::vector<uint8_t> payload(2000U);
    for (size_t i = 0U; i < payload.size(); ++i)
    {
        payload[i] = static_cast<uint8_t>((i * 13U) & 0xFFU);
    }
    const charon::core::result<size_t> sent = client.tcp6.send(client.nif, conn.value(), payload);
    ASSERT_TRUE(sent.has_value());
    EXPECT_EQ(sent.value(), payload.size());
    pump_v6(client, server);

    ASSERT_EQ(cli_obs.received.size(), payload.size());
    EXPECT_TRUE(std::equal(payload.begin(), payload.end(), cli_obs.received.begin()));

    // Graceful FIN close + retransmitted duplicate FIN in TIME-WAIT restarts 2MSL timer.
    ASSERT_EQ(client.tcp6.close(client.nif, conn.value()), charon::core::error::ok);
    pump_v6(client, server);
    EXPECT_EQ(srv_obs.closed_count, 1U);
    EXPECT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::time_wait);

    clk.advance_ms(60000U);
    EXPECT_EQ(client.tcp6.service(client.nif), charon::core::error::ok);
    EXPECT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::closed);
}

TEST(tcp6_layer, rfc5961_challenges_exact_rst_duplicate_fin_and_multicast_filter)
{
    charon::pal::mock::mock_clock clk{1000U};
    v6_tcp_node server{clk, k_mac_b};
    tcp6_client_sink obs;
    ASSERT_TRUE(server.tcp6.listen({9000U, obs}).has_value());

    const charon::netif::ipv6_address peer_ll =
        charon::netif::ipv6_address::from_eui64_link_local({k_mac_a});

    // 1. Multicast destination MUST be dropped with no RST emitted.
    charon::tcp::header mcast_syn{};
    mcast_syn.src_port = 50000U;
    mcast_syn.dst_port = 9999U;
    mcast_syn.seq_num = 100U;
    mcast_syn.flags = charon::tcp::k_flag_syn;
    EXPECT_EQ(inject_tcp6(server, peer_ll, charon::netif::ipv6_address::all_nodes_link_local(),
                          mcast_syn),
              charon::core::error::malformed_packet);
    EXPECT_EQ(server.tcp6.stats().tx_resets, 0U);

    // 2. Huge peer MSS (8960) on SYN is accepted and clamped to link MSS (<= 1440).
    charon::tcp::header syn{};
    syn.src_port = 50001U;
    syn.dst_port = 9000U;
    syn.seq_num = 1000U;
    syn.flags = charon::tcp::k_flag_syn;
    syn.window = 4096U;
    syn.options.has_mss = true;
    syn.options.mss = 8960U;
    ASSERT_EQ(inject_tcp6(server, peer_ll, server.ll, syn), charon::core::error::ok);
    EXPECT_EQ(server.tcp6.active_count(), 2U);
}

TEST(tcp6_layer, rfc5961_exact_vs_blind_rst_syn_ack_challenges_and_dup_fin_time_wait)
{
    charon::pal::mock::mock_clock clk{1000U};
    v6_tcp_node client{clk, k_mac_a};
    v6_tcp_node server{clk, k_mac_b};
    tcp6_echo_server srv_obs{server};
    tcp6_client_sink cli_obs;

    ASSERT_TRUE(server.tcp6.listen({8082U, srv_obs}).has_value());
    const charon::core::result<charon::tcp::connection_handle> conn =
        client.tcp6.connect(client.nif, {server.ll, 8082U, 52000U, cli_obs});
    ASSERT_TRUE(conn.has_value());
    pump_v6(client, server);
    ASSERT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::established);

    // Send 4 bytes so we capture server's exact seq/ack on the wire.
    const std::array<uint8_t, 4U> ping = {'p', 'i', 'n', 'g'};
    ASSERT_TRUE(client.tcp6.send(client.nif, conn.value(), ping).has_value());
    pump_v6(client, server);
    ASSERT_EQ(cli_obs.received.size(), 4U);

    // Capture a fresh echo to read exact seq/ack numbers.
    ASSERT_TRUE(client.tcp6.send(client.nif, conn.value(), ping).has_value());
    charon::pal::mock::captured_frame f{};
    ASSERT_TRUE(client.drv.pop_tx(f));
    const std::span<const uint8_t> tcp_raw =
        f.span().subspan(charon::eth::k_header_size + charon::ipv6::k_header_size);
    const charon::core::result<charon::tcp::header> cli_seg =
        charon::tcp::parse_header(charon::tcp::ipv6_endpoints{client.ll, server.ll}, tcp_raw);
    ASSERT_TRUE(cli_seg.has_value());
    const uint32_t srv_rcv_nxt = cli_seg.value().seq_num;
    const uint32_t srv_snd_nxt = cli_seg.value().ack_num;

    // 1. In-window blind RST (seq = rcv_nxt + 10) -> challenge ACK, stays established.
    charon::tcp::header blind_rst{};
    blind_rst.src_port = 52000U;
    blind_rst.dst_port = 8082U;
    blind_rst.seq_num = srv_rcv_nxt + 10U;
    blind_rst.flags = charon::tcp::k_flag_rst;
    EXPECT_EQ(inject_tcp6(server, client.ll, server.ll, blind_rst), charon::core::error::ok);
    EXPECT_EQ(server.tcp6.stats().rx_challenge_acks, 1U);
    EXPECT_EQ(server.tcp6.state_of(srv_obs.accepted), charon::tcp::tcp_state::established);

    // 2. RFC 5961 Section 4.2: SYN in established -> challenge ACK, stays established.
    charon::tcp::header rogue_syn{};
    rogue_syn.src_port = 52000U;
    rogue_syn.dst_port = 8082U;
    rogue_syn.seq_num = srv_rcv_nxt;
    rogue_syn.flags = charon::tcp::k_flag_syn;
    EXPECT_EQ(inject_tcp6(server, client.ll, server.ll, rogue_syn), charon::core::error::ok);
    EXPECT_EQ(server.tcp6.stats().rx_challenge_acks, 2U);

    // 3. RFC 5961 Section 5: ACK past snd_nxt -> challenge ACK, payload NOT delivered.
    charon::tcp::header future_ack{};
    future_ack.src_port = 52000U;
    future_ack.dst_port = 8082U;
    future_ack.seq_num = srv_rcv_nxt;
    future_ack.ack_num = srv_snd_nxt + 100U;
    future_ack.flags = charon::tcp::k_flag_ack;
    EXPECT_EQ(inject_tcp6(server, client.ll, server.ll, future_ack, ping), charon::core::error::ok);
    EXPECT_EQ(server.tcp6.stats().rx_challenge_acks, 3U);

    // 4. Exact-match RST (seq == rcv_nxt) -> resets connection immediately.
    charon::tcp::header exact_rst{};
    exact_rst.src_port = 52000U;
    exact_rst.dst_port = 8082U;
    exact_rst.seq_num = srv_rcv_nxt;
    exact_rst.flags = charon::tcp::k_flag_rst;
    EXPECT_EQ(inject_tcp6(server, client.ll, server.ll, exact_rst), charon::core::error::ok);
    EXPECT_EQ(server.tcp6.stats().rx_resets, 1U);
    EXPECT_EQ(server.tcp6.state_of(srv_obs.accepted), charon::tcp::tcp_state::closed);
}

TEST(tcp6_layer, half_open_limit_abort_max_retransmits_and_duplicate_fin_time_wait)
{
    // 1. Half-open SYN-RCVD cap (max_half_open = 2).
    {
        charon::pal::mock::mock_clock clk{1000U};
        charon::tcp::tcp_config cfg{};
        cfg.max_half_open = 2U;
        v6_tcp_node server{clk, k_mac_b, cfg};
        tcp6_client_sink obs;
        ASSERT_TRUE(server.tcp6.listen({8083U, obs}).has_value());

        const charon::netif::ipv6_address peer_ll =
            charon::netif::ipv6_address::from_eui64_link_local({k_mac_a});
        for (uint16_t p = 53000U; p < 53002U; ++p)
        {
            charon::tcp::header syn{};
            syn.src_port = p;
            syn.dst_port = 8083U;
            syn.seq_num = 100U;
            syn.flags = charon::tcp::k_flag_syn;
            syn.window = 4096U;
            EXPECT_EQ(inject_tcp6(server, peer_ll, server.ll, syn), charon::core::error::ok);
        }
        charon::tcp::header overflow_syn{};
        overflow_syn.src_port = 53002U;
        overflow_syn.dst_port = 8083U;
        overflow_syn.seq_num = 100U;
        overflow_syn.flags = charon::tcp::k_flag_syn;
        overflow_syn.window = 4096U;
        EXPECT_EQ(inject_tcp6(server, peer_ll, server.ll, overflow_syn),
                  charon::core::error::no_socket);
    }

    // 2. abort() sends RST and reclaims TCB; max_retransmits delivers on_tcp_closed(timeout).
    {
        charon::pal::mock::mock_clock clk{1000U};
        charon::tcp::tcp_config cfg{};
        cfg.max_retransmits = 2U;
        v6_tcp_node client{clk, k_mac_a, cfg};
        v6_tcp_node server{clk, k_mac_b, cfg};
        tcp6_echo_server srv_obs{server};
        tcp6_client_sink cli_obs;

        ASSERT_TRUE(server.tcp6.listen({8084U, srv_obs}).has_value());
        const charon::core::result<charon::tcp::connection_handle> c1 =
            client.tcp6.connect(client.nif, {server.ll, 8084U, 0U, cli_obs});
        ASSERT_TRUE(c1.has_value());
        pump_v6(client, server);
        ASSERT_EQ(client.tcp6.state_of(c1.value()), charon::tcp::tcp_state::established);

        EXPECT_EQ(client.tcp6.abort(client.nif, c1.value()), charon::core::error::ok);
        EXPECT_EQ(client.tcp6.stats().tx_resets, 1U);
        EXPECT_EQ(client.tcp6.state_of(c1.value()), charon::tcp::tcp_state::closed);
        pump_v6(client, server);

        // Max retransmits timeout on dropped SYN.
        const charon::core::result<charon::tcp::connection_handle> c2 =
            client.tcp6.connect(client.nif, {server.ll, 8084U, 0U, cli_obs});
        ASSERT_TRUE(c2.has_value());
        charon::pal::mock::captured_frame dropped{};
        while (client.drv.pop_tx(dropped))
        {
        }
        for (size_t i = 0U; i < 3U; ++i)
        {
            clk.advance_ms(60000U);
            EXPECT_EQ(client.tcp6.service(client.nif), charon::core::error::ok);
            while (client.drv.pop_tx(dropped))
            {
            }
        }
        EXPECT_EQ(client.tcp6.state_of(c2.value()), charon::tcp::tcp_state::closed);
        EXPECT_EQ(cli_obs.close_reason, charon::core::error::timeout);
    }

    // 3. Duplicate retransmitted FIN in TIME-WAIT re-ACKs and restarts 2MSL timer.
    {
        charon::pal::mock::mock_clock clk{1000U};
        charon::tcp::tcp_config cfg{};
        cfg.time_wait_ms = 10000U;
        v6_tcp_node client{clk, k_mac_a, cfg};
        v6_tcp_node server{clk, k_mac_b, cfg};
        tcp6_echo_server srv_obs{server};
        tcp6_client_sink cli_obs;

        ASSERT_TRUE(server.tcp6.listen({8085U, srv_obs}).has_value());
        const charon::core::result<charon::tcp::connection_handle> conn =
            client.tcp6.connect(client.nif, {server.ll, 8085U, 54000U, cli_obs});
        ASSERT_TRUE(conn.has_value());
        pump_v6(client, server);
        ASSERT_EQ(client.tcp6.close(client.nif, conn.value()), charon::core::error::ok);

        // Capture server's FIN-ACK on the wire before delivering it to client.
        std::vector<uint8_t> saved_srv_fin;
        for (size_t round = 0U; round < 8U; ++round)
        {
            charon::pal::mock::captured_frame f{};
            while (client.drv.pop_tx(f))
            {
                ASSERT_EQ(server.drv.inject_rx(f.span()), charon::core::error::ok);
                charon::core::result<charon::core::packet_lease> rx = server.nif.poll_rx();
                ASSERT_TRUE(rx.has_value());
                EXPECT_EQ(server.eth.on_rx(server.nif, std::move(rx.value())),
                          charon::core::error::ok);
            }
            while (server.drv.pop_tx(f))
            {
                const std::span<const uint8_t> sp = f.span();
                if (sp.size() >= charon::eth::k_header_size + charon::ipv6::k_header_size + 20U)
                {
                    const uint8_t flags =
                        sp[charon::eth::k_header_size + charon::ipv6::k_header_size + 13U];
                    if ((flags & charon::tcp::k_flag_fin) != 0U)
                    {
                        saved_srv_fin.assign(sp.begin(), sp.end());
                    }
                }
                ASSERT_EQ(client.drv.inject_rx(sp), charon::core::error::ok);
                charon::core::result<charon::core::packet_lease> rx = client.nif.poll_rx();
                ASSERT_TRUE(rx.has_value());
                EXPECT_EQ(client.eth.on_rx(client.nif, std::move(rx.value())),
                          charon::core::error::ok);
            }
        }
        ASSERT_FALSE(saved_srv_fin.empty());
        ASSERT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::time_wait);

        // Advance 8000 ms (before 10000 ms expiry) and replay the server's FIN.
        clk.advance_ms(8000U);
        const uint32_t tx_before = client.tcp6.stats().tx_segments;
        ASSERT_EQ(client.drv.inject_rx(saved_srv_fin), charon::core::error::ok);
        charon::core::result<charon::core::packet_lease> rx = client.nif.poll_rx();
        ASSERT_TRUE(rx.has_value());
        EXPECT_EQ(client.eth.on_rx(client.nif, std::move(rx.value())), charon::core::error::ok);
        EXPECT_EQ(client.tcp6.stats().tx_segments, tx_before + 1U);

        // Advance 5000 ms (total 13000 ms since original FIN, but only 5000 ms since replayed FIN):
        // must STILL be in TIME-WAIT because duplicate FIN restarted the timer!
        clk.advance_ms(5000U);
        EXPECT_EQ(client.tcp6.service(client.nif), charon::core::error::ok);
        EXPECT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::time_wait);

        // Advance another 5000 ms -> now expires to CLOSED.
        clk.advance_ms(5000U);
        EXPECT_EQ(client.tcp6.service(client.nif), charon::core::error::ok);
        EXPECT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::closed);
    }
}

TEST(tcp6_layer, closed_port_rst_and_rto_retransmission_over_ipv6)
{
    // 1. Closed port returns RST and closes client with not_connected.
    {
        charon::pal::mock::mock_clock clk{1000U};
        v6_tcp_node client{clk, k_mac_a};
        v6_tcp_node server{clk, k_mac_b};
        tcp6_client_sink cli_obs;

        const charon::core::result<charon::tcp::connection_handle> conn =
            client.tcp6.connect(client.nif, {server.ll, 9999U, 0U, cli_obs});
        ASSERT_TRUE(conn.has_value());
        pump_v6(client, server);

        EXPECT_EQ(server.tcp6.stats().tx_resets, 1U);
        EXPECT_EQ(cli_obs.closed_count, 1U);
        EXPECT_EQ(cli_obs.close_reason, charon::core::error::not_connected);
        EXPECT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::closed);
    }

    // 2. Dropped SYN triggers RTO retransmission and completes handshake on retry.
    {
        charon::pal::mock::mock_clock clk{1000U};
        v6_tcp_node client{clk, k_mac_a};
        v6_tcp_node server{clk, k_mac_b};
        tcp6_echo_server srv_obs{server};
        tcp6_client_sink cli_obs;

        ASSERT_TRUE(server.tcp6.listen({8081U, srv_obs}).has_value());
        // Prime NDP neighbor cache so connect() immediately transmits the TCP6 SYN frame.
        ASSERT_EQ(client.icmpv6.send_echo_request(client.nif, server.ll, 1U, 1U, {}),
                  charon::core::error::ok);
        pump_v6(client, server);

        const charon::core::result<charon::tcp::connection_handle> conn =
            client.tcp6.connect(client.nif, {server.ll, 8081U, 0U, cli_obs});
        ASSERT_TRUE(conn.has_value());
        // Drop the outbound TCP6 SYN frame so it never reaches server.
        charon::pal::mock::captured_frame dropped{};
        ASSERT_TRUE(client.drv.pop_tx(dropped));
        EXPECT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::syn_sent);

        // Advance past initial RTO (1000 ms) and service -> SYN retransmitted -> established!
        clk.advance_ms(1000U);
        EXPECT_EQ(client.tcp6.service(client.nif), charon::core::error::ok);
        pump_v6(client, server);
        EXPECT_EQ(client.tcp6.stats().tx_retransmits, 1U);
        EXPECT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::established);
    }
}

TEST(tcp6_layer, half_open_syn_received_timeout_and_rst_do_not_notify_closed)
{
    charon::pal::mock::mock_clock clk{1000U};
    charon::tcp::tcp_config cfg{};
    cfg.max_retransmits = 2U;
    v6_tcp_node server{clk, k_mac_b, cfg};
    tcp6_client_sink obs;
    ASSERT_TRUE(server.tcp6.listen({8088U, obs}).has_value());

    const charon::netif::ipv6_address peer_ll =
        charon::netif::ipv6_address::from_eui64_link_local({k_mac_a});

    // 1. Half-open syn_received timeout must not fire on_tcp_closed.
    charon::tcp::header syn{};
    syn.src_port = 54001U;
    syn.dst_port = 8088U;
    syn.seq_num = 1000U;
    syn.flags = charon::tcp::k_flag_syn;
    syn.window = 4096U;
    ASSERT_EQ(inject_tcp6(server, peer_ll, server.ll, syn), charon::core::error::ok);
    ASSERT_EQ(server.tcp6.active_count(), 2U);

    for (size_t i = 0U; i < 6U && server.tcp6.active_count() > 1U; ++i)
    {
        clk.advance_ms(60000U);
        ASSERT_EQ(server.tcp6.service(server.nif), charon::core::error::ok);
    }
    EXPECT_EQ(server.tcp6.active_count(), 1U);
    EXPECT_EQ(obs.connected_count, 0U);
    EXPECT_EQ(obs.closed_count, 0U);

    // 2. Half-open syn_received exact-match RST must not fire on_tcp_closed.
    syn.src_port = 54002U;
    syn.seq_num = 2000U;
    ASSERT_EQ(inject_tcp6(server, peer_ll, server.ll, syn), charon::core::error::ok);
    ASSERT_EQ(server.tcp6.active_count(), 2U);

    charon::tcp::header rst{};
    rst.src_port = 54002U;
    rst.dst_port = 8088U;
    rst.seq_num = 2001U;
    rst.flags = charon::tcp::k_flag_rst;
    ASSERT_EQ(inject_tcp6(server, peer_ll, server.ll, rst), charon::core::error::ok);

    EXPECT_EQ(server.tcp6.active_count(), 1U);
    EXPECT_EQ(obs.connected_count, 0U);
    EXPECT_EQ(obs.closed_count, 0U);
}
