// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/tcp/tcp_layer.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace
{

class stream_recorder final : public charon::tcp::tcp_observer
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
        const size_t space = rx_buf.size() - rx_len;
        const size_t n = std::min(space, data.size());
        std::copy_n(data.begin(), n, rx_buf.begin() + static_cast<std::ptrdiff_t>(rx_len));
        rx_len += n;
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
    std::array<uint8_t, 4096> rx_buf{};
    size_t rx_len{0};
};

class tcp_echo_server final : public charon::tcp::tcp_observer
{
public:
    tcp_echo_server(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        ++connected_count;
        accepted_handle = handle;
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        rx_bytes += data.size();
        const charon::core::result<size_t> sent = m_tcp.send(m_nif, handle, data);
        EXPECT_TRUE(sent.has_value());
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error reason) noexcept override
    {
        ++closed_count;
        close_reason = reason;
        if (reason == charon::core::error::ok)
        {
            EXPECT_EQ(m_tcp.close(m_nif, handle), charon::core::error::ok);
        }
    }

    size_t connected_count{0};
    size_t closed_count{0};
    size_t rx_bytes{0};
    charon::tcp::connection_handle accepted_handle{};
    charon::core::error close_reason{charon::core::error::ok};

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
};

struct two_peer_fixture
{
    static constexpr std::array<uint8_t, 6> k_mac_a = {0x02U, 0xAAU, 0x00U, 0x00U, 0x00U, 0x01U};
    static constexpr std::array<uint8_t, 6> k_mac_b = {0x02U, 0xBBU, 0x00U, 0x00U, 0x00U, 0x02U};

    charon::netif::ipv4_address ip_a{charon::netif::ipv4_address::from_octets(10U, 50U, 0U, 1U)};
    charon::netif::ipv4_address ip_b{charon::netif::ipv4_address::from_octets(10U, 50U, 0U, 2U)};
    charon::netif::ipv4_address mask{
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U)};

    charon::pal::mock::mock_clock clk{0U};
    charon::pal::mock::mock_entropy rng_a{0x11112222U};
    charon::pal::mock::mock_entropy rng_b{0x33334444U};
    charon::pal::mock::mock_frame_driver<32U> drv_a{k_mac_a};
    charon::pal::mock::mock_frame_driver<32U> drv_b{k_mac_b};
    charon::core::packet_pool<1600U, 16U, 64U> pool_a;
    charon::core::packet_pool<1600U, 16U, 64U> pool_b;
    charon::core::event_bus<4U, 16U> bus_a;
    charon::core::event_bus<4U, 16U> bus_b;

    charon::netif::network_interface nif_a{0U, {drv_a, pool_a, bus_a}};
    charon::netif::network_interface nif_b{1U, {drv_b, pool_b, bus_b}};

    charon::eth::ethernet_layer eth_a;
    charon::eth::ethernet_layer eth_b;
    charon::arp::arp_layer arp_a{{eth_a, bus_a, clk}};
    charon::arp::arp_layer arp_b{{eth_b, bus_b, clk}};
    charon::ipv4::ipv4_layer ipv4_a{{eth_a, arp_a}};
    charon::ipv4::ipv4_layer ipv4_b{{eth_b, arp_b}};
    charon::tcp::tcp_layer tcp_a{{ipv4_a, clk, &rng_a}};
    charon::tcp::tcp_layer tcp_b{{ipv4_b, clk, &rng_b}};

    void wire_up()
    {
        ASSERT_EQ(nif_a.set_ipv4_config({ip_a, mask, charon::netif::ipv4_address::any()}),
                  charon::core::error::ok);
        ASSERT_EQ(nif_b.set_ipv4_config({ip_b, mask, charon::netif::ipv4_address::any()}),
                  charon::core::error::ok);

        ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::arp, arp_a),
                  charon::core::error::ok);
        ASSERT_EQ(eth_a.register_handler(charon::eth::ethertype::ipv4, ipv4_a),
                  charon::core::error::ok);
        ASSERT_EQ(ipv4_a.register_handler(charon::ipv4::protocol::tcp, tcp_a),
                  charon::core::error::ok);

        ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::arp, arp_b),
                  charon::core::error::ok);
        ASSERT_EQ(eth_b.register_handler(charon::eth::ethertype::ipv4, ipv4_b),
                  charon::core::error::ok);
        ASSERT_EQ(ipv4_b.register_handler(charon::ipv4::protocol::tcp, tcp_b),
                  charon::core::error::ok);
    }

    void pump(const int max_rounds = 8)
    {
        for (int round = 0; round < max_rounds; ++round)
        {
            const size_t ab =
                charon::pal::mock::mock_frame_driver<32U>::transfer_wire(drv_a, drv_b);
            if (ab > 0U)
            {
                while (true)
                {
                    charon::core::result<charon::core::packet_lease> rx = nif_b.poll_rx();
                    if (!rx)
                    {
                        EXPECT_EQ(rx.err(), charon::core::error::would_block);
                        break;
                    }
                    EXPECT_EQ(eth_b.on_rx(nif_b, std::move(rx.value())), charon::core::error::ok);
                }
            }

            const size_t ba =
                charon::pal::mock::mock_frame_driver<32U>::transfer_wire(drv_b, drv_a);
            if (ba > 0U)
            {
                while (true)
                {
                    charon::core::result<charon::core::packet_lease> rx = nif_a.poll_rx();
                    if (!rx)
                    {
                        EXPECT_EQ(rx.err(), charon::core::error::would_block);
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

TEST(tcp_engine, three_way_handshake_echo_stream_and_graceful_four_way_close)
{
    two_peer_fixture f;
    f.wire_up();

    tcp_echo_server server(f.tcp_b, f.nif_b);
    const charon::core::result<charon::tcp::connection_handle> listener =
        f.tcp_b.listen({8080U, server});
    ASSERT_TRUE(listener.has_value());

    stream_recorder client_obs;
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 8080U, 0U, client_obs});
    ASSERT_TRUE(client.has_value());
    EXPECT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::syn_sent);

    f.clk.advance_ms(25U);
    f.pump();

    EXPECT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);
    EXPECT_EQ(client_obs.connected_count, 1U);
    EXPECT_EQ(server.connected_count, 1U);

    // Stream 3,000 bytes (> 2 MSS) and verify exact byte-for-byte echo.
    std::array<uint8_t, 3000> tx_data{};
    for (size_t i = 0U; i < tx_data.size(); ++i)
    {
        tx_data[i] = static_cast<uint8_t>((i * 37U + 13U) & 0xFFU);
    }
    const charon::core::result<size_t> queued = f.tcp_a.send(f.nif_a, client.value(), tx_data);
    ASSERT_TRUE(queued.has_value());
    EXPECT_EQ(queued.value(), tx_data.size());

    f.pump(12);

    EXPECT_EQ(server.rx_bytes, tx_data.size());
    ASSERT_EQ(client_obs.rx_len, tx_data.size());
    EXPECT_TRUE(std::equal(tx_data.begin(), tx_data.end(), client_obs.rx_buf.begin()));

    // Graceful 4-way FIN close.
    ASSERT_EQ(f.tcp_a.close(f.nif_a, client.value()), charon::core::error::ok);
    f.pump();

    EXPECT_EQ(client_obs.closed_count, 1U);
    EXPECT_EQ(client_obs.close_reason, charon::core::error::ok);
    EXPECT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::time_wait);
    EXPECT_EQ(f.tcp_b.state_of(server.accepted_handle), charon::tcp::tcp_state::closed);

    // Advance clock past 2*MSL TIME-WAIT -> client TCB reclaimed.
    f.clk.advance_ms(60000U);
    ASSERT_EQ(f.tcp_a.service(f.nif_a), charon::core::error::ok);
    EXPECT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::closed);
    EXPECT_EQ(f.tcp_a.active_count(), 0U);
    EXPECT_EQ(f.pool_a.available(), 16U);
    EXPECT_EQ(f.pool_b.available(), 16U);
}

TEST(tcp_engine, recovers_from_packet_loss_via_rto_retransmission)
{
    two_peer_fixture f;
    f.wire_up();

    tcp_echo_server server(f.tcp_b, f.nif_b);
    ASSERT_TRUE(f.tcp_b.listen({9000U, server}).has_value());

    stream_recorder client_obs;
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 9000U, 0U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);

    // Send 16 bytes, then drop the frame on the wire!
    const std::array<uint8_t, 16> msg = {'r', 'e', 't', 'r', 'a', 'n', 's', 'm',
                                         'i', 't', '-', 'w', 'o', 'r', 'k', 's'};
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), msg).has_value());
    charon::pal::mock::captured_frame dropped{};
    ASSERT_TRUE(f.drv_a.pop_tx(dropped)); // Simulates 100% loss of the data segment!
    EXPECT_EQ(server.rx_bytes, 0U);

    // Advance mock clock past RTO (1000 ms) -> service() retransmits -> echo succeeds!
    f.clk.advance_ms(1000U);
    ASSERT_EQ(f.tcp_a.service(f.nif_a), charon::core::error::ok);
    EXPECT_EQ(f.tcp_a.stats().tx_retransmits, 1U);

    f.pump();

    ASSERT_EQ(client_obs.rx_len, msg.size());
    EXPECT_TRUE(std::equal(msg.begin(), msg.end(), client_obs.rx_buf.begin()));
    EXPECT_EQ(f.pool_a.available(), 16U);
    EXPECT_EQ(f.pool_b.available(), 16U);
}

TEST(tcp_engine, rfc5961_blind_rst_and_syn_challenge_acks_and_exact_rst)
{
    two_peer_fixture f;
    f.wire_up();

    stream_recorder server_obs;
    ASSERT_TRUE(f.tcp_b.listen({7777U, server_obs}).has_value());

    stream_recorder client_obs;
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 7777U, 50000U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);
    ASSERT_EQ(f.tcp_b.state_of(server_obs.last_handle), charon::tcp::tcp_state::established);

    // Capture server's next expected seq by inspecting a real ACK or using known client ISN:
    // Send 4 bytes from client so we can inspect the exact SEQ on the wire.
    const std::array<uint8_t, 4> probe = {1U, 2U, 3U, 4U};
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), probe).has_value());
    charon::pal::mock::captured_frame cap{};
    ASSERT_TRUE(f.drv_a.pop_tx(cap));
    const std::span<const uint8_t> tcp_bytes =
        cap.span().subspan(charon::eth::k_header_size + charon::ipv4::k_min_header_size,
                           charon::tcp::k_min_header_size + probe.size());
    const charon::core::result<charon::tcp::header> cap_hdr =
        charon::tcp::parse_header({f.ip_a, f.ip_b}, tcp_bytes);
    ASSERT_TRUE(cap_hdr.has_value());
    const uint32_t server_rcv_nxt = cap_hdr.value().seq_num;

    // Helper to inject a crafted TCP segment from ip_a:50000 -> ip_b:7777 into tcp_b.
    const auto inject_to_b = [&](const uint32_t seq, const uint8_t flags)
    {
        charon::core::result<charon::core::packet_lease> lease = f.pool_b.acquire(0U);
        ASSERT_TRUE(lease.has_value());
        charon::core::result<std::span<uint8_t>> body =
            lease.value()->append(charon::tcp::k_min_header_size);
        ASSERT_TRUE(body.has_value());
        charon::tcp::header h{};
        h.src_port = 50000U;
        h.dst_port = 7777U;
        h.seq_num = seq;
        h.flags = flags;
        ASSERT_TRUE(
            charon::tcp::write_segment_header(h, {f.ip_a, f.ip_b}, body.value()).has_value());
        charon::ipv4::header iph{};
        iph.src = f.ip_a;
        iph.dst = f.ip_b;
        iph.proto = static_cast<uint8_t>(charon::ipv4::protocol::tcp);
        EXPECT_EQ(f.tcp_b.on_ipv4_payload(f.nif_b, iph, std::move(lease.value())),
                  charon::core::error::ok);
    };

    // 1. RFC 5961 §3.2: In-window blind RST (SEQ != RCV.NXT) sends challenge ACK, keeps conn up.
    inject_to_b(server_rcv_nxt + 10U, charon::tcp::k_flag_rst);
    EXPECT_EQ(f.tcp_b.state_of(server_obs.last_handle), charon::tcp::tcp_state::established);
    EXPECT_EQ(f.tcp_b.stats().rx_challenge_acks, 1U);
    EXPECT_EQ(server_obs.closed_count, 0U);

    // 2. RFC 5961 §4.2: In-window blind SYN sends challenge ACK, keeps conn up.
    inject_to_b(server_rcv_nxt + 20U, charon::tcp::k_flag_syn);
    EXPECT_EQ(f.tcp_b.state_of(server_obs.last_handle), charon::tcp::tcp_state::established);
    EXPECT_EQ(f.tcp_b.stats().rx_challenge_acks, 2U);

    // 3. Exact-sequence RST (SEQ == RCV.NXT) resets the connection cleanly.
    inject_to_b(server_rcv_nxt, charon::tcp::k_flag_rst);
    EXPECT_EQ(f.tcp_b.state_of(server_obs.last_handle), charon::tcp::tcp_state::closed);
    EXPECT_EQ(f.tcp_b.stats().rx_resets, 1U);
    EXPECT_EQ(server_obs.closed_count, 1U);
    EXPECT_EQ(server_obs.close_reason, charon::core::error::not_connected);
}

TEST(tcp_engine, closed_port_sends_rst_and_abort_invalidates_handle)
{
    two_peer_fixture f;
    f.wire_up();

    // Connect to closed port 1234 -> peer sends RST|ACK -> client closes with not_connected.
    stream_recorder client_obs;
    const charon::core::result<charon::tcp::connection_handle> c1 =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 1234U, 0U, client_obs});
    ASSERT_TRUE(c1.has_value());
    f.pump();

    EXPECT_EQ(f.tcp_b.stats().tx_resets, 1U);
    EXPECT_EQ(f.tcp_a.state_of(c1.value()), charon::tcp::tcp_state::closed);
    EXPECT_EQ(client_obs.closed_count, 1U);
    EXPECT_EQ(client_obs.close_reason, charon::core::error::not_connected);

    // Stale handle is safely rejected with not_found.
    const std::array<uint8_t, 2> data = {0x41U, 0x42U};
    EXPECT_EQ(f.tcp_a.send(f.nif_a, c1.value(), data).err(), charon::core::error::not_found);

    // Active abort() transmits RST and reclaims TCB.
    stream_recorder srv_obs;
    ASSERT_TRUE(f.tcp_b.listen({4444U, srv_obs}).has_value());
    const charon::core::result<charon::tcp::connection_handle> c2 =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 4444U, 0U, client_obs});
    ASSERT_TRUE(c2.has_value());
    f.pump();
    ASSERT_EQ(f.tcp_a.state_of(c2.value()), charon::tcp::tcp_state::established);
    ASSERT_EQ(f.tcp_a.abort(f.nif_a, c2.value()), charon::core::error::ok);
    EXPECT_EQ(f.tcp_a.state_of(c2.value()), charon::tcp::tcp_state::closed);
    f.pump();
    EXPECT_EQ(f.tcp_b.state_of(srv_obs.last_handle), charon::tcp::tcp_state::closed);
    EXPECT_EQ(f.pool_a.available(), 16U);
    EXPECT_EQ(f.pool_b.available(), 16U);
}
