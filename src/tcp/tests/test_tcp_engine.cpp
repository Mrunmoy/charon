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
    charon::tcp::tcp_layer tcp_a;
    charon::tcp::tcp_layer tcp_b;

    explicit two_peer_fixture(const charon::tcp::tcp_config cfg = {}) noexcept
        : tcp_a({ipv4_a, clk, &rng_a}, cfg)
        , tcp_b({ipv4_b, clk, &rng_b}, cfg)
    {
    }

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

TEST(tcp_engine, fast_retransmit_on_three_duplicate_acks)
{
    two_peer_fixture f;
    f.wire_up();

    stream_recorder server_obs;
    ASSERT_TRUE(f.tcp_b.listen({8100U, server_obs}).has_value());

    stream_recorder client_obs;
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 8100U, 0U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);

    // Send 4 distinct 100-byte segments; drop the 1st so the next 3 trigger 3 duplicate ACKs.
    std::array<uint8_t, 400> payload{};
    for (size_t i = 0U; i < payload.size(); ++i)
    {
        payload[i] = static_cast<uint8_t>(i & 0xFFU);
    }
    const std::span<const uint8_t> all(payload);
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), all.subspan(0U, 100U)).has_value());
    charon::pal::mock::captured_frame dropped{};
    ASSERT_TRUE(f.drv_a.pop_tx(dropped)); // Lose segment 1.

    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), all.subspan(100U, 100U)).has_value());
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), all.subspan(200U, 100U)).has_value());
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), all.subspan(300U, 100U)).has_value());

    // Pump WITHOUT advancing the clock: 3 dup-ACKs must trigger fast retransmit (not RTO).
    f.pump();

    EXPECT_GE(f.tcp_a.stats().tx_retransmits, 1U);
    EXPECT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);
    EXPECT_GE(server_obs.rx_len, 100U);
    EXPECT_TRUE(std::equal(payload.begin(), payload.begin() + 100, server_obs.rx_buf.begin()));
}

TEST(tcp_engine, zero_window_persist_probes_without_aborting_until_window_reopens)
{
    charon::tcp::tcp_config cfg{};
    cfg.persist_min_ms = 500U;
    cfg.persist_max_ms = 2000U;
    two_peer_fixture f(cfg);
    f.wire_up();

    stream_recorder server_obs;
    ASSERT_TRUE(f.tcp_b.listen({8200U, server_obs}).has_value());

    stream_recorder client_obs;
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 8200U, 51000U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);

    // Send 1 byte and inspect the wire to obtain exact peer seq/ack numbers.
    const std::array<uint8_t, 1> seed = {'A'};
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), seed).has_value());
    f.pump();
    ASSERT_EQ(server_obs.rx_len, 1U);

    // Capture a fresh segment from client so we know client's snd_nxt and rcv_nxt.
    const std::array<uint8_t, 1> seed2 = {'B'};
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), seed2).has_value());
    charon::pal::mock::captured_frame cap{};
    ASSERT_TRUE(f.drv_a.pop_tx(cap));
    const std::span<const uint8_t> tcp_bytes =
        cap.span().subspan(charon::eth::k_header_size + charon::ipv4::k_min_header_size,
                           charon::tcp::k_min_header_size + seed2.size());
    const charon::core::result<charon::tcp::header> cap_hdr =
        charon::tcp::parse_header({f.ip_a, f.ip_b}, tcp_bytes);
    ASSERT_TRUE(cap_hdr.has_value());
    const uint32_t client_snd_nxt = cap_hdr.value().seq_num + 1U;
    const uint32_t client_rcv_nxt = cap_hdr.value().ack_num;

    // Re-inject seed2 to server and let server ACK it so client has 0 bytes in flight.
    ASSERT_EQ(f.drv_b.inject_rx(cap.span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx = f.nif_b.poll_rx();
    ASSERT_TRUE(rx.has_value());
    ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx.value())), charon::core::error::ok);
    f.pump();

    const auto inject_ack_to_a = [&](const uint16_t window)
    {
        charon::core::result<charon::core::packet_lease> lease = f.pool_a.acquire(0U);
        ASSERT_TRUE(lease.has_value());
        charon::core::result<std::span<uint8_t>> body =
            lease.value()->append(charon::tcp::k_min_header_size);
        ASSERT_TRUE(body.has_value());
        charon::tcp::header h{};
        h.src_port = 8200U;
        h.dst_port = 51000U;
        h.seq_num = client_rcv_nxt;
        h.ack_num = client_snd_nxt;
        h.flags = charon::tcp::k_flag_ack;
        h.window = window;
        ASSERT_TRUE(
            charon::tcp::write_segment_header(h, {f.ip_b, f.ip_a}, body.value()).has_value());
        charon::ipv4::header iph{};
        iph.src = f.ip_b;
        iph.dst = f.ip_a;
        iph.proto = static_cast<uint8_t>(charon::ipv4::protocol::tcp);
        EXPECT_EQ(f.tcp_a.on_ipv4_payload(f.nif_a, iph, std::move(lease.value())),
                  charon::core::error::ok);
    };

    // Advertise zero window, then queue 16 bytes on client.
    inject_ack_to_a(0U);
    const std::array<uint8_t, 16> blocked_msg = {'p', 'e', 'r', 's', 'i', 's', 't', '-',
                                                 'p', 'r', 'o', 'b', 'e', 's', '!', '!'};
    const charon::core::result<size_t> queued = f.tcp_a.send(f.nif_a, client.value(), blocked_msg);
    ASSERT_TRUE(queued.has_value());
    EXPECT_EQ(queued.value(), blocked_msg.size());

    // Advance past more than max_retransmits persist intervals; connection must NOT abort.
    for (uint8_t i = 0U; i < 10U; ++i)
    {
        f.clk.advance_ms(2000U);
        ASSERT_EQ(f.tcp_a.service(f.nif_a), charon::core::error::ok);
        charon::pal::mock::captured_frame probe{};
        while (f.drv_a.pop_tx(probe))
        {
        }
    }
    EXPECT_GE(f.tcp_a.stats().tx_persist_probes, 10U);
    EXPECT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);
    EXPECT_EQ(client_obs.closed_count, 0U);

    // Reopen window -> queued data flows to server immediately.
    inject_ack_to_a(4096U);
    f.pump();
    ASSERT_EQ(server_obs.rx_len, 2U + blocked_msg.size());
    EXPECT_TRUE(std::equal(blocked_msg.begin(), blocked_msg.end(), server_obs.rx_buf.begin() + 2));
}

TEST(tcp_engine, retransmit_limit_exceeded_aborts_with_timeout)
{
    two_peer_fixture f;
    f.wire_up();

    stream_recorder server_obs;
    ASSERT_TRUE(f.tcp_b.listen({8300U, server_obs}).has_value());

    stream_recorder client_obs;
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 8300U, 0U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);

    const std::array<uint8_t, 8> msg = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), msg).has_value());
    charon::pal::mock::captured_frame dropped{};
    ASSERT_TRUE(f.drv_a.pop_tx(dropped));

    // Drop every retransmission until max_retransmits is exceeded.
    for (uint8_t i = 0U; i < 12U; ++i)
    {
        f.clk.advance_ms(60000U);
        ASSERT_EQ(f.tcp_a.service(f.nif_a), charon::core::error::ok);
        while (f.drv_a.pop_tx(dropped))
        {
        }
    }

    EXPECT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::closed);
    EXPECT_EQ(client_obs.closed_count, 1U);
    EXPECT_EQ(client_obs.close_reason, charon::core::error::timeout);
}

TEST(tcp_engine, retransmit_clamps_to_flight_data_when_unsent_data_queued)
{
    two_peer_fixture f;
    f.wire_up();

    stream_recorder server_obs;
    ASSERT_TRUE(f.tcp_b.listen({8400U, server_obs}).has_value());

    stream_recorder client_obs;
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 8400U, 52000U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);

    // Probe seq/ack numbers.
    const std::array<uint8_t, 1> seed = {'X'};
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), seed).has_value());
    charon::pal::mock::captured_frame cap{};
    ASSERT_TRUE(f.drv_a.pop_tx(cap));
    const std::span<const uint8_t> tcp_bytes =
        cap.span().subspan(charon::eth::k_header_size + charon::ipv4::k_min_header_size,
                           charon::tcp::k_min_header_size + seed.size());
    const charon::core::result<charon::tcp::header> cap_hdr =
        charon::tcp::parse_header({f.ip_a, f.ip_b}, tcp_bytes);
    ASSERT_TRUE(cap_hdr.has_value());
    const uint32_t client_snd_nxt = cap_hdr.value().seq_num + 1U;
    const uint32_t client_rcv_nxt = cap_hdr.value().ack_num;

    ASSERT_EQ(f.drv_b.inject_rx(cap.span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx = f.nif_b.poll_rx();
    ASSERT_TRUE(rx.has_value());
    ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx.value())), charon::core::error::ok);
    f.pump();

    // Shrink peer window to 100 bytes.
    charon::core::result<charon::core::packet_lease> lease = f.pool_a.acquire(0U);
    ASSERT_TRUE(lease.has_value());
    charon::core::result<std::span<uint8_t>> body =
        lease.value()->append(charon::tcp::k_min_header_size);
    ASSERT_TRUE(body.has_value());
    charon::tcp::header h{};
    h.src_port = 8400U;
    h.dst_port = 52000U;
    h.seq_num = client_rcv_nxt;
    h.ack_num = client_snd_nxt;
    h.flags = charon::tcp::k_flag_ack;
    h.window = 100U;
    ASSERT_TRUE(charon::tcp::write_segment_header(h, {f.ip_b, f.ip_a}, body.value()).has_value());
    charon::ipv4::header iph{};
    iph.src = f.ip_b;
    iph.dst = f.ip_a;
    iph.proto = static_cast<uint8_t>(charon::ipv4::protocol::tcp);
    ASSERT_EQ(f.tcp_a.on_ipv4_payload(f.nif_a, iph, std::move(lease.value())),
              charon::core::error::ok);

    // Queue 300 bytes: only 100 bytes are in flight; 200 bytes stay unsent in tx_ring.
    std::array<uint8_t, 300> bulk{};
    bulk.fill(0x5AU);
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), bulk).has_value());

    charon::pal::mock::captured_frame first_tx{};
    ASSERT_TRUE(f.drv_a.pop_tx(first_tx)); // Drop the 100-byte in-flight segment.

    // RTO fires: retransmit MUST be clamped to the 100 in-flight bytes, never > snd_nxt.
    f.clk.advance_ms(1000U);
    ASSERT_EQ(f.tcp_a.service(f.nif_a), charon::core::error::ok);
    charon::pal::mock::captured_frame retx{};
    ASSERT_TRUE(f.drv_a.pop_tx(retx));
    const size_t expected_frame_len = charon::eth::k_header_size + charon::ipv4::k_min_header_size +
                                      charon::tcp::k_min_header_size + 100U;
    EXPECT_EQ(retx.length, expected_frame_len);
}

TEST(tcp_engine, time_wait_retransmitted_fin_re_acks)
{
    two_peer_fixture f;
    f.wire_up();

    tcp_echo_server server(f.tcp_b, f.nif_b);
    ASSERT_TRUE(f.tcp_b.listen({8500U, server}).has_value());

    stream_recorder client_obs;
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 8500U, 53000U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);

    // Active close -> capture the server's FIN frame on its way back to client.
    ASSERT_EQ(f.tcp_a.close(f.nif_a, client.value()), charon::core::error::ok);
    // Deliver client's FIN to server.
    ASSERT_GT(charon::pal::mock::mock_frame_driver<32U>::transfer_wire(f.drv_a, f.drv_b), 0U);
    while (true)
    {
        charon::core::result<charon::core::packet_lease> rx = f.nif_b.poll_rx();
        if (!rx)
        {
            break;
        }
        ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx.value())), charon::core::error::ok);
    }

    // Server transmitted ACK and FIN (possibly 2 frames); capture and forward them to client.
    std::array<charon::pal::mock::captured_frame, 4> srv_frames{};
    size_t srv_count = 0U;
    while (srv_count < srv_frames.size() && f.drv_b.pop_tx(srv_frames[srv_count]))
    {
        ASSERT_EQ(f.drv_a.inject_rx(srv_frames[srv_count].span()), charon::core::error::ok);
        ++srv_count;
    }
    ASSERT_GE(srv_count, 1U);
    while (true)
    {
        charon::core::result<charon::core::packet_lease> rx = f.nif_a.poll_rx();
        if (!rx)
        {
            break;
        }
        ASSERT_EQ(f.eth_a.on_rx(f.nif_a, std::move(rx.value())), charon::core::error::ok);
    }
    ASSERT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::time_wait);

    // Drain client's initial final ACK.
    charon::pal::mock::captured_frame ack_frame{};
    while (f.drv_a.pop_tx(ack_frame))
    {
    }

    // Re-inject the server's last frame (the FIN) into client in TIME-WAIT -> must re-ACK!
    ASSERT_EQ(f.drv_a.inject_rx(srv_frames[srv_count - 1U].span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> dup_fin = f.nif_a.poll_rx();
    ASSERT_TRUE(dup_fin.has_value());
    ASSERT_EQ(f.eth_a.on_rx(f.nif_a, std::move(dup_fin.value())), charon::core::error::ok);

    EXPECT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::time_wait);
    EXPECT_TRUE(f.drv_a.pop_tx(ack_frame));
}

TEST(tcp_engine, piggybacked_ack_suppression_and_tx_ring_wraparound)
{
    two_peer_fixture f;
    f.wire_up();

    stream_recorder client_obs;
    tcp_echo_server server_obs(f.tcp_b, f.nif_b);

    ASSERT_TRUE(f.tcp_b.listen({7000U, server_obs}).has_value());
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 7000U, 50000U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);

    // Send 6 rounds of 900 bytes (> 4096 B TX ring capacity) so the 2-chunk memcpy wraps around
    // the ring boundary, and verify server echoes each chunk in a single piggybacked segment.
    std::array<uint8_t, 900> chunk{};
    for (uint32_t round = 0U; round < 6U; ++round)
    {
        for (size_t i = 0U; i < chunk.size(); ++i)
        {
            chunk[i] = static_cast<uint8_t>(((round * 31U) + i) & 0xFFU);
        }
        const uint32_t cli_tx_before = f.tcp_a.stats().tx_segments;
        const uint32_t srv_tx_before = f.tcp_b.stats().tx_segments;
        client_obs.rx_len = 0U;

        const charon::core::result<size_t> sent = f.tcp_a.send(f.nif_a, client.value(), chunk);
        ASSERT_TRUE(sent.has_value());
        EXPECT_EQ(sent.value(), chunk.size());
        f.pump();

        // Server piggybacks its ACK on the single echoed data segment (1 TX), while client's
        // non-echoing sink sends 1 data segment + 1 pure ACK (2 TX).
        EXPECT_EQ(f.tcp_b.stats().tx_segments - srv_tx_before, 1U);
        EXPECT_EQ(f.tcp_a.stats().tx_segments - cli_tx_before, 2U);
        ASSERT_EQ(client_obs.rx_len, chunk.size());
        EXPECT_TRUE(std::equal(chunk.begin(), chunk.end(), client_obs.rx_buf.begin()));
    }

    // Drain peer A's packet pool while queued TX data exists: on inbound data, flush_tx fails
    // with no_buffer and tcp_layer still attempts the pure ACK before returning the error.
    std::array<charon::core::packet_lease, 16> held{};
    size_t held_count = 0U;
    while (held_count < held.size())
    {
        charon::core::result<charon::core::packet_lease> l = f.pool_a.acquire(0U);
        if (!l)
        {
            break;
        }
        held[held_count++] = std::move(l.value());
    }
    EXPECT_EQ(f.pool_a.available(), 0U);
    const std::array<uint8_t, 4> probe = {0x01U, 0x02U, 0x03U, 0x04U};
    // Queue TX on peer A (flush fails with no_buffer while pool is drained).
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), probe).has_value());
    // Peer B sends data to peer A; deliver using a temporary lease from pool_b.
    ASSERT_TRUE(f.tcp_b.send(f.nif_b, server_obs.accepted_handle, probe).has_value());
    charon::pal::mock::captured_frame b_frame{};
    ASSERT_TRUE(f.drv_b.pop_tx(b_frame));
    charon::core::result<charon::core::packet_lease> rx_from_b = f.pool_b.acquire(0U);
    ASSERT_TRUE(rx_from_b.has_value());
    const std::span<const uint8_t> b_span = b_frame.span();
    charon::core::result<std::span<uint8_t>> rx_dst = rx_from_b.value()->append(b_span.size());
    ASSERT_TRUE(rx_dst.has_value());
    std::copy(b_span.begin(), b_span.end(), rx_dst.value().begin());
    const uint32_t cli_err_before = f.tcp_a.stats().tx_errors;
    EXPECT_EQ(f.eth_a.on_rx(f.nif_a, std::move(rx_from_b.value())), charon::core::error::no_buffer);
    // Both flush_tx and the fallback pure ACK attempted transmission (2 tx_errors).
    EXPECT_EQ(f.tcp_a.stats().tx_errors - cli_err_before, 2U);
}

TEST(tcp_engine, set_recv_paused_advertises_zero_window_and_resumes_on_update)
{
    two_peer_fixture f;
    f.wire_up();

    stream_recorder client_obs;
    stream_recorder server_obs;

    ASSERT_TRUE(f.tcp_b.listen({7002U, server_obs}).has_value());
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 7002U, 50002U, client_obs});
    ASSERT_TRUE(client.has_value());

    // Pause/resume outside ESTABLISHED (SYN-SENT): returns ok and emits no spurious ACK.
    const uint32_t syn_tx_before = f.tcp_a.stats().tx_segments;
    EXPECT_EQ(f.tcp_a.set_recv_paused(f.nif_a, client.value(), true), charon::core::error::ok);
    EXPECT_EQ(f.tcp_a.set_recv_paused(f.nif_a, client.value(), false), charon::core::error::ok);
    EXPECT_EQ(f.tcp_a.stats().tx_segments, syn_tx_before);

    f.pump();
    ASSERT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);
    ASSERT_TRUE(server_obs.last_handle.valid());

    // Invalid handle -> not_found.
    EXPECT_EQ(f.tcp_b.set_recv_paused(f.nif_b, {}, true), charon::core::error::not_found);

    // Pause RX on server B -> payload sent by A while paused is NOT delivered (RFC 9293 §3.10.7.4),
    // and B's ACK carries wire window == 0.
    ASSERT_EQ(f.tcp_b.set_recv_paused(f.nif_b, server_obs.last_handle, true),
              charon::core::error::ok);
    const std::array<uint8_t, 8> first = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), first).has_value());

    // Deliver A's segment to B and inspect B's wire ACK header directly.
    charon::pal::mock::captured_frame seg_a{};
    ASSERT_TRUE(f.drv_a.pop_tx(seg_a));
    ASSERT_EQ(f.drv_b.inject_rx(seg_a.span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx_b = f.nif_b.poll_rx();
    ASSERT_TRUE(rx_b.has_value());
    ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx_b.value())), charon::core::error::ok);
    EXPECT_EQ(server_obs.rx_len, 0U);

    charon::pal::mock::captured_frame ack_b{};
    ASSERT_TRUE(f.drv_b.pop_tx(ack_b));
    const std::span<const uint8_t> ip_bytes = ack_b.span().subspan(charon::eth::k_header_size);
    const charon::core::result<charon::ipv4::header> parsed_ip =
        charon::ipv4::parse_header(ip_bytes);
    ASSERT_TRUE(parsed_ip.has_value());
    const size_t ip_hdr_len = parsed_ip.value().ihl_bytes;
    const std::span<const uint8_t> tcp_bytes =
        ip_bytes.subspan(ip_hdr_len, parsed_ip.value().total_length - ip_hdr_len);
    const charon::core::result<charon::tcp::header> parsed_ack =
        charon::tcp::parse_header(charon::tcp::ipv4_endpoints{f.ip_b, f.ip_a}, tcp_bytes);
    ASSERT_TRUE(parsed_ack.has_value());
    EXPECT_EQ(parsed_ack.value().window, 0U);

    // Deliver B's window=0 ACK to A.
    ASSERT_EQ(f.drv_a.inject_rx(ack_b.span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx_a = f.nif_a.poll_rx();
    ASSERT_TRUE(rx_a.has_value());
    ASSERT_EQ(f.eth_a.on_rx(f.nif_a, std::move(rx_a.value())), charon::core::error::ok);

    // Drain B's packet pool so resume fails with no_buffer and keeps rx_paused=true for retry.
    std::array<charon::core::packet_lease, 16> held{};
    size_t held_count = 0U;
    while (held_count < held.size())
    {
        charon::core::result<charon::core::packet_lease> l = f.pool_b.acquire(0U);
        if (!l)
        {
            break;
        }
        held[held_count++] = std::move(l.value());
    }
    EXPECT_EQ(f.tcp_b.set_recv_paused(f.nif_b, server_obs.last_handle, false),
              charon::core::error::no_buffer);

    // Release pool and retry resume -> now transmits window-update ACK (window > 0) and A delivers!
    for (size_t i = 0U; i < held_count; ++i)
    {
        held[i].reset();
    }
    ASSERT_EQ(f.tcp_b.set_recv_paused(f.nif_b, server_obs.last_handle, false),
              charon::core::error::ok);
    f.pump();
    // Advance clock past RTO so A retransmits the previously dropped unacked segment.
    f.clk.advance_ms(1200U);
    ASSERT_EQ(f.tcp_a.service(f.nif_a), charon::core::error::ok);
    f.pump();
    ASSERT_EQ(server_obs.rx_len, 8U);
    EXPECT_TRUE(std::equal(first.begin(), first.end(), server_obs.rx_buf.begin()));
}

TEST(tcp_engine, ooo_reverse_order_reassembly_and_zero_pool_leak)
{
    if constexpr (charon::tcp::tcp_layer::k_ooo_slots < 3U)
    {
        GTEST_SKIP() << "Requires at least 3 OOO slots";
    }

    two_peer_fixture f;
    f.wire_up();

    stream_recorder client_obs;
    stream_recorder server_obs;

    ASSERT_TRUE(f.tcp_b.listen({7003U, server_obs}).has_value());
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 7003U, 50003U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_EQ(f.tcp_a.state_of(client.value()), charon::tcp::tcp_state::established);

    // Queue 4 distinct MSS-sized chunks on A and capture all 4 wire frames before delivering to B.
    std::array<uint8_t, 4U * 1000U> payload{};
    for (size_t i = 0U; i < payload.size(); ++i)
    {
        payload[i] = static_cast<uint8_t>((i * 37U + 11U) & 0xFFU);
    }
    std::array<charon::pal::mock::captured_frame, 4U> frames{};
    for (size_t seg = 0U; seg < 4U; ++seg)
    {
        ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), {payload.data() + seg * 1000U, 1000U})
                        .has_value());
        ASSERT_TRUE(f.drv_a.pop_tx(frames[seg]));
    }

    const size_t pool_before = f.pool_b.available();

    // Deliver segments 3, 2, 1 (reverse out-of-order) -> buffered in OOO queue, 0 bytes delivered.
    for (size_t seg = 3U; seg >= 1U; --seg)
    {
        ASSERT_EQ(f.drv_b.inject_rx(frames[seg].span()), charon::core::error::ok);
        charon::core::result<charon::core::packet_lease> rx = f.nif_b.poll_rx();
        ASSERT_TRUE(rx.has_value());
        ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx.value())), charon::core::error::ok);
    }
    EXPECT_EQ(server_obs.rx_len, 0U);
    EXPECT_EQ(f.pool_b.available(), pool_before - 3U);

    // Deliver missing segment 0 -> drains all 4000 bytes in exact order and releases all 3 leases!
    ASSERT_EQ(f.drv_b.inject_rx(frames[0].span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx0 = f.nif_b.poll_rx();
    ASSERT_TRUE(rx0.has_value());
    ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx0.value())), charon::core::error::ok);

    ASSERT_EQ(server_obs.rx_len, payload.size());
    EXPECT_TRUE(std::equal(payload.begin(), payload.end(), server_obs.rx_buf.begin()));
    EXPECT_EQ(f.pool_b.available(), pool_before);
}

TEST(tcp_engine, ooo_pause_and_abort_release_packet_leases)
{
    if constexpr (charon::tcp::tcp_layer::k_ooo_slots < 2U)
    {
        GTEST_SKIP() << "Requires at least 2 OOO slots";
    }

    two_peer_fixture f;
    f.wire_up();

    stream_recorder client_obs;
    stream_recorder server_obs;

    ASSERT_TRUE(f.tcp_b.listen({7004U, server_obs}).has_value());
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 7004U, 50004U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_TRUE(server_obs.last_handle.valid());

    std::array<uint8_t, 500U> chunk{};
    chunk.fill(0x5AU);
    std::array<charon::pal::mock::captured_frame, 3U> frames{};
    for (size_t i = 0U; i < 3U; ++i)
    {
        ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), chunk).has_value());
        ASSERT_TRUE(f.drv_a.pop_tx(frames[i]));
    }

    const size_t pool_before = f.pool_b.available();

    // Inject segments 1 and 2 out of order (holding 2 leases in B's OOO queue).
    for (size_t i = 1U; i <= 2U; ++i)
    {
        ASSERT_EQ(f.drv_b.inject_rx(frames[i].span()), charon::core::error::ok);
        charon::core::result<charon::core::packet_lease> rx = f.nif_b.poll_rx();
        ASSERT_TRUE(rx.has_value());
        ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx.value())), charon::core::error::ok);
    }
    EXPECT_EQ(f.pool_b.available(), pool_before - 2U);

    // Pausing RX must release all held OOO leases immediately.
    ASSERT_EQ(f.tcp_b.set_recv_paused(f.nif_b, server_obs.last_handle, true),
              charon::core::error::ok);
    EXPECT_EQ(f.pool_b.available(), pool_before);

    // Resume, re-buffer OOO segment, then abort -> must also release 100% of leases.
    ASSERT_EQ(f.tcp_b.set_recv_paused(f.nif_b, server_obs.last_handle, false),
              charon::core::error::ok);
    ASSERT_EQ(f.drv_b.inject_rx(frames[1].span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx1 = f.nif_b.poll_rx();
    ASSERT_TRUE(rx1.has_value());
    ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx1.value())), charon::core::error::ok);
    EXPECT_EQ(f.pool_b.available(), pool_before - 1U);

    ASSERT_EQ(f.tcp_b.abort(f.nif_b, server_obs.last_handle), charon::core::error::ok);
    EXPECT_EQ(f.pool_b.available(), pool_before);
}

TEST(tcp_engine, unacceptable_segment_while_rx_paused_does_not_poison_snd_wl1)
{
    two_peer_fixture f;
    f.wire_up();

    stream_recorder client_obs;
    stream_recorder server_obs;

    ASSERT_TRUE(f.tcp_b.listen({7005U, server_obs}).has_value());
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 7005U, 50005U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_TRUE(server_obs.last_handle.valid());

    // Pause A's RX and deliver a 1-byte probe from A -> B so B learns A's snd_wnd == 0.
    ASSERT_EQ(f.tcp_a.set_recv_paused(f.nif_a, client.value(), true), charon::core::error::ok);
    const std::array<uint8_t, 1U> trigger{0xAAU};
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), trigger).has_value());
    f.pump();
    ASSERT_EQ(server_obs.rx_len, 1U);

    // Resume A's RX and capture the pure window-update ACK (seq == B.rcv_nxt, len == 0, win > 0),
    // holding it back until after an out-of-window segment arrives at paused B.
    ASSERT_EQ(f.tcp_a.set_recv_paused(f.nif_a, client.value(), false), charon::core::error::ok);
    charon::pal::mock::captured_frame win_open_ack{};
    ASSERT_TRUE(f.drv_a.pop_tx(win_open_ack));

    // Queue 256 bytes on B -> must stay buffered while B sees snd_wnd == 0.
    std::array<uint8_t, 256U> reply{};
    reply.fill(0x5CU);
    const charon::core::result<size_t> queued =
        f.tcp_b.send(f.nif_b, server_obs.last_handle, reply);
    ASSERT_TRUE(queued.has_value());
    EXPECT_EQ(queued.value(), reply.size());
    charon::pal::mock::captured_frame dummy{};
    EXPECT_FALSE(f.drv_b.pop_tx(dummy));

    // Pause B's RX (RCV.WND == 0).
    ASSERT_EQ(f.tcp_b.set_recv_paused(f.nif_b, server_obs.last_handle, true),
              charon::core::error::ok);

    // A transmits two segments; inject only the second (seq == B.rcv_nxt + 256, unacceptable).
    std::array<uint8_t, 256U> chunk{};
    chunk.fill(0x33U);
    charon::pal::mock::captured_frame seg0{};
    charon::pal::mock::captured_frame seg1{};
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), chunk).has_value());
    ASSERT_TRUE(f.drv_a.pop_tx(seg0));
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), chunk).has_value());
    ASSERT_TRUE(f.drv_a.pop_tx(seg1));

    ASSERT_EQ(f.drv_b.inject_rx(seg1.span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx_unacc = f.nif_b.poll_rx();
    ASSERT_TRUE(rx_unacc.has_value());
    ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx_unacc.value())), charon::core::error::ok);
    EXPECT_EQ(server_obs.rx_len, 1U); // payload rejected while rx_paused

    // Drain B's immediate ACK for the unacceptable segment.
    ASSERT_TRUE(f.drv_b.pop_tx(dummy));

    // Now deliver A's held window-update ACK (seq == B.rcv_nxt). Because seg1 did NOT poison
    // B's SND.WL1, B must accept the window update and immediately flush its queued 256 bytes.
    ASSERT_EQ(f.drv_b.inject_rx(win_open_ack.span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx_ack = f.nif_b.poll_rx();
    ASSERT_TRUE(rx_ack.has_value());
    ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx_ack.value())), charon::core::error::ok);

    f.pump();
    ASSERT_EQ(client_obs.rx_len, reply.size());
    EXPECT_TRUE(std::equal(reply.begin(), reply.end(), client_obs.rx_buf.begin()));
}

TEST(tcp_engine, data_segment_while_rx_paused_still_advances_snd_una)
{
    two_peer_fixture f;
    f.wire_up();

    stream_recorder client_obs;
    stream_recorder server_obs;

    ASSERT_TRUE(f.tcp_b.listen({7006U, server_obs}).has_value());
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 7006U, 50006U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_TRUE(server_obs.last_handle.valid());

    // Fill B's entire TX ring without delivering A's ACKs back to B yet.
    std::array<uint8_t, charon::tcp::tcp_layer::k_tx_buffer_size> full_tx{};
    full_tx.fill(0x42U);
    const charon::core::result<size_t> queued =
        f.tcp_b.send(f.nif_b, server_obs.last_handle, full_tx);
    ASSERT_TRUE(queued.has_value());
    EXPECT_EQ(queued.value(), full_tx.size());

    // Confirm B's TX ring is completely full before any ACK arrives.
    const std::array<uint8_t, 16U> extra{1U};
    const charon::core::result<size_t> blocked =
        f.tcp_b.send(f.nif_b, server_obs.last_handle, extra);
    ASSERT_FALSE(blocked.has_value());
    EXPECT_EQ(blocked.err(), charon::core::error::would_block);

    // Deliver B's first outbound segment to A so A's rcv_nxt advances, then drop A's pure ACK.
    charon::pal::mock::captured_frame b_seg{};
    ASSERT_TRUE(f.drv_b.pop_tx(b_seg));
    ASSERT_EQ(f.drv_a.inject_rx(b_seg.span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx_a = f.nif_a.poll_rx();
    ASSERT_TRUE(rx_a.has_value());
    ASSERT_EQ(f.eth_a.on_rx(f.nif_a, std::move(rx_a.value())), charon::core::error::ok);
    EXPECT_GT(client_obs.rx_len, 0U);
    charon::pal::mock::captured_frame dropped_ack{};
    while (f.drv_a.pop_tx(dropped_ack))
    {
    }

    // Pause B's RX (RCV.WND == 0).
    ASSERT_EQ(f.tcp_b.set_recv_paused(f.nif_b, server_obs.last_handle, true),
              charon::core::error::ok);

    // A sends a data segment carrying the new ACK for B's transmitted bytes.
    const std::array<uint8_t, 64U> a_payload{0x77U};
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), a_payload).has_value());
    charon::pal::mock::captured_frame a_data_with_ack{};
    ASSERT_TRUE(f.drv_a.pop_tx(a_data_with_ack));

    // Deliver A's data+ACK to paused B: payload MUST be rejected, yet SND.UNA MUST advance so
    // the acknowledged bytes leave B's TX ring (RFC 9293 Section 3.10.7.4).
    ASSERT_EQ(f.drv_b.inject_rx(a_data_with_ack.span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx_b = f.nif_b.poll_rx();
    ASSERT_TRUE(rx_b.has_value());
    ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx_b.value())), charon::core::error::ok);

    EXPECT_EQ(server_obs.rx_len, 0U);
    const charon::core::result<size_t> now_accepted =
        f.tcp_b.send(f.nif_b, server_obs.last_handle, extra);
    ASSERT_TRUE(now_accepted.has_value());
    EXPECT_EQ(now_accepted.value(), extra.size());
}

TEST(tcp_engine, data_with_fin_paused_in_callback_defers_fin)
{
    two_peer_fixture f;
    f.wire_up();

    struct pause_on_data_observer final : charon::tcp::tcp_observer
    {
        charon::tcp::tcp_layer* tcp{nullptr};
        charon::netif::network_interface* nif{nullptr};
        charon::tcp::connection_handle handle{};
        size_t rx_bytes{0U};
        size_t closed_count{0U};

        void on_tcp_connected(const charon::tcp::connection_handle h) noexcept override
        {
            handle = h;
        }
        void on_tcp_data(const charon::tcp::connection_handle h,
                         const std::span<const uint8_t> data) noexcept override
        {
            rx_bytes += data.size();
            if (tcp != nullptr && nif != nullptr)
            {
                const charon::core::error err = tcp->set_recv_paused(*nif, h, true);
                EXPECT_EQ(err, charon::core::error::ok);
            }
        }
        void on_tcp_closed(charon::tcp::connection_handle, charon::core::error) noexcept override
        {
            ++closed_count;
        }
    };

    stream_recorder client_obs;
    pause_on_data_observer server_obs;
    server_obs.tcp = &f.tcp_b;
    server_obs.nif = &f.nif_b;

    ASSERT_TRUE(f.tcp_b.listen({7007U, server_obs}).has_value());
    const charon::core::result<charon::tcp::connection_handle> client =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 7007U, 50007U, client_obs});
    ASSERT_TRUE(client.has_value());
    f.pump();
    ASSERT_TRUE(server_obs.handle.valid());

    // Pause B and send a 1-byte probe so A sees snd_wnd == 0, allowing A to coalesce data + FIN.
    ASSERT_EQ(f.tcp_b.set_recv_paused(f.nif_b, server_obs.handle, true), charon::core::error::ok);
    const std::array<uint8_t, 1U> b_probe{0x01U};
    ASSERT_TRUE(f.tcp_b.send(f.nif_b, server_obs.handle, b_probe).has_value());
    f.pump();

    // Queue data + FIN on A while A sees snd_wnd == 0, then resume B so A emits a single PSH|FIN.
    const std::array<uint8_t, 32U> msg{0x55U};
    ASSERT_TRUE(f.tcp_a.send(f.nif_a, client.value(), msg).has_value());
    ASSERT_EQ(f.tcp_a.close(f.nif_a, client.value()), charon::core::error::ok);
    ASSERT_EQ(f.tcp_b.set_recv_paused(f.nif_b, server_obs.handle, false), charon::core::error::ok);

    // Pump B's window-open ACK to A -> A transmits combined PSH|FIN|ACK.
    f.pump();

    // Data was delivered, callback paused RX, and FIN was deferred (still established).
    EXPECT_EQ(server_obs.rx_bytes, msg.size());
    EXPECT_EQ(server_obs.closed_count, 0U);
    EXPECT_EQ(f.tcp_b.state_of(server_obs.handle), charon::tcp::tcp_state::established);

    // Resume B's RX and let A's RTO retransmit the deferred FIN.
    ASSERT_EQ(f.tcp_b.set_recv_paused(f.nif_b, server_obs.handle, false), charon::core::error::ok);
    f.pump();
    f.clk.advance_ms(2000U);
    ASSERT_EQ(f.tcp_a.service(f.nif_a), charon::core::error::ok);
    f.pump();

    EXPECT_EQ(server_obs.closed_count, 1U);
    EXPECT_EQ(f.tcp_b.state_of(server_obs.handle), charon::tcp::tcp_state::close_wait);
}

TEST(tcp_engine, half_open_syn_received_timeout_and_rst_do_not_notify_closed)
{
    two_peer_fixture f;
    f.wire_up();

    stream_recorder client_obs;
    stream_recorder server_obs;
    ASSERT_TRUE(f.tcp_b.listen({7008U, server_obs}).has_value());

    // 1. Half-open syn_received timeout: deliver A's SYN to B, drop B's SYN-ACK, let B expire.
    const charon::core::result<charon::tcp::connection_handle> c1 =
        f.tcp_a.connect(f.nif_a, {f.ip_b, 7008U, 50008U, client_obs});
    ASSERT_TRUE(c1.has_value());
    // Prime ARP first by pumping a single cycle, or wait: pump_one delivers SYN (and ARP if any).
    // Deliver SYN to B without returning SYN-ACK to A.
    charon::pal::mock::captured_frame frame{};
    for (size_t step = 0U; step < 8U && f.tcp_b.active_count() < 2U; ++step)
    {
        while (f.drv_a.pop_tx(frame))
        {
            ASSERT_EQ(f.drv_b.inject_rx(frame.span()), charon::core::error::ok);
            charon::core::result<charon::core::packet_lease> rx = f.nif_b.poll_rx();
            ASSERT_TRUE(rx.has_value());
            ASSERT_EQ(f.eth_b.on_rx(f.nif_b, std::move(rx.value())), charon::core::error::ok);
        }
        if (f.tcp_b.active_count() >= 2U)
        {
            break;
        }
        while (f.drv_b.pop_tx(frame))
        {
            ASSERT_EQ(f.drv_a.inject_rx(frame.span()), charon::core::error::ok);
            charon::core::result<charon::core::packet_lease> rx = f.nif_a.poll_rx();
            ASSERT_TRUE(rx.has_value());
            ASSERT_EQ(f.eth_a.on_rx(f.nif_a, std::move(rx.value())), charon::core::error::ok);
        }
    }
    ASSERT_EQ(f.tcp_b.active_count(), 2U); // listener + syn_received TCB
    EXPECT_EQ(server_obs.connected_count, 0U);

    // Drop B's SYN-ACKs and expire both B's syn_received and A's syn_sent TCBs via RTO.
    while (f.drv_b.pop_tx(frame))
    {
    }
    for (size_t retry = 0U;
         retry < 16U && (f.tcp_b.active_count() > 1U ||
                         f.tcp_a.state_of(c1.value()) != charon::tcp::tcp_state::closed);
         ++retry)
    {
        f.clk.advance_ms(60000U);
        const charon::core::error err_b = f.tcp_b.service(f.nif_b);
        EXPECT_TRUE(err_b == charon::core::error::ok || err_b == charon::core::error::would_block);
        const charon::core::error err_a = f.tcp_a.service(f.nif_a);
        EXPECT_TRUE(err_a == charon::core::error::ok || err_a == charon::core::error::would_block);
        while (f.drv_b.pop_tx(frame))
        {
        }
        while (f.drv_a.pop_tx(frame))
        {
        }
    }
    // B's half-open TCB was silently reclaimed without firing a spurious on_tcp_closed.
    EXPECT_EQ(f.tcp_b.active_count(), 1U);
    EXPECT_EQ(server_obs.connected_count, 0U);
    EXPECT_EQ(server_obs.closed_count, 0U);
    // Meanwhile, expiring A's active syn_sent TCB MUST still notify client_obs.on_tcp_closed.
    EXPECT_EQ(f.tcp_a.state_of(c1.value()), charon::tcp::tcp_state::closed);
    EXPECT_EQ(client_obs.closed_count, 1U);
    EXPECT_EQ(client_obs.close_reason, charon::core::error::timeout);

    // 2. Half-open syn_received RST: A sends SYN, B enters syn_received, A aborts (sends RST).
    two_peer_fixture f2;
    f2.wire_up();
    stream_recorder client_obs2;
    stream_recorder server_obs2;
    ASSERT_TRUE(f2.tcp_b.listen({7009U, server_obs2}).has_value());
    const charon::core::result<charon::tcp::connection_handle> c2 =
        f2.tcp_a.connect(f2.nif_a, {f2.ip_b, 7009U, 50009U, client_obs2});
    ASSERT_TRUE(c2.has_value());
    for (size_t step = 0U; step < 8U && f2.tcp_b.active_count() < 2U; ++step)
    {
        while (f2.drv_a.pop_tx(frame))
        {
            ASSERT_EQ(f2.drv_b.inject_rx(frame.span()), charon::core::error::ok);
            charon::core::result<charon::core::packet_lease> rx = f2.nif_b.poll_rx();
            ASSERT_TRUE(rx.has_value());
            ASSERT_EQ(f2.eth_b.on_rx(f2.nif_b, std::move(rx.value())), charon::core::error::ok);
        }
        if (f2.tcp_b.active_count() >= 2U)
        {
            break;
        }
        while (f2.drv_b.pop_tx(frame))
        {
            ASSERT_EQ(f2.drv_a.inject_rx(frame.span()), charon::core::error::ok);
            charon::core::result<charon::core::packet_lease> rx = f2.nif_a.poll_rx();
            ASSERT_TRUE(rx.has_value());
            ASSERT_EQ(f2.eth_a.on_rx(f2.nif_a, std::move(rx.value())), charon::core::error::ok);
        }
    }
    ASSERT_EQ(f2.tcp_b.active_count(), 2U);
    while (f2.drv_b.pop_tx(frame))
    {
    }

    ASSERT_EQ(f2.tcp_a.abort(f2.nif_a, c2.value()), charon::core::error::ok);
    ASSERT_TRUE(f2.drv_a.pop_tx(frame));
    ASSERT_EQ(f2.drv_b.inject_rx(frame.span()), charon::core::error::ok);
    charon::core::result<charon::core::packet_lease> rx_rst = f2.nif_b.poll_rx();
    ASSERT_TRUE(rx_rst.has_value());
    ASSERT_EQ(f2.eth_b.on_rx(f2.nif_b, std::move(rx_rst.value())), charon::core::error::ok);

    EXPECT_EQ(f2.tcp_b.active_count(), 1U);
    EXPECT_EQ(server_obs2.connected_count, 0U);
    EXPECT_EQ(server_obs2.closed_count, 0U);
}
