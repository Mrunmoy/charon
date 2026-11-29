// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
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

    v6_tcp_node(charon::pal::mock::mock_clock& clock_ref, const std::array<uint8_t, 6> mac)
        : clk(clock_ref)
        , drv(mac)
        , nif(0U, {drv, pool, bus})
        , ipv6({eth, nullptr})
        , icmpv6({eth, ipv6, clk, nullptr})
        , tcp6({ipv6, clk, nullptr})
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
                       const charon::core::error /*reason*/) noexcept override
    {
        ++closed_count;
        EXPECT_EQ(node.tcp6.close(node.nif, handle), charon::core::error::ok);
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

    // Graceful FIN close + TIME-WAIT expiry.
    ASSERT_EQ(client.tcp6.close(client.nif, conn.value()), charon::core::error::ok);
    pump_v6(client, server);
    EXPECT_EQ(srv_obs.closed_count, 1U);
    EXPECT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::time_wait);

    clk.advance_ms(60000U);
    EXPECT_EQ(client.tcp6.service(client.nif), charon::core::error::ok);
    EXPECT_EQ(client.tcp6.state_of(conn.value()), charon::tcp::tcp_state::closed);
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
