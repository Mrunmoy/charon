// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file test_tls_mbedtls.cpp
/// @brief End-to-end Mbed TLS 3.6 integration tests over @ref charon::tcp::tcp_layer.

#include "charon/tls/mbedtls_session.hpp"
#include "test_certs.hpp"
#include "tls_test_harness.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <span>
#include <vector>

namespace
{

using namespace charon::tls;
using namespace charon::tls::test_certs;
using namespace charon::tls::test_harness;

void run_round_trip_echo_test(const size_t payload_len)
{
    charon::pal::mock::mock_clock clk{1000U};
    tcp_node client_node{clk, k_mac_client, k_ip_client};
    tcp_node server_node{clk, k_mac_server, k_ip_server};
    ASSERT_TRUE(client_node.init_ok);
    ASSERT_TRUE(server_node.init_ok);

    mbedtls_session client_tls{tls_role::client};
    mbedtls_session server_tls{tls_role::server};

    tls_credentials cli_creds{};
    cli_creds.ca_cert_pem = k_ca_cert_pem;
    ASSERT_EQ(client_tls.set_credentials(cli_creds), charon::core::error::ok);

    tls_credentials srv_creds{};
    srv_creds.own_cert_pem = k_server_cert_pem;
    srv_creds.own_key_pem = k_server_key_pem;
    ASSERT_EQ(server_tls.set_credentials(srv_creds), charon::core::error::ok);

    tls_config cli_cfg{};
    cli_cfg.server_name = k_server_hostname;
    cli_cfg.verify_peer = true;

    tls_config srv_cfg{};
    srv_cfg.verify_peer = false;

    tls_sink_observer cli_obs{};
    tls_echo_observer srv_obs{server_tls};

    tcp_tls_bridge cli_bridge{client_node, client_tls, cli_cfg};
    tcp_tls_bridge srv_bridge{server_node, server_tls, srv_cfg};

    ASSERT_EQ(client_tls.bind({cli_bridge.transport(), cli_obs}), charon::core::error::ok);
    ASSERT_EQ(server_tls.bind({srv_bridge.transport(), srv_obs}), charon::core::error::ok);

    ASSERT_TRUE(server_node.tcp.listen({8443U, srv_bridge}).has_value());
    const charon::core::result<charon::tcp::connection_handle> conn =
        client_node.tcp.connect(client_node.nif, {k_ip_server, 8443U, 0U, cli_bridge});
    ASSERT_TRUE(conn.has_value());

    pump_nodes(client_node, server_node);

    ASSERT_EQ(client_tls.state(), tls_state::established);
    ASSERT_EQ(server_tls.state(), tls_state::established);
    EXPECT_EQ(cli_obs.connected_count, 1U);
    EXPECT_EQ(srv_obs.connected_count, 1U);

    // Send deterministic payload over encrypted TLS channel and verify full echo.
    std::vector<uint8_t> payload(payload_len);
    for (size_t i = 0U; i < payload_len; ++i)
    {
        payload[i] = static_cast<uint8_t>((i * 37U + 13U) & 0xFFU);
    }

    size_t sent_off = 0U;
    for (size_t attempt = 0U; attempt < 32U && sent_off < payload.size(); ++attempt)
    {
        const charon::core::result<size_t> n =
            client_tls.write_plaintext(std::span<const uint8_t>{payload}.subspan(sent_off));
        if (n.has_value())
        {
            sent_off += n.value();
        }
        else
        {
            ASSERT_EQ(n.err(), charon::core::error::would_block);
        }
        pump_nodes(client_node, server_node);
    }
    EXPECT_EQ(sent_off, payload.size());
    pump_nodes(client_node, server_node);

    ASSERT_EQ(cli_obs.received.size(), payload.size());
    EXPECT_EQ(cli_obs.received, payload);
    EXPECT_EQ(srv_obs.echoed_bytes, payload.size());

    // Graceful TLS close_notify.
    EXPECT_EQ(client_tls.close_notify(), charon::core::error::ok);
    pump_nodes(client_node, server_node);
    EXPECT_EQ(client_tls.state(), tls_state::closed);
    EXPECT_EQ(server_tls.state(), tls_state::closed);
    EXPECT_EQ(cli_obs.closed_count, 1U);
    EXPECT_EQ(srv_obs.closed_count, 1U);
    EXPECT_EQ(srv_obs.close_reason, charon::core::error::ok);
}

} // namespace

TEST(tls_mbedtls, handshake_verified_echo_and_close_notify_over_tcp)
{
    run_round_trip_echo_test(64U);
    run_round_trip_echo_test(3072U);
}

TEST(tls_mbedtls, rejects_wrong_sni_hostname_and_untrusted_ca)
{
    // 1. Wrong SNI hostname -> peer verification must fail.
    {
        charon::pal::mock::mock_clock clk{1000U};
        tcp_node client_node{clk, k_mac_client, k_ip_client};
        tcp_node server_node{clk, k_mac_server, k_ip_server};

        mbedtls_session client_tls{tls_role::client};
        mbedtls_session server_tls{tls_role::server};

        ASSERT_EQ(client_tls.set_credentials({k_ca_cert_pem, {}, {}}), charon::core::error::ok);
        ASSERT_EQ(server_tls.set_credentials({{}, k_server_cert_pem, k_server_key_pem}),
                  charon::core::error::ok);

        tls_sink_observer cli_obs{};
        tls_echo_observer srv_obs{server_tls};

        tcp_tls_bridge cli_bridge{client_node, client_tls, {"wrong.example.com", true}};
        tcp_tls_bridge srv_bridge{server_node, server_tls, {{}, false}};

        ASSERT_EQ(client_tls.bind({cli_bridge.transport(), cli_obs}), charon::core::error::ok);
        ASSERT_EQ(server_tls.bind({srv_bridge.transport(), srv_obs}), charon::core::error::ok);

        ASSERT_TRUE(server_node.tcp.listen({8444U, srv_bridge}).has_value());
        ASSERT_TRUE(client_node.tcp.connect(client_node.nif, {k_ip_server, 8444U, 0U, cli_bridge})
                        .has_value());

        pump_nodes(client_node, server_node);
        EXPECT_EQ(client_tls.state(), tls_state::error);
        EXPECT_EQ(cli_obs.connected_count, 0U);
        EXPECT_EQ(cli_obs.closed_count, 1U);
        EXPECT_NE(cli_obs.close_reason, charon::core::error::ok);
    }

    // 2. Untrusted CA -> peer verification must fail.
    {
        charon::pal::mock::mock_clock clk{1000U};
        tcp_node client_node{clk, k_mac_client, k_ip_client};
        tcp_node server_node{clk, k_mac_server, k_ip_server};

        mbedtls_session client_tls{tls_role::client};
        mbedtls_session server_tls{tls_role::server};

        ASSERT_EQ(client_tls.set_credentials({k_untrusted_ca_cert_pem, {}, {}}),
                  charon::core::error::ok);
        ASSERT_EQ(server_tls.set_credentials({{}, k_server_cert_pem, k_server_key_pem}),
                  charon::core::error::ok);

        tls_sink_observer cli_obs{};
        tls_echo_observer srv_obs{server_tls};

        tcp_tls_bridge cli_bridge{client_node, client_tls, {k_server_hostname, true}};
        tcp_tls_bridge srv_bridge{server_node, server_tls, {{}, false}};

        ASSERT_EQ(client_tls.bind({cli_bridge.transport(), cli_obs}), charon::core::error::ok);
        ASSERT_EQ(server_tls.bind({srv_bridge.transport(), srv_obs}), charon::core::error::ok);

        ASSERT_TRUE(server_node.tcp.listen({8445U, srv_bridge}).has_value());
        ASSERT_TRUE(client_node.tcp.connect(client_node.nif, {k_ip_server, 8445U, 0U, cli_bridge})
                        .has_value());

        pump_nodes(client_node, server_node);
        EXPECT_EQ(client_tls.state(), tls_state::error);
        EXPECT_EQ(cli_obs.connected_count, 0U);
        EXPECT_EQ(cli_obs.closed_count, 1U);
        EXPECT_NE(cli_obs.close_reason, charon::core::error::ok);
    }
}
