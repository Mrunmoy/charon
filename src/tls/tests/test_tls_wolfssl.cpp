// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file test_tls_wolfssl.cpp
/// @brief End-to-end wolfSSL integration tests over @ref charon::tcp::tcp_layer.

#include "charon/tls/wolfssl_session.hpp"
#include "test_certs.hpp"
#include "tls_test_harness.hpp"

#include <gtest/gtest.h>

#include <array>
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

    wolfssl_session client_tls{tls_role::client};
    wolfssl_session server_tls{tls_role::server};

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

    ASSERT_TRUE(pump_nodes(client_node, server_node));

    ASSERT_EQ(client_tls.state(), tls_state::established);
    ASSERT_EQ(server_tls.state(), tls_state::established);
    EXPECT_EQ(cli_obs.connected_count, 1U);
    EXPECT_EQ(srv_obs.connected_count, 1U);

    // Send deterministic payload over encrypted TLS channel and verify full echo.
    std::vector<uint8_t> payload(payload_len);
    for (size_t i = 0U; i < payload_len; ++i)
    {
        payload[i] = static_cast<uint8_t>((i * 53U + 7U) & 0xFFU);
    }

    size_t sent_off = 0U;
    for (size_t attempt = 0U; attempt < 32U && (sent_off < payload.size() || srv_obs.has_pending());
         ++attempt)
    {
        if (sent_off < payload.size())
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
        }
        ASSERT_TRUE(pump_nodes(client_node, server_node));
        if (srv_obs.has_pending())
        {
            srv_obs.flush();
            ASSERT_TRUE(pump_nodes(client_node, server_node));
        }
    }
    EXPECT_EQ(sent_off, payload.size());
    EXPECT_FALSE(srv_obs.overflowed);
    ASSERT_TRUE(pump_nodes(client_node, server_node));

    ASSERT_EQ(cli_obs.received.size(), payload.size());
    EXPECT_EQ(cli_obs.received, payload);
    EXPECT_EQ(srv_obs.echoed_bytes, payload.size());

    // Graceful TLS close_notify: client enters closing until server acknowledges.
    EXPECT_EQ(client_tls.close_notify(), charon::core::error::ok);
    EXPECT_EQ(client_tls.state(), tls_state::closing);
    ASSERT_TRUE(pump_nodes(client_node, server_node));
    EXPECT_EQ(server_tls.state(), tls_state::closed);
    EXPECT_EQ(srv_obs.closed_count, 1U);
    EXPECT_EQ(srv_obs.close_reason, charon::core::error::ok);

    // Writing after peer close must return invalid_state (never result{ok}).
    constexpr std::array<uint8_t, 4U> trailing{1U, 2U, 3U, 4U};
    const charon::core::result<size_t> post_close = server_tls.write_plaintext(trailing);
    EXPECT_FALSE(post_close.has_value());
    EXPECT_NE(post_close.err(), charon::core::error::ok);
}

} // namespace

TEST(tls_wolfssl, handshake_verified_echo_and_close_notify_over_tcp)
{
    run_round_trip_echo_test(64U);
    run_round_trip_echo_test(3072U);
}

TEST(tls_wolfssl, rejects_empty_sni_wrong_hostname_and_untrusted_ca)
{
    // 0. Client verify_peer == true with empty server_name must fail immediately.
    {
        charon::pal::mock::mock_clock clk{1000U};
        tcp_node client_node{clk, k_mac_client, k_ip_client};
        wolfssl_session client_tls{tls_role::client};
        ASSERT_EQ(client_tls.set_credentials({k_ca_cert_pem, {}, {}}), charon::core::error::ok);
        tls_sink_observer cli_obs{};
        tcp_tls_bridge cli_bridge{client_node, client_tls, {{}, true}};
        ASSERT_EQ(client_tls.bind({cli_bridge.transport(), cli_obs}), charon::core::error::ok);
        EXPECT_EQ(client_tls.start_handshake({{}, true}), charon::core::error::invalid_argument);
    }

    // 1. Wrong SNI hostname -> domain name check must fail with tls_verify_failed.
    {
        charon::pal::mock::mock_clock clk{1000U};
        tcp_node client_node{clk, k_mac_client, k_ip_client};
        tcp_node server_node{clk, k_mac_server, k_ip_server};

        wolfssl_session client_tls{tls_role::client};
        wolfssl_session server_tls{tls_role::server};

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

        ASSERT_TRUE(pump_nodes(client_node, server_node));
        EXPECT_EQ(client_tls.state(), tls_state::error);
        EXPECT_EQ(cli_obs.connected_count, 0U);
        EXPECT_EQ(cli_obs.closed_count, 1U);
        EXPECT_EQ(cli_obs.close_reason, charon::core::error::tls_verify_failed);
    }

    // 2. Untrusted CA -> peer verification must fail with tls_verify_failed.
    {
        charon::pal::mock::mock_clock clk{1000U};
        tcp_node client_node{clk, k_mac_client, k_ip_client};
        tcp_node server_node{clk, k_mac_server, k_ip_server};

        wolfssl_session client_tls{tls_role::client};
        wolfssl_session server_tls{tls_role::server};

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

        ASSERT_TRUE(pump_nodes(client_node, server_node));
        EXPECT_EQ(client_tls.state(), tls_state::error);
        EXPECT_EQ(cli_obs.connected_count, 0U);
        EXPECT_EQ(cli_obs.closed_count, 1U);
        EXPECT_EQ(cli_obs.close_reason, charon::core::error::tls_verify_failed);
    }
}
