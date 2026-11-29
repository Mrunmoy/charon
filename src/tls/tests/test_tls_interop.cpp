// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file test_tls_interop.cpp
/// @brief Cross-backend TLS interoperability tests (Mbed TLS <-> wolfSSL) over charon::tcp.

#include "charon/tls/mbedtls_session.hpp"
#include "charon/tls/wolfssl_session.hpp"
#include "test_certs.hpp"
#include "tls_test_harness.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace
{

using namespace charon::tls;
using namespace charon::tls::test_certs;
using namespace charon::tls::test_harness;

template <typename ClientSession, typename ServerSession>
void verify_cross_backend_echo()
{
    charon::pal::mock::mock_clock clk{1000U};
    tcp_node client_node{clk, k_mac_client, k_ip_client};
    tcp_node server_node{clk, k_mac_server, k_ip_server};
    ASSERT_TRUE(client_node.init_ok);
    ASSERT_TRUE(server_node.init_ok);

    ClientSession client_tls{tls_role::client};
    ServerSession server_tls{tls_role::server};

    ASSERT_EQ(client_tls.set_credentials({k_ca_cert_pem, {}, {}}), charon::core::error::ok);
    ASSERT_EQ(server_tls.set_credentials({{}, k_server_cert_pem, k_server_key_pem}),
              charon::core::error::ok);

    tls_sink_observer cli_obs{};
    tls_echo_observer srv_obs{server_tls};

    tcp_tls_bridge cli_bridge{client_node, client_tls, {k_server_hostname, true}};
    tcp_tls_bridge srv_bridge{server_node, server_tls, {{}, false}};

    ASSERT_EQ(client_tls.bind({cli_bridge.transport(), cli_obs}), charon::core::error::ok);
    ASSERT_EQ(server_tls.bind({srv_bridge.transport(), srv_obs}), charon::core::error::ok);

    ASSERT_TRUE(server_node.tcp.listen({8443U, srv_bridge}).has_value());
    ASSERT_TRUE(
        client_node.tcp.connect(client_node.nif, {k_ip_server, 8443U, 0U, cli_bridge}).has_value());

    ASSERT_TRUE(pump_nodes(client_node, server_node));

    ASSERT_EQ(client_tls.state(), tls_state::established);
    ASSERT_EQ(server_tls.state(), tls_state::established);

    constexpr std::string_view k_msg = "charon cross-backend TLS interoperability check!";
    const std::span<const uint8_t> msg_bytes{reinterpret_cast<const uint8_t*>(k_msg.data()),
                                             k_msg.size()};
    const charon::core::result<size_t> sent = client_tls.write_plaintext(msg_bytes);
    ASSERT_TRUE(sent.has_value());
    EXPECT_EQ(sent.value(), msg_bytes.size());

    ASSERT_TRUE(pump_nodes(client_node, server_node));

    ASSERT_EQ(cli_obs.received.size(), msg_bytes.size());
    EXPECT_EQ(std::string_view(reinterpret_cast<const char*>(cli_obs.received.data()),
                               cli_obs.received.size()),
              k_msg);

    EXPECT_EQ(client_tls.close_notify(), charon::core::error::ok);
    ASSERT_TRUE(pump_nodes(client_node, server_node));
    EXPECT_TRUE(client_tls.state() == tls_state::closed ||
                client_tls.state() == tls_state::closing);
    EXPECT_EQ(server_tls.state(), tls_state::closed);
}

} // namespace

TEST(tls_interop, mbedtls_client_to_wolfssl_server_over_charon_tcp)
{
    verify_cross_backend_echo<mbedtls_session, wolfssl_session>();
}

TEST(tls_interop, wolfssl_client_to_mbedtls_server_over_charon_tcp)
{
    verify_cross_backend_echo<wolfssl_session, mbedtls_session>();
}
