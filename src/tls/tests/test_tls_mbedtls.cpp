// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file test_tls_mbedtls.cpp
/// @brief End-to-end Mbed TLS 3.6 integration tests over @ref charon::tcp::tcp_layer.

#include "charon/tls/mbedtls_session.hpp"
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

    ASSERT_TRUE(pump_nodes(client_node, server_node));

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

    // Graceful TLS close_notify.
    EXPECT_EQ(client_tls.close_notify(), charon::core::error::ok);
    ASSERT_TRUE(pump_nodes(client_node, server_node));
    EXPECT_EQ(client_tls.state(), tls_state::closed);
    EXPECT_EQ(server_tls.state(), tls_state::closed);
    EXPECT_EQ(cli_obs.closed_count, 1U);
    EXPECT_EQ(srv_obs.closed_count, 1U);
    EXPECT_EQ(srv_obs.close_reason, charon::core::error::ok);

    // Writing after peer close must return invalid_state (never result{ok}).
    constexpr std::array<uint8_t, 4U> trailing{1U, 2U, 3U, 4U};
    const charon::core::result<size_t> post_close = server_tls.write_plaintext(trailing);
    EXPECT_FALSE(post_close.has_value());
    EXPECT_NE(post_close.err(), charon::core::error::ok);
}

} // namespace

TEST(tls_mbedtls, handshake_verified_echo_and_close_notify_over_tcp)
{
    run_round_trip_echo_test(64U);
    run_round_trip_echo_test(3072U);
}

TEST(tls_mbedtls, rejects_empty_sni_wrong_hostname_and_untrusted_ca)
{
    // 0. Client verify_peer == true with empty server_name must fail immediately.
    {
        charon::pal::mock::mock_clock clk{1000U};
        tcp_node client_node{clk, k_mac_client, k_ip_client};
        mbedtls_session client_tls{tls_role::client};
        ASSERT_EQ(client_tls.set_credentials({k_ca_cert_pem, {}, {}}), charon::core::error::ok);
        tls_sink_observer cli_obs{};
        tcp_tls_bridge cli_bridge{client_node, client_tls, {{}, true}};
        ASSERT_EQ(client_tls.bind({cli_bridge.transport(), cli_obs}), charon::core::error::ok);
        EXPECT_EQ(client_tls.start_handshake({{}, true}), charon::core::error::invalid_argument);
    }

    // 1. Wrong SNI hostname -> peer verification must fail with tls_verify_failed.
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

        ASSERT_TRUE(pump_nodes(client_node, server_node));
        EXPECT_EQ(client_tls.state(), tls_state::error);
        EXPECT_EQ(cli_obs.connected_count, 0U);
        EXPECT_EQ(cli_obs.closed_count, 1U);
        EXPECT_EQ(cli_obs.close_reason, charon::core::error::tls_verify_failed);
    }
}

TEST(tls_mbedtls, pinned_version_is_at_least_3_6_8)
{
    static_assert(MBEDTLS_VERSION_NUMBER >= 0x03060800U,
                  "Charon requires Mbed TLS 3.6.8 LTS or newer");
    EXPECT_GE(MBEDTLS_VERSION_NUMBER, 0x03060800U);
}

TEST(tls_mbedtls, malformed_tls_input_fails_cleanly_and_recovers_after_reset)
{
    struct sink_transport final : ciphertext_transport
    {
        [[nodiscard]] charon::core::result<size_t>
        send_ciphertext(const std::span<const uint8_t> ciphertext) noexcept override
        {
            return ciphertext.size();
        }
    };

    // 1. Feed invalid TLS record bytes into an active handshaking session -> must fail cleanly.
    mbedtls_session server_tls{tls_role::server};
    ASSERT_EQ(server_tls.set_credentials({{}, k_server_cert_pem, k_server_key_pem}),
              charon::core::error::ok);
    sink_transport dummy_tx{};
    tls_sink_observer srv_obs{};
    ASSERT_EQ(server_tls.bind({dummy_tx, srv_obs}), charon::core::error::ok);
    ASSERT_EQ(server_tls.start_handshake({{}, false}), charon::core::error::ok);
    ASSERT_EQ(server_tls.state(), tls_state::handshaking);

    // Invalid TLS content type (0xFF) + bogus version + payload.
    constexpr std::array<uint8_t, 16U> malformed_record{0xFFU, 0x03U, 0x03U, 0x00U, 0x0BU, 0xDEU,
                                                        0xADU, 0xBEU, 0xEFU, 0x00U, 0x01U, 0x02U,
                                                        0x03U, 0x04U, 0x05U, 0x06U};
    const charon::core::error err = server_tls.feed_ciphertext(malformed_record);
    EXPECT_NE(err, charon::core::error::ok);
    EXPECT_EQ(server_tls.state(), tls_state::error);
    EXPECT_NE(server_tls.last_backend_error(), 0);
    EXPECT_EQ(srv_obs.closed_count, 1U);
    EXPECT_NE(srv_obs.close_reason, charon::core::error::ok);

    // Feeding further ciphertext while in error state must return invalid_state.
    EXPECT_EQ(server_tls.feed_ciphertext(malformed_record), charon::core::error::invalid_state);

    // 2. Reset the errored server session and reuse it for a full verified handshake + echo.
    server_tls.reset();
    EXPECT_EQ(server_tls.state(), tls_state::closed);
    EXPECT_EQ(server_tls.last_backend_error(), 0);

    charon::pal::mock::mock_clock clk{2000U};
    tcp_node client_node{clk, k_mac_client, k_ip_client};
    tcp_node server_node{clk, k_mac_server, k_ip_server};
    ASSERT_TRUE(client_node.init_ok);
    ASSERT_TRUE(server_node.init_ok);

    mbedtls_session client_tls{tls_role::client};
    ASSERT_EQ(client_tls.set_credentials({k_ca_cert_pem, {}, {}}), charon::core::error::ok);

    tls_sink_observer cli_obs{};
    tls_echo_observer echo_obs{server_tls};
    tcp_tls_bridge cli_bridge{client_node, client_tls, {k_server_hostname, true}};
    tcp_tls_bridge srv_bridge{server_node, server_tls, {{}, false}};
    ASSERT_EQ(client_tls.bind({cli_bridge.transport(), cli_obs}), charon::core::error::ok);
    ASSERT_EQ(server_tls.bind({srv_bridge.transport(), echo_obs}), charon::core::error::ok);

    ASSERT_TRUE(server_node.tcp.listen({8446U, srv_bridge}).has_value());
    ASSERT_TRUE(
        client_node.tcp.connect(client_node.nif, {k_ip_server, 8446U, 0U, cli_bridge}).has_value());

    ASSERT_TRUE(pump_nodes(client_node, server_node));
    ASSERT_EQ(client_tls.state(), tls_state::established);
    ASSERT_EQ(server_tls.state(), tls_state::established);

    constexpr std::array<uint8_t, 5U> msg{'h', 'e', 'l', 'l', 'o'};
    ASSERT_TRUE(client_tls.write_plaintext(msg).has_value());
    ASSERT_TRUE(pump_nodes(client_node, server_node));
    if (echo_obs.has_pending())
    {
        echo_obs.flush();
        ASSERT_TRUE(pump_nodes(client_node, server_node));
    }
    EXPECT_EQ(cli_obs.received.size(), msg.size());
    EXPECT_EQ(client_tls.close_notify(), charon::core::error::ok);
    ASSERT_TRUE(pump_nodes(client_node, server_node));
    EXPECT_EQ(client_tls.state(), tls_state::closed);
    EXPECT_EQ(server_tls.state(), tls_state::closed);
}

TEST(tls_mbedtls, set_credentials_rolls_back_on_malformed_key_and_recovers)
{
    mbedtls_session session{tls_role::server};

    // Valid CA + valid server cert + malformed private key must fail and roll back cleanly.
    const charon::core::error bad_key_err = session.set_credentials(
        {k_ca_cert_pem, k_server_cert_pem, "-----BEGIN PRIVATE KEY-----\nINVALID"});
    EXPECT_EQ(bad_key_err, charon::core::error::malformed_packet);

    // Mismatched pair (cert without key) must fail with invalid_argument.
    EXPECT_EQ(session.set_credentials({k_ca_cert_pem, k_server_cert_pem, {}}),
              charon::core::error::invalid_argument);

    // Subsequent valid credentials must succeed cleanly.
    EXPECT_EQ(session.set_credentials({k_ca_cert_pem, k_server_cert_pem, k_server_key_pem}),
              charon::core::error::ok);
}

TEST(tls_mbedtls, plaintext_buffer_is_valid_during_callback_and_zeroized_immediately_after)
{
    struct lifetime_observer final : tls_observer
    {
        const uint8_t* last_ptr{nullptr};
        size_t last_len{0U};
        std::vector<uint8_t> copied{};

        void on_tls_connected() noexcept override {}

        void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
        {
            last_ptr = plaintext.data();
            last_len = plaintext.size();
            copied.insert(copied.end(), plaintext.begin(), plaintext.end());
        }

        void on_tls_closed(const charon::core::error /*reason*/) noexcept override {}
    };

    charon::pal::mock::mock_clock clk{3000U};
    tcp_node client_node{clk, k_mac_client, k_ip_client};
    tcp_node server_node{clk, k_mac_server, k_ip_server};
    ASSERT_TRUE(client_node.init_ok);
    ASSERT_TRUE(server_node.init_ok);

    mbedtls_session client_tls{tls_role::client};
    mbedtls_session server_tls{tls_role::server};
    ASSERT_EQ(client_tls.set_credentials({k_ca_cert_pem, {}, {}}), charon::core::error::ok);
    ASSERT_EQ(server_tls.set_credentials({{}, k_server_cert_pem, k_server_key_pem}),
              charon::core::error::ok);

    tls_sink_observer cli_obs{};
    lifetime_observer srv_obs{};
    tcp_tls_bridge cli_bridge{client_node, client_tls, {k_server_hostname, true}};
    tcp_tls_bridge srv_bridge{server_node, server_tls, {{}, false}};
    ASSERT_EQ(client_tls.bind({cli_bridge.transport(), cli_obs}), charon::core::error::ok);
    ASSERT_EQ(server_tls.bind({srv_bridge.transport(), srv_obs}), charon::core::error::ok);

    ASSERT_TRUE(server_node.tcp.listen({8447U, srv_bridge}).has_value());
    ASSERT_TRUE(
        client_node.tcp.connect(client_node.nif, {k_ip_server, 8447U, 0U, cli_bridge}).has_value());
    ASSERT_TRUE(pump_nodes(client_node, server_node));
    ASSERT_EQ(client_tls.state(), tls_state::established);
    ASSERT_EQ(server_tls.state(), tls_state::established);

    constexpr std::string_view k_secret = "TOP-SECRET-TOKEN-0123456789ABCDEF";
    const std::span<const uint8_t> secret_bytes{reinterpret_cast<const uint8_t*>(k_secret.data()),
                                                k_secret.size()};
    ASSERT_TRUE(client_tls.write_plaintext(secret_bytes).has_value());
    ASSERT_TRUE(pump_nodes(client_node, server_node));

    // Plaintext was delivered intact during on_tls_data().
    ASSERT_EQ(srv_obs.copied.size(), secret_bytes.size());
    EXPECT_TRUE(std::equal(secret_bytes.begin(), secret_bytes.end(), srv_obs.copied.begin()));

    // Backing buffer inside server_tls (still alive and established) must be zeroized immediately.
    ASSERT_NE(srv_obs.last_ptr, nullptr);
    ASSERT_EQ(srv_obs.last_len, secret_bytes.size());
    for (size_t i = 0U; i < srv_obs.last_len; ++i)
    {
        EXPECT_EQ(srv_obs.last_ptr[i], 0U) << "Plaintext byte not zeroized at offset " << i;
    }
}

TEST(tls_mbedtls, callback_reentrancy_and_error_paths_follow_contract)
{
    // 1. Reentrant feed_ciphertext/service/start_handshake inside on_tls_data must be rejected,
    //    while write_plaintext and close_notify remain safe.
    {
        struct reentrant_observer final : tls_observer
        {
            explicit reentrant_observer(mbedtls_session& s) noexcept
                : session(s)
            {
            }

            mbedtls_session& session;
            charon::core::error feed_rc{charon::core::error::ok};
            charon::core::error service_rc{charon::core::error::ok};
            charon::core::error handshake_rc{charon::core::error::ok};
            charon::core::error close_rc{charon::core::error::invalid_state};
            bool write_ok{false};
            size_t closed_count{0U};

            void on_tls_connected() noexcept override
            {
                service_rc = session.service();
            }

            void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
            {
                constexpr std::array<uint8_t, 4U> dummy{1U, 2U, 3U, 4U};
                feed_rc = session.feed_ciphertext(dummy);
                service_rc = session.service();
                handshake_rc = session.start_handshake({{}, false});
                const charon::core::result<size_t> wr = session.write_plaintext(plaintext);
                write_ok = wr.has_value() && wr.value() == plaintext.size();
                close_rc = session.close_notify();
            }

            void on_tls_closed(const charon::core::error /*reason*/) noexcept override
            {
                ++closed_count;
            }
        };

        charon::pal::mock::mock_clock clk{4000U};
        tcp_node client_node{clk, k_mac_client, k_ip_client};
        tcp_node server_node{clk, k_mac_server, k_ip_server};
        ASSERT_TRUE(client_node.init_ok);
        ASSERT_TRUE(server_node.init_ok);

        mbedtls_session client_tls{tls_role::client};
        mbedtls_session server_tls{tls_role::server};
        ASSERT_EQ(client_tls.set_credentials({k_ca_cert_pem, {}, {}}), charon::core::error::ok);
        ASSERT_EQ(server_tls.set_credentials({{}, k_server_cert_pem, k_server_key_pem}),
                  charon::core::error::ok);

        tls_sink_observer cli_obs{};
        reentrant_observer srv_obs{server_tls};
        tcp_tls_bridge cli_bridge{client_node, client_tls, {k_server_hostname, true}};
        tcp_tls_bridge srv_bridge{server_node, server_tls, {{}, false}};
        ASSERT_EQ(client_tls.bind({cli_bridge.transport(), cli_obs}), charon::core::error::ok);
        ASSERT_EQ(server_tls.bind({srv_bridge.transport(), srv_obs}), charon::core::error::ok);

        ASSERT_TRUE(server_node.tcp.listen({8448U, srv_bridge}).has_value());
        ASSERT_TRUE(client_node.tcp.connect(client_node.nif, {k_ip_server, 8448U, 0U, cli_bridge})
                        .has_value());
        ASSERT_TRUE(pump_nodes(client_node, server_node));

        constexpr std::array<uint8_t, 6U> msg{'r', 'e', 'e', 'n', 't', 'r'};
        ASSERT_TRUE(client_tls.write_plaintext(msg).has_value());
        ASSERT_TRUE(pump_nodes(client_node, server_node));

        EXPECT_EQ(srv_obs.feed_rc, charon::core::error::invalid_state);
        EXPECT_EQ(srv_obs.service_rc, charon::core::error::invalid_state);
        EXPECT_EQ(srv_obs.handshake_rc, charon::core::error::invalid_state);
        EXPECT_TRUE(srv_obs.write_ok);
        EXPECT_EQ(srv_obs.close_rc, charon::core::error::ok);
        EXPECT_EQ(server_tls.state(), tls_state::closed);
        EXPECT_EQ(srv_obs.closed_count, 1U);
        EXPECT_EQ(cli_obs.received.size(), msg.size());
    }

    // 2. Reentrant reset() inside on_tls_data() and inside on_tls_closed() error path must be safe.
    {
        struct reset_on_error_observer final : tls_observer
        {
            explicit reset_on_error_observer(mbedtls_session& s) noexcept
                : session(s)
            {
            }

            mbedtls_session& session;
            charon::core::error reentrant_handshake_rc{charon::core::error::ok};
            size_t closed_count{0U};

            void on_tls_connected() noexcept override {}
            void on_tls_data(const std::span<const uint8_t> /*plaintext*/) noexcept override {}

            void on_tls_closed(const charon::core::error /*reason*/) noexcept override
            {
                ++closed_count;
                session.reset();
                // Even after reset(), reentrant start_handshake inside callback is rejected.
                reentrant_handshake_rc = session.start_handshake({{}, false});
            }
        };

        struct sink_transport final : ciphertext_transport
        {
            [[nodiscard]] charon::core::result<size_t>
            send_ciphertext(const std::span<const uint8_t> ciphertext) noexcept override
            {
                return ciphertext.size();
            }
        };

        mbedtls_session server_tls{tls_role::server};
        ASSERT_EQ(server_tls.set_credentials({{}, k_server_cert_pem, k_server_key_pem}),
                  charon::core::error::ok);
        sink_transport tx{};
        reset_on_error_observer obs{server_tls};
        ASSERT_EQ(server_tls.bind({tx, obs}), charon::core::error::ok);
        ASSERT_EQ(server_tls.start_handshake({{}, false}), charon::core::error::ok);

        constexpr std::array<uint8_t, 8U> bogus{0xFFU, 0x03U, 0x03U, 0x00U, 0x03U, 1U, 2U, 3U};
        EXPECT_NE(server_tls.feed_ciphertext(bogus), charon::core::error::ok);
        EXPECT_EQ(obs.closed_count, 1U);
        EXPECT_EQ(obs.reentrant_handshake_rc, charon::core::error::invalid_state);
        EXPECT_EQ(server_tls.state(), tls_state::closed);
    }
}

TEST(tls_mbedtls, repeated_credential_rollback_failed_handshake_reset_and_reconnection)
{
    mbedtls_session client_tls{tls_role::client};
    mbedtls_session server_tls{tls_role::server};

    constexpr std::array<uint8_t, 8U> bogus_record{0xFFU, 0x03U, 0x03U, 0x00U, 0x03U, 9U, 8U, 7U};
    const std::string oversized_sni(mbedtls_session::k_max_sni_len + 1U, 'a');

    for (uint16_t cycle = 0U; cycle < 8U; ++cycle)
    {
        // A. Load valid credentials, then deliberately fail set_credentials() -> must roll back.
        ASSERT_EQ(client_tls.set_credentials({k_ca_cert_pem, {}, {}}), charon::core::error::ok);
        EXPECT_EQ(client_tls.set_credentials({"NOT-A-VALID-CA", {}, {}}),
                  charon::core::error::malformed_packet);
        ASSERT_EQ(server_tls.set_credentials({k_ca_cert_pem, k_server_cert_pem, k_server_key_pem}),
                  charon::core::error::ok);
        EXPECT_EQ(server_tls.set_credentials({k_ca_cert_pem, k_server_cert_pem, "INVALID-KEY"}),
                  charon::core::error::malformed_packet);

        // B. Failed start_handshake() validation paths must clean up and keep session closed.
        charon::pal::mock::mock_clock clk{5000U + static_cast<uint32_t>(cycle) * 1000U};
        tcp_node client_node{clk, k_mac_client, k_ip_client};
        tcp_node server_node{clk, k_mac_server, k_ip_server};
        ASSERT_TRUE(client_node.init_ok);
        ASSERT_TRUE(server_node.init_ok);

        tls_sink_observer cli_obs{};
        tls_echo_observer srv_obs{server_tls};
        tcp_tls_bridge cli_bridge{client_node, client_tls, {k_server_hostname, true}};
        tcp_tls_bridge srv_bridge{server_node, server_tls, {{}, false}};
        ASSERT_EQ(client_tls.bind({cli_bridge.transport(), cli_obs}), charon::core::error::ok);
        ASSERT_EQ(server_tls.bind({srv_bridge.transport(), srv_obs}), charon::core::error::ok);

        EXPECT_EQ(client_tls.start_handshake({{}, true}), charon::core::error::invalid_argument);
        EXPECT_EQ(client_tls.start_handshake({oversized_sni, true}),
                  charon::core::error::invalid_argument);
        EXPECT_EQ(client_tls.state(), tls_state::closed);

        // C. Verify rolled-back client (no CA) rejects server cert when verify_peer=true.
        ASSERT_EQ(server_tls.set_credentials({{}, k_server_cert_pem, k_server_key_pem}),
                  charon::core::error::ok);
        const uint16_t fail_port = static_cast<uint16_t>(8500U + cycle * 2U);
        ASSERT_TRUE(server_node.tcp.listen({fail_port, srv_bridge}).has_value());
        ASSERT_TRUE(
            client_node.tcp.connect(client_node.nif, {k_ip_server, fail_port, 0U, cli_bridge})
                .has_value());
        ASSERT_TRUE(pump_nodes(client_node, server_node));
        EXPECT_EQ(client_tls.state(), tls_state::error);
        EXPECT_EQ(cli_obs.close_reason, charon::core::error::tls_error);
        EXPECT_EQ(client_tls.last_backend_error(), MBEDTLS_ERR_SSL_CA_CHAIN_REQUIRED);

        // D. Reset both, inject malformed record into server, then reset again.
        client_tls.reset();
        server_tls.reset();
        ASSERT_EQ(server_tls.start_handshake({{}, false}), charon::core::error::ok);
        EXPECT_NE(server_tls.feed_ciphertext(bogus_record), charon::core::error::ok);
        EXPECT_EQ(server_tls.state(), tls_state::error);
        server_tls.reset();

        // E. Reload valid credentials and complete full verified handshake + echo + close_notify.
        ASSERT_EQ(client_tls.set_credentials({k_ca_cert_pem, {}, {}}), charon::core::error::ok);
        charon::pal::mock::mock_clock ok_clk{9000U + static_cast<uint32_t>(cycle) * 1000U};
        tcp_node ok_cli_node{ok_clk, k_mac_client, k_ip_client};
        tcp_node ok_srv_node{ok_clk, k_mac_server, k_ip_server};
        tls_sink_observer ok_cli_obs{};
        tls_echo_observer ok_srv_obs{server_tls};
        tcp_tls_bridge ok_cli_bridge{ok_cli_node, client_tls, {k_server_hostname, true}};
        tcp_tls_bridge ok_srv_bridge{ok_srv_node, server_tls, {{}, false}};
        ASSERT_EQ(client_tls.bind({ok_cli_bridge.transport(), ok_cli_obs}),
                  charon::core::error::ok);
        ASSERT_EQ(server_tls.bind({ok_srv_bridge.transport(), ok_srv_obs}),
                  charon::core::error::ok);

        const uint16_t ok_port = static_cast<uint16_t>(8501U + cycle * 2U);
        ASSERT_TRUE(ok_srv_node.tcp.listen({ok_port, ok_srv_bridge}).has_value());
        ASSERT_TRUE(
            ok_cli_node.tcp.connect(ok_cli_node.nif, {k_ip_server, ok_port, 0U, ok_cli_bridge})
                .has_value());
        ASSERT_TRUE(pump_nodes(ok_cli_node, ok_srv_node));
        ASSERT_EQ(client_tls.state(), tls_state::established);
        ASSERT_EQ(server_tls.state(), tls_state::established);

        const std::array<uint8_t, 4U> ping{static_cast<uint8_t>(cycle), 0xA5U, 0x5AU,
                                           static_cast<uint8_t>(~cycle)};
        ASSERT_TRUE(client_tls.write_plaintext(ping).has_value());
        ASSERT_TRUE(pump_nodes(ok_cli_node, ok_srv_node));
        if (ok_srv_obs.has_pending())
        {
            ok_srv_obs.flush();
            ASSERT_TRUE(pump_nodes(ok_cli_node, ok_srv_node));
        }
        EXPECT_EQ(ok_cli_obs.received.size(), ping.size());
        EXPECT_EQ(client_tls.close_notify(), charon::core::error::ok);
        ASSERT_TRUE(pump_nodes(ok_cli_node, ok_srv_node));
        EXPECT_EQ(client_tls.state(), tls_state::closed);
        EXPECT_EQ(server_tls.state(), tls_state::closed);
        client_tls.reset();
        server_tls.reset();
    }
}
