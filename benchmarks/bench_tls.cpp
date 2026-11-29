// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file bench_tls.cpp
/// @brief Head-to-head Google Benchmark suite comparing Mbed TLS 3.6 LTS vs wolfSSL
///        layered over @ref charon::tcp::tcp_layer.

#include "test_certs.hpp"
#include "tls_test_harness.hpp"

#if defined(CHARON_HAS_MBEDTLS)
#include "charon/tls/mbedtls_session.hpp"
#endif

#if defined(CHARON_HAS_WOLFSSL)
#include "charon/tls/wolfssl_session.hpp"
#endif

#include <array>
#include <benchmark/benchmark.h>
#include <cstddef>
#include <cstdint>
#include <span>

namespace
{

using namespace charon::tls;
using namespace charon::tls::test_certs;
using namespace charon::tls::test_harness;

constexpr size_t k_max_echo_steps = 128U;

class bench_count_observer final : public tls_observer
{
public:
    size_t rx_bytes{0U};

    void on_tls_connected() noexcept override {}

    void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
    {
        rx_bytes += plaintext.size();
    }

    void on_tls_closed(const charon::core::error /*reason*/) noexcept override {}
};

template <typename SessionType>
void bm_tls_handshake(benchmark::State& state)
{
    charon::pal::mock::mock_clock clk{1000U};
    SessionType client_tls{tls_role::client};
    SessionType server_tls{tls_role::server};

    if (client_tls.set_credentials({k_ca_cert_pem, {}, {}}) != charon::core::error::ok ||
        server_tls.set_credentials({{}, k_server_cert_pem, k_server_key_pem}) !=
            charon::core::error::ok)
    {
        state.SkipWithError("TLS credential setup failed");
        return;
    }

    uint16_t port = 10000U;
    for (auto _ : state)
    {
        state.PauseTiming();
        tcp_node client_node{clk, k_mac_client, k_ip_client};
        tcp_node server_node{clk, k_mac_server, k_ip_server};
        if (!client_node.init_ok || !server_node.init_ok)
        {
            state.SkipWithError("TCP node initialization failed");
            return;
        }
        client_tls.reset();
        server_tls.reset();

        bench_count_observer cli_obs{};
        tls_echo_observer srv_obs{server_tls};
        tcp_tls_bridge cli_bridge{client_node, client_tls, {k_server_hostname, true}};
        tcp_tls_bridge srv_bridge{server_node, server_tls, {{}, false}};

        if (client_tls.bind({cli_bridge.transport(), cli_obs}) != charon::core::error::ok ||
            server_tls.bind({srv_bridge.transport(), srv_obs}) != charon::core::error::ok ||
            !server_node.tcp.listen({port, srv_bridge}).has_value())
        {
            state.SkipWithError("TLS bind/listen failed");
            return;
        }
        state.ResumeTiming();

        const charon::core::result<charon::tcp::connection_handle> conn =
            client_node.tcp.connect(client_node.nif, {k_ip_server, port, 0U, cli_bridge});
        if (!conn.has_value())
        {
            state.SkipWithError("TCP connect failed");
            return;
        }
        if (!pump_nodes(client_node, server_node))
        {
            state.SkipWithError("L2/L3/L4 frame delivery error during handshake");
            return;
        }
        if (cli_bridge.last_feed_error() != charon::core::error::ok ||
            srv_bridge.last_feed_error() != charon::core::error::ok)
        {
            state.SkipWithError("TLS feed error during handshake");
            return;
        }
        if (client_tls.state() != tls_state::established ||
            server_tls.state() != tls_state::established)
        {
            state.SkipWithError("TLS handshake did not establish");
            return;
        }

        port = static_cast<uint16_t>(port + 1U);
        if (port < 10000U)
        {
            port = 10000U;
        }
    }
    state.SetItemsProcessed(state.iterations());
}

template <typename SessionType, size_t PayloadBytes>
void bm_tls_echo(benchmark::State& state)
{
    charon::pal::mock::mock_clock clk{1000U};
    tcp_node client_node{clk, k_mac_client, k_ip_client};
    tcp_node server_node{clk, k_mac_server, k_ip_server};
    if (!client_node.init_ok || !server_node.init_ok)
    {
        state.SkipWithError("TCP node initialization failed");
        return;
    }

    SessionType client_tls{tls_role::client};
    SessionType server_tls{tls_role::server};

    if (client_tls.set_credentials({k_ca_cert_pem, {}, {}}) != charon::core::error::ok ||
        server_tls.set_credentials({{}, k_server_cert_pem, k_server_key_pem}) !=
            charon::core::error::ok)
    {
        state.SkipWithError("TLS credential setup failed");
        return;
    }

    bench_count_observer cli_obs{};
    tls_echo_observer srv_obs{server_tls};
    tcp_tls_bridge cli_bridge{client_node, client_tls, {k_server_hostname, true}};
    tcp_tls_bridge srv_bridge{server_node, server_tls, {{}, false}};

    if (client_tls.bind({cli_bridge.transport(), cli_obs}) != charon::core::error::ok ||
        server_tls.bind({srv_bridge.transport(), srv_obs}) != charon::core::error::ok ||
        !server_node.tcp.listen({8443U, srv_bridge}).has_value() ||
        !client_node.tcp.connect(client_node.nif, {k_ip_server, 8443U, 0U, cli_bridge}).has_value())
    {
        state.SkipWithError("TLS setup failed");
        return;
    }

    if (!pump_nodes(client_node, server_node) ||
        cli_bridge.last_feed_error() != charon::core::error::ok ||
        srv_bridge.last_feed_error() != charon::core::error::ok ||
        client_tls.state() != tls_state::established)
    {
        state.SkipWithError("TLS handshake failed");
        return;
    }

    std::array<uint8_t, PayloadBytes> payload{};
    for (size_t i = 0U; i < PayloadBytes; ++i)
    {
        payload[i] = static_cast<uint8_t>(i & 0xFFU);
    }

    for (auto _ : state)
    {
        const size_t target_rx = cli_obs.rx_bytes + PayloadBytes;
        size_t sent_off = 0U;
        size_t steps = 0U;
        while ((sent_off < PayloadBytes || srv_obs.has_pending() || cli_obs.rx_bytes < target_rx) &&
               steps < k_max_echo_steps)
        {
            ++steps;
            if (sent_off < PayloadBytes)
            {
                const charon::core::result<size_t> n =
                    client_tls.write_plaintext(std::span<const uint8_t>{payload}.subspan(sent_off));
                if (n.has_value())
                {
                    sent_off += n.value();
                }
                else if (n.err() != charon::core::error::would_block)
                {
                    state.SkipWithError("TLS write_plaintext failed");
                    return;
                }
            }
            if (!pump_nodes(client_node, server_node))
            {
                state.SkipWithError("Frame delivery error during echo");
                return;
            }
            if (srv_obs.overflowed)
            {
                state.SkipWithError("Echo observer pending buffer overflowed");
                return;
            }
            if (srv_obs.has_pending())
            {
                srv_obs.flush();
                if (!pump_nodes(client_node, server_node))
                {
                    state.SkipWithError("Frame delivery error during echo flush");
                    return;
                }
            }
            if (cli_bridge.last_feed_error() != charon::core::error::ok ||
                srv_bridge.last_feed_error() != charon::core::error::ok)
            {
                state.SkipWithError("TLS feed error during echo");
                return;
            }
        }
        if (cli_obs.rx_bytes < target_rx)
        {
            state.SkipWithError("TLS echo round-trip stalled (step cap reached)");
            return;
        }
    }

    state.SetItemsProcessed(state.iterations());
    state.SetBytesProcessed(state.iterations() * static_cast<int64_t>(PayloadBytes) * 2);
}

#if defined(CHARON_HAS_MBEDTLS)
BENCHMARK_TEMPLATE(bm_tls_handshake, mbedtls_session)->Name("BM_TLS_Handshake_MbedTLS");
BENCHMARK_TEMPLATE(bm_tls_echo, mbedtls_session, 64U)->Name("BM_TLS_Echo_64B_MbedTLS");
BENCHMARK_TEMPLATE(bm_tls_echo, mbedtls_session, 1024U)->Name("BM_TLS_Echo_1024B_MbedTLS");
BENCHMARK_TEMPLATE(bm_tls_echo, mbedtls_session, 4096U)->Name("BM_TLS_Echo_4096B_MbedTLS");
#endif

#if defined(CHARON_HAS_WOLFSSL)
BENCHMARK_TEMPLATE(bm_tls_handshake, wolfssl_session)->Name("BM_TLS_Handshake_WolfSSL");
BENCHMARK_TEMPLATE(bm_tls_echo, wolfssl_session, 64U)->Name("BM_TLS_Echo_64B_WolfSSL");
BENCHMARK_TEMPLATE(bm_tls_echo, wolfssl_session, 1024U)->Name("BM_TLS_Echo_1024B_WolfSSL");
BENCHMARK_TEMPLATE(bm_tls_echo, wolfssl_session, 4096U)->Name("BM_TLS_Echo_4096B_WolfSSL");
#endif

} // namespace

BENCHMARK_MAIN();
