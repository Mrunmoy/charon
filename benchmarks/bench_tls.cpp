// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file bench_tls.cpp
/// @brief Head-to-head Google Benchmark suite comparing Mbed TLS 3.6 LTS vs wolfSSL
///        layered over @ref charon::tcp::tcp_layer.

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/tls/tcp_tls_transport.hpp"
#include "charon/tls/tls_credentials.hpp"
#include "charon/tls/tls_session.hpp"

#if defined(CHARON_HAS_MBEDTLS)
#include "charon/tls/mbedtls_session.hpp"
#endif

#if defined(CHARON_HAS_WOLFSSL)
#include "charon/tls/wolfssl_session.hpp"
#endif

#include <algorithm>
#include <array>
#include <benchmark/benchmark.h>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace
{

constexpr std::array<uint8_t, 6U> k_mac_client{0x02U, 0x00U, 0x00U, 0x20U, 0x00U, 0x01U};
constexpr std::array<uint8_t, 6U> k_mac_server{0x02U, 0x00U, 0x00U, 0x20U, 0x00U, 0x02U};
constexpr charon::netif::ipv4_address k_ip_client =
    charon::netif::ipv4_address::from_octets(10U, 0U, 1U, 1U);
constexpr charon::netif::ipv4_address k_ip_server =
    charon::netif::ipv4_address::from_octets(10U, 0U, 1U, 2U);
constexpr std::string_view k_server_hostname = "test.charon.local";

constexpr std::string_view k_ca_cert_pem =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBhDCCASugAwIBAgICEAAwCgYIKoZIzj0EAwIwGTEXMBUGA1UEAwwOQ2hhcm9u\n"
    "IFRlc3QgQ0EwHhcNMjQwMTAxMDAwMDAwWhcNNDkxMjMxMjM1OTU5WjAZMRcwFQYD\n"
    "VQQDDA5DaGFyb24gVGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBeJ\n"
    "GiM4r99Dl5S5HwQmmxwpbkM0AVubcuSt40oDN6+y8+/yIyIf1PVzrwfqWBYkpa4N\n"
    "LjeMOwcLaQGXaD7Z5xyjYzBhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD\n"
    "AgEGMB0GA1UdDgQWBBRQP3LQ6YS4ukjXiu4Nr++ePrylATAfBgNVHSMEGDAWgBRQ\n"
    "P3LQ6YS4ukjXiu4Nr++ePrylATAKBggqhkjOPQQDAgNHADBEAiBMWf+tqNNo2pdw\n"
    "YDwkz1qGQECB7wrx5LceGNih6SRUsQIgfLeOvafnORB+uXi1E5yIUpJO24bkJBef\n"
    "WOWMWZU3hmI=\n"
    "-----END CERTIFICATE-----\n";

constexpr std::string_view k_server_cert_pem =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBtzCCAV2gAwIBAgICEAEwCgYIKoZIzj0EAwIwGTEXMBUGA1UEAwwOQ2hhcm9u\n"
    "IFRlc3QgQ0EwHhcNMjQwMTAxMDAwMDAwWhcNNDkxMjMxMjM1OTU5WjAcMRowGAYD\n"
    "VQQDDBF0ZXN0LmNoYXJvbi5sb2NhbDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA\n"
    "BOcQ0q0VmUn75NSwcdr0gwPoBjjGaSYZYhQNpqxD7qotIURtrPJZl2Kg0lU/e8Nl\n"
    "zD+8TYbyI7np4FcFz7AvkaqjgZEwgY4wCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMC\n"
    "BaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHAYDVR0RBBUwE4IRdGVzdC5jaGFyb24u\n"
    "bG9jYWwwHQYDVR0OBBYEFDC+/BPrCos4y8teh+v0soZhP3EYMB8GA1UdIwQYMBaA\n"
    "FFA/ctDphLi6SNeK7g2v754+vKUBMAoGCCqGSM49BAMCA0gAMEUCIGluJMNupYYL\n"
    "CuV5f6MoWy/VRBlGXzQEt0WCIQHlTXUuAiEAuyL7yngt/+dJxla+e2i9V1/Sw5dU\n"
    "oDWq2G5hGiCWclU=\n"
    "-----END CERTIFICATE-----\n";

constexpr std::string_view k_server_key_pem =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIKFhfw8C4yZWIa+H4qmpWC/LmsUw/mtJ9xaOvp+7adzmoAoGCCqGSM49\n"
    "AwEHoUQDQgAE5xDSrRWZSfvk1LBx2vSDA+gGOMZpJhliFA2mrEPuqi0hRG2s8lmX\n"
    "YqDSVT97w2XMP7xNhvIjuengVwXPsC+Rqg==\n"
    "-----END EC PRIVATE KEY-----\n";

struct bench_tcp_node
{
    charon::pal::mock::mock_frame_driver<64U> drv;
    charon::core::packet_pool<1600U, 64U, 64U> pool{};
    charon::core::event_bus<8U, 16U> bus{};
    charon::netif::network_interface nif;
    charon::eth::ethernet_layer eth{};
    charon::arp::arp_layer arp;
    charon::ipv4::ipv4_layer ipv4;
    charon::tcp::tcp_layer tcp;

    bench_tcp_node(charon::pal::mock::mock_clock& clk, const std::array<uint8_t, 6U>& mac,
                   const charon::netif::ipv4_address ip)
        : drv(mac)
        , nif(0U, {drv, pool, bus})
        , arp({eth, bus, clk})
        , ipv4({eth, arp})
        , tcp({ipv4, clk, nullptr})
    {
        const charon::netif::ipv4_address mask =
            charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
        const charon::netif::ipv4_address gw =
            charon::netif::ipv4_address::from_octets(10U, 0U, 1U, 254U);
        init_ok =
            (nif.set_ipv4_config({ip, mask, gw}) == charon::core::error::ok) &&
            (eth.register_handler(charon::eth::ethertype::arp, arp) == charon::core::error::ok) &&
            (eth.register_handler(charon::eth::ethertype::ipv4, ipv4) == charon::core::error::ok) &&
            (ipv4.register_handler(charon::ipv4::protocol::tcp, tcp) == charon::core::error::ok);
    }

    bool init_ok{false};
};

class bench_tcp_tls_bridge final : public charon::tcp::tcp_observer
{
public:
    bench_tcp_tls_bridge(bench_tcp_node& node, charon::tls::tls_session& session,
                         const charon::tls::tls_config& cfg) noexcept
        : m_node(node)
        , m_session(session)
        , m_cfg(cfg)
        , m_transport(node.tcp, node.nif)
    {
    }

    [[nodiscard]] charon::tls::tcp_ciphertext_transport& transport() noexcept
    {
        return m_transport;
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        m_transport.set_handle(handle);
        if (m_session.state() == charon::tls::tls_state::closed)
        {
            const charon::core::error err = m_session.start_handshake(m_cfg);
            if (err != charon::core::error::ok)
            {
                m_error = err;
            }
        }
    }

    void on_tcp_data(const charon::tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (m_session.state() == charon::tls::tls_state::closed ||
            m_session.state() == charon::tls::tls_state::error)
        {
            return;
        }
        const charon::core::error err = m_session.feed_ciphertext(data);
        if (err != charon::core::error::ok)
        {
            m_error = err;
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error reason) noexcept override
    {
        if (reason == charon::core::error::ok)
        {
            const charon::core::error err = m_node.tcp.close(m_node.nif, handle);
            if (err != charon::core::error::ok)
            {
                m_error = err;
            }
        }
    }

private:
    bench_tcp_node& m_node;
    charon::tls::tls_session& m_session;
    charon::tls::tls_config m_cfg{};
    charon::tls::tcp_ciphertext_transport m_transport;
    charon::core::error m_error{charon::core::error::ok};
};

class bench_echo_observer final : public charon::tls::tls_observer
{
public:
    explicit bench_echo_observer(charon::tls::tls_session& session) noexcept
        : m_session(session)
    {
    }

    void on_tls_connected() noexcept override {}

    void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
    {
        size_t off = 0U;
        if (m_pending_len == 0U)
        {
            while (off < plaintext.size())
            {
                const charon::core::result<size_t> n =
                    m_session.write_plaintext(plaintext.subspan(off));
                if (!n.has_value() || n.value() == 0U)
                {
                    break;
                }
                off += n.value();
            }
        }
        const size_t rem = plaintext.size() - off;
        if (rem > 0U && m_pending_len + rem <= m_pending.size())
        {
            std::copy_n(plaintext.data() + off, rem, m_pending.data() + m_pending_len);
            m_pending_len += rem;
        }
    }

    void flush() noexcept
    {
        size_t off = 0U;
        while (off < m_pending_len)
        {
            const charon::core::result<size_t> n = m_session.write_plaintext(
                std::span<const uint8_t>{m_pending.data() + off, m_pending_len - off});
            if (!n.has_value() || n.value() == 0U)
            {
                break;
            }
            off += n.value();
        }
        if (off > 0U)
        {
            const size_t rem = m_pending_len - off;
            if (rem > 0U)
            {
                std::copy(m_pending.data() + off, m_pending.data() + m_pending_len,
                          m_pending.data());
            }
            m_pending_len = rem;
        }
    }

    [[nodiscard]] bool has_pending() const noexcept
    {
        return m_pending_len > 0U;
    }

    void on_tls_closed(const charon::core::error /*reason*/) noexcept override {}

private:
    charon::tls::tls_session& m_session;
    std::array<uint8_t, 8192U> m_pending{};
    size_t m_pending_len{0U};
};

class bench_count_observer final : public charon::tls::tls_observer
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

void pump_bench(bench_tcp_node& a, bench_tcp_node& b) noexcept
{
    for (size_t round = 0U; round < 64U; ++round)
    {
        bool progress = false;
        charon::pal::mock::captured_frame f{};
        while (a.drv.pop_tx(f))
        {
            progress = true;
            if (b.drv.inject_rx(f.span()) == charon::core::error::ok)
            {
                charon::core::result<charon::core::packet_lease> rx = b.nif.poll_rx();
                if (rx.has_value())
                {
                    if (b.eth.on_rx(b.nif, std::move(rx.value())) != charon::core::error::ok)
                    {
                        break;
                    }
                }
            }
        }
        while (b.drv.pop_tx(f))
        {
            progress = true;
            if (a.drv.inject_rx(f.span()) == charon::core::error::ok)
            {
                charon::core::result<charon::core::packet_lease> rx = a.nif.poll_rx();
                if (rx.has_value())
                {
                    if (a.eth.on_rx(a.nif, std::move(rx.value())) != charon::core::error::ok)
                    {
                        break;
                    }
                }
            }
        }
        if (!progress)
        {
            break;
        }
    }
}

template <typename SessionType>
void bm_tls_handshake(benchmark::State& state)
{
    charon::pal::mock::mock_clock clk{1000U};
    SessionType client_tls{charon::tls::tls_role::client};
    SessionType server_tls{charon::tls::tls_role::server};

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
        bench_tcp_node client_node{clk, k_mac_client, k_ip_client};
        bench_tcp_node server_node{clk, k_mac_server, k_ip_server};
        client_tls.reset();
        server_tls.reset();

        bench_count_observer cli_obs{};
        bench_echo_observer srv_obs{server_tls};
        bench_tcp_tls_bridge cli_bridge{client_node, client_tls, {k_server_hostname, true}};
        bench_tcp_tls_bridge srv_bridge{server_node, server_tls, {{}, false}};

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
        pump_bench(client_node, server_node);

        if (client_tls.state() != charon::tls::tls_state::established ||
            server_tls.state() != charon::tls::tls_state::established)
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
    bench_tcp_node client_node{clk, k_mac_client, k_ip_client};
    bench_tcp_node server_node{clk, k_mac_server, k_ip_server};

    SessionType client_tls{charon::tls::tls_role::client};
    SessionType server_tls{charon::tls::tls_role::server};

    if (client_tls.set_credentials({k_ca_cert_pem, {}, {}}) != charon::core::error::ok ||
        server_tls.set_credentials({{}, k_server_cert_pem, k_server_key_pem}) !=
            charon::core::error::ok)
    {
        state.SkipWithError("TLS credential setup failed");
        return;
    }

    bench_count_observer cli_obs{};
    bench_echo_observer srv_obs{server_tls};
    bench_tcp_tls_bridge cli_bridge{client_node, client_tls, {k_server_hostname, true}};
    bench_tcp_tls_bridge srv_bridge{server_node, server_tls, {{}, false}};

    if (client_tls.bind({cli_bridge.transport(), cli_obs}) != charon::core::error::ok ||
        server_tls.bind({srv_bridge.transport(), srv_obs}) != charon::core::error::ok ||
        !server_node.tcp.listen({8443U, srv_bridge}).has_value() ||
        !client_node.tcp.connect(client_node.nif, {k_ip_server, 8443U, 0U, cli_bridge}).has_value())
    {
        state.SkipWithError("TLS setup failed");
        return;
    }

    pump_bench(client_node, server_node);
    if (client_tls.state() != charon::tls::tls_state::established)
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
        while (sent_off < PayloadBytes || srv_obs.has_pending() || cli_obs.rx_bytes < target_rx)
        {
            if (sent_off < PayloadBytes)
            {
                const charon::core::result<size_t> n =
                    client_tls.write_plaintext(std::span<const uint8_t>{payload}.subspan(sent_off));
                if (n.has_value())
                {
                    sent_off += n.value();
                }
            }
            pump_bench(client_node, server_node);
            if (srv_obs.has_pending())
            {
                srv_obs.flush();
                pump_bench(client_node, server_node);
            }
        }
    }

    state.SetItemsProcessed(state.iterations());
    state.SetBytesProcessed(state.iterations() * static_cast<int64_t>(PayloadBytes) * 2);
}

#if defined(CHARON_HAS_MBEDTLS)
BENCHMARK_TEMPLATE(bm_tls_handshake, charon::tls::mbedtls_session)
    ->Name("BM_TLS_Handshake_MbedTLS");
BENCHMARK_TEMPLATE(bm_tls_echo, charon::tls::mbedtls_session, 64U)->Name("BM_TLS_Echo_64B_MbedTLS");
BENCHMARK_TEMPLATE(bm_tls_echo, charon::tls::mbedtls_session, 1024U)
    ->Name("BM_TLS_Echo_1024B_MbedTLS");
BENCHMARK_TEMPLATE(bm_tls_echo, charon::tls::mbedtls_session, 4096U)
    ->Name("BM_TLS_Echo_4096B_MbedTLS");
#endif

#if defined(CHARON_HAS_WOLFSSL)
BENCHMARK_TEMPLATE(bm_tls_handshake, charon::tls::wolfssl_session)
    ->Name("BM_TLS_Handshake_WolfSSL");
BENCHMARK_TEMPLATE(bm_tls_echo, charon::tls::wolfssl_session, 64U)->Name("BM_TLS_Echo_64B_WolfSSL");
BENCHMARK_TEMPLATE(bm_tls_echo, charon::tls::wolfssl_session, 1024U)
    ->Name("BM_TLS_Echo_1024B_WolfSSL");
BENCHMARK_TEMPLATE(bm_tls_echo, charon::tls::wolfssl_session, 4096U)
    ->Name("BM_TLS_Echo_4096B_WolfSSL");
#endif

} // namespace

BENCHMARK_MAIN();
