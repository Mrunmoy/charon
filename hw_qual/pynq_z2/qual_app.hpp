// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file qual_app.hpp
/// @brief Charon dual-stack physical Ethernet qualification application for PYNQ-Z2.

#pragma once

#include "platform_pynq.hpp"

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/dhcp/dhcp_client.hpp"
#include "charon/dns/dns_resolver.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/ipv4/reassembly.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/tcp/tcp6_layer.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/tls/mbedtls_session.hpp"
#include "charon/tls/tcp_tls_transport.hpp"
#include "charon/udp/udp6_layer.hpp"
#include "charon/udp/udp_layer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace pynq_qual
{

class qual_app final : public charon::dhcp::dhcp_observer,
                       public charon::icmpv6::icmpv6_observer
{
public:
    qual_app(pynq_gem_driver& drv, pynq_clock& clk, pynq_entropy& rng,
             tracked_packet_pool& pool) noexcept;

    [[nodiscard]] bool init() noexcept;
    void poll() noexcept;

    // ── dhcp_observer ────────────────────────────────────────
    void on_dhcp_event(charon::dhcp::dhcp_event event,
                       const charon::dhcp::lease_info& lease) noexcept override;

    // ── icmpv6_observer ──────────────────────────────────────
    void on_echo_reply(const charon::netif::ipv6_address& src, std::uint16_t id, std::uint16_t seq,
                       std::span<const std::uint8_t> payload) noexcept override;
    void on_slaac_address_ready(charon::core::interface_id if_id,
                                const charon::netif::ipv6_address& addr) noexcept override;
    void on_dad_conflict(charon::core::interface_id if_id,
                         const charon::netif::ipv6_address& addr) noexcept override;

    [[nodiscard]] std::size_t format_status_json(char* out, std::size_t cap) const noexcept;

private:
    // ── Embedded service observers ───────────────────────────

    class udp4_echo_obs final : public charon::udp::datagram_observer
    {
    public:
        explicit udp4_echo_obs(qual_app& app) noexcept : m_app(app) {}
        void on_udp_datagram(const charon::udp::datagram_info& info,
                             std::span<const std::uint8_t> payload) noexcept override;
    private:
        qual_app& m_app;
    };

    class udp6_echo_obs final : public charon::udp::datagram6_observer
    {
    public:
        explicit udp6_echo_obs(qual_app& app) noexcept : m_app(app) {}
        void on_udp6_datagram(const charon::udp::datagram6_info& info,
                              std::span<const std::uint8_t> payload) noexcept override;
    private:
        qual_app& m_app;
    };

    class tcp4_echo_obs final : public charon::tcp::tcp_observer
    {
    public:
        explicit tcp4_echo_obs(qual_app& app) noexcept : m_app(app) {}
        void on_tcp_connected(charon::tcp::connection_handle handle) noexcept override;
        void on_tcp_data(charon::tcp::connection_handle handle,
                         std::span<const std::uint8_t> data) noexcept override;
        void on_tcp_closed(charon::tcp::connection_handle handle,
                           charon::core::error reason) noexcept override;
    private:
        qual_app& m_app;
    };

    class tcp6_echo_obs final : public charon::tcp::tcp_observer
    {
    public:
        explicit tcp6_echo_obs(qual_app& app) noexcept : m_app(app) {}
        void on_tcp_connected(charon::tcp::connection_handle handle) noexcept override;
        void on_tcp_data(charon::tcp::connection_handle handle,
                         std::span<const std::uint8_t> data) noexcept override;
        void on_tcp_closed(charon::tcp::connection_handle handle,
                           charon::core::error reason) noexcept override;
    private:
        qual_app& m_app;
    };

    class tcp_sink_obs final : public charon::tcp::tcp_observer
    {
    public:
        explicit tcp_sink_obs(qual_app& app) noexcept : m_app(app) {}
        void on_tcp_connected(charon::tcp::connection_handle handle) noexcept override;
        void on_tcp_data(charon::tcp::connection_handle handle,
                         std::span<const std::uint8_t> data) noexcept override;
        void on_tcp_closed(charon::tcp::connection_handle handle,
                           charon::core::error reason) noexcept override;
    private:
        qual_app& m_app;
    };

    class tcp_source_obs final : public charon::tcp::tcp_observer
    {
    public:
        explicit tcp_source_obs(qual_app& app) noexcept : m_app(app) {}
        void on_tcp_connected(charon::tcp::connection_handle handle) noexcept override;
        void on_tcp_data(charon::tcp::connection_handle handle,
                         std::span<const std::uint8_t> data) noexcept override;
        void on_tcp_closed(charon::tcp::connection_handle handle,
                           charon::core::error reason) noexcept override;
    private:
        qual_app& m_app;
    };

    class http_srv_obs final : public charon::tcp::tcp_observer
    {
    public:
        explicit http_srv_obs(qual_app& app) noexcept : m_app(app) {}
        void on_tcp_connected(charon::tcp::connection_handle handle) noexcept override;
        void on_tcp_data(charon::tcp::connection_handle handle,
                         std::span<const std::uint8_t> data) noexcept override;
        void on_tcp_closed(charon::tcp::connection_handle handle,
                           charon::core::error reason) noexcept override;
    private:
        qual_app& m_app;
    };

    class https_srv_obs final : public charon::tcp::tcp_observer,
                                public charon::tls::tls_observer
    {
    public:
        explicit https_srv_obs(qual_app& app) noexcept : m_app(app) {}
        void on_tcp_connected(charon::tcp::connection_handle handle) noexcept override;
        void on_tcp_data(charon::tcp::connection_handle handle,
                         std::span<const std::uint8_t> data) noexcept override;
        void on_tcp_closed(charon::tcp::connection_handle handle,
                           charon::core::error reason) noexcept override;
        void on_tls_connected() noexcept override;
        void on_tls_data(std::span<const std::uint8_t> plaintext) noexcept override;
        void on_tls_closed(charon::core::error reason) noexcept override;
    private:
        qual_app& m_app;
    };

    class dns_cmd_obs final : public charon::dns::resolve_observer,
                              public charon::udp::datagram_observer
    {
    public:
        explicit dns_cmd_obs(qual_app& app) noexcept : m_app(app) {}
        void on_dns_result(std::string_view hostname,
                           const charon::dns::resolve_result& result) noexcept override;
        void on_udp_datagram(const charon::udp::datagram_info& info,
                             std::span<const std::uint8_t> payload) noexcept override;
    private:
        qual_app& m_app;
    };

    class http_cli_obs final : public charon::tcp::tcp_observer
    {
    public:
        explicit http_cli_obs(qual_app& app) noexcept : m_app(app) {}
        void on_tcp_connected(charon::tcp::connection_handle handle) noexcept override;
        void on_tcp_data(charon::tcp::connection_handle handle,
                         std::span<const std::uint8_t> data) noexcept override;
        void on_tcp_closed(charon::tcp::connection_handle handle,
                           charon::core::error reason) noexcept override;
    private:
        qual_app& m_app;
    };

    class https_cli_obs final : public charon::tcp::tcp_observer,
                                public charon::tls::tls_observer
    {
    public:
        explicit https_cli_obs(qual_app& app) noexcept : m_app(app) {}
        void on_tcp_connected(charon::tcp::connection_handle handle) noexcept override;
        void on_tcp_data(charon::tcp::connection_handle handle,
                         std::span<const std::uint8_t> data) noexcept override;
        void on_tcp_closed(charon::tcp::connection_handle handle,
                           charon::core::error reason) noexcept override;
        void on_tls_connected() noexcept override;
        void on_tls_data(std::span<const std::uint8_t> plaintext) noexcept override;
        void on_tls_closed(charon::core::error reason) noexcept override;
    private:
        qual_app& m_app;
    };

    // ── Service slots ────────────────────────────────────────

    struct echo_conn_slot
    {
        bool active{false};
        bool is_v6{false};
        bool peer_closed{false};
        charon::tcp::connection_handle handle{};
        std::array<std::uint8_t, 32768U> buf{};
        std::size_t head{0U};
        std::size_t len{0U};
    };

    struct tx_source_slot
    {
        bool active{false};
        charon::tcp::connection_handle handle{};
        std::array<std::uint8_t, 4U> hdr_buf{};
        std::uint8_t hdr_len{0U};
        bool hdr_done{false};
        std::uint32_t target_bytes{0U};
        std::uint32_t sent_bytes{0U};
    };

    struct http_conn_slot
    {
        bool active{false};
        charon::tcp::connection_handle handle{};
        std::array<char, 2048U> rx_buf{};
        std::size_t rx_len{0U};
        bool waiting_async{false};
    };

    struct dns_cmd_state
    {
        bool active{false};
        bool custom_port{false};
        std::uint16_t local_port{0U};
        std::uint16_t txid{0U};
        charon::tcp::connection_handle http_handle{};
        std::array<char, 128U> host{};
        std::size_t host_len{0U};
        std::uint64_t deadline_ms{0ULL};
    };

    struct http_cli_state
    {
        bool active{false};
        bool is_https{false};
        charon::tcp::connection_handle http_handle{};
        charon::tcp::connection_handle cli_handle{};
        std::array<char, 128U> host{};
        std::size_t host_len{0U};
        std::array<char, 128U> path{};
        std::size_t path_len{0U};
        std::array<std::uint8_t, 2048U> rx_buf{};
        std::size_t rx_len{0U};
        std::uint64_t deadline_ms{0ULL};
        bool req_sent{false};
    };

    // ── Internal helpers ─────────────────────────────────────

    void handle_http_request(http_conn_slot& slot) noexcept;
    void send_http_response(charon::tcp::connection_handle handle, int status_code,
                            const char* reason, const char* content_type, const void* body,
                            std::size_t body_len) noexcept;
    void handle_https_request() noexcept;
    void reset_https_server() noexcept;
    void enqueue_tcp_echo(bool is_v6, charon::tcp::connection_handle handle,
                          std::span<const std::uint8_t> data) noexcept;
    void close_tcp_echo(bool is_v6, charon::tcp::connection_handle handle) noexcept;
    void service_echo_queues() noexcept;
    void service_tx_sources() noexcept;
    void service_async_cmds(std::uint64_t now_ms) noexcept;
    void finish_dns_cmd(bool ok, const charon::netif::ipv4_address& ip, int rcode) noexcept;
    void finish_http_cli_cmd(bool ok, std::uint16_t status, std::size_t body_len,
                             const char* err_msg) noexcept;

    void on_tcp_conn_opened() noexcept;
    void on_tcp_conn_closed() noexcept;

    // ── Platform references ──────────────────────────────────
    pynq_gem_driver& m_drv;
    pynq_clock& m_clk;
    pynq_entropy& m_rng;
    tracked_packet_pool& m_pool;

    // ── Charon dual-stack core ───────────────────────────────
    charon::core::event_bus<8U, 32U> m_bus{};
    charon::netif::network_interface m_nif;
    charon::eth::ethernet_layer m_eth{};
    charon::arp::arp_layer m_arp;
    charon::ipv4::ipv4_layer m_ipv4;
    charon::ipv4::fragment_reassembler m_reasm;
    charon::icmp::icmp_layer m_icmp;
    charon::ipv6::ipv6_layer m_ipv6;
    charon::icmpv6::icmpv6_layer m_icmpv6;
    charon::udp::udp_layer m_udp4;
    charon::udp::udp6_layer m_udp6;
    charon::tcp::tcp_layer m_tcp4;
    charon::tcp::tcp6_layer m_tcp6;
    charon::dhcp::dhcp_client m_dhcp;
    charon::dns::dns_resolver m_dns;

    // ── Service observers ────────────────────────────────────
    udp4_echo_obs m_udp4_echo_obs;
    udp6_echo_obs m_udp6_echo_obs;
    tcp4_echo_obs m_tcp4_echo_obs;
    tcp6_echo_obs m_tcp6_echo_obs;
    tcp_sink_obs m_tcp_sink_obs;
    tcp_source_obs m_tcp_source_obs;
    http_srv_obs m_http_srv_obs;
    https_srv_obs m_https_srv_obs;
    dns_cmd_obs m_dns_cmd_obs;
    http_cli_obs m_http_cli_obs;
    https_cli_obs m_https_cli_obs;

    // ── HTTPS server & client TLS contexts ───────────────────
    charon::tls::tcp_ciphertext_transport m_https_srv_transport;
    charon::tls::mbedtls_session m_https_srv_tls;
    charon::tcp::connection_handle m_https_srv_handle{};
    bool m_https_srv_active{false};
    std::uint64_t m_https_srv_deadline_ms{0ULL};
    std::array<char, 2048U> m_https_srv_rx{};
    std::size_t m_https_srv_rx_len{0U};

    charon::tls::tcp_ciphertext_transport m_https_cli_transport;
    charon::tls::mbedtls_session m_https_cli_tls;

    // ── Service slot tables ──────────────────────────────────
    std::array<echo_conn_slot, 8U> m_echo_conns{};
    std::array<tx_source_slot, 4U> m_tx_sources{};
    std::array<http_conn_slot, 4U> m_http_conns{};
    dns_cmd_state m_dns_cmd{};
    http_cli_state m_http_cli{};

    // ── Lifecycle, DHCP fallback, and telemetry ──────────────
    std::uint64_t m_boot_ms{0ULL};
    std::uint64_t m_last_stat_ms{0ULL};
    std::uint64_t m_bounce_at_ms{0ULL};
    bool m_dhcp_bound{false};
    bool m_fallback_applied{false};
    charon::netif::ipv4_address m_dns_server{charon::netif::ipv4_address::from_octets(192U, 168U, 8U, 1U)};

    std::uint32_t m_tcp_active{0U};
    std::uint32_t m_tcp_accepted{0U};
    std::uint32_t m_tcp_closed{0U};

    std::uint64_t m_pkt_proc_total_cycles{0ULL};
    std::uint32_t m_pkt_proc_samples{0U};
    std::uint32_t m_pkt_proc_max_cycles{0U};

    std::uint64_t m_cpu_window_start_cycles{0ULL};
    std::uint64_t m_cpu_window_busy_cycles{0ULL};
    std::uint32_t m_last_pmu_cycles{0U};
    std::uint64_t m_pmu_cycles_64{0ULL};
    std::uint32_t m_cpu_busy_pct{0U};
};

} // namespace pynq_qual
