// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file protocol_workloads.hpp
/// @brief Zero-allocation NetLab workloads for IPv6, DHCP, DNS, SNTP, HTTP, MQTT, and TLS.

#pragma once

#include "charon/core/error.hpp"
#include "charon/dhcp/dhcp_client.hpp"
#include "charon/dns/dns_resolver.hpp"
#include "charon/http/codec.hpp"
#include "charon/mqtt/mqtt_client.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/sntp/sntp_client.hpp"
#include "charon/tcp/tcp6_layer.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/udp/udp6_layer.hpp"

#if defined(CHARON_NETLAB_HAS_MBEDTLS) || defined(CHARON_NETLAB_HAS_WOLFSSL)
#include "charon/tls/tcp_tls_transport.hpp"
#include "charon/tls/tls_credentials.hpp"
#include "charon/tls/tls_session.hpp"
#endif
#if defined(CHARON_NETLAB_HAS_MBEDTLS)
#include "charon/tls/mbedtls_session.hpp"
#endif
#if defined(CHARON_NETLAB_HAS_WOLFSSL)
#include "charon/tls/wolfssl_session.hpp"
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>

namespace charon::netlab
{

/// @brief Compute a deterministic payload byte from @p seed and @p offset.
/// @param seed   32-bit workload seed.
/// @param offset Zero-based byte offset in the stream.
/// @return Deterministic byte value matching the Python NetLab harness generator.
[[nodiscard]] inline uint8_t deterministic_byte(const uint32_t seed, const uint32_t offset) noexcept
{
    uint32_t x = seed ^ (offset * 2654435761U);
    x ^= x >> 16U;
    x *= 0x7FEB352DU;
    x ^= x >> 15U;
    return static_cast<uint8_t>(x & 0xFFU);
}

// ── udp/ipv6 echo workload ───────────────────────────────────

/// @brief Echoes inbound UDP/IPv6 datagrams back to their sender.
class udp6_echo_workload final : public udp::datagram6_observer
{
public:
    /// @brief Construct a UDP/IPv6 echo workload bound to @p udp6 and @p nif.
    /// @param udp6 Underlying UDP/IPv6 layer (must outlive this workload).
    /// @param nif  Network interface used for TX (must outlive this workload).
    udp6_echo_workload(udp::udp6_layer& udp6, netif::network_interface& nif) noexcept
        : m_udp6(udp6)
        , m_nif(nif)
    {
    }

    uint64_t rx_datagrams{0U}; ///< Total inbound UDP/IPv6 datagrams received.
    uint64_t rx_bytes{0U};     ///< Total inbound UDP/IPv6 payload bytes received.
    uint64_t tx_datagrams{0U}; ///< Total echo replies transmitted successfully.
    uint64_t tx_errors{0U};    ///< Total outbound UDP/IPv6 send failures.

    /// @copydoc udp::datagram6_observer::on_udp6_datagram
    void on_udp6_datagram(const udp::datagram6_info& info,
                          const std::span<const uint8_t> payload) noexcept override
    {
        ++rx_datagrams;
        rx_bytes += payload.size();
        const core::error err =
            m_udp6.send(m_nif, {info.dst_port, info.src_ip, info.src_port}, payload);
        if (err == core::error::ok)
        {
            ++tx_datagrams;
        }
        else
        {
            ++tx_errors;
        }
    }

private:
    udp::udp6_layer& m_udp6;
    netif::network_interface& m_nif;
};

// ── tcp/ipv6 echo workload ───────────────────────────────────

/// @brief Multi-connection backpressure-safe TCP/IPv6 echo server.
class tcp6_echo_workload final : public tcp::tcp_observer
{
public:
    /// @brief Maximum simultaneously tracked TCP/IPv6 connections.
    static constexpr size_t k_max_conns = tcp::tcp6_layer::k_max_connections;
    /// @brief Per-connection ring buffer capacity in bytes.
    static constexpr size_t k_pending_cap = 16384U;
    /// @brief High-water mark that pauses TCP/IPv6 RX via zero-window advertisement.
    static constexpr size_t k_pause_threshold = k_pending_cap / 2U;
    /// @brief Low-water mark that resumes TCP/IPv6 RX with a window-update ACK.
    static constexpr size_t k_resume_threshold = k_pending_cap / 4U;

    static_assert(k_pending_cap >= 2U * tcp::tcp6_layer::k_rx_window_size,
                  "k_pending_cap must exceed twice k_rx_window_size for flow-control headroom");

    /// @brief Construct a TCP/IPv6 echo workload bound to @p tcp6 and @p nif.
    /// @param tcp6 Underlying TCP/IPv6 layer (must outlive this workload).
    /// @param nif  Network interface used for TX (must outlive this workload).
    tcp6_echo_workload(tcp::tcp6_layer& tcp6, netif::network_interface& nif) noexcept
        : m_tcp6(tcp6)
        , m_nif(nif)
    {
    }

    uint64_t accepted_conns{0U}; ///< Total accepted TCP/IPv6 connections.
    uint64_t closed_conns{0U};   ///< Total closed TCP/IPv6 connections.
    uint64_t rx_bytes{0U};       ///< Total inbound payload bytes received.
    uint64_t tx_bytes{0U};       ///< Total echoed payload bytes queued to TCP/IPv6.
    uint64_t overflow_drops{0U}; ///< Bytes dropped due to ring overflow (expected 0).
    uint64_t slot_exhausted{0U}; ///< Connections aborted because all echo slots were busy.
    uint64_t send_errors{0U};    ///< Unexpected TCP/IPv6 send failures.
    uint64_t pause_errors{0U};   ///< Failures calling set_recv_paused().
    uint64_t close_errors{0U};   ///< Failures calling close() or abort().

    /// @copydoc tcp::tcp_observer::on_tcp_connected
    void on_tcp_connected(const tcp::connection_handle handle) noexcept override
    {
        ++accepted_conns;
        conn_slot* const slot = allocate_slot(handle);
        if (slot == nullptr)
        {
            ++slot_exhausted;
            if (m_tcp6.abort(m_nif, handle) != core::error::ok)
            {
                ++close_errors;
            }
        }
    }

    /// @copydoc tcp::tcp_observer::on_tcp_data
    void on_tcp_data(const tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        rx_bytes += data.size();
        conn_slot* const slot = find_slot(handle);
        if (slot == nullptr)
        {
            ++slot_exhausted;
            if (m_tcp6.abort(m_nif, handle) != core::error::ok)
            {
                ++close_errors;
            }
            return;
        }

        const size_t free_space = k_pending_cap - slot->len;
        const size_t to_copy = std::min(free_space, data.size());
        if (to_copy < data.size())
        {
            overflow_drops += (data.size() - to_copy);
        }
        for (size_t i = 0U; i < to_copy; ++i)
        {
            slot->buf[(slot->head + slot->len + i) % k_pending_cap] = data[i];
        }
        slot->len += to_copy;
        drain_slot(*slot);

        if (!slot->rx_paused && slot->len >= k_pause_threshold)
        {
            if (m_tcp6.set_recv_paused(m_nif, slot->handle, true) == core::error::ok)
            {
                slot->rx_paused = true;
            }
            else
            {
                ++pause_errors;
            }
        }
    }

    /// @copydoc tcp::tcp_observer::on_tcp_closed
    void on_tcp_closed(const tcp::connection_handle handle,
                       const core::error reason) noexcept override
    {
        ++closed_conns;
        conn_slot* const slot = find_slot(handle);
        if (slot == nullptr)
        {
            return;
        }
        if (reason != core::error::ok)
        {
            slot->active = false;
            return;
        }
        slot->peer_closed = true;
        drain_slot(*slot);
        if (slot->len == 0U)
        {
            if (m_tcp6.close(m_nif, slot->handle) != core::error::ok)
            {
                ++close_errors;
            }
            slot->active = false;
        }
    }

    /// @brief Drain pending echo bytes, resume paused receivers, and finalize half-closed slots.
    void service() noexcept
    {
        for (conn_slot& slot : m_slots)
        {
            if (!slot.active)
            {
                continue;
            }
            drain_slot(slot);
            if (slot.rx_paused && slot.len <= k_resume_threshold)
            {
                if (m_tcp6.set_recv_paused(m_nif, slot.handle, false) == core::error::ok)
                {
                    slot.rx_paused = false;
                }
                else
                {
                    ++pause_errors;
                }
            }
            if (slot.peer_closed && slot.len == 0U)
            {
                if (m_tcp6.close(m_nif, slot.handle) != core::error::ok)
                {
                    ++close_errors;
                }
                slot.active = false;
            }
        }
    }

private:
    struct conn_slot
    {
        bool active{false};
        bool peer_closed{false};
        bool rx_paused{false};
        tcp::connection_handle handle{};
        std::array<uint8_t, k_pending_cap> buf{};
        size_t head{0U};
        size_t len{0U};
    };

    [[nodiscard]] conn_slot* find_slot(const tcp::connection_handle handle) noexcept
    {
        for (conn_slot& s : m_slots)
        {
            if (s.active && s.handle.index == handle.index &&
                s.handle.generation == handle.generation)
            {
                return &s;
            }
        }
        return nullptr;
    }

    [[nodiscard]] conn_slot* allocate_slot(const tcp::connection_handle handle) noexcept
    {
        if (conn_slot* const existing = find_slot(handle); existing != nullptr)
        {
            return existing;
        }
        for (conn_slot& s : m_slots)
        {
            if (!s.active)
            {
                s.active = true;
                s.peer_closed = false;
                s.rx_paused = false;
                s.handle = handle;
                s.head = 0U;
                s.len = 0U;
                return &s;
            }
        }
        return nullptr;
    }

    void drain_slot(conn_slot& slot) noexcept
    {
        while (slot.len > 0U)
        {
            const size_t contiguous = std::min(slot.len, k_pending_cap - slot.head);
            const std::span<const uint8_t> chunk{slot.buf.data() + slot.head, contiguous};
            const core::result<size_t> sent = m_tcp6.send(m_nif, slot.handle, chunk);
            if (!sent.has_value())
            {
                if (sent.err() != core::error::would_block && sent.err() != core::error::no_buffer)
                {
                    ++send_errors;
                }
                break;
            }
            if (sent.value() == 0U)
            {
                break;
            }
            tx_bytes += sent.value();
            slot.head = (slot.head + sent.value()) % k_pending_cap;
            slot.len -= sent.value();
        }
    }

    tcp::tcp6_layer& m_tcp6;
    netif::network_interface& m_nif;
    std::array<conn_slot, k_max_conns> m_slots{};
};

// ── dhcpv4 observer ──────────────────────────────────────────

/// @brief Records DHCPv4 lease acquisition, renewal, and loss events for NetLab metrics.
class dhcp_workload_observer final : public dhcp::dhcp_observer
{
public:
    bool bound{false};             ///< True when a valid DHCPv4 lease is active.
    bool lost{false};              ///< True if the lease was lost or NAKed.
    uint32_t renew_count{0U};      ///< Number of successful lease renewals.
    dhcp::lease_info last_lease{}; ///< Most recent active lease details.

    /// @copydoc dhcp::dhcp_observer::on_dhcp_event
    void on_dhcp_event(const dhcp::dhcp_event event,
                       const dhcp::lease_info& lease) noexcept override
    {
        if (event == dhcp::dhcp_event::lease_bound)
        {
            bound = true;
            lost = false;
            last_lease = lease;
        }
        else if (event == dhcp::dhcp_event::lease_renewed)
        {
            ++renew_count;
            last_lease = lease;
        }
        else if (event == dhcp::dhcp_event::lease_lost)
        {
            bound = false;
            lost = true;
            last_lease = {};
        }
    }
};

// ── dns observer ─────────────────────────────────────────────

/// @brief Records the outcome of a single NetLab DNS A-record query.
class dns_workload_observer final : public dns::resolve_observer
{
public:
    bool done{false};                    ///< True once resolution has completed or timed out.
    core::error status{core::error::ok}; ///< Resolution status code.
    netif::ipv4_address resolved_ip{};   ///< First resolved IPv4 A record, if any.
    uint8_t address_count{0U};           ///< Number of IPv4 addresses returned.

    /// @copydoc dns::resolve_observer::on_dns_result
    void on_dns_result(const std::string_view /*hostname*/,
                       const dns::resolve_result& result) noexcept override
    {
        done = true;
        status = result.status;
        address_count = result.address_count;
        if (result.address_count > 0U)
        {
            resolved_ip = result.addresses[0];
        }
    }
};

// ── sntp observer ────────────────────────────────────────────

/// @brief Records the outcome of a single NetLab SNTPv4 synchronization.
class sntp_workload_observer final : public sntp::sntp_observer
{
public:
    bool done{false};                 ///< True once sync succeeded or failed.
    bool synced{false};               ///< True if a valid SNTPv4 response was accepted.
    core::error err{core::error::ok}; ///< Error code on sync failure.
    uint64_t unix_time_ms{0U};        ///< Server transmit timestamp in Unix ms.
    uint32_t rtt_ms{0U};              ///< Measured round-trip time in milliseconds.
    uint8_t stratum{0U};              ///< Server stratum (1..15).

    /// @copydoc sntp::sntp_observer::on_sntp_sync
    void on_sntp_sync(const sntp::sync_result& res) noexcept override
    {
        done = true;
        synced = true;
        err = core::error::ok;
        unix_time_ms = res.unix_time_ms;
        rtt_ms = res.round_trip_ms;
        stratum = res.stratum;
    }

    /// @copydoc sntp::sntp_observer::on_sntp_error
    void on_sntp_error(const core::error e) noexcept override
    {
        done = true;
        synced = false;
        err = e;
    }
};

// ── http/1.1 get client workload ─────────────────────────────

/// @brief Issues a single HTTP/1.1 GET over Charon TCP and stream-hashes the response body.
/// @note The @p host and @p target views supplied at construction must outlive this workload.
class http_get_workload final : public tcp::tcp_observer
{
public:
    /// @brief Construct an HTTP/1.1 GET workload.
    /// @param tcp    Underlying TCP layer (must outlive this workload).
    /// @param nif    Network interface used for TX (must outlive this workload).
    /// @param host   Non-owning Host header value (must outlive this workload).
    /// @param target Non-owning request-target path (must outlive this workload).
    http_get_workload(tcp::tcp_layer& tcp, netif::network_interface& nif,
                      const std::string_view host, const std::string_view target) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
        , m_host(host)
        , m_target(target)
    {
    }

    bool done{false};                 ///< True when response completes or connection closes.
    bool ok{false};                   ///< True on HTTP 200 with full body received.
    bool header_overflow{false};      ///< True if HTTP response headers exceeded 4 KiB buffer.
    uint16_t status_code{0U};         ///< Decoded HTTP status code.
    size_t body_bytes{0U};            ///< Total response body bytes hashed.
    uint32_t body_fnv1a{2166136261U}; ///< Incremental FNV-1a 32-bit hash of response body.
    uint32_t close_errors{0U};        ///< Unexpected TCP close failures.

    /// @brief Initiate TCP connection to the HTTP server at @p ip : @p port.
    /// @param ip   Server IPv4 address.
    /// @param port Server TCP port.
    /// @return @ref core::error::ok or a TCP connect error.
    [[nodiscard]] core::error start(const netif::ipv4_address ip, const uint16_t port) noexcept
    {
        const core::result<tcp::connection_handle> res =
            m_tcp.connect(m_nif, {ip, port, 0U, *this});
        if (!res.has_value())
        {
            done = true;
            return res.err();
        }
        m_handle = res.value();
        return core::error::ok;
    }

    /// @copydoc tcp::tcp_observer::on_tcp_connected
    void on_tcp_connected(const tcp::connection_handle handle) noexcept override
    {
        m_handle = handle;
        const std::array<http::header_view, 1U> hdrs{{{"Connection", "close"}}};
        http::request req{};
        req.meth = http::method::get;
        req.target = m_target;
        req.host = m_host;
        req.headers = hdrs;

        std::array<uint8_t, 512U> req_buf{};
        const core::result<size_t> n = http::write_request(req, req_buf);
        if (!n.has_value())
        {
            done = true;
            return;
        }
        const core::result<size_t> sent =
            m_tcp.send(m_nif, m_handle, std::span<const uint8_t>{req_buf.data(), n.value()});
        if (!sent.has_value() || sent.value() != n.value())
        {
            done = true;
        }
    }

    /// @copydoc tcp::tcp_observer::on_tcp_data
    void on_tcp_data(const tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (done)
        {
            return;
        }
        if (m_headers_parsed)
        {
            hash_body(data);
            check_complete();
            return;
        }

        const size_t space = m_hdr_buf.size() - m_hdr_len;
        const size_t copy_n = std::min(space, data.size());
        std::memcpy(m_hdr_buf.data() + m_hdr_len, data.data(), copy_n);
        m_hdr_len += copy_n;

        const core::result<http::response_view> resp =
            http::parse_response(std::span<const uint8_t>{m_hdr_buf.data(), m_hdr_len});
        if (!resp.has_value())
        {
            if (resp.err() != core::error::would_block || m_hdr_len == m_hdr_buf.size())
            {
                header_overflow = (m_hdr_len == m_hdr_buf.size());
                done = true;
            }
            return;
        }

        m_headers_parsed = true;
        status_code = resp.value().status_code;
        m_has_cl = resp.value().has_content_length;
        m_expected_cl = resp.value().content_length;

        const size_t hdr_bytes = resp.value().header_bytes;
        if (m_hdr_len > hdr_bytes)
        {
            hash_body(
                std::span<const uint8_t>{m_hdr_buf.data() + hdr_bytes, m_hdr_len - hdr_bytes});
        }
        if (copy_n < data.size())
        {
            hash_body(data.subspan(copy_n));
        }
        check_complete();
    }

    /// @copydoc tcp::tcp_observer::on_tcp_closed
    void on_tcp_closed(const tcp::connection_handle /*handle*/,
                       const core::error /*reason*/) noexcept override
    {
        if (!done && m_headers_parsed && (!m_has_cl || body_bytes >= m_expected_cl))
        {
            ok = (status_code == 200U);
        }
        done = true;
    }

private:
    void hash_body(const std::span<const uint8_t> chunk) noexcept
    {
        for (const uint8_t b : chunk)
        {
            if (m_has_cl && body_bytes >= m_expected_cl)
            {
                break;
            }
            body_fnv1a ^= b;
            body_fnv1a *= 16777619U;
            ++body_bytes;
        }
    }

    void check_complete() noexcept
    {
        if (m_has_cl && body_bytes >= m_expected_cl && !done)
        {
            ok = (status_code == 200U);
            done = true;
            const core::error cerr = m_tcp.close(m_nif, m_handle);
            if (cerr != core::error::ok && cerr != core::error::not_found &&
                cerr != core::error::not_connected)
            {
                ++close_errors;
            }
        }
    }

    tcp::tcp_layer& m_tcp;
    netif::network_interface& m_nif;
    std::string_view m_host{};
    std::string_view m_target{};
    tcp::connection_handle m_handle{};
    std::array<uint8_t, 4096U> m_hdr_buf{};
    size_t m_hdr_len{0U};
    size_t m_expected_cl{0U};
    bool m_headers_parsed{false};
    bool m_has_cl{false};
};

// ── mqtt 3.1.1 qos 1 echo workload ───────────────────────────

/// @brief Subscribes, publishes a QoS 1 payload, verifies broker loopback, and disconnects.
class mqtt_echo_workload final : public mqtt::mqtt_observer
{
public:
    /// @brief Topic used for MQTT QoS 1 echo verification.
    static constexpr std::string_view k_topic = "charon/netlab/echo";
    /// @brief Payload published and verified on @ref k_topic.
    static constexpr std::string_view k_payload = "charon-netlab-mqtt-qos1-verified";

    mqtt_echo_workload() noexcept = default;

    /// @brief Attach the owning @ref mqtt::mqtt_client before starting a session.
    /// @param client MQTT client instance (must outlive this workload's active session).
    void set_client(mqtt::mqtt_client& client) noexcept
    {
        m_client = &client;
    }

    bool done{false};           ///< True once verification completes or disconnects.
    bool ok{false};             ///< True when subscribed, published, and echoed payload matched.
    bool connected{false};      ///< True when CONNACK succeeded.
    bool subscribed{false};     ///< True when SUBACK succeeded.
    bool published{false};      ///< True when QoS 1 PUBLISH was queued.
    bool received_match{false}; ///< True when inbound PUBLISH matched @ref k_payload.
    uint32_t disconnect_errors{0U}; ///< Failures calling mqtt_client::disconnect().

    /// @copydoc mqtt::mqtt_observer::on_mqtt_connected
    void on_mqtt_connected(const bool /*session_present*/) noexcept override
    {
        connected = true;
        if (m_client == nullptr ||
            !m_client->subscribe(k_topic, mqtt::qos::at_least_once).has_value())
        {
            done = true;
        }
    }

    /// @copydoc mqtt::mqtt_observer::on_mqtt_message
    void on_mqtt_message(const mqtt::publish_packet& msg) noexcept override
    {
        if (msg.topic == k_topic && msg.payload.size() == k_payload.size() &&
            std::memcmp(msg.payload.data(), k_payload.data(), k_payload.size()) == 0)
        {
            received_match = true;
            ok = true;
            if (m_client != nullptr)
            {
                const core::error derr = m_client->disconnect();
                if (derr != core::error::ok)
                {
                    ++disconnect_errors;
                }
            }
            done = true;
        }
    }

    /// @copydoc mqtt::mqtt_observer::on_mqtt_suback
    void on_mqtt_suback(const uint16_t /*packet_id*/, const uint8_t return_code) noexcept override
    {
        if (return_code == 0x80U || m_client == nullptr)
        {
            done = true;
            return;
        }
        subscribed = true;
        const std::span<const uint8_t> bytes{reinterpret_cast<const uint8_t*>(k_payload.data()),
                                             k_payload.size()};
        if (m_client->publish(k_topic, bytes, mqtt::qos::at_least_once).has_value())
        {
            published = true;
        }
        else
        {
            done = true;
        }
    }

    /// @copydoc mqtt::mqtt_observer::on_mqtt_puback
    void on_mqtt_puback(const uint16_t /*packet_id*/) noexcept override {}

    /// @copydoc mqtt::mqtt_observer::on_mqtt_unsuback
    void on_mqtt_unsuback(const uint16_t /*packet_id*/) noexcept override {}

    /// @copydoc mqtt::mqtt_observer::on_mqtt_disconnected
    void on_mqtt_disconnected(const core::error /*reason*/) noexcept override
    {
        done = true;
    }

private:
    mqtt::mqtt_client* m_client{nullptr};
};

#if defined(CHARON_NETLAB_HAS_MBEDTLS) || defined(CHARON_NETLAB_HAS_WOLFSSL)

// ── tls client echo workload ─────────────────────────────────

/// @brief Verifies TLS handshake, X.509/SNI validation, encrypted echo, and close_notify.
/// @note The @p sni view passed to @ref start must remain valid until @ref done becomes true.
class tls_echo_workload final : public tcp::tcp_observer, public tls::tls_observer
{
public:
    /// @brief Construct a TLS client echo workload over @p tcp and @p nif.
    /// @param tcp          Underlying TCP layer (must outlive this workload).
    /// @param nif          Network interface used for TX (must outlive this workload).
    /// @param seed         Deterministic payload seed.
    /// @param target_bytes Number of plaintext bytes to transmit and verify echoed.
    tls_echo_workload(tcp::tcp_layer& tcp, netif::network_interface& nif, const uint32_t seed,
                      const uint32_t target_bytes) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
        , m_transport(tcp, nif)
        , m_seed(seed)
        , m_target_bytes(target_bytes)
    {
    }

    bool done{false};                        ///< True when echo completes or fails.
    bool ok{false};                          ///< True when all bytes echoed with zero mismatches.
    bool handshake_complete{false};          ///< True when TLS handshake completed.
    core::error last_error{core::error::ok}; ///< First error observed, if any.
    uint32_t sent_bytes{0U};                 ///< Total plaintext bytes written to TLS session.
    uint32_t verified_bytes{0U};             ///< Total echoed plaintext bytes verified.
    uint32_t mismatch_count{0U};             ///< Count of mismatched echoed bytes.
    uint32_t close_errors{0U};               ///< Unexpected TCP close failures after close_notify.

    /// @brief Configure credentials/backend and initiate TCP + TLS connection to @p ip : @p port.
    /// @param ip      TLS server IPv4 address.
    /// @param port    TLS server TCP port.
    /// @param backend Backend selector ("mbedtls" or "wolfssl").
    /// @param sni     Expected server hostname for SNI and X.509 verification (must outlive run).
    /// @param ca_pem  Trusted root CA certificate in PEM format (copied immediately by backend).
    /// @return @ref core::error::ok or a configuration/connect error.
    [[nodiscard]] core::error start(const netif::ipv4_address ip, const uint16_t port,
                                    const std::string_view backend, const std::string_view sni,
                                    const std::span<const uint8_t> ca_pem) noexcept
    {
        m_sni = sni;
        tls::tls_credentials creds{};
        creds.ca_cert_pem =
            std::string_view{reinterpret_cast<const char*>(ca_pem.data()), ca_pem.size()};

        if (backend == "mbedtls")
        {
#if defined(CHARON_NETLAB_HAS_MBEDTLS)
            m_use_wolfssl = false;
            const core::error cerr = m_mbedtls.set_credentials(creds);
            if (cerr != core::error::ok)
            {
                last_error = cerr;
                done = true;
                return cerr;
            }
            const core::error berr = m_mbedtls.bind({m_transport, *this});
            if (berr != core::error::ok)
            {
                last_error = berr;
                done = true;
                return berr;
            }
            m_session = &m_mbedtls;
#else
            last_error = core::error::unsupported_protocol;
            done = true;
            return last_error;
#endif
        }
        else if (backend == "wolfssl")
        {
#if defined(CHARON_NETLAB_HAS_WOLFSSL)
            m_use_wolfssl = true;
            const core::error cerr = m_wolfssl.set_credentials(creds);
            if (cerr != core::error::ok)
            {
                last_error = cerr;
                done = true;
                return cerr;
            }
            const core::error berr = m_wolfssl.bind({m_transport, *this});
            if (berr != core::error::ok)
            {
                last_error = berr;
                done = true;
                return berr;
            }
            m_session = &m_wolfssl;
#else
            last_error = core::error::unsupported_protocol;
            done = true;
            return last_error;
#endif
        }
        else
        {
            last_error = core::error::invalid_argument;
            done = true;
            return last_error;
        }

        const core::result<tcp::connection_handle> res =
            m_tcp.connect(m_nif, {ip, port, 0U, *this});
        if (!res.has_value())
        {
            last_error = res.err();
            done = true;
            return res.err();
        }
        m_handle = res.value();
        m_transport.set_handle(m_handle);
        return core::error::ok;
    }

    /// @copydoc tcp::tcp_observer::on_tcp_connected
    void on_tcp_connected(const tcp::connection_handle handle) noexcept override
    {
        m_handle = handle;
        m_transport.set_handle(handle);
        if (m_session == nullptr)
        {
            done = true;
            return;
        }
        tls::tls_config tcfg{};
        tcfg.server_name = m_sni;
        tcfg.verify_peer = true;
        const core::error herr = m_session->start_handshake(tcfg);
        if (herr != core::error::ok)
        {
            last_error = herr;
            done = true;
        }
    }

    /// @copydoc tcp::tcp_observer::on_tcp_data
    void on_tcp_data(const tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (m_session == nullptr || done)
        {
            return;
        }
        const core::error ferr = m_session->feed_ciphertext(data);
        if (ferr != core::error::ok && last_error == core::error::ok)
        {
            last_error = ferr;
            done = true;
        }
    }

    /// @copydoc tcp::tcp_observer::on_tcp_closed
    void on_tcp_closed(const tcp::connection_handle /*handle*/,
                       const core::error reason) noexcept override
    {
        if (!ok && last_error == core::error::ok && reason != core::error::ok)
        {
            last_error = reason;
        }
        done = true;
    }

    /// @copydoc tls::tls_observer::on_tls_connected
    void on_tls_connected() noexcept override
    {
        handshake_complete = true;
        pump_plaintext();
    }

    /// @copydoc tls::tls_observer::on_tls_data
    void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
    {
        for (const uint8_t b : plaintext)
        {
            const uint8_t expected = deterministic_byte(m_seed, verified_bytes);
            if (b != expected)
            {
                ++mismatch_count;
            }
            ++verified_bytes;
        }
        if (verified_bytes >= m_target_bytes && !m_close_sent)
        {
            m_close_sent = true;
            ok = (mismatch_count == 0U);
            if (m_session != nullptr)
            {
                const core::error cn = m_session->close_notify();
                if (cn != core::error::ok && last_error == core::error::ok)
                {
                    last_error = cn;
                }
            }
            const core::error cerr = m_tcp.close(m_nif, m_handle);
            if (cerr != core::error::ok && cerr != core::error::not_found &&
                cerr != core::error::not_connected)
            {
                ++close_errors;
            }
            done = true;
        }
    }

    /// @copydoc tls::tls_observer::on_tls_closed
    void on_tls_closed(const core::error reason) noexcept override
    {
        if (!ok && last_error == core::error::ok)
        {
            last_error = reason;
        }
        done = true;
    }

    /// @brief Advance stalled TLS handshake/I/O and pump remaining outbound plaintext.
    void service() noexcept
    {
        if (done || m_session == nullptr)
        {
            return;
        }
        core::error serr = core::error::ok;
        if (m_use_wolfssl)
        {
#if defined(CHARON_NETLAB_HAS_WOLFSSL)
            serr = m_wolfssl.service();
#endif
        }
        else
        {
#if defined(CHARON_NETLAB_HAS_MBEDTLS)
            serr = m_mbedtls.service();
#endif
        }
        if (serr != core::error::ok && last_error == core::error::ok)
        {
            last_error = serr;
            done = true;
            return;
        }
        if (handshake_complete && sent_bytes < m_target_bytes)
        {
            pump_plaintext();
        }
    }

private:
    void pump_plaintext() noexcept
    {
        if (m_session == nullptr)
        {
            return;
        }
        std::array<uint8_t, 512U> buf{};
        while (sent_bytes < m_target_bytes)
        {
            const size_t n = std::min(buf.size(), static_cast<size_t>(m_target_bytes - sent_bytes));
            for (size_t i = 0U; i < n; ++i)
            {
                buf[i] = deterministic_byte(m_seed, sent_bytes + static_cast<uint32_t>(i));
            }
            const core::result<size_t> written =
                m_session->write_plaintext(std::span<const uint8_t>{buf.data(), n});
            if (!written.has_value())
            {
                if (written.err() != core::error::would_block &&
                    written.err() != core::error::no_buffer)
                {
                    last_error = written.err();
                    done = true;
                }
                break;
            }
            if (written.value() == 0U)
            {
                break;
            }
            sent_bytes += static_cast<uint32_t>(written.value());
        }
    }

    tcp::tcp_layer& m_tcp;
    netif::network_interface& m_nif;
    tls::tcp_ciphertext_transport m_transport;
#if defined(CHARON_NETLAB_HAS_MBEDTLS)
    tls::mbedtls_session m_mbedtls{tls::tls_role::client};
#endif
#if defined(CHARON_NETLAB_HAS_WOLFSSL)
    tls::wolfssl_session m_wolfssl{tls::tls_role::client};
#endif
    tls::tls_session* m_session{nullptr};
    bool m_use_wolfssl{false};
    std::string_view m_sni{};
    tcp::connection_handle m_handle{};
    uint32_t m_seed{0U};
    uint32_t m_target_bytes{0U};
    bool m_close_sent{false};
};

#if defined(CHARON_NETLAB_HAS_MBEDTLS)

/// @brief Allocation-free TLS echo server workload over @ref charon::tls::mbedtls_session.
///
/// Serves sequential TLS 1.2/1.3 client connections (e.g., OpenSSL @c s_client) over
/// @ref charon::tcp::tcp_layer, echoing all decrypted plaintext and resetting cleanly
/// between connections.
class tls_server_echo_workload final : public tcp::tcp_observer, public tls::tls_observer
{
public:
    uint32_t handshakes_completed{0U};
    uint32_t echoed_bytes{0U};
    uint32_t tls_errors{0U};

    tls_server_echo_workload(tcp::tcp_layer& tcp, netif::network_interface& nif) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
        , m_transport(tcp, nif)
    {
    }

    [[nodiscard]] core::error configure(const std::span<const uint8_t> cert_pem,
                                        const std::span<const uint8_t> key_pem) noexcept
    {
        tls::tls_credentials creds{};
        creds.own_cert_pem =
            std::string_view{reinterpret_cast<const char*>(cert_pem.data()), cert_pem.size()};
        creds.own_key_pem =
            std::string_view{reinterpret_cast<const char*>(key_pem.data()), key_pem.size()};
        const core::error cerr = m_mbedtls.set_credentials(creds);
        if (cerr != core::error::ok)
        {
            return cerr;
        }
        return m_mbedtls.bind({m_transport, *this});
    }

    void on_tcp_connected(const tcp::connection_handle handle) noexcept override
    {
        if (m_active && m_handle.valid())
        {
            (void)m_tcp.close(m_nif, m_handle);
        }
        m_mbedtls.reset();
        m_pending_head = 0U;
        m_pending_len = 0U;
        m_handle = handle;
        m_active = true;
        m_transport.set_handle(handle);
        tls::tls_config tcfg{};
        tcfg.verify_peer = false;
        if (m_mbedtls.start_handshake(tcfg) != core::error::ok)
        {
            ++tls_errors;
            close_active();
        }
    }

    void on_tcp_data(const tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (!m_active || handle != m_handle)
        {
            return;
        }
        const core::error ferr = m_mbedtls.feed_ciphertext(data);
        if (ferr != core::error::ok && ferr != core::error::would_block)
        {
            ++tls_errors;
            close_active();
            return;
        }
        flush_pending();
    }

    void on_tcp_closed(const tcp::connection_handle handle,
                       const core::error /*reason*/) noexcept override
    {
        if (!m_active || handle != m_handle)
        {
            return;
        }
        m_active = false;
        m_handle = {};
        m_pending_head = 0U;
        m_pending_len = 0U;
        m_mbedtls.reset();
    }

    void on_tls_connected() noexcept override
    {
        ++handshakes_completed;
    }

    void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
    {
        size_t offset = 0U;
        if (m_pending_len == 0U)
        {
            const core::result<size_t> wr = m_mbedtls.write_plaintext(plaintext);
            if (wr.has_value())
            {
                offset = wr.value();
                echoed_bytes += static_cast<uint32_t>(offset);
            }
            else if (wr.err() != core::error::would_block && wr.err() != core::error::no_buffer)
            {
                ++tls_errors;
                return;
            }
        }
        if (offset < plaintext.size())
        {
            const size_t rem = plaintext.size() - offset;
            if (m_pending_head + m_pending_len + rem > m_pending.size())
            {
                if (m_pending_head > 0U)
                {
                    if (m_pending_len > 0U)
                    {
                        std::memmove(m_pending.data(), m_pending.data() + m_pending_head,
                                     m_pending_len);
                    }
                    m_pending_head = 0U;
                }
            }
            if (m_pending_head + m_pending_len + rem <= m_pending.size())
            {
                std::memcpy(m_pending.data() + m_pending_head + m_pending_len,
                            plaintext.data() + offset, rem);
                m_pending_len += rem;
            }
            else
            {
                ++tls_errors;
            }
        }
    }

    void on_tls_closed(const core::error reason) noexcept override
    {
        if (reason != core::error::ok)
        {
            ++tls_errors;
        }
        close_active();
    }

    void service() noexcept
    {
        if (!m_active)
        {
            return;
        }
        const core::error serr = m_mbedtls.service();
        if (serr != core::error::ok && serr != core::error::would_block)
        {
            ++tls_errors;
            close_active();
            return;
        }
        flush_pending();
    }

private:
    void flush_pending() noexcept
    {
        while (m_active && m_pending_len > 0U && m_mbedtls.state() == tls::tls_state::established)
        {
            const core::result<size_t> wr = m_mbedtls.write_plaintext(
                std::span<const uint8_t>{m_pending.data() + m_pending_head, m_pending_len});
            if (!wr.has_value())
            {
                if (wr.err() != core::error::would_block && wr.err() != core::error::no_buffer)
                {
                    ++tls_errors;
                    close_active();
                }
                break;
            }
            if (wr.value() == 0U)
            {
                break;
            }
            m_pending_head += wr.value();
            m_pending_len -= wr.value();
            echoed_bytes += static_cast<uint32_t>(wr.value());
            if (m_pending_len == 0U)
            {
                m_pending_head = 0U;
            }
        }
    }

    void close_active() noexcept
    {
        if (m_active && m_handle.valid())
        {
            (void)m_tcp.close(m_nif, m_handle);
        }
        m_active = false;
        m_handle = {};
        m_pending_head = 0U;
        m_pending_len = 0U;
        m_mbedtls.reset();
    }

    tcp::tcp_layer& m_tcp;
    netif::network_interface& m_nif;
    tls::tcp_ciphertext_transport m_transport;
    tls::mbedtls_session m_mbedtls{tls::tls_role::server};
    tcp::connection_handle m_handle{};
    bool m_active{false};
    std::array<uint8_t, 8192U> m_pending{};
    size_t m_pending_head{0U};
    size_t m_pending_len{0U};
};

#endif // defined(CHARON_NETLAB_HAS_MBEDTLS)

#endif // defined(CHARON_NETLAB_HAS_MBEDTLS) || defined(CHARON_NETLAB_HAS_WOLFSSL)

} // namespace charon::netlab
