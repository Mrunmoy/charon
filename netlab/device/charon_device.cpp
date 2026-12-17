// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file charon_device.cpp
/// @brief Standalone configurable Charon virtual embedded device over Linux TAP.
///
/// All application traffic under test flows exclusively through Charon's own
/// zero-allocation protocol stack over a Linux TAP interface. Only out-of-band
/// lifecycle/metrics reporting uses standard host file I/O.

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/dhcp/dhcp_client.hpp"
#include "charon/dns/dns_resolver.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/igmp/igmp_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/ipv4/reassembly.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/mdns/mdns_responder.hpp"
#include "charon/mqtt/mqtt_client.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/linux_platform.hpp"
#include "charon/sntp/sntp_client.hpp"
#include "charon/tcp/tcp6_layer.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/udp/udp6_layer.hpp"
#include "charon/udp/udp_layer.hpp"
#include "pattern.hpp"
#include "protocol_workloads.hpp"

#include <arpa/inet.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
#include <string_view>
#include <utility>

namespace
{

// Async-signal-safe termination flag required by POSIX SIGINT/SIGTERM handler.
volatile std::sig_atomic_t g_stop_requested = 0;

void on_signal(const int /*sig*/) noexcept
{
    g_stop_requested = 1;
}

// ── CLI parsing helpers ──────────────────────────────────────────────────────

[[nodiscard]] bool parse_u32(const std::string_view s, uint32_t& out) noexcept
{
    if (s.empty())
    {
        return false;
    }
    uint64_t val = 0U;
    for (const char c : s)
    {
        if (c < '0' || c > '9')
        {
            return false;
        }
        val = val * 10U + static_cast<uint64_t>(c - '0');
        if (val > 0xFFFFFFFFULL)
        {
            return false;
        }
    }
    out = static_cast<uint32_t>(val);
    return true;
}

[[nodiscard]] bool parse_u16(const std::string_view s, uint16_t& out) noexcept
{
    uint32_t v = 0U;
    if (!parse_u32(s, v) || v > 65535U)
    {
        return false;
    }
    out = static_cast<uint16_t>(v);
    return true;
}

[[nodiscard]] bool parse_ipv4(const std::string_view s, charon::netif::ipv4_address& out) noexcept
{
    std::array<uint8_t, 4U> octets{};
    size_t pos = 0U;
    for (size_t i = 0U; i < 4U; ++i)
    {
        const size_t dot = (i < 3U) ? s.find('.', pos) : s.size();
        if (dot == std::string_view::npos || dot == pos)
        {
            return false;
        }
        uint32_t v = 0U;
        if (!parse_u32(s.substr(pos, dot - pos), v) || v > 255U)
        {
            return false;
        }
        octets[i] = static_cast<uint8_t>(v);
        pos = dot + 1U;
    }
    if (pos != s.size() + 1U)
    {
        return false;
    }
    out = charon::netif::ipv4_address::from_octets(octets[0], octets[1], octets[2], octets[3]);
    return true;
}

[[nodiscard]] int hex_val(const char c) noexcept
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F')
    {
        return 10 + (c - 'A');
    }
    return -1;
}

[[nodiscard]] bool parse_mac(const std::string_view s, std::array<uint8_t, 6U>& out) noexcept
{
    if (s.size() != 17U)
    {
        return false;
    }
    for (size_t i = 0U; i < 6U; ++i)
    {
        const size_t off = i * 3U;
        const int hi = hex_val(s[off]);
        const int lo = hex_val(s[off + 1U]);
        if (hi < 0 || lo < 0)
        {
            return false;
        }
        if (i < 5U && s[off + 2U] != ':')
        {
            return false;
        }
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

[[nodiscard]] bool parse_ipv6(const std::string_view s, charon::netif::ipv6_address& out) noexcept
{
    std::array<char, 64U> zbuf{};
    if (s.empty() || s.size() >= zbuf.size())
    {
        return false;
    }
    std::memcpy(zbuf.data(), s.data(), s.size());
    std::array<uint8_t, 16U> raw{};
    if (::inet_pton(AF_INET6, zbuf.data(), raw.data()) != 1)
    {
        return false;
    }
    out = charon::netif::ipv6_address{raw};
    return true;
}

[[nodiscard]] bool parse_ipv4_endpoint(const std::string_view s, charon::netif::ipv4_address& ip,
                                       uint16_t& port) noexcept
{
    const size_t colon = s.find(':');
    if (colon == std::string_view::npos)
    {
        return false;
    }
    return parse_ipv4(s.substr(0U, colon), ip) && parse_u16(s.substr(colon + 1U), port) &&
           port != 0U;
}

[[nodiscard]] bool parse_http_target(const std::string_view s, charon::netif::ipv4_address& ip,
                                     uint16_t& port, std::string_view& host,
                                     std::string_view& path) noexcept
{
    const size_t colon = s.find(':');
    if (colon == std::string_view::npos)
    {
        return false;
    }
    const size_t slash = s.find('/', colon + 1U);
    if (slash == std::string_view::npos)
    {
        return false;
    }
    host = s.substr(0U, slash);
    path = s.substr(slash);
    return parse_ipv4(s.substr(0U, colon), ip) &&
           parse_u16(s.substr(colon + 1U, slash - colon - 1U), port) && port != 0U && !path.empty();
}

[[nodiscard]] bool parse_mdns_service(const std::string_view s, std::string_view& instance,
                                      std::string_view& svc_type, uint16_t& port) noexcept
{
    const size_t c1 = s.find(':');
    if (c1 == std::string_view::npos)
    {
        return false;
    }
    const size_t c2 = s.find(':', c1 + 1U);
    if (c2 == std::string_view::npos)
    {
        return false;
    }
    instance = s.substr(0U, c1);
    svc_type = s.substr(c1 + 1U, c2 - c1 - 1U);
    return !instance.empty() && !svc_type.empty() && parse_u16(s.substr(c2 + 1U), port) &&
           port != 0U;
}

#if defined(CHARON_NETLAB_HAS_MBEDTLS) || defined(CHARON_NETLAB_HAS_WOLFSSL)
[[nodiscard]] bool read_file_bytes(const std::string_view path, std::span<uint8_t> dst,
                                   size_t& out_len) noexcept
{
    std::array<char, 512U> zpath{};
    if (path.empty() || path.size() >= zpath.size())
    {
        return false;
    }
    std::memcpy(zpath.data(), path.data(), path.size());
    FILE* const fp = std::fopen(zpath.data(), "rb");
    if (fp == nullptr)
    {
        return false;
    }
    const size_t n = std::fread(dst.data(), 1U, dst.size(), fp);
    const bool eof_or_ok = (std::ferror(fp) == 0);
    const bool close_ok = (std::fclose(fp) == 0);
    if (!eof_or_ok || !close_ok || n == 0U || n == dst.size())
    {
        return false;
    }
    out_len = n;
    return true;
}
#endif

struct device_config
{
    std::string_view tap_name{"tap0"};
    std::array<uint8_t, 6U> mac{0x02U, 0x43U, 0x48U, 0x00U, 0x00U, 0x01U};
    charon::netif::ipv4_address ipv4{charon::netif::ipv4_address::from_octets(10U, 77U, 0U, 2U)};
    charon::netif::ipv4_address mask{
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U)};
    charon::netif::ipv4_address gateway{charon::netif::ipv4_address::from_octets(10U, 77U, 0U, 1U)};
    bool enable_dhcp{false};
    uint16_t vlan_id{0U};
    bool has_ipv6{false};
    charon::netif::ipv6_address ipv6_global{};
    charon::netif::ipv6_address ipv6_gateway{};
    uint8_t ipv6_prefix{64U};
    uint16_t udp_echo_port{7000U};
    uint16_t tcp_echo_port{7001U};
    uint16_t udp6_echo_port{0U};
    uint16_t tcp6_echo_port{0U};
    bool has_tcp_client{false};
    charon::netif::ipv4_address tcp_client_ip{};
    uint16_t tcp_client_port{0U};
    uint32_t tcp_client_bytes{32768U};
    bool has_dns_server{false};
    charon::netif::ipv4_address dns_server{};
    std::string_view dns_query{};
    std::string_view mdns_host{};
    std::string_view mdns_svc_inst{};
    std::string_view mdns_svc_type{};
    uint16_t mdns_svc_port{0U};
    bool has_sntp{false};
    charon::netif::ipv4_address sntp_ip{};
    uint16_t sntp_port{charon::sntp::k_server_port};
    bool has_http_get{false};
    charon::netif::ipv4_address http_ip{};
    uint16_t http_port{0U};
    std::string_view http_host{};
    std::string_view http_path{};
    bool has_mqtt{false};
    charon::netif::ipv4_address mqtt_ip{};
    uint16_t mqtt_port{1883U};
    bool has_tls_echo{false};
    charon::netif::ipv4_address tls_ip{};
    uint16_t tls_port{0U};
    std::string_view tls_backend{"mbedtls"};
    std::string_view tls_sni{};
    std::string_view tls_ca_path{};
    uint32_t tls_bytes{4096U};
    uint16_t tls_server_port{0U};
    std::string_view tls_cert_path{};
    std::string_view tls_key_path{};
    uint32_t seed{0xC0FFEE01U};
    uint32_t duration_ms{0U};
    std::string_view ready_file{};
    std::string_view metrics_out{};
};

using charon::netlab::pattern_byte;

// ── UDP Echo Workload ────────────────────────────────────────────────────────

class udp_echo_workload final : public charon::udp::datagram_observer
{
public:
    udp_echo_workload(charon::udp::udp_layer& udp, charon::netif::network_interface& nif) noexcept
        : m_udp(udp)
        , m_nif(nif)
    {
    }

    uint64_t rx_datagrams{0U};
    uint64_t rx_bytes{0U};
    uint64_t tx_datagrams{0U};
    uint64_t tx_errors{0U};

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        ++rx_datagrams;
        rx_bytes += payload.size();
        const charon::core::error err =
            m_udp.send(m_nif, {info.dst_port, info.src_ip, info.src_port}, payload);
        if (err == charon::core::error::ok)
        {
            ++tx_datagrams;
        }
        else
        {
            ++tx_errors;
        }
    }

private:
    charon::udp::udp_layer& m_udp;
    charon::netif::network_interface& m_nif;
};

// ── TCP Multi-Connection Backpressure-Safe Echo Server ───────────────────────

class tcp_echo_workload final : public charon::tcp::tcp_observer
{
public:
    static constexpr size_t k_max_conns = 8U;
    // 3 * k_rx_window_size = 24 KiB/conn (192 KiB total across 8 slots with default 8 KiB window).
    static constexpr size_t k_pending_cap = 3U * charon::tcp::tcp_layer::k_rx_window_size;
    static constexpr size_t k_pause_threshold =
        k_pending_cap - charon::tcp::tcp_layer::k_rx_window_size;
    static constexpr size_t k_resume_threshold = charon::tcp::tcp_layer::k_rx_window_size;
    static_assert(k_pause_threshold - k_resume_threshold >=
                      charon::tcp::tcp_layer::k_rx_window_size,
                  "Hysteresis band must be at least one TCP receive window");

    tcp_echo_workload(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
    {
    }

    uint64_t accepted_conns{0U};
    uint64_t closed_conns{0U};
    uint64_t rx_bytes{0U};
    uint64_t tx_bytes{0U};
    uint64_t overflow_drops{0U};
    uint64_t slot_exhausted{0U};
    uint64_t send_errors{0U};
    uint64_t pause_errors{0U};

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        ++accepted_conns;
        slot* const s = alloc_slot(handle);
        if (s == nullptr)
        {
            ++slot_exhausted;
            const charon::core::error aerr = m_tcp.abort(m_nif, handle);
            if (aerr != charon::core::error::ok)
            {
                ++m_close_errors;
            }
            return;
        }
        s->in_use = true;
        s->handle = handle;
        s->head = 0U;
        s->len = 0U;
        s->peer_closed = false;
        s->rx_paused = false;
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        rx_bytes += data.size();
        slot* const s = find_slot(handle);
        if (s == nullptr)
        {
            return;
        }

        size_t off = 0U;
        if (s->len == 0U)
        {
            const charon::core::result<size_t> sent = m_tcp.send(m_nif, handle, data);
            if (sent.has_value())
            {
                off = sent.value();
                tx_bytes += off;
            }
            else if (sent.err() != charon::core::error::would_block &&
                     sent.err() != charon::core::error::no_buffer)
            {
                ++send_errors;
                const charon::core::error aerr = m_tcp.abort(m_nif, handle);
                if (aerr != charon::core::error::ok)
                {
                    ++m_close_errors;
                }
                s->in_use = false;
                return;
            }
        }

        const size_t rem = data.size() - off;
        if (rem > 0U)
        {
            const size_t free_sp = k_pending_cap - s->len;
            const size_t to_buf = std::min(rem, free_sp);
            if (to_buf < rem)
            {
                overflow_drops += (rem - to_buf);
            }
            if (to_buf > 0U)
            {
                const size_t tail = (s->head + s->len) % k_pending_cap;
                const size_t first = std::min(to_buf, k_pending_cap - tail);
                std::memcpy(s->buf.data() + tail, data.data() + off, first);
                if (to_buf > first)
                {
                    std::memcpy(s->buf.data(), data.data() + off + first, to_buf - first);
                }
                s->len += to_buf;
            }
        }

        if (s->len > 0U)
        {
            flush_slot(*s);
        }

        if (!s->rx_paused && s->len >= k_pause_threshold)
        {
            if (m_tcp.set_recv_paused(m_nif, handle, true) == charon::core::error::ok)
            {
                s->rx_paused = true;
            }
            else
            {
                ++pause_errors;
            }
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error reason) noexcept override
    {
        ++closed_conns;
        slot* const s = find_slot(handle);
        if (s == nullptr)
        {
            return;
        }
        if (reason == charon::core::error::ok)
        {
            s->peer_closed = true;
            flush_slot(*s);
            if (s->in_use && s->len == 0U)
            {
                const charon::core::error cerr = m_tcp.close(m_nif, handle);
                if (cerr != charon::core::error::ok)
                {
                    ++m_close_errors;
                }
                s->in_use = false;
            }
        }
        else
        {
            s->in_use = false;
        }
    }

    void service() noexcept
    {
        for (slot& s : m_slots)
        {
            if (!s.in_use)
            {
                continue;
            }
            flush_slot(s);
            if (s.in_use && s.peer_closed && s.len == 0U)
            {
                const charon::core::error cerr = m_tcp.close(m_nif, s.handle);
                if (cerr != charon::core::error::ok)
                {
                    ++m_close_errors;
                }
                s.in_use = false;
            }
        }
    }

    [[nodiscard]] uint64_t close_errors() const noexcept
    {
        return m_close_errors;
    }

private:
    struct slot
    {
        bool in_use{false};
        bool peer_closed{false};
        bool rx_paused{false};
        charon::tcp::connection_handle handle{};
        std::array<uint8_t, k_pending_cap> buf{};
        size_t head{0U};
        size_t len{0U};
    };

    [[nodiscard]] slot* find_slot(const charon::tcp::connection_handle h) noexcept
    {
        for (slot& s : m_slots)
        {
            if (s.in_use && s.handle.index == h.index && s.handle.generation == h.generation)
            {
                return &s;
            }
        }
        return nullptr;
    }

    [[nodiscard]] slot* alloc_slot(const charon::tcp::connection_handle h) noexcept
    {
        slot* existing = find_slot(h);
        if (existing != nullptr)
        {
            return existing;
        }
        for (slot& s : m_slots)
        {
            if (!s.in_use)
            {
                return &s;
            }
        }
        return nullptr;
    }

    void flush_slot(slot& s) noexcept
    {
        while (s.len > 0U)
        {
            const size_t contig = std::min(s.len, k_pending_cap - s.head);
            const charon::core::result<size_t> sent = m_tcp.send(
                m_nif, s.handle, std::span<const uint8_t>{s.buf.data() + s.head, contig});
            if (!sent.has_value())
            {
                if (sent.err() != charon::core::error::would_block &&
                    sent.err() != charon::core::error::no_buffer)
                {
                    ++send_errors;
                    const charon::core::error aerr = m_tcp.abort(m_nif, s.handle);
                    if (aerr != charon::core::error::ok)
                    {
                        ++m_close_errors;
                    }
                    s.in_use = false;
                }
                break;
            }
            if (sent.value() == 0U)
            {
                break;
            }
            s.head = (s.head + sent.value()) % k_pending_cap;
            s.len -= sent.value();
            tx_bytes += sent.value();
        }
        if (s.in_use && s.rx_paused && s.len <= k_resume_threshold)
        {
            if (m_tcp.set_recv_paused(m_nif, s.handle, false) == charon::core::error::ok)
            {
                s.rx_paused = false;
            }
            else
            {
                ++pause_errors;
            }
        }
    }

    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    std::array<slot, k_max_conns> m_slots{};
    uint64_t m_close_errors{0U};
};

// ── Outbound TCP Client Verification Workload ────────────────────────────────

class tcp_client_workload final : public charon::tcp::tcp_observer
{
public:
    tcp_client_workload(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif,
                        const uint32_t seed, const uint32_t target_bytes) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
        , m_seed(seed)
        , m_target_bytes(target_bytes)
    {
    }

    bool connected{false};
    bool done{false};
    bool failed{false};
    uint32_t sent_bytes{0U};
    uint32_t verified_bytes{0U};
    uint32_t mismatch_count{0U};

    [[nodiscard]] charon::core::error start(const charon::netif::ipv4_address ip,
                                            const uint16_t port) noexcept
    {
        const charon::core::result<charon::tcp::connection_handle> res =
            m_tcp.connect(m_nif, {ip, port, 0U, *this});
        if (!res.has_value())
        {
            failed = true;
            return res.err();
        }
        m_handle = res.value();
        return charon::core::error::ok;
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        m_handle = handle;
        connected = true;
        pump_tx();
    }

    void on_tcp_data(const charon::tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        for (const uint8_t b : data)
        {
            const uint8_t expected = pattern_byte(m_seed, verified_bytes);
            if (b != expected)
            {
                ++mismatch_count;
                failed = true;
            }
            ++verified_bytes;
        }
        if (verified_bytes >= m_target_bytes && !m_close_sent)
        {
            m_close_sent = true;
            const charon::core::error cerr = m_tcp.close(m_nif, m_handle);
            if (cerr != charon::core::error::ok)
            {
                failed = true;
            }
            done = true;
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle /*handle*/,
                       const charon::core::error reason) noexcept override
    {
        if (reason != charon::core::error::ok || verified_bytes < m_target_bytes)
        {
            failed = true;
        }
        done = true;
    }

    void service() noexcept
    {
        if (connected && !done && sent_bytes < m_target_bytes)
        {
            pump_tx();
        }
    }

private:
    void pump_tx() noexcept
    {
        std::array<uint8_t, 1024U> chunk{};
        while (sent_bytes < m_target_bytes)
        {
            const size_t n =
                std::min(chunk.size(), static_cast<size_t>(m_target_bytes - sent_bytes));
            for (size_t i = 0U; i < n; ++i)
            {
                chunk[i] = pattern_byte(m_seed, sent_bytes + static_cast<uint32_t>(i));
            }
            const charon::core::result<size_t> res =
                m_tcp.send(m_nif, m_handle, std::span<const uint8_t>{chunk.data(), n});
            if (!res.has_value())
            {
                if (res.err() != charon::core::error::would_block &&
                    res.err() != charon::core::error::no_buffer)
                {
                    failed = true;
                    done = true;
                }
                break;
            }
            if (res.value() == 0U)
            {
                break;
            }
            sent_bytes += static_cast<uint32_t>(res.value());
        }
    }

    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    charon::tcp::connection_handle m_handle{};
    uint32_t m_seed{0U};
    uint32_t m_target_bytes{0U};
    bool m_close_sent{false};
};

// ── CLI parser & out-of-band file helpers ────────────────────────────────────

[[nodiscard]] bool parse_args(const int argc, char* const* const argv, device_config& cfg) noexcept
{
    for (int i = 1; i < argc; ++i)
    {
        const std::string_view arg{argv[i]};
        auto need_val = [&](std::string_view& val) -> bool
        {
            if (i + 1 >= argc)
            {
                return false;
            }
            val = std::string_view{argv[++i]};
            return true;
        };

        std::string_view val{};
        if (arg == "--tap")
        {
            if (!need_val(cfg.tap_name))
            {
                return false;
            }
        }
        else if (arg == "--mac")
        {
            if (!need_val(val) || !parse_mac(val, cfg.mac))
            {
                return false;
            }
        }
        else if (arg == "--ipv4")
        {
            if (!need_val(val) || !parse_ipv4(val, cfg.ipv4))
            {
                return false;
            }
        }
        else if (arg == "--mask")
        {
            if (!need_val(val) || !parse_ipv4(val, cfg.mask))
            {
                return false;
            }
        }
        else if (arg == "--gateway")
        {
            if (!need_val(val) || !parse_ipv4(val, cfg.gateway))
            {
                return false;
            }
        }
        else if (arg == "--udp-echo-port")
        {
            if (!need_val(val) || !parse_u16(val, cfg.udp_echo_port))
            {
                return false;
            }
        }
        else if (arg == "--tcp-echo-port")
        {
            if (!need_val(val) || !parse_u16(val, cfg.tcp_echo_port))
            {
                return false;
            }
        }
        else if (arg == "--tcp-client")
        {
            if (!need_val(val) || !parse_ipv4_endpoint(val, cfg.tcp_client_ip, cfg.tcp_client_port))
            {
                return false;
            }
            cfg.has_tcp_client = true;
        }
        else if (arg == "--tcp-client-bytes")
        {
            if (!need_val(val) || !parse_u32(val, cfg.tcp_client_bytes))
            {
                return false;
            }
        }
        else if (arg == "--seed")
        {
            if (!need_val(val) || !parse_u32(val, cfg.seed))
            {
                return false;
            }
        }
        else if (arg == "--duration-ms")
        {
            if (!need_val(val) || !parse_u32(val, cfg.duration_ms))
            {
                return false;
            }
        }
        else if (arg == "--ready-file")
        {
            if (!need_val(cfg.ready_file))
            {
                return false;
            }
        }
        else if (arg == "--dhcp")
        {
            cfg.enable_dhcp = true;
        }
        else if (arg == "--vlan")
        {
            if (!need_val(val) || !parse_u16(val, cfg.vlan_id) || cfg.vlan_id == 0U ||
                cfg.vlan_id > 4094U)
            {
                return false;
            }
        }
        else if (arg == "--ipv6")
        {
            if (!need_val(val) || !parse_ipv6(val, cfg.ipv6_global))
            {
                return false;
            }
            cfg.has_ipv6 = true;
        }
        else if (arg == "--ipv6-gateway")
        {
            if (!need_val(val) || !parse_ipv6(val, cfg.ipv6_gateway))
            {
                return false;
            }
        }
        else if (arg == "--ipv6-prefix")
        {
            uint16_t pfx = 0U;
            if (!need_val(val) || !parse_u16(val, pfx) || pfx > 128U)
            {
                return false;
            }
            cfg.ipv6_prefix = static_cast<uint8_t>(pfx);
        }
        else if (arg == "--udp6-echo-port")
        {
            if (!need_val(val) || !parse_u16(val, cfg.udp6_echo_port))
            {
                return false;
            }
        }
        else if (arg == "--tcp6-echo-port")
        {
            if (!need_val(val) || !parse_u16(val, cfg.tcp6_echo_port))
            {
                return false;
            }
        }
        else if (arg == "--dns-server")
        {
            if (!need_val(val) || !parse_ipv4(val, cfg.dns_server))
            {
                return false;
            }
            cfg.has_dns_server = true;
        }
        else if (arg == "--dns-query")
        {
            if (!need_val(cfg.dns_query) || cfg.dns_query.empty())
            {
                return false;
            }
        }
        else if (arg == "--mdns-host")
        {
            if (!need_val(cfg.mdns_host) || cfg.mdns_host.empty())
            {
                return false;
            }
        }
        else if (arg == "--mdns-service")
        {
            if (!need_val(val) ||
                !parse_mdns_service(val, cfg.mdns_svc_inst, cfg.mdns_svc_type, cfg.mdns_svc_port))
            {
                return false;
            }
        }
        else if (arg == "--sntp-server")
        {
            if (!need_val(val))
            {
                return false;
            }
            if (val.find(':') != std::string_view::npos)
            {
                if (!parse_ipv4_endpoint(val, cfg.sntp_ip, cfg.sntp_port))
                {
                    return false;
                }
            }
            else if (!parse_ipv4(val, cfg.sntp_ip))
            {
                return false;
            }
            cfg.has_sntp = true;
        }
        else if (arg == "--http-get")
        {
            if (!need_val(val) ||
                !parse_http_target(val, cfg.http_ip, cfg.http_port, cfg.http_host, cfg.http_path))
            {
                return false;
            }
            cfg.has_http_get = true;
        }
        else if (arg == "--mqtt-broker")
        {
            if (!need_val(val) || !parse_ipv4_endpoint(val, cfg.mqtt_ip, cfg.mqtt_port))
            {
                return false;
            }
            cfg.has_mqtt = true;
        }
        else if (arg == "--tls-echo")
        {
            if (!need_val(val) || !parse_ipv4_endpoint(val, cfg.tls_ip, cfg.tls_port))
            {
                return false;
            }
            cfg.has_tls_echo = true;
        }
        else if (arg == "--tls-backend")
        {
            if (!need_val(cfg.tls_backend))
            {
                return false;
            }
        }
        else if (arg == "--tls-sni")
        {
            if (!need_val(cfg.tls_sni))
            {
                return false;
            }
        }
        else if (arg == "--tls-ca")
        {
            if (!need_val(cfg.tls_ca_path))
            {
                return false;
            }
        }
        else if (arg == "--tls-bytes")
        {
            if (!need_val(val) || !parse_u32(val, cfg.tls_bytes))
            {
                return false;
            }
        }
        else if (arg == "--tls-server")
        {
            if (!need_val(val) || !parse_u16(val, cfg.tls_server_port))
            {
                return false;
            }
        }
        else if (arg == "--tls-cert")
        {
            if (!need_val(cfg.tls_cert_path))
            {
                return false;
            }
        }
        else if (arg == "--tls-key")
        {
            if (!need_val(cfg.tls_key_path))
            {
                return false;
            }
        }
        else if (arg == "--metrics-out")
        {
            if (!need_val(cfg.metrics_out))
            {
                return false;
            }
        }
        else
        {
            std::fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool write_ready_file(const std::string_view path) noexcept
{
    if (path.empty())
    {
        return true;
    }
    std::array<char, 512U> zpath{};
    if (path.size() >= zpath.size())
    {
        std::fprintf(stderr, "charon_device: ready-file path too long\n");
        return false;
    }
    std::memcpy(zpath.data(), path.data(), path.size());
    FILE* const fp = std::fopen(zpath.data(), "wb");
    if (fp == nullptr)
    {
        std::fprintf(stderr, "charon_device: failed to open ready-file '%s': %s\n", zpath.data(),
                     std::strerror(errno));
        return false;
    }
    const bool write_ok = (std::fputs("ready\n", fp) >= 0);
    const bool close_ok = (std::fclose(fp) == 0);
    if (!write_ok || !close_ok)
    {
        std::fprintf(stderr, "charon_device: failed to write ready-file '%s'\n", zpath.data());
        return false;
    }
    return true;
}

struct device_runtime_metrics
{
    uint64_t elapsed_ms{0U};
    uint64_t rx_frames{0U};
    uint64_t rx_errors{0U};
    uint64_t arp_service_errors{0U};
    uint64_t tcp_service_errors{0U};
    uint64_t icmpv6_service_errors{0U};
    uint64_t tcp6_service_errors{0U};
    uint64_t igmp_service_errors{0U};
    uint64_t dhcp_service_errors{0U};
    uint64_t dns_service_errors{0U};
    uint64_t sntp_service_errors{0U};
    uint64_t mqtt_service_errors{0U};
    size_t pool_capacity{0U};
    size_t pool_available_end{0U};
    size_t pool_min_available{0U};
    size_t tcp_active_end{0U};
    size_t tcp6_active_end{0U};
    size_t udp_bound_end{0U};
    size_t udp6_bound_end{0U};
    size_t arp_entries_end{0U};
    size_t arp_pending_end{0U};
    size_t dns_cache_end{0U};
    size_t dns_pending_end{0U};
    size_t reassembly_active_end{0U};
    bool rss_valid{false};
    uint64_t rss_kib{0U};
};

[[nodiscard]] charon::core::result<uint64_t> read_self_rss_kib() noexcept
{
    FILE* const fp = std::fopen("/proc/self/statm", "rb");
    if (fp == nullptr)
    {
        return charon::core::error::io_error;
    }
    unsigned long long vm_pages = 0ULL;
    unsigned long long rss_pages = 0ULL;
    const int matched = std::fscanf(fp, "%llu %llu", &vm_pages, &rss_pages);
    const bool closed = (std::fclose(fp) == 0);
    if (!closed || matched != 2)
    {
        return charon::core::error::io_error;
    }
    const long page_sz = ::sysconf(_SC_PAGESIZE);
    if (page_sz <= 0)
    {
        return charon::core::error::io_error;
    }
    return (static_cast<uint64_t>(rss_pages) * static_cast<uint64_t>(page_sz)) / 1024U;
}

struct device_metrics_view
{
    const charon::eth::ethernet_stats& eth_st;
    const charon::ipv4::ipv4_stats& ip_st;
    const charon::icmp::icmp_stats& icmp_st;
    const udp_echo_workload& udp_echo;
    const tcp_echo_workload& tcp_echo;
    const charon::tcp::tcp_stats& tcp_st;
    const tcp_client_workload& tcp_client;
    const charon::ipv6::ipv6_stats& ipv6_st;
    const charon::icmpv6::icmpv6_stats& icmpv6_st;
    const charon::netlab::udp6_echo_workload& udp6_echo;
    const charon::netlab::tcp6_echo_workload& tcp6_echo;
    const charon::tcp::tcp_stats& tcp6_st;
    const charon::netlab::dhcp_workload_observer& dhcp_obs;
    const charon::dhcp::dhcp_stats& dhcp_st;
    const charon::netlab::dns_workload_observer& dns_obs;
    const charon::dns::dns_stats& dns_st;
    const charon::igmp::igmp_stats& igmp_st;
    const charon::mdns::mdns_stats& mdns_st;
    const charon::netlab::sntp_workload_observer& sntp_obs;
    const charon::netlab::http_get_workload& http_w;
    const charon::netlab::mqtt_echo_workload& mqtt_w;
    bool tls_compiled{false};
    bool tls_done{false};
    bool tls_ok{false};
    bool tls_handshake{false};
    charon::core::error tls_err{charon::core::error::ok};
    uint32_t tls_verified_bytes{0U};
    uint32_t tls_mismatch_count{0U};
    uint32_t tls_close_errors{0U};
};

[[nodiscard]] bool format_ipv4_str(const charon::netif::ipv4_address addr,
                                   std::span<char> out) noexcept
{
    const uint32_t v = addr.value;
    const int written = std::snprintf(
        out.data(), out.size(), "%u.%u.%u.%u", static_cast<unsigned>((v >> 24U) & 0xFFU),
        static_cast<unsigned>((v >> 16U) & 0xFFU), static_cast<unsigned>((v >> 8U) & 0xFFU),
        static_cast<unsigned>(v & 0xFFU));
    return written > 0 && static_cast<size_t>(written) < out.size();
}

[[nodiscard]] bool write_metrics(const std::string_view path, const device_config& cfg,
                                 const device_runtime_metrics& rt,
                                 const device_metrics_view& mv) noexcept
{
    if (path.empty())
    {
        return true;
    }
    std::array<char, 512U> zpath{};
    if (path.size() >= zpath.size())
    {
        std::fprintf(stderr, "charon_device: metrics-out path too long\n");
        return false;
    }
    std::memcpy(zpath.data(), path.data(), path.size());

    std::array<char, 20U> dhcp_ip_str{};
    std::array<char, 20U> dns_ip_str{};
    if (!format_ipv4_str(mv.dhcp_obs.last_lease.address, dhcp_ip_str) ||
        !format_ipv4_str(mv.dns_obs.resolved_ip, dns_ip_str))
    {
        std::fprintf(stderr, "charon_device: failed to format IPv4 address for metrics\n");
        return false;
    }

    FILE* const fp = std::fopen(zpath.data(), "wb");
    if (fp == nullptr)
    {
        std::fprintf(stderr, "charon_device: failed to open metrics-out '%s': %s\n", zpath.data(),
                     std::strerror(errno));
        return false;
    }

    const uint64_t proto_service_errors = rt.icmpv6_service_errors + rt.tcp6_service_errors +
                                          rt.igmp_service_errors + rt.dhcp_service_errors +
                                          rt.dns_service_errors + rt.sntp_service_errors +
                                          rt.mqtt_service_errors;

    std::array<char, 24U> rss_str{};
    if (rt.rss_valid)
    {
        const int rn = std::snprintf(rss_str.data(), rss_str.size(), "%llu",
                                     static_cast<unsigned long long>(rt.rss_kib));
        if (rn <= 0 || static_cast<size_t>(rn) >= rss_str.size())
        {
            std::memcpy(rss_str.data(), "null", 5U);
        }
    }
    else
    {
        std::memcpy(rss_str.data(), "null", 5U);
    }

    const int n = std::fprintf(
        fp,
        "{\n"
        "  \"elapsed_ms\": %llu,\n"
        "  \"rx_frames\": %llu,\n"
        "  \"rx_errors\": %llu,\n"
        "  \"arp_service_errors\": %llu,\n"
        "  \"tcp_service_errors\": %llu,\n"
        "  \"proto_service_errors\": %llu,\n"
        "  \"service_errors_by_proto\": {\n"
        "    \"icmpv6\": %llu,\n"
        "    \"tcp6\": %llu,\n"
        "    \"igmp\": %llu,\n"
        "    \"dhcp\": %llu,\n"
        "    \"dns\": %llu,\n"
        "    \"sntp\": %llu,\n"
        "    \"mqtt\": %llu\n"
        "  },\n"
        "  \"pool_capacity\": %zu,\n"
        "  \"pool_available_end\": %zu,\n"
        "  \"pool_min_available\": %zu,\n"
        "  \"eth\": {\n"
        "    \"rx_dispatched\": %u,\n"
        "    \"rx_filtered\": %u,\n"
        "    \"tx_sent\": %u,\n"
        "    \"vlan_id\": %u\n"
        "  },\n"
        "  \"ipv4\": {\n"
        "    \"rx_dispatched\": %u,\n"
        "    \"rx_reassembled\": %u,\n"
        "    \"rx_fragments_dropped\": %u,\n"
        "    \"tx_sent\": %u,\n"
        "    \"tx_fragments\": %u,\n"
        "    \"tx_errors\": %u\n"
        "  },\n"
        "  \"icmp\": {\n"
        "    \"rx_echo_requests\": %u,\n"
        "    \"tx_echo_replies\": %u,\n"
        "    \"tx_errors\": %u\n"
        "  },\n"
        "  \"udp_echo\": {\n"
        "    \"rx_datagrams\": %llu,\n"
        "    \"rx_bytes\": %llu,\n"
        "    \"tx_datagrams\": %llu,\n"
        "    \"tx_errors\": %llu\n"
        "  },\n"
        "  \"tcp_echo\": {\n"
        "    \"accepted_conns\": %llu,\n"
        "    \"closed_conns\": %llu,\n"
        "    \"rx_bytes\": %llu,\n"
        "    \"tx_bytes\": %llu,\n"
        "    \"overflow_drops\": %llu,\n"
        "    \"slot_exhausted\": %llu,\n"
        "    \"send_errors\": %llu,\n"
        "    \"pause_errors\": %llu,\n"
        "    \"close_errors\": %llu\n"
        "  },\n"
        "  \"tcp_stats\": {\n"
        "    \"rx_segments\": %u,\n"
        "    \"tx_segments\": %u,\n"
        "    \"tx_retransmits\": %u,\n"
        "    \"rx_bad_checksum\": %u\n"
        "  },\n"
        "  \"tcp_client\": {\n"
        "    \"enabled\": %s,\n"
        "    \"connected\": %s,\n"
        "    \"done\": %s,\n"
        "    \"failed\": %s,\n"
        "    \"sent_bytes\": %u,\n"
        "    \"verified_bytes\": %u,\n"
        "    \"mismatch_count\": %u\n"
        "  },\n"
        "  \"ipv6\": {\n"
        "    \"rx_dispatched\": %u,\n"
        "    \"tx_sent\": %u,\n"
        "    \"tx_queued_ndp\": %u,\n"
        "    \"tx_errors\": %u\n"
        "  },\n"
        "  \"icmpv6\": {\n"
        "    \"rx_echo_requests\": %u,\n"
        "    \"tx_echo_replies\": %u,\n"
        "    \"rx_ns\": %u,\n"
        "    \"tx_na\": %u,\n"
        "    \"rx_na\": %u,\n"
        "    \"tx_ns\": %u\n"
        "  },\n"
        "  \"udp6_echo\": {\n"
        "    \"rx_datagrams\": %llu,\n"
        "    \"tx_datagrams\": %llu,\n"
        "    \"tx_errors\": %llu\n"
        "  },\n"
        "  \"tcp6_echo\": {\n"
        "    \"accepted_conns\": %llu,\n"
        "    \"rx_bytes\": %llu,\n"
        "    \"tx_bytes\": %llu,\n"
        "    \"overflow_drops\": %llu,\n"
        "    \"pause_errors\": %llu,\n"
        "    \"close_errors\": %llu,\n"
        "    \"rx_bad_checksum\": %u\n"
        "  },\n"
        "  \"dhcp\": {\n"
        "    \"enabled\": %s,\n"
        "    \"bound\": %s,\n"
        "    \"assigned_ip\": \"%s\",\n"
        "    \"rx_offer\": %u,\n"
        "    \"rx_ack\": %u\n"
        "  },\n"
        "  \"dns\": {\n"
        "    \"enabled\": %s,\n"
        "    \"done\": %s,\n"
        "    \"status\": \"%s\",\n"
        "    \"resolved_ip\": \"%s\",\n"
        "    \"address_count\": %u,\n"
        "    \"rx_valid\": %u\n"
        "  },\n"
        "  \"igmp\": {\n"
        "    \"tx_reports\": %u,\n"
        "    \"tx_leaves\": %u\n"
        "  },\n"
        "  \"mdns\": {\n"
        "    \"rx_queries\": %u,\n"
        "    \"tx_responses\": %u,\n"
        "    \"tx_errors\": %u\n"
        "  },\n"
        "  \"sntp\": {\n"
        "    \"enabled\": %s,\n"
        "    \"done\": %s,\n"
        "    \"synced\": %s,\n"
        "    \"unix_time_ms\": %llu,\n"
        "    \"rtt_ms\": %u,\n"
        "    \"stratum\": %u\n"
        "  },\n"
        "  \"http\": {\n"
        "    \"enabled\": %s,\n"
        "    \"done\": %s,\n"
        "    \"ok\": %s,\n"
        "    \"status_code\": %u,\n"
        "    \"body_bytes\": %zu,\n"
        "    \"body_fnv1a\": %u,\n"
        "    \"close_errors\": %u\n"
        "  },\n"
        "  \"mqtt\": {\n"
        "    \"enabled\": %s,\n"
        "    \"done\": %s,\n"
        "    \"ok\": %s,\n"
        "    \"connected\": %s,\n"
        "    \"subscribed\": %s,\n"
        "    \"published\": %s,\n"
        "    \"received_match\": %s,\n"
        "    \"disconnect_errors\": %u\n"
        "  },\n"
        "  \"tls\": {\n"
        "    \"enabled\": %s,\n"
        "    \"compiled\": %s,\n"
        "    \"done\": %s,\n"
        "    \"ok\": %s,\n"
        "    \"handshake_complete\": %s,\n"
        "    \"error\": \"%s\",\n"
        "    \"verified_bytes\": %u,\n"
        "    \"mismatch_count\": %u,\n"
        "    \"close_errors\": %u\n"
        "  },\n"
        "  \"resources\": {\n"
        "    \"tcp_active_end\": %zu,\n"
        "    \"tcp6_active_end\": %zu,\n"
        "    \"udp_bound_end\": %zu,\n"
        "    \"udp6_bound_end\": %zu,\n"
        "    \"arp_entries_end\": %zu,\n"
        "    \"arp_pending_end\": %zu,\n"
        "    \"dns_cache_end\": %zu,\n"
        "    \"dns_pending_end\": %zu,\n"
        "    \"reassembly_active_end\": %zu,\n"
        "    \"rss_kib\": %s\n"
        "  }\n"
        "}\n",
        static_cast<unsigned long long>(rt.elapsed_ms),
        static_cast<unsigned long long>(rt.rx_frames),
        static_cast<unsigned long long>(rt.rx_errors),
        static_cast<unsigned long long>(rt.arp_service_errors),
        static_cast<unsigned long long>(rt.tcp_service_errors),
        static_cast<unsigned long long>(proto_service_errors),
        static_cast<unsigned long long>(rt.icmpv6_service_errors),
        static_cast<unsigned long long>(rt.tcp6_service_errors),
        static_cast<unsigned long long>(rt.igmp_service_errors),
        static_cast<unsigned long long>(rt.dhcp_service_errors),
        static_cast<unsigned long long>(rt.dns_service_errors),
        static_cast<unsigned long long>(rt.sntp_service_errors),
        static_cast<unsigned long long>(rt.mqtt_service_errors), rt.pool_capacity,
        rt.pool_available_end, rt.pool_min_available, mv.eth_st.rx_dispatched,
        mv.eth_st.rx_filtered, mv.eth_st.tx_sent, static_cast<unsigned>(cfg.vlan_id),
        mv.ip_st.rx_dispatched, mv.ip_st.rx_reassembled, mv.ip_st.rx_fragments_dropped,
        mv.ip_st.tx_sent, mv.ip_st.tx_fragments, mv.ip_st.tx_errors, mv.icmp_st.rx_echo_requests,
        mv.icmp_st.tx_echo_replies, mv.icmp_st.tx_errors,
        static_cast<unsigned long long>(mv.udp_echo.rx_datagrams),
        static_cast<unsigned long long>(mv.udp_echo.rx_bytes),
        static_cast<unsigned long long>(mv.udp_echo.tx_datagrams),
        static_cast<unsigned long long>(mv.udp_echo.tx_errors),
        static_cast<unsigned long long>(mv.tcp_echo.accepted_conns),
        static_cast<unsigned long long>(mv.tcp_echo.closed_conns),
        static_cast<unsigned long long>(mv.tcp_echo.rx_bytes),
        static_cast<unsigned long long>(mv.tcp_echo.tx_bytes),
        static_cast<unsigned long long>(mv.tcp_echo.overflow_drops),
        static_cast<unsigned long long>(mv.tcp_echo.slot_exhausted),
        static_cast<unsigned long long>(mv.tcp_echo.send_errors),
        static_cast<unsigned long long>(mv.tcp_echo.pause_errors),
        static_cast<unsigned long long>(mv.tcp_echo.close_errors()), mv.tcp_st.rx_segments,
        mv.tcp_st.tx_segments, mv.tcp_st.tx_retransmits, mv.tcp_st.rx_bad_checksum,
        cfg.has_tcp_client ? "true" : "false", mv.tcp_client.connected ? "true" : "false",
        mv.tcp_client.done ? "true" : "false", mv.tcp_client.failed ? "true" : "false",
        mv.tcp_client.sent_bytes, mv.tcp_client.verified_bytes, mv.tcp_client.mismatch_count,
        mv.ipv6_st.rx_dispatched, mv.ipv6_st.tx_sent, mv.ipv6_st.tx_queued_ndp,
        mv.ipv6_st.tx_errors, mv.icmpv6_st.rx_echo_requests, mv.icmpv6_st.tx_echo_replies,
        mv.icmpv6_st.rx_ns, mv.icmpv6_st.tx_na, mv.icmpv6_st.rx_na, mv.icmpv6_st.tx_ns,
        static_cast<unsigned long long>(mv.udp6_echo.rx_datagrams),
        static_cast<unsigned long long>(mv.udp6_echo.tx_datagrams),
        static_cast<unsigned long long>(mv.udp6_echo.tx_errors),
        static_cast<unsigned long long>(mv.tcp6_echo.accepted_conns),
        static_cast<unsigned long long>(mv.tcp6_echo.rx_bytes),
        static_cast<unsigned long long>(mv.tcp6_echo.tx_bytes),
        static_cast<unsigned long long>(mv.tcp6_echo.overflow_drops),
        static_cast<unsigned long long>(mv.tcp6_echo.pause_errors),
        static_cast<unsigned long long>(mv.tcp6_echo.close_errors), mv.tcp6_st.rx_bad_checksum,
        cfg.enable_dhcp ? "true" : "false", mv.dhcp_obs.bound ? "true" : "false",
        dhcp_ip_str.data(), mv.dhcp_st.rx_offer, mv.dhcp_st.rx_ack,
        !cfg.dns_query.empty() ? "true" : "false", mv.dns_obs.done ? "true" : "false",
        charon::core::to_string(mv.dns_obs.status).data(), dns_ip_str.data(),
        static_cast<unsigned>(mv.dns_obs.address_count), mv.dns_st.rx_valid, mv.igmp_st.tx_reports,
        mv.igmp_st.tx_leaves, mv.mdns_st.rx_queries, mv.mdns_st.tx_responses, mv.mdns_st.tx_errors,
        cfg.has_sntp ? "true" : "false", mv.sntp_obs.done ? "true" : "false",
        mv.sntp_obs.synced ? "true" : "false",
        static_cast<unsigned long long>(mv.sntp_obs.unix_time_ms), mv.sntp_obs.rtt_ms,
        static_cast<unsigned>(mv.sntp_obs.stratum), cfg.has_http_get ? "true" : "false",
        mv.http_w.done ? "true" : "false", mv.http_w.ok ? "true" : "false",
        static_cast<unsigned>(mv.http_w.status_code), mv.http_w.body_bytes, mv.http_w.body_fnv1a,
        mv.http_w.close_errors, cfg.has_mqtt ? "true" : "false", mv.mqtt_w.done ? "true" : "false",
        mv.mqtt_w.ok ? "true" : "false", mv.mqtt_w.connected ? "true" : "false",
        mv.mqtt_w.subscribed ? "true" : "false", mv.mqtt_w.published ? "true" : "false",
        mv.mqtt_w.received_match ? "true" : "false", mv.mqtt_w.disconnect_errors,
        cfg.has_tls_echo ? "true" : "false", mv.tls_compiled ? "true" : "false",
        mv.tls_done ? "true" : "false", mv.tls_ok ? "true" : "false",
        mv.tls_handshake ? "true" : "false", charon::core::to_string(mv.tls_err).data(),
        mv.tls_verified_bytes, mv.tls_mismatch_count, mv.tls_close_errors, rt.tcp_active_end,
        rt.tcp6_active_end, rt.udp_bound_end, rt.udp6_bound_end, rt.arp_entries_end,
        rt.arp_pending_end, rt.dns_cache_end, rt.dns_pending_end, rt.reassembly_active_end,
        rss_str.data());
    const bool close_ok = (std::fclose(fp) == 0);
    if (n < 0 || !close_ok)
    {
        std::fprintf(stderr, "charon_device: failed to write metrics-out '%s'\n", zpath.data());
        return false;
    }
    return true;
}

} // namespace

int main(const int argc, char* const* const argv)
{
    device_config cfg{};
    if (!parse_args(argc, argv, cfg))
    {
        std::fprintf(stderr,
                     "Usage: charon_device [--tap tap0] [--mac aa:bb:cc:dd:ee:ff] "
                     "[--ipv4 10.77.0.2] [--mask 255.255.255.0] [--gateway 10.77.0.1] "
                     "[--dhcp] [--vlan 100] [--ipv6 fd77::2] [--ipv6-prefix 64] "
                     "[--ipv6-gateway fd77::1] [--udp-echo-port 7000] [--tcp-echo-port 7001] "
                     "[--udp6-echo-port 7002] [--tcp6-echo-port 7003] "
                     "[--tcp-client ip:port] [--tcp-client-bytes 32768] "
                     "[--dns-server ip] [--dns-query host] "
                     "[--mdns-host name.local] [--mdns-service inst:type:port] "
                     "[--sntp-server ip[:port]] [--http-get ip:port/path] "
                     "[--mqtt-broker ip:port] [--tls-echo ip:port] [--tls-backend mbedtls|wolfssl] "
                     "[--tls-sni host] [--tls-ca ca.pem] [--tls-bytes 4096] "
                     "[--seed N] [--duration-ms N] [--ready-file path] [--metrics-out path]\n");
        return 2;
    }

    if (std::signal(SIGINT, &on_signal) == SIG_ERR || std::signal(SIGTERM, &on_signal) == SIG_ERR)
    {
        std::fprintf(stderr, "charon_device: failed to install signal handlers\n");
        return 1;
    }

    charon::pal::linux_adapter::linux_clock clk;
    charon::pal::linux_adapter::linux_entropy rng;
    charon::pal::linux_adapter::linux_tap_driver tap(cfg.mac);

    const charon::core::error open_err = tap.open(cfg.tap_name);
    if (open_err != charon::core::error::ok)
    {
        std::fprintf(stderr, "charon_device: failed to open TAP '%.*s': %s\n",
                     static_cast<int>(cfg.tap_name.size()), cfg.tap_name.data(),
                     charon::core::to_string(open_err).data());
        return 1;
    }

    constexpr size_t k_pool_headroom = 64U;
    constexpr size_t k_pool_slot_bytes =
        charon::ipv4::fragment_reassembler::k_max_datagram_size + k_pool_headroom;
    static_assert(k_pool_slot_bytes >= charon::ipv4::fragment_reassembler::k_max_datagram_size +
                                           charon::eth::k_vlan_header_size +
                                           charon::ipv4::k_min_header_size);

    static charon::core::packet_pool<k_pool_slot_bytes, 64U, k_pool_headroom> pool;
    static charon::core::event_bus<16U, 64U> bus;
    charon::netif::network_interface nif(0U, {tap, pool, bus});

    if (!cfg.enable_dhcp)
    {
        if (nif.set_ipv4_config({cfg.ipv4, cfg.mask, cfg.gateway}) != charon::core::error::ok)
        {
            std::fprintf(stderr, "charon_device: failed to configure IPv4\n");
            return 1;
        }
    }

    if (cfg.has_ipv6)
    {
        charon::netif::ipv6_config v6cfg{};
        v6cfg.link_local = charon::netif::ipv6_address::from_eui64_link_local(nif.mac());
        v6cfg.link_local_valid = true;
        v6cfg.global = cfg.ipv6_global;
        v6cfg.global_valid = !cfg.ipv6_global.is_unspecified();
        v6cfg.gateway = cfg.ipv6_gateway;
        v6cfg.prefix_len = cfg.ipv6_prefix;
        if (nif.set_ipv6_config(v6cfg) != charon::core::error::ok)
        {
            std::fprintf(stderr, "charon_device: failed to configure IPv6\n");
            return 1;
        }
    }

    charon::eth::ethernet_layer eth;
    if (cfg.vlan_id != 0U)
    {
        if (eth.set_vlan(true, {cfg.vlan_id, 0U, false}) != charon::core::error::ok)
        {
            std::fprintf(stderr, "charon_device: failed to configure VLAN %u\n",
                         static_cast<unsigned>(cfg.vlan_id));
            return 1;
        }
    }

    charon::arp::arp_layer arp({eth, bus, clk});
    charon::ipv4::ipv4_layer ipv4({eth, arp});
    charon::ipv4::fragment_reassembler reassembler(clk);
    ipv4.set_reassembler(&reassembler);
    charon::icmp::icmp_layer icmp(ipv4);
    charon::igmp::igmp_layer igmp({ipv4, clk, &rng});
    ipv4.set_multicast_filter(&igmp);
    charon::udp::udp_layer udp({ipv4, &rng});
    charon::tcp::tcp_layer tcp({ipv4, clk, &rng});

    charon::ipv6::ipv6_layer ipv6({eth, nullptr});
    charon::icmpv6::icmpv6_layer icmpv6({eth, ipv6, clk, nullptr});
    ipv6.set_neighbor_resolver(&icmpv6);
    charon::udp::udp6_layer udp6({ipv6, &rng});
    charon::tcp::tcp6_layer tcp6({ipv6, clk, &rng});

    if (eth.register_handler(charon::eth::ethertype::arp, arp) != charon::core::error::ok ||
        eth.register_handler(charon::eth::ethertype::ipv4, ipv4) != charon::core::error::ok ||
        eth.register_handler(charon::eth::ethertype::ipv6, ipv6) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::icmp, icmp) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::igmp, igmp) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::udp, udp) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::tcp, tcp) != charon::core::error::ok ||
        ipv6.register_handler(charon::ipv6::next_header::icmpv6, icmpv6) !=
            charon::core::error::ok ||
        ipv6.register_handler(charon::ipv6::next_header::udp, udp6) != charon::core::error::ok ||
        ipv6.register_handler(charon::ipv6::next_header::tcp, tcp6) != charon::core::error::ok)
    {
        std::fprintf(stderr, "charon_device: protocol registration failed\n");
        return 1;
    }

    udp_echo_workload udp_echo(udp, nif);
    tcp_echo_workload tcp_echo(tcp, nif);
    tcp_client_workload tcp_client(tcp, nif, cfg.seed, cfg.tcp_client_bytes);
    charon::netlab::udp6_echo_workload udp6_echo(udp6, nif);
    charon::netlab::tcp6_echo_workload tcp6_echo(tcp6, nif);

    charon::dhcp::dhcp_client dhcp_cli({udp, clk, &rng});
    charon::netlab::dhcp_workload_observer dhcp_obs;
    charon::dns::dns_resolver dns_res({udp, clk, &rng});
    charon::netlab::dns_workload_observer dns_obs;
    charon::mdns::mdns_responder mdns({udp, &igmp, nullptr});
    charon::netlab::sntp_workload_observer sntp_obs;
    charon::sntp::sntp_client sntp_cli({udp, clk, &rng, &sntp_obs});
    charon::netlab::http_get_workload http_w(tcp, nif, cfg.http_host, cfg.http_path);
    charon::netlab::mqtt_echo_workload mqtt_w;
    charon::mqtt::mqtt_client mqtt_cli({tcp, clk, mqtt_w});
    mqtt_w.set_client(mqtt_cli);

#if defined(CHARON_NETLAB_HAS_MBEDTLS) || defined(CHARON_NETLAB_HAS_WOLFSSL)
    charon::netlab::tls_echo_workload tls_w(tcp, nif, cfg.seed, cfg.tls_bytes);
    std::array<uint8_t, 4096U> ca_pem_buf{};
    size_t ca_pem_len = 0U;
    if (cfg.has_tls_echo && !cfg.tls_ca_path.empty())
    {
        if (!read_file_bytes(cfg.tls_ca_path, ca_pem_buf, ca_pem_len))
        {
            std::fprintf(stderr, "charon_device: failed to read --tls-ca file\n");
            return 1;
        }
    }
#endif
#if defined(CHARON_NETLAB_HAS_MBEDTLS)
    charon::netlab::tls_server_echo_workload tls_srv(tcp, nif);
    if (cfg.tls_server_port != 0U)
    {
        std::array<uint8_t, 4096U> srv_cert_buf{};
        std::array<uint8_t, 4096U> srv_key_buf{};
        size_t srv_cert_len = 0U;
        size_t srv_key_len = 0U;
        if (cfg.tls_cert_path.empty() || cfg.tls_key_path.empty() ||
            !read_file_bytes(cfg.tls_cert_path, srv_cert_buf, srv_cert_len) ||
            !read_file_bytes(cfg.tls_key_path, srv_key_buf, srv_key_len))
        {
            std::fprintf(stderr, "charon_device: failed to read --tls-cert/--tls-key files\n");
            return 1;
        }
        if (tls_srv.configure(std::span<const uint8_t>{srv_cert_buf.data(), srv_cert_len},
                              std::span<const uint8_t>{srv_key_buf.data(), srv_key_len}) !=
            charon::core::error::ok)
        {
            std::fprintf(stderr, "charon_device: tls_server_echo_workload configure failed\n");
            return 1;
        }
        if (!tcp.listen({cfg.tls_server_port, tls_srv}).has_value())
        {
            std::fprintf(stderr, "charon_device: TLS server listen failed on port %u\n",
                         static_cast<unsigned>(cfg.tls_server_port));
            return 1;
        }
    }
#endif

    if (cfg.udp_echo_port != 0U)
    {
        if (!udp.bind({cfg.udp_echo_port, charon::netif::ipv4_address::any(), udp_echo})
                 .has_value())
        {
            std::fprintf(stderr, "charon_device: UDP bind failed on port %u\n",
                         static_cast<unsigned>(cfg.udp_echo_port));
            return 1;
        }
    }
    if (cfg.tcp_echo_port != 0U)
    {
        if (!tcp.listen({cfg.tcp_echo_port, tcp_echo}).has_value())
        {
            std::fprintf(stderr, "charon_device: TCP listen failed on port %u\n",
                         static_cast<unsigned>(cfg.tcp_echo_port));
            return 1;
        }
    }
    if (cfg.udp6_echo_port != 0U)
    {
        if (!udp6.bind({cfg.udp6_echo_port, charon::netif::ipv6_address{}, udp6_echo}).has_value())
        {
            std::fprintf(stderr, "charon_device: UDPv6 bind failed on port %u\n",
                         static_cast<unsigned>(cfg.udp6_echo_port));
            return 1;
        }
    }
    if (cfg.tcp6_echo_port != 0U)
    {
        if (!tcp6.listen({cfg.tcp6_echo_port, tcp6_echo}).has_value())
        {
            std::fprintf(stderr, "charon_device: TCPv6 listen failed on port %u\n",
                         static_cast<unsigned>(cfg.tcp6_echo_port));
            return 1;
        }
    }

    if (cfg.enable_dhcp)
    {
        if (dhcp_cli.start(nif, &dhcp_obs) != charon::core::error::ok)
        {
            std::fprintf(stderr, "charon_device: DHCP start failed\n");
            return 1;
        }
    }

    bool ip_ready_workloads_started = false;
    auto start_ip_dependent_workloads = [&]() -> bool
    {
        if (ip_ready_workloads_started)
        {
            return true;
        }
        ip_ready_workloads_started = true;

        if (!cfg.mdns_host.empty())
        {
            if (mdns.start(nif, cfg.mdns_host) != charon::core::error::ok)
            {
                std::fprintf(stderr, "charon_device: mDNS start failed\n");
                return false;
            }
            if (!cfg.mdns_svc_inst.empty())
            {
                const charon::mdns::service_entry svc{
                    cfg.mdns_svc_inst, cfg.mdns_svc_type, cfg.mdns_svc_port, {}};
                if (mdns.register_service(svc) != charon::core::error::ok)
                {
                    std::fprintf(stderr, "charon_device: mDNS register_service failed\n");
                    return false;
                }
            }
            if (mdns.announce() != charon::core::error::ok)
            {
                std::fprintf(stderr, "charon_device: mDNS announce failed\n");
                return false;
            }
        }

        if (!cfg.dns_query.empty())
        {
            charon::netif::ipv4_address srv = cfg.dns_server;
            if (!cfg.has_dns_server && dhcp_obs.bound && dhcp_obs.last_lease.dns_count > 0U)
            {
                srv = dhcp_obs.last_lease.dns_servers[0];
            }
            if (srv.value == 0U)
            {
                std::fprintf(stderr, "charon_device: --dns-query requires --dns-server or a DHCP "
                                     "lease providing a DNS server\n");
                return false;
            }
            const std::array<charon::netif::ipv4_address, 1U> srvs{srv};
            if (dns_res.set_servers(srvs) != charon::core::error::ok ||
                dns_res.resolve_a(nif, cfg.dns_query, dns_obs) != charon::core::error::ok)
            {
                std::fprintf(stderr, "charon_device: DNS resolve_a failed\n");
                return false;
            }
        }

        if (cfg.has_sntp)
        {
            if (sntp_cli.start_sync(nif, cfg.sntp_ip, cfg.sntp_port) != charon::core::error::ok)
            {
                std::fprintf(stderr, "charon_device: SNTP start_sync failed\n");
                return false;
            }
        }

        if (cfg.has_http_get)
        {
            if (http_w.start(cfg.http_ip, cfg.http_port) != charon::core::error::ok)
            {
                std::fprintf(stderr, "charon_device: HTTP GET start failed\n");
                return false;
            }
        }

        if (cfg.has_mqtt)
        {
            charon::mqtt::connect_options opts{};
            opts.client_id = "charon-netlab-dev";
            opts.keep_alive_sec = 30U;
            if (mqtt_cli.connect(nif, cfg.mqtt_ip, cfg.mqtt_port, opts) != charon::core::error::ok)
            {
                std::fprintf(stderr, "charon_device: MQTT connect failed\n");
                return false;
            }
        }

        if (cfg.has_tls_echo)
        {
#if defined(CHARON_NETLAB_HAS_MBEDTLS) || defined(CHARON_NETLAB_HAS_WOLFSSL)
            const std::span<const uint8_t> ca_span{ca_pem_buf.data(), ca_pem_len};
            const charon::core::error terr =
                tls_w.start(cfg.tls_ip, cfg.tls_port, cfg.tls_backend, cfg.tls_sni, ca_span);
            if (terr != charon::core::error::ok)
            {
                std::fprintf(stderr, "charon_device: TLS start failed: %s\n",
                             charon::core::to_string(terr).data());
            }
#else
            std::fprintf(stderr, "charon_device: TLS requested but no TLS backend compiled\n");
            return false;
#endif
        }

        if (cfg.has_tcp_client)
        {
            const charon::core::error cerr =
                tcp_client.start(cfg.tcp_client_ip, cfg.tcp_client_port);
            if (cerr != charon::core::error::ok)
            {
                std::fprintf(stderr, "charon_device: TCP client connect failed: %s\n",
                             charon::core::to_string(cerr).data());
                return false;
            }
        }
        return true;
    };

    if (!write_ready_file(cfg.ready_file))
    {
        return 1;
    }

    if (!cfg.enable_dhcp)
    {
        if (!start_ip_dependent_workloads())
        {
            return 1;
        }
    }

    const bool has_oneshot_client = cfg.has_tcp_client || !cfg.dns_query.empty() || cfg.has_sntp ||
                                    cfg.has_http_get || cfg.has_mqtt || cfg.has_tls_echo;
    const bool has_server_mode = (cfg.udp_echo_port != 0U) || (cfg.tcp_echo_port != 0U) ||
                                 (cfg.udp6_echo_port != 0U) || (cfg.tcp6_echo_port != 0U) ||
                                 (cfg.tls_server_port != 0U) || !cfg.mdns_host.empty();

    const charon::core::timestamp_ms start_ms = clk.now_ms();
    charon::core::timestamp_ms oneshot_done_ms = 0U;
    device_runtime_metrics rt{};
    rt.pool_capacity = pool.capacity();
    rt.pool_min_available = pool.available();
    bool poll_failed = false;

    struct pollfd pfd{};
    pfd.fd = tap.fd();
    pfd.events = POLLIN;

    while (g_stop_requested == 0)
    {
        const charon::core::timestamp_ms now = clk.now_ms();
        if (cfg.duration_ms != 0U && (now - start_ms) >= cfg.duration_ms)
        {
            break;
        }

        // Drain all immediately available frames from TAP.
        bool had_rx = false;
        for (size_t burst = 0U; burst < 32U; ++burst)
        {
            charon::core::result<charon::core::packet_lease> rx = nif.poll_rx();
            if (!rx.has_value())
            {
                if (rx.err() != charon::core::error::would_block)
                {
                    ++rt.rx_errors;
                }
                break;
            }
            had_rx = true;
            ++rt.rx_frames;
            const charon::core::error rx_err = eth.on_rx(nif, std::move(rx.value()));
            if (rx_err != charon::core::error::ok &&
                rx_err != charon::core::error::unsupported_protocol)
            {
                ++rt.rx_errors;
            }
            rt.pool_min_available = std::min(rt.pool_min_available, pool.available());
        }

        if (arp.service(nif) != charon::core::error::ok)
        {
            ++rt.arp_service_errors;
        }
        if (tcp.service(nif) != charon::core::error::ok)
        {
            ++rt.tcp_service_errors;
        }
        if (icmpv6.service(nif) != charon::core::error::ok)
        {
            ++rt.icmpv6_service_errors;
        }
        if (tcp6.service(nif) != charon::core::error::ok)
        {
            ++rt.tcp6_service_errors;
        }
        if (igmp.service(nif) != charon::core::error::ok)
        {
            ++rt.igmp_service_errors;
        }
        if (dhcp_cli.service(nif) != charon::core::error::ok)
        {
            ++rt.dhcp_service_errors;
        }
        if (dns_res.service(nif) != charon::core::error::ok)
        {
            ++rt.dns_service_errors;
        }
        if (sntp_cli.service(nif) != charon::core::error::ok)
        {
            ++rt.sntp_service_errors;
        }
        if (mqtt_cli.service() != charon::core::error::ok)
        {
            ++rt.mqtt_service_errors;
        }

        if (cfg.enable_dhcp && dhcp_obs.bound && !ip_ready_workloads_started)
        {
            if (!start_ip_dependent_workloads())
            {
                poll_failed = true;
                break;
            }
        }

        const size_t expired = reassembler.expire_timeouts();
        tcp_echo.service();
        tcp6_echo.service();
        if (cfg.has_tcp_client && ip_ready_workloads_started)
        {
            tcp_client.service();
        }
#if defined(CHARON_NETLAB_HAS_MBEDTLS) || defined(CHARON_NETLAB_HAS_WOLFSSL)
        if (cfg.has_tls_echo && ip_ready_workloads_started)
        {
            tls_w.service();
        }
#endif
#if defined(CHARON_NETLAB_HAS_MBEDTLS)
        if (cfg.tls_server_port != 0U)
        {
            tls_srv.service();
        }
#endif

        if (has_oneshot_client && !has_server_mode && ip_ready_workloads_started)
        {
            bool all_done = true;
            if (cfg.has_tcp_client && !tcp_client.done)
            {
                all_done = false;
            }
            if (!cfg.dns_query.empty() && !dns_obs.done)
            {
                all_done = false;
            }
            if (cfg.has_sntp && !sntp_obs.done)
            {
                all_done = false;
            }
            if (cfg.has_http_get && !http_w.done)
            {
                all_done = false;
            }
            if (cfg.has_mqtt && !mqtt_w.done)
            {
                all_done = false;
            }
#if defined(CHARON_NETLAB_HAS_MBEDTLS) || defined(CHARON_NETLAB_HAS_WOLFSSL)
            if (cfg.has_tls_echo && !tls_w.done)
            {
                all_done = false;
            }
#endif
            if (all_done)
            {
                if (oneshot_done_ms == 0U)
                {
                    oneshot_done_ms = now;
                }
                if ((now - oneshot_done_ms) >= 50U)
                {
                    break;
                }
            }
        }

        const size_t dispatched = bus.dispatch();

        if (!had_rx && dispatched == 0U && expired == 0U)
        {
            const int prc = ::poll(&pfd, 1U, 1);
            if (prc < 0 && errno != EINTR)
            {
                std::fprintf(stderr, "charon_device: poll() failed: %s\n", std::strerror(errno));
                poll_failed = true;
                break;
            }
        }
    }

    if (mdns.active())
    {
        if (mdns.stop() != charon::core::error::ok)
        {
            ++rt.igmp_service_errors;
        }
    }

    rt.elapsed_ms = clk.now_ms() - start_ms;
    rt.pool_available_end = pool.available();
    rt.tcp_active_end = tcp.active_count();
    rt.tcp6_active_end = tcp6.active_count();
    rt.udp_bound_end = udp.bound_count();
    rt.udp6_bound_end = udp6.bound_count();
    rt.arp_entries_end = arp.entry_count();
    rt.arp_pending_end = arp.pending_count();
    rt.dns_cache_end = dns_res.cache_count();
    rt.dns_pending_end = dns_res.pending_count();
    rt.reassembly_active_end = reassembler.active_slots();
    const charon::core::result<uint64_t> rss = read_self_rss_kib();
    if (rss.has_value())
    {
        rt.rss_valid = true;
        rt.rss_kib = rss.value();
    }

    device_metrics_view mv{
        eth.stats(),
        ipv4.stats(),
        icmp.stats(),
        udp_echo,
        tcp_echo,
        tcp.stats(),
        tcp_client,
        ipv6.stats(),
        icmpv6.stats(),
        udp6_echo,
        tcp6_echo,
        tcp6.stats(),
        dhcp_obs,
        dhcp_cli.stats(),
        dns_obs,
        dns_res.stats(),
        igmp.stats(),
        mdns.stats(),
        sntp_obs,
        http_w,
        mqtt_w,
        false,
        false,
        false,
        false,
        charon::core::error::ok,
        0U,
        0U,
        0U,
    };
#if defined(CHARON_NETLAB_HAS_MBEDTLS) || defined(CHARON_NETLAB_HAS_WOLFSSL)
    mv.tls_compiled = true;
    mv.tls_done = tls_w.done;
    mv.tls_ok = tls_w.ok;
    mv.tls_handshake = tls_w.handshake_complete;
    mv.tls_err = tls_w.last_error;
    mv.tls_verified_bytes = tls_w.verified_bytes;
    mv.tls_mismatch_count = tls_w.mismatch_count;
    mv.tls_close_errors = tls_w.close_errors;
#endif

    const bool metrics_ok = write_metrics(cfg.metrics_out, cfg, rt, mv);

    if (poll_failed || !metrics_ok)
    {
        return 1;
    }
    if (cfg.has_tcp_client && (tcp_client.failed || !tcp_client.done))
    {
        return 1;
    }
    return 0;
}
