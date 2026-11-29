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
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/ipv4/reassembly.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/linux_platform.hpp"
#include "charon/tcp/tcp6_layer.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/udp/udp6_layer.hpp"
#include "charon/udp/udp_layer.hpp"

#include <poll.h>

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

struct device_config
{
    std::string_view tap_name{"tap0"};
    std::array<uint8_t, 6U> mac{0x02U, 0x43U, 0x48U, 0x00U, 0x00U, 0x01U};
    charon::netif::ipv4_address ipv4{charon::netif::ipv4_address::from_octets(10U, 77U, 0U, 2U)};
    charon::netif::ipv4_address mask{
        charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U)};
    charon::netif::ipv4_address gateway{charon::netif::ipv4_address::from_octets(10U, 77U, 0U, 1U)};
    uint16_t udp_echo_port{7000U};
    uint16_t tcp_echo_port{7001U};
    bool has_tcp_client{false};
    charon::netif::ipv4_address tcp_client_ip{};
    uint16_t tcp_client_port{0U};
    uint32_t tcp_client_bytes{32768U};
    uint32_t seed{0xC0FFEE01U};
    uint32_t duration_ms{0U};
    std::string_view ready_file{};
    std::string_view metrics_out{};
};

[[nodiscard]] uint8_t pattern_byte(const uint32_t seed, const uint32_t offset) noexcept
{
    uint32_t x = seed ^ (offset * 2654435761U);
    x ^= x >> 16U;
    x *= 0x7FEB352DU;
    x ^= x >> 15U;
    return static_cast<uint8_t>(x & 0xFFU);
}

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
    static constexpr size_t k_pending_cap = 16384U;
    static_assert(k_pending_cap >= 2U * charon::tcp::tcp_layer::k_rx_window_size,
                  "k_pending_cap must exceed twice the TCP receive window");
    static constexpr size_t k_pause_threshold =
        k_pending_cap - charon::tcp::tcp_layer::k_rx_window_size;
    static constexpr size_t k_resume_threshold = k_pending_cap / 2U;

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
            for (size_t i = 0U; i < to_buf; ++i)
            {
                s->buf[(s->head + s->len) % k_pending_cap] = data[off + i];
                ++s->len;
            }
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
    size_t pool_capacity{0U};
    size_t pool_available_end{0U};
    size_t pool_min_available{0U};
};

[[nodiscard]] bool
write_metrics(const std::string_view path, const device_config& cfg,
              const device_runtime_metrics& rt, const charon::ipv4::ipv4_stats& ip_st,
              const charon::icmp::icmp_stats& icmp_st, const udp_echo_workload& udp_echo,
              const tcp_echo_workload& tcp_echo, const charon::tcp::tcp_stats& tcp_st,
              const tcp_client_workload& tcp_client) noexcept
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
    FILE* const fp = std::fopen(zpath.data(), "wb");
    if (fp == nullptr)
    {
        std::fprintf(stderr, "charon_device: failed to open metrics-out '%s': %s\n", zpath.data(),
                     std::strerror(errno));
        return false;
    }
    const int n = std::fprintf(
        fp,
        "{\n"
        "  \"elapsed_ms\": %llu,\n"
        "  \"rx_frames\": %llu,\n"
        "  \"rx_errors\": %llu,\n"
        "  \"arp_service_errors\": %llu,\n"
        "  \"tcp_service_errors\": %llu,\n"
        "  \"pool_capacity\": %zu,\n"
        "  \"pool_available_end\": %zu,\n"
        "  \"pool_min_available\": %zu,\n"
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
        "  }\n"
        "}\n",
        static_cast<unsigned long long>(rt.elapsed_ms),
        static_cast<unsigned long long>(rt.rx_frames),
        static_cast<unsigned long long>(rt.rx_errors),
        static_cast<unsigned long long>(rt.arp_service_errors),
        static_cast<unsigned long long>(rt.tcp_service_errors), rt.pool_capacity,
        rt.pool_available_end, rt.pool_min_available, ip_st.rx_dispatched, ip_st.rx_reassembled,
        ip_st.rx_fragments_dropped, ip_st.tx_sent, ip_st.tx_fragments, ip_st.tx_errors,
        icmp_st.rx_echo_requests, icmp_st.tx_echo_replies, icmp_st.tx_errors,
        static_cast<unsigned long long>(udp_echo.rx_datagrams),
        static_cast<unsigned long long>(udp_echo.rx_bytes),
        static_cast<unsigned long long>(udp_echo.tx_datagrams),
        static_cast<unsigned long long>(udp_echo.tx_errors),
        static_cast<unsigned long long>(tcp_echo.accepted_conns),
        static_cast<unsigned long long>(tcp_echo.closed_conns),
        static_cast<unsigned long long>(tcp_echo.rx_bytes),
        static_cast<unsigned long long>(tcp_echo.tx_bytes),
        static_cast<unsigned long long>(tcp_echo.overflow_drops),
        static_cast<unsigned long long>(tcp_echo.slot_exhausted),
        static_cast<unsigned long long>(tcp_echo.send_errors),
        static_cast<unsigned long long>(tcp_echo.pause_errors),
        static_cast<unsigned long long>(tcp_echo.close_errors()), tcp_st.rx_segments,
        tcp_st.tx_segments, tcp_st.tx_retransmits, tcp_st.rx_bad_checksum,
        cfg.has_tcp_client ? "true" : "false", tcp_client.connected ? "true" : "false",
        tcp_client.done ? "true" : "false", tcp_client.failed ? "true" : "false",
        tcp_client.sent_bytes, tcp_client.verified_bytes, tcp_client.mismatch_count);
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
        std::fprintf(stderr, "Usage: charon_device [--tap tap0] [--mac aa:bb:cc:dd:ee:ff] "
                             "[--ipv4 10.77.0.2] [--mask 255.255.255.0] [--gateway 10.77.0.1] "
                             "[--udp-echo-port 7000] [--tcp-echo-port 7001] "
                             "[--tcp-client ip:port] [--tcp-client-bytes 32768] "
                             "[--seed N] [--duration-ms N] [--ready-file path] "
                             "[--metrics-out path]\n");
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

    // Size packet slots to hold a maximum reassembled IPv4 payload plus L2/L3 headroom.
    constexpr size_t k_pool_headroom = 64U;
    constexpr size_t k_pool_slot_bytes =
        charon::ipv4::fragment_reassembler::k_max_datagram_size + k_pool_headroom;
    static_assert(k_pool_slot_bytes >= charon::ipv4::fragment_reassembler::k_max_datagram_size +
                                           charon::eth::k_header_size +
                                           charon::ipv4::k_min_header_size);

    static charon::core::packet_pool<k_pool_slot_bytes, 64U, k_pool_headroom> pool;
    static charon::core::event_bus<16U, 64U> bus;
    charon::netif::network_interface nif(0U, {tap, pool, bus});

    if (nif.set_ipv4_config({cfg.ipv4, cfg.mask, cfg.gateway}) != charon::core::error::ok)
    {
        std::fprintf(stderr, "charon_device: failed to configure IPv4\n");
        return 1;
    }

    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp({eth, bus, clk});
    charon::ipv4::ipv4_layer ipv4({eth, arp});
    static charon::ipv4::fragment_reassembler reassembler(clk);
    ipv4.set_reassembler(&reassembler);
    charon::icmp::icmp_layer icmp(ipv4);
    charon::udp::udp_layer udp({ipv4, &rng});
    charon::tcp::tcp_layer tcp({ipv4, clk, &rng});

    if (eth.register_handler(charon::eth::ethertype::arp, arp) != charon::core::error::ok ||
        eth.register_handler(charon::eth::ethertype::ipv4, ipv4) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::icmp, icmp) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::udp, udp) != charon::core::error::ok ||
        ipv4.register_handler(charon::ipv4::protocol::tcp, tcp) != charon::core::error::ok)
    {
        std::fprintf(stderr, "charon_device: protocol registration failed\n");
        return 1;
    }

    udp_echo_workload udp_echo(udp, nif);
    static tcp_echo_workload tcp_echo(tcp, nif);
    tcp_client_workload tcp_client(tcp, nif, cfg.seed, cfg.tcp_client_bytes);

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

    if (!write_ready_file(cfg.ready_file))
    {
        return 1;
    }

    if (cfg.has_tcp_client)
    {
        const charon::core::error cerr = tcp_client.start(cfg.tcp_client_ip, cfg.tcp_client_port);
        if (cerr != charon::core::error::ok)
        {
            std::fprintf(stderr, "charon_device: TCP client connect failed: %s\n",
                         charon::core::to_string(cerr).data());
            return 1;
        }
    }

    const charon::core::timestamp_ms start_ms = clk.now_ms();
    charon::core::timestamp_ms client_done_ms = 0U;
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

        // Service timers, ARP retries, IPv4 reassembly timeouts, TCP retransmits, and workloads.
        if (arp.service(nif) != charon::core::error::ok)
        {
            ++rt.arp_service_errors;
        }
        if (tcp.service(nif) != charon::core::error::ok)
        {
            ++rt.tcp_service_errors;
        }
        const size_t expired = reassembler.expire_timeouts();
        tcp_echo.service();
        if (cfg.has_tcp_client)
        {
            tcp_client.service();
            if (tcp_client.done)
            {
                if (client_done_ms == 0U)
                {
                    client_done_ms = now;
                }
                if ((now - client_done_ms) >= 50U)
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

    rt.elapsed_ms = clk.now_ms() - start_ms;
    rt.pool_available_end = pool.available();

    const bool metrics_ok = write_metrics(cfg.metrics_out, cfg, rt, ipv4.stats(), icmp.stats(),
                                          udp_echo, tcp_echo, tcp.stats(), tcp_client);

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
