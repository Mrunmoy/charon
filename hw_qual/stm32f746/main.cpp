// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "board_stm32f746.hpp"
#include "stm32f7_eth_driver.hpp"

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/dhcp/dhcp_client.hpp"
#include "charon/dns/dns_resolver.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/http/codec.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/ipv4/reassembly.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/monotonic_clock.hpp"
#include "charon/tcp/tcp6_layer.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/tls/mbedtls_session.hpp"
#include "charon/tls/tcp_tls_transport.hpp"
#include "charon/udp/udp6_layer.hpp"
#include "charon/udp/udp_layer.hpp"
#include "hw_qual_test_certs.hpp"

#include <mbedtls/memory_buffer_alloc.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string_view>

namespace
{

constexpr std::array<uint8_t, 6U> k_mac = {0x02U, 0x43U, 0x48U, 0x46U, 0x07U, 0x46U};
constexpr uint32_t k_dhcp_fallback_timeout_ms = 15000U;
constexpr uint32_t k_uart_stat_interval_ms = 10000U;
constexpr uint32_t k_phy_poll_interval_ms = 100U;

// Static Mbed TLS memory pool in DTCM (48 KB) -> 0 OS heap allocations!
__attribute__((section(".dtcm_bss"), aligned(8))) uint8_t g_mbedtls_static_buf[48U * 1024U];

// ── PAL adapters ─────────────────────────────────────────────────────────────

class stm32_clock final : public charon::pal::monotonic_clock
{
public:
    [[nodiscard]] charon::core::timestamp_ms now_ms() const noexcept override
    {
        return stm32f746::systick_ms();
    }
};

class stm32_entropy final : public charon::pal::entropy_source
{
public:
    [[nodiscard]] charon::core::error fill_bytes(const std::span<uint8_t> out) noexcept override
    {
        return stm32f746::rng_fill(out) ? charon::core::error::ok : charon::core::error::io_error;
    }
};

// ── Instrumented packet pool ─────────────────────────────────────────────────

class tracking_packet_pool final : public charon::core::packet_allocator
{
public:
    static constexpr size_t k_buf_size = 4160U; // >= 4096 + 64 headroom for 3000B IPv4 reassembly
    static constexpr size_t k_count = 10U;

    tracking_packet_pool() noexcept
        : m_min_free(k_count)
    {
    }

    [[nodiscard]] charon::core::result<charon::core::packet_buffer*>
    acquire_raw(const size_t headroom = charon::core::k_default_headroom) noexcept override
    {
        auto res = m_pool.acquire_raw(headroom);
        if (!res)
        {
            ++m_exhausted;
            return res;
        }
        const size_t avail = m_pool.available();
        if (avail < m_min_free)
        {
            m_min_free = avail;
        }
        return res;
    }

    void release_raw(charon::core::packet_buffer* const buf) noexcept override
    {
        m_pool.release_raw(buf);
    }

    [[nodiscard]] size_t available() const noexcept override
    {
        return m_pool.available();
    }

    [[nodiscard]] size_t capacity() const noexcept override
    {
        return m_pool.capacity();
    }

    [[nodiscard]] size_t min_free() const noexcept
    {
        return m_min_free;
    }

    [[nodiscard]] uint32_t exhausted_count() const noexcept
    {
        return m_exhausted;
    }

private:
    charon::core::packet_pool<k_buf_size, k_count, 32U> m_pool{};
    size_t m_min_free{k_count};
    uint32_t m_exhausted{0U};
};

// ── Address formatting & parsing helpers ─────────────────────────────────────

void format_ipv4(const charon::netif::ipv4_address ip, char* const out, const size_t cap) noexcept
{
    std::snprintf(out, cap, "%u.%u.%u.%u", ip.octet(0U), ip.octet(1U), ip.octet(2U), ip.octet(3U));
}

void format_ipv6(const charon::netif::ipv6_address& ip, char* const out, const size_t cap) noexcept
{
    const auto& b = ip.octets;
    bool all_zero = true;
    for (uint8_t v : b)
    {
        if (v != 0U)
        {
            all_zero = false;
            break;
        }
    }
    if (all_zero)
    {
        std::snprintf(out, cap, "::");
        return;
    }
    std::snprintf(out, cap, "%x:%x:%x:%x:%x:%x:%x:%x",
                  static_cast<unsigned>((b[0] << 8U) | b[1]),
                  static_cast<unsigned>((b[2] << 8U) | b[3]),
                  static_cast<unsigned>((b[4] << 8U) | b[5]),
                  static_cast<unsigned>((b[6] << 8U) | b[7]),
                  static_cast<unsigned>((b[8] << 8U) | b[9]),
                  static_cast<unsigned>((b[10] << 8U) | b[11]),
                  static_cast<unsigned>((b[12] << 8U) | b[13]),
                  static_cast<unsigned>((b[14] << 8U) | b[15]));
}

bool parse_ipv4(const std::string_view s, charon::netif::ipv4_address& out) noexcept
{
    uint32_t octets[4] = {0U, 0U, 0U, 0U};
    size_t idx = 0U;
    uint32_t cur = 0U;
    bool has_digit = false;
    for (char c : s)
    {
        if (c >= '0' && c <= '9')
        {
            cur = cur * 10U + static_cast<uint32_t>(c - '0');
            if (cur > 255U)
            {
                return false;
            }
            has_digit = true;
        }
        else if (c == '.')
        {
            if (!has_digit || idx >= 3U)
            {
                return false;
            }
            octets[idx++] = cur;
            cur = 0U;
            has_digit = false;
        }
        else
        {
            return false;
        }
    }
    if (!has_digit || idx != 3U)
    {
        return false;
    }
    octets[3] = cur;
    out = charon::netif::ipv4_address::from_octets(
        static_cast<uint8_t>(octets[0]), static_cast<uint8_t>(octets[1]),
        static_cast<uint8_t>(octets[2]), static_cast<uint8_t>(octets[3]));
    return true;
}

uint32_t parse_u32(const std::string_view s, const uint32_t def_val) noexcept
{
    if (s.empty())
    {
        return def_val;
    }
    uint32_t val = 0U;
    for (char c : s)
    {
        if (c < '0' || c > '9')
        {
            return def_val;
        }
        val = val * 10U + static_cast<uint32_t>(c - '0');
    }
    return val;
}

std::string_view query_param(const std::string_view query, const std::string_view key) noexcept
{
    size_t pos = 0U;
    while (pos < query.size())
    {
        size_t amp = query.find('&', pos);
        if (amp == std::string_view::npos)
        {
            amp = query.size();
        }
        const std::string_view pair = query.substr(pos, amp - pos);
        const size_t eq = pair.find('=');
        if (eq != std::string_view::npos && pair.substr(0U, eq) == key)
        {
            return pair.substr(eq + 1U);
        }
        pos = amp + 1U;
    }
    return {};
}

// ── Shared Telemetry Context ─────────────────────────────────────────────────

struct qual_telemetry
{
    uint32_t tcp_accepted{0U};
    uint32_t tcp_closed{0U};
    uint64_t pkt_proc_cycles_total{0U};
    uint32_t pkt_proc_count{0U};
    uint32_t pkt_proc_max_cycles{0U};
    uint32_t cpu_busy_pct{0U};
    bool dhcp_bound{false};
    bool static_fallback_applied{false};
    bool link_bounce_requested{false};
    uint64_t link_bounce_at_ms{0U};
};

// ── Service Observers ────────────────────────────────────────────────────────

class udp4_echo_service final : public charon::udp::datagram_observer
{
public:
    explicit udp4_echo_service(charon::udp::udp_layer& udp) noexcept
        : m_udp(udp)
    {
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        charon::udp::send_params sp{info.dst_port, info.src_ip, info.src_port};
        sp.dont_fragment = false;
        (void)m_udp.send(info.nif, sp, payload);
    }

private:
    charon::udp::udp_layer& m_udp;
};

class udp6_echo_service final : public charon::udp::datagram6_observer
{
public:
    explicit udp6_echo_service(charon::udp::udp6_layer& udp6) noexcept
        : m_udp6(udp6)
    {
    }

    void on_udp6_datagram(const charon::udp::datagram6_info& info,
                          const std::span<const uint8_t> payload) noexcept override
    {
        (void)m_udp6.send(info.nif, {info.dst_port, info.src_ip, info.src_port}, payload);
    }

private:
    charon::udp::udp6_layer& m_udp6;
};

class tcp4_echo_service final : public charon::tcp::tcp_observer
{
public:
    tcp4_echo_service(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif,
                      qual_telemetry& tel) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
        , m_tel(tel)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override
    {
        ++m_tel.tcp_accepted;
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        (void)m_tcp.send(m_nif, handle, data);
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        ++m_tel.tcp_closed;
        (void)m_tcp.close(m_nif, handle);
    }

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    qual_telemetry& m_tel;
};

class tcp6_echo_service final : public charon::tcp::tcp_observer
{
public:
    tcp6_echo_service(charon::tcp::tcp6_layer& tcp6, charon::netif::network_interface& nif,
                      qual_telemetry& tel) noexcept
        : m_tcp6(tcp6)
        , m_nif(nif)
        , m_tel(tel)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override
    {
        ++m_tel.tcp_accepted;
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        (void)m_tcp6.send(m_nif, handle, data);
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        ++m_tel.tcp_closed;
        (void)m_tcp6.close(m_nif, handle);
    }

private:
    charon::tcp::tcp6_layer& m_tcp6;
    charon::netif::network_interface& m_nif;
    qual_telemetry& m_tel;
};

class tcp4_rx_sink_service final : public charon::tcp::tcp_observer
{
public:
    tcp4_rx_sink_service(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif,
                         qual_telemetry& tel) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
        , m_tel(tel)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override
    {
        ++m_tel.tcp_accepted;
    }

    void on_tcp_data(const charon::tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        m_bytes_sunk += data.size();
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        ++m_tel.tcp_closed;
        (void)m_tcp.close(m_nif, handle);
    }

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    qual_telemetry& m_tel;
    uint64_t m_bytes_sunk{0U};
};

class tcp4_tx_source_service final : public charon::tcp::tcp_observer
{
public:
    tcp4_tx_source_service(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif,
                           qual_telemetry& tel) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
        , m_tel(tel)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        ++m_tel.tcp_accepted;
        for (auto& s : m_slots)
        {
            if (!s.active)
            {
                s = slot{};
                s.active = true;
                s.handle = handle;
                return;
            }
        }
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        for (auto& s : m_slots)
        {
            if (s.active && s.handle == handle && !s.len_received)
            {
                for (uint8_t b : data)
                {
                    if (s.hdr_bytes < 4U)
                    {
                        s.hdr[s.hdr_bytes++] = b;
                    }
                    if (s.hdr_bytes == 4U)
                    {
                        s.target_bytes = (static_cast<uint32_t>(s.hdr[0]) << 24U) |
                                         (static_cast<uint32_t>(s.hdr[1]) << 16U) |
                                         (static_cast<uint32_t>(s.hdr[2]) << 8U) |
                                         static_cast<uint32_t>(s.hdr[3]);
                        s.len_received = true;
                        break;
                    }
                }
                break;
            }
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        ++m_tel.tcp_closed;
        for (auto& s : m_slots)
        {
            if (s.active && s.handle == handle)
            {
                s.active = false;
            }
        }
        (void)m_tcp.close(m_nif, handle);
    }

    void service() noexcept
    {
        std::array<uint8_t, 1024U> chunk{};
        for (auto& s : m_slots)
        {
            if (!s.active || !s.len_received)
            {
                continue;
            }
            if (s.sent_bytes >= s.target_bytes)
            {
                (void)m_tcp.close(m_nif, s.handle);
                s.active = false;
                continue;
            }
            const uint32_t rem = s.target_bytes - s.sent_bytes;
            const size_t n = (rem < chunk.size()) ? rem : chunk.size();
            for (size_t i = 0U; i < n; ++i)
            {
                chunk[i] = static_cast<uint8_t>((s.sent_bytes + i) & 0xFFU);
            }
            const auto res = m_tcp.send(m_nif, s.handle, std::span<const uint8_t>(chunk.data(), n));
            if (res)
            {
                s.sent_bytes += static_cast<uint32_t>(res.value());
            }
        }
    }

private:
    struct slot
    {
        bool active{false};
        bool len_received{false};
        charon::tcp::connection_handle handle{};
        std::array<uint8_t, 4U> hdr{};
        size_t hdr_bytes{0U};
        uint32_t target_bytes{0U};
        uint32_t sent_bytes{0U};
    };

    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    qual_telemetry& m_tel;
    std::array<slot, 4U> m_slots{};
};

// ── DHCP & IPv6 Observers ────────────────────────────────────────────────────

class dhcp_events final : public charon::dhcp::dhcp_observer
{
public:
    dhcp_events(charon::dns::dns_resolver& dns, qual_telemetry& tel) noexcept
        : m_dns(dns)
        , m_tel(tel)
    {
    }

    void on_dhcp_event(const charon::dhcp::dhcp_event ev,
                       const charon::dhcp::lease_info& lease) noexcept override
    {
        if (ev == charon::dhcp::dhcp_event::lease_bound ||
            ev == charon::dhcp::dhcp_event::lease_renewed)
        {
            m_tel.dhcp_bound = true;
            char ip_s[20], mask_s[20], gw_s[20];
            format_ipv4(lease.address, ip_s, sizeof(ip_s));
            format_ipv4(lease.netmask, mask_s, sizeof(mask_s));
            format_ipv4(lease.gateway, gw_s, sizeof(gw_s));
            stm32f746::uart_printf("[DHCP] BOUND ip=%s mask=%s gw=%s lease=%lus\n", ip_s, mask_s,
                                   gw_s, static_cast<unsigned long>(lease.lease_time_s));
            if (lease.dns_count > 0U)
            {
                (void)m_dns.set_servers(
                    std::span<const charon::netif::ipv4_address>(lease.dns_servers.data(),
                                                                 lease.dns_count));
            }
            stm32f746::led_set(1U, true); // Blue LED on when IPv4 is configured
        }
        else if (ev == charon::dhcp::dhcp_event::lease_lost)
        {
            m_tel.dhcp_bound = false;
            stm32f746::uart_puts("[DHCP] LEASE LOST\n");
            stm32f746::led_set(1U, false);
        }
    }

private:
    charon::dns::dns_resolver& m_dns;
    qual_telemetry& m_tel;
};

class ipv6_events final : public charon::icmpv6::icmpv6_observer
{
public:
    void on_echo_reply(const charon::netif::ipv6_address& /*src*/, uint16_t /*id*/,
                       uint16_t /*seq*/, std::span<const uint8_t> /*payload*/) noexcept override
    {
    }

    void on_slaac_address_ready(const charon::core::interface_id /*if_id*/,
                                const charon::netif::ipv6_address& addr) noexcept override
    {
        char s[48];
        format_ipv6(addr, s, sizeof(s));
        stm32f746::uart_printf("[IPv6] SLAAC ready: %s\n", s);
    }

    void on_dad_conflict(const charon::core::interface_id /*if_id*/,
                         const charon::netif::ipv6_address& addr) noexcept override
    {
        char s[48];
        format_ipv6(addr, s, sizeof(s));
        stm32f746::uart_printf("[IPv6] DAD conflict: %s\n", s);
    }
};

// ── Telemetry JSON Formatter ─────────────────────────────────────────────────

struct stack_refs
{
    stm32f746::stm32f7_eth_driver& drv;
    tracking_packet_pool& pool;
    charon::netif::network_interface& nif;
    charon::ipv4::ipv4_layer& ipv4;
    charon::ipv4::fragment_reassembler& reasm;
    charon::icmp::icmp_layer& icmp;
    charon::icmpv6::icmpv6_layer& icmpv6;
    charon::udp::udp_layer& udp;
    charon::udp::udp6_layer& udp6;
    charon::tcp::tcp_layer& tcp;
    charon::tcp::tcp6_layer& tcp6;
    charon::dns::dns_resolver& dns;
    qual_telemetry& tel;
};

void u64_to_str(uint64_t val, char* const out, const size_t cap) noexcept
{
    if (cap == 0U)
    {
        return;
    }
    char tmp[24];
    size_t len = 0U;
    do
    {
        tmp[len++] = static_cast<char>('0' + (val % 10ULL));
        val /= 10ULL;
    } while (val > 0ULL && len < sizeof(tmp));
    const size_t copy_len = (len < cap - 1U) ? len : (cap - 1U);
    for (size_t i = 0U; i < copy_len; ++i)
    {
        out[i] = tmp[len - 1U - i];
    }
    out[copy_len] = '\0';
}

size_t format_status_json(const stack_refs& r, char* const out, const size_t cap) noexcept
{
    char ip4_s[20];
    char ip6_ll_s[48];
    char ip6_gl_s[48];
    char uptime_s[24];
    char rx_bytes_s[24];
    char tx_bytes_s[24];
    format_ipv4(r.nif.ipv4().address, ip4_s, sizeof(ip4_s));
    format_ipv6(r.nif.ipv6().link_local, ip6_ll_s, sizeof(ip6_ll_s));
    format_ipv6(r.nif.ipv6().global, ip6_gl_s, sizeof(ip6_gl_s));
    u64_to_str(stm32f746::systick_ms(), uptime_s, sizeof(uptime_s));

    const auto& ds = r.drv.stats();
    u64_to_str(ds.rx_bytes, rx_bytes_s, sizeof(rx_bytes_s));
    u64_to_str(ds.tx_bytes, tx_bytes_s, sizeof(tx_bytes_s));
    const auto& ip4s = r.ipv4.stats();
    const auto& rs = r.reasm.stats();
    const auto& icmps = r.icmp.stats();
    const auto& icmp6s = r.icmpv6.stats();
    const auto& udps = r.udp.stats();
    const auto& udp6s = r.udp6.stats();
    const auto& tcps = r.tcp.stats();
    const auto& tcp6s = r.tcp6.stats();

    const uint32_t pkt_avg =
        (r.tel.pkt_proc_count > 0U)
            ? static_cast<uint32_t>(r.tel.pkt_proc_cycles_total / r.tel.pkt_proc_count)
            : 0U;
    const uint32_t cache_avg =
        (ds.cache_maint_ops > 0U)
            ? static_cast<uint32_t>(ds.cache_maint_cycles_total / ds.cache_maint_ops)
            : 0U;
    const uint32_t dma_rx_avg =
        (ds.dma_rx_ops > 0U) ? static_cast<uint32_t>(ds.dma_rx_cycles_total / ds.dma_rx_ops) : 0U;
    const uint32_t reasm_drops = ip4s.rx_fragments_dropped + rs.fragments_dropped_malformed +
                                 rs.fragments_dropped_overlap + rs.fragments_dropped_oversize +
                                 rs.fragments_dropped_hole_limit + rs.datagrams_dropped_no_buffer +
                                 rs.reassembly_timeouts;

    const int n = std::snprintf(
        out, cap,
        "{\"board\":\"stm32f746zg\",\"runtime\":\"baremetal\","
        "\"uptime_ms\":%s,"
        "\"ip4\":\"%s\",\"ip6_ll\":\"%s\",\"ip6_global\":\"%s\","
        "\"link_up\":%s,\"link_drops\":%lu,"
        "\"rx_frames\":%lu,\"tx_frames\":%lu,"
        "\"rx_bytes\":%s,\"tx_bytes\":%s,"
        "\"rx_drops\":%lu,\"tx_busy\":%lu,"
        "\"pool_free\":%lu,\"pool_min_free\":%lu,\"pool_total\":%lu,\"pool_exhausted\":%lu,"
        "\"tcp_active\":%lu,\"tcp_accepted\":%lu,\"tcp_closed\":%lu,\"tcp_retransmits\":%lu,"
        "\"udp_rx\":%lu,\"udp_tx\":%lu,"
        "\"icmp_rx\":%lu,\"icmpv6_rx\":%lu,"
        "\"ipv4_reasm_ok\":%lu,\"ipv4_reasm_drops\":%lu,"
        "\"pkt_proc_avg_cycles\":%lu,\"pkt_proc_max_cycles\":%lu,"
        "\"cache_maint_avg_cycles\":%lu,\"dma_rx_avg_cycles\":%lu,"
        "\"cpu_busy_pct\":%lu,"
        "\"stack_hwm_bytes\":%lu,\"stack_total_bytes\":%lu,"
        "\"heap_alloc_count\":%lu,"
        "\"dma_ownership_errors\":%lu,"
        "\"last_link_recovery_ms\":%lu}",
        uptime_s, ip4_s, ip6_ll_s, ip6_gl_s, r.drv.link_up() ? "true" : "false",
        static_cast<unsigned long>(ds.link_drops), static_cast<unsigned long>(ds.rx_frames),
        static_cast<unsigned long>(ds.tx_frames), rx_bytes_s, tx_bytes_s,
        static_cast<unsigned long>(ds.rx_drops + r.nif.stats().rx_drops),
        static_cast<unsigned long>(ds.tx_busy), static_cast<unsigned long>(r.pool.available()),
        static_cast<unsigned long>(r.pool.min_free()), static_cast<unsigned long>(r.pool.capacity()),
        static_cast<unsigned long>(r.pool.exhausted_count()),
        static_cast<unsigned long>(r.tcp.active_count() + r.tcp6.active_count()),
        static_cast<unsigned long>(r.tel.tcp_accepted),
        static_cast<unsigned long>(r.tel.tcp_closed),
        static_cast<unsigned long>(tcps.tx_retransmits + tcp6s.tx_retransmits),
        static_cast<unsigned long>(udps.rx_delivered + udp6s.rx_delivered),
        static_cast<unsigned long>(udps.tx_sent + udp6s.tx_sent),
        static_cast<unsigned long>(icmps.rx_echo_requests + icmps.rx_echo_replies),
        static_cast<unsigned long>(icmp6s.rx_echo_requests + icmp6s.rx_echo_replies),
        static_cast<unsigned long>(rs.datagrams_reassembled),
        static_cast<unsigned long>(reasm_drops), static_cast<unsigned long>(pkt_avg),
        static_cast<unsigned long>(r.tel.pkt_proc_max_cycles),
        static_cast<unsigned long>(cache_avg), static_cast<unsigned long>(dma_rx_avg),
        static_cast<unsigned long>(r.tel.cpu_busy_pct),
        static_cast<unsigned long>(stm32f746::stack_hwm_bytes()),
        static_cast<unsigned long>(stm32f746::stack_total_bytes()),
        static_cast<unsigned long>(stm32f746::heap_alloc_count()),
        static_cast<unsigned long>(ds.dma_ownership_errors),
        static_cast<unsigned long>(ds.last_link_recovery_ms));
    if (n <= 0)
    {
        return 0U;
    }
    return (static_cast<size_t>(n) < cap) ? static_cast<size_t>(n) : (cap - 1U);
}

// ── Async Outbound Command Helpers (DNS / HTTP Client / HTTPS Client) ────────

size_t clamp_snprintf(const int n, const size_t cap) noexcept
{
    if (n <= 0 || cap == 0U)
    {
        return 0U;
    }
    const size_t len = static_cast<size_t>(n);
    return (len < cap) ? len : (cap - 1U);
}

class async_dns_cmd final : public charon::dns::resolve_observer,
                            public charon::udp::datagram_observer
{
public:
    bool start(const stack_refs& r, const charon::tcp::connection_handle reply_handle,
               const std::string_view host, const std::string_view server_str,
               const uint16_t port) noexcept
    {
        if (m_active)
        {
            return false;
        }
        charon::netif::ipv4_address srv{};
        const bool has_srv = !server_str.empty() && parse_ipv4(server_str, srv);
        m_reply_handle = reply_handle;
        m_done = false;
        m_custom_udp = false;
        m_local_port = 0U;
        m_started_ms = stm32f746::systick_ms();

        if (port == charon::dns::k_dns_port)
        {
            if (has_srv)
            {
                const std::array<charon::netif::ipv4_address, 1U> sv = {srv};
                (void)r.dns.cancel_all();
                (void)r.dns.set_servers(sv);
            }
            m_active = true;
            const auto err = r.dns.resolve_a(r.nif, host, *this);
            if (err != charon::core::error::ok)
            {
                m_reply_handle = {};
                m_active = false;
                return false;
            }
            return true;
        }

        // Non-53 DNS test server (e.g., 192.168.8.243:5353): use Charon DNS wire codec over UDP.
        if (!has_srv)
        {
            m_reply_handle = {};
            return false;
        }
        const auto bound = r.udp.bind({0U, charon::netif::ipv4_address::any(), *this});
        if (!bound)
        {
            m_reply_handle = {};
            return false;
        }
        m_local_port = bound.value();
        m_server_ip = srv;
        m_server_port = port;
        std::array<uint8_t, 2U> id_bytes{};
        (void)stm32f746::rng_fill(id_bytes);
        m_txid = static_cast<uint16_t>((static_cast<uint16_t>(id_bytes[0]) << 8U) | id_bytes[1]);
        if (m_txid == 0U)
        {
            m_txid = 0x4348U;
        }

        std::array<uint8_t, 512U> pkt{};
        const auto qlen = charon::dns::write_query({m_txid, host, charon::dns::qtype::a, true}, pkt);
        if (!qlen)
        {
            (void)r.udp.unbind(m_local_port);
            m_local_port = 0U;
            m_reply_handle = {};
            return false;
        }
        const auto serr = r.udp.send(r.nif, {m_local_port, m_server_ip, m_server_port},
                                     std::span<const uint8_t>(pkt.data(), qlen.value()));
        if (serr != charon::core::error::ok)
        {
            (void)r.udp.unbind(m_local_port);
            m_local_port = 0U;
            m_reply_handle = {};
            return false;
        }
        m_custom_udp = true;
        m_active = true;
        return true;
    }

    void on_reply_handle_closed(const charon::tcp::connection_handle handle) noexcept
    {
        if (m_active && m_reply_handle == handle)
        {
            m_reply_handle = {};
        }
    }

    void on_dns_result(const std::string_view /*hostname*/,
                       const charon::dns::resolve_result& result) noexcept override
    {
        m_result = result;
        m_done = true;
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        if (!m_active || !m_custom_udp || info.src_ip != m_server_ip ||
            info.src_port != m_server_port)
        {
            return;
        }
        const auto parsed = charon::dns::parse_response(payload);
        if (!parsed || parsed.value().id != m_txid)
        {
            return;
        }
        const auto& pr = parsed.value();
        m_result = {};
        m_result.dns_rcode = pr.code;
        m_result.truncated = pr.truncated;
        if (pr.code == charon::dns::rcode::no_error && pr.address_count > 0U)
        {
            m_result.status = charon::core::error::ok;
            m_result.addresses = pr.addresses;
            m_result.address_count = pr.address_count;
            m_result.ttl_s = pr.min_ttl_s;
        }
        else
        {
            m_result.status = charon::core::error::not_found;
        }
        m_done = true;
    }

    void service(const stack_refs& r) noexcept
    {
        if (!m_active)
        {
            return;
        }
        if (!m_done && (stm32f746::systick_ms() - m_started_ms) > 5000U)
        {
            m_result = {};
            m_result.status = charon::core::error::timeout;
            m_done = true;
        }
        if (!m_done)
        {
            return;
        }
        if (m_custom_udp && m_local_port != 0U)
        {
            (void)r.udp.unbind(m_local_port);
            m_local_port = 0U;
            m_custom_udp = false;
        }
        if (m_reply_handle.valid())
        {
            char body[192];
            size_t blen = 0U;
            if (m_result.status == charon::core::error::ok && m_result.address_count > 0U)
            {
                char ip_s[20];
                format_ipv4(m_result.addresses[0], ip_s, sizeof(ip_s));
                blen = clamp_snprintf(
                    std::snprintf(body, sizeof(body),
                                  "{\"ok\":true,\"ip\":\"%s\",\"ttl\":%lu,\"cached\":%s}", ip_s,
                                  static_cast<unsigned long>(m_result.ttl_s),
                                  m_result.from_cache ? "true" : "false"),
                    sizeof(body));
            }
            else
            {
                blen = clamp_snprintf(
                    std::snprintf(body, sizeof(body), "{\"ok\":false,\"error\":\"%s\"}",
                                  charon::core::to_string(m_result.status).data()),
                    sizeof(body));
            }
            char resp[320];
            const size_t rlen = clamp_snprintf(
                std::snprintf(resp, sizeof(resp),
                              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                              "Content-Length: %lu\r\nConnection: close\r\n\r\n%.*s",
                              static_cast<unsigned long>(blen), static_cast<int>(blen), body),
                sizeof(resp));
            if (rlen > 0U)
            {
                (void)r.tcp.send(r.nif, m_reply_handle,
                                 std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(resp),
                                                          rlen));
            }
            (void)r.tcp.close(r.nif, m_reply_handle);
        }
        m_reply_handle = {};
        m_active = false;
    }

private:
    bool m_active{false};
    bool m_done{false};
    bool m_custom_udp{false};
    uint16_t m_local_port{0U};
    uint16_t m_server_port{charon::dns::k_dns_port};
    uint16_t m_txid{0U};
    charon::netif::ipv4_address m_server_ip{};
    uint64_t m_started_ms{0U};
    charon::tcp::connection_handle m_reply_handle{};
    charon::dns::resolve_result m_result{};
};

class async_http_client_cmd final : public charon::tcp::tcp_observer,
                                    public charon::tls::tls_observer
{
public:
    async_http_client_cmd(charon::tcp::tcp_layer& tcp,
                          charon::netif::network_interface& nif) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
        , m_tls_transport(tcp, nif)
        , m_tls_session(charon::tls::tls_role::client)
    {
    }

    bool start(const charon::tcp::connection_handle reply_handle, const bool use_tls,
               const charon::netif::ipv4_address host_ip, const uint16_t port,
               const std::string_view host_hdr, const std::string_view path) noexcept
    {
        if (m_active)
        {
            return false;
        }
        m_reply_handle = reply_handle;
        m_use_tls = use_tls;
        m_rx_len = 0U;
        m_done = false;
        m_ok = false;
        m_started_ms = stm32f746::systick_ms();

        const size_t hlen = (host_hdr.size() < m_host.size() - 1U) ? host_hdr.size()
                                                                   : (m_host.size() - 1U);
        std::memcpy(m_host.data(), host_hdr.data(), hlen);
        m_host[hlen] = '\0';
        m_host_len = hlen;

        const std::string_view p = path.empty() ? std::string_view("/") : path;
        const size_t plen = (p.size() < m_path.size() - 1U) ? p.size() : (m_path.size() - 1U);
        std::memcpy(m_path.data(), p.data(), plen);
        m_path[plen] = '\0';
        m_path_len = plen;

        if (m_use_tls)
        {
            m_tls_session.reset();
            (void)m_tls_session.bind({m_tls_transport, *this});
            const charon::tls::tls_credentials creds{charon::hw_qual::certs::kCaCertPem, {}, {}};
            (void)m_tls_session.set_credentials(creds);
        }

        const auto conn = m_tcp.connect(m_nif, {host_ip, port, 0U, *this});
        if (!conn)
        {
            m_reply_handle = {};
            return false;
        }
        m_cli_handle = conn.value();
        m_active = true;
        return true;
    }

    void on_reply_handle_closed(const charon::tcp::connection_handle handle) noexcept
    {
        if (m_active && m_reply_handle == handle)
        {
            m_reply_handle = {};
        }
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        if (!m_active || !(handle == m_cli_handle))
        {
            return;
        }
        if (m_use_tls)
        {
            m_tls_transport.set_handle(handle);
            // Verify host certificate against canonical test CA with SNI charon.test.local.
            const charon::tls::tls_config cfg{"charon.test.local", true};
            if (m_tls_session.start_handshake(cfg) != charon::core::error::ok)
            {
                m_done = true;
            }
        }
        else
        {
            send_http_request();
        }
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (!m_active || !(handle == m_cli_handle))
        {
            return;
        }
        if (m_use_tls)
        {
            (void)m_tls_session.feed_ciphertext(data);
        }
        else
        {
            append_rx(data);
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        if (!m_active || !(handle == m_cli_handle))
        {
            return;
        }
        (void)m_tcp.close(m_nif, handle);
        m_done = true;
    }

    void on_tls_connected() noexcept override
    {
        send_http_request();
    }

    void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
    {
        append_rx(plaintext);
    }

    void on_tls_closed(const charon::core::error /*reason*/) noexcept override
    {
        m_done = true;
    }

    void service() noexcept
    {
        if (!m_active)
        {
            return;
        }
        if (m_use_tls && m_tls_session.state() == charon::tls::tls_state::handshaking)
        {
            (void)m_tls_session.service();
        }
        const uint32_t timeout_ms = m_use_tls ? 8000U : 5000U;
        if (!m_done && (stm32f746::systick_ms() - m_started_ms) > timeout_ms)
        {
            (void)m_tcp.abort(m_nif, m_cli_handle);
            m_done = true;
        }
        if (!m_done)
        {
            return;
        }

        uint16_t status_code = 0U;
        size_t body_len = 0U;
        const auto parsed = charon::http::parse_response(std::span<const uint8_t>(m_rx.data(), m_rx_len));
        if (parsed)
        {
            m_ok = true;
            status_code = parsed.value().status_code;
            body_len = parsed.value().body.size();
        }

        if (m_reply_handle.valid())
        {
            char body[192];
            const size_t blen = clamp_snprintf(
                std::snprintf(
                    body, sizeof(body),
                    "{\"ok\":%s,\"tls\":%s,\"status\":%u,\"rx_bytes\":%lu,\"body_bytes\":%lu}",
                    m_ok ? "true" : "false", m_use_tls ? "true" : "false",
                    static_cast<unsigned>(status_code), static_cast<unsigned long>(m_rx_len),
                    static_cast<unsigned long>(body_len)),
                sizeof(body));
            char resp[320];
            const size_t rlen = clamp_snprintf(
                std::snprintf(resp, sizeof(resp),
                              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                              "Content-Length: %lu\r\nConnection: close\r\n\r\n%.*s",
                              static_cast<unsigned long>(blen), static_cast<int>(blen), body),
                sizeof(resp));
            if (rlen > 0U)
            {
                (void)m_tcp.send(m_nif, m_reply_handle,
                                 std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(resp),
                                                          rlen));
            }
            (void)m_tcp.close(m_nif, m_reply_handle);
        }
        if (m_use_tls)
        {
            m_tls_session.reset();
        }
        m_reply_handle = {};
        m_active = false;
    }

private:
    void send_http_request() noexcept
    {
        std::array<uint8_t, 256U> req_buf{};
        const charon::http::request req{
            charon::http::method::get,
            std::string_view(m_path.data(), m_path_len),
            std::string_view(m_host.data(), m_host_len),
            {},
            {},
        };
        const auto len = charon::http::write_request(req, req_buf);
        if (!len)
        {
            m_done = true;
            return;
        }
        const std::span<const uint8_t> out(req_buf.data(), len.value());
        if (m_use_tls)
        {
            (void)m_tls_session.write_plaintext(out);
        }
        else
        {
            (void)m_tcp.send(m_nif, m_cli_handle, out);
        }
    }

    void append_rx(const std::span<const uint8_t> data) noexcept
    {
        const size_t space = m_rx.size() - m_rx_len;
        const size_t take = (data.size() < space) ? data.size() : space;
        if (take > 0U)
        {
            std::memcpy(m_rx.data() + m_rx_len, data.data(), take);
            m_rx_len += take;
        }
    }

    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    charon::tls::tcp_ciphertext_transport m_tls_transport;
    charon::tls::mbedtls_session m_tls_session;
    charon::tcp::connection_handle m_reply_handle{};
    charon::tcp::connection_handle m_cli_handle{};
    std::array<char, 64U> m_host{};
    size_t m_host_len{0U};
    std::array<char, 128U> m_path{};
    size_t m_path_len{0U};
    std::array<uint8_t, 1024U> m_rx{};
    size_t m_rx_len{0U};
    uint64_t m_started_ms{0U};
    bool m_active{false};
    bool m_use_tls{false};
    bool m_done{false};
    bool m_ok{false};
};

// ── HTTP Server (:8080) ──────────────────────────────────────────────────────

class http_qual_server final : public charon::tcp::tcp_observer
{
public:
    http_qual_server(stack_refs& refs, async_dns_cmd& dns_cmd,
                     async_http_client_cmd& http_cmd) noexcept
        : m_refs(refs)
        , m_dns_cmd(dns_cmd)
        , m_http_cmd(http_cmd)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        ++m_refs.tel.tcp_accepted;
        m_active_handle = handle;
        m_rx_len = 0U;
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (!(handle == m_active_handle))
        {
            m_active_handle = handle;
            m_rx_len = 0U;
        }
        const size_t space = m_rx.size() - m_rx_len;
        const size_t take = (data.size() < space) ? data.size() : space;
        if (take > 0U)
        {
            std::memcpy(m_rx.data() + m_rx_len, data.data(), take);
            m_rx_len += take;
        }

        const std::string_view req(m_rx.data(), m_rx_len);
        const size_t hdr_end = req.find("\r\n\r\n");
        if (hdr_end == std::string_view::npos)
        {
            return;
        }

        // Check Content-Length for POST bodies.
        size_t content_len = 0U;
        const size_t cl_pos = req.find("Content-Length:");
        const size_t cl_pos_l = req.find("content-length:");
        const size_t cl_at = (cl_pos != std::string_view::npos) ? cl_pos : cl_pos_l;
        if (cl_at != std::string_view::npos && cl_at < hdr_end)
        {
            size_t v = cl_at + 15U;
            while (v < hdr_end && req[v] == ' ')
            {
                ++v;
            }
            size_t vend = v;
            while (vend < hdr_end && req[vend] >= '0' && req[vend] <= '9')
            {
                ++vend;
            }
            content_len = parse_u32(req.substr(v, vend - v), 0U);
        }

        const size_t body_start = hdr_end + 4U;
        if (m_rx_len < body_start + content_len && m_rx_len < m_rx.size())
        {
            return; // Wait for rest of body
        }
        const std::string_view body =
            req.substr(body_start, std::min(content_len, m_rx_len - body_start));

        // Parse request line: METHOD TARGET HTTP/1.x
        const size_t sp1 = req.find(' ');
        const size_t sp2 = (sp1 != std::string_view::npos) ? req.find(' ', sp1 + 1U)
                                                           : std::string_view::npos;
        if (sp1 == std::string_view::npos || sp2 == std::string_view::npos)
        {
            send_response(handle, 400U, "Bad Request", "text/plain", "bad request");
            m_rx_len = 0U;
            return;
        }
        const std::string_view method = req.substr(0U, sp1);
        const std::string_view target = req.substr(sp1 + 1U, sp2 - (sp1 + 1U));
        const size_t qmark = target.find('?');
        const std::string_view path = (qmark == std::string_view::npos) ? target : target.substr(0U, qmark);
        const std::string_view query = (qmark == std::string_view::npos) ? std::string_view{}
                                                                         : target.substr(qmark + 1U);

        if (method == "GET" && path == "/status")
        {
            const size_t jlen = format_status_json(m_refs, m_body.data(), m_body.size());
            send_response(handle, 200U, "OK", "application/json",
                          std::string_view(m_body.data(), jlen));
        }
        else if (method == "POST" && path == "/echo")
        {
            send_response(handle, 200U, "OK", "application/octet-stream", body);
        }
        else if (method == "POST" && path == "/cmd/link_bounce")
        {
            send_response(handle, 200U, "OK", "application/json",
                          "{\"ok\":true,\"action\":\"link_bounce\"}");
            m_refs.tel.link_bounce_requested = true;
            m_refs.tel.link_bounce_at_ms = stm32f746::systick_ms() + 50U;
        }
        else if (method == "POST" && path == "/cmd/pool_exhaust")
        {
            std::array<charon::core::packet_lease, tracking_packet_pool::k_count> held{};
            size_t count = 0U;
            while (count < held.size())
            {
                auto l = charon::core::acquire_packet(m_refs.pool, 0U);
                if (!l)
                {
                    break;
                }
                held[count++] = std::move(l.value());
            }
            // One extra acquire to guarantee pool_exhausted increments cleanly.
            (void)charon::core::acquire_packet(m_refs.pool, 0U);
            // Release all leases immediately.
            for (size_t i = 0U; i < count; ++i)
            {
                held[i].reset();
            }
            const size_t n = clamp_snprintf(
                std::snprintf(m_body.data(), m_body.size(),
                              "{\"ok\":true,\"held\":%lu,\"pool_free\":%lu,\"pool_exhausted\":%lu}",
                              static_cast<unsigned long>(count),
                              static_cast<unsigned long>(m_refs.pool.available()),
                              static_cast<unsigned long>(m_refs.pool.exhausted_count())),
                m_body.size());
            send_response(handle, 200U, "OK", "application/json",
                          std::string_view(m_body.data(), n));
        }
        else if (method == "POST" && path == "/cmd/dns")
        {
            const std::string_view host = query_param(query, "host");
            const std::string_view srv = query_param(query, "server");
            const uint16_t port = static_cast<uint16_t>(
                parse_u32(query_param(query, "port"), charon::dns::k_dns_port));
            if (host.empty() || !m_dns_cmd.start(m_refs, handle, host, srv, port))
            {
                send_response(handle, 400U, "Bad Request", "application/json",
                              "{\"ok\":false,\"error\":\"dns_start_failed\"}");
            }
            // Otherwise keep handle open; async_dns_cmd will respond and close!
        }
        else if (method == "POST" && (path == "/cmd/http_client" || path == "/cmd/https_client"))
        {
            const bool is_tls = (path == "/cmd/https_client");
            const std::string_view host = query_param(query, "host");
            const uint16_t port =
                static_cast<uint16_t>(parse_u32(query_param(query, "port"), is_tls ? 443U : 80U));
            const std::string_view req_path = query_param(query, "path");
            charon::netif::ipv4_address ip{};
            if (!parse_ipv4(host, ip) ||
                !m_http_cmd.start(handle, is_tls, ip, port, host, req_path))
            {
                send_response(handle, 400U, "Bad Request", "application/json",
                              "{\"ok\":false,\"error\":\"client_start_failed\"}");
            }
            // Otherwise keep handle open; async_http_client_cmd will respond and close!
        }
        else
        {
            send_response(handle, 404U, "Not Found", "text/plain", "not found");
        }

        m_rx_len = 0U;
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        ++m_refs.tel.tcp_closed;
        m_dns_cmd.on_reply_handle_closed(handle);
        m_http_cmd.on_reply_handle_closed(handle);
        (void)m_refs.tcp.close(m_refs.nif, handle);
    }

private:
    void send_response(const charon::tcp::connection_handle handle, const uint16_t code,
                       const char* const reason, const char* const content_type,
                       const std::string_view body) noexcept
    {
        char hdr[192];
        const size_t hlen = clamp_snprintf(
            std::snprintf(
                hdr, sizeof(hdr),
                "HTTP/1.1 %u %s\r\nContent-Type: %s\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                static_cast<unsigned>(code), reason, content_type,
                static_cast<unsigned long>(body.size())),
            sizeof(hdr));
        if (hlen > 0U)
        {
            (void)m_refs.tcp.send(m_refs.nif, handle,
                                  std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(hdr),
                                                           hlen));
        }
        if (!body.empty())
        {
            (void)m_refs.tcp.send(
                m_refs.nif, handle,
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(body.data()),
                                         body.size()));
        }
        (void)m_refs.tcp.close(m_refs.nif, handle);
    }

    stack_refs& m_refs;
    async_dns_cmd& m_dns_cmd;
    async_http_client_cmd& m_http_cmd;
    charon::tcp::connection_handle m_active_handle{};
    std::array<char, 1024U> m_rx{};
    size_t m_rx_len{0U};
    std::array<char, 1280U> m_body{};
};

// ── HTTPS Server (:8443) over Charon tls_mbedtls ─────────────────────────────

class https_qual_server final : public charon::tcp::tcp_observer, public charon::tls::tls_observer
{
public:
    static constexpr uint32_t k_session_timeout_ms = 10000U;

    explicit https_qual_server(stack_refs& refs) noexcept
        : m_refs(refs)
        , m_transport(refs.tcp, refs.nif)
        , m_session(charon::tls::tls_role::server)
    {
    }

    [[nodiscard]] bool init() noexcept
    {
        if (m_session.bind({m_transport, *this}) != charon::core::error::ok)
        {
            return false;
        }
        const charon::tls::tls_credentials creds{
            charon::hw_qual::certs::kCaCertPem,
            charon::hw_qual::certs::kDeviceCertPem,
            charon::hw_qual::certs::kDeviceKeyPem,
        };
        return m_session.set_credentials(creds) == charon::core::error::ok;
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        ++m_refs.tel.tcp_accepted;
        if (m_busy)
        {
            (void)m_refs.tcp.abort(m_refs.nif, handle);
            return;
        }
        m_busy = true;
        m_handle = handle;
        m_rx_len = 0U;
        m_started_ms = stm32f746::systick_ms();
        m_session.reset();
        m_transport.set_handle(handle);
        const charon::tls::tls_config cfg{{}, false};
        if (m_session.start_handshake(cfg) != charon::core::error::ok)
        {
            cleanup(false);
        }
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (!m_busy || !(handle == m_handle))
        {
            return;
        }
        m_started_ms = stm32f746::systick_ms();
        if (m_session.feed_ciphertext(data) != charon::core::error::ok)
        {
            cleanup(false);
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        ++m_refs.tel.tcp_closed;
        if (m_busy && handle == m_handle)
        {
            cleanup(false);
        }
        else
        {
            (void)m_refs.tcp.close(m_refs.nif, handle);
        }
    }

    void on_tls_connected() noexcept override {}

    void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
    {
        const size_t space = m_rx.size() - m_rx_len;
        const size_t take = (plaintext.size() < space) ? plaintext.size() : space;
        if (take > 0U)
        {
            std::memcpy(m_rx.data() + m_rx_len, plaintext.data(), take);
            m_rx_len += take;
        }
        const std::string_view req(reinterpret_cast<const char*>(m_rx.data()), m_rx_len);
        const size_t hdr_end = req.find("\r\n\r\n");
        if (hdr_end == std::string_view::npos)
        {
            return;
        }

        // Parse Content-Length so POST /echo waits for the complete binary body.
        size_t content_len = 0U;
        const size_t cl_pos = req.find("Content-Length:");
        const size_t cl_pos_l = req.find("content-length:");
        const size_t cl_at = (cl_pos != std::string_view::npos) ? cl_pos : cl_pos_l;
        if (cl_at != std::string_view::npos && cl_at < hdr_end)
        {
            size_t v = cl_at + 15U;
            while (v < hdr_end && req[v] == ' ')
            {
                ++v;
            }
            size_t vend = v;
            while (vend < hdr_end && req[vend] >= '0' && req[vend] <= '9')
            {
                ++vend;
            }
            content_len = parse_u32(req.substr(v, vend - v), 0U);
        }

        const size_t body_start = hdr_end + 4U;
        if (m_rx_len < body_start + content_len && m_rx_len < m_rx.size())
        {
            return; // Wait for remaining body bytes
        }

        if (req.starts_with("GET /status "))
        {
            const size_t jlen = format_status_json(m_refs, m_body.data(), m_body.size());
            send_tls_http(200U, "OK", "application/json",
                          std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m_body.data()),
                                                   jlen));
        }
        else if (req.starts_with("POST /echo "))
        {
            const size_t body_bytes = std::min(content_len, m_rx_len - body_start);
            send_tls_http(200U, "OK", "application/octet-stream",
                          std::span<const uint8_t>(m_rx.data() + body_start, body_bytes));
        }
        else
        {
            static constexpr char k_nf[] = "not found";
            send_tls_http(404U, "Not Found", "text/plain",
                          std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(k_nf),
                                                   sizeof(k_nf) - 1U));
        }
        (void)m_session.close_notify();
        cleanup(false);
    }

    void on_tls_closed(const charon::core::error /*reason*/) noexcept override
    {
        cleanup(false);
    }

    void service() noexcept
    {
        if (!m_busy)
        {
            return;
        }
        if ((stm32f746::systick_ms() - m_started_ms) > k_session_timeout_ms)
        {
            cleanup(true);
            return;
        }
        if (m_session.state() == charon::tls::tls_state::handshaking)
        {
            (void)m_session.service();
        }
    }

private:
    void send_tls_http(const uint16_t code, const char* const reason, const char* const ct,
                       const std::span<const uint8_t> body) noexcept
    {
        char hdr[192];
        const size_t hlen = clamp_snprintf(
            std::snprintf(
                hdr, sizeof(hdr),
                "HTTP/1.1 %u %s\r\nContent-Type: %s\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
                static_cast<unsigned>(code), reason, ct,
                static_cast<unsigned long>(body.size())),
            sizeof(hdr));
        if (hlen > 0U)
        {
            (void)m_session.write_plaintext(
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(hdr), hlen));
        }
        if (!body.empty())
        {
            (void)m_session.write_plaintext(body);
        }
    }

    void cleanup(const bool abort_tcp) noexcept
    {
        if (m_busy)
        {
            if (abort_tcp)
            {
                (void)m_refs.tcp.abort(m_refs.nif, m_handle);
            }
            else
            {
                (void)m_refs.tcp.close(m_refs.nif, m_handle);
            }
            m_session.reset();
            m_busy = false;
            m_rx_len = 0U;
            m_started_ms = 0U;
        }
    }

    stack_refs& m_refs;
    charon::tls::tcp_ciphertext_transport m_transport;
    charon::tls::mbedtls_session m_session;
    charon::tcp::connection_handle m_handle{};
    std::array<uint8_t, 1024U> m_rx{};
    size_t m_rx_len{0U};
    std::array<char, 1280U> m_body{};
    uint64_t m_started_ms{0U};
    bool m_busy{false};
};

} // namespace

int main()
{
    stm32f746::board_init();

    // Initialize Mbed TLS static buffer allocator (0 dynamic heap allocations).
    mbedtls_memory_buffer_alloc_init(g_mbedtls_static_buf, sizeof(g_mbedtls_static_buf));

    stm32f746::uart_puts("\n=== Charon STM32F746ZG Bare-Metal Ethernet Qualification ===\n");
    stm32f746::uart_printf("[BOOT] SYSCLK=216MHz ICache=ON DCache=ON MPU(SRAM2_NC)=ON Stack=%luB\n",
                           static_cast<unsigned long>(stm32f746::stack_total_bytes()));

    static stm32f746::stm32f7_eth_driver eth_drv(k_mac);
    if (!eth_drv.init())
    {
        stm32f746::uart_printf("[ERR] ETH/LAN8742A init failed (PHYID1=0x%04X PHYID2=0x%04X)\n",
                               eth_drv.stats().phy_id1, eth_drv.stats().phy_id2);
        stm32f746::led_set(2U, true);
        while (true)
        {
            stm32f746::delay_ms(1000U);
        }
    }
    stm32f746::uart_printf(
        "[ETH] LAN8742A OK PHYID1=0x%04X PHYID2=0x%04X link=%s speed=%uM %s MAC=%02X:%02X:%02X:%02X:%02X:%02X\n",
        eth_drv.stats().phy_id1, eth_drv.stats().phy_id2, eth_drv.link_up() ? "UP" : "DOWN",
        eth_drv.stats().speed_mbps, eth_drv.stats().full_duplex ? "FD" : "HD", k_mac[0], k_mac[1],
        k_mac[2], k_mac[3], k_mac[4], k_mac[5]);

    static stm32_clock clk;
    static stm32_entropy rng;
    static tracking_packet_pool pool;
    static charon::core::event_bus<8U, 16U> bus;
    static charon::netif::network_interface nif(0U, {eth_drv, pool, bus});

    // Wire Charon dual-stack layers by explicit dependency injection.
    static charon::eth::ethernet_layer eth;
    static charon::arp::arp_layer arp({eth, bus, clk});
    static charon::ipv4::ipv4_layer ipv4({eth, arp});
    static charon::ipv4::fragment_reassembler reasm(clk);
    ipv4.set_reassembler(&reasm);
    static charon::icmp::icmp_layer icmp(ipv4);
    static charon::udp::udp_layer udp({ipv4, &rng});
    static charon::tcp::tcp_config tcp_cfg{};
    tcp_cfg.time_wait_ms = 2000U;
    static charon::tcp::tcp_layer tcp({ipv4, clk, &rng}, tcp_cfg);

    static charon::ipv6::ipv6_layer ipv6({eth, nullptr});
    static ipv6_events v6_obs;
    static charon::icmpv6::icmpv6_layer icmpv6({eth, ipv6, clk, &v6_obs});
    ipv6.set_neighbor_resolver(&icmpv6);
    static charon::udp::udp6_layer udp6({ipv6, &rng});
    static charon::tcp::tcp6_layer tcp6({ipv6, clk, &rng}, tcp_cfg);

    static charon::dhcp::dhcp_client dhcp({udp, clk, &rng});
    static charon::dns::dns_resolver dns({udp, clk, &rng});

    (void)eth.register_handler(charon::eth::ethertype::arp, arp);
    (void)eth.register_handler(charon::eth::ethertype::ipv4, ipv4);
    (void)eth.register_handler(charon::eth::ethertype::ipv6, ipv6);
    (void)ipv4.register_handler(charon::ipv4::protocol::icmp, icmp);
    (void)ipv4.register_handler(charon::ipv4::protocol::udp, udp);
    (void)ipv4.register_handler(charon::ipv4::protocol::tcp, tcp);
    (void)ipv6.register_handler(charon::ipv6::next_header::icmpv6, icmpv6);
    (void)ipv6.register_handler(charon::ipv6::next_header::udp, udp6);
    (void)ipv6.register_handler(charon::ipv6::next_header::tcp, tcp6);

    static qual_telemetry tel;
    static stack_refs refs{eth_drv, pool, nif, ipv4, reasm, icmp, icmpv6,
                           udp,     udp6, tcp, tcp6, dns,   tel};
    static dhcp_events dhcp_obs(dns, tel);

    // Wire all on-wire qualification services.
    static udp4_echo_service udp4_echo(udp);
    static udp6_echo_service udp6_echo(udp6);
    static tcp4_echo_service tcp4_echo(tcp, nif, tel);
    static tcp6_echo_service tcp6_echo(tcp6, nif, tel);
    static tcp4_rx_sink_service tcp4_sink(tcp, nif, tel);
    static tcp4_tx_source_service tcp4_src(tcp, nif, tel);
    static async_dns_cmd dns_cmd;
    static async_http_client_cmd http_cmd(tcp, nif);
    static http_qual_server http_srv(refs, dns_cmd, http_cmd);
    static https_qual_server https_srv(refs);

    (void)udp.bind({9000U, charon::netif::ipv4_address::any(), udp4_echo});
    (void)udp6.bind({9000U, {}, udp6_echo});
    (void)tcp.listen({9001U, tcp4_echo});
    (void)tcp6.listen({9001U, tcp6_echo});
    (void)tcp.listen({9002U, tcp4_sink});
    (void)tcp.listen({9003U, tcp4_src});
    (void)tcp.listen({8080U, http_srv});
    if (https_srv.init())
    {
        (void)tcp.listen({8443U, https_srv});
        stm32f746::uart_puts("[TLS] Mbed TLS HTTPS server ready on :8443 (static 48KB DTCM pool)\n");
    }
    else
    {
        stm32f746::uart_puts("[TLS] WARNING: HTTPS server init failed\n");
    }

    // Wait briefly for initial link-up (up to 3s) before launching DHCP & SLAAC.
    const uint64_t link_wait_start = stm32f746::systick_ms();
    while (!eth_drv.link_up() && (stm32f746::systick_ms() - link_wait_start) < 3000U)
    {
        (void)eth_drv.poll_phy();
        stm32f746::delay_ms(50U);
    }
    (void)nif.poll_link();

    (void)dhcp.start(nif, &dhcp_obs);
    (void)icmpv6.start_slaac(nif);
    stm32f746::uart_puts("[NET] DHCPv4 + IPv6 SLAAC started\n");

    const uint64_t boot_ms = stm32f746::systick_ms();
    uint64_t last_svc_ms = boot_ms;
    uint64_t last_phy_ms = boot_ms;
    uint64_t last_stat_ms = boot_ms;
    uint64_t last_cpu_ms = boot_ms;
    uint32_t cpu_win_start_cyc = stm32f746::dwt_cycles();
    uint64_t cpu_busy_cyc = 0U;

    while (true)
    {
        const uint64_t now = stm32f746::systick_ms();
        bool rx_activity = false;

        // 1. Drain RX frames and measure per-packet processing cycles.
        for (uint32_t budget = 0U; budget < 8U; ++budget)
        {
            auto rx = nif.poll_rx();
            if (!rx)
            {
                break;
            }
            rx_activity = true;
            const uint32_t t0 = stm32f746::dwt_cycles();
            (void)eth.on_rx(nif, std::move(rx.value()));
            const uint32_t cyc = stm32f746::dwt_cycles() - t0;
            tel.pkt_proc_cycles_total += cyc;
            ++tel.pkt_proc_count;
            if (cyc > tel.pkt_proc_max_cycles)
            {
                tel.pkt_proc_max_cycles = cyc;
            }
            cpu_busy_cyc += cyc;
        }

        // 2. Service protocol timers on RX activity or 1 ms tick; pump active TX streams.
        if (rx_activity || now != last_svc_ms)
        {
            last_svc_ms = now;
            const uint32_t svc_t0 = stm32f746::dwt_cycles();
            (void)reasm.expire_timeouts();
            (void)arp.service(nif);
            (void)icmpv6.service(nif);
            (void)dhcp.service(nif);
            (void)dns.service(nif);
            (void)tcp.service(nif);
            (void)tcp6.service(nif);
            tcp4_src.service();
            dns_cmd.service(refs);
            http_cmd.service();
            https_srv.service();
            while (bus.dispatch() > 0U)
            {
            }
            cpu_busy_cyc += (stm32f746::dwt_cycles() - svc_t0);
        }

        // 3. Deferred PHY link bounce (triggered via POST /cmd/link_bounce).
        if (tel.link_bounce_requested && now >= tel.link_bounce_at_ms)
        {
            tel.link_bounce_requested = false;
            stm32f746::uart_puts("[ETH] Executing MDIO BMCR link bounce (500ms power-down)...\n");
            eth_drv.phy_link_bounce();
            (void)nif.poll_link();
        }

        // 4. Periodic PHY link polling (every 100 ms).
        if ((now - last_phy_ms) >= k_phy_poll_interval_ms)
        {
            last_phy_ms = now;
            if (eth_drv.poll_phy())
            {
                (void)nif.poll_link();
                stm32f746::uart_printf("[ETH] Link %s (%uM %s, drops=%lu, recov=%lums)\n",
                                       eth_drv.link_up() ? "UP" : "DOWN",
                                       eth_drv.stats().speed_mbps,
                                       eth_drv.stats().full_duplex ? "FD" : "HD",
                                       static_cast<unsigned long>(eth_drv.stats().link_drops),
                                       static_cast<unsigned long>(eth_drv.stats().last_link_recovery_ms));
            }
        }

        // 5. DHCP 15-second fallback to static 192.168.8.210/24 if no DHCP server answered.
        if (!tel.dhcp_bound && !tel.static_fallback_applied &&
            (now - boot_ms) >= k_dhcp_fallback_timeout_ms)
        {
            tel.static_fallback_applied = true;
            (void)dhcp.stop();
            const charon::netif::ipv4_config fallback_cfg{
                charon::netif::ipv4_address::from_octets(192U, 168U, 8U, 210U),
                charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
                charon::netif::ipv4_address::from_octets(192U, 168U, 8U, 1U),
            };
            (void)nif.set_ipv4_config(fallback_cfg);
            stm32f746::led_set(1U, true);
            stm32f746::uart_puts("[DHCP] Timeout 15s -> static fallback 192.168.8.210/24\n");
        }

        // 6. Update CPU busy percentage every 1 second.
        if ((now - last_cpu_ms) >= 1000U)
        {
            const uint32_t now_cyc = stm32f746::dwt_cycles();
            const uint32_t win_cyc = now_cyc - cpu_win_start_cyc;
            if (win_cyc > 0U)
            {
                uint64_t pct = (cpu_busy_cyc * 100ULL) / static_cast<uint64_t>(win_cyc);
                if (pct > 100ULL)
                {
                    pct = 100ULL;
                }
                tel.cpu_busy_pct = static_cast<uint32_t>(pct);
            }
            cpu_win_start_cyc = now_cyc;
            cpu_busy_cyc = 0U;
            last_cpu_ms = now;
        }

        // 7. Periodic 10-second UART telemetry JSON line.
        if ((now - last_stat_ms) >= k_uart_stat_interval_ms)
        {
            last_stat_ms = now;
            char stat_buf[1280];
            const size_t slen = format_status_json(refs, stat_buf, sizeof(stat_buf));
            stm32f746::uart_puts("CHARON_STAT ");
            stm32f746::uart_write(stat_buf, slen);
            stm32f746::uart_puts("\n");
        }
    }
}
