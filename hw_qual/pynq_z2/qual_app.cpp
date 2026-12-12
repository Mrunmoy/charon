// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file qual_app.cpp
/// @brief Charon dual-stack physical Ethernet qualification application for PYNQ-Z2.

#include "qual_app.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/dns/packet.hpp"
#include "charon/http/codec.hpp"
#include "hw_qual_test_certs.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace pynq_qual
{

namespace
{

constexpr std::uint16_t k_port_udp_echo = 9000U;
constexpr std::uint16_t k_port_tcp_echo = 9001U;
constexpr std::uint16_t k_port_tcp_sink = 9002U;
constexpr std::uint16_t k_port_tcp_source = 9003U;
constexpr std::uint16_t k_port_http = 8080U;
constexpr std::uint16_t k_port_https = 8443U;

constexpr std::uint64_t k_dhcp_fallback_ms = 15000ULL;
constexpr std::uint64_t k_stat_interval_ms = 10000ULL;

void u64_to_str(std::uint64_t v, char* out, std::size_t cap) noexcept
{
    if (cap == 0U)
    {
        return;
    }
    char tmp[24U]{};
    std::size_t len = 0U;
    do
    {
        tmp[len++] = static_cast<char>('0' + (v % 10ULL));
        v /= 10ULL;
    } while (v != 0ULL && len < sizeof(tmp));
    std::size_t pos = 0U;
    while (len > 0U && pos + 1U < cap)
    {
        out[pos++] = tmp[--len];
    }
    out[pos] = '\0';
}

void format_ipv4(const charon::netif::ipv4_address& ip, char* out, std::size_t cap) noexcept
{
    std::snprintf(out, cap, "%u.%u.%u.%u",
                  static_cast<unsigned>((ip.value >> 24U) & 0xFFU),
                  static_cast<unsigned>((ip.value >> 16U) & 0xFFU),
                  static_cast<unsigned>((ip.value >> 8U) & 0xFFU),
                  static_cast<unsigned>(ip.value & 0xFFU));
}

void format_ipv6(const charon::netif::ipv6_address& ip, bool valid, char* out,
                 std::size_t cap) noexcept
{
    if (!valid)
    {
        if (cap > 0U)
        {
            out[0] = '\0';
        }
        return;
    }

    std::uint16_t groups[8U]{};
    for (std::size_t i = 0U; i < 8U; ++i)
    {
        groups[i] = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(ip.octets[i * 2U]) << 8U) |
            static_cast<std::uint16_t>(ip.octets[i * 2U + 1U]));
    }

    // Find longest run of zeros for RFC 5952 '::' compression.
    int best_start = -1;
    int best_len = 0;
    for (int i = 0; i < 8;)
    {
        if (groups[i] != 0U)
        {
            ++i;
            continue;
        }
        int j = i;
        while (j < 8 && groups[j] == 0U)
        {
            ++j;
        }
        if ((j - i) > best_len && (j - i) >= 2)
        {
            best_start = i;
            best_len = j - i;
        }
        i = j;
    }

    std::size_t pos = 0U;
    for (int i = 0; i < 8 && pos + 1U < cap;)
    {
        if (i == best_start)
        {
            const int n = std::snprintf(out + pos, cap - pos, "::");
            if (n > 0)
            {
                pos += static_cast<std::size_t>(n);
            }
            i += best_len;
            continue;
        }
        if (i > 0 && !(best_start >= 0 && i == best_start + best_len))
        {
            out[pos++] = ':';
        }
        const int n = std::snprintf(out + pos, cap - pos, "%x", static_cast<unsigned>(groups[i]));
        if (n > 0)
        {
            pos += static_cast<std::size_t>(n);
        }
        ++i;
    }
    if (pos < cap)
    {
        out[pos] = '\0';
    }
}

bool parse_ipv4_str(std::string_view s, charon::netif::ipv4_address& out) noexcept
{
    std::uint8_t octets[4U]{};
    std::size_t idx = 0U;
    std::size_t pos = 0U;
    while (idx < 4U && pos < s.size())
    {
        std::uint32_t val = 0U;
        std::size_t digits = 0U;
        while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9')
        {
            val = val * 10U + static_cast<std::uint32_t>(s[pos] - '0');
            if (val > 255U)
            {
                return false;
            }
            ++pos;
            ++digits;
        }
        if (digits == 0U)
        {
            return false;
        }
        octets[idx++] = static_cast<std::uint8_t>(val);
        if (idx < 4U)
        {
            if (pos >= s.size() || s[pos] != '.')
            {
                return false;
            }
            ++pos;
        }
    }
    if (idx != 4U || pos != s.size())
    {
        return false;
    }
    out = charon::netif::ipv4_address::from_octets(octets[0], octets[1], octets[2], octets[3]);
    return true;
}

bool extract_query_param(std::string_view query, std::string_view key,
                         std::string_view& out_val) noexcept
{
    std::size_t pos = 0U;
    while (pos < query.size())
    {
        const std::size_t amp = query.find('&', pos);
        const std::string_view pair =
            (amp == std::string_view::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
        const std::size_t eq = pair.find('=');
        if (eq != std::string_view::npos)
        {
            if (pair.substr(0U, eq) == key)
            {
                out_val = pair.substr(eq + 1U);
                return true;
            }
        }
        if (amp == std::string_view::npos)
        {
            break;
        }
        pos = amp + 1U;
    }
    return false;
}

std::uint16_t parse_u16(std::string_view s, std::uint16_t fallback) noexcept
{
    if (s.empty())
    {
        return fallback;
    }
    std::uint32_t v = 0U;
    for (const char c : s)
    {
        if (c < '0' || c > '9')
        {
            return fallback;
        }
        v = v * 10U + static_cast<std::uint32_t>(c - '0');
        if (v > 65535U)
        {
            return fallback;
        }
    }
    return static_cast<std::uint16_t>(v);
}

std::size_t find_content_length(std::string_view headers) noexcept
{
    std::size_t pos = 0U;
    while (pos < headers.size())
    {
        const std::size_t eol = headers.find("\r\n", pos);
        const std::string_view line =
            (eol == std::string_view::npos) ? headers.substr(pos) : headers.substr(pos, eol - pos);
        const std::size_t colon = line.find(':');
        if (colon != std::string_view::npos)
        {
            const std::string_view name = line.substr(0U, colon);
            if (charon::http::iequals_ascii(name, "Content-Length"))
            {
                std::size_t vpos = colon + 1U;
                while (vpos < line.size() && (line[vpos] == ' ' || line[vpos] == '\t'))
                {
                    ++vpos;
                }
                std::size_t val = 0U;
                while (vpos < line.size() && line[vpos] >= '0' && line[vpos] <= '9')
                {
                    val = val * 10U + static_cast<std::size_t>(line[vpos] - '0');
                    ++vpos;
                }
                return val;
            }
        }
        if (eol == std::string_view::npos)
        {
            break;
        }
        pos = eol + 2U;
    }
    return 0U;
}

} // namespace

// ── Construction ─────────────────────────────────────────────────────────────

qual_app::qual_app(pynq_gem_driver& drv, pynq_clock& clk, pynq_entropy& rng,
                   tracked_packet_pool& pool) noexcept
    : m_drv(drv)
    , m_clk(clk)
    , m_rng(rng)
    , m_pool(pool)
    , m_nif(0U, {m_drv, m_pool, m_bus})
    , m_arp({m_eth, m_bus, m_clk})
    , m_ipv4({m_eth, m_arp})
    , m_reasm(m_clk)
    , m_icmp(m_ipv4)
    , m_ipv6({m_eth, nullptr})
    , m_icmpv6({m_eth, m_ipv6, m_clk, this})
    , m_udp4({m_ipv4, &m_rng})
    , m_udp6({m_ipv6, &m_rng})
    , m_tcp4({m_ipv4, m_clk, &m_rng})
    , m_tcp6({m_ipv6, m_clk, &m_rng})
    , m_dhcp({m_udp4, m_clk, &m_rng})
    , m_dns({m_udp4, m_clk, &m_rng})
    , m_udp4_echo_obs(*this)
    , m_udp6_echo_obs(*this)
    , m_tcp4_echo_obs(*this)
    , m_tcp6_echo_obs(*this)
    , m_tcp_sink_obs(*this)
    , m_tcp_source_obs(*this)
    , m_http_srv_obs(*this)
    , m_https_srv_obs(*this)
    , m_dns_cmd_obs(*this)
    , m_http_cli_obs(*this)
    , m_https_cli_obs(*this)
    , m_https_srv_transport(m_tcp4, m_nif)
    , m_https_srv_tls(charon::tls::tls_role::server)
    , m_https_cli_transport(m_tcp4, m_nif)
    , m_https_cli_tls(charon::tls::tls_role::client)
{
}

// ── Initialization ───────────────────────────────────────────────────────────

bool qual_app::init() noexcept
{
    m_boot_ms = m_clk.now_ms();
    m_last_stat_ms = m_boot_ms;
    m_last_pmu_cycles = pmu_cycles();
    m_pmu_cycles_64 = 0ULL;
    m_cpu_window_start_cycles = 0ULL;
    m_cpu_window_busy_cycles = 0ULL;

    // Register L2 -> L3 -> L4 handlers.
    m_ipv4.set_reassembler(&m_reasm);
    m_ipv6.set_neighbor_resolver(&m_icmpv6);

    if (m_eth.register_handler(charon::eth::ethertype::arp, m_arp) != charon::core::error::ok ||
        m_eth.register_handler(charon::eth::ethertype::ipv4, m_ipv4) != charon::core::error::ok ||
        m_eth.register_handler(charon::eth::ethertype::ipv6, m_ipv6) != charon::core::error::ok)
    {
        uart_puts("[ERR] eth handler registration failed\r\n");
        return false;
    }

    if (m_ipv4.register_handler(charon::ipv4::protocol::icmp, m_icmp) != charon::core::error::ok ||
        m_ipv4.register_handler(charon::ipv4::protocol::udp, m_udp4) != charon::core::error::ok ||
        m_ipv4.register_handler(charon::ipv4::protocol::tcp, m_tcp4) != charon::core::error::ok)
    {
        uart_puts("[ERR] ipv4 handler registration failed\r\n");
        return false;
    }

    if (m_ipv6.register_handler(charon::ipv6::next_header::icmpv6, m_icmpv6) !=
            charon::core::error::ok ||
        m_ipv6.register_handler(charon::ipv6::next_header::udp, m_udp6) !=
            charon::core::error::ok ||
        m_ipv6.register_handler(charon::ipv6::next_header::tcp, m_tcp6) !=
            charon::core::error::ok)
    {
        uart_puts("[ERR] ipv6 handler registration failed\r\n");
        return false;
    }

    // Bind wire services.
    if (!m_udp4.bind({k_port_udp_echo, charon::netif::ipv4_address::any(), m_udp4_echo_obs}) ||
        !m_udp6.bind({k_port_udp_echo, charon::netif::ipv6_address::unspecified(), m_udp6_echo_obs}))
    {
        uart_puts("[ERR] UDP :9000 bind failed\r\n");
        return false;
    }

    if (!m_tcp4.listen({k_port_tcp_echo, m_tcp4_echo_obs}) ||
        !m_tcp6.listen({k_port_tcp_echo, m_tcp6_echo_obs}) ||
        !m_tcp4.listen({k_port_tcp_sink, m_tcp_sink_obs}) ||
        !m_tcp4.listen({k_port_tcp_source, m_tcp_source_obs}) ||
        !m_tcp4.listen({k_port_http, m_http_srv_obs}) ||
        !m_tcp4.listen({k_port_https, m_https_srv_obs}))
    {
        uart_puts("[ERR] TCP listener setup failed\r\n");
        return false;
    }

    // Pre-load canonical HW qual ECDSA P-256 server cert/key and root CA.
    const charon::tls::tls_credentials srv_creds{
        {},
        charon::hw_qual::certs::kDeviceCertPem,
        charon::hw_qual::certs::kDeviceKeyPem,
    };
    if (m_https_srv_tls.set_credentials(srv_creds) != charon::core::error::ok)
    {
        uart_printf("[WARN] HTTPS server credentials init failed (err=%d)\r\n",
                    m_https_srv_tls.last_backend_error());
    }
    if (m_https_srv_tls.bind({m_https_srv_transport, m_https_srv_obs}) != charon::core::error::ok)
    {
        uart_puts("[WARN] HTTPS server bind failed\r\n");
    }

    const charon::tls::tls_credentials cli_creds{
        charon::hw_qual::certs::kCaCertPem,
        {},
        {},
    };
    if (m_https_cli_tls.set_credentials(cli_creds) != charon::core::error::ok)
    {
        uart_printf("[WARN] HTTPS client CA init failed (err=%d)\r\n",
                    m_https_cli_tls.last_backend_error());
    }
    if (m_https_cli_tls.bind({m_https_cli_transport, m_https_cli_obs}) != charon::core::error::ok)
    {
        uart_puts("[WARN] HTTPS client bind failed\r\n");
    }

    // Configure initial DNS server default.
    const std::array<charon::netif::ipv4_address, 1U> def_dns = {m_dns_server};
    (void)m_dns.set_servers(def_dns);

    // Poll initial link state, start DHCPv4 and IPv6 SLAAC/DAD.
    (void)m_nif.poll_link();
    if (m_dhcp.start(m_nif, this) != charon::core::error::ok)
    {
        uart_puts("[WARN] DHCP start returned error\r\n");
    }
    if (m_icmpv6.start_slaac(m_nif) != charon::core::error::ok)
    {
        uart_puts("[WARN] IPv6 SLAAC start returned error\r\n");
    }

    uart_puts("[BOOT] Dual-stack Charon initialized; DHCPv4 + IPv6 SLAAC started\r\n");
    return true;
}

// ── Main Poll Loop ───────────────────────────────────────────────────────────

void qual_app::poll() noexcept
{
    const std::uint32_t cyc_now = pmu_cycles();
    m_pmu_cycles_64 += static_cast<std::uint64_t>(cyc_now - m_last_pmu_cycles);
    m_last_pmu_cycles = cyc_now;

    const std::uint64_t now_ms = m_clk.now_ms();
    const std::uint32_t busy_t0 = pmu_cycles();
    bool did_work = false;

    // 1. Drain RX frames from GEM0 DMA ring.
    for (std::uint32_t budget = 0U; budget < 32U; ++budget)
    {
        auto rx = m_nif.poll_rx();
        if (!rx)
        {
            break;
        }
        did_work = true;
        const std::uint32_t p0 = pmu_cycles();
        (void)m_eth.on_rx(m_nif, std::move(rx.value()));
        const std::uint32_t p1 = pmu_cycles();
        const std::uint32_t proc_cycles = p1 - p0;
        m_pkt_proc_total_cycles += static_cast<std::uint64_t>(proc_cycles);
        ++m_pkt_proc_samples;
        if (proc_cycles > m_pkt_proc_max_cycles)
        {
            m_pkt_proc_max_cycles = proc_cycles;
        }
    }

    // 2. Service all protocol timers & reassemblers.
    (void)m_arp.service(m_nif);
    (void)m_reasm.expire_timeouts();
    (void)m_icmpv6.service(m_nif);
    (void)m_dhcp.service(m_nif);
    (void)m_dns.service(m_nif);
    (void)m_tcp4.service(m_nif);
    (void)m_tcp6.service(m_nif);
    (void)m_bus.dispatch();

    if (m_https_srv_active)
    {
        (void)m_https_srv_tls.service();
    }
    if (m_http_cli.active && m_http_cli.is_https)
    {
        (void)m_https_cli_tls.service();
    }

    // 3. Service queued TCP echo backpressure, streaming TCP TX sources, and async HTTP commands.
    service_echo_queues();
    service_tx_sources();
    service_async_cmds(now_ms);

    // 4. Poll PHY link state (~100ms cadence inside driver).
    m_drv.poll_link(now_ms);
    (void)m_nif.poll_link();

    // 5. Execute scheduled link bounce (after HTTP response has flushed).
    if (m_bounce_at_ms != 0ULL && now_ms >= m_bounce_at_ms)
    {
        m_bounce_at_ms = 0ULL;
        uart_puts("[CMD] Executing MDIO BMCR link bounce (500ms power-down)...\r\n");
        const std::uint32_t rec_ms = m_drv.bounce_link(m_clk);
        (void)m_nif.poll_link();
        uart_printf("[CMD] Link bounce complete: link_up=%d recovery_ms=%u\r\n",
                    m_drv.link_up() ? 1 : 0, static_cast<unsigned>(rec_ms));
    }

    // 6. DHCPv4 15-second fallback to 192.168.8.211/24 only if DHCP fails.
    if (!m_dhcp_bound && !m_fallback_applied && (now_ms - m_boot_ms) >= k_dhcp_fallback_ms)
    {
        m_fallback_applied = true;
        (void)m_dhcp.stop();
        const charon::netif::ipv4_config fallback_cfg{
            charon::netif::ipv4_address::from_octets(192U, 168U, 8U, 211U),
            charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
            charon::netif::ipv4_address::from_octets(192U, 168U, 8U, 1U),
        };
        (void)m_nif.set_ipv4_config(fallback_cfg);
        uart_puts("[DHCP] Timeout after 15s; applied static fallback 192.168.8.211/24\r\n");
    }

    // 7. Update CPU busy percentage over ~1 second cycle window (~650M cycles at 650 MHz).
    const std::uint32_t busy_t1 = pmu_cycles();
    if (did_work)
    {
        m_cpu_window_busy_cycles += static_cast<std::uint64_t>(busy_t1 - busy_t0);
    }
    const std::uint64_t win_elapsed = m_pmu_cycles_64 - m_cpu_window_start_cycles;
    if (win_elapsed >= 650000000ULL)
    {
        std::uint64_t pct = (m_cpu_window_busy_cycles * 100ULL) / win_elapsed;
        if (pct > 100ULL)
        {
            pct = 100ULL;
        }
        m_cpu_busy_pct = static_cast<std::uint32_t>(pct);
        m_cpu_window_start_cycles = m_pmu_cycles_64;
        m_cpu_window_busy_cycles = 0ULL;
    }

    // 8. Periodic 10-second UART JSON status line.
    if ((now_ms - m_last_stat_ms) >= k_stat_interval_ms)
    {
        m_last_stat_ms = now_ms;
        static char s_stat_buf[1536U];
        const std::size_t n = format_status_json(s_stat_buf, sizeof(s_stat_buf));
        uart_puts("CHARON_STAT ");
        uart_write_bytes(s_stat_buf, n);
        uart_puts("\r\n");
    }
}

// ── DHCP & ICMPv6 Observers ──────────────────────────────────────────────────

void qual_app::on_dhcp_event(charon::dhcp::dhcp_event event,
                             const charon::dhcp::lease_info& lease) noexcept
{
    char ip_s[20U]{};
    char mask_s[20U]{};
    char gw_s[20U]{};
    format_ipv4(lease.address, ip_s, sizeof(ip_s));
    format_ipv4(lease.netmask, mask_s, sizeof(mask_s));
    format_ipv4(lease.gateway, gw_s, sizeof(gw_s));

    if (event == charon::dhcp::dhcp_event::lease_bound ||
        event == charon::dhcp::dhcp_event::lease_renewed)
    {
        m_dhcp_bound = true;
        if (lease.dns_count > 0U && !lease.dns_servers[0].is_unspecified())
        {
            m_dns_server = lease.dns_servers[0];
            const std::array<charon::netif::ipv4_address, 1U> srvs = {m_dns_server};
            (void)m_dns.set_servers(srvs);
        }
        uart_printf("[DHCP] %s ip=%s mask=%s gw=%s lease=%us\r\n",
                    (event == charon::dhcp::dhcp_event::lease_bound) ? "BOUND" : "RENEWED", ip_s,
                    mask_s, gw_s, static_cast<unsigned>(lease.lease_time_s));
    }
    else
    {
        m_dhcp_bound = false;
        uart_puts("[DHCP] LEASE LOST\r\n");
    }
}

void qual_app::on_echo_reply(const charon::netif::ipv6_address& /*src*/, std::uint16_t /*id*/,
                             std::uint16_t /*seq*/,
                             std::span<const std::uint8_t> /*payload*/) noexcept
{
}

void qual_app::on_slaac_address_ready(charon::core::interface_id /*if_id*/,
                                      const charon::netif::ipv6_address& addr) noexcept
{
    char buf[48U]{};
    format_ipv6(addr, true, buf, sizeof(buf));
    uart_printf("[IPv6] SLAAC address ready: %s\r\n", buf);
}

void qual_app::on_dad_conflict(charon::core::interface_id /*if_id*/,
                               const charon::netif::ipv6_address& addr) noexcept
{
    char buf[48U]{};
    format_ipv6(addr, true, buf, sizeof(buf));
    uart_printf("[IPv6] DAD conflict: %s\r\n", buf);
}

// ── Telemetry JSON Formatter ─────────────────────────────────────────────────

std::size_t qual_app::format_status_json(char* out, std::size_t cap) const noexcept
{
    char ip4_s[20U]{};
    char ip6_ll_s[48U]{};
    char ip6_gl_s[48U]{};
    format_ipv4(m_nif.ipv4().address, ip4_s, sizeof(ip4_s));
    format_ipv6(m_nif.ipv6().link_local, m_nif.ipv6().link_local_valid, ip6_ll_s, sizeof(ip6_ll_s));
    format_ipv6(m_nif.ipv6().global, m_nif.ipv6().global_valid, ip6_gl_s, sizeof(ip6_gl_s));

    const auto& dt = m_drv.telemetry();
    const auto& tcp4_s = m_tcp4.stats();
    const auto& tcp6_s = m_tcp6.stats();
    const auto& udp4_s = m_udp4.stats();
    const auto& udp6_s = m_udp6.stats();
    const auto& icmp4_s = m_icmp.stats();
    const auto& icmp6_s = m_icmpv6.stats();
    const auto& reasm_s = m_reasm.stats();

    const std::uint32_t reasm_drops =
        reasm_s.fragments_dropped_malformed + reasm_s.fragments_dropped_overlap +
        reasm_s.fragments_dropped_oversize + reasm_s.fragments_dropped_hole_limit +
        reasm_s.datagrams_dropped_no_buffer + reasm_s.reassembly_timeouts;

    const std::uint32_t pkt_proc_avg =
        (m_pkt_proc_samples > 0U)
            ? static_cast<std::uint32_t>(m_pkt_proc_total_cycles / m_pkt_proc_samples)
            : 0U;
    const std::uint32_t cache_maint_avg =
        (dt.cache_maint_samples > 0U)
            ? static_cast<std::uint32_t>(dt.cache_maint_total_cycles / dt.cache_maint_samples)
            : 0U;
    const std::uint32_t dma_rx_avg =
        (dt.dma_rx_samples > 0U)
            ? static_cast<std::uint32_t>(dt.dma_rx_total_cycles / dt.dma_rx_samples)
            : 0U;

    char uptime_s[24U]{};
    char rx_bytes_s[24U]{};
    char tx_bytes_s[24U]{};
    u64_to_str(m_clk.now_ms() - m_boot_ms, uptime_s, sizeof(uptime_s));
    u64_to_str(dt.rx_bytes, rx_bytes_s, sizeof(rx_bytes_s));
    u64_to_str(dt.tx_bytes, tx_bytes_s, sizeof(tx_bytes_s));

    const int n = std::snprintf(
        out, cap,
        "{"
        "\"board\":\"pynq-z2\","
        "\"runtime\":\"baremetal\","
        "\"uptime_ms\":%s,"
        "\"ip4\":\"%s\","
        "\"ip6_ll\":\"%s\","
        "\"ip6_global\":\"%s\","
        "\"link_up\":%s,"
        "\"link_drops\":%u,"
        "\"rx_frames\":%u,"
        "\"tx_frames\":%u,"
        "\"rx_bytes\":%s,"
        "\"tx_bytes\":%s,"
        "\"rx_drops\":%u,"
        "\"tx_busy\":%u,"
        "\"pool_free\":%u,"
        "\"pool_min_free\":%u,"
        "\"pool_total\":%u,"
        "\"pool_exhausted\":%u,"
        "\"tcp_active\":%u,"
        "\"tcp_accepted\":%u,"
        "\"tcp_closed\":%u,"
        "\"tcp_retransmits\":%u,"
        "\"udp_rx\":%u,"
        "\"udp_tx\":%u,"
        "\"icmp_rx\":%u,"
        "\"icmpv6_rx\":%u,"
        "\"ipv4_reasm_ok\":%u,"
        "\"ipv4_reasm_drops\":%u,"
        "\"pkt_proc_avg_cycles\":%u,"
        "\"pkt_proc_max_cycles\":%u,"
        "\"cache_maint_avg_cycles\":%u,"
        "\"dma_rx_avg_cycles\":%u,"
        "\"cpu_busy_pct\":%u,"
        "\"stack_hwm_bytes\":%u,"
        "\"stack_total_bytes\":%u,"
        "\"heap_alloc_count\":%u,"
        "\"dma_ownership_errors\":%u,"
        "\"last_link_recovery_ms\":%u"
        "}",
        uptime_s,
        ip4_s,
        ip6_ll_s,
        ip6_gl_s,
        m_drv.link_up() ? "true" : "false",
        static_cast<unsigned>(dt.link_drops),
        static_cast<unsigned>(dt.rx_frames),
        static_cast<unsigned>(dt.tx_frames),
        rx_bytes_s,
        tx_bytes_s,
        static_cast<unsigned>(dt.rx_drops + m_nif.stats().rx_drops),
        static_cast<unsigned>(dt.tx_busy),
        static_cast<unsigned>(m_pool.available()),
        static_cast<unsigned>(m_pool.min_free()),
        static_cast<unsigned>(m_pool.capacity()),
        static_cast<unsigned>(m_pool.exhausted_count()),
        static_cast<unsigned>(m_tcp_active),
        static_cast<unsigned>(m_tcp_accepted),
        static_cast<unsigned>(m_tcp_closed),
        static_cast<unsigned>(tcp4_s.tx_retransmits + tcp6_s.tx_retransmits),
        static_cast<unsigned>(udp4_s.rx_delivered + udp6_s.rx_delivered),
        static_cast<unsigned>(udp4_s.tx_sent + udp6_s.tx_sent),
        static_cast<unsigned>(icmp4_s.rx_echo_requests),
        static_cast<unsigned>(icmp6_s.rx_echo_requests),
        static_cast<unsigned>(reasm_s.datagrams_reassembled),
        static_cast<unsigned>(reasm_drops),
        static_cast<unsigned>(pkt_proc_avg),
        static_cast<unsigned>(m_pkt_proc_max_cycles),
        static_cast<unsigned>(cache_maint_avg),
        static_cast<unsigned>(dma_rx_avg),
        static_cast<unsigned>(m_cpu_busy_pct),
        static_cast<unsigned>(stack_hwm_bytes()),
        static_cast<unsigned>(stack_total_bytes()),
        static_cast<unsigned>(heap_alloc_count()),
        static_cast<unsigned>(m_drv.dma_ownership_errors()),
        static_cast<unsigned>(dt.last_link_recovery_ms));

    if (n <= 0)
    {
        return 0U;
    }
    return (static_cast<std::size_t>(n) < cap) ? static_cast<std::size_t>(n) : (cap - 1U);
}

// ── TCP Connection Accounting ────────────────────────────────────────────────

void qual_app::on_tcp_conn_opened() noexcept
{
    ++m_tcp_active;
    ++m_tcp_accepted;
}

void qual_app::on_tcp_conn_closed() noexcept
{
    if (m_tcp_active > 0U)
    {
        --m_tcp_active;
    }
    ++m_tcp_closed;
}

// ── UDP Echo (:9000, IPv4 & IPv6) ────────────────────────────────────────────

void qual_app::udp4_echo_obs::on_udp_datagram(const charon::udp::datagram_info& info,
                                              std::span<const std::uint8_t> payload) noexcept
{
    charon::udp::send_params tx{k_port_udp_echo, info.src_ip, info.src_port};
    tx.dont_fragment = false;
    (void)m_app.m_udp4.send(info.nif, tx, payload);
}

void qual_app::udp6_echo_obs::on_udp6_datagram(const charon::udp::datagram6_info& info,
                                               std::span<const std::uint8_t> payload) noexcept
{
    const charon::udp::send6_params tx{k_port_udp_echo, info.src_ip, info.src_port};
    (void)m_app.m_udp6.send(info.nif, tx, payload);
}

// ── TCP Echo (:9001, IPv4 & IPv6) ────────────────────────────────────────────

void qual_app::enqueue_tcp_echo(bool is_v6, charon::tcp::connection_handle handle,
                                std::span<const std::uint8_t> data) noexcept
{
    if (data.empty())
    {
        return;
    }

    echo_conn_slot* slot = nullptr;
    for (auto& s : m_echo_conns)
    {
        if (s.active && s.is_v6 == is_v6 && s.handle == handle)
        {
            slot = &s;
            break;
        }
    }

    // Fast path: if no bytes are queued yet, try direct send first.
    std::size_t offset = 0U;
    if (slot == nullptr || slot->len == 0U)
    {
        const auto res = is_v6 ? m_tcp6.send(m_nif, handle, data) : m_tcp4.send(m_nif, handle, data);
        if (res)
        {
            offset = res.value();
            if (offset >= data.size())
            {
                return;
            }
        }
        else if (res.err() != charon::core::error::would_block)
        {
            return;
        }
    }

    // Queue any unsent tail in a per-connection static ring buffer.
    if (slot == nullptr)
    {
        for (auto& s : m_echo_conns)
        {
            if (!s.active)
            {
                s.active = true;
                s.is_v6 = is_v6;
                s.peer_closed = false;
                s.handle = handle;
                s.head = 0U;
                s.len = 0U;
                slot = &s;
                break;
            }
        }
    }
    if (slot == nullptr)
    {
        return;
    }

    const std::size_t rem = data.size() - offset;
    const std::size_t cap = slot->buf.size();
    const std::size_t avail = cap - slot->len;
    const std::size_t take = (rem < avail) ? rem : avail;
    if (take == 0U)
    {
        return;
    }
    const std::size_t tail = (slot->head + slot->len) % cap;
    const std::size_t first = (take < (cap - tail)) ? take : (cap - tail);
    std::memcpy(slot->buf.data() + tail, data.data() + offset, first);
    if (take > first)
    {
        std::memcpy(slot->buf.data(), data.data() + offset + first, take - first);
    }
    slot->len += take;
}

void qual_app::close_tcp_echo(bool is_v6, charon::tcp::connection_handle handle) noexcept
{
    for (auto& s : m_echo_conns)
    {
        if (s.active && s.is_v6 == is_v6 && s.handle == handle)
        {
            if (s.len > 0U)
            {
                s.peer_closed = true;
                return;
            }
            s.active = false;
            break;
        }
    }
    if (is_v6)
    {
        (void)m_tcp6.close(m_nif, handle);
    }
    else
    {
        (void)m_tcp4.close(m_nif, handle);
    }
    on_tcp_conn_closed();
}

void qual_app::service_echo_queues() noexcept
{
    for (auto& s : m_echo_conns)
    {
        if (!s.active)
        {
            continue;
        }
        const std::size_t cap = s.buf.size();
        while (s.len > 0U)
        {
            const std::size_t chunk = (s.len < (cap - s.head)) ? s.len : (cap - s.head);
            const std::span<const std::uint8_t> view(s.buf.data() + s.head, chunk);
            const auto res =
                s.is_v6 ? m_tcp6.send(m_nif, s.handle, view) : m_tcp4.send(m_nif, s.handle, view);
            if (res && res.value() > 0U)
            {
                s.head = (s.head + res.value()) % cap;
                s.len -= res.value();
            }
            else if (!res && res.err() != charon::core::error::would_block)
            {
                s.len = 0U;
                s.peer_closed = true;
                break;
            }
            else
            {
                break;
            }
        }
        if (s.len == 0U && s.peer_closed)
        {
            if (s.is_v6)
            {
                (void)m_tcp6.close(m_nif, s.handle);
            }
            else
            {
                (void)m_tcp4.close(m_nif, s.handle);
            }
            s.active = false;
            on_tcp_conn_closed();
        }
    }
}

void qual_app::tcp4_echo_obs::on_tcp_connected(charon::tcp::connection_handle /*handle*/) noexcept
{
    m_app.on_tcp_conn_opened();
}

void qual_app::tcp4_echo_obs::on_tcp_data(charon::tcp::connection_handle handle,
                                          std::span<const std::uint8_t> data) noexcept
{
    m_app.enqueue_tcp_echo(false, handle, data);
}

void qual_app::tcp4_echo_obs::on_tcp_closed(charon::tcp::connection_handle handle,
                                            charon::core::error /*reason*/) noexcept
{
    m_app.close_tcp_echo(false, handle);
}

void qual_app::tcp6_echo_obs::on_tcp_connected(charon::tcp::connection_handle /*handle*/) noexcept
{
    m_app.on_tcp_conn_opened();
}

void qual_app::tcp6_echo_obs::on_tcp_data(charon::tcp::connection_handle handle,
                                          std::span<const std::uint8_t> data) noexcept
{
    m_app.enqueue_tcp_echo(true, handle, data);
}

void qual_app::tcp6_echo_obs::on_tcp_closed(charon::tcp::connection_handle handle,
                                            charon::core::error /*reason*/) noexcept
{
    m_app.close_tcp_echo(true, handle);
}

// ── TCP RX Sink (:9002, IPv4) ────────────────────────────────────────────────

void qual_app::tcp_sink_obs::on_tcp_connected(charon::tcp::connection_handle /*handle*/) noexcept
{
    m_app.on_tcp_conn_opened();
}

void qual_app::tcp_sink_obs::on_tcp_data(charon::tcp::connection_handle /*handle*/,
                                         std::span<const std::uint8_t> /*data*/) noexcept
{
}

void qual_app::tcp_sink_obs::on_tcp_closed(charon::tcp::connection_handle handle,
                                           charon::core::error /*reason*/) noexcept
{
    (void)m_app.m_tcp4.close(m_app.m_nif, handle);
    m_app.on_tcp_conn_closed();
}

// ── TCP TX Source (:9003, IPv4) ──────────────────────────────────────────────

void qual_app::tcp_source_obs::on_tcp_connected(charon::tcp::connection_handle handle) noexcept
{
    m_app.on_tcp_conn_opened();
    for (auto& s : m_app.m_tx_sources)
    {
        if (!s.active)
        {
            s = tx_source_slot{};
            s.active = true;
            s.handle = handle;
            return;
        }
    }
    (void)m_app.m_tcp4.close(m_app.m_nif, handle);
}

void qual_app::tcp_source_obs::on_tcp_data(charon::tcp::connection_handle handle,
                                           std::span<const std::uint8_t> data) noexcept
{
    for (auto& s : m_app.m_tx_sources)
    {
        if (s.active && s.handle == handle && !s.hdr_done)
        {
            const std::size_t need = 4U - s.hdr_len;
            const std::size_t take = (data.size() < need) ? data.size() : need;
            std::memcpy(s.hdr_buf.data() + s.hdr_len, data.data(), take);
            s.hdr_len = static_cast<std::uint8_t>(s.hdr_len + take);
            if (s.hdr_len == 4U)
            {
                s.target_bytes = charon::core::load_be32(
                    std::span<const std::uint8_t, 4U>(s.hdr_buf.data(), 4U));
                s.sent_bytes = 0U;
                s.hdr_done = true;
            }
            return;
        }
    }
}

void qual_app::tcp_source_obs::on_tcp_closed(charon::tcp::connection_handle handle,
                                             charon::core::error /*reason*/) noexcept
{
    for (auto& s : m_app.m_tx_sources)
    {
        if (s.active && s.handle == handle)
        {
            s.active = false;
            break;
        }
    }
    (void)m_app.m_tcp4.close(m_app.m_nif, handle);
    m_app.on_tcp_conn_closed();
}

void qual_app::service_tx_sources() noexcept
{
    static std::array<std::uint8_t, 1400U> s_chunk{};
    for (auto& s : m_tx_sources)
    {
        if (!s.active || !s.hdr_done)
        {
            continue;
        }
        if (s.sent_bytes >= s.target_bytes)
        {
            (void)m_tcp4.close(m_nif, s.handle);
            s.active = false;
            continue;
        }
        const std::uint32_t rem = s.target_bytes - s.sent_bytes;
        const std::size_t to_send = (rem < s_chunk.size()) ? static_cast<std::size_t>(rem) : s_chunk.size();
        for (std::size_t i = 0U; i < to_send; ++i)
        {
            s_chunk[i] = static_cast<std::uint8_t>((s.sent_bytes + i) & 0xFFU);
        }
        const auto res = m_tcp4.send(m_nif, s.handle, std::span<const std::uint8_t>(s_chunk.data(), to_send));
        if (res)
        {
            s.sent_bytes += static_cast<std::uint32_t>(res.value());
            if (s.sent_bytes >= s.target_bytes)
            {
                (void)m_tcp4.close(m_nif, s.handle);
                s.active = false;
            }
        }
        else if (res.err() != charon::core::error::would_block)
        {
            (void)m_tcp4.close(m_nif, s.handle);
            s.active = false;
        }
    }
}

// ── HTTP Server (:8080, IPv4) ────────────────────────────────────────────────

void qual_app::http_srv_obs::on_tcp_connected(charon::tcp::connection_handle handle) noexcept
{
    m_app.on_tcp_conn_opened();
    for (auto& s : m_app.m_http_conns)
    {
        if (!s.active)
        {
            s.active = true;
            s.handle = handle;
            s.rx_len = 0U;
            s.waiting_async = false;
            return;
        }
    }
    (void)m_app.m_tcp4.close(m_app.m_nif, handle);
}

void qual_app::http_srv_obs::on_tcp_data(charon::tcp::connection_handle handle,
                                         std::span<const std::uint8_t> data) noexcept
{
    for (auto& s : m_app.m_http_conns)
    {
        if (!s.active || s.handle != handle || s.waiting_async)
        {
            continue;
        }
        const std::size_t space = s.rx_buf.size() - s.rx_len;
        const std::size_t take = (data.size() < space) ? data.size() : space;
        if (take > 0U)
        {
            std::memcpy(s.rx_buf.data() + s.rx_len, data.data(), take);
            s.rx_len += take;
        }
        const std::string_view req(s.rx_buf.data(), s.rx_len);
        const std::size_t hdr_end = req.find("\r\n\r\n");
        if (hdr_end == std::string_view::npos)
        {
            return;
        }
        const std::size_t content_len = find_content_length(req.substr(0U, hdr_end));
        const std::size_t body_have = s.rx_len - (hdr_end + 4U);
        if (body_have < content_len && s.rx_len < s.rx_buf.size())
        {
            return;
        }
        m_app.handle_http_request(s);
        return;
    }
}

void qual_app::http_srv_obs::on_tcp_closed(charon::tcp::connection_handle handle,
                                           charon::core::error /*reason*/) noexcept
{
    for (auto& s : m_app.m_http_conns)
    {
        if (s.active && s.handle == handle)
        {
            s.active = false;
            s.waiting_async = false;
            break;
        }
    }
    if (m_app.m_dns_cmd.active && m_app.m_dns_cmd.http_handle == handle)
    {
        m_app.m_dns_cmd.http_handle = {};
    }
    if (m_app.m_http_cli.active && m_app.m_http_cli.http_handle == handle)
    {
        m_app.m_http_cli.http_handle = {};
    }
    (void)m_app.m_tcp4.close(m_app.m_nif, handle);
    m_app.on_tcp_conn_closed();
}

void qual_app::send_http_response(charon::tcp::connection_handle handle, int status_code,
                                  const char* reason, const char* content_type, const void* body,
                                  std::size_t body_len) noexcept
{
    if (!handle.valid())
    {
        return;
    }
    static char s_hdr[256U];
    const int hdr_n = std::snprintf(
        s_hdr, sizeof(s_hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %u\r\n"
        "Connection: close\r\n\r\n",
        status_code, reason, content_type, static_cast<unsigned>(body_len));
    if (hdr_n > 0)
    {
        const std::size_t clamped =
            (static_cast<std::size_t>(hdr_n) < sizeof(s_hdr)) ? static_cast<std::size_t>(hdr_n)
                                                              : (sizeof(s_hdr) - 1U);
        (void)m_tcp4.send(m_nif, handle,
                          std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s_hdr),
                                                        clamped));
    }
    if (body != nullptr && body_len > 0U)
    {
        (void)m_tcp4.send(m_nif, handle,
                          std::span<const std::uint8_t>(static_cast<const std::uint8_t*>(body),
                                                        body_len));
    }
    (void)m_tcp4.close(m_nif, handle);
}

void qual_app::handle_http_request(http_conn_slot& slot) noexcept
{
    const std::string_view raw(slot.rx_buf.data(), slot.rx_len);
    const std::size_t hdr_end = raw.find("\r\n\r\n");
    const std::size_t line_end = raw.find("\r\n");
    if (line_end == std::string_view::npos || hdr_end == std::string_view::npos)
    {
        send_http_response(slot.handle, 400, "Bad Request", "text/plain", "bad request", 11U);
        slot.active = false;
        return;
    }

    const std::string_view req_line = raw.substr(0U, line_end);
    const std::size_t sp1 = req_line.find(' ');
    const std::size_t sp2 = (sp1 != std::string_view::npos) ? req_line.find(' ', sp1 + 1U) : std::string_view::npos;
    if (sp1 == std::string_view::npos || sp2 == std::string_view::npos)
    {
        send_http_response(slot.handle, 400, "Bad Request", "text/plain", "bad request", 11U);
        slot.active = false;
        return;
    }

    const std::string_view method = req_line.substr(0U, sp1);
    const std::string_view target = req_line.substr(sp1 + 1U, sp2 - sp1 - 1U);
    const std::size_t qpos = target.find('?');
    const std::string_view path = (qpos == std::string_view::npos) ? target : target.substr(0U, qpos);
    const std::string_view query =
        (qpos == std::string_view::npos) ? std::string_view{} : target.substr(qpos + 1U);
    const std::string_view body = raw.substr(hdr_end + 4U);

    if (method == "GET" && path == "/status")
    {
        static char s_json[1536U];
        const std::size_t n = format_status_json(s_json, sizeof(s_json));
        send_http_response(slot.handle, 200, "OK", "application/json", s_json, n);
        slot.active = false;
        return;
    }

    if (method == "POST" && path == "/echo")
    {
        send_http_response(slot.handle, 200, "OK", "application/octet-stream", body.data(), body.size());
        slot.active = false;
        return;
    }

    if (method == "POST" && path == "/cmd/link_bounce")
    {
        constexpr std::string_view resp = "{\"ok\":true,\"action\":\"link_bounce\",\"scheduled\":true}";
        send_http_response(slot.handle, 200, "OK", "application/json", resp.data(), resp.size());
        slot.active = false;
        m_bounce_at_ms = m_clk.now_ms() + 100ULL;
        return;
    }

    if (method == "POST" && path == "/cmd/pool_exhaust")
    {
        std::array<charon::core::packet_lease, tracked_packet_pool::k_pool_count> held{};
        std::size_t count = 0U;
        while (count < held.size())
        {
            auto lease = charon::core::acquire_packet(m_pool, 0U);
            if (!lease)
            {
                break;
            }
            held[count++] = std::move(lease.value());
        }
        // Trigger one guaranteed exhaustion failure.
        auto extra = charon::core::acquire_packet(m_pool, 0U);
        const bool exhausted_hit = !extra;
        // Release all held buffers immediately.
        for (std::size_t i = 0U; i < count; ++i)
        {
            held[i].reset();
        }
        char resp[192U]{};
        const int n = std::snprintf(
            resp, sizeof(resp),
            "{\"ok\":%s,\"drained\":%u,\"pool_exhausted\":%u,\"pool_free\":%u,\"pool_total\":%u}",
            exhausted_hit ? "true" : "false", static_cast<unsigned>(count),
            static_cast<unsigned>(m_pool.exhausted_count()),
            static_cast<unsigned>(m_pool.available()),
            static_cast<unsigned>(m_pool.capacity()));
        const std::size_t resp_len =
            (n <= 0) ? 0U
                     : ((static_cast<std::size_t>(n) < sizeof(resp)) ? static_cast<std::size_t>(n)
                                                                     : (sizeof(resp) - 1U));
        send_http_response(slot.handle, 200, "OK", "application/json", resp, resp_len);
        slot.active = false;
        return;
    }

    if (method == "POST" && path == "/cmd/dns")
    {
        if (m_dns_cmd.active)
        {
            constexpr std::string_view busy = "{\"ok\":false,\"error\":\"dns_busy\"}";
            send_http_response(slot.handle, 503, "Service Unavailable", "application/json",
                               busy.data(), busy.size());
            slot.active = false;
            return;
        }
        std::string_view host_sv{};
        std::string_view server_sv{};
        std::string_view port_sv{};
        if (!extract_query_param(query, "host", host_sv) || host_sv.empty() ||
            host_sv.size() >= m_dns_cmd.host.size() ||
            host_sv.find('"') != std::string_view::npos ||
            host_sv.find('\\') != std::string_view::npos)
        {
            constexpr std::string_view bad = "{\"ok\":false,\"error\":\"missing_host\"}";
            send_http_response(slot.handle, 400, "Bad Request", "application/json", bad.data(),
                               bad.size());
            slot.active = false;
            return;
        }
        charon::netif::ipv4_address srv_ip = m_dns_server;
        if (extract_query_param(query, "server", server_sv) && !server_sv.empty())
        {
            if (!parse_ipv4_str(server_sv, srv_ip))
            {
                constexpr std::string_view bad = "{\"ok\":false,\"error\":\"invalid_server\"}";
                send_http_response(slot.handle, 400, "Bad Request", "application/json", bad.data(),
                                   bad.size());
                slot.active = false;
                return;
            }
        }
        const std::uint16_t port =
            extract_query_param(query, "port", port_sv) ? parse_u16(port_sv, 53U) : 53U;

        m_dns_cmd = dns_cmd_state{};
        m_dns_cmd.active = true;
        m_dns_cmd.http_handle = slot.handle;
        std::memcpy(m_dns_cmd.host.data(), host_sv.data(), host_sv.size());
        m_dns_cmd.host_len = host_sv.size();
        m_dns_cmd.deadline_ms = m_clk.now_ms() + 3000ULL;
        slot.waiting_async = true;

        if (port == charon::dns::k_dns_port)
        {
            m_dns_cmd.custom_port = false;
            (void)m_dns.cancel_all();
            m_dns.clear_cache();
            const std::array<charon::netif::ipv4_address, 1U> srvs = {srv_ip};
            (void)m_dns.set_servers(srvs);
            const auto err = m_dns.resolve_a(
                m_nif, std::string_view(m_dns_cmd.host.data(), m_dns_cmd.host_len), m_dns_cmd_obs);
            if (err != charon::core::error::ok)
            {
                finish_dns_cmd(false, charon::netif::ipv4_address::any(), -1);
            }
        }
        else
        {
            m_dns_cmd.custom_port = true;
            m_dns_cmd.txid = static_cast<std::uint16_t>((m_rng.next_u64() & 0xFFFEU) | 1U);
            const auto bound = m_udp4.bind({0U, charon::netif::ipv4_address::any(), m_dns_cmd_obs});
            if (!bound)
            {
                finish_dns_cmd(false, charon::netif::ipv4_address::any(), -1);
                return;
            }
            m_dns_cmd.local_port = bound.value();
            std::array<std::uint8_t, charon::dns::k_max_query_size> qbuf{};
            const charon::dns::query_params qp{
                m_dns_cmd.txid,
                std::string_view(m_dns_cmd.host.data(), m_dns_cmd.host_len),
                charon::dns::qtype::a,
                true,
            };
            const auto qlen = charon::dns::write_query(qp, qbuf);
            if (!qlen)
            {
                finish_dns_cmd(false, charon::netif::ipv4_address::any(), -1);
                return;
            }
            const charon::udp::send_params tx{m_dns_cmd.local_port, srv_ip, port};
            if (m_udp4.send(m_nif, tx, std::span<const std::uint8_t>(qbuf.data(), qlen.value())) !=
                charon::core::error::ok)
            {
                finish_dns_cmd(false, charon::netif::ipv4_address::any(), -1);
            }
        }
        return;
    }

    if (method == "POST" && (path == "/cmd/http_client" || path == "/cmd/https_client"))
    {
        if (m_http_cli.active)
        {
            constexpr std::string_view busy = "{\"ok\":false,\"error\":\"client_busy\"}";
            send_http_response(slot.handle, 503, "Service Unavailable", "application/json",
                               busy.data(), busy.size());
            slot.active = false;
            return;
        }
        const bool is_https = (path == "/cmd/https_client");
        std::string_view host_sv{};
        std::string_view port_sv{};
        std::string_view path_sv{"/"};
        if (!extract_query_param(query, "host", host_sv) || host_sv.empty() ||
            host_sv.size() >= m_http_cli.host.size())
        {
            constexpr std::string_view bad = "{\"ok\":false,\"error\":\"missing_host\"}";
            send_http_response(slot.handle, 400, "Bad Request", "application/json", bad.data(),
                               bad.size());
            slot.active = false;
            return;
        }
        (void)extract_query_param(query, "path", path_sv);
        if (path_sv.empty() || path_sv.size() >= m_http_cli.path.size())
        {
            path_sv = "/";
        }
        charon::netif::ipv4_address dst_ip{};
        if (!parse_ipv4_str(host_sv, dst_ip))
        {
            constexpr std::string_view bad = "{\"ok\":false,\"error\":\"host_must_be_ipv4\"}";
            send_http_response(slot.handle, 400, "Bad Request", "application/json", bad.data(),
                               bad.size());
            slot.active = false;
            return;
        }
        const std::uint16_t def_port = is_https ? 443U : 80U;
        const std::uint16_t port =
            extract_query_param(query, "port", port_sv) ? parse_u16(port_sv, def_port) : def_port;

        m_http_cli = http_cli_state{};
        m_http_cli.active = true;
        m_http_cli.is_https = is_https;
        m_http_cli.http_handle = slot.handle;
        std::memcpy(m_http_cli.host.data(), host_sv.data(), host_sv.size());
        m_http_cli.host_len = host_sv.size();
        std::memcpy(m_http_cli.path.data(), path_sv.data(), path_sv.size());
        m_http_cli.path_len = path_sv.size();
        m_http_cli.deadline_ms = m_clk.now_ms() + 8000ULL;
        slot.waiting_async = true;

        charon::tcp::tcp_observer& obs =
            is_https ? static_cast<charon::tcp::tcp_observer&>(m_https_cli_obs)
                     : static_cast<charon::tcp::tcp_observer&>(m_http_cli_obs);
        const auto conn = m_tcp4.connect(m_nif, {dst_ip, port, 0U, obs});
        if (!conn)
        {
            finish_http_cli_cmd(false, 0U, 0U, "tcp_connect_failed");
            return;
        }
        m_http_cli.cli_handle = conn.value();
        return;
    }

    constexpr std::string_view nf = "{\"ok\":false,\"error\":\"not_found\"}";
    send_http_response(slot.handle, 404, "Not Found", "application/json", nf.data(), nf.size());
    slot.active = false;
}

// ── Async Command Completion & Timeouts ──────────────────────────────────────

void qual_app::finish_dns_cmd(bool ok, const charon::netif::ipv4_address& ip, int rcode) noexcept
{
    if (!m_dns_cmd.active)
    {
        return;
    }
    if (m_dns_cmd.custom_port && m_dns_cmd.local_port != 0U)
    {
        (void)m_udp4.unbind(m_dns_cmd.local_port);
    }
    char ip_s[20U]{};
    format_ipv4(ip, ip_s, sizeof(ip_s));
    char resp[256U]{};
    const int n = std::snprintf(
        resp, sizeof(resp), "{\"ok\":%s,\"host\":\"%.*s\",\"ip\":\"%s\",\"rcode\":%d}",
        ok ? "true" : "false", static_cast<int>(m_dns_cmd.host_len), m_dns_cmd.host.data(), ip_s,
        rcode);
    const auto h = m_dns_cmd.http_handle;
    m_dns_cmd.active = false;
    m_dns_cmd.http_handle = {};
    for (auto& s : m_http_conns)
    {
        if (s.active && s.handle == h)
        {
            s.active = false;
            s.waiting_async = false;
        }
    }
    const std::size_t resp_len =
        (n <= 0) ? 0U
                 : ((static_cast<std::size_t>(n) < sizeof(resp)) ? static_cast<std::size_t>(n)
                                                                 : (sizeof(resp) - 1U));
    send_http_response(h, 200, "OK", "application/json", resp, resp_len);
}

void qual_app::finish_http_cli_cmd(bool ok, std::uint16_t status, std::size_t body_len,
                                   const char* err_msg) noexcept
{
    if (!m_http_cli.active)
    {
        return;
    }
    if (m_http_cli.is_https)
    {
        m_https_cli_tls.reset();
        m_https_cli_transport.set_handle({});
    }
    if (m_http_cli.cli_handle.valid())
    {
        (void)m_tcp4.close(m_nif, m_http_cli.cli_handle);
        m_http_cli.cli_handle = {};
    }
    char resp[256U]{};
    int n = 0;
    if (ok)
    {
        n = std::snprintf(resp, sizeof(resp), "{\"ok\":true,\"status\":%u,\"body_len\":%u}",
                          static_cast<unsigned>(status), static_cast<unsigned>(body_len));
    }
    else
    {
        n = std::snprintf(resp, sizeof(resp), "{\"ok\":false,\"status\":%u,\"error\":\"%s\"}",
                          static_cast<unsigned>(status), (err_msg != nullptr) ? err_msg : "error");
    }
    const auto h = m_http_cli.http_handle;
    m_http_cli.active = false;
    m_http_cli.http_handle = {};
    for (auto& s : m_http_conns)
    {
        if (s.active && s.handle == h)
        {
            s.active = false;
            s.waiting_async = false;
        }
    }
    const std::size_t resp_len =
        (n <= 0) ? 0U
                 : ((static_cast<std::size_t>(n) < sizeof(resp)) ? static_cast<std::size_t>(n)
                                                                 : (sizeof(resp) - 1U));
    send_http_response(h, 200, "OK", "application/json", resp, resp_len);
}

void qual_app::service_async_cmds(std::uint64_t now_ms) noexcept
{
    if (m_dns_cmd.active && now_ms >= m_dns_cmd.deadline_ms)
    {
        finish_dns_cmd(false, charon::netif::ipv4_address::any(), -2);
    }
    if (m_http_cli.active && now_ms >= m_http_cli.deadline_ms)
    {
        finish_http_cli_cmd(false, 0U, 0U, "timeout");
    }
    if (m_https_srv_active && m_https_srv_deadline_ms != 0ULL && now_ms >= m_https_srv_deadline_ms)
    {
        reset_https_server();
    }
}

void qual_app::dns_cmd_obs::on_dns_result(std::string_view /*hostname*/,
                                          const charon::dns::resolve_result& result) noexcept
{
    const bool ok = (result.status == charon::core::error::ok && result.address_count > 0U);
    const auto ip = ok ? result.addresses[0] : charon::netif::ipv4_address::any();
    m_app.finish_dns_cmd(ok, ip, static_cast<int>(result.dns_rcode));
}

void qual_app::dns_cmd_obs::on_udp_datagram(const charon::udp::datagram_info& /*info*/,
                                            std::span<const std::uint8_t> payload) noexcept
{
    if (!m_app.m_dns_cmd.active || !m_app.m_dns_cmd.custom_port)
    {
        return;
    }
    const auto parsed = charon::dns::parse_response(payload);
    if (!parsed || parsed.value().id != m_app.m_dns_cmd.txid)
    {
        return;
    }
    const auto& r = parsed.value();
    const bool ok = (r.code == charon::dns::rcode::no_error && r.address_count > 0U);
    const auto ip = ok ? r.addresses[0] : charon::netif::ipv4_address::any();
    m_app.finish_dns_cmd(ok, ip, static_cast<int>(r.code));
}

// ── Outbound HTTP Client Observer ────────────────────────────────────────────

void qual_app::http_cli_obs::on_tcp_connected(charon::tcp::connection_handle handle) noexcept
{
    if (!m_app.m_http_cli.active || m_app.m_http_cli.is_https ||
        m_app.m_http_cli.cli_handle != handle)
    {
        return;
    }
    std::array<std::uint8_t, 512U> req_buf{};
    const charon::http::request req{
        charon::http::method::get,
        std::string_view(m_app.m_http_cli.path.data(), m_app.m_http_cli.path_len),
        std::string_view(m_app.m_http_cli.host.data(), m_app.m_http_cli.host_len),
        {},
        {},
    };
    const auto len = charon::http::write_request(req, req_buf);
    if (!len || !m_app.m_tcp4.send(m_app.m_nif, handle,
                                   std::span<const std::uint8_t>(req_buf.data(), len.value())))
    {
        m_app.finish_http_cli_cmd(false, 0U, 0U, "http_send_failed");
        return;
    }
    m_app.m_http_cli.req_sent = true;
}

void qual_app::http_cli_obs::on_tcp_data(charon::tcp::connection_handle handle,
                                         std::span<const std::uint8_t> data) noexcept
{
    if (!m_app.m_http_cli.active || m_app.m_http_cli.is_https ||
        m_app.m_http_cli.cli_handle != handle)
    {
        return;
    }
    const std::size_t space = m_app.m_http_cli.rx_buf.size() - m_app.m_http_cli.rx_len;
    const std::size_t take = (data.size() < space) ? data.size() : space;
    if (take > 0U)
    {
        std::memcpy(m_app.m_http_cli.rx_buf.data() + m_app.m_http_cli.rx_len, data.data(), take);
        m_app.m_http_cli.rx_len += take;
    }
    const auto parsed = charon::http::parse_response(
        std::span<const std::uint8_t>(m_app.m_http_cli.rx_buf.data(), m_app.m_http_cli.rx_len));
    if (parsed)
    {
        const auto& rv = parsed.value();
        if (!rv.has_content_length || rv.body.size() >= rv.content_length)
        {
            m_app.finish_http_cli_cmd(true, rv.status_code, rv.body.size(), nullptr);
        }
    }
}

void qual_app::http_cli_obs::on_tcp_closed(charon::tcp::connection_handle handle,
                                           charon::core::error /*reason*/) noexcept
{
    if (!m_app.m_http_cli.active || m_app.m_http_cli.is_https ||
        m_app.m_http_cli.cli_handle != handle)
    {
        return;
    }
    const auto parsed = charon::http::parse_response(
        std::span<const std::uint8_t>(m_app.m_http_cli.rx_buf.data(), m_app.m_http_cli.rx_len));
    if (parsed)
    {
        m_app.finish_http_cli_cmd(true, parsed.value().status_code, parsed.value().body.size(),
                                  nullptr);
    }
    else
    {
        m_app.finish_http_cli_cmd(false, 0U, 0U, "closed_before_response");
    }
}

// ── Outbound HTTPS Client Observer ───────────────────────────────────────────

void qual_app::https_cli_obs::on_tcp_connected(charon::tcp::connection_handle handle) noexcept
{
    if (!m_app.m_http_cli.active || !m_app.m_http_cli.is_https ||
        m_app.m_http_cli.cli_handle != handle)
    {
        return;
    }
    m_app.m_https_cli_tls.reset();
    m_app.m_https_cli_transport.set_handle(handle);
    // Verify host HTTPS server certificate chain against canonical kCaCertPem (SAN charon.test.local).
    const charon::tls::tls_config cfg{
        "charon.test.local",
        true,
    };
    if (m_app.m_https_cli_tls.start_handshake(cfg) != charon::core::error::ok)
    {
        m_app.finish_http_cli_cmd(false, 0U, 0U, "tls_handshake_start_failed");
    }
}

void qual_app::https_cli_obs::on_tcp_data(charon::tcp::connection_handle handle,
                                          std::span<const std::uint8_t> data) noexcept
{
    if (!m_app.m_http_cli.active || !m_app.m_http_cli.is_https ||
        m_app.m_http_cli.cli_handle != handle)
    {
        return;
    }
    if (m_app.m_https_cli_tls.feed_ciphertext(data) != charon::core::error::ok)
    {
        m_app.finish_http_cli_cmd(false, 0U, 0U, "tls_feed_error");
    }
}

void qual_app::https_cli_obs::on_tcp_closed(charon::tcp::connection_handle handle,
                                            charon::core::error /*reason*/) noexcept
{
    if (!m_app.m_http_cli.active || !m_app.m_http_cli.is_https ||
        m_app.m_http_cli.cli_handle != handle)
    {
        return;
    }
    const auto parsed = charon::http::parse_response(
        std::span<const std::uint8_t>(m_app.m_http_cli.rx_buf.data(), m_app.m_http_cli.rx_len));
    if (parsed)
    {
        m_app.finish_http_cli_cmd(true, parsed.value().status_code, parsed.value().body.size(),
                                  nullptr);
    }
    else
    {
        m_app.finish_http_cli_cmd(false, 0U, 0U, "tls_closed_before_response");
    }
}

void qual_app::https_cli_obs::on_tls_connected() noexcept
{
    if (!m_app.m_http_cli.active || !m_app.m_http_cli.is_https)
    {
        return;
    }
    std::array<std::uint8_t, 512U> req_buf{};
    const charon::http::request req{
        charon::http::method::get,
        std::string_view(m_app.m_http_cli.path.data(), m_app.m_http_cli.path_len),
        std::string_view(m_app.m_http_cli.host.data(), m_app.m_http_cli.host_len),
        {},
        {},
    };
    const auto len = charon::http::write_request(req, req_buf);
    if (!len || !m_app.m_https_cli_tls.write_plaintext(
                    std::span<const std::uint8_t>(req_buf.data(), len.value())))
    {
        m_app.finish_http_cli_cmd(false, 0U, 0U, "https_write_failed");
        return;
    }
    m_app.m_http_cli.req_sent = true;
}

void qual_app::https_cli_obs::on_tls_data(std::span<const std::uint8_t> plaintext) noexcept
{
    if (!m_app.m_http_cli.active || !m_app.m_http_cli.is_https)
    {
        return;
    }
    const std::size_t space = m_app.m_http_cli.rx_buf.size() - m_app.m_http_cli.rx_len;
    const std::size_t take = (plaintext.size() < space) ? plaintext.size() : space;
    if (take > 0U)
    {
        std::memcpy(m_app.m_http_cli.rx_buf.data() + m_app.m_http_cli.rx_len, plaintext.data(),
                    take);
        m_app.m_http_cli.rx_len += take;
    }
    const auto parsed = charon::http::parse_response(
        std::span<const std::uint8_t>(m_app.m_http_cli.rx_buf.data(), m_app.m_http_cli.rx_len));
    if (parsed)
    {
        const auto& rv = parsed.value();
        if (!rv.has_content_length || rv.body.size() >= rv.content_length)
        {
            (void)m_app.m_https_cli_tls.close_notify();
            m_app.finish_http_cli_cmd(true, rv.status_code, rv.body.size(), nullptr);
        }
    }
}

void qual_app::https_cli_obs::on_tls_closed(charon::core::error /*reason*/) noexcept
{
    if (!m_app.m_http_cli.active || !m_app.m_http_cli.is_https)
    {
        return;
    }
    const auto parsed = charon::http::parse_response(
        std::span<const std::uint8_t>(m_app.m_http_cli.rx_buf.data(), m_app.m_http_cli.rx_len));
    if (parsed)
    {
        m_app.finish_http_cli_cmd(true, parsed.value().status_code, parsed.value().body.size(),
                                  nullptr);
    }
    else
    {
        m_app.finish_http_cli_cmd(false, 0U, 0U, "tls_closed");
    }
}

// ── HTTPS Server (:8443, IPv4) ───────────────────────────────────────────────

void qual_app::reset_https_server() noexcept
{
    m_https_srv_tls.reset();
    m_https_srv_transport.set_handle({});
    if (m_https_srv_handle.valid())
    {
        (void)m_tcp4.close(m_nif, m_https_srv_handle);
        m_https_srv_handle = {};
    }
    m_https_srv_active = false;
    m_https_srv_deadline_ms = 0ULL;
    m_https_srv_rx_len = 0U;
}

void qual_app::https_srv_obs::on_tcp_connected(charon::tcp::connection_handle handle) noexcept
{
    m_app.on_tcp_conn_opened();
    if (m_app.m_https_srv_active)
    {
        (void)m_app.m_tcp4.close(m_app.m_nif, handle);
        return;
    }
    m_app.m_https_srv_active = true;
    m_app.m_https_srv_deadline_ms = m_app.m_clk.now_ms() + 10000ULL;
    m_app.m_https_srv_handle = handle;
    m_app.m_https_srv_rx_len = 0U;
    m_app.m_https_srv_tls.reset();
    m_app.m_https_srv_transport.set_handle(handle);
    const charon::tls::tls_config cfg{{}, false};
    if (m_app.m_https_srv_tls.start_handshake(cfg) != charon::core::error::ok)
    {
        m_app.reset_https_server();
    }
}

void qual_app::https_srv_obs::on_tcp_data(charon::tcp::connection_handle handle,
                                          std::span<const std::uint8_t> data) noexcept
{
    if (!m_app.m_https_srv_active || m_app.m_https_srv_handle != handle)
    {
        return;
    }
    if (m_app.m_https_srv_tls.feed_ciphertext(data) != charon::core::error::ok)
    {
        m_app.reset_https_server();
    }
}

void qual_app::https_srv_obs::on_tcp_closed(charon::tcp::connection_handle handle,
                                            charon::core::error /*reason*/) noexcept
{
    if (m_app.m_https_srv_active && m_app.m_https_srv_handle == handle)
    {
        m_app.reset_https_server();
    }
    else
    {
        (void)m_app.m_tcp4.close(m_app.m_nif, handle);
    }
    m_app.on_tcp_conn_closed();
}

void qual_app::https_srv_obs::on_tls_connected() noexcept
{
    m_app.m_https_srv_rx_len = 0U;
}

void qual_app::https_srv_obs::on_tls_data(std::span<const std::uint8_t> plaintext) noexcept
{
    if (!m_app.m_https_srv_active)
    {
        return;
    }
    const std::size_t space = m_app.m_https_srv_rx.size() - m_app.m_https_srv_rx_len;
    const std::size_t take = (plaintext.size() < space) ? plaintext.size() : space;
    if (take > 0U)
    {
        std::memcpy(m_app.m_https_srv_rx.data() + m_app.m_https_srv_rx_len, plaintext.data(), take);
        m_app.m_https_srv_rx_len += take;
    }
    const std::string_view req(m_app.m_https_srv_rx.data(), m_app.m_https_srv_rx_len);
    const std::size_t hdr_end = req.find("\r\n\r\n");
    if (hdr_end == std::string_view::npos)
    {
        return;
    }
    const std::size_t content_len = find_content_length(req.substr(0U, hdr_end));
    if ((m_app.m_https_srv_rx_len - (hdr_end + 4U)) < content_len &&
        m_app.m_https_srv_rx_len < m_app.m_https_srv_rx.size())
    {
        return;
    }
    m_app.handle_https_request();
}

void qual_app::https_srv_obs::on_tls_closed(charon::core::error /*reason*/) noexcept
{
    m_app.reset_https_server();
}

void qual_app::handle_https_request() noexcept
{
    const std::string_view raw(m_https_srv_rx.data(), m_https_srv_rx_len);
    const std::size_t hdr_end = raw.find("\r\n\r\n");
    const std::string_view body =
        (hdr_end != std::string_view::npos) ? raw.substr(hdr_end + 4U) : std::string_view{};

    static char s_hdr[256U];
    static char s_json[1536U];
    const char* content_type = "application/json";
    const std::uint8_t* payload_ptr = nullptr;
    std::size_t payload_len = 0U;

    if (raw.starts_with("POST /echo "))
    {
        content_type = "application/octet-stream";
        payload_ptr = reinterpret_cast<const std::uint8_t*>(body.data());
        payload_len = body.size();
    }
    else
    {
        payload_len = format_status_json(s_json, sizeof(s_json));
        payload_ptr = reinterpret_cast<const std::uint8_t*>(s_json);
    }

    const int hdr_n = std::snprintf(
        s_hdr, sizeof(s_hdr),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %u\r\n"
        "Connection: close\r\n\r\n",
        content_type, static_cast<unsigned>(payload_len));

    if (hdr_n > 0)
    {
        const std::size_t clamped_hdr =
            (static_cast<std::size_t>(hdr_n) < sizeof(s_hdr)) ? static_cast<std::size_t>(hdr_n)
                                                              : (sizeof(s_hdr) - 1U);
        (void)m_https_srv_tls.write_plaintext(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(s_hdr), clamped_hdr));
    }
    if (payload_ptr != nullptr && payload_len > 0U)
    {
        (void)m_https_srv_tls.write_plaintext(
            std::span<const std::uint8_t>(payload_ptr, payload_len));
    }
    (void)m_https_srv_tls.close_notify();
    reset_https_server();
}

} // namespace pynq_qual
