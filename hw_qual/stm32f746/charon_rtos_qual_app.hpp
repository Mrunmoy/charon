// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#pragma once

#include "board_stm32f746.hpp"
#include "stm32f7_eth_driver.hpp"

#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/dhcp/dhcp_client.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/ipv4/reassembly.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/rtos_adapter.hpp"
#include "charon/tcp/tcp6_layer.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/udp/udp6_layer.hpp"
#include "charon/udp/udp_layer.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string_view>

namespace charon_rtos_qual
{

struct rtos_hooks
{
    const char* runtime_name{"rtos"};
    charon::pal::rtos::rtos_clock::tick_fn now_ms_fn{nullptr};
    void* clock_ctx{nullptr};
    uint32_t (*stack_hwm_fn)(){nullptr};
    uint32_t stack_total_bytes{0U};
    uint32_t (*heap_alloc_fn)(){nullptr};
    void (*sleep_1ms_fn)(){nullptr};
};

class tracking_pool final : public charon::core::packet_allocator
{
public:
    static constexpr size_t k_buf_size = 4160U;
    static constexpr size_t k_count = 10U;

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

    [[nodiscard]] size_t available() const noexcept override { return m_pool.available(); }
    [[nodiscard]] size_t capacity() const noexcept override { return m_pool.capacity(); }
    [[nodiscard]] size_t min_free() const noexcept { return m_min_free; }
    [[nodiscard]] uint32_t exhausted_count() const noexcept { return m_exhausted; }

private:
    charon::core::packet_pool<k_buf_size, k_count, 32U> m_pool{};
    size_t m_min_free{k_count};
    uint32_t m_exhausted{0U};
};

inline void u64_to_str(uint64_t val, char* const out, const size_t cap) noexcept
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
    const size_t n = (len < cap - 1U) ? len : (cap - 1U);
    for (size_t i = 0U; i < n; ++i)
    {
        out[i] = tmp[len - 1U - i];
    }
    out[n] = '\0';
}

inline void format_ipv4(const charon::netif::ipv4_address ip, char* const out,
                        const size_t cap) noexcept
{
    std::snprintf(out, cap, "%u.%u.%u.%u", ip.octet(0U), ip.octet(1U), ip.octet(2U), ip.octet(3U));
}

inline void format_ipv6(const charon::netif::ipv6_address& ip, char* const out,
                        const size_t cap) noexcept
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

inline int32_t drv_send_cb(void* const ctx, const uint8_t* const data, const size_t len) noexcept
{
    auto* const drv = static_cast<stm32f746::stm32f7_eth_driver*>(ctx);
    const auto err = drv->send_frame(std::span<const uint8_t>(data, len));
    if (err == charon::core::error::ok)
    {
        return 0;
    }
    if (err == charon::core::error::would_block)
    {
        return charon::pal::rtos::k_tx_busy;
    }
    return -1;
}

inline int32_t drv_recv_cb(void* const ctx, uint8_t* const dst, const size_t max_len) noexcept
{
    auto* const drv = static_cast<stm32f746::stm32f7_eth_driver*>(ctx);
    const auto res = drv->recv_frame(std::span<uint8_t>(dst, max_len));
    if (res)
    {
        return static_cast<int32_t>(res.value());
    }
    if (res.err() == charon::core::error::would_block)
    {
        return 0;
    }
    return -1;
}

inline bool drv_link_cb(void* const ctx) noexcept
{
    return static_cast<stm32f746::stm32f7_eth_driver*>(ctx)->link_up();
}

inline void drv_mac_cb(void* const ctx, uint8_t out_mac[6]) noexcept
{
    const auto mac = static_cast<stm32f746::stm32f7_eth_driver*>(ctx)->mac_address();
    std::memcpy(out_mac, mac.data(), 6U);
}

inline int32_t rng_word_cb(void* /*ctx*/, uint32_t* const out) noexcept
{
    std::array<uint8_t, 4U> bytes{};
    if (!stm32f746::rng_fill(bytes))
    {
        return -1;
    }
    *out = static_cast<uint32_t>(bytes[0]) | (static_cast<uint32_t>(bytes[1]) << 8U) |
           (static_cast<uint32_t>(bytes[2]) << 16U) | (static_cast<uint32_t>(bytes[3]) << 24U);
    return 0;
}

struct rtos_telemetry
{
    uint32_t tcp_accepted{0U};
    uint32_t tcp_closed{0U};
    uint64_t pkt_proc_cycles_total{0U};
    uint32_t pkt_proc_count{0U};
    uint32_t pkt_proc_max_cycles{0U};
    bool dhcp_bound{false};
    bool static_fallback{false};
    bool link_bounce_req{false};
    uint64_t link_bounce_at_ms{0U};
};

class udp4_echo final : public charon::udp::datagram_observer
{
public:
    explicit udp4_echo(charon::udp::udp_layer& u) noexcept : m_udp(u) {}
    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        (void)m_udp.send(info.nif, {info.dst_port, info.src_ip, info.src_port}, payload);
    }
private:
    charon::udp::udp_layer& m_udp;
};

class udp6_echo final : public charon::udp::datagram6_observer
{
public:
    explicit udp6_echo(charon::udp::udp6_layer& u) noexcept : m_udp6(u) {}
    void on_udp6_datagram(const charon::udp::datagram6_info& info,
                          const std::span<const uint8_t> payload) noexcept override
    {
        (void)m_udp6.send(info.nif, {info.dst_port, info.src_ip, info.src_port}, payload);
    }
private:
    charon::udp::udp6_layer& m_udp6;
};

class tcp4_echo final : public charon::tcp::tcp_observer
{
public:
    tcp4_echo(charon::tcp::tcp_layer& t, charon::netif::network_interface& n,
              rtos_telemetry& tel) noexcept
        : m_tcp(t), m_nif(n), m_tel(tel) {}
    void on_tcp_connected(charon::tcp::connection_handle) noexcept override { ++m_tel.tcp_accepted; }
    void on_tcp_data(const charon::tcp::connection_handle h,
                     const std::span<const uint8_t> d) noexcept override
    {
        (void)m_tcp.send(m_nif, h, d);
    }
    void on_tcp_closed(const charon::tcp::connection_handle h,
                       charon::core::error) noexcept override
    {
        ++m_tel.tcp_closed;
        (void)m_tcp.close(m_nif, h);
    }
private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    rtos_telemetry& m_tel;
};

class tcp6_echo final : public charon::tcp::tcp_observer
{
public:
    tcp6_echo(charon::tcp::tcp6_layer& t, charon::netif::network_interface& n,
              rtos_telemetry& tel) noexcept
        : m_tcp6(t), m_nif(n), m_tel(tel) {}
    void on_tcp_connected(charon::tcp::connection_handle) noexcept override { ++m_tel.tcp_accepted; }
    void on_tcp_data(const charon::tcp::connection_handle h,
                     const std::span<const uint8_t> d) noexcept override
    {
        (void)m_tcp6.send(m_nif, h, d);
    }
    void on_tcp_closed(const charon::tcp::connection_handle h,
                       charon::core::error) noexcept override
    {
        ++m_tel.tcp_closed;
        (void)m_tcp6.close(m_nif, h);
    }
private:
    charon::tcp::tcp6_layer& m_tcp6;
    charon::netif::network_interface& m_nif;
    rtos_telemetry& m_tel;
};

class dhcp_obs final : public charon::dhcp::dhcp_observer
{
public:
    explicit dhcp_obs(rtos_telemetry& tel) noexcept : m_tel(tel) {}
    void on_dhcp_event(const charon::dhcp::dhcp_event ev,
                       const charon::dhcp::lease_info& lease) noexcept override
    {
        if (ev == charon::dhcp::dhcp_event::lease_bound ||
            ev == charon::dhcp::dhcp_event::lease_renewed)
        {
            m_tel.dhcp_bound = true;
            char ip_s[20];
            format_ipv4(lease.address, ip_s, sizeof(ip_s));
            stm32f746::uart_printf("[DHCP] BOUND ip=%s lease=%lus\n", ip_s,
                                   static_cast<unsigned long>(lease.lease_time_s));
            stm32f746::led_set(1U, true);
        }
    }
private:
    rtos_telemetry& m_tel;
};

class v6_obs final : public charon::icmpv6::icmpv6_observer
{
public:
    void on_echo_reply(const charon::netif::ipv6_address&, uint16_t, uint16_t,
                       std::span<const uint8_t>) noexcept override {}
    void on_slaac_address_ready(charon::core::interface_id,
                                const charon::netif::ipv6_address& addr) noexcept override
    {
        char s[48];
        format_ipv6(addr, s, sizeof(s));
        stm32f746::uart_printf("[IPv6] SLAAC ready: %s\n", s);
    }
};

struct ctx_refs
{
    const rtos_hooks& hooks;
    stm32f746::stm32f7_eth_driver& drv;
    tracking_pool& pool;
    charon::netif::network_interface& nif;
    charon::pal::rtos::rtos_clock& clk;
    charon::ipv4::ipv4_layer& ipv4;
    charon::ipv4::fragment_reassembler& reasm;
    charon::icmp::icmp_layer& icmp;
    charon::icmpv6::icmpv6_layer& icmpv6;
    charon::udp::udp_layer& udp;
    charon::udp::udp6_layer& udp6;
    charon::tcp::tcp_layer& tcp;
    charon::tcp::tcp6_layer& tcp6;
    rtos_telemetry& tel;
};

inline size_t format_status(const ctx_refs& r, char* const out, const size_t cap) noexcept
{
    char ip4_s[20], ip6_ll_s[48], uptime_s[24], rxb_s[24], txb_s[24];
    format_ipv4(r.nif.ipv4().address, ip4_s, sizeof(ip4_s));
    format_ipv6(r.nif.ipv6().link_local, ip6_ll_s, sizeof(ip6_ll_s));
    u64_to_str(r.clk.now_ms(), uptime_s, sizeof(uptime_s));
    const auto& ds = r.drv.stats();
    u64_to_str(ds.rx_bytes, rxb_s, sizeof(rxb_s));
    u64_to_str(ds.tx_bytes, txb_s, sizeof(txb_s));
    const auto& rs = r.reasm.stats();
    const uint32_t pkt_avg =
        (r.tel.pkt_proc_count > 0U)
            ? static_cast<uint32_t>(r.tel.pkt_proc_cycles_total / r.tel.pkt_proc_count)
            : 0U;
    const uint32_t cache_avg =
        (ds.cache_maint_ops > 0U)
            ? static_cast<uint32_t>(ds.cache_maint_cycles_total / ds.cache_maint_ops)
            : 0U;
    const uint32_t hwm = (r.hooks.stack_hwm_fn != nullptr) ? r.hooks.stack_hwm_fn() : 0U;
    const uint32_t heap_cnt = (r.hooks.heap_alloc_fn != nullptr) ? r.hooks.heap_alloc_fn() : 0U;
    const int n = std::snprintf(
        out, cap,
        "{\"board\":\"stm32f746zg\",\"runtime\":\"%s\",\"uptime_ms\":%s,"
        "\"ip4\":\"%s\",\"ip6_ll\":\"%s\",\"link_up\":%s,\"link_drops\":%lu,"
        "\"rx_frames\":%lu,\"tx_frames\":%lu,\"rx_bytes\":%s,\"tx_bytes\":%s,"
        "\"rx_drops\":%lu,\"tx_busy\":%lu,"
        "\"pool_free\":%lu,\"pool_min_free\":%lu,\"pool_total\":%lu,\"pool_exhausted\":%lu,"
        "\"tcp_active\":%lu,\"tcp_accepted\":%lu,\"tcp_closed\":%lu,"
        "\"udp_rx\":%lu,\"udp_tx\":%lu,\"icmp_rx\":%lu,\"icmpv6_rx\":%lu,"
        "\"ipv4_reasm_ok\":%lu,\"pkt_proc_avg_cycles\":%lu,\"cache_maint_avg_cycles\":%lu,"
        "\"stack_hwm_bytes\":%lu,\"stack_total_bytes\":%lu,\"heap_alloc_count\":%lu,"
        "\"dma_ownership_errors\":%lu}",
        r.hooks.runtime_name, uptime_s, ip4_s, ip6_ll_s, r.drv.link_up() ? "true" : "false",
        static_cast<unsigned long>(ds.link_drops), static_cast<unsigned long>(ds.rx_frames),
        static_cast<unsigned long>(ds.tx_frames), rxb_s, txb_s,
        static_cast<unsigned long>(ds.rx_drops + r.nif.stats().rx_drops),
        static_cast<unsigned long>(ds.tx_busy), static_cast<unsigned long>(r.pool.available()),
        static_cast<unsigned long>(r.pool.min_free()), static_cast<unsigned long>(r.pool.capacity()),
        static_cast<unsigned long>(r.pool.exhausted_count()),
        static_cast<unsigned long>(r.tcp.active_count() + r.tcp6.active_count()),
        static_cast<unsigned long>(r.tel.tcp_accepted),
        static_cast<unsigned long>(r.tel.tcp_closed),
        static_cast<unsigned long>(r.udp.stats().rx_delivered + r.udp6.stats().rx_delivered),
        static_cast<unsigned long>(r.udp.stats().tx_sent + r.udp6.stats().tx_sent),
        static_cast<unsigned long>(r.icmp.stats().rx_echo_requests),
        static_cast<unsigned long>(r.icmpv6.stats().rx_echo_requests),
        static_cast<unsigned long>(rs.datagrams_reassembled), static_cast<unsigned long>(pkt_avg),
        static_cast<unsigned long>(cache_avg), static_cast<unsigned long>(hwm),
        static_cast<unsigned long>(r.hooks.stack_total_bytes),
        static_cast<unsigned long>(heap_cnt),
        static_cast<unsigned long>(ds.dma_ownership_errors));
    return (n > 0) ? std::min(static_cast<size_t>(n), cap - 1U) : 0U;
}

class http_srv final : public charon::tcp::tcp_observer
{
public:
    explicit http_srv(ctx_refs& r) noexcept : m_r(r) {}
    void on_tcp_connected(const charon::tcp::connection_handle h) noexcept override
    {
        ++m_r.tel.tcp_accepted;
        m_handle = h;
        m_rx_len = 0U;
    }
    void on_tcp_data(const charon::tcp::connection_handle h,
                     const std::span<const uint8_t> d) noexcept override
    {
        if (!(h == m_handle))
        {
            m_handle = h;
            m_rx_len = 0U;
        }
        const size_t take = std::min(d.size(), m_rx.size() - m_rx_len);
        if (take > 0U)
        {
            std::memcpy(m_rx.data() + m_rx_len, d.data(), take);
            m_rx_len += take;
        }
        const std::string_view req(m_rx.data(), m_rx_len);
        const size_t hend = req.find("\r\n\r\n");
        if (hend == std::string_view::npos)
        {
            return;
        }
        if (req.starts_with("GET /status "))
        {
            const size_t n = format_status(m_r, m_body.data(), m_body.size());
            reply(h, 200U, "OK", "application/json", std::string_view(m_body.data(), n));
        }
        else if (req.starts_with("POST /echo "))
        {
            reply(h, 200U, "OK", "application/octet-stream", req.substr(hend + 4U));
        }
        else if (req.starts_with("POST /cmd/link_bounce "))
        {
            reply(h, 200U, "OK", "application/json", "{\"ok\":true,\"action\":\"link_bounce\"}");
            m_r.tel.link_bounce_req = true;
            m_r.tel.link_bounce_at_ms = m_r.clk.now_ms() + 50U;
        }
        else
        {
            reply(h, 404U, "Not Found", "text/plain", "not found");
        }
        m_rx_len = 0U;
    }
    void on_tcp_closed(const charon::tcp::connection_handle h,
                       charon::core::error) noexcept override
    {
        ++m_r.tel.tcp_closed;
        (void)m_r.tcp.close(m_r.nif, h);
    }

private:
    void reply(const charon::tcp::connection_handle h, const uint16_t code,
               const char* const reason, const char* const ct,
               const std::string_view body) noexcept
    {
        char hdr[192];
        const int hl = std::snprintf(
            hdr, sizeof(hdr),
            "HTTP/1.1 %u %s\r\nContent-Type: %s\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",
            static_cast<unsigned>(code), reason, ct, static_cast<unsigned long>(body.size()));
        if (hl > 0)
        {
            (void)m_r.tcp.send(m_r.nif, h,
                               std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(hdr),
                                                        static_cast<size_t>(hl)));
        }
        if (!body.empty())
        {
            (void)m_r.tcp.send(
                m_r.nif, h,
                std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(body.data()),
                                         body.size()));
        }
        (void)m_r.tcp.close(m_r.nif, h);
    }

    ctx_refs& m_r;
    charon::tcp::connection_handle m_handle{};
    std::array<char, 512U> m_rx{};
    size_t m_rx_len{0U};
    std::array<char, 1024U> m_body{};
};

/// @brief Run the Charon RTOS networking loop inside the RTOS networking task/thread.
[[noreturn]] inline void run_net_task(const rtos_hooks& hooks) noexcept
{
    static constexpr std::array<uint8_t, 6U> k_mac = {0x02U, 0x43U, 0x48U, 0x46U, 0x07U, 0x46U};
    stm32f746::uart_printf("\n=== Charon STM32F746ZG %s Physical Ethernet Qualification ===\n",
                           hooks.runtime_name);

    static stm32f746::stm32f7_eth_driver eth_drv(k_mac);
    if (!eth_drv.init())
    {
        stm32f746::uart_printf("[ERR] ETH/LAN8742A init failed (ID1=0x%04X ID2=0x%04X)\n",
                               eth_drv.stats().phy_id1, eth_drv.stats().phy_id2);
        while (true)
        {
            if (hooks.sleep_1ms_fn != nullptr)
            {
                hooks.sleep_1ms_fn();
            }
        }
    }
    stm32f746::uart_printf("[ETH] LAN8742A OK PHYID1=0x%04X PHYID2=0x%04X MAC=02:43:48:46:07:46\n",
                           eth_drv.stats().phy_id1, eth_drv.stats().phy_id2);

    // Bridge hardware driver, RTOS tick clock, and hardware RNG via charon::pal::rtos!
    const charon::pal::rtos::driver_ops ops{
        &eth_drv, drv_send_cb, drv_recv_cb, drv_link_cb, drv_mac_cb, 1500U,
    };
    static charon::pal::rtos::rtos_frame_driver rtos_drv(ops);
    static charon::pal::rtos::rtos_clock rtos_clk(hooks.now_ms_fn, hooks.clock_ctx);
    static charon::pal::rtos::rtos_entropy rtos_rng(rng_word_cb, nullptr);

    static tracking_pool pool;
    static charon::core::event_bus<8U, 16U> bus;
    static charon::netif::network_interface nif(0U, {rtos_drv, pool, bus});

    static charon::eth::ethernet_layer eth;
    static charon::arp::arp_layer arp({eth, bus, rtos_clk});
    static charon::ipv4::ipv4_layer ipv4({eth, arp});
    static charon::ipv4::fragment_reassembler reasm(rtos_clk);
    ipv4.set_reassembler(&reasm);
    static charon::icmp::icmp_layer icmp(ipv4);
    static charon::udp::udp_layer udp({ipv4, &rtos_rng});
    charon::tcp::tcp_config tcp_cfg{};
    tcp_cfg.time_wait_ms = 2000U;
    static charon::tcp::tcp_layer tcp({ipv4, rtos_clk, &rtos_rng}, tcp_cfg);

    static charon::ipv6::ipv6_layer ipv6({eth, nullptr});
    static v6_obs v6_events;
    static charon::icmpv6::icmpv6_layer icmpv6({eth, ipv6, rtos_clk, &v6_events});
    ipv6.set_neighbor_resolver(&icmpv6);
    static charon::udp::udp6_layer udp6({ipv6, &rtos_rng});
    static charon::tcp::tcp6_layer tcp6({ipv6, rtos_clk, &rtos_rng}, tcp_cfg);

    static charon::dhcp::dhcp_client dhcp({udp, rtos_clk, &rtos_rng});

    (void)eth.register_handler(charon::eth::ethertype::arp, arp);
    (void)eth.register_handler(charon::eth::ethertype::ipv4, ipv4);
    (void)eth.register_handler(charon::eth::ethertype::ipv6, ipv6);
    (void)ipv4.register_handler(charon::ipv4::protocol::icmp, icmp);
    (void)ipv4.register_handler(charon::ipv4::protocol::udp, udp);
    (void)ipv4.register_handler(charon::ipv4::protocol::tcp, tcp);
    (void)ipv6.register_handler(charon::ipv6::next_header::icmpv6, icmpv6);
    (void)ipv6.register_handler(charon::ipv6::next_header::udp, udp6);
    (void)ipv6.register_handler(charon::ipv6::next_header::tcp, tcp6);

    static rtos_telemetry tel;
    static ctx_refs refs{hooks, eth_drv, pool, nif, rtos_clk, ipv4, reasm,
                         icmp,  icmpv6,  udp,  udp6, tcp,      tcp6, tel};
    static dhcp_obs dhcp_events(tel);
    static udp4_echo u4(udp);
    static udp6_echo u6(udp6);
    static tcp4_echo t4(tcp, nif, tel);
    static tcp6_echo t6(tcp6, nif, tel);
    static http_srv http(refs);

    (void)udp.bind({9000U, charon::netif::ipv4_address::any(), u4});
    (void)udp6.bind({9000U, {}, u6});
    (void)tcp.listen({9001U, t4});
    (void)tcp6.listen({9001U, t6});
    (void)tcp.listen({8080U, http});

    const uint64_t wait_start = rtos_clk.now_ms();
    while (!eth_drv.link_up() && (rtos_clk.now_ms() - wait_start) < 3000U)
    {
        (void)eth_drv.poll_phy();
        if (hooks.sleep_1ms_fn != nullptr)
        {
            hooks.sleep_1ms_fn();
        }
    }
    (void)nif.poll_link();
    (void)dhcp.start(nif, &dhcp_events);
    (void)icmpv6.start_slaac(nif);
    stm32f746::uart_printf("[NET] %s Charon task running (DHCPv4 + IPv6 SLAAC)\n",
                           hooks.runtime_name);

    const uint64_t boot_ms = rtos_clk.now_ms();
    uint64_t last_phy_ms = boot_ms;
    uint64_t last_stat_ms = boot_ms;

    while (true)
    {
        const uint64_t now = rtos_clk.now_ms();
        bool got_rx = false;
        for (uint32_t i = 0U; i < 8U; ++i)
        {
            auto rx = nif.poll_rx();
            if (!rx)
            {
                break;
            }
            got_rx = true;
            const uint32_t t0 = stm32f746::dwt_cycles();
            (void)eth.on_rx(nif, std::move(rx.value()));
            const uint32_t cyc = stm32f746::dwt_cycles() - t0;
            tel.pkt_proc_cycles_total += cyc;
            ++tel.pkt_proc_count;
            if (cyc > tel.pkt_proc_max_cycles)
            {
                tel.pkt_proc_max_cycles = cyc;
            }
        }

        (void)reasm.expire_timeouts();
        (void)arp.service(nif);
        (void)icmpv6.service(nif);
        (void)dhcp.service(nif);
        (void)tcp.service(nif);
        (void)tcp6.service(nif);
        while (bus.dispatch() > 0U)
        {
        }

        if (tel.link_bounce_req && now >= tel.link_bounce_at_ms)
        {
            tel.link_bounce_req = false;
            eth_drv.phy_link_bounce();
            (void)nif.poll_link();
        }

        if ((now - last_phy_ms) >= 100U)
        {
            last_phy_ms = now;
            if (eth_drv.poll_phy())
            {
                (void)nif.poll_link();
            }
        }

        if (!tel.dhcp_bound && !tel.static_fallback && (now - boot_ms) >= 15000U)
        {
            tel.static_fallback = true;
            (void)dhcp.stop();
            (void)nif.set_ipv4_config({
                charon::netif::ipv4_address::from_octets(192U, 168U, 8U, 210U),
                charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
                charon::netif::ipv4_address::from_octets(192U, 168U, 8U, 1U),
            });
            stm32f746::uart_puts("[DHCP] Fallback 192.168.8.210/24\n");
        }

        if ((now - last_stat_ms) >= 10000U)
        {
            last_stat_ms = now;
            char stat_buf[1024];
            const size_t slen = format_status(refs, stat_buf, sizeof(stat_buf));
            stm32f746::uart_puts("CHARON_STAT ");
            stm32f746::uart_write(stat_buf, slen);
            stm32f746::uart_puts("\n");
        }

        if (!got_rx && hooks.sleep_1ms_fn != nullptr)
        {
            hooks.sleep_1ms_fn();
        }
    }
}

} // namespace charon_rtos_qual
