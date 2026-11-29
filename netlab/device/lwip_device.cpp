// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file lwip_device.cpp
/// @brief Equivalent standalone lwIP 2.2.0 (NO_SYS=1) virtual device over Linux TAP.
///
/// Uses the exact same Linux TAP PAL driver, monotonic clock, deterministic payload
/// pattern, and fixed-capacity echo/client workloads as charon_device so head-to-head
/// real-network comparisons isolate protocol-stack behaviour cleanly.

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/pal/linux_platform.hpp"
#include "pattern.hpp"

extern "C"
{
#include "lwip/etharp.h"
#include "lwip/init.h"
#include "lwip/ip4_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"
#include "lwip/udp.h"
#include "netif/ethernet.h"

    void charon_bench_lwip_set_now_ms(u32_t now_ms);
}

#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string_view>

namespace
{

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

[[nodiscard]] bool parse_ipv4(const std::string_view s, ip4_addr_t& out) noexcept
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
    IP4_ADDR(&out, octets[0], octets[1], octets[2], octets[3]);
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

[[nodiscard]] bool parse_ipv4_endpoint(const std::string_view s, ip4_addr_t& ip,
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
    std::array<uint8_t, 6U> mac{0x02U, 0x4CU, 0x57U, 0x00U, 0x00U, 0x01U};
    ip4_addr_t ipv4{};
    ip4_addr_t mask{};
    ip4_addr_t gateway{};
    uint16_t udp_echo_port{7000U};
    uint16_t tcp_echo_port{7001U};
    bool has_tcp_client{false};
    ip4_addr_t tcp_client_ip{};
    uint16_t tcp_client_port{0U};
    uint32_t tcp_client_bytes{32768U};
    uint32_t seed{0xC0FFEE01U};
    uint32_t duration_ms{0U};
    std::string_view ready_file{};
    std::string_view metrics_out{};
};

using charon::netlab::pattern_byte;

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

[[nodiscard]] bool write_ready_file(const std::string_view path) noexcept
{
    if (path.empty())
    {
        return true;
    }
    std::array<char, 512U> zpath{};
    if (path.size() >= zpath.size())
    {
        return false;
    }
    std::memcpy(zpath.data(), path.data(), path.size());
    FILE* const fp = std::fopen(zpath.data(), "wb");
    if (fp == nullptr)
    {
        return false;
    }
    const int n = std::fputs("ready\n", fp);
    return (n >= 0) && (std::fclose(fp) == 0);
}

// ── lwIP TAP netif glue ──────────────────────────────────────────────────────

struct tap_netif_ctx
{
    charon::pal::linux_adapter::linux_tap_driver* tap{nullptr};
    std::array<uint8_t, 6U> mac{};
    uint64_t tx_frames{0U};
    uint64_t tx_errors{0U};
};

err_t tap_linkoutput(struct netif* const nif, struct pbuf* const p) noexcept
{
    auto* const ctx = static_cast<tap_netif_ctx*>(nif->state);
    if (ctx == nullptr || ctx->tap == nullptr || p == nullptr || p->tot_len > 1600U)
    {
        if (ctx != nullptr)
        {
            ++ctx->tx_errors;
        }
        return ERR_BUF;
    }
    std::array<uint8_t, 1600U> frame{};
    const u16_t copied = pbuf_copy_partial(p, frame.data(), p->tot_len, 0U);
    if (copied != p->tot_len)
    {
        ++ctx->tx_errors;
        return ERR_BUF;
    }
    const charon::core::error err = ctx->tap->send_frame({frame.data(), copied});
    if (err != charon::core::error::ok)
    {
        ++ctx->tx_errors;
        return ERR_IF;
    }
    ++ctx->tx_frames;
    return ERR_OK;
}

err_t tap_netif_init(struct netif* const nif) noexcept
{
    auto* const ctx = static_cast<tap_netif_ctx*>(nif->state);
    nif->name[0] = 't';
    nif->name[1] = 'p';
    nif->output = etharp_output;
    nif->linkoutput = tap_linkoutput;
    nif->mtu = 1500U;
    nif->hwaddr_len = ETH_HWADDR_LEN;
    std::memcpy(nif->hwaddr, ctx->mac.data(), 6U);
    nif->flags =
        NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

// ── UDP Echo Workload ────────────────────────────────────────────────────────

struct udp_echo_state
{
    uint64_t rx_datagrams{0U};
    uint64_t rx_bytes{0U};
    uint64_t tx_datagrams{0U};
    uint64_t tx_errors{0U};
};

void on_udp_echo_recv(void* const arg, struct udp_pcb* const pcb, struct pbuf* const p,
                      const ip_addr_t* const addr, const u16_t port) noexcept
{
    if (p == nullptr)
    {
        return;
    }
    auto* const st = static_cast<udp_echo_state*>(arg);
    ++st->rx_datagrams;
    st->rx_bytes += p->tot_len;
    const err_t err = udp_sendto(pcb, p, addr, port);
    if (err == ERR_OK)
    {
        ++st->tx_datagrams;
    }
    else
    {
        ++st->tx_errors;
    }
    pbuf_free(p);
}

// ── TCP Multi-Connection Backpressure-Safe Echo Server ───────────────────────

struct tcp_echo_server
{
    static constexpr size_t k_max_conns = 8U;
    static constexpr size_t k_pending_cap = 16384U;

    struct slot
    {
        bool in_use{false};
        bool peer_closed{false};
        struct tcp_pcb* pcb{nullptr};
        tcp_echo_server* owner{nullptr};
        std::array<uint8_t, k_pending_cap> buf{};
        size_t head{0U};
        size_t len{0U};
    };

    std::array<slot, k_max_conns> slots{};
    uint64_t accepted_conns{0U};
    uint64_t closed_conns{0U};
    uint64_t rx_bytes{0U};
    uint64_t tx_bytes{0U};
    uint64_t rx_stalls{0U};
    uint64_t slot_exhausted{0U};
    uint64_t send_errors{0U};
    uint64_t close_errors{0U};
    uint64_t aborted_conns{0U};

    [[nodiscard]] slot* alloc_slot(struct tcp_pcb* const pcb) noexcept
    {
        for (slot& s : slots)
        {
            if (!s.in_use)
            {
                s.in_use = true;
                s.peer_closed = false;
                s.pcb = pcb;
                s.owner = this;
                s.head = 0U;
                s.len = 0U;
                return &s;
            }
        }
        return nullptr;
    }

    [[nodiscard]] err_t flush_slot(slot& s) noexcept
    {
        if (!s.in_use || s.pcb == nullptr)
        {
            return ERR_OK;
        }
        bool wrote = false;
        while (s.len > 0U)
        {
            const u16_t snd_avail = tcp_sndbuf(s.pcb);
            if (snd_avail == 0U)
            {
                break;
            }
            const size_t contig = std::min(s.len, k_pending_cap - s.head);
            const u16_t chunk =
                static_cast<u16_t>(std::min<size_t>(contig, static_cast<size_t>(snd_avail)));
            const err_t werr = tcp_write(s.pcb, s.buf.data() + s.head, chunk, TCP_WRITE_FLAG_COPY);
            if (werr == ERR_MEM)
            {
                break;
            }
            if (werr != ERR_OK)
            {
                ++send_errors;
                tcp_arg(s.pcb, nullptr);
                tcp_recv(s.pcb, nullptr);
                tcp_sent(s.pcb, nullptr);
                tcp_err(s.pcb, nullptr);
                tcp_abort(s.pcb);
                s.pcb = nullptr;
                s.in_use = false;
                ++closed_conns;
                return ERR_ABRT;
            }
            s.head = (s.head + chunk) % k_pending_cap;
            s.len -= chunk;
            tx_bytes += chunk;
            tcp_recved(s.pcb, chunk);
            wrote = true;
        }
        if (wrote && s.pcb != nullptr)
        {
            if (tcp_output(s.pcb) != ERR_OK)
            {
                ++send_errors;
            }
        }
        if (s.in_use && s.peer_closed && s.len == 0U && s.pcb != nullptr)
        {
            struct tcp_pcb* const closing = s.pcb;
            tcp_arg(closing, nullptr);
            tcp_recv(closing, nullptr);
            tcp_sent(closing, nullptr);
            tcp_err(closing, nullptr);
            s.pcb = nullptr;
            s.in_use = false;
            ++closed_conns;
            if (tcp_close(closing) != ERR_OK)
            {
                ++close_errors;
                tcp_abort(closing);
                return ERR_ABRT;
            }
        }
        return ERR_OK;
    }

    void service() noexcept
    {
        for (slot& s : slots)
        {
            if (s.in_use)
            {
                if (flush_slot(s) == ERR_ABRT)
                {
                    ++aborted_conns;
                }
            }
        }
    }

    static err_t on_sent(void* const arg, struct tcp_pcb* const /*pcb*/,
                         const u16_t /*len*/) noexcept
    {
        auto* const s = static_cast<slot*>(arg);
        if (s != nullptr && s->owner != nullptr)
        {
            return s->owner->flush_slot(*s);
        }
        return ERR_OK;
    }

    static void on_err(void* const arg, const err_t /*err*/) noexcept
    {
        auto* const s = static_cast<slot*>(arg);
        if (s != nullptr && s->in_use)
        {
            s->pcb = nullptr;
            s->in_use = false;
            if (s->owner != nullptr)
            {
                ++s->owner->closed_conns;
            }
        }
    }

    static err_t on_recv(void* const arg, struct tcp_pcb* const /*pcb*/, struct pbuf* const p,
                         const err_t err) noexcept
    {
        auto* const s = static_cast<slot*>(arg);
        if (s == nullptr || s->owner == nullptr)
        {
            if (p != nullptr)
            {
                pbuf_free(p);
            }
            return ERR_OK;
        }
        if (err != ERR_OK)
        {
            if (p != nullptr)
            {
                pbuf_free(p);
            }
            return ERR_OK;
        }
        if (p == nullptr)
        {
            s->peer_closed = true;
            return s->owner->flush_slot(*s);
        }

        const size_t free_sp = k_pending_cap - s->len;
        if (p->tot_len > free_sp)
        {
            // Backpressure: ask lwIP to hold the pbuf and stall the TCP receive window.
            ++s->owner->rx_stalls;
            if (s->owner->flush_slot(*s) == ERR_ABRT)
            {
                pbuf_free(p);
                return ERR_ABRT;
            }
            return ERR_MEM;
        }

        s->owner->rx_bytes += p->tot_len;
        for (const struct pbuf* cur = p; cur != nullptr; cur = cur->next)
        {
            const auto* const bytes = static_cast<const uint8_t*>(cur->payload);
            const size_t seg_len = cur->len;
            const size_t tail = (s->head + s->len) % k_pending_cap;
            const size_t first = std::min(seg_len, k_pending_cap - tail);
            std::memcpy(s->buf.data() + tail, bytes, first);
            if (seg_len > first)
            {
                std::memcpy(s->buf.data(), bytes + first, seg_len - first);
            }
            s->len += seg_len;
        }
        pbuf_free(p);
        return s->owner->flush_slot(*s);
    }

    static err_t on_accept(void* const arg, struct tcp_pcb* const newpcb, const err_t err) noexcept
    {
        auto* const srv = static_cast<tcp_echo_server*>(arg);
        if (err != ERR_OK || newpcb == nullptr || srv == nullptr)
        {
            return ERR_VAL;
        }
        ++srv->accepted_conns;
        slot* const s = srv->alloc_slot(newpcb);
        if (s == nullptr)
        {
            ++srv->slot_exhausted;
            tcp_abort(newpcb);
            return ERR_ABRT;
        }
        tcp_arg(newpcb, s);
        tcp_recv(newpcb, on_recv);
        tcp_sent(newpcb, on_sent);
        tcp_err(newpcb, on_err);
        return ERR_OK;
    }
};

// ── Outbound TCP Client Verification Workload ────────────────────────────────

struct tcp_client_state
{
    struct tcp_pcb* pcb{nullptr};
    uint32_t seed{0U};
    uint32_t target_bytes{0U};
    uint32_t sent_bytes{0U};
    uint32_t verified_bytes{0U};
    uint32_t mismatch_count{0U};
    bool connected{false};
    bool done{false};
    bool failed{false};
    bool close_sent{false};

    void pump_tx() noexcept
    {
        if (!connected || done || pcb == nullptr)
        {
            return;
        }
        std::array<uint8_t, 1024U> chunk{};
        bool wrote = false;
        while (sent_bytes < target_bytes)
        {
            const u16_t snd_avail = tcp_sndbuf(pcb);
            if (snd_avail == 0U)
            {
                break;
            }
            const size_t n = std::min<size_t>(
                std::min<size_t>(chunk.size(), static_cast<size_t>(target_bytes - sent_bytes)),
                static_cast<size_t>(snd_avail));
            for (size_t i = 0U; i < n; ++i)
            {
                chunk[i] = pattern_byte(seed, sent_bytes + static_cast<uint32_t>(i));
            }
            const err_t werr =
                tcp_write(pcb, chunk.data(), static_cast<u16_t>(n), TCP_WRITE_FLAG_COPY);
            if (werr == ERR_MEM)
            {
                break;
            }
            if (werr != ERR_OK)
            {
                failed = true;
                done = true;
                break;
            }
            sent_bytes += static_cast<uint32_t>(n);
            wrote = true;
        }
        if (wrote && pcb != nullptr)
        {
            if (tcp_output(pcb) != ERR_OK)
            {
                failed = true;
                done = true;
            }
        }
    }

    static err_t on_connected(void* const arg, struct tcp_pcb* const /*tpcb*/,
                              const err_t err) noexcept
    {
        auto* const cli = static_cast<tcp_client_state*>(arg);
        if (cli == nullptr)
        {
            return ERR_OK;
        }
        if (err != ERR_OK)
        {
            cli->failed = true;
            cli->done = true;
            return err;
        }
        cli->connected = true;
        cli->pump_tx();
        return ERR_OK;
    }

    static err_t on_sent(void* const arg, struct tcp_pcb* const /*tpcb*/,
                         const u16_t /*len*/) noexcept
    {
        auto* const cli = static_cast<tcp_client_state*>(arg);
        if (cli != nullptr)
        {
            cli->pump_tx();
        }
        return ERR_OK;
    }

    static err_t on_recv(void* const arg, struct tcp_pcb* const tpcb, struct pbuf* const p,
                         const err_t err) noexcept
    {
        auto* const cli = static_cast<tcp_client_state*>(arg);
        if (cli == nullptr)
        {
            if (p != nullptr)
            {
                pbuf_free(p);
            }
            return ERR_OK;
        }
        if (err != ERR_OK)
        {
            if (p != nullptr)
            {
                pbuf_free(p);
            }
            cli->failed = true;
            cli->done = true;
            return ERR_OK;
        }
        if (p == nullptr)
        {
            if (cli->verified_bytes < cli->target_bytes)
            {
                cli->failed = true;
            }
            cli->done = true;
            return ERR_OK;
        }
        for (const struct pbuf* cur = p; cur != nullptr; cur = cur->next)
        {
            const auto* const bytes = static_cast<const uint8_t*>(cur->payload);
            for (u16_t i = 0U; i < cur->len; ++i)
            {
                if (bytes[i] != pattern_byte(cli->seed, cli->verified_bytes))
                {
                    ++cli->mismatch_count;
                    cli->failed = true;
                }
                ++cli->verified_bytes;
            }
        }
        tcp_recved(tpcb, p->tot_len);
        pbuf_free(p);

        if (cli->verified_bytes >= cli->target_bytes && !cli->close_sent)
        {
            cli->close_sent = true;
            tcp_arg(tpcb, nullptr);
            tcp_recv(tpcb, nullptr);
            tcp_sent(tpcb, nullptr);
            tcp_err(tpcb, nullptr);
            cli->pcb = nullptr;
            cli->done = true;
            if (tcp_close(tpcb) != ERR_OK)
            {
                cli->failed = true;
                tcp_abort(tpcb);
                return ERR_ABRT;
            }
        }
        return ERR_OK;
    }

    static void on_err(void* const arg, const err_t /*err*/) noexcept
    {
        auto* const cli = static_cast<tcp_client_state*>(arg);
        if (cli != nullptr)
        {
            cli->pcb = nullptr;
            if (cli->verified_bytes < cli->target_bytes)
            {
                cli->failed = true;
            }
            cli->done = true;
        }
    }
};

// ── CLI parser & JSON metrics output ─────────────────────────────────────────

[[nodiscard]] bool parse_args(const int argc, char* const* const argv, device_config& cfg) noexcept
{
    IP4_ADDR(&cfg.ipv4, 10, 77, 0, 2);
    IP4_ADDR(&cfg.mask, 255, 255, 255, 0);
    IP4_ADDR(&cfg.gateway, 10, 77, 0, 1);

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
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool write_metrics(const std::string_view path, const device_config& cfg,
                                 const uint64_t elapsed_ms, const uint64_t rx_frames,
                                 const uint64_t rx_errors, const tap_netif_ctx& net_ctx,
                                 const udp_echo_state& udp_st, const tcp_echo_server& tcp_srv,
                                 const tcp_client_state& tcp_cli,
                                 const charon::core::result<uint64_t> rss) noexcept
{
    if (path.empty())
    {
        return true;
    }
    std::array<char, 512U> zpath{};
    if (path.size() >= zpath.size())
    {
        return false;
    }
    std::memcpy(zpath.data(), path.data(), path.size());

    std::array<char, 24U> rss_str{};
    if (rss.has_value())
    {
        const int rn = std::snprintf(rss_str.data(), rss_str.size(), "%llu",
                                     static_cast<unsigned long long>(rss.value()));
        if (rn <= 0 || static_cast<size_t>(rn) >= rss_str.size())
        {
            std::memcpy(rss_str.data(), "null", 5U);
        }
    }
    else
    {
        std::memcpy(rss_str.data(), "null", 5U);
    }

    FILE* const fp = std::fopen(zpath.data(), "wb");
    if (fp == nullptr)
    {
        return false;
    }
    const int n = std::fprintf(
        fp,
        "{\n"
        "  \"stack\": \"lwip-2.2.0\",\n"
        "  \"elapsed_ms\": %llu,\n"
        "  \"rx_frames\": %llu,\n"
        "  \"rx_errors\": %llu,\n"
        "  \"tx_frames\": %llu,\n"
        "  \"tx_errors\": %llu,\n"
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
        "    \"rx_stalls\": %llu,\n"
        "    \"slot_exhausted\": %llu,\n"
        "    \"send_errors\": %llu,\n"
        "    \"close_errors\": %llu\n"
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
        "  \"resources\": {\n"
        "    \"rss_kib\": %s\n"
        "  }\n"
        "}\n",
        static_cast<unsigned long long>(elapsed_ms), static_cast<unsigned long long>(rx_frames),
        static_cast<unsigned long long>(rx_errors),
        static_cast<unsigned long long>(net_ctx.tx_frames),
        static_cast<unsigned long long>(net_ctx.tx_errors),
        static_cast<unsigned long long>(udp_st.rx_datagrams),
        static_cast<unsigned long long>(udp_st.rx_bytes),
        static_cast<unsigned long long>(udp_st.tx_datagrams),
        static_cast<unsigned long long>(udp_st.tx_errors),
        static_cast<unsigned long long>(tcp_srv.accepted_conns),
        static_cast<unsigned long long>(tcp_srv.closed_conns),
        static_cast<unsigned long long>(tcp_srv.rx_bytes),
        static_cast<unsigned long long>(tcp_srv.tx_bytes),
        static_cast<unsigned long long>(tcp_srv.rx_stalls),
        static_cast<unsigned long long>(tcp_srv.slot_exhausted),
        static_cast<unsigned long long>(tcp_srv.send_errors),
        static_cast<unsigned long long>(tcp_srv.close_errors),
        cfg.has_tcp_client ? "true" : "false", tcp_cli.connected ? "true" : "false",
        tcp_cli.done ? "true" : "false", tcp_cli.failed ? "true" : "false", tcp_cli.sent_bytes,
        tcp_cli.verified_bytes, tcp_cli.mismatch_count, rss_str.data());
    const bool closed = (std::fclose(fp) == 0);
    return (n > 0) && closed;
}

} // namespace

int main(const int argc, char* const* const argv)
{
    device_config cfg{};
    if (!parse_args(argc, argv, cfg))
    {
        std::fprintf(stderr, "lwip_device: invalid arguments\n");
        return 2;
    }

    struct sigaction sa{};
    sa.sa_handler = on_signal;
    if (::sigemptyset(&sa.sa_mask) != 0 || ::sigaction(SIGINT, &sa, nullptr) != 0 ||
        ::sigaction(SIGTERM, &sa, nullptr) != 0)
    {
        std::fprintf(stderr, "lwip_device: failed to install signal handlers: %s\n",
                     std::strerror(errno));
        return 1;
    }

    charon::pal::linux_adapter::linux_clock clk{};
    charon::pal::linux_adapter::linux_tap_driver tap{cfg.mac};
    if (tap.open(cfg.tap_name) != charon::core::error::ok)
    {
        std::fprintf(stderr, "lwip_device: failed to open TAP '%.*s'\n",
                     static_cast<int>(cfg.tap_name.size()), cfg.tap_name.data());
        return 1;
    }

    charon_bench_lwip_set_now_ms(static_cast<u32_t>(clk.now_ms()));
    lwip_init();

    tap_netif_ctx net_ctx{&tap, cfg.mac, 0U, 0U};
    struct netif nif{};
    if (netif_add(&nif, &cfg.ipv4, &cfg.mask, &cfg.gateway, &net_ctx, tap_netif_init,
                  ethernet_input) == nullptr)
    {
        std::fprintf(stderr, "lwip_device: netif_add failed\n");
        return 1;
    }
    netif_set_default(&nif);
    netif_set_up(&nif);
    netif_set_link_up(&nif);

    udp_echo_state udp_st{};
    struct udp_pcb* udp_pcb_ptr = nullptr;
    if (cfg.udp_echo_port != 0U)
    {
        udp_pcb_ptr = udp_new();
        if (udp_pcb_ptr == nullptr ||
            udp_bind(udp_pcb_ptr, IP_ADDR_ANY, cfg.udp_echo_port) != ERR_OK)
        {
            std::fprintf(stderr, "lwip_device: failed to bind UDP echo port %u\n",
                         static_cast<unsigned>(cfg.udp_echo_port));
            return 1;
        }
        udp_recv(udp_pcb_ptr, on_udp_echo_recv, &udp_st);
    }

    tcp_echo_server tcp_srv{};
    struct tcp_pcb* tcp_listen_pcb = nullptr;
    if (cfg.tcp_echo_port != 0U)
    {
        struct tcp_pcb* const raw = tcp_new();
        if (raw == nullptr || tcp_bind(raw, IP_ADDR_ANY, cfg.tcp_echo_port) != ERR_OK)
        {
            if (raw != nullptr && tcp_close(raw) != ERR_OK)
            {
                tcp_abort(raw);
            }
            std::fprintf(stderr, "lwip_device: failed to bind TCP echo port %u\n",
                         static_cast<unsigned>(cfg.tcp_echo_port));
            return 1;
        }
        tcp_listen_pcb = tcp_listen_with_backlog(raw, TCP_DEFAULT_LISTEN_BACKLOG);
        if (tcp_listen_pcb == nullptr)
        {
            if (tcp_close(raw) != ERR_OK)
            {
                tcp_abort(raw);
            }
            std::fprintf(stderr, "lwip_device: tcp_listen failed\n");
            return 1;
        }
        tcp_arg(tcp_listen_pcb, &tcp_srv);
        tcp_accept(tcp_listen_pcb, tcp_echo_server::on_accept);
    }

    tcp_client_state tcp_cli{};
    tcp_cli.seed = cfg.seed;
    tcp_cli.target_bytes = cfg.tcp_client_bytes;
    if (cfg.has_tcp_client)
    {
        tcp_cli.pcb = tcp_new();
        if (tcp_cli.pcb == nullptr)
        {
            std::fprintf(stderr, "lwip_device: tcp_new failed for client\n");
            return 1;
        }
        tcp_arg(tcp_cli.pcb, &tcp_cli);
        tcp_recv(tcp_cli.pcb, tcp_client_state::on_recv);
        tcp_sent(tcp_cli.pcb, tcp_client_state::on_sent);
        tcp_err(tcp_cli.pcb, tcp_client_state::on_err);
        if (tcp_connect(tcp_cli.pcb, &cfg.tcp_client_ip, cfg.tcp_client_port,
                        tcp_client_state::on_connected) != ERR_OK)
        {
            std::fprintf(stderr, "lwip_device: tcp_connect failed\n");
            return 1;
        }
    }

    if (!write_ready_file(cfg.ready_file))
    {
        std::fprintf(stderr, "lwip_device: failed to write ready-file\n");
        return 1;
    }

    const bool has_server_mode = (cfg.udp_echo_port != 0U) || (cfg.tcp_echo_port != 0U);
    const charon::core::timestamp_ms start_ms = clk.now_ms();
    charon::core::timestamp_ms oneshot_done_ms = 0U;
    uint64_t rx_frames = 0U;
    uint64_t rx_errors = 0U;
    bool poll_failed = false;

    std::array<uint8_t, 1600U> rx_buf{};
    struct pollfd pfd{};
    pfd.fd = tap.fd();
    pfd.events = POLLIN;

    while (g_stop_requested == 0)
    {
        const charon::core::timestamp_ms now = clk.now_ms();
        charon_bench_lwip_set_now_ms(static_cast<u32_t>(now));

        if (cfg.duration_ms != 0U && (now - start_ms) >= cfg.duration_ms)
        {
            break;
        }

        bool had_rx = false;
        for (size_t burst = 0U; burst < 32U; ++burst)
        {
            const charon::core::result<size_t> rx = tap.recv_frame(rx_buf);
            if (!rx.has_value())
            {
                if (rx.err() != charon::core::error::would_block)
                {
                    ++rx_errors;
                }
                break;
            }
            had_rx = true;
            ++rx_frames;
            struct pbuf* const p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(rx.value()), PBUF_POOL);
            if (p == nullptr)
            {
                ++rx_errors;
                continue;
            }
            if (pbuf_take(p, rx_buf.data(), static_cast<u16_t>(rx.value())) != ERR_OK)
            {
                pbuf_free(p);
                ++rx_errors;
                continue;
            }
            if (nif.input(p, &nif) != ERR_OK)
            {
                pbuf_free(p);
                ++rx_errors;
            }
        }

        sys_check_timeouts();
        tcp_srv.service();
        if (cfg.has_tcp_client)
        {
            tcp_cli.pump_tx();
        }

        if (cfg.has_tcp_client && !has_server_mode && tcp_cli.done)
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

        if (!had_rx)
        {
            const int prc = ::poll(&pfd, 1U, 1);
            if (prc < 0 && errno != EINTR)
            {
                std::fprintf(stderr, "lwip_device: poll() failed: %s\n", std::strerror(errno));
                poll_failed = true;
                break;
            }
        }
    }

    if (udp_pcb_ptr != nullptr)
    {
        udp_remove(udp_pcb_ptr);
    }
    if (tcp_listen_pcb != nullptr)
    {
        if (tcp_close(tcp_listen_pcb) != ERR_OK)
        {
            tcp_abort(tcp_listen_pcb);
        }
    }

    const uint64_t elapsed_ms = clk.now_ms() - start_ms;
    const bool metrics_ok = write_metrics(cfg.metrics_out, cfg, elapsed_ms, rx_frames, rx_errors,
                                          net_ctx, udp_st, tcp_srv, tcp_cli, read_self_rss_kib());
    if (poll_failed || !metrics_ok)
    {
        return 1;
    }
    if (cfg.has_tcp_client && (tcp_cli.failed || !tcp_cli.done))
    {
        return 1;
    }
    return 0;
}
