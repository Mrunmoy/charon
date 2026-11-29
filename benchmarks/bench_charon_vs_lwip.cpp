// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/checksum.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/frame_driver.hpp"
#include "charon/pal/monotonic_clock.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/udp/udp_layer.hpp"

#include <benchmark/benchmark.h>

extern "C"
{
#include "lwip/etharp.h"
#include "lwip/icmp.h"
#include "lwip/inet_chksum.h"
#include "lwip/init.h"
#include "lwip/ip4_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include "netif/ethernet.h"
}

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <span>
#include <utility>
#include <vector>

namespace
{

constexpr std::array<uint8_t, 6> k_local_mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U};
constexpr std::array<uint8_t, 6> k_peer_mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U};

class bench_clock final : public charon::pal::monotonic_clock
{
public:
    [[nodiscard]] charon::core::timestamp_ms now_ms() const noexcept override
    {
        return m_now;
    }

private:
    charon::core::timestamp_ms m_now{1000U};
};

class sink_frame_driver final : public charon::pal::frame_driver
{
public:
    [[nodiscard]] charon::core::error
    send_frame(const std::span<const uint8_t> frame) noexcept override
    {
        ++m_tx_frames;
        m_tx_bytes += frame.size();
        return charon::core::error::ok;
    }

    [[nodiscard]] charon::core::result<size_t>
    recv_frame(const std::span<uint8_t> dst) noexcept override
    {
        if (m_rx_view.empty())
        {
            return charon::core::error::would_block;
        }
        const size_t n = std::min(m_rx_view.size(), dst.size());
        std::memcpy(dst.data(), m_rx_view.data(), n);
        m_rx_view = {};
        return n;
    }

    [[nodiscard]] bool link_up() const noexcept override
    {
        return true;
    }

    [[nodiscard]] std::array<uint8_t, 6> mac_address() const noexcept override
    {
        return k_local_mac;
    }

    [[nodiscard]] uint16_t mtu() const noexcept override
    {
        return 1500U;
    }

    /// @warning Stores a non-owning view of @p frame; the caller's buffer must outlive the next
    ///          @ref recv_frame() call. Both charon (`recv_frame`) and lwIP (`memcpy` into `pbuf`)
    ///          perform exactly one copy of the RX frame per iteration.
    void stage_rx(const std::span<const uint8_t> frame) noexcept
    {
        m_rx_view = frame;
    }

    [[nodiscard]] size_t tx_frames() const noexcept
    {
        return m_tx_frames;
    }

private:
    std::span<const uint8_t> m_rx_view{};
    size_t m_tx_frames{0};
    size_t m_tx_bytes{0};
};

class counting_udp_observer final : public charon::udp::datagram_observer
{
public:
    void on_udp_datagram(const charon::udp::datagram_info&,
                         const std::span<const uint8_t> payload) noexcept override
    {
        ++m_rx_count;
        m_rx_bytes += payload.size();
    }

    [[nodiscard]] size_t rx_count() const noexcept
    {
        return m_rx_count;
    }

private:
    size_t m_rx_count{0};
    size_t m_rx_bytes{0};
};

void ensure_lwip_initialized()
{
    static bool initialized = false;
    if (!initialized)
    {
        lwip_init();
        initialized = true;
    }
}

struct lwip_bench_netif
{
    netif nif{};
    size_t tx_frames{0};
    size_t tx_bytes{0};
    size_t udp_rx_count{0};
    size_t udp_rx_bytes{0};
};

err_t lwip_linkoutput(netif* const nif, pbuf* const p)
{
    lwip_bench_netif* const ctx = static_cast<lwip_bench_netif*>(nif->state);
    ++ctx->tx_frames;
    ctx->tx_bytes += p->tot_len;
    return ERR_OK;
}

err_t lwip_netif_init(netif* const nif)
{
    nif->name[0] = 'b';
    nif->name[1] = '0';
    nif->output = etharp_output;
    nif->linkoutput = lwip_linkoutput;
    nif->mtu = 1500U;
    nif->hwaddr_len = 6U;
    std::memcpy(nif->hwaddr, k_local_mac.data(), 6U);
    nif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

void lwip_udp_recv_cb(void* const arg, udp_pcb* const, pbuf* const p, const ip_addr_t* const,
                      const u16_t)
{
    lwip_bench_netif* const ctx = static_cast<lwip_bench_netif*>(arg);
    if (p != nullptr)
    {
        ++ctx->udp_rx_count;
        ctx->udp_rx_bytes += p->tot_len;
        pbuf_free(p);
    }
}

lwip_bench_netif& shared_lwip_netif()
{
    ensure_lwip_initialized();
    static lwip_bench_netif instance{};
    static bool added = false;
    if (!added)
    {
        ip4_addr_t ip{};
        ip4_addr_t mask{};
        ip4_addr_t gw{};
        IP4_ADDR(&ip, 10, 0, 0, 1);
        IP4_ADDR(&mask, 255, 255, 255, 0);
        IP4_ADDR(&gw, 10, 0, 0, 254);
        if (netif_add(&instance.nif, &ip, &mask, &gw, &instance, lwip_netif_init, ethernet_input) ==
            nullptr)
        {
            std::abort();
        }
        netif_set_default(&instance.nif);
        netif_set_up(&instance.nif);
        netif_set_link_up(&instance.nif);

        // Pre-seed peer ARP entry (10.0.0.2 -> k_peer_mac) for zero-ARP-overhead TX benchmarks.
        ip4_addr_t peer_ip{};
        IP4_ADDR(&peer_ip, 10, 0, 0, 2);
        eth_addr peer_eth{};
        std::memcpy(peer_eth.addr, k_peer_mac.data(), 6U);
        if (etharp_add_static_entry(&peer_ip, &peer_eth) != ERR_OK)
        {
            std::abort();
        }
        added = true;
    }
    return instance;
}

std::vector<uint8_t> build_arp_request_frame()
{
    std::vector<uint8_t> frame(42U, 0U);
    std::fill_n(frame.data(), 6U, 0xFFU);
    std::memcpy(frame.data() + 6U, k_peer_mac.data(), 6U);
    frame[12] = 0x08U;
    frame[13] = 0x06U; // ARP
    uint8_t* const arp = frame.data() + 14U;
    arp[1] = 1U;    // Ethernet
    arp[2] = 0x08U; // IPv4
    arp[4] = 6U;    // HLEN
    arp[5] = 4U;    // PLEN
    arp[7] = 1U;    // Request
    std::memcpy(arp + 8U, k_peer_mac.data(), 6U);
    arp[14] = 10U;
    arp[15] = 0U;
    arp[16] = 0U;
    arp[17] = 2U;
    arp[24] = 10U;
    arp[25] = 0U;
    arp[26] = 0U;
    arp[27] = 1U;
    return frame;
}

std::vector<uint8_t> build_icmp_echo_frame(const size_t payload_len)
{
    const size_t ip_total = 20U + 8U + payload_len;
    std::vector<uint8_t> frame(14U + ip_total, 0U);
    std::memcpy(frame.data(), k_local_mac.data(), 6U);
    std::memcpy(frame.data() + 6U, k_peer_mac.data(), 6U);
    frame[12] = 0x08U;
    frame[13] = 0x00U;

    uint8_t* const ip = frame.data() + 14U;
    ip[0] = 0x45U;
    ip[2] = static_cast<uint8_t>((ip_total >> 8U) & 0xFFU);
    ip[3] = static_cast<uint8_t>(ip_total & 0xFFU);
    ip[8] = 64U;
    ip[9] = 1U; // ICMP
    ip[12] = 10U;
    ip[13] = 0U;
    ip[14] = 0U;
    ip[15] = 2U;
    ip[16] = 10U;
    ip[17] = 0U;
    ip[18] = 0U;
    ip[19] = 1U;
    const uint16_t ip_csum = charon::core::internet_checksum(std::span<const uint8_t>(ip, 20U));
    ip[10] = static_cast<uint8_t>((ip_csum >> 8U) & 0xFFU);
    ip[11] = static_cast<uint8_t>(ip_csum & 0xFFU);

    uint8_t* const icmp = ip + 20U;
    icmp[0] = 8U; // Echo Request
    icmp[4] = 0x12U;
    icmp[5] = 0x34U;
    icmp[6] = 0x00U;
    icmp[7] = 0x01U;
    for (size_t i = 0U; i < payload_len; ++i)
    {
        icmp[8U + i] = static_cast<uint8_t>(i & 0xFFU);
    }
    const uint16_t icmp_csum =
        charon::core::internet_checksum(std::span<const uint8_t>(icmp, 8U + payload_len));
    icmp[2] = static_cast<uint8_t>((icmp_csum >> 8U) & 0xFFU);
    icmp[3] = static_cast<uint8_t>(icmp_csum & 0xFFU);
    return frame;
}

std::vector<uint8_t> build_udp_frame(const size_t payload_len)
{
    const size_t udp_len = 8U + payload_len;
    const size_t ip_total = 20U + udp_len;
    std::vector<uint8_t> frame(14U + ip_total, 0U);
    std::memcpy(frame.data(), k_local_mac.data(), 6U);
    std::memcpy(frame.data() + 6U, k_peer_mac.data(), 6U);
    frame[12] = 0x08U;
    frame[13] = 0x00U;

    uint8_t* const ip = frame.data() + 14U;
    ip[0] = 0x45U;
    ip[2] = static_cast<uint8_t>((ip_total >> 8U) & 0xFFU);
    ip[3] = static_cast<uint8_t>(ip_total & 0xFFU);
    ip[8] = 64U;
    ip[9] = 17U; // UDP
    ip[12] = 10U;
    ip[13] = 0U;
    ip[14] = 0U;
    ip[15] = 2U;
    ip[16] = 10U;
    ip[17] = 0U;
    ip[18] = 0U;
    ip[19] = 1U;
    const uint16_t ip_csum = charon::core::internet_checksum(std::span<const uint8_t>(ip, 20U));
    ip[10] = static_cast<uint8_t>((ip_csum >> 8U) & 0xFFU);
    ip[11] = static_cast<uint8_t>(ip_csum & 0xFFU);

    uint8_t* const udp = ip + 20U;
    udp[0] = 0x13U;
    udp[1] = 0x88U; // src port 5000
    udp[2] = 0x13U;
    udp[3] = 0x89U; // dst port 5001
    udp[4] = static_cast<uint8_t>((udp_len >> 8U) & 0xFFU);
    udp[5] = static_cast<uint8_t>(udp_len & 0xFFU);
    for (size_t i = 0U; i < payload_len; ++i)
    {
        udp[8U + i] = static_cast<uint8_t>((i * 7U) & 0xFFU);
    }

    const std::array<uint8_t, 12> pseudo = {
        10U, 0U, 0U, 2U, 10U, 0U, 0U, 1U, 0U, 17U, udp[4], udp[5],
    };
    charon::core::checksum_accumulator acc;
    acc.add_bytes(pseudo);
    acc.add_bytes(std::span<const uint8_t>(udp, udp_len));
    const uint16_t udp_csum = acc.finalize();
    udp[6] = static_cast<uint8_t>((udp_csum >> 8U) & 0xFFU);
    udp[7] = static_cast<uint8_t>(udp_csum & 0xFFU);
    return frame;
}

// ── checksum throughput ──────────────────────────────────────

void bench_checksum_charon(benchmark::State& state)
{
    const size_t len = static_cast<size_t>(state.range(0));
    std::vector<uint8_t> buf(len, 0x5AU);
    for (auto _ : state)
    {
        uint16_t csum = charon::core::internet_checksum(buf);
        benchmark::DoNotOptimize(csum);
    }
    state.SetBytesProcessed(static_cast<int64_t>(state.iterations()) * static_cast<int64_t>(len));
}

void bench_checksum_lwip(benchmark::State& state)
{
    const size_t len = static_cast<size_t>(state.range(0));
    std::vector<uint8_t> buf(len, 0x5AU);
    for (auto _ : state)
    {
        u16_t csum = inet_chksum(buf.data(), static_cast<u16_t>(len));
        benchmark::DoNotOptimize(csum);
    }
    state.SetBytesProcessed(static_cast<int64_t>(state.iterations()) * static_cast<int64_t>(len));
}

BENCHMARK(bench_checksum_charon)->Arg(64)->Arg(512)->Arg(1460);
BENCHMARK(bench_checksum_lwip)->Arg(64)->Arg(512)->Arg(1460);

// ── packet buffer pool allocate + release ────────────────────

void bench_packet_pool_charon(benchmark::State& state)
{
    charon::core::packet_pool<1600U, 32U, 64U> pool;
    for (auto _ : state)
    {
        charon::core::result<charon::core::packet_lease> lease = pool.acquire();
        if (!lease.has_value())
        {
            std::abort();
        }
        bool ok = lease.has_value();
        benchmark::DoNotOptimize(ok);
    }
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
}

void bench_pbuf_pool_lwip(benchmark::State& state)
{
    ensure_lwip_initialized();
    for (auto _ : state)
    {
        pbuf* p = pbuf_alloc(PBUF_RAW, 1500U, PBUF_POOL);
        if (p == nullptr)
        {
            std::abort();
        }
        benchmark::DoNotOptimize(p);
        pbuf_free(p);
    }
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
}

BENCHMARK(bench_packet_pool_charon);
BENCHMARK(bench_pbuf_pool_lwip);

// ── icmpv4 echo round-trip ───────────────────────────────────

struct charon_bench_stack
{
    bench_clock clk;
    sink_frame_driver drv;
    charon::core::packet_pool<1600U, 32U, 64U> pool;
    charon::core::event_bus<4U, 16U> bus;
    charon::netif::network_interface nif;
    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp;
    charon::ipv4::ipv4_layer ipv4;
    charon::icmp::icmp_layer icmp;
    charon::udp::udp_layer udp;

    charon_bench_stack()
        : nif(0U, {drv, pool, bus})
        , arp({eth, bus, clk})
        , ipv4({eth, arp})
        , icmp(ipv4)
        , udp({ipv4, nullptr})
    {
        const charon::netif::ipv4_config cfg{
            charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U),
            charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
            charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 254U),
        };
        if (nif.set_ipv4_config(cfg) != charon::core::error::ok)
        {
            std::abort();
        }
        if (eth.register_handler(charon::eth::ethertype::arp, arp) != charon::core::error::ok ||
            eth.register_handler(charon::eth::ethertype::ipv4, ipv4) != charon::core::error::ok ||
            ipv4.register_handler(charon::ipv4::protocol::icmp, icmp) != charon::core::error::ok ||
            ipv4.register_handler(charon::ipv4::protocol::udp, udp) != charon::core::error::ok)
        {
            std::abort();
        }

        // Prime ARP cache (10.0.0.2 -> k_peer_mac) via an inbound ARP request.
        const std::vector<uint8_t> arp_req = build_arp_request_frame();
        if (inject_and_poll(arp_req) != charon::core::error::ok)
        {
            std::abort();
        }
    }

    [[nodiscard]] charon::core::error inject_and_poll(const std::span<const uint8_t> frame) noexcept
    {
        drv.stage_rx(frame);
        charon::core::result<charon::core::packet_lease> rx = nif.poll_rx();
        if (!rx.has_value())
        {
            return rx.err();
        }
        return eth.on_rx(nif, std::move(rx.value()));
    }
};

void bench_icmp_echo_charon(benchmark::State& state)
{
    charon_bench_stack stack;
    const std::vector<uint8_t> req = build_icmp_echo_frame(64U);

    // Checked warm-up to prove success path before timing.
    if (stack.inject_and_poll(req) != charon::core::error::ok)
    {
        std::abort();
    }
    const size_t tx_before = stack.drv.tx_frames();

    for (auto _ : state)
    {
        charon::core::error err = stack.inject_and_poll(req);
        if (err != charon::core::error::ok)
        {
            std::abort();
        }
        benchmark::DoNotOptimize(err);
    }
    if (stack.drv.tx_frames() - tx_before != static_cast<size_t>(state.iterations()))
    {
        std::abort();
    }
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
}

void bench_icmp_echo_lwip(benchmark::State& state)
{
    lwip_bench_netif& ctx = shared_lwip_netif();
    const std::vector<uint8_t> req = build_icmp_echo_frame(64U);
    const size_t tx_before = ctx.tx_frames;

    for (auto _ : state)
    {
        pbuf* const p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(req.size()), PBUF_POOL);
        if (p == nullptr)
        {
            std::abort();
        }
        std::memcpy(p->payload, req.data(), req.size());
        err_t err = ctx.nif.input(p, &ctx.nif);
        if (err != ERR_OK)
        {
            pbuf_free(p);
            std::abort();
        }
        benchmark::DoNotOptimize(err);
    }
    if (ctx.tx_frames - tx_before != static_cast<size_t>(state.iterations()))
    {
        std::abort();
    }
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
}

BENCHMARK(bench_icmp_echo_charon);
BENCHMARK(bench_icmp_echo_lwip);

// ── udp rx (ethernet -> ipv4 -> udp -> callback) ─────────────

void bench_udp_rx_charon(benchmark::State& state)
{
    const size_t payload_len = static_cast<size_t>(state.range(0));
    charon_bench_stack stack;
    counting_udp_observer obs;
    if (!stack.udp.bind({5001U, charon::netif::ipv4_address::any(), obs}).has_value())
    {
        std::abort();
    }
    const std::vector<uint8_t> frame = build_udp_frame(payload_len);

    if (stack.inject_and_poll(frame) != charon::core::error::ok)
    {
        std::abort();
    }
    const size_t rx_before = obs.rx_count();

    for (auto _ : state)
    {
        charon::core::error err = stack.inject_and_poll(frame);
        if (err != charon::core::error::ok)
        {
            std::abort();
        }
        benchmark::DoNotOptimize(err);
    }
    if (obs.rx_count() - rx_before != static_cast<size_t>(state.iterations()))
    {
        std::abort();
    }
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
    state.SetBytesProcessed(static_cast<int64_t>(state.iterations()) *
                            static_cast<int64_t>(payload_len));
}

void bench_udp_rx_lwip(benchmark::State& state)
{
    const size_t payload_len = static_cast<size_t>(state.range(0));
    lwip_bench_netif& ctx = shared_lwip_netif();
    udp_pcb* const pcb = udp_new();
    if (pcb == nullptr || udp_bind(pcb, IP_ADDR_ANY, 5001U) != ERR_OK)
    {
        std::abort();
    }
    udp_recv(pcb, lwip_udp_recv_cb, &ctx);

    const std::vector<uint8_t> frame = build_udp_frame(payload_len);
    const size_t rx_before = ctx.udp_rx_count;

    for (auto _ : state)
    {
        pbuf* const p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(frame.size()), PBUF_POOL);
        if (p == nullptr)
        {
            std::abort();
        }
        std::memcpy(p->payload, frame.data(), frame.size());
        err_t err = ctx.nif.input(p, &ctx.nif);
        if (err != ERR_OK)
        {
            pbuf_free(p);
            std::abort();
        }
        benchmark::DoNotOptimize(err);
    }
    if (ctx.udp_rx_count - rx_before != static_cast<size_t>(state.iterations()))
    {
        std::abort();
    }
    udp_remove(pcb);
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
    state.SetBytesProcessed(static_cast<int64_t>(state.iterations()) *
                            static_cast<int64_t>(payload_len));
}

BENCHMARK(bench_udp_rx_charon)->Arg(64)->Arg(1024);
BENCHMARK(bench_udp_rx_lwip)->Arg(64)->Arg(1024);

// ── udp tx (udp -> ipv4 -> arp -> ethernet) ──────────────────

void bench_udp_tx_charon(benchmark::State& state)
{
    const size_t payload_len = static_cast<size_t>(state.range(0));
    charon_bench_stack stack;
    const charon::netif::ipv4_address peer =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    std::vector<uint8_t> payload(payload_len, 0xABU);
    const charon::udp::send_params params{5000U, peer, 5001U};

    if (stack.udp.send(stack.nif, params, payload) != charon::core::error::ok)
    {
        std::abort();
    }
    const size_t tx_before = stack.drv.tx_frames();

    for (auto _ : state)
    {
        charon::core::error err = stack.udp.send(stack.nif, params, payload);
        if (err != charon::core::error::ok)
        {
            std::abort();
        }
        benchmark::DoNotOptimize(err);
    }
    if (stack.drv.tx_frames() - tx_before != static_cast<size_t>(state.iterations()))
    {
        std::abort();
    }
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
    state.SetBytesProcessed(static_cast<int64_t>(state.iterations()) *
                            static_cast<int64_t>(payload_len));
}

void bench_udp_tx_lwip(benchmark::State& state)
{
    const size_t payload_len = static_cast<size_t>(state.range(0));
    lwip_bench_netif& ctx = shared_lwip_netif();
    udp_pcb* const pcb = udp_new();
    if (pcb == nullptr || udp_bind(pcb, IP_ADDR_ANY, 5000U) != ERR_OK)
    {
        std::abort();
    }
    ip_addr_t peer{};
    IP4_ADDR(&peer, 10, 0, 0, 2);
    std::vector<uint8_t> payload(payload_len, 0xABU);
    const size_t tx_before = ctx.tx_frames;

    for (auto _ : state)
    {
        pbuf* const p = pbuf_alloc(PBUF_TRANSPORT, static_cast<u16_t>(payload_len), PBUF_POOL);
        if (p == nullptr)
        {
            std::abort();
        }
        std::memcpy(p->payload, payload.data(), payload_len);
        err_t err = udp_sendto(pcb, p, &peer, 5001U);
        pbuf_free(p);
        if (err != ERR_OK)
        {
            std::abort();
        }
        benchmark::DoNotOptimize(err);
    }
    if (ctx.tx_frames - tx_before != static_cast<size_t>(state.iterations()))
    {
        std::abort();
    }
    udp_remove(pcb);
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
    state.SetBytesProcessed(static_cast<int64_t>(state.iterations()) *
                            static_cast<int64_t>(payload_len));
}

BENCHMARK(bench_udp_tx_charon)->Arg(64)->Arg(1024);
BENCHMARK(bench_udp_tx_lwip)->Arg(64)->Arg(1024);

// ── arp request -> reply (ethernet + arp + ethernet tx) ─────

void bench_arp_reply_charon(benchmark::State& state)
{
    charon_bench_stack stack;
    const std::vector<uint8_t> frame = build_arp_request_frame();
    const size_t tx_before = stack.drv.tx_frames();

    for (auto _ : state)
    {
        charon::core::result<charon::core::packet_lease> lease = stack.pool.acquire(0U);
        if (!lease)
        {
            std::abort();
        }
        charon::core::result<std::span<uint8_t>> dst = lease.value()->append(frame.size());
        if (!dst)
        {
            std::abort();
        }
        std::memcpy(dst.value().data(), frame.data(), frame.size());
        charon::core::error err = stack.eth.on_rx(stack.nif, std::move(lease.value()));
        if (err != charon::core::error::ok)
        {
            std::abort();
        }
        benchmark::DoNotOptimize(err);
    }
    if (stack.drv.tx_frames() - tx_before != static_cast<size_t>(state.iterations()))
    {
        std::abort();
    }
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
}

void bench_arp_reply_lwip(benchmark::State& state)
{
    lwip_bench_netif& ctx = shared_lwip_netif();
    const std::vector<uint8_t> frame = build_arp_request_frame();
    const size_t tx_before = ctx.tx_frames;

    for (auto _ : state)
    {
        pbuf* const p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(frame.size()), PBUF_POOL);
        if (p == nullptr)
        {
            std::abort();
        }
        std::memcpy(p->payload, frame.data(), frame.size());
        err_t err = ctx.nif.input(p, &ctx.nif);
        if (err != ERR_OK)
        {
            pbuf_free(p);
            std::abort();
        }
        benchmark::DoNotOptimize(err);
    }
    if (ctx.tx_frames - tx_before != static_cast<size_t>(state.iterations()))
    {
        std::abort();
    }
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
}

BENCHMARK(bench_arp_reply_charon);
BENCHMARK(bench_arp_reply_lwip);

// ── full-stack tcp echo (2-peer loopback over eth+ipv4+arp+tcp) ─

struct static_frame_queue
{
    static constexpr size_t k_capacity = 16U;
    static constexpr size_t k_max_frame = 1600U;

    struct slot
    {
        std::array<uint8_t, k_max_frame> bytes{};
        size_t len{0};
    };

    std::array<slot, k_capacity> slots{};
    size_t head{0};
    size_t tail{0};
    size_t count{0};
    size_t total_pushed{0};

    [[nodiscard]] bool empty() const noexcept
    {
        return count == 0U;
    }

    [[nodiscard]] bool push(const std::span<const uint8_t> frame) noexcept
    {
        if (count == k_capacity || frame.size() > k_max_frame)
        {
            return false;
        }
        std::memcpy(slots[tail].bytes.data(), frame.data(), frame.size());
        slots[tail].len = frame.size();
        tail = (tail + 1U) % k_capacity;
        ++count;
        ++total_pushed;
        return true;
    }

    [[nodiscard]] std::span<const uint8_t> front() const noexcept
    {
        return std::span<const uint8_t>(slots[head].bytes.data(), slots[head].len);
    }

    void pop() noexcept
    {
        head = (head + 1U) % k_capacity;
        --count;
    }
};

class queue_frame_driver final : public charon::pal::frame_driver
{
public:
    queue_frame_driver(const std::array<uint8_t, 6>& mac, static_frame_queue& tx_q) noexcept
        : m_mac(mac)
        , m_tx_q(tx_q)
    {
    }

    [[nodiscard]] charon::core::error
    send_frame(const std::span<const uint8_t> frame) noexcept override
    {
        return m_tx_q.push(frame) ? charon::core::error::ok : charon::core::error::queue_full;
    }

    [[nodiscard]] charon::core::result<size_t> recv_frame(std::span<uint8_t>) noexcept override
    {
        return charon::core::error::would_block;
    }

    [[nodiscard]] std::array<uint8_t, 6> mac_address() const noexcept override
    {
        return m_mac;
    }
    [[nodiscard]] uint16_t mtu() const noexcept override
    {
        return 1500U;
    }
    [[nodiscard]] bool link_up() const noexcept override
    {
        return true;
    }

private:
    std::array<uint8_t, 6> m_mac;
    static_frame_queue& m_tx_q;
};

struct charon_tcp_peer
{
    bench_clock clock{};
    queue_frame_driver drv;
    charon::core::packet_pool<1600U, 32U, 64U> pool{};
    charon::core::event_bus<8U, 16U> bus{};
    charon::netif::network_interface nif;
    charon::eth::ethernet_layer eth{};
    charon::arp::arp_layer arp;
    charon::ipv4::ipv4_layer ipv4;
    charon::tcp::tcp_layer tcp;

    charon_tcp_peer(const charon::core::interface_id id, const std::array<uint8_t, 6>& mac,
                    const charon::netif::ipv4_address ip, static_frame_queue& tx_q)
        : drv(mac, tx_q)
        , nif(id, {drv, pool, bus})
        , arp({eth, bus, clock})
        , ipv4({eth, arp})
        , tcp({ipv4, clock, nullptr})
    {
        const charon::netif::ipv4_config cfg{
            ip,
            charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U),
            charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 254U),
        };
        if (nif.set_ipv4_config(cfg) != charon::core::error::ok ||
            eth.register_handler(charon::eth::ethertype::arp, arp) != charon::core::error::ok ||
            eth.register_handler(charon::eth::ethertype::ipv4, ipv4) != charon::core::error::ok ||
            ipv4.register_handler(charon::ipv4::protocol::tcp, tcp) != charon::core::error::ok)
        {
            std::abort();
        }
    }

    void deliver_one(static_frame_queue& rx_q) noexcept
    {
        const std::span<const uint8_t> raw = rx_q.front();
        charon::core::result<charon::core::packet_lease> lease = pool.acquire(0U);
        if (!lease)
        {
            std::abort();
        }
        charon::core::result<std::span<uint8_t>> dst = lease.value()->append(raw.size());
        if (!dst)
        {
            std::abort();
        }
        std::memcpy(dst.value().data(), raw.data(), raw.size());
        rx_q.pop();
        const charon::core::error err = eth.on_rx(nif, std::move(lease.value()));
        if (err != charon::core::error::ok)
        {
            std::abort();
        }
    }
};

class charon_tcp_echo_server final : public charon::tcp::tcp_observer
{
public:
    charon_tcp_echo_server(charon::tcp::tcp_layer& tcp,
                           charon::netif::network_interface& nif) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle h) noexcept override
    {
        connected = true;
        handle = h;
    }

    void on_tcp_data(const charon::tcp::connection_handle h,
                     const std::span<const uint8_t> data) noexcept override
    {
        const charon::core::result<size_t> sent = m_tcp.send(m_nif, h, data);
        if (!sent || sent.value() != data.size())
        {
            std::abort();
        }
    }

    void on_tcp_closed(charon::tcp::connection_handle, charon::core::error) noexcept override {}

    bool connected{false};
    charon::tcp::connection_handle handle{};

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
};

class charon_tcp_client_sink final : public charon::tcp::tcp_observer
{
public:
    void on_tcp_connected(const charon::tcp::connection_handle h) noexcept override
    {
        connected = true;
        handle = h;
    }

    void on_tcp_data(charon::tcp::connection_handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        rx_bytes += data.size();
    }

    void on_tcp_closed(charon::tcp::connection_handle, charon::core::error) noexcept override {}

    bool connected{false};
    charon::tcp::connection_handle handle{};
    size_t rx_bytes{0};
};

void bench_tcp_echo_charon(benchmark::State& state)
{
    const size_t payload_len = static_cast<size_t>(state.range(0));
    static_frame_queue c_to_s{};
    static_frame_queue s_to_c{};
    const charon::netif::ipv4_address client_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const charon::netif::ipv4_address server_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);

    charon_tcp_peer client(0U, k_local_mac, client_ip, c_to_s);
    charon_tcp_peer server(1U, k_peer_mac, server_ip, s_to_c);
    charon_tcp_echo_server server_obs(server.tcp, server.nif);
    charon_tcp_client_sink client_obs{};

    const auto pump = [&]()
    {
        while (!c_to_s.empty() || !s_to_c.empty())
        {
            if (!c_to_s.empty())
            {
                server.deliver_one(c_to_s);
            }
            if (!s_to_c.empty())
            {
                client.deliver_one(s_to_c);
            }
        }
    };

    if (!server.tcp.listen({7000U, server_obs}).has_value())
    {
        std::abort();
    }
    const charon::core::result<charon::tcp::connection_handle> conn =
        client.tcp.connect(client.nif, {server_ip, 7000U, 50000U, client_obs});
    if (!conn)
    {
        std::abort();
    }
    pump();
    if (!client_obs.connected || !server_obs.connected)
    {
        std::abort();
    }

    std::vector<uint8_t> payload(payload_len, 0x5AU);
    size_t expected_rx = 0U;
    const size_t frames_before = c_to_s.total_pushed + s_to_c.total_pushed;

    for (auto _ : state)
    {
        const charon::core::result<size_t> sent =
            client.tcp.send(client.nif, client_obs.handle, payload);
        if (!sent || sent.value() != payload_len)
        {
            std::abort();
        }
        expected_rx += payload_len;
        pump();
        benchmark::DoNotOptimize(client_obs.rx_bytes);
    }

    if (client_obs.rx_bytes != expected_rx)
    {
        std::abort();
    }
    const size_t frames_sent = (c_to_s.total_pushed + s_to_c.total_pushed) - frames_before;
    state.counters["frames_per_iter"] =
        static_cast<double>(frames_sent) / static_cast<double>(state.iterations());
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
    state.SetBytesProcessed(static_cast<int64_t>(state.iterations()) *
                            static_cast<int64_t>(payload_len * 2U));
}

struct lwip_tcp_peer_ctx
{
    netif nif{};
    std::array<uint8_t, 6> mac{};
    static_frame_queue* tx_q{nullptr};
};

err_t lwip_queue_linkoutput(netif* const nif, pbuf* const p)
{
    lwip_tcp_peer_ctx* const ctx = static_cast<lwip_tcp_peer_ctx*>(nif->state);
    std::array<uint8_t, static_frame_queue::k_max_frame> flat{};
    if (p->tot_len > flat.size())
    {
        return ERR_MEM;
    }
    if (pbuf_copy_partial(p, flat.data(), p->tot_len, 0U) != p->tot_len)
    {
        return ERR_BUF;
    }
    return ctx->tx_q->push(std::span<const uint8_t>(flat.data(), p->tot_len)) ? ERR_OK : ERR_MEM;
}

err_t lwip_tcp_netif_init(netif* const nif)
{
    lwip_tcp_peer_ctx* const ctx = static_cast<lwip_tcp_peer_ctx*>(nif->state);
    nif->name[0] = 't';
    nif->name[1] = 'p';
    nif->output = etharp_output;
    nif->linkoutput = lwip_queue_linkoutput;
    nif->mtu = 1500U;
    nif->hwaddr_len = 6U;
    std::memcpy(nif->hwaddr, ctx->mac.data(), 6U);
    nif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

struct lwip_tcp_pair
{
    static_frame_queue c_to_s{};
    static_frame_queue s_to_c{};
    lwip_tcp_peer_ctx client{};
    lwip_tcp_peer_ctx server{};
    bool initialized{false};
};

lwip_tcp_pair& shared_lwip_tcp_pair()
{
    ensure_lwip_initialized();
    static lwip_tcp_pair pair{};
    if (!pair.initialized)
    {
        pair.client.mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x01U, 0x01U};
        pair.client.tx_q = &pair.c_to_s;
        pair.server.mac = {0x02U, 0x00U, 0x00U, 0x00U, 0x01U, 0x02U};
        pair.server.tx_q = &pair.s_to_c;

        ip4_addr_t ip_c{};
        ip4_addr_t ip_s{};
        ip4_addr_t mask{};
        ip4_addr_t gw{};
        IP4_ADDR(&ip_c, 10, 0, 1, 1);
        IP4_ADDR(&ip_s, 10, 0, 1, 2);
        IP4_ADDR(&mask, 255, 255, 255, 0);
        IP4_ADDR(&gw, 10, 0, 1, 254);

        if (netif_add(&pair.client.nif, &ip_c, &mask, &gw, &pair.client, lwip_tcp_netif_init,
                      ethernet_input) == nullptr ||
            netif_add(&pair.server.nif, &ip_s, &mask, &gw, &pair.server, lwip_tcp_netif_init,
                      ethernet_input) == nullptr)
        {
            std::abort();
        }
        netif_set_up(&pair.client.nif);
        netif_set_link_up(&pair.client.nif);
        netif_set_up(&pair.server.nif);
        netif_set_link_up(&pair.server.nif);

        eth_addr mac_c{};
        eth_addr mac_s{};
        std::memcpy(mac_c.addr, pair.client.mac.data(), 6U);
        std::memcpy(mac_s.addr, pair.server.mac.data(), 6U);
        if (etharp_add_static_entry(&ip_c, &mac_c) != ERR_OK ||
            etharp_add_static_entry(&ip_s, &mac_s) != ERR_OK)
        {
            std::abort();
        }
        pair.initialized = true;
    }
    return pair;
}

struct lwip_tcp_bench_state
{
    tcp_pcb* server_pcb{nullptr};
    bool client_connected{false};
    bool server_accepted{false};
    size_t client_rx_bytes{0};
};

err_t lwip_tcp_server_recv(void*, tcp_pcb* const tpcb, pbuf* const p, const err_t err)
{
    if (err != ERR_OK || p == nullptr)
    {
        if (p != nullptr)
        {
            pbuf_free(p);
        }
        return ERR_OK;
    }
    std::array<uint8_t, 1500U> buf{};
    const u16_t len = p->tot_len;
    if (len > buf.size())
    {
        std::abort();
    }
    if (pbuf_copy_partial(p, buf.data(), len, 0U) != len)
    {
        std::abort();
    }
    tcp_recved(tpcb, len);
    pbuf_free(p);
    if (tcp_write(tpcb, buf.data(), len, TCP_WRITE_FLAG_COPY) != ERR_OK ||
        tcp_output(tpcb) != ERR_OK)
    {
        std::abort();
    }
    return ERR_OK;
}

err_t lwip_tcp_server_accept(void* const arg, tcp_pcb* const newpcb, const err_t err)
{
    if (err != ERR_OK || newpcb == nullptr)
    {
        return ERR_VAL;
    }
    lwip_tcp_bench_state* const st = static_cast<lwip_tcp_bench_state*>(arg);
    st->server_pcb = newpcb;
    st->server_accepted = true;
    tcp_nagle_disable(newpcb);
    tcp_arg(newpcb, st);
    tcp_recv(newpcb, lwip_tcp_server_recv);
    return ERR_OK;
}

err_t lwip_tcp_client_recv(void* const arg, tcp_pcb* const tpcb, pbuf* const p, const err_t err)
{
    if (err != ERR_OK || p == nullptr)
    {
        if (p != nullptr)
        {
            pbuf_free(p);
        }
        return ERR_OK;
    }
    lwip_tcp_bench_state* const st = static_cast<lwip_tcp_bench_state*>(arg);
    st->client_rx_bytes += p->tot_len;
    tcp_recved(tpcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

err_t lwip_tcp_client_connected(void* const arg, tcp_pcb*, const err_t err)
{
    if (err != ERR_OK)
    {
        std::abort();
    }
    static_cast<lwip_tcp_bench_state*>(arg)->client_connected = true;
    return ERR_OK;
}

void bench_tcp_echo_lwip(benchmark::State& state)
{
    const size_t payload_len = static_cast<size_t>(state.range(0));
    lwip_tcp_pair& pair = shared_lwip_tcp_pair();
    while (!pair.c_to_s.empty())
    {
        pair.c_to_s.pop();
    }
    while (!pair.s_to_c.empty())
    {
        pair.s_to_c.pop();
    }

    lwip_tcp_bench_state st{};
    ip_addr_t ip_c{};
    ip_addr_t ip_s{};
    IP4_ADDR(&ip_c, 10, 0, 1, 1);
    IP4_ADDR(&ip_s, 10, 0, 1, 2);

    tcp_pcb* listen_pcb = tcp_new();
    if (listen_pcb == nullptr || tcp_bind(listen_pcb, &ip_s, 7000U) != ERR_OK)
    {
        std::abort();
    }
    listen_pcb = tcp_listen(listen_pcb);
    if (listen_pcb == nullptr)
    {
        std::abort();
    }
    tcp_arg(listen_pcb, &st);
    tcp_accept(listen_pcb, lwip_tcp_server_accept);

    tcp_pcb* const client_pcb = tcp_new();
    if (client_pcb == nullptr || tcp_bind(client_pcb, &ip_c, 0U) != ERR_OK)
    {
        std::abort();
    }
    tcp_nagle_disable(client_pcb);
    tcp_arg(client_pcb, &st);
    tcp_recv(client_pcb, lwip_tcp_client_recv);
    if (tcp_connect(client_pcb, &ip_s, 7000U, lwip_tcp_client_connected) != ERR_OK)
    {
        std::abort();
    }

    const auto deliver_one = [](netif& nif, static_frame_queue& q)
    {
        const std::span<const uint8_t> raw = q.front();
        pbuf* const p = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(raw.size()), PBUF_POOL);
        if (p == nullptr)
        {
            std::abort();
        }
        std::memcpy(p->payload, raw.data(), raw.size());
        q.pop();
        if (nif.input(p, &nif) != ERR_OK)
        {
            pbuf_free(p);
            std::abort();
        }
    };

    const auto pump = [&]()
    {
        while (!pair.c_to_s.empty() || !pair.s_to_c.empty())
        {
            if (!pair.c_to_s.empty())
            {
                deliver_one(pair.server.nif, pair.c_to_s);
            }
            if (!pair.s_to_c.empty())
            {
                deliver_one(pair.client.nif, pair.s_to_c);
            }
        }
    };

    pump();
    if (!st.client_connected || !st.server_accepted || st.server_pcb == nullptr)
    {
        std::abort();
    }

    std::vector<uint8_t> payload(payload_len, 0x5AU);
    size_t expected_rx = 0U;
    const size_t frames_before = pair.c_to_s.total_pushed + pair.s_to_c.total_pushed;

    for (auto _ : state)
    {
        if (tcp_write(client_pcb, payload.data(), static_cast<u16_t>(payload_len),
                      TCP_WRITE_FLAG_COPY) != ERR_OK ||
            tcp_output(client_pcb) != ERR_OK)
        {
            std::abort();
        }
        expected_rx += payload_len;
        pump();
        benchmark::DoNotOptimize(st.client_rx_bytes);
    }

    if (st.client_rx_bytes != expected_rx)
    {
        std::abort();
    }
    const size_t frames_sent =
        (pair.c_to_s.total_pushed + pair.s_to_c.total_pushed) - frames_before;

    tcp_abort(client_pcb);
    tcp_abort(st.server_pcb);
    if (tcp_close(listen_pcb) != ERR_OK)
    {
        std::abort();
    }
    while (!pair.c_to_s.empty())
    {
        pair.c_to_s.pop();
    }
    while (!pair.s_to_c.empty())
    {
        pair.s_to_c.pop();
    }

    state.counters["frames_per_iter"] =
        static_cast<double>(frames_sent) / static_cast<double>(state.iterations());
    state.SetItemsProcessed(static_cast<int64_t>(state.iterations()));
    state.SetBytesProcessed(static_cast<int64_t>(state.iterations()) *
                            static_cast<int64_t>(payload_len * 2U));
}

BENCHMARK(bench_tcp_echo_charon)->Arg(512)->Arg(1024);
BENCHMARK(bench_tcp_echo_lwip)->Arg(512)->Arg(1024);

} // namespace

BENCHMARK_MAIN();
