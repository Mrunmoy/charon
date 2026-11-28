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

} // namespace

BENCHMARK_MAIN();
