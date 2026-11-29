// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/udp/udp6_layer.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/eth/frame.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace charon::udp
{

namespace
{

constexpr size_t k_udp6_tx_headroom = eth::k_vlan_header_size + ipv6::k_header_size + k_header_size;

} // namespace

// ── construction ─────────────────────────────────────────────

udp6_layer::udp6_layer(const udp6_deps deps) noexcept
    : m_ipv6(deps.ipv6)
    , m_entropy(deps.entropy)
{
}

// ── observers ────────────────────────────────────────────────

const udp_stats& udp6_layer::stats() const noexcept
{
    return m_stats;
}

size_t udp6_layer::bound_count() const noexcept
{
    size_t count = 0U;
    for (const endpoint& ep : m_endpoints)
    {
        if (ep.bound)
        {
            ++count;
        }
    }
    return count;
}

// ── endpoint management ──────────────────────────────────────

core::result<uint16_t> udp6_layer::bind(const bind6_params& params) noexcept
{
    uint16_t port = params.local_port;
    if (port == 0U)
    {
        const core::result<uint16_t> eph = allocate_ephemeral_port();
        if (!eph.has_value())
        {
            return eph.err();
        }
        port = eph.value();
    }
    else if (port_in_use(port, params.local_ip))
    {
        return core::error::already_exists;
    }

    for (endpoint& ep : m_endpoints)
    {
        if (!ep.bound)
        {
            ep.bound = true;
            ep.port = port;
            ep.local_ip = params.local_ip;
            ep.observer = &params.observer;
            return port;
        }
    }

    return core::error::no_socket;
}

core::error udp6_layer::unbind(const uint16_t local_port,
                               const netif::ipv6_address local_ip) noexcept
{
    for (endpoint& ep : m_endpoints)
    {
        if (ep.bound && ep.port == local_port && ep.local_ip == local_ip)
        {
            ep = {};
            return core::error::ok;
        }
    }
    return core::error::not_found;
}

// ── data path ────────────────────────────────────────────────

core::error udp6_layer::send(netif::network_interface& nif, const send6_params& params,
                             const std::span<const uint8_t> payload) noexcept
{
    if (params.src_port == 0U || params.dst_port == 0U || params.dst_ip.is_unspecified())
    {
        ++m_stats.tx_errors;
        return core::error::invalid_argument;
    }

    core::result<core::packet_lease> lease =
        core::acquire_packet(nif.allocator(), k_udp6_tx_headroom);
    if (!lease.has_value())
    {
        ++m_stats.tx_errors;
        return lease.err();
    }

    if (!payload.empty())
    {
        const core::error app_err = lease.value()->append_bytes(payload);
        if (app_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return app_err;
        }
    }

    return send_buffer(nif, params, std::move(lease.value()));
}

core::error udp6_layer::send_buffer(netif::network_interface& nif, const send6_params& params,
                                    core::packet_lease payload) noexcept
{
    if (!payload || params.src_port == 0U || params.dst_port == 0U ||
        params.dst_ip.is_unspecified())
    {
        ++m_stats.tx_errors;
        return core::error::invalid_argument;
    }

    const ipv6::tx_params ip6_tx{
        params.dst_ip,
        netif::ipv6_address::unspecified(),
        ipv6::next_header::udp,
        params.hop_limit,
        0U,
        0U,
        false,
    };
    const core::result<netif::ipv6_address> src_ip = m_ipv6.select_source(nif, ip6_tx);
    if (!src_ip.has_value())
    {
        ++m_stats.tx_errors;
        return src_ip.err();
    }

    core::result<std::span<uint8_t>> hdr_span = payload->prepend(k_header_size);
    if (!hdr_span.has_value())
    {
        ++m_stats.tx_errors;
        return hdr_span.err();
    }

    const core::error wr_err = write_ipv6_segment_header(
        {params.src_port, params.dst_port}, {src_ip.value(), params.dst_ip}, payload->data());
    if (wr_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return wr_err;
    }

    ipv6::tx_params send_tx = ip6_tx;
    send_tx.src = src_ip.value();
    const core::error tx_err = m_ipv6.transmit(nif, send_tx, std::move(payload));
    if (tx_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return tx_err;
    }
    ++m_stats.tx_sent;
    return core::error::ok;
}

// ── ipv6::protocol_handler interface ─────────────────────────

core::error udp6_layer::on_ipv6_payload(netif::network_interface& nif, const ipv6::header& ip6_hdr,
                                        core::packet_lease payload) noexcept
{
    if (!payload)
    {
        ++m_stats.rx_malformed;
        return core::error::invalid_argument;
    }

    const core::result<header> parsed =
        parse_ipv6_header({ip6_hdr.src, ip6_hdr.dst}, payload->data());
    if (!parsed.has_value())
    {
        if (parsed.err() == core::error::bad_checksum)
        {
            ++m_stats.rx_bad_checksum;
        }
        else
        {
            ++m_stats.rx_malformed;
        }
        return parsed.err();
    }

    const header& hdr = parsed.value();
    if (hdr.dst_port == 0U)
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    const core::error trim_err = payload->trim(hdr.length);
    if (trim_err != core::error::ok)
    {
        ++m_stats.rx_malformed;
        return trim_err;
    }
    const core::error pull_err = payload->pull(k_header_size);
    if (pull_err != core::error::ok)
    {
        ++m_stats.rx_malformed;
        return pull_err;
    }

    // Prefer exact IPv6 match over wildcard :: binding.
    datagram6_observer* matched = nullptr;
    for (const endpoint& ep : m_endpoints)
    {
        if (!ep.bound || ep.port != hdr.dst_port)
        {
            continue;
        }
        if (ep.local_ip == ip6_hdr.dst)
        {
            matched = ep.observer;
            break;
        }
        if (ep.local_ip.is_unspecified() && matched == nullptr)
        {
            matched = ep.observer;
        }
    }

    if (matched == nullptr)
    {
        ++m_stats.rx_no_port;
        return core::error::not_found;
    }

    ++m_stats.rx_delivered;
    const datagram6_info info{nif, ip6_hdr.src, ip6_hdr.dst, hdr.src_port, hdr.dst_port};
    matched->on_udp6_datagram(info, payload->data());
    return core::error::ok;
}

// ── internal helpers ─────────────────────────────────────────

bool udp6_layer::port_in_use(const uint16_t port, const netif::ipv6_address& ip) const noexcept
{
    for (const endpoint& ep : m_endpoints)
    {
        if (!ep.bound || ep.port != port)
        {
            continue;
        }
        if (ep.local_ip.is_unspecified() || ip.is_unspecified() || ep.local_ip == ip)
        {
            return true;
        }
    }
    return false;
}

core::result<uint16_t> udp6_layer::allocate_ephemeral_port() noexcept
{
    constexpr uint32_t k_span =
        static_cast<uint32_t>(k_ephemeral_port_max - k_ephemeral_port_min) + 1U;
    uint16_t start = m_next_ephemeral;
    if (m_entropy != nullptr)
    {
        std::array<uint8_t, 2U> rnd{};
        if (m_entropy->fill_bytes(rnd) == core::error::ok)
        {
            start = static_cast<uint16_t>(k_ephemeral_port_min +
                                          (static_cast<uint32_t>(core::load_be16(rnd)) % k_span));
        }
        else
        {
            ++m_stats.entropy_failures;
        }
    }

    for (uint32_t i = 0U; i < k_span; ++i)
    {
        const uint16_t candidate = static_cast<uint16_t>(
            k_ephemeral_port_min +
            ((static_cast<uint32_t>(start - k_ephemeral_port_min) + i) % k_span));
        if (!port_in_use(candidate, netif::ipv6_address::unspecified()))
        {
            m_next_ephemeral = (candidate == k_ephemeral_port_max)
                                   ? k_ephemeral_port_min
                                   : static_cast<uint16_t>(candidate + 1U);
            return candidate;
        }
    }

    return core::error::addr_in_use;
}

} // namespace charon::udp
