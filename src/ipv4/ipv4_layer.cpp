// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/ipv4/ipv4_layer.hpp"

#include <algorithm>
#include <utility>

namespace charon::ipv4
{

// ── file-local ───────────────────────────────────────────────

namespace
{

inline constexpr netif::ipv4_address k_all_hosts_mcast =
    netif::ipv4_address::from_octets(224U, 0U, 0U, 1U);

} // namespace

// ── construction ─────────────────────────────────────────────

ipv4_layer::ipv4_layer(const ipv4_deps deps) noexcept
    : m_eth(deps.eth)
    , m_arp(deps.arp)
{
}

// ── observers ────────────────────────────────────────────────

const ipv4_stats& ipv4_layer::stats() const noexcept
{
    return m_stats;
}

// ── configuration ────────────────────────────────────────────

core::error ipv4_layer::register_handler(const protocol proto, protocol_handler& handler) noexcept
{
    const uint8_t raw = static_cast<uint8_t>(proto);
    if (find_handler(raw) != nullptr)
    {
        return core::error::already_exists;
    }
    for (handler_entry& entry : m_handlers)
    {
        if (entry.handler == nullptr)
        {
            entry.proto = raw;
            entry.handler = &handler;
            if (protocol_handler** const slot = cached_slot(raw); slot != nullptr)
            {
                *slot = &handler;
            }
            return core::error::ok;
        }
    }
    return core::error::table_full;
}

core::error ipv4_layer::unregister_handler(const protocol proto) noexcept
{
    const uint8_t raw = static_cast<uint8_t>(proto);
    for (handler_entry& entry : m_handlers)
    {
        if (entry.handler != nullptr && entry.proto == raw)
        {
            entry.proto = 0U;
            entry.handler = nullptr;
            if (protocol_handler** const slot = cached_slot(raw); slot != nullptr)
            {
                *slot = nullptr;
            }
            return core::error::ok;
        }
    }
    return core::error::not_found;
}

void ipv4_layer::set_multicast_filter(const multicast_filter* const filter) noexcept
{
    m_multicast_filter = filter;
}

// ── data path ────────────────────────────────────────────────

core::error ipv4_layer::transmit(netif::network_interface& nif, const tx_params& params,
                                 core::packet_lease payload) noexcept
{
    if (!payload || params.dst.is_unspecified() || params.ttl == 0U)
    {
        ++m_stats.tx_errors;
        return core::error::invalid_argument;
    }

    const size_t max_datagram = std::min<size_t>(nif.mtu(), eth::k_max_payload_size);
    const size_t total_len = k_min_header_size + payload->length();
    if (total_len > max_datagram)
    {
        ++m_stats.tx_errors;
        return core::error::invalid_length;
    }

    const netif::ipv4_config& cfg = nif.ipv4();
    const bool is_bcast = params.dst.is_limited_broadcast() ||
                          params.dst.is_directed_broadcast(cfg.address, cfg.netmask);
    const bool is_mcast = params.dst.is_multicast();

    // Unconfigured interfaces may only send limited broadcast (e.g., DHCPv4 DISCOVER).
    if (cfg.address.is_unspecified() && !params.dst.is_limited_broadcast())
    {
        ++m_stats.tx_errors;
        return core::error::unreachable;
    }

    // Determine next-hop IP for unicast routing before mutating the packet buffer.
    netif::ipv4_address next_hop = params.dst;
    if (!is_bcast && !is_mcast)
    {
        if (cfg.netmask.is_unspecified() || !cfg.address.same_subnet(params.dst, cfg.netmask))
        {
            if (cfg.gateway.is_unspecified())
            {
                ++m_stats.tx_errors;
                return core::error::unreachable;
            }
            next_hop = cfg.gateway;
        }
    }

    core::result<std::span<uint8_t>> hdr_span = payload->prepend(k_min_header_size);
    if (!hdr_span)
    {
        ++m_stats.tx_errors;
        return hdr_span.err();
    }

    header hdr{};
    hdr.ihl_bytes = k_min_header_size;
    hdr.dscp_ecn = params.dscp_ecn;
    hdr.total_length = static_cast<uint16_t>(total_len);
    hdr.identification = m_next_id++;
    hdr.flags_fragment = params.dont_fragment ? k_flag_df : 0U;
    hdr.ttl = params.ttl;
    hdr.proto = static_cast<uint8_t>(params.proto);
    hdr.src = cfg.address;
    hdr.dst = params.dst;

    const core::error write_err = write_header(hdr, hdr_span.value());
    if (write_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return write_err;
    }

    if (is_bcast)
    {
        const eth::tx_params eth_tx{netif::mac_address::broadcast(), eth::ethertype::ipv4};
        const core::error tx_err = m_eth.transmit(nif, eth_tx, std::move(payload));
        if (tx_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return tx_err;
        }
        ++m_stats.tx_sent;
        return core::error::ok;
    }

    if (is_mcast)
    {
        const eth::tx_params eth_tx{multicast_mac_for(params.dst), eth::ethertype::ipv4};
        const core::error tx_err = m_eth.transmit(nif, eth_tx, std::move(payload));
        if (tx_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return tx_err;
        }
        ++m_stats.tx_sent;
        return core::error::ok;
    }

    const core::result<netif::mac_address> resolved = m_arp.resolve(nif, next_hop);
    if (resolved)
    {
        const eth::tx_params eth_tx{resolved.value(), eth::ethertype::ipv4};
        const core::error tx_err = m_eth.transmit(nif, eth_tx, std::move(payload));
        if (tx_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return tx_err;
        }
        ++m_stats.tx_sent;
        return core::error::ok;
    }

    if (resolved.err() == core::error::would_block)
    {
        const core::error q_err =
            m_arp.enqueue_pending(nif, {next_hop, eth::ethertype::ipv4, std::move(payload)});
        if (q_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return q_err;
        }
        ++m_stats.tx_queued_arp;
        return core::error::ok;
    }

    ++m_stats.tx_errors;
    return resolved.err();
}

// ── ethertype_handler interface ──────────────────────────────

core::error ipv4_layer::on_eth_payload(netif::network_interface& nif,
                                       const eth::frame_header& /*eth_hdr*/,
                                       core::packet_lease payload) noexcept
{
    if (!payload)
    {
        ++m_stats.rx_malformed;
        return core::error::invalid_argument;
    }

    const core::result<header> parsed = parse_header(payload->data());
    if (!parsed)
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
    const netif::ipv4_config& cfg = nif.ipv4();

    // RFC 1122 Section 3.2.1.3: discard datagrams with broadcast or multicast source addresses.
    if (hdr.src.is_limited_broadcast() || hdr.src.is_multicast() ||
        hdr.src.is_directed_broadcast(cfg.address, cfg.netmask))
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    if (!accept_destination(nif, hdr.dst))
    {
        ++m_stats.rx_filtered;
        return core::error::ok;
    }

    if (hdr.is_fragment())
    {
        ++m_stats.rx_fragments_dropped;
        return core::error::unsupported_protocol;
    }

    // Trim any trailing Ethernet minimum-frame padding beyond IPv4 total_length.
    const core::error trim_err = payload->trim(hdr.total_length);
    if (trim_err != core::error::ok)
    {
        ++m_stats.rx_malformed;
        return trim_err;
    }

    const core::error pull_err = payload->pull(hdr.ihl_bytes);
    if (pull_err != core::error::ok)
    {
        ++m_stats.rx_malformed;
        return pull_err;
    }

    protocol_handler* handler = find_handler(hdr.proto);
    if (handler == nullptr)
    {
        ++m_stats.rx_unhandled;
        return core::error::unsupported_protocol;
    }

    ++m_stats.rx_dispatched;
    return handler->on_ipv4_payload(nif, hdr, std::move(payload));
}

// ── helpers ──────────────────────────────────────────────────

bool ipv4_layer::accept_destination(const netif::network_interface& nif,
                                    const netif::ipv4_address dst) const noexcept
{
    const netif::ipv4_config& cfg = nif.ipv4();
    if (!cfg.address.is_unspecified() && dst == cfg.address)
    {
        return true;
    }
    if (dst.is_limited_broadcast() || dst == k_all_hosts_mcast)
    {
        return true;
    }
    if (dst.is_multicast() && m_multicast_filter != nullptr &&
        m_multicast_filter->is_member(nif.id(), dst))
    {
        return true;
    }
    if (cfg.address.is_unspecified())
    {
        return false;
    }
    return dst.is_directed_broadcast(cfg.address, cfg.netmask);
}

protocol_handler** ipv4_layer::cached_slot(const uint8_t proto) noexcept
{
    if (proto == static_cast<uint8_t>(protocol::udp))
    {
        return &m_udp_handler;
    }
    if (proto == static_cast<uint8_t>(protocol::tcp))
    {
        return &m_tcp_handler;
    }
    if (proto == static_cast<uint8_t>(protocol::icmp))
    {
        return &m_icmp_handler;
    }
    return nullptr;
}

protocol_handler* const* ipv4_layer::cached_slot(const uint8_t proto) const noexcept
{
    if (proto == static_cast<uint8_t>(protocol::udp))
    {
        return &m_udp_handler;
    }
    if (proto == static_cast<uint8_t>(protocol::tcp))
    {
        return &m_tcp_handler;
    }
    if (proto == static_cast<uint8_t>(protocol::icmp))
    {
        return &m_icmp_handler;
    }
    return nullptr;
}

protocol_handler* ipv4_layer::find_handler(const uint8_t proto) const noexcept
{
    if (protocol_handler* const* const slot = cached_slot(proto); slot != nullptr)
    {
        return *slot;
    }
    for (const handler_entry& entry : m_handlers)
    {
        if (entry.handler != nullptr && entry.proto == proto)
        {
            return entry.handler;
        }
    }
    return nullptr;
}

} // namespace charon::ipv4
