// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/ipv4/ipv4_layer.hpp"

#include "charon/ipv4/reassembly.hpp"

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

void ipv4_layer::set_reassembler(fragment_reassembler* const reassembler) noexcept
{
    m_reassembler = reassembler;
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
    if (total_len > max_datagram && params.dont_fragment)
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

    // Determine L2 delivery kind and next-hop IP before mutating the packet buffer.
    l2_route route{delivery_kind::unicast, params.dst};
    if (is_bcast)
    {
        route.kind = delivery_kind::broadcast;
    }
    else if (is_mcast)
    {
        route.kind = delivery_kind::multicast;
    }
    else if (cfg.netmask.is_unspecified() || !cfg.address.same_subnet(params.dst, cfg.netmask))
    {
        if (cfg.gateway.is_unspecified())
        {
            ++m_stats.tx_errors;
            return core::error::unreachable;
        }
        route.next_hop = cfg.gateway;
    }

    if (total_len > max_datagram)
    {
        return transmit_fragmented(nif, params, route, max_datagram, payload->data());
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

    return send_encapsulated(nif, params.dst, route, std::move(payload));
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

    // Trim any trailing Ethernet minimum-frame padding beyond IPv4 total_length and strip header.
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

    if (hdr.is_fragment())
    {
        if (m_reassembler == nullptr)
        {
            ++m_stats.rx_fragments_dropped;
            return core::error::unsupported_protocol;
        }

        core::result<reassembled_datagram> reassembled =
            m_reassembler->feed(nif, hdr, payload->data());
        if (!reassembled.has_value())
        {
            if (reassembled.err() == core::error::would_block)
            {
                return core::error::ok;
            }
            ++m_stats.rx_fragments_dropped;
            return reassembled.err();
        }

        ++m_stats.rx_reassembled;
        return dispatch_payload(nif, reassembled.value().hdr,
                                std::move(reassembled.value().payload));
    }

    return dispatch_payload(nif, hdr, std::move(payload));
}

// ── helpers ──────────────────────────────────────────────────

core::error ipv4_layer::dispatch_payload(netif::network_interface& nif, const header& hdr,
                                         core::packet_lease payload) noexcept
{
    protocol_handler* const handler = find_handler(hdr.proto);
    if (handler == nullptr)
    {
        ++m_stats.rx_unhandled;
        return core::error::unsupported_protocol;
    }

    ++m_stats.rx_dispatched;
    return handler->on_ipv4_payload(nif, hdr, std::move(payload));
}

core::error ipv4_layer::send_encapsulated(netif::network_interface& nif,
                                          const netif::ipv4_address dst, const l2_route& route,
                                          core::packet_lease packet) noexcept
{
    if (route.kind == delivery_kind::broadcast)
    {
        const eth::tx_params eth_tx{netif::mac_address::broadcast(), eth::ethertype::ipv4};
        const core::error tx_err = m_eth.transmit(nif, eth_tx, std::move(packet));
        if (tx_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return tx_err;
        }
        ++m_stats.tx_sent;
        return core::error::ok;
    }

    if (route.kind == delivery_kind::multicast)
    {
        const eth::tx_params eth_tx{multicast_mac_for(dst), eth::ethertype::ipv4};
        const core::error tx_err = m_eth.transmit(nif, eth_tx, std::move(packet));
        if (tx_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return tx_err;
        }
        ++m_stats.tx_sent;
        return core::error::ok;
    }

    const core::result<netif::mac_address> resolved = m_arp.resolve(nif, route.next_hop);
    if (resolved)
    {
        const eth::tx_params eth_tx{resolved.value(), eth::ethertype::ipv4};
        const core::error tx_err = m_eth.transmit(nif, eth_tx, std::move(packet));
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
            m_arp.enqueue_pending(nif, {route.next_hop, eth::ethertype::ipv4, std::move(packet)});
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

core::error ipv4_layer::transmit_fragmented(netif::network_interface& nif, const tx_params& params,
                                            const l2_route& route, const size_t max_datagram,
                                            const std::span<const uint8_t> data) noexcept
{
    if (max_datagram < k_min_header_size + 8U)
    {
        ++m_stats.tx_errors;
        return core::error::invalid_length;
    }

    // Resolve the L2 destination MAC once before emitting any fragments so an unresolved unicast
    // peer triggers ARP without partially queuing/transmitting an incomplete fragment set.
    netif::mac_address dst_mac{};
    if (route.kind == delivery_kind::broadcast)
    {
        dst_mac = netif::mac_address::broadcast();
    }
    else if (route.kind == delivery_kind::multicast)
    {
        dst_mac = multicast_mac_for(params.dst);
    }
    else
    {
        const core::result<netif::mac_address> resolved = m_arp.resolve(nif, route.next_hop);
        if (!resolved.has_value())
        {
            if (resolved.err() != core::error::would_block)
            {
                ++m_stats.tx_errors;
            }
            return resolved.err();
        }
        dst_mac = resolved.value();
    }

    const size_t max_frag_payload = ((max_datagram - k_min_header_size) / 8U) * 8U;
    const uint16_t frag_id = m_next_id++;
    const netif::ipv4_address src_ip = nif.ipv4().address;
    const eth::tx_params eth_tx{dst_mac, eth::ethertype::ipv4};

    size_t offset = 0U;
    while (offset < data.size())
    {
        const size_t chunk = std::min(max_frag_payload, data.size() - offset);
        const bool more_frags = (offset + chunk) < data.size();

        core::result<core::packet_lease> frag_lease = core::acquire_packet(nif.allocator());
        if (!frag_lease.has_value())
        {
            ++m_stats.tx_errors;
            return frag_lease.err();
        }

        core::result<std::span<uint8_t>> frag_body = frag_lease.value()->append(chunk);
        if (!frag_body.has_value())
        {
            ++m_stats.tx_errors;
            return frag_body.err();
        }
        std::copy(data.begin() + static_cast<std::ptrdiff_t>(offset),
                  data.begin() + static_cast<std::ptrdiff_t>(offset + chunk),
                  frag_body.value().begin());

        core::result<std::span<uint8_t>> hdr_span = frag_lease.value()->prepend(k_min_header_size);
        if (!hdr_span.has_value())
        {
            ++m_stats.tx_errors;
            return hdr_span.err();
        }

        header hdr{};
        hdr.ihl_bytes = k_min_header_size;
        hdr.dscp_ecn = params.dscp_ecn;
        hdr.total_length = static_cast<uint16_t>(k_min_header_size + chunk);
        hdr.identification = frag_id;
        hdr.flags_fragment = static_cast<uint16_t>((more_frags ? k_flag_mf : 0U) |
                                                   static_cast<uint16_t>(offset / 8U));
        hdr.ttl = params.ttl;
        hdr.proto = static_cast<uint8_t>(params.proto);
        hdr.src = src_ip;
        hdr.dst = params.dst;

        const core::error write_err = write_header(hdr, hdr_span.value());
        if (write_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return write_err;
        }

        const core::error tx_err = m_eth.transmit(nif, eth_tx, std::move(frag_lease.value()));
        if (tx_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return tx_err;
        }
        ++m_stats.tx_sent;
        ++m_stats.tx_fragments;
        offset += chunk;
    }

    return core::error::ok;
}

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
