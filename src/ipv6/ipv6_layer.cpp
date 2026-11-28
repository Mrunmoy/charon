// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/ipv6/ipv6_layer.hpp"

#include <utility>

namespace charon::ipv6
{

// ── construction ─────────────────────────────────────────────

ipv6_layer::ipv6_layer(const ipv6_deps deps) noexcept
    : m_eth(deps.eth)
    , m_resolver(deps.resolver)
{
}

// ── observers ────────────────────────────────────────────────

const ipv6_stats& ipv6_layer::stats() const noexcept
{
    return m_stats;
}

// ── configuration ────────────────────────────────────────────

void ipv6_layer::set_neighbor_resolver(neighbor_resolver* const resolver) noexcept
{
    m_resolver = resolver;
}

core::error ipv6_layer::register_handler(const next_header proto,
                                         protocol_handler& handler) noexcept
{
    const uint8_t code = static_cast<uint8_t>(proto);
    handler_entry* free_slot = nullptr;

    for (handler_entry& entry : m_handlers)
    {
        if (entry.handler != nullptr && entry.next_hdr == code)
        {
            return core::error::already_exists;
        }
        if (entry.handler == nullptr && free_slot == nullptr)
        {
            free_slot = &entry;
        }
    }

    if (free_slot == nullptr)
    {
        return core::error::table_full;
    }

    free_slot->next_hdr = code;
    free_slot->handler = &handler;
    return core::error::ok;
}

core::error ipv6_layer::unregister_handler(const next_header proto) noexcept
{
    const uint8_t code = static_cast<uint8_t>(proto);
    for (handler_entry& entry : m_handlers)
    {
        if (entry.handler != nullptr && entry.next_hdr == code)
        {
            entry.handler = nullptr;
            entry.next_hdr = 0U;
            return core::error::ok;
        }
    }
    return core::error::not_found;
}

// ── data path ────────────────────────────────────────────────

core::result<netif::ipv6_address> ipv6_layer::select_source(const netif::network_interface& nif,
                                                            const tx_params& params) const noexcept
{
    if (!params.src.is_unspecified())
    {
        if (params.src.is_multicast() || params.src.is_loopback())
        {
            return core::error::invalid_argument;
        }
        return params.src;
    }

    if (params.allow_unspecified_src)
    {
        return netif::ipv6_address::unspecified();
    }

    const netif::ipv6_config& cfg = nif.ipv6();
    if (params.dst.is_link_local() || params.dst.is_multicast())
    {
        if (cfg.link_local_valid && !cfg.link_local.is_unspecified())
        {
            return cfg.link_local;
        }
        if (cfg.global_valid && !cfg.global.is_unspecified())
        {
            return cfg.global;
        }
        return core::error::invalid_state;
    }

    if (cfg.global_valid && !cfg.global.is_unspecified())
    {
        return cfg.global;
    }
    if (cfg.link_local_valid && !cfg.link_local.is_unspecified())
    {
        return cfg.link_local;
    }
    return core::error::invalid_state;
}

core::error ipv6_layer::transmit(netif::network_interface& nif, const tx_params& params,
                                 core::packet_lease payload) noexcept
{
    // RFC 4291 Section 2.5.3: Loopback address MUST NOT be transmitted on a wire interface.
    if (!payload || params.dst.is_unspecified() || params.dst.is_loopback() ||
        params.hop_limit == 0U)
    {
        ++m_stats.tx_errors;
        return core::error::invalid_argument;
    }

    const size_t payload_len = payload->length();
    if (payload_len > 65535U)
    {
        ++m_stats.tx_errors;
        return core::error::invalid_length;
    }

    const core::result<netif::ipv6_address> src = select_source(nif, params);
    if (!src)
    {
        ++m_stats.tx_errors;
        return src.err();
    }

    core::result<std::span<uint8_t>> hdr_buf = payload->prepend(k_header_size);
    if (!hdr_buf)
    {
        ++m_stats.tx_errors;
        return hdr_buf.err();
    }

    header hdr{};
    hdr.traffic_class = params.traffic_class;
    hdr.flow_label = params.flow_label;
    hdr.payload_length = static_cast<uint16_t>(payload_len);
    hdr.next_hdr = static_cast<uint8_t>(params.next_hdr);
    hdr.hop_limit = params.hop_limit;
    hdr.src = src.value();
    hdr.dst = params.dst;

    const core::error enc_err = write_header(hdr, hdr_buf.value());
    if (enc_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return enc_err;
    }

    // RFC 2464 Section 7: IPv6 multicast maps directly to 33:33:XX:XX:XX:XX.
    if (params.dst.is_multicast())
    {
        const core::error tx_err = m_eth.transmit(
            nif, {params.dst.multicast_mac(), eth::ethertype::ipv6}, std::move(payload));
        if (tx_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return tx_err;
        }
        ++m_stats.tx_sent;
        return core::error::ok;
    }

    const core::result<netif::ipv6_address> next_hop = select_next_hop(nif, params.dst);
    if (!next_hop)
    {
        ++m_stats.tx_errors;
        return next_hop.err();
    }

    if (m_resolver == nullptr)
    {
        ++m_stats.tx_errors;
        return core::error::unreachable;
    }

    const core::result<netif::mac_address> mac = m_resolver->lookup(nif.id(), next_hop.value());
    if (mac)
    {
        const core::error tx_err =
            m_eth.transmit(nif, {mac.value(), eth::ethertype::ipv6}, std::move(payload));
        if (tx_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return tx_err;
        }
        ++m_stats.tx_sent;
        return core::error::ok;
    }

    const core::error q_err =
        m_resolver->resolve_or_queue(nif, next_hop.value(), std::move(payload));
    if (q_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return q_err;
    }
    ++m_stats.tx_queued_ndp;
    return core::error::ok;
}

// ── ethertype_handler interface ──────────────────────────────

core::error ipv6_layer::on_eth_payload(netif::network_interface& nif,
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
        ++m_stats.rx_malformed;
        return parsed.err();
    }

    const header& hdr = parsed.value();

    // RFC 4291 Sections 2.5.3 & 2.7: Multicast source and loopback src/dst MUST NOT arrive on wire.
    if (hdr.src.is_multicast() || hdr.src.is_loopback() || hdr.dst.is_loopback())
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    // Trim trailing Ethernet minimum-frame padding to exact IPv6 packet size.
    const size_t packet_len = k_header_size + static_cast<size_t>(hdr.payload_length);
    const core::error trim_err = payload->trim(packet_len);
    if (trim_err != core::error::ok)
    {
        ++m_stats.rx_malformed;
        return trim_err;
    }

    if (!accept_destination(nif, hdr.dst))
    {
        ++m_stats.rx_filtered;
        return core::error::ok;
    }

    // Strip the 40-byte base IPv6 header so payload begins at extension headers / upper layer.
    const core::error strip_err = payload->pull(k_header_size);
    if (strip_err != core::error::ok)
    {
        ++m_stats.rx_malformed;
        return strip_err;
    }

    const core::result<parsed_chain> chain = walk_extension_headers(hdr.next_hdr, payload->data());
    if (!chain)
    {
        ++m_stats.rx_malformed;
        return chain.err();
    }

    if (chain.value().fragmented)
    {
        ++m_stats.rx_fragments_dropped;
        return core::error::ok;
    }

    if (chain.value().payload_offset > 0U)
    {
        const core::error ext_strip = payload->pull(chain.value().payload_offset);
        if (ext_strip != core::error::ok)
        {
            ++m_stats.rx_malformed;
            return ext_strip;
        }
    }

    // RFC 8200 Section 4.7: No Next Header indicates nothing follows; silently accept.
    if (chain.value().upper_next_header == static_cast<uint8_t>(next_header::no_next_header))
    {
        return core::error::ok;
    }

    for (handler_entry& entry : m_handlers)
    {
        if (entry.handler != nullptr && entry.next_hdr == chain.value().upper_next_header)
        {
            ++m_stats.rx_dispatched;
            return entry.handler->on_ipv6_payload(nif, hdr, std::move(payload));
        }
    }

    ++m_stats.rx_unhandled;
    return core::error::ok;
}

// ── helpers ──────────────────────────────────────────────────

bool ipv6_layer::accept_destination(const netif::network_interface& nif,
                                    const netif::ipv6_address& dst) const noexcept
{
    if (dst == netif::ipv6_address::all_nodes_link_local())
    {
        return true;
    }

    const netif::ipv6_config& cfg = nif.ipv6();
    if (!cfg.link_local.is_unspecified())
    {
        if (cfg.link_local_valid && dst == cfg.link_local)
        {
            return true;
        }
        // Accept solicited-node multicast even while tentative so DAD works (RFC 4862).
        if (dst == cfg.link_local.solicited_node_multicast())
        {
            return true;
        }
    }

    if (!cfg.global.is_unspecified())
    {
        if (cfg.global_valid && dst == cfg.global)
        {
            return true;
        }
        if (dst == cfg.global.solicited_node_multicast())
        {
            return true;
        }
    }

    return false;
}

core::result<netif::ipv6_address>
ipv6_layer::select_next_hop(const netif::network_interface& nif,
                            const netif::ipv6_address& dst) const noexcept
{
    if (dst.is_link_local())
    {
        return dst;
    }

    const netif::ipv6_config& cfg = nif.ipv6();
    if (cfg.global_valid && !cfg.global.is_unspecified() &&
        dst.same_prefix(cfg.global, cfg.prefix_len))
    {
        return dst;
    }

    if (!cfg.gateway.is_unspecified())
    {
        return cfg.gateway;
    }

    return core::error::unreachable;
}

} // namespace charon::ipv6
