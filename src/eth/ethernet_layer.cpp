// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/eth/ethernet_layer.hpp"

#include <algorithm>
#include <cstring>
#include <utility>

namespace charon::eth
{

// ── observers ────────────────────────────────────────────────

const ethernet_stats& ethernet_layer::stats() const noexcept
{
    return m_stats;
}

bool ethernet_layer::promiscuous() const noexcept
{
    return m_promiscuous;
}

bool ethernet_layer::vlan_enabled() const noexcept
{
    return m_vlan_enabled;
}

vlan_tag ethernet_layer::vlan() const noexcept
{
    return m_vlan;
}

// ── configuration ────────────────────────────────────────────

void ethernet_layer::set_promiscuous(const bool enabled) noexcept
{
    m_promiscuous = enabled;
}

core::error ethernet_layer::set_vlan(const bool enabled, const vlan_tag tag) noexcept
{
    if (!enabled)
    {
        m_vlan_enabled = false;
        m_vlan = {};
        return core::error::ok;
    }
    if (tag.vid == 0U || tag.vid > 4094U || tag.pcp > 7U)
    {
        return core::error::invalid_argument;
    }
    m_vlan_enabled = true;
    m_vlan = tag;
    return core::error::ok;
}

core::error ethernet_layer::register_handler(const ethertype type,
                                             ethertype_handler& handler) noexcept
{
    const uint16_t raw_type = static_cast<uint16_t>(type);
    if (find_handler(raw_type) != nullptr)
    {
        return core::error::already_exists;
    }
    for (handler_entry& entry : m_handlers)
    {
        if (entry.handler == nullptr)
        {
            entry.type = raw_type;
            entry.handler = &handler;
            if (ethertype_handler** const slot = cached_slot(raw_type); slot != nullptr)
            {
                *slot = &handler;
            }
            return core::error::ok;
        }
    }
    return core::error::table_full;
}

core::error ethernet_layer::unregister_handler(const ethertype type) noexcept
{
    const uint16_t raw_type = static_cast<uint16_t>(type);
    for (handler_entry& entry : m_handlers)
    {
        if (entry.handler != nullptr && entry.type == raw_type)
        {
            entry.type = 0U;
            entry.handler = nullptr;
            if (ethertype_handler** const slot = cached_slot(raw_type); slot != nullptr)
            {
                *slot = nullptr;
            }
            return core::error::ok;
        }
    }
    return core::error::not_found;
}

// ── data path ────────────────────────────────────────────────

core::error ethernet_layer::on_rx(netif::network_interface& nif, core::packet_lease frame) noexcept
{
    if (!frame)
    {
        ++m_stats.rx_malformed;
        return core::error::invalid_argument;
    }

    core::result<frame_header> hdr = parse_header(frame->data());
    if (!hdr)
    {
        ++m_stats.rx_malformed;
        return hdr.err();
    }

    // RFC 894 caps Ethernet II payload at 1500 octets regardless of driver MTU (+4B for 802.1Q).
    const size_t max_payload = std::min<size_t>(nif.mtu(), k_max_payload_size);
    const size_t hdr_len = hdr.value().has_vlan ? k_vlan_header_size : k_header_size;
    if (frame->length() > hdr_len + max_payload)
    {
        ++m_stats.rx_malformed;
        return core::error::invalid_length;
    }

    // IEEE 802.3 requires a unicast source MAC; drop frames with group bit set in src.
    if (hdr.value().src.is_multicast())
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    // Drop reflected frames sourced from our own MAC unless promiscuous.
    if (!m_promiscuous && hdr.value().src == nif.mac())
    {
        ++m_stats.rx_filtered;
        return core::error::ok;
    }

    if (!accept_destination(nif, hdr.value().dst))
    {
        ++m_stats.rx_filtered;
        return core::error::ok;
    }

    // IEEE 802.1Q VLAN ingress filter when a default VLAN is configured.
    if (m_vlan_enabled && (!hdr.value().has_vlan || hdr.value().vlan.vid != m_vlan.vid))
    {
        ++m_stats.rx_filtered;
        return core::error::ok;
    }

    ethertype_handler* handler = find_handler(hdr.value().type);
    if (handler == nullptr)
    {
        ++m_stats.rx_unhandled;
        return core::error::unsupported_protocol;
    }

    // parse_header() already validated length >= hdr_len, but check explicitly per standard.
    const core::error pull_err = frame->pull(hdr_len);
    if (pull_err != core::error::ok)
    {
        ++m_stats.rx_malformed;
        return pull_err;
    }

    ++m_stats.rx_dispatched;
    return handler->on_eth_payload(nif, hdr.value(), std::move(frame));
}

core::error ethernet_layer::transmit(netif::network_interface& nif, const tx_params& params,
                                     core::packet_lease payload) noexcept
{
    if (!payload)
    {
        ++m_stats.tx_errors;
        return core::error::invalid_argument;
    }

    const size_t max_payload = std::min<size_t>(nif.mtu(), k_max_payload_size);
    if (payload->length() > max_payload)
    {
        ++m_stats.tx_errors;
        return core::error::invalid_length;
    }

    const bool use_vlan = params.has_vlan || m_vlan_enabled;
    const vlan_tag tag = params.has_vlan ? params.vlan : m_vlan;
    const size_t hdr_len = use_vlan ? k_vlan_header_size : k_header_size;
    core::result<std::span<uint8_t>> hdr_span = payload->prepend(hdr_len);
    if (!hdr_span)
    {
        ++m_stats.tx_errors;
        return hdr_span.err();
    }

    const frame_header hdr{params.dst, nif.mac(), static_cast<uint16_t>(params.type), use_vlan,
                           tag};
    const core::error write_err = write_header(hdr, hdr_span.value());
    if (write_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return write_err;
    }

    // Pad short frames to the 60-byte Ethernet II minimum (excluding 4-byte FCS).
    if (payload->length() < k_min_frame_size)
    {
        const size_t pad_len = k_min_frame_size - payload->length();
        core::result<std::span<uint8_t>> pad = payload->append(pad_len);
        if (!pad)
        {
            ++m_stats.tx_errors;
            return pad.err();
        }
        std::memset(pad.value().data(), 0, pad.value().size());
    }

    const core::error tx_err = nif.transmit(std::move(payload));
    if (tx_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return tx_err;
    }

    ++m_stats.tx_sent;
    return core::error::ok;
}

// ── helpers ──────────────────────────────────────────────────

bool ethernet_layer::accept_destination(const netif::network_interface& nif,
                                        const netif::mac_address& dst) const noexcept
{
    if (m_promiscuous)
    {
        return true;
    }
    // is_multicast() covers both multicast and broadcast (I/G bit set).
    return dst == nif.mac() || dst.is_multicast();
}

ethertype_handler** ethernet_layer::cached_slot(const uint16_t type) noexcept
{
    return const_cast<ethertype_handler**>(std::as_const(*this).cached_slot(type));
}

ethertype_handler* const* ethernet_layer::cached_slot(const uint16_t type) const noexcept
{
    if (type == static_cast<uint16_t>(ethertype::ipv4))
    {
        return &m_ipv4_handler;
    }
    if (type == static_cast<uint16_t>(ethertype::arp))
    {
        return &m_arp_handler;
    }
    return nullptr;
}

ethertype_handler* ethernet_layer::find_handler(const uint16_t type) const noexcept
{
    if (ethertype_handler* const* const slot = cached_slot(type); slot != nullptr)
    {
        return *slot;
    }
    for (const handler_entry& entry : m_handlers)
    {
        if (entry.handler != nullptr && entry.type == type)
        {
            return entry.handler;
        }
    }
    return nullptr;
}

} // namespace charon::eth
