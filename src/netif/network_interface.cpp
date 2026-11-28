// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/netif/network_interface.hpp"

namespace charon::netif
{

// ── construction ─────────────────────────────────────────────

network_interface::network_interface(const core::interface_id id, const interface_deps deps,
                                     const interface_kind kind) noexcept
    : m_id(id)
    , m_kind(kind)
    , m_driver(deps.driver)
    , m_pool(deps.pool)
    , m_events(deps.events)
    , m_mac(deps.driver.mac_address())
    , m_mtu(deps.driver.mtu())
    , m_link_up(deps.driver.link_up())
{
}

// ── observers ────────────────────────────────────────────────

core::interface_id network_interface::id() const noexcept
{
    return m_id;
}

interface_kind network_interface::kind() const noexcept
{
    return m_kind;
}

mac_address network_interface::mac() const noexcept
{
    return m_mac;
}

uint16_t network_interface::mtu() const noexcept
{
    return m_mtu;
}

bool network_interface::link_up() const noexcept
{
    return m_link_up;
}

const ipv4_config& network_interface::ipv4() const noexcept
{
    return m_ipv4;
}

const ipv6_config& network_interface::ipv6() const noexcept
{
    return m_ipv6;
}

const interface_stats& network_interface::stats() const noexcept
{
    return m_stats;
}

core::packet_allocator& network_interface::allocator() noexcept
{
    return m_pool;
}

// ── configuration ────────────────────────────────────────────

core::error network_interface::set_ipv4_config(const ipv4_config& cfg) noexcept
{
    m_ipv4 = cfg;
    return m_events.publish(
        core::ipv4_address_event{m_id, m_ipv4.address.value, m_ipv4.netmask.value});
}

core::error network_interface::set_ipv6_config(const ipv6_config& cfg) noexcept
{
    if (cfg.prefix_len > 128U)
    {
        return core::error::invalid_argument;
    }
    if (!cfg.link_local.is_unspecified() && !cfg.link_local.is_link_local())
    {
        return core::error::invalid_argument;
    }
    if (cfg.global.is_multicast() || cfg.global.is_loopback() || cfg.gateway.is_multicast() ||
        cfg.gateway.is_loopback())
    {
        return core::error::invalid_argument;
    }
    m_ipv6 = cfg;
    return core::error::ok;
}

// ── polling & transmission ───────────────────────────────────

core::result<bool> network_interface::poll_link() noexcept
{
    const bool current = m_driver.link_up();
    if (current == m_link_up)
    {
        return false;
    }
    m_link_up = current;
    ++m_stats.link_changes;
    const core::error err = m_events.publish(core::link_state_event{m_id, m_link_up});
    if (err != core::error::ok)
    {
        return err;
    }
    return true;
}

core::result<core::packet_lease> network_interface::poll_rx() noexcept
{
    // Lease with zero headroom on RX so the full buffer is available for incoming frames.
    core::result<core::packet_lease> lease = core::acquire_packet(m_pool, 0U);
    if (!lease)
    {
        ++m_stats.rx_drops;
        const core::error pub_err =
            m_events.publish(core::resource_exhausted_event{lease.err(), m_id});
        if (pub_err != core::error::ok)
        {
            ++m_stats.rx_drops;
        }
        return lease.err();
    }

    core::packet_lease pkt = std::move(lease.value());
    core::result<std::span<uint8_t>> tail = pkt->append(pkt->tailroom());
    if (!tail)
    {
        ++m_stats.rx_drops;
        return tail.err();
    }

    core::result<size_t> rx = m_driver.recv_frame(tail.value());
    if (!rx)
    {
        if (rx.err() != core::error::would_block)
        {
            ++m_stats.rx_drops;
        }
        return rx.err();
    }

    const core::error trim_err = pkt->trim(rx.value());
    if (trim_err != core::error::ok)
    {
        ++m_stats.rx_drops;
        return trim_err;
    }

    ++m_stats.rx_frames;
    return pkt;
}

core::error network_interface::transmit(core::packet_lease pkt) noexcept
{
    if (!pkt)
    {
        return core::error::invalid_argument;
    }
    const core::error err = m_driver.send_frame(pkt->data());
    if (err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return err;
    }
    ++m_stats.tx_frames;
    return core::error::ok;
}

} // namespace charon::netif
