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

} // namespace charon::netif
