// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/acd/acd_client.hpp"

#include "charon/arp/packet.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/frame.hpp"

#include <utility>

namespace charon::acd
{

// ── file-local ───────────────────────────────────────────────

namespace
{

[[nodiscard]] constexpr bool is_valid_config(const acd_config& cfg) noexcept
{
    return cfg.probe_num > 0U && cfg.announce_num > 0U && cfg.probe_min_ms <= cfg.probe_max_ms;
}

[[nodiscard]] constexpr bool is_probeable_unicast(const netif::ipv4_address addr) noexcept
{
    return !addr.is_unspecified() && !addr.is_limited_broadcast() && !addr.is_multicast();
}

} // namespace

// ── construction ─────────────────────────────────────────────

acd_client::acd_client(const acd_deps deps, const acd_config cfg) noexcept
    : m_eth(deps.eth)
    , m_clock(deps.clock)
    , m_entropy(deps.entropy)
    , m_config(cfg)
{
}

// ── observers ────────────────────────────────────────────────

acd_state acd_client::state() const noexcept
{
    return m_state;
}

netif::ipv4_address acd_client::target_ip() const noexcept
{
    return m_target_ip;
}

const acd_stats& acd_client::stats() const noexcept
{
    return m_stats;
}

// ── lifecycle ────────────────────────────────────────────────

core::error acd_client::start(netif::network_interface& nif, const netif::ipv4_address candidate_ip,
                              acd_observer* const observer) noexcept
{
    if (!is_valid_config(m_config) || !is_probeable_unicast(candidate_ip))
    {
        return core::error::invalid_argument;
    }

    m_if_id = nif.id();
    m_target_ip = candidate_ip;
    m_observer = observer;
    m_state = acd_state::probing;
    m_probes_sent = 0U;
    m_announces_sent = 0U;
    m_has_defended = false;
    m_last_defend_ms = 0U;

    const core::timestamp_ms now_ms = m_clock.now_ms();
    // RFC 5227 Section 2.1.1: Rate-limit probing after MAX_CONFLICTS consecutive conflicts.
    const uint32_t initial_delay =
        (m_config.max_conflicts > 0U && m_recent_conflicts >= m_config.max_conflicts)
            ? m_config.rate_limit_interval_ms
            : random_delay_ms(0U, m_config.probe_wait_ms);
    m_next_action_ms = now_ms + static_cast<core::timestamp_ms>(initial_delay);
    return core::error::ok;
}

void acd_client::stop() noexcept
{
    m_state = acd_state::idle;
    m_observer = nullptr;
    m_target_ip = netif::ipv4_address::any();
    m_probes_sent = 0U;
    m_announces_sent = 0U;
    m_has_defended = false;
}

core::error acd_client::service(netif::network_interface& nif) noexcept
{
    if (nif.id() != m_if_id || (m_state != acd_state::probing && m_state != acd_state::announcing))
    {
        return core::error::ok;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();
    if (!core::time_reached(now_ms, m_next_action_ms))
    {
        return core::error::ok;
    }

    if (m_state == acd_state::probing)
    {
        if (m_probes_sent < m_config.probe_num)
        {
            const core::error tx_err = send_arp(nif, netif::ipv4_address::any());
            if (tx_err != core::error::ok)
            {
                return tx_err;
            }
            ++m_probes_sent;
            ++m_stats.probes_sent;

            if (m_probes_sent < m_config.probe_num)
            {
                const uint32_t delay =
                    random_delay_ms(m_config.probe_min_ms, m_config.probe_max_ms);
                m_next_action_ms = now_ms + static_cast<core::timestamp_ms>(delay);
            }
            else
            {
                m_next_action_ms =
                    now_ms + static_cast<core::timestamp_ms>(m_config.announce_wait_ms);
            }
            return core::error::ok;
        }

        // ANNOUNCE_WAIT elapsed with no conflict: send first announcement before transitioning.
        return send_announcement(nif, now_ms, true);
    }

    // m_state == acd_state::announcing
    return send_announcement(nif, now_ms, false);
}

// ── arp::arp_observer interface ──────────────────────────────

core::error acd_client::on_arp_packet(netif::network_interface& nif,
                                      const arp::packet& pkt) noexcept
{
    if (nif.id() != m_if_id || m_state == acd_state::idle || m_state == acd_state::conflict)
    {
        return core::error::ok;
    }

    // Ignore packets originating from our own hardware address (e.g., loopback/bridge reflection).
    if (pkt.sender_mac == nif.mac())
    {
        return core::error::ok;
    }

    if (m_state == acd_state::probing)
    {
        // RFC 5227 Section 2.1.1: Conflict if SPA == target_ip, or another host sends an ARP Probe
        // (SPA == 0.0.0.0, TPA == target_ip) from a different hardware address.
        const bool spa_conflict = (pkt.sender_ip == m_target_ip);
        const bool probe_conflict =
            (pkt.op == arp::opcode::request && pkt.sender_ip.is_unspecified() &&
             pkt.target_ip == m_target_ip);
        if (spa_conflict || probe_conflict)
        {
            m_state = acd_state::conflict;
            ++m_stats.conflicts_detected;
            if (m_recent_conflicts < 255U)
            {
                ++m_recent_conflicts;
            }
            if (m_observer != nullptr)
            {
                m_observer->on_acd_event(acd_event::conflict, m_target_ip);
            }
        }
        return core::error::ok;
    }

    // RFC 5227 Section 2.4: Ongoing conflict detection while announcing or defending.
    if (pkt.sender_ip != m_target_ip)
    {
        return core::error::ok;
    }

    ++m_stats.conflicts_detected;
    const core::timestamp_ms now_ms = m_clock.now_ms();
    const bool can_defend =
        (m_config.policy == defense_policy::defend_once) &&
        (!m_has_defended ||
         core::time_reached(now_ms, m_last_defend_ms + static_cast<core::timestamp_ms>(
                                                           m_config.defend_interval_ms)));

    if (can_defend)
    {
        // RFC 5227 Section 2.4(b): Record arrival time of the conflicting packet before transmit
        // so a second conflict within DEFEND_INTERVAL retreats even if the defense TX fails.
        m_last_defend_ms = now_ms;
        m_has_defended = true;
        const core::error tx_err = send_arp(nif, m_target_ip);
        if (tx_err != core::error::ok)
        {
            return tx_err;
        }
        ++m_stats.defenses_sent;
        if (m_observer != nullptr)
        {
            m_observer->on_acd_event(acd_event::defended, m_target_ip);
        }
        return core::error::ok;
    }

    m_state = acd_state::conflict;
    if (m_recent_conflicts < 255U)
    {
        ++m_recent_conflicts;
    }
    if (m_observer != nullptr)
    {
        m_observer->on_acd_event(acd_event::conflict, m_target_ip);
    }
    return core::error::ok;
}

// ── helpers ──────────────────────────────────────────────────

uint32_t acd_client::random_delay_ms(const uint32_t min_ms, const uint32_t max_ms) noexcept
{
    if (max_ms <= min_ms)
    {
        return min_ms;
    }
    // Use uint64_t so (UINT32_MAX - 0) + 1 cannot wrap to 0; minor modulo bias is acceptable for
    // probe jitter.
    const uint64_t span = static_cast<uint64_t>(max_ms - min_ms) + 1ULL;
    if (m_entropy != nullptr)
    {
        uint32_t rnd = 0U;
        if (m_entropy->next_u32(rnd) == core::error::ok)
        {
            return min_ms + static_cast<uint32_t>(static_cast<uint64_t>(rnd) % span);
        }
        ++m_stats.entropy_failures;
    }
    // Deterministic midpoint fallback when no entropy source is attached or entropy fails.
    return min_ms + ((max_ms - min_ms) / 2U);
}

core::error acd_client::send_announcement(netif::network_interface& nif,
                                          const core::timestamp_ms now_ms,
                                          const bool notify_bound) noexcept
{
    const core::error tx_err = send_arp(nif, m_target_ip);
    if (tx_err != core::error::ok)
    {
        return tx_err;
    }

    ++m_announces_sent;
    ++m_stats.announcements_sent;
    m_recent_conflicts = 0U;

    if (m_announces_sent >= m_config.announce_num)
    {
        m_state = acd_state::defending;
    }
    else
    {
        m_state = acd_state::announcing;
        m_next_action_ms = now_ms + static_cast<core::timestamp_ms>(m_config.announce_interval_ms);
    }

    if (notify_bound && m_observer != nullptr)
    {
        m_observer->on_acd_event(acd_event::bound, m_target_ip);
    }
    return core::error::ok;
}

core::error acd_client::send_arp(netif::network_interface& nif,
                                 const netif::ipv4_address sender_ip) noexcept
{
    core::result<core::packet_lease> lease =
        core::acquire_packet(nif.allocator(), eth::k_header_size);
    if (!lease)
    {
        ++m_stats.tx_errors;
        return lease.err();
    }

    const core::result<std::span<uint8_t>> body = lease.value()->append(arp::k_packet_size);
    if (!body)
    {
        ++m_stats.tx_errors;
        return body.err();
    }

    // RFC 5227 Sections 2.1.1 & 2.3: THA MUST be all zeroes; broadcast Ethernet destination.
    const arp::packet pkt{
        arp::opcode::request, nif.mac(), sender_ip, netif::mac_address{}, m_target_ip,
    };
    const core::error write_err = arp::write_packet(pkt, body.value());
    if (write_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return write_err;
    }

    const eth::tx_params eth_tx{netif::mac_address::broadcast(), eth::ethertype::arp};
    const core::error tx_err = m_eth.transmit(nif, eth_tx, std::move(lease.value()));
    if (tx_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return tx_err;
    }
    return core::error::ok;
}

} // namespace charon::acd
