// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"

#include <utility>

namespace charon::arp
{

// ── construction ─────────────────────────────────────────────

arp_layer::arp_layer(const arp_deps deps, const arp_config cfg) noexcept
    : m_eth(deps.eth)
    , m_events(deps.events)
    , m_clock(deps.clock)
    , m_config(cfg)
{
}

// ── configuration ────────────────────────────────────────────

void arp_layer::set_observer(arp_observer* const observer) noexcept
{
    m_observer = observer;
}

// ── observers ────────────────────────────────────────────────

const arp_stats& arp_layer::stats() const noexcept
{
    return m_stats;
}

size_t arp_layer::entry_count() const noexcept
{
    size_t count = 0U;
    for (const cache_entry& entry : m_entries)
    {
        if (entry.state != entry_state::empty)
        {
            ++count;
        }
    }
    return count;
}

size_t arp_layer::pending_count() const noexcept
{
    size_t count = 0U;
    for (const pending_slot& slot : m_pending)
    {
        if (slot.active)
        {
            ++count;
        }
    }
    return count;
}

// ── resolution & cache ───────────────────────────────────────

core::result<netif::mac_address> arp_layer::lookup(const core::interface_id if_id,
                                                   const netif::ipv4_address ip) noexcept
{
    const core::timestamp_ms now_ms = m_clock.now_ms();
    cache_entry* entry = find_entry(if_id, ip);
    if (entry == nullptr || entry->state != entry_state::reachable ||
        core::time_reached(now_ms, entry->deadline_ms))
    {
        ++m_stats.cache_misses;
        return core::error::not_found;
    }

    entry->last_used_ms = now_ms;
    ++m_stats.cache_hits;
    return entry->mac;
}

core::result<netif::mac_address> arp_layer::resolve(netif::network_interface& nif,
                                                    const netif::ipv4_address target_ip) noexcept
{
    if (target_ip.is_unspecified())
    {
        return core::error::invalid_argument;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();
    cache_entry* entry = find_entry(nif.id(), target_ip);
    if (entry != nullptr && entry->state == entry_state::reachable &&
        !core::time_reached(now_ms, entry->deadline_ms))
    {
        entry->last_used_ms = now_ms;
        ++m_stats.cache_hits;
        return entry->mac;
    }

    ++m_stats.cache_misses;

    // If an incomplete resolution is already in progress, do not flood ARP requests.
    if (entry != nullptr && entry->state == entry_state::incomplete)
    {
        return core::error::would_block;
    }

    core::error evict_err = core::error::ok;
    cache_entry& slot = (entry != nullptr) ? *entry : allocate_entry(now_ms, evict_err);
    slot.state = entry_state::incomplete;
    slot.if_id = nif.id();
    slot.ip = target_ip;
    slot.mac = netif::mac_address::zero();
    slot.retries_left = m_config.max_retries;
    slot.deadline_ms = now_ms + static_cast<core::timestamp_ms>(m_config.retry_interval_ms);
    slot.last_used_ms = now_ms;

    const core::error tx_err = send_request(nif, target_ip);
    if (tx_err != core::error::ok)
    {
        slot.state = entry_state::empty;
        return tx_err;
    }

    if (evict_err != core::error::ok)
    {
        return evict_err;
    }

    return core::error::would_block;
}

core::error arp_layer::enqueue_pending(netif::network_interface& nif, pending_tx tx) noexcept
{
    if (!tx.payload || tx.next_hop.is_unspecified())
    {
        return core::error::invalid_argument;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();
    cache_entry* entry = find_entry(nif.id(), tx.next_hop);
    if (entry == nullptr)
    {
        return core::error::not_found;
    }

    // If the entry already resolved, transmit immediately instead of stranding the buffer.
    if (entry->state == entry_state::reachable && !core::time_reached(now_ms, entry->deadline_ms))
    {
        const eth::tx_params params{entry->mac, tx.type};
        return m_eth.transmit(nif, params, std::move(tx.payload));
    }

    if (entry->state != entry_state::incomplete)
    {
        return core::error::not_found;
    }

    for (pending_slot& slot : m_pending)
    {
        if (!slot.active)
        {
            slot.active = true;
            slot.if_id = nif.id();
            slot.nif = &nif;
            slot.next_hop = tx.next_hop;
            slot.type = tx.type;
            slot.payload = std::move(tx.payload);
            return core::error::ok;
        }
    }

    ++m_stats.pending_rejected;
    return core::error::queue_full;
}

core::error arp_layer::service(netif::network_interface& nif) noexcept
{
    const core::timestamp_ms now_ms = m_clock.now_ms();
    core::error first_err = core::error::ok;

    for (cache_entry& entry : m_entries)
    {
        if (entry.state == entry_state::empty || entry.if_id != nif.id() ||
            !core::time_reached(now_ms, entry.deadline_ms))
        {
            continue;
        }

        if (entry.state == entry_state::reachable)
        {
            entry.state = entry_state::empty;
            ++m_stats.cache_expirations;
            continue;
        }

        // Incomplete entry: retransmit or fail resolution.
        if (entry.retries_left > 0U)
        {
            --entry.retries_left;
            entry.deadline_ms =
                now_ms + static_cast<core::timestamp_ms>(m_config.retry_interval_ms);
            const core::error tx_err = send_request(nif, entry.ip);
            if (tx_err != core::error::ok && first_err == core::error::ok)
            {
                first_err = tx_err;
            }
        }
        else
        {
            const netif::ipv4_address failed_ip = entry.ip;
            entry.state = entry_state::empty;
            ++m_stats.cache_expirations;
            drop_pending(nif.id(), failed_ip);
            const core::error pub_err =
                m_events.publish(core::arp_resolved_event{nif.id(), failed_ip.value, {}, false});
            if (pub_err != core::error::ok && first_err == core::error::ok)
            {
                first_err = pub_err;
            }
        }
    }

    return first_err;
}

// ── ethertype_handler interface ──────────────────────────────

core::error arp_layer::on_eth_payload(netif::network_interface& nif,
                                      const eth::frame_header& /*header*/,
                                      core::packet_lease payload) noexcept
{
    if (!payload)
    {
        ++m_stats.rx_malformed;
        return core::error::invalid_argument;
    }

    const core::result<packet> parsed = parse_packet(payload->data());
    if (!parsed)
    {
        ++m_stats.rx_malformed;
        return parsed.err();
    }

    const packet& pkt = parsed.value();
    // Reject multicast/broadcast or all-zero sender MAC addresses.
    if (pkt.sender_mac.is_multicast() || pkt.sender_mac.is_zero())
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    if (pkt.op == opcode::request)
    {
        ++m_stats.rx_requests;
    }
    else
    {
        ++m_stats.rx_replies;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();
    bool merged = false;
    bool newly_resolved = false;
    core::error first_err = core::error::ok;

    if (m_observer != nullptr)
    {
        const core::error obs_err = m_observer->on_arp_packet(nif, pkt);
        if (obs_err != core::error::ok)
        {
            first_err = obs_err;
        }
    }

    // RFC 826: If sender IP is already in our table for this interface, update its MAC mapping.
    if (!pkt.sender_ip.is_unspecified())
    {
        cache_entry* existing = find_entry(nif.id(), pkt.sender_ip);
        if (existing != nullptr)
        {
            newly_resolved = (existing->state == entry_state::incomplete);
            existing->state = entry_state::reachable;
            existing->mac = pkt.sender_mac;
            existing->deadline_ms = now_ms + static_cast<core::timestamp_ms>(m_config.entry_ttl_ms);
            existing->last_used_ms = now_ms;
            merged = true;
        }
    }

    const netif::ipv4_address local_ip = nif.ipv4().address;
    const bool for_us = !local_ip.is_unspecified() && pkt.target_ip == local_ip;

    if (for_us && !merged && !pkt.sender_ip.is_unspecified())
    {
        core::error evict_err = core::error::ok;
        cache_entry& slot = allocate_entry(now_ms, evict_err);
        if (evict_err != core::error::ok && first_err == core::error::ok)
        {
            first_err = evict_err;
        }
        slot.state = entry_state::reachable;
        slot.if_id = nif.id();
        slot.ip = pkt.sender_ip;
        slot.mac = pkt.sender_mac;
        slot.deadline_ms = now_ms + static_cast<core::timestamp_ms>(m_config.entry_ttl_ms);
        slot.last_used_ms = now_ms;
        newly_resolved = true;
    }

    if (newly_resolved)
    {
        const core::error pub_err = m_events.publish(
            core::arp_resolved_event{nif.id(), pkt.sender_ip.value, pkt.sender_mac.octets, true});
        if (pub_err != core::error::ok && first_err == core::error::ok)
        {
            first_err = pub_err;
        }
        const core::error flush_err = flush_pending(nif.id(), pkt.sender_ip, pkt.sender_mac);
        if (flush_err != core::error::ok && first_err == core::error::ok)
        {
            first_err = flush_err;
        }
    }

    if (for_us && pkt.op == opcode::request)
    {
        core::error reply_err = core::error::ok;
        if (payload->headroom() >= eth::k_header_size && payload->length() >= k_packet_size)
        {
            const packet reply{
                opcode::reply, nif.mac(), local_ip, pkt.sender_mac, pkt.sender_ip,
            };
            reply_err = payload->trim(k_packet_size);
            if (reply_err == core::error::ok)
            {
                reply_err = write_packet(reply, payload->data());
            }
            if (reply_err == core::error::ok)
            {
                const eth::tx_params eth_tx{pkt.sender_mac, eth::ethertype::arp};
                reply_err = m_eth.transmit(nif, eth_tx, std::move(payload));
            }
            if (reply_err == core::error::ok)
            {
                ++m_stats.tx_replies;
            }
        }
        else
        {
            reply_err = send_reply(nif, pkt);
        }
        if (reply_err != core::error::ok && first_err == core::error::ok)
        {
            first_err = reply_err;
        }
    }

    return first_err;
}

// ── helpers ──────────────────────────────────────────────────

arp_layer::cache_entry* arp_layer::find_entry(const core::interface_id if_id,
                                              const netif::ipv4_address ip) noexcept
{
    cache_entry& cached = m_entries[m_last_hit];
    if (cached.state != entry_state::empty && cached.if_id == if_id && cached.ip == ip)
    {
        return &cached;
    }
    for (size_t i = 0U; i < m_entries.size(); ++i)
    {
        if (i == m_last_hit)
        {
            continue;
        }
        cache_entry& entry = m_entries[i];
        if (entry.state != entry_state::empty && entry.if_id == if_id && entry.ip == ip)
        {
            m_last_hit = static_cast<uint8_t>(i);
            return &entry;
        }
    }
    return nullptr;
}

arp_layer::cache_entry& arp_layer::allocate_entry(const core::timestamp_ms now_ms,
                                                  core::error& event_err) noexcept
{
    event_err = core::error::ok;

    // 1. Prefer an empty slot.
    // 2. Otherwise evict the least-recently-used reachable entry.
    // 3. Only if all entries are incomplete, evict the oldest incomplete entry and notify.
    cache_entry* oldest_reachable = nullptr;
    cache_entry* oldest_any = &m_entries[0];

    for (cache_entry& entry : m_entries)
    {
        if (entry.state == entry_state::empty)
        {
            return entry;
        }
        if (entry.state == entry_state::reachable)
        {
            if (oldest_reachable == nullptr ||
                static_cast<int64_t>(entry.last_used_ms - oldest_reachable->last_used_ms) < 0)
            {
                oldest_reachable = &entry;
            }
        }
        if (static_cast<int64_t>(entry.last_used_ms - oldest_any->last_used_ms) < 0)
        {
            oldest_any = &entry;
        }
    }

    cache_entry* const victim = (oldest_reachable != nullptr) ? oldest_reachable : oldest_any;
    if (victim->state == entry_state::incomplete)
    {
        drop_pending(victim->if_id, victim->ip);
        event_err =
            m_events.publish(core::arp_resolved_event{victim->if_id, victim->ip.value, {}, false});
    }
    victim->last_used_ms = now_ms;
    return *victim;
}

core::error arp_layer::send_request(netif::network_interface& nif,
                                    const netif::ipv4_address target_ip) noexcept
{
    core::result<core::packet_lease> lease =
        core::acquire_packet(nif.allocator(), eth::k_header_size);
    if (!lease)
    {
        return lease.err();
    }

    core::result<std::span<uint8_t>> body = lease.value()->append(k_packet_size);
    if (!body)
    {
        return body.err();
    }

    const packet req{
        opcode::request, nif.mac(), nif.ipv4().address, netif::mac_address::zero(), target_ip,
    };
    const core::error write_err = write_packet(req, body.value());
    if (write_err != core::error::ok)
    {
        return write_err;
    }

    const eth::tx_params params{netif::mac_address::broadcast(), eth::ethertype::arp};
    const core::error tx_err = m_eth.transmit(nif, params, std::move(lease.value()));
    if (tx_err != core::error::ok)
    {
        return tx_err;
    }

    ++m_stats.tx_requests;
    return core::error::ok;
}

core::error arp_layer::send_reply(netif::network_interface& nif, const packet& request) noexcept
{
    core::result<core::packet_lease> lease =
        core::acquire_packet(nif.allocator(), eth::k_header_size);
    if (!lease)
    {
        return lease.err();
    }

    core::result<std::span<uint8_t>> body = lease.value()->append(k_packet_size);
    if (!body)
    {
        return body.err();
    }

    const packet reply{
        opcode::reply, nif.mac(), nif.ipv4().address, request.sender_mac, request.sender_ip,
    };
    const core::error write_err = write_packet(reply, body.value());
    if (write_err != core::error::ok)
    {
        return write_err;
    }

    const eth::tx_params params{request.sender_mac, eth::ethertype::arp};
    const core::error tx_err = m_eth.transmit(nif, params, std::move(lease.value()));
    if (tx_err != core::error::ok)
    {
        return tx_err;
    }

    ++m_stats.tx_replies;
    return core::error::ok;
}

core::error arp_layer::flush_pending(const core::interface_id if_id, const netif::ipv4_address ip,
                                     const netif::mac_address mac) noexcept
{
    core::error first_err = core::error::ok;
    for (pending_slot& slot : m_pending)
    {
        if (!slot.active || slot.if_id != if_id || slot.next_hop != ip)
        {
            continue;
        }
        netif::network_interface* const nif = slot.nif;
        const eth::tx_params params{mac, slot.type};
        core::packet_lease pkt = std::move(slot.payload);
        slot.active = false;
        slot.nif = nullptr;

        const core::error tx_err = m_eth.transmit(*nif, params, std::move(pkt));
        if (tx_err != core::error::ok)
        {
            ++m_stats.pending_dropped;
            if (first_err == core::error::ok)
            {
                first_err = tx_err;
            }
        }
        else
        {
            ++m_stats.pending_flushed;
        }
    }
    return first_err;
}

void arp_layer::drop_pending(const core::interface_id if_id, const netif::ipv4_address ip) noexcept
{
    for (pending_slot& slot : m_pending)
    {
        if (slot.active && slot.if_id == if_id && slot.next_hop == ip)
        {
            slot.payload.reset();
            slot.active = false;
            slot.nif = nullptr;
            ++m_stats.pending_dropped;
        }
    }
}

} // namespace charon::arp
