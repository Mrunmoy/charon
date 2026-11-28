// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/igmp/igmp_layer.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/core/checksum.hpp"
#include "charon/eth/frame.hpp"
#include "charon/ipv4/header.hpp"

#include <utility>

namespace charon::igmp
{

namespace
{

inline constexpr size_t k_tx_headroom = eth::k_vlan_header_size + ipv4::k_max_header_size;
inline constexpr uint32_t k_tx_retry_backoff_ms = 100U;

} // namespace

// ── codec ────────────────────────────────────────────────────

core::result<message> parse_message(const std::span<const uint8_t> data) noexcept
{
    if (data.size() < k_message_size)
    {
        return core::error::invalid_length;
    }

    // RFC 2236 Section 2.3: Checksum covers the entire IGMP message payload.
    core::checksum_accumulator acc;
    acc.add_bytes(data);
    if (acc.finalize() != 0U)
    {
        return core::error::bad_checksum;
    }

    message msg{};
    msg.type = data[0];
    msg.max_resp_time = data[1];
    msg.checksum = core::load_be16(data.subspan<2U, 2U>());
    msg.group = netif::ipv4_address{core::load_be32(data.subspan<4U, 4U>())};
    return msg;
}

core::error write_message(const message& msg, const std::span<uint8_t> out) noexcept
{
    if (out.size() < k_message_size)
    {
        return core::error::invalid_length;
    }

    out[0] = msg.type;
    out[1] = msg.max_resp_time;
    out[2] = 0U;
    out[3] = 0U;
    core::store_be32(out.subspan<4U, 4U>(), msg.group.value);

    core::checksum_accumulator acc;
    acc.add_bytes(out.first<k_message_size>());
    core::store_be16(out.subspan<2U, 2U>(), acc.finalize());
    return core::error::ok;
}

// ── construction ─────────────────────────────────────────────

igmp_layer::igmp_layer(const igmp_deps deps, const igmp_config config) noexcept
    : m_ipv4(deps.ipv4)
    , m_clock(deps.clock)
    , m_entropy(deps.entropy)
    , m_config(config)
{
}

// ── observers ────────────────────────────────────────────────

const igmp_stats& igmp_layer::stats() const noexcept
{
    return m_stats;
}

bool igmp_layer::is_member(const core::interface_id if_id,
                           const netif::ipv4_address group) const noexcept
{
    if (group == k_all_systems_group)
    {
        return true;
    }
    for (const group_entry& entry : m_groups)
    {
        if (entry.occupied && entry.if_id == if_id && entry.group == group)
        {
            return true;
        }
    }
    return false;
}

// ── membership management ────────────────────────────────────

core::error igmp_layer::join_group(netif::network_interface& nif,
                                   const netif::ipv4_address group) noexcept
{
    if (!group.is_multicast() || group == k_all_systems_group)
    {
        return core::error::invalid_argument;
    }

    group_entry* free_slot = nullptr;
    for (group_entry& entry : m_groups)
    {
        if (entry.occupied && entry.if_id == nif.id() && entry.group == group)
        {
            return core::error::already_exists;
        }
        if (!entry.occupied && free_slot == nullptr)
        {
            free_slot = &entry;
        }
    }
    if (free_slot == nullptr)
    {
        return core::error::table_full;
    }

    const core::error tx_err = send_igmp(nif, message_type::v2_membership_report, group, group);
    if (tx_err != core::error::ok)
    {
        return tx_err;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();
    free_slot->occupied = true;
    free_slot->if_id = nif.id();
    free_slot->group = group;
    free_slot->last_reporter = true;
    free_slot->timer_armed = true;
    free_slot->report_deadline_ms =
        now_ms + static_cast<core::timestamp_ms>(m_config.unsolicited_report_interval_ms);
    return core::error::ok;
}

core::error igmp_layer::leave_group(netif::network_interface& nif,
                                    const netif::ipv4_address group) noexcept
{
    for (group_entry& entry : m_groups)
    {
        if (entry.occupied && entry.if_id == nif.id() && entry.group == group)
        {
            const bool send_leave = entry.last_reporter;
            entry.occupied = false;
            entry.timer_armed = false;
            entry.last_reporter = false;
            if (send_leave)
            {
                return send_igmp(nif, message_type::leave_group, k_all_routers_group, group);
            }
            return core::error::ok;
        }
    }
    return core::error::not_found;
}

core::error igmp_layer::service(netif::network_interface& nif) noexcept
{
    const core::timestamp_ms now_ms = m_clock.now_ms();
    core::error first_err = core::error::ok;

    for (group_entry& entry : m_groups)
    {
        if (!entry.occupied || entry.if_id != nif.id() || !entry.timer_armed ||
            !core::time_reached(now_ms, entry.report_deadline_ms))
        {
            continue;
        }

        const core::error tx_err =
            send_igmp(nif, message_type::v2_membership_report, entry.group, entry.group);
        if (tx_err == core::error::ok)
        {
            entry.timer_armed = false;
            entry.last_reporter = true;
        }
        else
        {
            // Keep timer armed with short backoff so transient pool exhaustion does not drop
            // group membership on the router.
            entry.report_deadline_ms =
                now_ms + static_cast<core::timestamp_ms>(k_tx_retry_backoff_ms);
            if (first_err == core::error::ok)
            {
                first_err = tx_err;
            }
        }
    }

    return first_err;
}

// ── ipv4::protocol_handler interface ─────────────────────────

core::error igmp_layer::on_ipv4_payload(netif::network_interface& nif, const ipv4::header& hdr,
                                        core::packet_lease payload) noexcept
{
    if (!payload)
    {
        ++m_stats.rx_malformed;
        return core::error::invalid_argument;
    }

    const core::result<message> parsed = parse_message(payload->data());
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

    const message& msg = parsed.value();
    const core::timestamp_ms now_ms = m_clock.now_ms();

    if (msg.type == static_cast<uint8_t>(message_type::membership_query))
    {
        // RFC 2236 Sections 2 & 9: General Query targets 224.0.0.1 with group 0.0.0.0;
        // Group-Specific Query targets the queried multicast group.
        const bool is_general = msg.group.is_unspecified();
        if (is_general)
        {
            if (hdr.dst != k_all_systems_group)
            {
                ++m_stats.rx_malformed;
                return core::error::malformed_packet;
            }
        }
        else if (!msg.group.is_multicast() || hdr.dst != msg.group)
        {
            ++m_stats.rx_malformed;
            return core::error::malformed_packet;
        }
        ++m_stats.rx_queries;

        // RFC 2236 Section 2.2: Max Response Time is in 1/10 second units; 0 means 10s (IGMPv1).
        const uint32_t max_delay_ms =
            (msg.max_resp_time == 0U) ? 10000U : (static_cast<uint32_t>(msg.max_resp_time) * 100U);

        for (group_entry& entry : m_groups)
        {
            if (entry.occupied && entry.if_id == nif.id() &&
                (is_general || entry.group == msg.group))
            {
                schedule_report(entry, now_ms, max_delay_ms);
            }
        }
        return core::error::ok;
    }

    if (msg.type == static_cast<uint8_t>(message_type::v2_membership_report) ||
        msg.type == static_cast<uint8_t>(message_type::v1_membership_report))
    {
        // RFC 2236 Section 3: Membership Report IP destination MUST equal the reported group.
        if (!msg.group.is_multicast() || hdr.dst != msg.group)
        {
            ++m_stats.rx_malformed;
            return core::error::malformed_packet;
        }
        ++m_stats.rx_reports;

        // RFC 2236 Section 3: Report suppression — cancel pending timer and clear last_reporter.
        for (group_entry& entry : m_groups)
        {
            if (entry.occupied && entry.if_id == nif.id() && entry.group == msg.group &&
                entry.timer_armed)
            {
                entry.timer_armed = false;
                entry.last_reporter = false;
                ++m_stats.suppressed;
            }
        }
        return core::error::ok;
    }

    return core::error::ok;
}

// ── helpers ──────────────────────────────────────────────────

void igmp_layer::schedule_report(group_entry& entry, const core::timestamp_ms now_ms,
                                 const uint32_t max_delay_ms) noexcept
{
    uint32_t delay_ms = max_delay_ms / 2U;
    if (m_entropy != nullptr && max_delay_ms > 0U)
    {
        uint32_t rnd = 0U;
        if (m_entropy->next_u32(rnd) == core::error::ok)
        {
            delay_ms = rnd % max_delay_ms;
        }
    }
    const core::timestamp_ms candidate = now_ms + static_cast<core::timestamp_ms>(delay_ms);

    // RFC 2236 Section 3: Only shorten an already-running timer.
    if (!entry.timer_armed || !core::time_reached(candidate, entry.report_deadline_ms))
    {
        entry.timer_armed = true;
        entry.report_deadline_ms = candidate;
    }
}

core::error igmp_layer::send_igmp(netif::network_interface& nif, const message_type type,
                                  const netif::ipv4_address dst,
                                  const netif::ipv4_address group) noexcept
{
    core::result<core::packet_lease> lease = core::acquire_packet(nif.allocator(), k_tx_headroom);
    if (!lease)
    {
        return lease.err();
    }

    core::result<std::span<uint8_t>> body = lease.value()->append(k_message_size);
    if (!body)
    {
        return body.err();
    }

    message msg{};
    msg.type = static_cast<uint8_t>(type);
    msg.max_resp_time = 0U;
    msg.group = group;
    const core::error enc_err = write_message(msg, body.value());
    if (enc_err != core::error::ok)
    {
        return enc_err;
    }

    ipv4::tx_params tx{};
    tx.dst = dst;
    tx.proto = ipv4::protocol::igmp;
    tx.ttl = 1U; // RFC 2236 Section 2: IGMP messages MUST be sent with IP TTL = 1.
    const core::error tx_err = m_ipv4.transmit(nif, tx, std::move(lease.value()));
    if (tx_err == core::error::ok)
    {
        if (type == message_type::v2_membership_report)
        {
            ++m_stats.tx_reports;
        }
        else if (type == message_type::leave_group)
        {
            ++m_stats.tx_leaves;
        }
    }
    return tx_err;
}

} // namespace charon::igmp
