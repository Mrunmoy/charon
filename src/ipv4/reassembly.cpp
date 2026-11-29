// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/ipv4/reassembly.hpp"

#include <algorithm>
#include <utility>

namespace charon::ipv4
{

// ── construction ─────────────────────────────────────────────

fragment_reassembler::fragment_reassembler(pal::monotonic_clock& clock,
                                           const reassembly_config cfg) noexcept
    : m_clock(clock)
    , m_cfg(cfg)
{
}

// ── observers ────────────────────────────────────────────────

const reassembly_stats& fragment_reassembler::stats() const noexcept
{
    return m_stats;
}

size_t fragment_reassembler::active_slots() const noexcept
{
    size_t count = 0U;
    for (const slot& s : m_slots)
    {
        if (s.active)
        {
            ++count;
        }
    }
    return count;
}

// ── operations ───────────────────────────────────────────────

size_t fragment_reassembler::expire_timeouts() noexcept
{
    const core::timestamp_ms now_ms = m_clock.now_ms();
    size_t expired = 0U;
    for (slot& s : m_slots)
    {
        if (s.active && (now_ms - s.created_ms) >= m_cfg.timeout_ms)
        {
            clear_slot(s);
            ++m_stats.reassembly_timeouts;
            ++expired;
        }
    }
    return expired;
}

core::result<reassembled_datagram>
fragment_reassembler::feed(netif::network_interface& nif, const header& hdr,
                           const std::span<const uint8_t> frag_payload) noexcept
{
    ++m_stats.fragments_received;

    // Reclaim expired slots before processing so stale fragments never block new datagrams.
    expire_timeouts();

    const bool more_frags = (hdr.flags_fragment & k_flag_mf) != 0U;
    const size_t frag_first = static_cast<size_t>(hdr.fragment_offset_bytes());
    const size_t frag_len = frag_payload.size();

    // RFC 791 Section 3.2: Empty fragments and non-final fragments not a multiple of 8 B are
    // malformed.
    if (frag_len == 0U || (more_frags && (frag_len % 8U) != 0U))
    {
        ++m_stats.fragments_dropped_malformed;
        return core::error::malformed_packet;
    }

    const size_t frag_last = frag_first + frag_len;
    if (frag_last > k_max_datagram_size)
    {
        ++m_stats.fragments_dropped_oversize;
        return core::error::invalid_length;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();
    slot* const s = find_or_allocate_slot(nif.id(), hdr, now_ms);

    // If final fragment already arrived, a second final fragment or any byte past total_length
    // is an overlap/conflict attack -> discard entire slot.
    if (s->have_final)
    {
        if (!more_frags || frag_last > s->total_length)
        {
            clear_slot(*s);
            ++m_stats.fragments_dropped_overlap;
            return core::error::malformed_packet;
        }
    }

    // Strict RFC 815 hole lookup: fragment [frag_first, frag_last) MUST fit completely inside
    // exactly one existing hole (zero overlap permitted).
    size_t match_idx = k_max_holes;
    for (size_t i = 0U; i < s->hole_count; ++i)
    {
        if (frag_first >= s->holes[i].first && frag_last <= s->holes[i].last)
        {
            match_idx = i;
            break;
        }
    }
    if (match_idx == k_max_holes)
    {
        clear_slot(*s);
        ++m_stats.fragments_dropped_overlap;
        return core::error::malformed_packet;
    }

    const hole matched = s->holes[match_idx];

    // If this is the final fragment (MF == 0), verify no bytes were already received beyond
    // frag_last: the matched hole must reach k_max_datagram_size (so no data exists past it).
    if (!more_frags && matched.last != k_max_datagram_size)
    {
        clear_slot(*s);
        ++m_stats.fragments_dropped_overlap;
        return core::error::malformed_packet;
    }

    const bool has_left = (frag_first > matched.first);
    // For the final fragment (MF == 0), the tail [frag_last, k_max_datagram_size) is pruned
    // immediately and does NOT create a right sub-hole.
    const bool has_right = more_frags && (frag_last < matched.last);

    if (has_left && has_right && s->hole_count >= k_max_holes)
    {
        clear_slot(*s);
        ++m_stats.fragments_dropped_hole_limit;
        return core::error::no_buffer;
    }

    // Replace matched hole with 0, 1, or 2 sub-holes.
    if (has_left && has_right)
    {
        s->holes[match_idx] = hole{matched.first, static_cast<uint16_t>(frag_first)};
        s->holes[s->hole_count++] = hole{static_cast<uint16_t>(frag_last), matched.last};
    }
    else if (has_left)
    {
        s->holes[match_idx] = hole{matched.first, static_cast<uint16_t>(frag_first)};
    }
    else if (has_right)
    {
        s->holes[match_idx] = hole{static_cast<uint16_t>(frag_last), matched.last};
    }
    else
    {
        s->holes[match_idx] = s->holes[s->hole_count - 1U];
        --s->hole_count;
    }

    // Record offset-0 fragment header fields per RFC 791 / RFC 815.
    if (frag_first == 0U)
    {
        s->first_dscp_ecn = hdr.dscp_ecn;
        s->first_ttl = hdr.ttl;
    }

    std::copy(frag_payload.begin(), frag_payload.end(),
              s->data.begin() + static_cast<std::ptrdiff_t>(frag_first));

    if (!more_frags)
    {
        s->have_final = true;
        s->total_length = static_cast<uint16_t>(frag_last);
    }

    if (!s->have_final || s->hole_count != 0U)
    {
        return core::error::would_block;
    }

    // Reassembly complete: materialize into a fresh packet_lease from the interface pool.
    core::result<core::packet_lease> out_lease = core::acquire_packet(nif.allocator());
    if (!out_lease.has_value())
    {
        clear_slot(*s);
        ++m_stats.datagrams_dropped_no_buffer;
        return out_lease.err();
    }

    core::result<std::span<uint8_t>> dst = out_lease.value()->append(s->total_length);
    if (!dst.has_value())
    {
        clear_slot(*s);
        ++m_stats.datagrams_dropped_no_buffer;
        return dst.err();
    }

    std::copy(s->data.begin(), s->data.begin() + static_cast<std::ptrdiff_t>(s->total_length),
              dst.value().begin());

    header full_hdr{};
    full_hdr.ihl_bytes = k_min_header_size;
    full_hdr.dscp_ecn = s->first_dscp_ecn;
    full_hdr.total_length = static_cast<uint16_t>(k_min_header_size + s->total_length);
    full_hdr.identification = s->identification;
    full_hdr.flags_fragment = 0U;
    full_hdr.ttl = s->first_ttl;
    full_hdr.proto = s->proto;
    full_hdr.src = s->src;
    full_hdr.dst = s->dst;

    clear_slot(*s);
    ++m_stats.datagrams_reassembled;
    return reassembled_datagram{full_hdr, std::move(out_lease.value())};
}

// ── internal helpers ─────────────────────────────────────────

void fragment_reassembler::clear_slot(slot& s) noexcept
{
    s.active = false;
    s.have_final = false;
    s.total_length = 0U;
    s.hole_count = 0U;
}

fragment_reassembler::slot*
fragment_reassembler::find_or_allocate_slot(const core::interface_id if_id, const header& hdr,
                                            const core::timestamp_ms now_ms) noexcept
{
    slot* free_slot = nullptr;
    slot* oldest_slot = &m_slots[0];
    core::timestamp_ms oldest_age = 0U;

    for (slot& s : m_slots)
    {
        if (s.active)
        {
            if (s.if_id == if_id && s.src == hdr.src && s.dst == hdr.dst &&
                s.identification == hdr.identification && s.proto == hdr.proto)
            {
                return &s;
            }
            const core::timestamp_ms age = now_ms - s.created_ms;
            if (age >= oldest_age)
            {
                oldest_age = age;
                oldest_slot = &s;
            }
        }
        else if (free_slot == nullptr)
        {
            free_slot = &s;
        }
    }

    slot* const chosen = (free_slot != nullptr) ? free_slot : oldest_slot;
    if (free_slot == nullptr)
    {
        ++m_stats.slots_evicted;
    }

    chosen->active = true;
    chosen->if_id = if_id;
    chosen->src = hdr.src;
    chosen->dst = hdr.dst;
    chosen->identification = hdr.identification;
    chosen->proto = hdr.proto;
    chosen->first_dscp_ecn = hdr.dscp_ecn;
    chosen->first_ttl = hdr.ttl;
    chosen->have_final = false;
    chosen->total_length = 0U;
    chosen->created_ms = now_ms;
    chosen->holes[0] = hole{0U, static_cast<uint16_t>(k_max_datagram_size)};
    chosen->hole_count = 1U;
    return chosen;
}

} // namespace charon::ipv4
