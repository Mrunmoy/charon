// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/tcp/tcp_layer.hpp"

#include "charon/eth/frame.hpp"
#include "charon/tcp/seq.hpp"

#include <algorithm>
#include <cstring>
#include <utility>

namespace charon::tcp
{

// ── file-local ───────────────────────────────────────────────

namespace
{

inline constexpr uint16_t k_ephemeral_min = 49152U;
inline constexpr uint16_t k_ephemeral_max = 65535U;
inline constexpr uint32_t k_ephemeral_span =
    static_cast<uint32_t>(k_ephemeral_max - k_ephemeral_min) + 1U;
inline constexpr size_t k_base_headroom = eth::k_vlan_header_size + ipv4::k_min_header_size;
// Explicit upper bound on segments flushed in a single flush_tx() call.
inline constexpr size_t k_max_flush_iterations = 32U;

[[nodiscard]] constexpr bool is_valid_unicast(const netif::ipv4_address addr) noexcept
{
    return !addr.is_unspecified() && !addr.is_limited_broadcast() && !addr.is_multicast();
}

// Compute two contiguous spans inside a circular TX ring for [offset, offset + len).
void ring_slices(const std::span<const uint8_t> ring, const size_t head, const size_t offset,
                 const size_t len, std::span<const uint8_t>& part1,
                 std::span<const uint8_t>& part2) noexcept
{
    const size_t start = (head + offset) % ring.size();
    const size_t first_len = std::min(len, ring.size() - start);
    part1 = ring.subspan(start, first_len);
    part2 = (len > first_len) ? ring.first(len - first_len) : std::span<const uint8_t>{};
}

} // namespace

// ── construction ─────────────────────────────────────────────

tcp_layer::tcp_layer(const tcp_deps deps, const tcp_config cfg) noexcept
    : m_ipv4(deps.ipv4)
    , m_clock(deps.clock)
    , m_entropy(deps.entropy)
    , m_config(cfg)
{
}

// ── observers ────────────────────────────────────────────────

const tcp_stats& tcp_layer::stats() const noexcept
{
    return m_stats;
}

tcp_state tcp_layer::state_of(const connection_handle handle) const noexcept
{
    const tcb* conn = lookup(handle);
    return (conn != nullptr) ? conn->state : tcp_state::closed;
}

size_t tcp_layer::active_count() const noexcept
{
    size_t count = 0U;
    for (const tcb& conn : m_tcbs)
    {
        if (conn.state != tcp_state::closed)
        {
            ++count;
        }
    }
    return count;
}

// ── connection API ───────────────────────────────────────────

core::result<connection_handle> tcp_layer::listen(const listen_params& params) noexcept
{
    if (params.local_port == 0U)
    {
        return core::error::invalid_argument;
    }
    for (const tcb& existing : m_tcbs)
    {
        if (existing.state == tcp_state::listen && existing.local_port == params.local_port)
        {
            return core::error::already_exists;
        }
    }

    uint16_t idx = 0U;
    tcb* conn = allocate_tcb(idx);
    if (conn == nullptr)
    {
        return core::error::no_socket;
    }

    conn->state = tcp_state::listen;
    conn->local_port = params.local_port;
    conn->observer = &params.observer;
    return connection_handle{idx, conn->generation};
}

core::result<connection_handle> tcp_layer::connect(netif::network_interface& nif,
                                                   const connect_params& params) noexcept
{
    if (!is_valid_unicast(params.remote_ip) || params.remote_port == 0U ||
        nif.ipv4().address.is_unspecified())
    {
        return core::error::invalid_argument;
    }

    uint16_t lport = params.local_port;
    if (lport != 0U)
    {
        if (has_port_collision(lport, params.remote_ip, params.remote_port))
        {
            return core::error::already_exists;
        }
    }
    else
    {
        const core::result<uint16_t> eph =
            allocate_ephemeral_port(params.remote_ip, params.remote_port);
        if (!eph)
        {
            return eph.err();
        }
        lport = eph.value();
    }

    uint16_t idx = 0U;
    tcb* conn = allocate_tcb(idx);
    if (conn == nullptr)
    {
        return core::error::no_socket;
    }

    const uint32_t iss =
        generate_isn(nif.ipv4().address, params.remote_ip, lport, params.remote_port);
    const core::timestamp_ms now_ms = m_clock.now_ms();

    conn->state = tcp_state::syn_sent;
    conn->if_id = nif.id();
    conn->local_ip = nif.ipv4().address;
    conn->remote_ip = params.remote_ip;
    conn->local_port = lport;
    conn->remote_port = params.remote_port;
    conn->observer = &params.observer;
    conn->snd_una = iss;
    conn->snd_nxt = iss + 1U;
    conn->peer_mss = k_default_mss;
    conn->rtt.reset();
    conn->cc.reset(k_default_mss, iss);

    tcp_options syn_opts{};
    syn_opts.has_mss = true;
    syn_opts.mss = local_mss_for(nif);

    const core::error tx_err = send_segment(nif, *conn, iss, 0U, k_flag_syn, {}, syn_opts);
    if (tx_err != core::error::ok)
    {
        reset_tcb(*conn);
        return tx_err;
    }

    conn->rto_armed = true;
    conn->rto_deadline_ms = now_ms + static_cast<core::timestamp_ms>(conn->rtt.rto_ms());
    conn->rtt_timing = true;
    conn->rtt_seq = iss + 1U;
    conn->rtt_sent_ms = now_ms;
    conn->seg_retransmitted = false;

    return connection_handle{idx, conn->generation};
}

core::result<size_t> tcp_layer::send(netif::network_interface& nif, const connection_handle handle,
                                     const std::span<const uint8_t> data) noexcept
{
    tcb* conn = lookup(handle);
    if (conn == nullptr)
    {
        return core::error::not_found;
    }
    if (conn->state != tcp_state::established && conn->state != tcp_state::close_wait)
    {
        return core::error::invalid_state;
    }
    if (conn->fin_queued)
    {
        return core::error::invalid_state;
    }
    if (data.empty())
    {
        return size_t{0U};
    }

    const size_t free_space = k_tx_buffer_size - conn->tx_len;
    if (free_space == 0U)
    {
        return core::error::would_block;
    }

    const size_t to_copy = std::min(data.size(), free_space);
    const size_t tail = (conn->tx_head + conn->tx_len) % k_tx_buffer_size;
    const size_t first_chunk = std::min(to_copy, k_tx_buffer_size - tail);
    std::memcpy(conn->tx_buf.data() + tail, data.data(), first_chunk);
    if (to_copy > first_chunk)
    {
        std::memcpy(conn->tx_buf.data(), data.data() + first_chunk, to_copy - first_chunk);
    }
    conn->tx_len += to_copy;

    // Bytes are now committed to the TX ring; if flushing fails transiently (e.g. no_buffer),
    // arm RTO so service() retries without asking the caller to duplicate the bytes.
    const core::timestamp_ms now_ms = m_clock.now_ms();
    if (flush_tx(nif, *conn, now_ms) != core::error::ok && !conn->rto_armed && !conn->persist_armed)
    {
        conn->rto_armed = true;
        conn->rto_deadline_ms = now_ms + static_cast<core::timestamp_ms>(conn->rtt.rto_ms());
    }
    return to_copy;
}

core::error tcp_layer::close(netif::network_interface& nif, const connection_handle handle) noexcept
{
    tcb* conn = lookup(handle);
    if (conn == nullptr)
    {
        return core::error::not_found;
    }

    if (conn->state == tcp_state::listen || conn->state == tcp_state::syn_sent)
    {
        reset_tcb(*conn);
        return core::error::ok;
    }

    // RFC 9293: Queue FIN in SYN-RCVD until our SYN is acknowledged so SYN+FIN accounting stays
    // exact.
    if (conn->state == tcp_state::syn_received)
    {
        conn->fin_queued = true;
        return core::error::ok;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();
    if (conn->state == tcp_state::established)
    {
        conn->fin_queued = true;
        conn->state = tcp_state::fin_wait_1;
        const core::error err = flush_tx(nif, *conn, now_ms);
        if (err != core::error::ok && !conn->rto_armed)
        {
            conn->rto_armed = true;
            conn->rto_deadline_ms = now_ms + static_cast<core::timestamp_ms>(conn->rtt.rto_ms());
        }
        return err;
    }

    if (conn->state == tcp_state::close_wait)
    {
        conn->fin_queued = true;
        conn->state = tcp_state::last_ack;
        const core::error err = flush_tx(nif, *conn, now_ms);
        if (err != core::error::ok && !conn->rto_armed)
        {
            conn->rto_armed = true;
            conn->rto_deadline_ms = now_ms + static_cast<core::timestamp_ms>(conn->rtt.rto_ms());
        }
        return err;
    }

    return core::error::ok;
}

core::error tcp_layer::abort(netif::network_interface& nif, const connection_handle handle) noexcept
{
    tcb* conn = lookup(handle);
    if (conn == nullptr)
    {
        return core::error::not_found;
    }

    core::error tx_err = core::error::ok;
    if (conn->state != tcp_state::listen && conn->state != tcp_state::closed)
    {
        tx_err = send_rst(nif, conn->remote_ip, conn->local_port, conn->remote_port, conn->snd_nxt,
                          conn->rcv_nxt, true);
    }
    reset_tcb(*conn);
    return tx_err;
}

core::error tcp_layer::set_recv_paused(netif::network_interface& nif,
                                       const connection_handle handle, const bool paused) noexcept
{
    tcb* const conn = lookup(handle);
    if (conn == nullptr)
    {
        return core::error::not_found;
    }
    if (conn->rx_paused == paused)
    {
        return core::error::ok;
    }
    if (!paused && (conn->state == tcp_state::established || conn->state == tcp_state::close_wait))
    {
        conn->rx_paused = false;
        const core::error err =
            send_segment(nif, *conn, conn->snd_nxt, conn->rcv_nxt, k_flag_ack, {}, {});
        if (err != core::error::ok)
        {
            // Keep rx_paused=true so the caller's retry actually re-emits the window update.
            conn->rx_paused = true;
        }
        return err;
    }
    conn->rx_paused = paused;
    if (paused)
    {
        clear_ooo_segments(*conn);
    }
    return core::error::ok;
}

core::error tcp_layer::service(netif::network_interface& nif) noexcept
{
    const core::timestamp_ms now_ms = m_clock.now_ms();
    core::error first_err = core::error::ok;

    for (uint16_t i = 0U; i < static_cast<uint16_t>(m_tcbs.size()); ++i)
    {
        tcb& conn = m_tcbs[i];
        if (conn.state == tcp_state::closed || conn.state == tcp_state::listen ||
            conn.if_id != nif.id())
        {
            continue;
        }

        if (conn.state == tcp_state::time_wait)
        {
            if (core::time_reached(now_ms, conn.time_wait_deadline_ms))
            {
                reset_tcb(conn);
            }
            continue;
        }

        // RFC 9293 Section 3.8.6.1: Zero-window persist probe timer is independent of RTO and
        // never counts toward max_retransmits or congestion control timeout.
        if (conn.persist_armed && core::time_reached(now_ms, conn.persist_deadline_ms))
        {
            const uint32_t next_interval =
                (conn.persist_interval_ms >= m_config.persist_max_ms / 2U)
                    ? m_config.persist_max_ms
                    : (conn.persist_interval_ms * 2U);
            conn.persist_interval_ms = next_interval;
            conn.persist_deadline_ms = now_ms + static_cast<core::timestamp_ms>(next_interval);

            // Send 0-byte window probe at (snd_nxt - 1) to elicit a fresh window update ACK.
            const core::error probe_err =
                send_segment(nif, conn, conn.snd_nxt - 1U, conn.rcv_nxt, k_flag_ack, {}, {});
            if (probe_err == core::error::ok)
            {
                ++m_stats.tx_persist_probes;
            }
            else if (first_err == core::error::ok)
            {
                first_err = probe_err;
            }
            continue;
        }

        if (!conn.rto_armed || !core::time_reached(now_ms, conn.rto_deadline_ms))
        {
            continue;
        }

        if (conn.retransmits >= m_config.max_retransmits)
        {
            const connection_handle handle{i, conn.generation};
            const bool notify = (conn.state != tcp_state::syn_received);
            tcp_observer* const obs = conn.observer;
            reset_tcb(conn);
            if (notify && obs != nullptr)
            {
                obs->on_tcp_closed(handle, core::error::timeout);
            }
            continue;
        }

        const uint32_t flight = static_cast<uint32_t>(conn.snd_nxt - conn.snd_una);
        // If nothing is in flight yet (previous initial flush failed), retry flush_tx instead.
        if (flight == 0U && conn.state != tcp_state::syn_sent &&
            conn.state != tcp_state::syn_received)
        {
            conn.rto_armed = false;
            const core::error fl_err = flush_tx(nif, conn, now_ms);
            if (fl_err != core::error::ok)
            {
                conn.rto_armed = true;
                conn.rto_deadline_ms = now_ms + static_cast<core::timestamp_ms>(conn.rtt.rto_ms());
                if (first_err == core::error::ok)
                {
                    first_err = fl_err;
                }
            }
            continue;
        }

        conn.cc.on_timeout(flight, conn.snd_nxt);
        conn.rtt.backoff();
        conn.seg_retransmitted = true;
        conn.rtt_timing = false;
        ++conn.retransmits;

        const core::error tx_err = retransmit_oldest(nif, conn, now_ms);
        if (tx_err != core::error::ok && first_err == core::error::ok)
        {
            first_err = tx_err;
        }
    }

    return first_err;
}

// ── ipv4::protocol_handler interface ─────────────────────────

core::error tcp_layer::on_ipv4_payload(netif::network_interface& nif, const ipv4::header& ip_hdr,
                                       core::packet_lease payload) noexcept
{
    if (!payload)
    {
        ++m_stats.rx_malformed;
        return core::error::invalid_argument;
    }

    const ipv4_endpoints ep{ip_hdr.src, ip_hdr.dst};
    const core::result<header> parsed = parse_header(ep, payload->data());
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
    if (hdr.src_port == 0U || hdr.dst_port == 0U)
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    const core::error pull_err = payload->pull(hdr.header_bytes);
    if (pull_err != core::error::ok)
    {
        ++m_stats.rx_malformed;
        return pull_err;
    }

    ++m_stats.rx_segments;
    const std::span<const uint8_t> seg_data = payload->data();
    const bool has_syn = (hdr.flags & k_flag_syn) != 0U;
    const bool has_ack = (hdr.flags & k_flag_ack) != 0U;
    const bool has_fin = (hdr.flags & k_flag_fin) != 0U;
    const bool has_rst = (hdr.flags & k_flag_rst) != 0U;
    const uint32_t seg_len =
        static_cast<uint32_t>(seg_data.size()) + (has_syn ? 1U : 0U) + (has_fin ? 1U : 0U);

    tcb* conn = find_matching_tcb(ip_hdr, hdr);
    if (conn == nullptr)
    {
        // RFC 9293 Section 3.5.2: Send RST for unsolicited non-RST segments to closed ports.
        if (has_rst)
        {
            return core::error::ok;
        }
        if (has_ack)
        {
            return send_rst(nif, ip_hdr.src, hdr.dst_port, hdr.src_port, hdr.ack_num, 0U, false);
        }
        return send_rst(nif, ip_hdr.src, hdr.dst_port, hdr.src_port, 0U, hdr.seq_num + seg_len,
                        true);
    }

    const uint16_t slot_idx = static_cast<uint16_t>(conn - m_tcbs.data());
    const connection_handle handle{slot_idx, conn->generation};
    const core::timestamp_ms now_ms = m_clock.now_ms();

    // ── LISTEN state ─────────────────────────────────────────
    if (conn->state == tcp_state::listen)
    {
        if (has_rst)
        {
            return core::error::ok;
        }
        if (has_ack)
        {
            return send_rst(nif, ip_hdr.src, hdr.dst_port, hdr.src_port, hdr.ack_num, 0U, false);
        }
        if (!has_syn)
        {
            return core::error::ok;
        }

        // Enforce per-listener half-open (SYN-RCVD) limit to resist SYN floods.
        uint8_t half_open = 0U;
        for (const tcb& other : m_tcbs)
        {
            if (other.state == tcp_state::syn_received && other.local_port == hdr.dst_port)
            {
                ++half_open;
            }
        }
        if (half_open >= m_config.max_half_open)
        {
            return core::error::no_socket;
        }

        uint16_t child_idx = 0U;
        tcb* child = allocate_tcb(child_idx);
        if (child == nullptr)
        {
            return core::error::no_socket;
        }

        const uint32_t iss = generate_isn(ip_hdr.dst, ip_hdr.src, hdr.dst_port, hdr.src_port);
        const uint16_t mss = (hdr.options.has_mss && hdr.options.mss > 0U)
                                 ? std::min(hdr.options.mss, local_mss_for(nif))
                                 : k_default_mss;

        child->state = tcp_state::syn_received;
        child->if_id = nif.id();
        child->local_ip = ip_hdr.dst;
        child->remote_ip = ip_hdr.src;
        child->local_port = hdr.dst_port;
        child->remote_port = hdr.src_port;
        child->observer = conn->observer;
        child->snd_una = iss;
        child->snd_nxt = iss + 1U;
        child->snd_wnd = hdr.window;
        child->snd_wl1 = hdr.seq_num;
        child->snd_wl2 = iss;
        child->rcv_nxt = hdr.seq_num + 1U;
        child->peer_mss = mss;
        child->rtt.reset();
        child->cc.reset(mss, iss);

        tcp_options syn_opts{};
        syn_opts.has_mss = true;
        syn_opts.mss = local_mss_for(nif);

        const core::error tx_err =
            send_segment(nif, *child, iss, child->rcv_nxt,
                         static_cast<uint8_t>(k_flag_syn | k_flag_ack), {}, syn_opts);
        if (tx_err != core::error::ok)
        {
            reset_tcb(*child);
            return tx_err;
        }
        child->rto_armed = true;
        child->rto_deadline_ms = now_ms + static_cast<core::timestamp_ms>(child->rtt.rto_ms());
        child->rtt_timing = true;
        child->rtt_seq = iss + 1U;
        child->rtt_sent_ms = now_ms;
        return core::error::ok;
    }

    // ── SYN-SENT state ───────────────────────────────────────
    if (conn->state == tcp_state::syn_sent)
    {
        if (has_ack && (seq_le(hdr.ack_num, conn->snd_una) || seq_gt(hdr.ack_num, conn->snd_nxt)))
        {
            if (has_rst)
            {
                return core::error::ok;
            }
            return send_rst(nif, ip_hdr.src, hdr.dst_port, hdr.src_port, hdr.ack_num, 0U, false);
        }

        if (has_rst)
        {
            if (has_ack)
            {
                ++m_stats.rx_resets;
                tcp_observer* const obs = conn->observer;
                reset_tcb(*conn);
                if (obs != nullptr)
                {
                    obs->on_tcp_closed(handle, core::error::not_connected);
                }
            }
            return core::error::ok;
        }

        if (has_syn && has_ack)
        {
            if (conn->rtt_timing && !conn->seg_retransmitted && seq_ge(hdr.ack_num, conn->rtt_seq))
            {
                conn->rtt.update(static_cast<uint32_t>(now_ms - conn->rtt_sent_ms));
                conn->rtt_timing = false;
            }
            const uint16_t mss = (hdr.options.has_mss && hdr.options.mss > 0U)
                                     ? std::min(hdr.options.mss, local_mss_for(nif))
                                     : k_default_mss;
            conn->peer_mss = mss;
            conn->snd_una = hdr.ack_num;
            // RFC 6582 Section 3.2: Initialize recover to ISS (snd_una - 1 before SYN ACK).
            conn->cc.reset(mss, conn->snd_una - 1U);
            conn->snd_wnd = hdr.window;
            conn->snd_wl1 = hdr.seq_num;
            conn->snd_wl2 = hdr.ack_num;
            conn->rcv_nxt = hdr.seq_num + 1U;
            conn->rto_armed = false;
            conn->retransmits = 0U;
            conn->state = tcp_state::established;

            const core::error ack_err =
                send_segment(nif, *conn, conn->snd_nxt, conn->rcv_nxt, k_flag_ack, {}, {});
            if (conn->observer != nullptr)
            {
                conn->observer->on_tcp_connected(handle);
            }
            return ack_err;
        }
        return core::error::ok;
    }

    // ── TIME-WAIT state ──────────────────────────────────────
    if (conn->state == tcp_state::time_wait)
    {
        if (has_fin)
        {
            conn->time_wait_deadline_ms =
                now_ms + static_cast<core::timestamp_ms>(m_config.time_wait_ms);
            return send_segment(nif, *conn, conn->snd_nxt, conn->rcv_nxt, k_flag_ack, {}, {});
        }
        return core::error::ok;
    }

    // ── Synchronized states ──────────────────────────────────
    // RFC 9293 Section 3.10.7.4 (Table 5): Sequence number acceptability test.
    const uint16_t rx_wnd = conn->rx_paused ? 0U : k_rx_window_size;
    bool in_window = false;
    if (seg_len == 0U)
    {
        in_window = (rx_wnd == 0U)
                        ? (hdr.seq_num == conn->rcv_nxt)
                        : seq_in_half_open(hdr.seq_num, conn->rcv_nxt, conn->rcv_nxt + rx_wnd);
    }
    else if (rx_wnd > 0U)
    {
        const uint32_t seg_last = hdr.seq_num + seg_len - 1U;
        in_window = seq_in_half_open(hdr.seq_num, conn->rcv_nxt, conn->rcv_nxt + rx_wnd) ||
                    seq_in_half_open(seg_last, conn->rcv_nxt, conn->rcv_nxt + rx_wnd);
    }

    // RFC 5961 Section 3.2: Blind RST mitigation.
    if (has_rst)
    {
        if (hdr.seq_num == conn->rcv_nxt)
        {
            ++m_stats.rx_resets;
            const bool notify = (conn->state != tcp_state::syn_received);
            tcp_observer* const obs = conn->observer;
            reset_tcb(*conn);
            if (notify && obs != nullptr)
            {
                obs->on_tcp_closed(handle, core::error::not_connected);
            }
            return core::error::ok;
        }
        if (in_window)
        {
            ++m_stats.rx_challenge_acks;
            return send_segment(nif, *conn, conn->snd_nxt, conn->rcv_nxt, k_flag_ack, {}, {});
        }
        return core::error::ok;
    }

    // RFC 5961 Section 4.2: Any SYN in a synchronized state triggers a challenge ACK.
    if (has_syn)
    {
        ++m_stats.rx_challenge_acks;
        return send_segment(nif, *conn, conn->snd_nxt, conn->rcv_nxt, k_flag_ack, {}, {});
    }

    // RFC 9293 Section 3.10.7.4: Open-window unacceptable segments (including keepalive probes at
    // rcv_nxt - 1 and segments beyond RCV.WND) elicit an immediate ACK and are dropped without
    // processing ACK/SND.WL1. When RCV.WND == 0, RFC 9293 §3.10.7.4 makes a special allowance to
    // still accept valid ACKs (advancing SND.UNA / draining TX) while skipping SND.WL1/SND.WND
    // updates and rejecting payload.
    if (rx_wnd > 0U && !in_window)
    {
        return send_segment(nif, *conn, conn->snd_nxt, conn->rcv_nxt, k_flag_ack, {}, {});
    }

    if (!has_ack)
    {
        return core::error::ok;
    }

    // Process ACK.
    bool notify_connected = false;
    if (conn->state == tcp_state::syn_received)
    {
        if (seq_in_closed(hdr.ack_num, conn->snd_una + 1U, conn->snd_nxt))
        {
            if (conn->rtt_timing && !conn->seg_retransmitted && seq_ge(hdr.ack_num, conn->rtt_seq))
            {
                conn->rtt.update(static_cast<uint32_t>(now_ms - conn->rtt_sent_ms));
                conn->rtt_timing = false;
            }
            conn->snd_una = hdr.ack_num;
            // RFC 6582 Section 3.2: Initialize recover to ISS (snd_una - 1 before SYN ACK).
            conn->cc.reset(conn->peer_mss, conn->snd_una - 1U);
            conn->snd_wnd = hdr.window;
            conn->snd_wl1 = hdr.seq_num;
            conn->snd_wl2 = hdr.ack_num;
            conn->rto_armed = false;
            conn->retransmits = 0U;
            conn->state = conn->fin_queued ? tcp_state::fin_wait_1 : tcp_state::established;
            notify_connected = true;
        }
        else
        {
            return send_rst(nif, ip_hdr.src, hdr.dst_port, hdr.src_port, hdr.ack_num, 0U, false);
        }
    }
    else
    {
        if (seq_gt(hdr.ack_num, conn->snd_nxt))
        {
            // ACK for unsent data: reply with current ACK.
            return send_segment(nif, *conn, conn->snd_nxt, conn->rcv_nxt, k_flag_ack, {}, {});
        }

        // RFC 9293 Section 3.10.7.4: Update snd_wnd/SND.WL1/SND.WL2 only on acceptable segments
        // when SND.WL1/WL2 advance (prevents out-of-window segments while rx_paused from poisoning
        // SND.WL1 and blocking subsequent valid window updates).
        const bool wnd_update =
            in_window && (seq_lt(conn->snd_wl1, hdr.seq_num) ||
                          (conn->snd_wl1 == hdr.seq_num && seq_le(conn->snd_wl2, hdr.ack_num)));

        if (seq_gt(hdr.ack_num, conn->snd_una))
        {
            const uint32_t newly_acked = static_cast<uint32_t>(hdr.ack_num - conn->snd_una);

            // Karn's algorithm (RFC 6298 §3): update RTT only for non-retransmitted segments.
            if (conn->rtt_timing && !conn->seg_retransmitted && seq_ge(hdr.ack_num, conn->rtt_seq))
            {
                conn->rtt.update(static_cast<uint32_t>(now_ms - conn->rtt_sent_ms));
                conn->rtt_timing = false;
            }

            const size_t data_acked = std::min<size_t>(newly_acked, conn->tx_len);
            const bool fin_acked = conn->fin_sent && (newly_acked > conn->tx_len);

            advance_tx_ring(*conn, data_acked);
            conn->snd_una = hdr.ack_num;
            if (wnd_update)
            {
                conn->snd_wnd = hdr.window;
                conn->snd_wl1 = hdr.seq_num;
                conn->snd_wl2 = hdr.ack_num;
            }
            if (conn->snd_wnd > 0U)
            {
                conn->persist_armed = false;
            }
            conn->retransmits = 0U;
            conn->seg_retransmitted = false;

            const cc_action act = conn->cc.on_new_ack(hdr.ack_num, newly_acked);

            if (conn->snd_una == conn->snd_nxt)
            {
                conn->rto_armed = false;
            }
            else
            {
                conn->rto_armed = true;
                conn->rto_deadline_ms =
                    now_ms + static_cast<core::timestamp_ms>(conn->rtt.rto_ms());
            }

            if (fin_acked)
            {
                if (conn->state == tcp_state::fin_wait_1)
                {
                    conn->state = tcp_state::fin_wait_2;
                }
                else if (conn->state == tcp_state::closing)
                {
                    conn->state = tcp_state::time_wait;
                    conn->time_wait_deadline_ms =
                        now_ms + static_cast<core::timestamp_ms>(m_config.time_wait_ms);
                }
                else if (conn->state == tcp_state::last_ack)
                {
                    reset_tcb(*conn);
                    return core::error::ok;
                }
            }

            if (act == cc_action::fast_retransmit)
            {
                // Karn's algorithm: partial-ACK retransmit invalidates in-progress RTT sample.
                conn->seg_retransmitted = true;
                conn->rtt_timing = false;
                const core::error retx_err = retransmit_oldest(nif, *conn, now_ms);
                if (retx_err != core::error::ok)
                {
                    return retx_err;
                }
            }
        }
        else if (hdr.ack_num == conn->snd_una && seg_data.empty() && !has_fin &&
                 hdr.window == conn->snd_wnd && seq_gt(conn->snd_nxt, conn->snd_una))
        {
            // Duplicate ACK (RFC 5681 Section 3.2 / RFC 6582 Section 3.2).
            const uint32_t flight = static_cast<uint32_t>(conn->snd_nxt - conn->snd_una);
            const cc_action act = conn->cc.on_dup_ack({hdr.ack_num, flight, conn->snd_nxt});
            if (act == cc_action::fast_retransmit)
            {
                conn->seg_retransmitted = true;
                conn->rtt_timing = false;
                const core::error retx_err = retransmit_oldest(nif, *conn, now_ms);
                if (retx_err != core::error::ok)
                {
                    return retx_err;
                }
            }
        }
        else if (wnd_update)
        {
            conn->snd_wnd = hdr.window;
            conn->snd_wl1 = hdr.seq_num;
            conn->snd_wl2 = hdr.ack_num;
            if (conn->snd_wnd > 0U)
            {
                conn->persist_armed = false;
            }
        }
    }

    if (notify_connected && conn->observer != nullptr)
    {
        conn->observer->on_tcp_connected(handle);
        if (conn->state == tcp_state::closed || conn->generation != handle.generation)
        {
            return core::error::ok;
        }
    }

    // Unacceptable zero-window segments (e.g. persist probes or in-flight data while rx_paused)
    // still elicit an immediate ACK carrying current rcv_nxt and window=0.
    bool send_ack = !in_window;
    bool notify_fin = false;
    bool ooo_fin = false;
    const uint32_t seg_end = hdr.seq_num + static_cast<uint32_t>(seg_data.size());
    if (!seg_data.empty())
    {
        if (conn->rx_paused)
        {
            // RFC 9293 Section 3.10.7.4: when RCV.WND == 0, do not accept payload; re-ACK window=0.
            send_ack = true;
        }
        else if (seq_le(hdr.seq_num, conn->rcv_nxt) && seq_gt(seg_end, conn->rcv_nxt))
        {
            const uint32_t overlap = conn->rcv_nxt - hdr.seq_num;
            const std::span<const uint8_t> fresh = seg_data.subspan(overlap);
            conn->rcv_nxt += static_cast<uint32_t>(fresh.size());
            send_ack = true;
            if (conn->observer != nullptr)
            {
                const uint32_t snd_nxt_before = conn->snd_nxt;
                conn->observer->on_tcp_data(handle, fresh);
                if (conn->state == tcp_state::closed || conn->generation != handle.generation)
                {
                    return core::error::ok;
                }
                // Any outbound segment emitted by send()/close() inside the callback carries the
                // updated rcv_nxt (invariant: send() only advances snd_nxt when flush_tx succeeds).
                if (conn->snd_nxt != snd_nxt_before)
                {
                    send_ack = false;
                }
            }
            const ooo_drain_result drained = drain_ooo_segments(*conn, handle, send_ack);
            if (!drained.alive)
            {
                return core::error::ok;
            }
            send_ack = drained.send_ack;
            ooo_fin = drained.has_fin;
        }
        else if (seq_gt(hdr.seq_num, conn->rcv_nxt) && in_window)
        {
            // Out-of-order segment within RCV.WND: buffer in zero-alloc OOO queue and send
            // immediate duplicate ACK for rcv_nxt (RFC 9293 Section 3.10.7.4).
            store_ooo_segment(nif, *conn, hdr.seq_num, has_fin, std::move(payload));
            send_ack = true;
        }
        else
        {
            // Duplicate segment completely before rcv_nxt: re-ACK current rcv_nxt.
            send_ack = true;
        }
    }

    // Do not consume FIN while rx_paused (including when on_tcp_data paused RX during a data+FIN
    // segment): the data is delivered and ACKed with window=0, and the peer will retransmit the
    // unacknowledged FIN once the receive window re-opens.
    const bool fin_ready = (!conn->rx_paused) && ((has_fin && seg_end == conn->rcv_nxt) || ooo_fin);
    if (fin_ready)
    {
        ++conn->rcv_nxt;
        send_ack = true;
        if (conn->state == tcp_state::established)
        {
            conn->state = tcp_state::close_wait;
            notify_fin = true;
        }
        else if (conn->state == tcp_state::fin_wait_1)
        {
            conn->state = tcp_state::closing;
            notify_fin = true;
        }
        else if (conn->state == tcp_state::fin_wait_2)
        {
            conn->state = tcp_state::time_wait;
            conn->time_wait_deadline_ms =
                now_ms + static_cast<core::timestamp_ms>(m_config.time_wait_ms);
            notify_fin = true;
        }
    }

    // Flush any remaining queued TX bytes / FIN now that window or cwnd may have opened.
    // Outbound data/FIN segments carry k_flag_ack with the updated rcv_nxt, superseding a pure ACK.
    const uint32_t snd_nxt_before_flush = conn->snd_nxt;
    const core::error flush_err = flush_tx(nif, *conn, now_ms);
    if (conn->snd_nxt != snd_nxt_before_flush)
    {
        send_ack = false;
    }

    core::error first_err = flush_err;
    if (send_ack)
    {
        const core::error ack_err =
            send_segment(nif, *conn, conn->snd_nxt, conn->rcv_nxt, k_flag_ack, {}, {});
        if (ack_err != core::error::ok && first_err == core::error::ok)
        {
            first_err = ack_err;
        }
    }
    if (first_err != core::error::ok)
    {
        return first_err;
    }

    if (notify_fin && conn->observer != nullptr && conn->generation == handle.generation)
    {
        conn->observer->on_tcp_closed(handle, core::error::ok);
    }

    return core::error::ok;
}

// ── helpers ──────────────────────────────────────────────────

tcp_layer::tcb* tcp_layer::lookup(const connection_handle handle) noexcept
{
    if (!handle.valid() || handle.index >= m_tcbs.size())
    {
        return nullptr;
    }
    tcb& conn = m_tcbs[handle.index];
    if (conn.state == tcp_state::closed || conn.generation != handle.generation)
    {
        return nullptr;
    }
    return &conn;
}

const tcp_layer::tcb* tcp_layer::lookup(const connection_handle handle) const noexcept
{
    if (!handle.valid() || handle.index >= m_tcbs.size())
    {
        return nullptr;
    }
    const tcb& conn = m_tcbs[handle.index];
    if (conn.state == tcp_state::closed || conn.generation != handle.generation)
    {
        return nullptr;
    }
    return &conn;
}

tcp_layer::tcb* tcp_layer::allocate_tcb(uint16_t& out_index) noexcept
{
    for (uint16_t i = 0U; i < static_cast<uint16_t>(m_tcbs.size()); ++i)
    {
        if (m_tcbs[i].state == tcp_state::closed)
        {
            out_index = i;
            return &m_tcbs[i];
        }
    }
    return nullptr;
}

tcp_layer::tcb* tcp_layer::find_matching_tcb(const ipv4::header& ip_hdr,
                                             const header& tcp_hdr) noexcept
{
    tcb* listener = nullptr;
    for (tcb& conn : m_tcbs)
    {
        if (conn.state == tcp_state::closed)
        {
            continue;
        }
        if (conn.state == tcp_state::listen)
        {
            if (conn.local_port == tcp_hdr.dst_port)
            {
                listener = &conn;
            }
            continue;
        }
        if (conn.local_port == tcp_hdr.dst_port && conn.remote_port == tcp_hdr.src_port &&
            conn.remote_ip == ip_hdr.src)
        {
            return &conn;
        }
    }
    return listener;
}

bool tcp_layer::has_port_collision(const uint16_t local_port, const netif::ipv4_address remote_ip,
                                   const uint16_t remote_port) const noexcept
{
    for (const tcb& conn : m_tcbs)
    {
        if (conn.state == tcp_state::closed)
        {
            continue;
        }
        if (conn.state == tcp_state::listen && conn.local_port == local_port)
        {
            return true;
        }
        if (conn.local_port == local_port && conn.remote_port == remote_port &&
            conn.remote_ip == remote_ip)
        {
            return true;
        }
    }
    return false;
}

core::result<uint16_t> tcp_layer::allocate_ephemeral_port(const netif::ipv4_address remote_ip,
                                                          const uint16_t remote_port) noexcept
{
    uint16_t candidate = m_next_ephemeral;
    if (m_entropy != nullptr)
    {
        uint32_t rnd = 0U;
        if (m_entropy->next_u32(rnd) == core::error::ok)
        {
            candidate = static_cast<uint16_t>(k_ephemeral_min + (rnd % k_ephemeral_span));
        }
        else
        {
            ++m_stats.entropy_failures;
        }
    }

    for (size_t attempt = 0U; attempt <= k_max_connections; ++attempt)
    {
        if (!has_port_collision(candidate, remote_ip, remote_port))
        {
            m_next_ephemeral = (candidate == k_ephemeral_max)
                                   ? k_ephemeral_min
                                   : static_cast<uint16_t>(candidate + 1U);
            return candidate;
        }
        candidate = (candidate == k_ephemeral_max) ? k_ephemeral_min
                                                   : static_cast<uint16_t>(candidate + 1U);
    }
    return core::error::no_socket;
}

uint32_t tcp_layer::generate_isn(const netif::ipv4_address local_ip,
                                 const netif::ipv4_address remote_ip, const uint16_t local_port,
                                 const uint16_t remote_port) noexcept
{
    if (m_entropy != nullptr)
    {
        uint32_t rnd = 0U;
        if (m_entropy->next_u32(rnd) == core::error::ok)
        {
            return rnd;
        }
        ++m_stats.entropy_failures;
    }

    // RFC 6528 fallback: Mix 4-tuple and per-instance secret with a 4 us-equivalent clock tick.
    uint32_t h = 2166136261U ^ m_isn_secret;
    const auto mix32 = [&h](const uint32_t v) noexcept
    {
        h ^= v;
        h *= 16777619U;
    };
    mix32(local_ip.value);
    mix32(remote_ip.value);
    mix32((static_cast<uint32_t>(local_port) << 16U) | static_cast<uint32_t>(remote_port));
    m_isn_secret += 0x9E3779B9U;
    return h + static_cast<uint32_t>(m_clock.now_ms() * 250ULL);
}

uint16_t tcp_layer::local_mss_for(const netif::network_interface& nif) const noexcept
{
    const size_t mtu = std::min<size_t>(nif.mtu(), eth::k_max_payload_size);
    const size_t overhead = ipv4::k_min_header_size + k_min_header_size;
    if (mtu <= overhead)
    {
        return k_default_mss;
    }
    return static_cast<uint16_t>(mtu - overhead);
}

core::error tcp_layer::send_segment_parts(netif::network_interface& nif, const tcb& conn,
                                          const uint32_t seq, const uint32_t ack,
                                          const uint8_t flags, const std::span<const uint8_t> part1,
                                          const std::span<const uint8_t> part2,
                                          const tcp_options& opts) noexcept
{
    const size_t tcp_hdr_len = k_min_header_size + encoded_options_size(opts);
    core::result<core::packet_lease> lease =
        core::acquire_packet(nif.allocator(), k_base_headroom + tcp_hdr_len);
    if (!lease)
    {
        ++m_stats.tx_errors;
        return lease.err();
    }

    const size_t total_payload = part1.size() + part2.size();
    if (total_payload > 0U)
    {
        core::result<std::span<uint8_t>> dst = lease.value()->append(total_payload);
        if (!dst)
        {
            ++m_stats.tx_errors;
            return dst.err();
        }
        std::copy(part1.begin(), part1.end(), dst.value().begin());
        if (!part2.empty())
        {
            std::copy(part2.begin(), part2.end(),
                      dst.value().begin() + static_cast<std::ptrdiff_t>(part1.size()));
        }
    }

    const core::result<std::span<uint8_t>> hdr_span = lease.value()->prepend(tcp_hdr_len);
    if (!hdr_span)
    {
        ++m_stats.tx_errors;
        return hdr_span.err();
    }

    header hdr{};
    hdr.src_port = conn.local_port;
    hdr.dst_port = conn.remote_port;
    hdr.seq_num = seq;
    hdr.ack_num = ack;
    hdr.flags = flags;
    hdr.window = conn.rx_paused ? 0U : k_rx_window_size;
    hdr.options = opts;

    const ipv4_endpoints ep{nif.ipv4().address, conn.remote_ip};
    const core::result<size_t> wrote = write_segment_header(hdr, ep, lease.value()->data());
    if (!wrote)
    {
        ++m_stats.tx_errors;
        return wrote.err();
    }

    const ipv4::tx_params ip_tx{conn.remote_ip, ipv4::protocol::tcp};
    const core::error tx_err = m_ipv4.transmit(nif, ip_tx, std::move(lease.value()));
    if (tx_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return tx_err;
    }

    ++m_stats.tx_segments;
    return core::error::ok;
}

core::error tcp_layer::send_segment(netif::network_interface& nif, const tcb& conn,
                                    const uint32_t seq, const uint32_t ack, const uint8_t flags,
                                    const std::span<const uint8_t> payload,
                                    const tcp_options& opts) noexcept
{
    return send_segment_parts(nif, conn, seq, ack, flags, payload, {}, opts);
}

core::error tcp_layer::send_rst(netif::network_interface& nif, const netif::ipv4_address remote_ip,
                                const uint16_t local_port, const uint16_t remote_port,
                                const uint32_t seq, const uint32_t ack, const bool has_ack) noexcept
{
    tcb dummy{};
    dummy.local_port = local_port;
    dummy.remote_port = remote_port;
    dummy.remote_ip = remote_ip;
    const uint8_t flags = has_ack ? static_cast<uint8_t>(k_flag_rst | k_flag_ack) : k_flag_rst;
    const core::error err = send_segment(nif, dummy, seq, ack, flags, {}, {});
    if (err == core::error::ok)
    {
        ++m_stats.tx_resets;
    }
    return err;
}

core::error tcp_layer::flush_tx(netif::network_interface& nif, tcb& conn,
                                const core::timestamp_ms now_ms) noexcept
{
    if (conn.state != tcp_state::established && conn.state != tcp_state::close_wait &&
        conn.state != tcp_state::fin_wait_1 && conn.state != tcp_state::last_ack)
    {
        return core::error::ok;
    }

    for (size_t iter = 0U; iter < k_max_flush_iterations; ++iter)
    {
        const uint32_t flight = static_cast<uint32_t>(conn.snd_nxt - conn.snd_una);
        const uint32_t eff_wnd = std::min(conn.cc.cwnd(), conn.snd_wnd);
        const size_t unsent_data = (conn.tx_len > flight) ? (conn.tx_len - flight) : 0U;

        if (unsent_data > 0U && flight < eff_wnd)
        {
            const size_t avail_wnd = static_cast<size_t>(eff_wnd - flight);
            const size_t seg_bytes =
                std::min({unsent_data, avail_wnd, static_cast<size_t>(conn.peer_mss)});

            std::span<const uint8_t> part1{};
            std::span<const uint8_t> part2{};
            ring_slices(conn.tx_buf, conn.tx_head, flight, seg_bytes, part1, part2);

            const bool attach_fin = conn.fin_queued && !conn.fin_sent && (seg_bytes == unsent_data);
            const uint8_t flags = attach_fin
                                      ? static_cast<uint8_t>(k_flag_ack | k_flag_psh | k_flag_fin)
                                      : static_cast<uint8_t>(k_flag_ack | k_flag_psh);

            const uint32_t seq = conn.snd_nxt;
            const core::error tx_err =
                send_segment_parts(nif, conn, seq, conn.rcv_nxt, flags, part1, part2, {});
            if (tx_err != core::error::ok)
            {
                return tx_err;
            }

            conn.snd_nxt += static_cast<uint32_t>(seg_bytes) + (attach_fin ? 1U : 0U);
            if (attach_fin)
            {
                conn.fin_sent = true;
            }
            conn.persist_armed = false;
            if (!conn.rto_armed)
            {
                conn.rto_armed = true;
                conn.rto_deadline_ms = now_ms + static_cast<core::timestamp_ms>(conn.rtt.rto_ms());
            }
            if (!conn.rtt_timing)
            {
                conn.rtt_timing = true;
                conn.rtt_seq = conn.snd_nxt;
                conn.rtt_sent_ms = now_ms;
                conn.seg_retransmitted = false;
            }
            continue;
        }

        // Send standalone FIN when all buffered data has been transmitted.
        if (unsent_data == 0U && conn.fin_queued && !conn.fin_sent)
        {
            const uint32_t seq = conn.snd_nxt;
            const core::error tx_err =
                send_segment(nif, conn, seq, conn.rcv_nxt,
                             static_cast<uint8_t>(k_flag_fin | k_flag_ack), {}, {});
            if (tx_err != core::error::ok)
            {
                return tx_err;
            }
            ++conn.snd_nxt;
            conn.fin_sent = true;
            if (!conn.rto_armed)
            {
                conn.rto_armed = true;
                conn.rto_deadline_ms = now_ms + static_cast<core::timestamp_ms>(conn.rtt.rto_ms());
            }
        }

        // Zero-window persist timer: armed independently of RTO when snd_wnd == 0 & flight == 0.
        if (unsent_data > 0U && conn.snd_wnd == 0U && flight == 0U && !conn.persist_armed)
        {
            conn.persist_armed = true;
            conn.persist_interval_ms = m_config.persist_min_ms;
            conn.persist_deadline_ms =
                now_ms + static_cast<core::timestamp_ms>(conn.persist_interval_ms);
        }
        break;
    }

    return core::error::ok;
}

core::error tcp_layer::retransmit_oldest(netif::network_interface& nif, tcb& conn,
                                         const core::timestamp_ms now_ms) noexcept
{
    conn.rto_armed = true;
    conn.rto_deadline_ms = now_ms + static_cast<core::timestamp_ms>(conn.rtt.rto_ms());

    if (conn.state == tcp_state::syn_sent)
    {
        tcp_options opts{};
        opts.has_mss = true;
        opts.mss = local_mss_for(nif);
        const core::error err = send_segment(nif, conn, conn.snd_una, 0U, k_flag_syn, {}, opts);
        if (err == core::error::ok)
        {
            ++m_stats.tx_retransmits;
        }
        return err;
    }

    if (conn.state == tcp_state::syn_received)
    {
        tcp_options opts{};
        opts.has_mss = true;
        opts.mss = local_mss_for(nif);
        const core::error err =
            send_segment(nif, conn, conn.snd_una, conn.rcv_nxt,
                         static_cast<uint8_t>(k_flag_syn | k_flag_ack), {}, opts);
        if (err == core::error::ok)
        {
            ++m_stats.tx_retransmits;
        }
        return err;
    }

    const uint32_t flight = static_cast<uint32_t>(conn.snd_nxt - conn.snd_una);
    const size_t flight_data = (conn.fin_sent && flight > 0U) ? static_cast<size_t>(flight - 1U)
                                                              : static_cast<size_t>(flight);

    if (conn.tx_len > 0U && flight_data > 0U)
    {
        // Clamp strictly to flight_data so retransmit_oldest NEVER transmits beyond snd_nxt.
        const size_t seg_bytes =
            std::min({flight_data, conn.tx_len, static_cast<size_t>(conn.peer_mss)});

        std::span<const uint8_t> part1{};
        std::span<const uint8_t> part2{};
        ring_slices(conn.tx_buf, conn.tx_head, 0U, seg_bytes, part1, part2);

        const core::error err =
            send_segment_parts(nif, conn, conn.snd_una, conn.rcv_nxt,
                               static_cast<uint8_t>(k_flag_ack | k_flag_psh), part1, part2, {});
        if (err == core::error::ok)
        {
            ++m_stats.tx_retransmits;
        }
        return err;
    }

    if (conn.fin_sent)
    {
        const core::error err = send_segment(nif, conn, conn.snd_una, conn.rcv_nxt,
                                             static_cast<uint8_t>(k_flag_fin | k_flag_ack), {}, {});
        if (err == core::error::ok)
        {
            ++m_stats.tx_retransmits;
        }
        return err;
    }

    return core::error::ok;
}

void tcp_layer::store_ooo_segment(netif::network_interface& nif, tcb& conn, const uint32_t seq,
                                  const bool has_fin, core::packet_lease payload) noexcept
{
    if constexpr (k_ooo_slots == 0U)
    {
        return;
    }
    else
    {
        if (!payload || payload->data().empty() ||
            nif.allocator().available() <= k_ooo_pool_reserve)
        {
            return;
        }

        // Enforce the advertised right window edge so OOO buffering never accepts bytes past
        // RCV.NXT + RCV.WND.
        const uint32_t wnd_right = conn.rcv_nxt + k_rx_window_size;
        const uint32_t seg_end = seq + static_cast<uint32_t>(payload->data().size());
        if (seq_gt(seg_end, wnd_right))
        {
            return;
        }
        const bool fin_in_wnd = has_fin && seq_le(seg_end + 1U, wnd_right);

        // Check for duplicate or longer replacement at the exact same sequence number.
        size_t free_idx = k_ooo_slots;
        size_t max_seq_idx = k_ooo_slots;
        for (size_t i = 0U; i < k_ooo_slots; ++i)
        {
            const tcb::ooo_slot& s = conn.ooo[i];
            if (!s.occupied)
            {
                if (free_idx == k_ooo_slots)
                {
                    free_idx = i;
                }
                continue;
            }
            if (s.seq == seq)
            {
                if (payload->data().size() > s.payload->data().size() || (fin_in_wnd && !s.has_fin))
                {
                    conn.ooo[i].payload = std::move(payload);
                    conn.ooo[i].has_fin = conn.ooo[i].has_fin || fin_in_wnd;
                }
                return;
            }
            if (max_seq_idx == k_ooo_slots || seq_gt(s.seq, conn.ooo[max_seq_idx].seq))
            {
                max_seq_idx = i;
            }
        }

        size_t target_idx = k_ooo_slots;
        bool adding_lease = false;
        if (free_idx != k_ooo_slots && m_ooo_leases_held < k_max_total_ooo_leases)
        {
            target_idx = free_idx;
            adding_lease = true;
        }
        else if (max_seq_idx != k_ooo_slots && seq_lt(seq, conn.ooo[max_seq_idx].seq))
        {
            // Slots or layer-wide lease budget full: keep the segments closest to rcv_nxt.
            target_idx = max_seq_idx;
        }
        else
        {
            return;
        }

        conn.ooo[target_idx].occupied = true;
        conn.ooo[target_idx].has_fin = fin_in_wnd;
        conn.ooo[target_idx].seq = seq;
        conn.ooo[target_idx].payload = std::move(payload);
        if (adding_lease)
        {
            ++m_ooo_leases_held;
        }
    }
}

tcp_layer::ooo_drain_result tcp_layer::drain_ooo_segments(tcb& conn, const connection_handle handle,
                                                          const bool initial_send_ack) noexcept
{
    ooo_drain_result res{};
    res.send_ack = initial_send_ack;
    if constexpr (k_ooo_slots == 0U)
    {
        return res;
    }
    else
    {
        while (!conn.rx_paused)
        {
            size_t best_idx = k_ooo_slots;
            for (size_t i = 0U; i < k_ooo_slots; ++i)
            {
                const tcb::ooo_slot& s = conn.ooo[i];
                if (!s.occupied || !seq_le(s.seq, conn.rcv_nxt))
                {
                    continue;
                }
                if (best_idx == k_ooo_slots || seq_lt(s.seq, conn.ooo[best_idx].seq))
                {
                    best_idx = i;
                }
            }
            if (best_idx == k_ooo_slots)
            {
                break;
            }

            // Detach slot before invoking observer so re-entrant close()/abort() leaks nothing.
            tcb::ooo_slot cur = std::move(conn.ooo[best_idx]);
            conn.ooo[best_idx].occupied = false;
            conn.ooo[best_idx].has_fin = false;
            conn.ooo[best_idx].seq = 0U;
            if (m_ooo_leases_held > 0U)
            {
                --m_ooo_leases_held;
            }

            const size_t seg_len = cur.payload ? cur.payload->data().size() : 0U;
            const uint32_t seg_end = cur.seq + static_cast<uint32_t>(seg_len);
            if (cur.payload && seq_gt(seg_end, conn.rcv_nxt))
            {
                const uint32_t overlap = conn.rcv_nxt - cur.seq;
                const std::span<const uint8_t> fresh = cur.payload->data().subspan(overlap);
                conn.rcv_nxt += static_cast<uint32_t>(fresh.size());
                res.send_ack = true;
                if (conn.observer != nullptr)
                {
                    const uint32_t snd_nxt_before = conn.snd_nxt;
                    conn.observer->on_tcp_data(handle, fresh);
                    if (conn.state == tcp_state::closed || conn.generation != handle.generation)
                    {
                        res.alive = false;
                        return res;
                    }
                    if (conn.snd_nxt != snd_nxt_before)
                    {
                        res.send_ack = false;
                    }
                }
            }
            if (cur.has_fin && seg_end == conn.rcv_nxt)
            {
                res.has_fin = true;
            }
        }
        return res;
    }
}

void tcp_layer::clear_ooo_segments(tcb& conn) noexcept
{
    for (tcb::ooo_slot& s : conn.ooo)
    {
        if (s.occupied && m_ooo_leases_held > 0U)
        {
            --m_ooo_leases_held;
        }
        s.occupied = false;
        s.has_fin = false;
        s.seq = 0U;
        s.payload.reset();
    }
}

void tcp_layer::advance_tx_ring(tcb& conn, const size_t acked_data) noexcept
{
    conn.tx_head = (conn.tx_head + acked_data) % k_tx_buffer_size;
    conn.tx_len -= acked_data;
}

void tcp_layer::reset_tcb(tcb& conn) noexcept
{
    clear_ooo_segments(conn);
    const uint16_t next_gen = static_cast<uint16_t>(conn.generation + 1U);
    conn = tcb{};
    conn.generation = (next_gen == 0U) ? 1U : next_gen;
}

} // namespace charon::tcp
