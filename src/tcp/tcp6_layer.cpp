// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/tcp/tcp6_layer.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/eth/frame.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace charon::tcp
{

namespace
{

constexpr uint16_t k_ephemeral_min = 49152U;
constexpr uint16_t k_ephemeral_max = 65535U;
/// @brief Minimum acceptable peer MSS floor in bytes (RFC 879 / RFC 9293).
constexpr uint16_t k_min_ipv6_mss = 88U;
constexpr size_t k_tcp6_tx_headroom =
    eth::k_vlan_header_size + ipv6::k_header_size + k_max_header_size;

[[nodiscard]] constexpr bool seq_lt(const uint32_t a, const uint32_t b) noexcept
{
    return static_cast<int32_t>(a - b) < 0;
}

[[nodiscard]] constexpr bool seq_leq(const uint32_t a, const uint32_t b) noexcept
{
    return static_cast<int32_t>(a - b) <= 0;
}

[[nodiscard]] constexpr bool seq_gt(const uint32_t a, const uint32_t b) noexcept
{
    return static_cast<int32_t>(a - b) > 0;
}

[[nodiscard]] uint16_t local_ipv6_mss(const netif::network_interface& nif) noexcept
{
    const size_t overhead = ipv6::k_header_size + k_min_header_size;
    if (nif.mtu() <= overhead + k_min_ipv6_mss)
    {
        return k_min_ipv6_mss;
    }
    return static_cast<uint16_t>(nif.mtu() - overhead);
}

void copy_from_ring(const std::array<uint8_t, tcp6_layer::k_tx_buffer_size>& ring,
                    const size_t offset, const size_t len, const std::span<uint8_t> dst) noexcept
{
    const size_t cap = tcp6_layer::k_tx_buffer_size;
    const size_t first = std::min(len, cap - offset);
    std::copy(ring.begin() + static_cast<std::ptrdiff_t>(offset),
              ring.begin() + static_cast<std::ptrdiff_t>(offset + first), dst.begin());
    if (first < len)
    {
        std::copy(ring.begin(), ring.begin() + static_cast<std::ptrdiff_t>(len - first),
                  dst.begin() + static_cast<std::ptrdiff_t>(first));
    }
}

} // namespace

// ── construction ─────────────────────────────────────────────

tcp6_layer::tcp6_layer(const tcp6_deps deps, const tcp_config cfg) noexcept
    : m_ipv6(deps.ipv6)
    , m_clock(deps.clock)
    , m_entropy(deps.entropy)
    , m_cfg(cfg)
{
}

// ── observers ────────────────────────────────────────────────

const tcp_stats& tcp6_layer::stats() const noexcept
{
    return m_stats;
}

tcp_state tcp6_layer::state_of(const connection_handle handle) const noexcept
{
    const tcb* const slot = lookup_handle(handle);
    return (slot != nullptr) ? slot->state : tcp_state::closed;
}

size_t tcp6_layer::active_count() const noexcept
{
    size_t count = 0U;
    for (const tcb& slot : m_tcbs)
    {
        if (slot.state != tcp_state::closed)
        {
            ++count;
        }
    }
    return count;
}

// ── connection API ───────────────────────────────────────────

core::result<connection_handle> tcp6_layer::listen(const listen_params& params) noexcept
{
    if (params.local_port == 0U)
    {
        return core::error::invalid_argument;
    }
    for (const tcb& slot : m_tcbs)
    {
        if (slot.state == tcp_state::listen && slot.local_port == params.local_port)
        {
            return core::error::already_exists;
        }
    }

    const size_t idx = allocate_slot();
    if (idx >= k_max_connections)
    {
        return core::error::no_socket;
    }

    tcb& slot = m_tcbs[idx];
    slot.state = tcp_state::listen;
    slot.local_port = params.local_port;
    slot.observer = &params.observer;
    return connection_handle{static_cast<uint16_t>(idx), slot.generation};
}

core::result<connection_handle> tcp6_layer::connect(netif::network_interface& nif,
                                                    const connect6_params& params) noexcept
{
    if (params.remote_port == 0U || params.remote_ip.is_unspecified() ||
        params.remote_ip.is_multicast())
    {
        return core::error::invalid_argument;
    }

    const ipv6::tx_params probe_tx{
        params.remote_ip,
        netif::ipv6_address::unspecified(),
        ipv6::next_header::tcp,
        ipv6::k_default_hop_limit,
        0U,
        0U,
        false,
    };
    const core::result<netif::ipv6_address> src_ip = m_ipv6.select_source(nif, probe_tx);
    if (!src_ip.has_value())
    {
        return src_ip.err();
    }

    uint16_t local_port = params.local_port;
    if (local_port == 0U)
    {
        const core::result<uint16_t> eph = allocate_ephemeral_port();
        if (!eph.has_value())
        {
            return eph.err();
        }
        local_port = eph.value();
    }
    else if (local_port_in_use(local_port))
    {
        return core::error::already_exists;
    }

    const size_t idx = allocate_slot();
    if (idx >= k_max_connections)
    {
        return core::error::no_socket;
    }

    tcb& slot = m_tcbs[idx];
    const uint32_t isn =
        generate_isn(src_ip.value(), local_port, params.remote_ip, params.remote_port);
    const uint16_t our_mss = local_ipv6_mss(nif);
    slot.state = tcp_state::syn_sent;
    slot.if_id = nif.id();
    slot.local_ip = src_ip.value();
    slot.remote_ip = params.remote_ip;
    slot.local_port = local_port;
    slot.remote_port = params.remote_port;
    slot.observer = &params.observer;
    slot.snd_una = isn;
    slot.snd_nxt = isn + 1U;
    slot.snd_wnd = k_rx_window_size;
    slot.peer_mss = std::min(k_default_ipv6_mss, our_mss);
    slot.rtt.reset();
    slot.cc.reset(slot.peer_mss);
    slot.persist_interval_ms = m_cfg.persist_min_ms;

    header syn{};
    syn.src_port = local_port;
    syn.dst_port = params.remote_port;
    syn.seq_num = isn;
    syn.flags = k_flag_syn;
    syn.window = k_rx_window_size;
    syn.options.has_mss = true;
    syn.options.mss = our_mss;

    const core::error tx_err =
        send_segment(nif, {slot.local_ip, slot.remote_ip}, syn, std::span<const uint8_t>{});
    if (tx_err != core::error::ok)
    {
        release_slot(idx);
        return tx_err;
    }

    slot.rto_armed = true;
    slot.rto_deadline_ms = m_clock.now_ms() + slot.rtt.rto_ms();
    return connection_handle{static_cast<uint16_t>(idx), slot.generation};
}

core::result<size_t> tcp6_layer::send(netif::network_interface& nif, const connection_handle handle,
                                      const std::span<const uint8_t> data) noexcept
{
    tcb* const slot = lookup_handle(handle);
    if (slot == nullptr)
    {
        return core::error::not_found;
    }
    if (slot->state != tcp_state::established && slot->state != tcp_state::close_wait)
    {
        return core::error::invalid_state;
    }
    if (slot->fin_queued)
    {
        return core::error::invalid_state;
    }
    if (data.empty())
    {
        return size_t{0U};
    }

    const size_t free_space = k_tx_buffer_size - slot->tx_len;
    if (free_space == 0U)
    {
        return core::error::would_block;
    }

    const size_t to_copy = std::min(free_space, data.size());
    const size_t write_pos = (slot->tx_head + slot->tx_len) % k_tx_buffer_size;
    const size_t first = std::min(to_copy, k_tx_buffer_size - write_pos);
    std::copy(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(first),
              slot->tx_buf.begin() + static_cast<std::ptrdiff_t>(write_pos));
    if (first < to_copy)
    {
        std::copy(data.begin() + static_cast<std::ptrdiff_t>(first),
                  data.begin() + static_cast<std::ptrdiff_t>(to_copy), slot->tx_buf.begin());
    }
    slot->tx_len += to_copy;

    const core::error flush_err = flush_tx(nif, handle.index);
    if (flush_err != core::error::ok)
    {
        // Bytes are safely buffered in tx_buf; ensure RTO is armed for automatic retry.
        if (!slot->rto_armed)
        {
            slot->rto_armed = true;
            slot->rto_deadline_ms = m_clock.now_ms() + slot->rtt.rto_ms();
        }
    }
    return to_copy;
}

core::error tcp6_layer::close(netif::network_interface& nif,
                              const connection_handle handle) noexcept
{
    tcb* const slot = lookup_handle(handle);
    if (slot == nullptr)
    {
        return core::error::not_found;
    }

    if (slot->state == tcp_state::listen || slot->state == tcp_state::syn_sent)
    {
        release_slot(handle.index);
        return core::error::ok;
    }
    if (slot->state == tcp_state::established)
    {
        slot->fin_queued = true;
        slot->state = tcp_state::fin_wait_1;
        return flush_tx(nif, handle.index);
    }
    if (slot->state == tcp_state::close_wait)
    {
        slot->fin_queued = true;
        slot->state = tcp_state::last_ack;
        return flush_tx(nif, handle.index);
    }
    return core::error::ok;
}

core::error tcp6_layer::abort(netif::network_interface& nif,
                              const connection_handle handle) noexcept
{
    tcb* const slot = lookup_handle(handle);
    if (slot == nullptr)
    {
        return core::error::not_found;
    }

    if (slot->state != tcp_state::listen && slot->state != tcp_state::syn_sent)
    {
        header rst{};
        rst.src_port = slot->local_port;
        rst.dst_port = slot->remote_port;
        rst.seq_num = slot->snd_nxt;
        rst.flags = k_flag_rst;
        const core::error tx_err =
            send_segment(nif, {slot->local_ip, slot->remote_ip}, rst, std::span<const uint8_t>{});
        release_slot(handle.index);
        if (tx_err == core::error::ok)
        {
            ++m_stats.tx_resets;
        }
        return tx_err;
    }

    release_slot(handle.index);
    return core::error::ok;
}

core::error tcp6_layer::set_recv_paused(netif::network_interface& nif,
                                        const connection_handle handle, const bool paused) noexcept
{
    tcb* const slot = lookup_handle(handle);
    if (slot == nullptr)
    {
        return core::error::not_found;
    }

    const bool was_paused = slot->rx_paused;
    slot->rx_paused = paused;
    if (was_paused && !paused &&
        (slot->state == tcp_state::established || slot->state == tcp_state::fin_wait_1 ||
         slot->state == tcp_state::fin_wait_2 || slot->state == tcp_state::close_wait))
    {
        header ack{};
        ack.src_port = slot->local_port;
        ack.dst_port = slot->remote_port;
        ack.seq_num = slot->snd_nxt;
        ack.ack_num = slot->rcv_nxt;
        ack.flags = k_flag_ack;
        ack.window = k_rx_window_size;
        const core::error tx_err =
            send_segment(nif, {slot->local_ip, slot->remote_ip}, ack, std::span<const uint8_t>{});
        if (tx_err != core::error::ok)
        {
            slot->rx_paused = true;
            return tx_err;
        }
    }
    return core::error::ok;
}

core::error tcp6_layer::service(netif::network_interface& nif) noexcept
{
    const core::timestamp_ms now_ms = m_clock.now_ms();
    core::error first_err = core::error::ok;

    for (size_t i = 0U; i < k_max_connections; ++i)
    {
        tcb& slot = m_tcbs[i];
        if (slot.state == tcp_state::closed || slot.state == tcp_state::listen ||
            slot.if_id != nif.id())
        {
            continue;
        }

        if (slot.state == tcp_state::time_wait)
        {
            if (static_cast<int64_t>(now_ms - slot.time_wait_deadline_ms) >= 0)
            {
                release_slot(i);
            }
            continue;
        }

        if (slot.persist_armed && static_cast<int64_t>(now_ms - slot.persist_deadline_ms) >= 0)
        {
            if (slot.tx_len > 0U && slot.snd_wnd == 0U)
            {
                header probe{};
                probe.src_port = slot.local_port;
                probe.dst_port = slot.remote_port;
                probe.seq_num = slot.snd_una - 1U;
                probe.ack_num = slot.rcv_nxt;
                probe.flags = k_flag_ack;
                probe.window = slot.rx_paused ? static_cast<uint16_t>(0U) : k_rx_window_size;
                const core::error tx_err = send_segment(nif, {slot.local_ip, slot.remote_ip}, probe,
                                                        std::span<const uint8_t>{});
                if (tx_err == core::error::ok)
                {
                    ++m_stats.tx_persist_probes;
                }
                else if (first_err == core::error::ok)
                {
                    first_err = tx_err;
                }
                slot.persist_interval_ms =
                    std::min(slot.persist_interval_ms * 2U, m_cfg.persist_max_ms);
                slot.persist_deadline_ms = now_ms + slot.persist_interval_ms;
            }
            else
            {
                slot.persist_armed = false;
            }
            continue;
        }

        if (slot.rto_armed && static_cast<int64_t>(now_ms - slot.rto_deadline_ms) >= 0)
        {
            if (slot.retransmits >= m_cfg.max_retransmits)
            {
                const connection_handle h{static_cast<uint16_t>(i), slot.generation};
                const bool notify = (slot.state != tcp_state::syn_received);
                tcp_observer* const obs = slot.observer;
                release_slot(i);
                if (notify && obs != nullptr)
                {
                    obs->on_tcp_closed(h, core::error::timeout);
                }
                continue;
            }

            ++slot.retransmits;
            slot.seg_retransmitted = true;
            slot.rtt_timing = false;
            slot.rtt.backoff();
            slot.cc.on_timeout(slot.snd_nxt - slot.snd_una, slot.snd_nxt);
            slot.rto_deadline_ms = now_ms + slot.rtt.rto_ms();
            ++m_stats.tx_retransmits;

            core::error tx_err = core::error::ok;
            if (slot.state == tcp_state::syn_sent)
            {
                header syn{};
                syn.src_port = slot.local_port;
                syn.dst_port = slot.remote_port;
                syn.seq_num = slot.snd_una;
                syn.flags = k_flag_syn;
                syn.window = k_rx_window_size;
                syn.options.has_mss = true;
                syn.options.mss = local_ipv6_mss(nif);
                tx_err = send_segment(nif, {slot.local_ip, slot.remote_ip}, syn,
                                      std::span<const uint8_t>{});
            }
            else if (slot.state == tcp_state::syn_received)
            {
                header synack{};
                synack.src_port = slot.local_port;
                synack.dst_port = slot.remote_port;
                synack.seq_num = slot.snd_una;
                synack.ack_num = slot.rcv_nxt;
                synack.flags = static_cast<uint8_t>(k_flag_syn | k_flag_ack);
                synack.window = k_rx_window_size;
                synack.options.has_mss = true;
                synack.options.mss = local_ipv6_mss(nif);
                tx_err = send_segment(nif, {slot.local_ip, slot.remote_ip}, synack,
                                      std::span<const uint8_t>{});
            }
            else
            {
                slot.snd_nxt = slot.snd_una;
                slot.fin_sent = false;
                tx_err = flush_tx(nif, i);
            }

            if (first_err == core::error::ok && tx_err != core::error::ok)
            {
                first_err = tx_err;
            }
        }
    }

    return first_err;
}

// ── ipv6::protocol_handler interface ─────────────────────────

core::error tcp6_layer::on_ipv6_payload(netif::network_interface& nif, const ipv6::header& ip6_hdr,
                                        core::packet_lease payload) noexcept
{
    if (!payload)
    {
        ++m_stats.rx_malformed;
        return core::error::invalid_argument;
    }

    // RFC 9293 / RFC 4291: TCP MUST only run between unicast addresses; never emit RST for
    // multicast or unspecified source/destination addresses.
    if (ip6_hdr.dst.is_multicast() || ip6_hdr.dst.is_unspecified() || ip6_hdr.src.is_multicast() ||
        ip6_hdr.src.is_unspecified())
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    const core::result<header> parsed =
        parse_header(ipv6_endpoints{ip6_hdr.src, ip6_hdr.dst}, payload->data());
    if (!parsed.has_value())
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

    const header& seg = parsed.value();
    if (seg.src_port == 0U || seg.dst_port == 0U)
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    ++m_stats.rx_segments;
    const std::span<const uint8_t> data = payload->data().subspan(seg.header_bytes);

    // 1. Search for exact 4-tuple TCB match first.
    size_t listen_idx = k_max_connections;
    for (size_t i = 0U; i < k_max_connections; ++i)
    {
        const tcb& slot = m_tcbs[i];
        if (slot.state == tcp_state::closed)
        {
            continue;
        }
        if (slot.state == tcp_state::listen)
        {
            if (slot.local_port == seg.dst_port)
            {
                listen_idx = i;
            }
            continue;
        }
        if (slot.local_port == seg.dst_port && slot.remote_port == seg.src_port &&
            slot.local_ip == ip6_hdr.dst && slot.remote_ip == ip6_hdr.src)
        {
            if (slot.state == tcp_state::syn_sent)
            {
                return handle_syn_sent(nif, i, seg);
            }
            return handle_connected(nif, i, seg, data);
        }
    }

    // 2. Fallback to passive listener if present.
    if (listen_idx < k_max_connections)
    {
        return handle_listen(nif, listen_idx, ip6_hdr, seg);
    }

    // 3. RFC 9293 Section 3.5.2: Send RST for unmatched non-RST segment.
    return send_rst_for_unmatched(nif, ip6_hdr, seg);
}

// ── internal helpers ─────────────────────────────────────────

tcp6_layer::tcb* tcp6_layer::lookup_handle(const connection_handle handle) noexcept
{
    if (!handle.valid() || handle.index >= k_max_connections)
    {
        return nullptr;
    }
    tcb& slot = m_tcbs[handle.index];
    if (slot.state == tcp_state::closed || slot.generation != handle.generation)
    {
        return nullptr;
    }
    return &slot;
}

const tcp6_layer::tcb* tcp6_layer::lookup_handle(const connection_handle handle) const noexcept
{
    if (!handle.valid() || handle.index >= k_max_connections)
    {
        return nullptr;
    }
    const tcb& slot = m_tcbs[handle.index];
    if (slot.state == tcp_state::closed || slot.generation != handle.generation)
    {
        return nullptr;
    }
    return &slot;
}

size_t tcp6_layer::allocate_slot() noexcept
{
    for (size_t i = 0U; i < k_max_connections; ++i)
    {
        if (m_tcbs[i].state == tcp_state::closed)
        {
            const uint16_t gen = m_tcbs[i].generation;
            m_tcbs[i] = tcb{};
            m_tcbs[i].generation = gen;
            return i;
        }
    }
    return k_max_connections;
}

void tcp6_layer::release_slot(const size_t idx) noexcept
{
    const uint16_t next_gen = (m_tcbs[idx].generation == 0xFFFFU)
                                  ? 1U
                                  : static_cast<uint16_t>(m_tcbs[idx].generation + 1U);
    m_tcbs[idx] = tcb{};
    m_tcbs[idx].generation = next_gen;
}

uint32_t tcp6_layer::generate_isn(const netif::ipv6_address& local_ip, const uint16_t local_port,
                                  const netif::ipv6_address& remote_ip,
                                  const uint16_t remote_port) noexcept
{
    if (m_entropy != nullptr)
    {
        std::array<uint8_t, 4U> rnd{};
        if (m_entropy->fill_bytes(rnd) == core::error::ok)
        {
            return core::load_be32(rnd);
        }
        ++m_stats.entropy_failures;
    }

    uint32_t h = m_isn_counter + static_cast<uint32_t>(m_clock.now_ms() * 250U);
    m_isn_counter += 64000U;
    for (const uint8_t b : local_ip.octets)
    {
        h = (h * 31U) ^ b;
    }
    for (const uint8_t b : remote_ip.octets)
    {
        h = (h * 31U) ^ b;
    }
    h ^= (static_cast<uint32_t>(local_port) << 16U) | remote_port;
    return h;
}

core::result<uint16_t> tcp6_layer::allocate_ephemeral_port() noexcept
{
    constexpr uint32_t k_span = static_cast<uint32_t>(k_ephemeral_max - k_ephemeral_min) + 1U;
    for (uint32_t i = 0U; i < k_span; ++i)
    {
        const uint16_t port = m_next_ephemeral;
        m_next_ephemeral =
            (port == k_ephemeral_max) ? k_ephemeral_min : static_cast<uint16_t>(port + 1U);
        if (!local_port_in_use(port))
        {
            return port;
        }
    }
    return core::error::addr_in_use;
}

bool tcp6_layer::local_port_in_use(const uint16_t port) const noexcept
{
    for (const tcb& slot : m_tcbs)
    {
        if (slot.state != tcp_state::closed && slot.local_port == port)
        {
            return true;
        }
    }
    return false;
}

core::error tcp6_layer::send_segment(netif::network_interface& nif, const ipv6_endpoints& endpoints,
                                     const header& hdr,
                                     const std::span<const uint8_t> payload) noexcept
{
    const size_t hdr_len = k_min_header_size + encoded_options_size(hdr.options);
    core::result<core::packet_lease> lease =
        core::acquire_packet(nif.allocator(), k_tcp6_tx_headroom);
    if (!lease.has_value())
    {
        ++m_stats.tx_errors;
        return lease.err();
    }

    if (!payload.empty())
    {
        const core::error app_err = lease.value()->append_bytes(payload);
        if (app_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return app_err;
        }
    }

    core::result<std::span<uint8_t>> hdr_span = lease.value()->prepend(hdr_len);
    if (!hdr_span.has_value())
    {
        ++m_stats.tx_errors;
        return hdr_span.err();
    }

    const core::result<size_t> written =
        write_segment_header(hdr, endpoints, lease.value()->data());
    if (!written.has_value())
    {
        ++m_stats.tx_errors;
        return written.err();
    }

    const ipv6::tx_params ip6_tx{
        endpoints.dst, endpoints.src, ipv6::next_header::tcp, ipv6::k_default_hop_limit, 0U, 0U,
        false,
    };
    const core::error tx_err = m_ipv6.transmit(nif, ip6_tx, std::move(lease.value()));
    if (tx_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return tx_err;
    }

    ++m_stats.tx_segments;
    return core::error::ok;
}

core::error tcp6_layer::send_rst_for_unmatched(netif::network_interface& nif,
                                               const ipv6::header& ip6_hdr,
                                               const header& seg) noexcept
{
    if ((seg.flags & k_flag_rst) != 0U)
    {
        return core::error::ok;
    }

    header rst{};
    rst.src_port = seg.dst_port;
    rst.dst_port = seg.src_port;
    if ((seg.flags & k_flag_ack) != 0U)
    {
        rst.seq_num = seg.ack_num;
        rst.flags = k_flag_rst;
    }
    else
    {
        rst.seq_num = 0U;
        rst.ack_num = seg.seq_num + (((seg.flags & k_flag_syn) != 0U) ? 1U : 0U) +
                      (((seg.flags & k_flag_fin) != 0U) ? 1U : 0U);
        rst.flags = static_cast<uint8_t>(k_flag_rst | k_flag_ack);
    }
    const core::error tx_err =
        send_segment(nif, {ip6_hdr.dst, ip6_hdr.src}, rst, std::span<const uint8_t>{});
    if (tx_err == core::error::ok)
    {
        ++m_stats.tx_resets;
    }
    return tx_err;
}

core::error tcp6_layer::flush_tx(netif::network_interface& nif, const size_t idx) noexcept
{
    tcb& slot = m_tcbs[idx];
    const uint32_t in_flight = slot.snd_nxt - slot.snd_una;
    const size_t unsent = (slot.tx_len > in_flight) ? (slot.tx_len - in_flight) : 0U;

    // Arm zero-window persist timer if peer closed its receive window with unsent data pending.
    if (slot.snd_wnd == 0U && unsent > 0U && in_flight == 0U)
    {
        if (!slot.persist_armed)
        {
            slot.persist_armed = true;
            slot.persist_interval_ms = m_cfg.persist_min_ms;
            slot.persist_deadline_ms = m_clock.now_ms() + slot.persist_interval_ms;
        }
        return core::error::ok;
    }

    const uint32_t eff_wnd = std::min<uint32_t>(slot.snd_wnd, slot.cc.cwnd());
    const uint32_t wnd_avail = (eff_wnd > in_flight) ? (eff_wnd - in_flight) : 0U;
    const uint16_t max_seg = std::min(slot.peer_mss, local_ipv6_mss(nif));

    size_t remaining = std::min<size_t>(unsent, wnd_avail);
    while (remaining > 0U)
    {
        const size_t chunk = std::min<size_t>(remaining, max_seg);
        const size_t ring_off = (slot.tx_head + (slot.snd_nxt - slot.snd_una)) % k_tx_buffer_size;

        core::result<core::packet_lease> lease =
            core::acquire_packet(nif.allocator(), k_tcp6_tx_headroom);
        if (!lease.has_value())
        {
            ++m_stats.tx_errors;
            return lease.err();
        }

        core::result<std::span<uint8_t>> body = lease.value()->append(chunk);
        if (!body.has_value())
        {
            ++m_stats.tx_errors;
            return body.err();
        }
        copy_from_ring(slot.tx_buf, ring_off, chunk, body.value());

        core::result<std::span<uint8_t>> hdr_span = lease.value()->prepend(k_min_header_size);
        if (!hdr_span.has_value())
        {
            ++m_stats.tx_errors;
            return hdr_span.err();
        }

        header seg{};
        seg.src_port = slot.local_port;
        seg.dst_port = slot.remote_port;
        seg.seq_num = slot.snd_nxt;
        seg.ack_num = slot.rcv_nxt;
        seg.flags = static_cast<uint8_t>(k_flag_ack | k_flag_psh);
        seg.window = slot.rx_paused ? static_cast<uint16_t>(0U) : k_rx_window_size;

        const bool send_fin_now = slot.fin_queued && !slot.fin_sent && (chunk == unsent);
        if (send_fin_now)
        {
            seg.flags = static_cast<uint8_t>(seg.flags | k_flag_fin);
        }

        const core::result<size_t> written =
            write_segment_header(seg, {slot.local_ip, slot.remote_ip}, lease.value()->data());
        if (!written.has_value())
        {
            ++m_stats.tx_errors;
            return written.err();
        }

        const ipv6::tx_params ip6_tx{
            slot.remote_ip,
            slot.local_ip,
            ipv6::next_header::tcp,
            ipv6::k_default_hop_limit,
            0U,
            0U,
            false,
        };
        const core::error tx_err = m_ipv6.transmit(nif, ip6_tx, std::move(lease.value()));
        if (tx_err != core::error::ok)
        {
            ++m_stats.tx_errors;
            return tx_err;
        }
        ++m_stats.tx_segments;

        if (!slot.rtt_timing && !slot.seg_retransmitted)
        {
            slot.rtt_timing = true;
            slot.rtt_seq = slot.snd_nxt;
            slot.rtt_sent_ms = m_clock.now_ms();
        }

        slot.snd_nxt += static_cast<uint32_t>(chunk);
        if (send_fin_now)
        {
            slot.fin_sent = true;
            ++slot.snd_nxt;
        }
        if (!slot.rto_armed)
        {
            slot.rto_armed = true;
            slot.rto_deadline_ms = m_clock.now_ms() + slot.rtt.rto_ms();
        }
        remaining -= chunk;
    }

    if (slot.fin_queued && !slot.fin_sent && (slot.snd_nxt - slot.snd_una) == slot.tx_len)
    {
        header fin{};
        fin.src_port = slot.local_port;
        fin.dst_port = slot.remote_port;
        fin.seq_num = slot.snd_nxt;
        fin.ack_num = slot.rcv_nxt;
        fin.flags = static_cast<uint8_t>(k_flag_fin | k_flag_ack);
        fin.window = slot.rx_paused ? static_cast<uint16_t>(0U) : k_rx_window_size;

        const core::error tx_err =
            send_segment(nif, {slot.local_ip, slot.remote_ip}, fin, std::span<const uint8_t>{});
        if (tx_err != core::error::ok)
        {
            return tx_err;
        }
        slot.fin_sent = true;
        ++slot.snd_nxt;
        if (!slot.rto_armed)
        {
            slot.rto_armed = true;
            slot.rto_deadline_ms = m_clock.now_ms() + slot.rtt.rto_ms();
        }
    }

    return core::error::ok;
}

core::error tcp6_layer::handle_listen(netif::network_interface& nif, const size_t listen_idx,
                                      const ipv6::header& ip6_hdr, const header& seg) noexcept
{
    if ((seg.flags & k_flag_rst) != 0U)
    {
        return core::error::ok;
    }
    if ((seg.flags & k_flag_ack) != 0U)
    {
        return send_rst_for_unmatched(nif, ip6_hdr, seg);
    }
    if ((seg.flags & k_flag_syn) == 0U)
    {
        return core::error::ok;
    }

    // Enforce per-listener half-open SYN-RCVD cap (SYN-flood defense).
    uint8_t half_open = 0U;
    for (const tcb& s : m_tcbs)
    {
        if (s.state == tcp_state::syn_received && s.local_port == seg.dst_port)
        {
            ++half_open;
        }
    }
    if (half_open >= m_cfg.max_half_open)
    {
        return core::error::no_socket;
    }

    const size_t child_idx = allocate_slot();
    if (child_idx >= k_max_connections)
    {
        return core::error::no_socket;
    }

    const tcb& listener = m_tcbs[listen_idx];
    tcb& child = m_tcbs[child_idx];
    const uint32_t isn = generate_isn(ip6_hdr.dst, seg.dst_port, ip6_hdr.src, seg.src_port);
    const uint16_t our_mss = local_ipv6_mss(nif);
    const uint16_t negotiated_mss = seg.options.has_mss
                                        ? std::clamp(seg.options.mss, k_min_ipv6_mss, our_mss)
                                        : std::min(k_default_ipv6_mss, our_mss);

    child.state = tcp_state::syn_received;
    child.if_id = nif.id();
    child.local_ip = ip6_hdr.dst;
    child.remote_ip = ip6_hdr.src;
    child.local_port = seg.dst_port;
    child.remote_port = seg.src_port;
    child.observer = listener.observer;
    child.snd_una = isn;
    child.snd_nxt = isn + 1U;
    child.snd_wnd = seg.window;
    child.rcv_nxt = seg.seq_num + 1U;
    child.peer_mss = negotiated_mss;
    child.rtt.reset();
    child.cc.reset(child.peer_mss);
    child.persist_interval_ms = m_cfg.persist_min_ms;

    header synack{};
    synack.src_port = child.local_port;
    synack.dst_port = child.remote_port;
    synack.seq_num = isn;
    synack.ack_num = child.rcv_nxt;
    synack.flags = static_cast<uint8_t>(k_flag_syn | k_flag_ack);
    synack.window = k_rx_window_size;
    synack.options.has_mss = true;
    synack.options.mss = our_mss;

    const core::error tx_err =
        send_segment(nif, {child.local_ip, child.remote_ip}, synack, std::span<const uint8_t>{});
    if (tx_err != core::error::ok)
    {
        release_slot(child_idx);
        return tx_err;
    }

    child.rto_armed = true;
    child.rto_deadline_ms = m_clock.now_ms() + child.rtt.rto_ms();
    return core::error::ok;
}

core::error tcp6_layer::handle_syn_sent(netif::network_interface& nif, const size_t idx,
                                        const header& seg) noexcept
{
    tcb& slot = m_tcbs[idx];
    if ((seg.flags & k_flag_ack) != 0U)
    {
        if (seg.ack_num != slot.snd_nxt)
        {
            if ((seg.flags & k_flag_rst) != 0U)
            {
                return core::error::ok;
            }
            header rst{};
            rst.src_port = slot.local_port;
            rst.dst_port = slot.remote_port;
            rst.seq_num = seg.ack_num;
            rst.flags = k_flag_rst;
            const core::error tx_err =
                send_segment(nif, {slot.local_ip, slot.remote_ip}, rst, std::span<const uint8_t>{});
            if (tx_err == core::error::ok)
            {
                ++m_stats.tx_resets;
            }
            return tx_err;
        }
    }

    if ((seg.flags & k_flag_rst) != 0U)
    {
        if ((seg.flags & k_flag_ack) != 0U)
        {
            ++m_stats.rx_resets;
            const connection_handle h{static_cast<uint16_t>(idx), slot.generation};
            tcp_observer* const obs = slot.observer;
            release_slot(idx);
            if (obs != nullptr)
            {
                obs->on_tcp_closed(h, core::error::not_connected);
            }
        }
        return core::error::ok;
    }

    if ((seg.flags & (k_flag_syn | k_flag_ack)) == (k_flag_syn | k_flag_ack))
    {
        slot.snd_una = seg.ack_num;
        slot.rcv_nxt = seg.seq_num + 1U;
        slot.snd_wnd = seg.window;
        const uint16_t our_mss = local_ipv6_mss(nif);
        if (seg.options.has_mss)
        {
            slot.peer_mss = std::clamp(seg.options.mss, k_min_ipv6_mss, our_mss);
        }
        slot.cc.reset(slot.peer_mss);
        slot.rto_armed = false;
        slot.retransmits = 0U;
        slot.state = tcp_state::established;

        header ack{};
        ack.src_port = slot.local_port;
        ack.dst_port = slot.remote_port;
        ack.seq_num = slot.snd_nxt;
        ack.ack_num = slot.rcv_nxt;
        ack.flags = k_flag_ack;
        ack.window = k_rx_window_size;

        const core::error tx_err =
            send_segment(nif, {slot.local_ip, slot.remote_ip}, ack, std::span<const uint8_t>{});
        if (tx_err != core::error::ok)
        {
            return tx_err;
        }

        const connection_handle h{static_cast<uint16_t>(idx), slot.generation};
        if (slot.observer != nullptr)
        {
            slot.observer->on_tcp_connected(h);
        }
    }

    return core::error::ok;
}

core::error tcp6_layer::handle_connected(netif::network_interface& nif, const size_t idx,
                                         const header& seg,
                                         const std::span<const uint8_t> data) noexcept
{
    tcb& slot = m_tcbs[idx];
    const uint16_t gen = slot.generation;
    const connection_handle handle{static_cast<uint16_t>(idx), gen};

    auto send_challenge_ack = [&]() noexcept -> core::error
    {
        ++m_stats.rx_challenge_acks;
        header ack{};
        ack.src_port = slot.local_port;
        ack.dst_port = slot.remote_port;
        ack.seq_num = slot.snd_nxt;
        ack.ack_num = slot.rcv_nxt;
        ack.flags = k_flag_ack;
        ack.window = slot.rx_paused ? static_cast<uint16_t>(0U) : k_rx_window_size;
        return send_segment(nif, {slot.local_ip, slot.remote_ip}, ack, std::span<const uint8_t>{});
    };

    // RFC 5961 Section 3.2: Exact-match RST resets; in-window non-exact RST elicits challenge ACK.
    if ((seg.flags & k_flag_rst) != 0U)
    {
        if (seg.seq_num == slot.rcv_nxt)
        {
            ++m_stats.rx_resets;
            const bool notify = (slot.state != tcp_state::syn_received);
            tcp_observer* const obs = slot.observer;
            release_slot(idx);
            if (notify && obs != nullptr)
            {
                obs->on_tcp_closed(handle, core::error::not_connected);
            }
            return core::error::ok;
        }
        if (seq_gt(seg.seq_num, slot.rcv_nxt) &&
            seq_lt(seg.seq_num, slot.rcv_nxt + k_rx_window_size))
        {
            return send_challenge_ack();
        }
        return core::error::ok;
    }

    // RFC 5961 Section 4.2: SYN in a synchronized state elicits a challenge ACK and is discarded.
    if ((seg.flags & k_flag_syn) != 0U)
    {
        return send_challenge_ack();
    }

    if ((seg.flags & k_flag_ack) == 0U)
    {
        return core::error::ok;
    }

    // RFC 9293 Section 3.10.7.4 / RFC 5961 Section 5: ACK for unsent data (> snd_nxt) elicits
    // an ACK and is discarded without accepting its payload.
    if (seq_gt(seg.ack_num, slot.snd_nxt))
    {
        return send_challenge_ack();
    }

    // Complete passive handshake in SYN-RECEIVED.
    if (slot.state == tcp_state::syn_received)
    {
        if (seg.ack_num != slot.snd_nxt)
        {
            return send_challenge_ack();
        }
        slot.snd_una = seg.ack_num;
        slot.snd_wnd = seg.window;
        slot.rto_armed = false;
        slot.retransmits = 0U;
        slot.state = tcp_state::established;
        if (slot.observer != nullptr)
        {
            slot.observer->on_tcp_connected(handle);
        }
        if (lookup_handle(handle) == nullptr)
        {
            return core::error::ok;
        }
    }

    // Process ACK advancement, RTT sampling (Karn's algorithm), and NewReno cwnd growth.
    if (seq_gt(seg.ack_num, slot.snd_una) && seq_leq(seg.ack_num, slot.snd_nxt))
    {
        const uint32_t acked = seg.ack_num - slot.snd_una;
        const size_t data_acked = std::min<size_t>(acked, slot.tx_len);
        slot.tx_head = (slot.tx_head + data_acked) % k_tx_buffer_size;
        slot.tx_len -= data_acked;
        slot.snd_una = seg.ack_num;
        slot.snd_wnd = seg.window;
        slot.retransmits = 0U;

        if (slot.snd_wnd > 0U)
        {
            slot.persist_armed = false;
        }

        if (slot.rtt_timing && seq_gt(seg.ack_num, slot.rtt_seq))
        {
            if (!slot.seg_retransmitted)
            {
                const uint32_t sample_ms =
                    static_cast<uint32_t>(m_clock.now_ms() - slot.rtt_sent_ms);
                slot.rtt.update(sample_ms);
            }
            slot.rtt_timing = false;
        }
        slot.seg_retransmitted = false;
        const cc_action action = slot.cc.on_new_ack(seg.ack_num, acked);
        if (action == cc_action::fast_retransmit)
        {
            slot.snd_nxt = slot.snd_una;
            slot.fin_sent = false;
        }

        if (slot.snd_una == slot.snd_nxt)
        {
            slot.rto_armed = false;
            if (slot.state == tcp_state::fin_wait_1 && slot.fin_sent)
            {
                slot.state = tcp_state::fin_wait_2;
            }
            else if (slot.state == tcp_state::last_ack && slot.fin_sent)
            {
                release_slot(idx);
                return core::error::ok;
            }
            else if (slot.state == tcp_state::closing && slot.fin_sent)
            {
                slot.state = tcp_state::time_wait;
                slot.time_wait_deadline_ms = m_clock.now_ms() + m_cfg.time_wait_ms;
                return core::error::ok;
            }
        }
        else
        {
            slot.rto_deadline_ms = m_clock.now_ms() + slot.rtt.rto_ms();
        }
    }
    else if (seg.ack_num == slot.snd_una)
    {
        slot.snd_wnd = seg.window;
        if (slot.snd_wnd > 0U)
        {
            slot.persist_armed = false;
        }
    }

    // RFC 9293 Section 3.10.7.4: Unacceptable sequence numbers (including 0-byte zero-window
    // persist probes and keepalive probes at seq == rcv_nxt - 1) MUST elicit an immediate ACK
    // carrying current rcv_nxt and advertised window.
    const uint16_t rx_wnd = slot.rx_paused ? static_cast<uint16_t>(0U) : k_rx_window_size;
    const bool in_window = (rx_wnd == 0U) ? (seg.seq_num == slot.rcv_nxt)
                                          : (!seq_lt(seg.seq_num, slot.rcv_nxt) &&
                                             seq_lt(seg.seq_num, slot.rcv_nxt + rx_wnd));
    bool need_ack = !in_window;
    if (!data.empty())
    {
        if (slot.rx_paused)
        {
            // RFC 9293 Section 3.10.7.4: reject payload while receive window is zero and
            // re-advertise window = 0 so the peer pauses and retransmits on resume.
            need_ack = true;
        }
        else if (seg.seq_num == slot.rcv_nxt)
        {
            slot.rcv_nxt += static_cast<uint32_t>(data.size());
            need_ack = true;
            if (slot.observer != nullptr)
            {
                slot.observer->on_tcp_data(handle, data);
            }
            if (lookup_handle(handle) == nullptr)
            {
                return core::error::ok;
            }
        }
        else
        {
            need_ack = true;
        }
    }

    const bool has_fin = (seg.flags & k_flag_fin) != 0U;

    // RFC 9293 Section 3.10.7.4: Retransmitted duplicate FIN in TIME-WAIT / CLOSING / LAST-ACK
    // (seq + data.size() + 1 == rcv_nxt) MUST be re-ACKed and restart the 2MSL TIME-WAIT timer.
    if (has_fin && (seg.seq_num + static_cast<uint32_t>(data.size()) + 1U == slot.rcv_nxt))
    {
        if (slot.state == tcp_state::time_wait)
        {
            slot.time_wait_deadline_ms = m_clock.now_ms() + m_cfg.time_wait_ms;
        }
        header ack{};
        ack.src_port = slot.local_port;
        ack.dst_port = slot.remote_port;
        ack.seq_num = slot.snd_nxt;
        ack.ack_num = slot.rcv_nxt;
        ack.flags = k_flag_ack;
        ack.window = slot.rx_paused ? static_cast<uint16_t>(0U) : k_rx_window_size;
        return send_segment(nif, {slot.local_ip, slot.remote_ip}, ack, std::span<const uint8_t>{});
    }

    // Handle fresh in-order peer FIN.
    if (has_fin && (seg.seq_num + static_cast<uint32_t>(data.size()) == slot.rcv_nxt))
    {
        ++slot.rcv_nxt;

        header ack{};
        ack.src_port = slot.local_port;
        ack.dst_port = slot.remote_port;
        ack.seq_num = slot.snd_nxt;
        ack.ack_num = slot.rcv_nxt;
        ack.flags = k_flag_ack;
        ack.window = slot.rx_paused ? static_cast<uint16_t>(0U) : k_rx_window_size;
        const core::error tx_err =
            send_segment(nif, {slot.local_ip, slot.remote_ip}, ack, std::span<const uint8_t>{});
        if (tx_err != core::error::ok)
        {
            return tx_err;
        }

        if (slot.state == tcp_state::established)
        {
            slot.state = tcp_state::close_wait;
            if (slot.observer != nullptr)
            {
                slot.observer->on_tcp_closed(handle, core::error::ok);
            }
        }
        else if (slot.state == tcp_state::fin_wait_2)
        {
            slot.state = tcp_state::time_wait;
            slot.time_wait_deadline_ms = m_clock.now_ms() + m_cfg.time_wait_ms;
        }
        else if (slot.state == tcp_state::fin_wait_1)
        {
            slot.state = tcp_state::closing;
        }
        return core::error::ok;
    }

    if (need_ack)
    {
        header ack{};
        ack.src_port = slot.local_port;
        ack.dst_port = slot.remote_port;
        ack.seq_num = slot.snd_nxt;
        ack.ack_num = slot.rcv_nxt;
        ack.flags = k_flag_ack;
        ack.window = slot.rx_paused ? static_cast<uint16_t>(0U) : k_rx_window_size;
        return send_segment(nif, {slot.local_ip, slot.remote_ip}, ack, std::span<const uint8_t>{});
    }

    return flush_tx(nif, idx);
}

} // namespace charon::tcp
