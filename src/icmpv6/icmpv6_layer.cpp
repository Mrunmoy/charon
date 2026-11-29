// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/icmpv6/icmpv6_layer.hpp"

#include "charon/core/byte_order.hpp"

#include <algorithm>
#include <utility>

namespace charon::icmpv6
{

namespace
{

inline constexpr size_t k_tx_headroom = eth::k_vlan_header_size + ipv6::k_header_size;

} // namespace

// ── construction ─────────────────────────────────────────────

icmpv6_layer::icmpv6_layer(const icmpv6_deps deps, const icmpv6_config config) noexcept
    : m_eth(deps.eth)
    , m_ipv6(deps.ipv6)
    , m_clock(deps.clock)
    , m_observer(deps.observer)
    , m_config(config)
{
}

// ── observers ────────────────────────────────────────────────

const icmpv6_stats& icmpv6_layer::stats() const noexcept
{
    return m_stats;
}

slaac_state icmpv6_layer::state() const noexcept
{
    return m_state;
}

// ── active operations ────────────────────────────────────────

core::error icmpv6_layer::start_slaac(netif::network_interface& nif) noexcept
{
    const netif::ipv6_address ll = netif::ipv6_address::from_eui64_link_local(nif.mac());
    netif::ipv6_config cfg = nif.ipv6();
    cfg.link_local = ll;
    cfg.link_local_valid = false;
    const core::error cfg_err = nif.set_ipv6_config(cfg);
    if (cfg_err != core::error::ok)
    {
        return cfg_err;
    }

    m_slaac_if = nif.id();
    m_state = slaac_state::probing_link_local;
    m_dad_deadline_ms = m_clock.now_ms() + static_cast<core::timestamp_ms>(m_config.dad_wait_ms);
    return send_ns(nif, ll, true);
}

core::error icmpv6_layer::send_echo_request(netif::network_interface& nif,
                                            const netif::ipv6_address& dst, const uint16_t id,
                                            const uint16_t seq,
                                            const std::span<const uint8_t> payload) noexcept
{
    ipv6::tx_params tx{};
    tx.dst = dst;
    tx.next_hdr = ipv6::next_header::icmpv6;

    const core::result<netif::ipv6_address> src = m_ipv6.select_source(nif, tx);
    if (!src)
    {
        return src.err();
    }

    core::result<core::packet_lease> lease = core::acquire_packet(nif.allocator(), k_tx_headroom);
    if (!lease)
    {
        return lease.err();
    }

    core::result<std::span<uint8_t>> body =
        lease.value()->append(k_echo_header_size + payload.size());
    if (!body)
    {
        return body.err();
    }

    std::span<uint8_t> out = body.value();
    out[0] = static_cast<uint8_t>(message_type::echo_request);
    out[1] = 0U;
    out[2] = 0U;
    out[3] = 0U;
    core::store_be16(out.subspan<4U, 2U>(), id);
    core::store_be16(out.subspan<6U, 2U>(), seq);
    if (!payload.empty())
    {
        std::copy(payload.begin(), payload.end(), out.begin() + 8);
    }

    const uint16_t csum = compute_checksum(src.value(), dst, out);
    core::store_be16(out.subspan<2U, 2U>(), csum);

    tx.src = src.value();
    const core::error err = m_ipv6.transmit(nif, tx, std::move(lease.value()));
    if (err == core::error::ok)
    {
        ++m_stats.tx_echo_requests;
    }
    return err;
}

core::error icmpv6_layer::send_router_solicitation(netif::network_interface& nif) noexcept
{
    const netif::ipv6_address dst = netif::ipv6_address::all_routers_link_local();
    ipv6::tx_params tx{};
    tx.dst = dst;
    tx.next_hdr = ipv6::next_header::icmpv6;
    tx.hop_limit = k_ndp_hop_limit;

    const core::result<netif::ipv6_address> src = m_ipv6.select_source(nif, tx);
    if (!src)
    {
        return src.err();
    }

    core::result<core::packet_lease> lease = core::acquire_packet(nif.allocator(), k_tx_headroom);
    if (!lease)
    {
        return lease.err();
    }

    // RS (8B) + SLLAO (8B) = 16 bytes.
    core::result<std::span<uint8_t>> body =
        lease.value()->append(k_rs_min_size + k_lla_option_size);
    if (!body)
    {
        return body.err();
    }

    std::span<uint8_t> out = body.value();
    std::fill(out.begin(), out.end(), 0U);
    out[0] = static_cast<uint8_t>(message_type::router_solicitation);
    const core::error opt_err = write_lla_option(ndp_option_type::source_link_layer_addr, nif.mac(),
                                                 out.subspan(k_rs_min_size, k_lla_option_size));
    if (opt_err != core::error::ok)
    {
        return opt_err;
    }

    const uint16_t csum = compute_checksum(src.value(), dst, out);
    core::store_be16(out.subspan<2U, 2U>(), csum);

    tx.src = src.value();
    const core::error err = m_ipv6.transmit(nif, tx, std::move(lease.value()));
    if (err == core::error::ok)
    {
        ++m_stats.tx_rs;
    }
    return err;
}

core::error icmpv6_layer::service(netif::network_interface& nif) noexcept
{
    const core::timestamp_ms now_ms = m_clock.now_ms();
    core::error first_err = core::error::ok;

    // Expire stale Neighbor Cache entries for this interface.
    for (cache_entry& entry : m_cache)
    {
        if (entry.occupied && entry.if_id == nif.id() &&
            core::time_reached(now_ms, entry.expires_ms))
        {
            entry.occupied = false;
        }
    }

    // Retransmit or expire pending Neighbor Solicitations (RFC 4861 MAX_MULTICAST_SOLICIT).
    for (pending_entry& p : m_pending)
    {
        if (!p.occupied || p.if_id != nif.id() || !core::time_reached(now_ms, p.next_retransmit_ms))
        {
            continue;
        }
        if (p.solicits_sent >= m_config.max_multicast_solicit)
        {
            p.packet.reset();
            p.occupied = false;
            ++m_stats.pending_expired;
            continue;
        }
        ++p.solicits_sent;
        p.next_retransmit_ms = now_ms + static_cast<core::timestamp_ms>(m_config.retrans_timer_ms);
        const core::error ns_err = send_ns(nif, p.next_hop, false);
        if (ns_err != core::error::ok && first_err == core::error::ok)
        {
            first_err = ns_err;
        }
    }

    if (nif.id() != m_slaac_if)
    {
        return first_err;
    }

    if (m_state == slaac_state::probing_link_local && core::time_reached(now_ms, m_dad_deadline_ms))
    {
        netif::ipv6_config cfg = nif.ipv6();
        cfg.link_local_valid = true;
        const core::error cfg_err = nif.set_ipv6_config(cfg);
        if (cfg_err != core::error::ok)
        {
            return cfg_err;
        }
        m_state = slaac_state::ready;
        if (m_observer != nullptr)
        {
            m_observer->on_slaac_address_ready(nif.id(), cfg.link_local);
        }
        const core::error rs_err = send_router_solicitation(nif);
        return (first_err != core::error::ok) ? first_err : rs_err;
    }

    if (m_state == slaac_state::probing_global && core::time_reached(now_ms, m_dad_deadline_ms))
    {
        netif::ipv6_config cfg = nif.ipv6();
        cfg.global_valid = true;
        const core::error cfg_err = nif.set_ipv6_config(cfg);
        if (cfg_err != core::error::ok)
        {
            return cfg_err;
        }
        m_state = slaac_state::ready;
        if (m_observer != nullptr)
        {
            m_observer->on_slaac_address_ready(nif.id(), cfg.global);
        }
    }

    return first_err;
}

// ── ipv6::neighbor_resolver interface ────────────────────────

core::result<netif::mac_address> icmpv6_layer::lookup(const core::interface_id if_id,
                                                      const netif::ipv6_address& addr) noexcept
{
    const core::timestamp_ms now_ms = m_clock.now_ms();
    for (cache_entry& entry : m_cache)
    {
        if (entry.occupied && entry.if_id == if_id && entry.addr == addr)
        {
            if (core::time_reached(now_ms, entry.expires_ms))
            {
                entry.occupied = false;
                return core::error::not_found;
            }
            entry.last_used_ms = now_ms;
            return entry.mac;
        }
    }
    return core::error::not_found;
}

core::error icmpv6_layer::resolve_or_queue(netif::network_interface& nif,
                                           const netif::ipv6_address& next_hop,
                                           core::packet_lease ipv6_packet) noexcept
{
    const bool already_pending = has_pending_entry(nif.id(), next_hop);

    pending_entry* slot = nullptr;
    for (pending_entry& entry : m_pending)
    {
        if (!entry.occupied)
        {
            slot = &entry;
            break;
        }
    }
    if (slot == nullptr)
    {
        return core::error::queue_full;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();
    slot->occupied = true;
    slot->if_id = nif.id();
    slot->next_hop = next_hop;
    slot->packet = std::move(ipv6_packet);
    slot->solicits_sent = 1U;
    slot->next_retransmit_ms = now_ms + static_cast<core::timestamp_ms>(m_config.retrans_timer_ms);

    if (already_pending)
    {
        return core::error::ok;
    }

    const core::error ns_err = send_ns(nif, next_hop, false);
    if (ns_err != core::error::ok)
    {
        slot->packet.reset();
        slot->occupied = false;
    }
    return ns_err;
}

// ── ipv6::protocol_handler interface ─────────────────────────

core::error icmpv6_layer::on_ipv6_payload(netif::network_interface& nif, const ipv6::header& hdr,
                                          core::packet_lease payload) noexcept
{
    if (!payload)
    {
        ++m_stats.rx_malformed;
        return core::error::invalid_argument;
    }

    const std::span<const uint8_t> msg = payload->data();
    const core::result<header> parsed = parse_header(msg);
    if (!parsed)
    {
        ++m_stats.rx_malformed;
        return parsed.err();
    }

    if (!verify_checksum(hdr.src, hdr.dst, msg))
    {
        ++m_stats.rx_bad_checksum;
        return core::error::bad_checksum;
    }

    const uint8_t type = parsed.value().type;
    const uint8_t code = parsed.value().code;

    if (type == static_cast<uint8_t>(message_type::echo_request))
    {
        if (code != 0U || msg.size() < k_echo_header_size)
        {
            ++m_stats.rx_malformed;
            return core::error::malformed_packet;
        }
        return handle_echo_request(nif, hdr, msg);
    }

    if (type == static_cast<uint8_t>(message_type::echo_reply))
    {
        if (code != 0U || msg.size() < k_echo_header_size)
        {
            ++m_stats.rx_malformed;
            return core::error::malformed_packet;
        }
        ++m_stats.rx_echo_replies;
        if (m_observer != nullptr)
        {
            const uint16_t id = core::load_be16(msg.subspan<4U, 2U>());
            const uint16_t seq = core::load_be16(msg.subspan<6U, 2U>());
            m_observer->on_echo_reply(hdr.src, id, seq, msg.subspan(k_echo_header_size));
        }
        return core::error::ok;
    }

    if (type == static_cast<uint8_t>(message_type::neighbor_solicitation))
    {
        if (hdr.hop_limit != k_ndp_hop_limit || code != 0U || msg.size() < k_ns_na_min_size)
        {
            ++m_stats.rx_malformed;
            return core::error::malformed_packet;
        }
        return handle_ns(nif, hdr, msg);
    }

    if (type == static_cast<uint8_t>(message_type::neighbor_advertisement))
    {
        if (hdr.hop_limit != k_ndp_hop_limit || code != 0U || msg.size() < k_ns_na_min_size)
        {
            ++m_stats.rx_malformed;
            return core::error::malformed_packet;
        }
        return handle_na(nif, hdr, msg);
    }

    if (type == static_cast<uint8_t>(message_type::router_advertisement))
    {
        if (hdr.hop_limit != k_ndp_hop_limit || code != 0U || msg.size() < k_ra_min_size ||
            !hdr.src.is_link_local())
        {
            ++m_stats.rx_malformed;
            return core::error::malformed_packet;
        }
        return handle_ra(nif, hdr, msg);
    }

    return core::error::ok;
}

// ── message handlers ─────────────────────────────────────────

core::error icmpv6_layer::handle_echo_request(netif::network_interface& nif,
                                              const ipv6::header& hdr,
                                              const std::span<const uint8_t> msg) noexcept
{
    if (hdr.src.is_unspecified())
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }
    ++m_stats.rx_echo_requests;

    ipv6::tx_params tx{};
    tx.dst = hdr.src;
    tx.next_hdr = ipv6::next_header::icmpv6;
    if (!hdr.dst.is_multicast())
    {
        tx.src = hdr.dst;
    }

    const core::result<netif::ipv6_address> src = m_ipv6.select_source(nif, tx);
    if (!src)
    {
        return src.err();
    }

    core::result<core::packet_lease> lease = core::acquire_packet(nif.allocator(), k_tx_headroom);
    if (!lease)
    {
        return lease.err();
    }

    core::result<std::span<uint8_t>> body = lease.value()->append(msg.size());
    if (!body)
    {
        return body.err();
    }

    std::span<uint8_t> out = body.value();
    std::copy(msg.begin(), msg.end(), out.begin());
    out[0] = static_cast<uint8_t>(message_type::echo_reply);
    out[1] = 0U;
    out[2] = 0U;
    out[3] = 0U;
    const uint16_t csum = compute_checksum(src.value(), hdr.src, out);
    core::store_be16(out.subspan<2U, 2U>(), csum);

    tx.src = src.value();
    const core::error err = m_ipv6.transmit(nif, tx, std::move(lease.value()));
    if (err == core::error::ok)
    {
        ++m_stats.tx_echo_replies;
    }
    return err;
}

core::error icmpv6_layer::handle_ns(netif::network_interface& nif, const ipv6::header& hdr,
                                    const std::span<const uint8_t> msg) noexcept
{
    netif::ipv6_address target{};
    std::copy_n(msg.begin() + 8, 16, target.octets.begin());
    // RFC 4861 Section 7.1.1: Target Address MUST NOT be a multicast address.
    if (target.is_multicast())
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    const core::result<ndp_options> opts = parse_ndp_options(msg.subspan(k_ns_na_min_size));
    if (!opts)
    {
        ++m_stats.rx_malformed;
        return opts.err();
    }

    // RFC 4861 Section 7.1.1: If IP source is ::, SLLAO MUST NOT be included and destination MUST
    // be a solicited-node multicast address.
    if (hdr.src.is_unspecified() &&
        (opts.value().has_sllao || !hdr.dst.is_solicited_node_multicast()))
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    ++m_stats.rx_ns;

    const netif::ipv6_config& cfg = nif.ipv6();
    const bool target_is_tentative =
        (!cfg.link_local_valid && !cfg.link_local.is_unspecified() && target == cfg.link_local) ||
        (!cfg.global_valid && !cfg.global.is_unspecified() && target == cfg.global);

    // RFC 4862 Section 5.4.3: An NS targeting a tentative address indicates a duplicate ONLY when
    // IP source is ::; unicast-sourced NS for a tentative address MUST be silently discarded.
    if (target_is_tentative)
    {
        if (hdr.src.is_unspecified())
        {
            return handle_dad_conflict(nif, target);
        }
        return core::error::ok;
    }

    // Learn sender's link-layer address when source is unicast and SLLAO is present.
    if (!hdr.src.is_unspecified() && opts.value().has_sllao)
    {
        const core::error upd_err = update_cache_and_flush(nif, hdr.src, opts.value().sllao, true);
        if (upd_err != core::error::ok)
        {
            return upd_err;
        }
    }

    // Reply with NA if target matches one of our valid addresses.
    const bool matches_ll = cfg.link_local_valid && target == cfg.link_local;
    const bool matches_global = cfg.global_valid && target == cfg.global;
    if (!matches_ll && !matches_global)
    {
        return core::error::ok;
    }

    // RFC 4861 Section 7.2.4: If source is :: (peer DAD probe), respond to all-nodes multicast
    // with S=0; otherwise respond unicast to hdr.src with S=1.
    if (hdr.src.is_unspecified())
    {
        return send_na(nif, netif::ipv6_address::all_nodes_link_local(), target, false);
    }
    return send_na(nif, hdr.src, target, true);
}

core::error icmpv6_layer::handle_na(netif::network_interface& nif, const ipv6::header& hdr,
                                    const std::span<const uint8_t> msg) noexcept
{
    const uint32_t flags = core::load_be32(msg.subspan<4U, 4U>());
    const bool solicited = (flags & k_na_flag_solicited) != 0U;
    const bool override_flag = (flags & k_na_flag_override) != 0U;

    netif::ipv6_address target{};
    std::copy_n(msg.begin() + 8, 16, target.octets.begin());

    // RFC 4861 Section 7.1.2: Target MUST NOT be multicast; if dst is multicast, S MUST be 0.
    if (target.is_multicast() || (hdr.dst.is_multicast() && solicited))
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    const core::result<ndp_options> opts = parse_ndp_options(msg.subspan(k_ns_na_min_size));
    if (!opts)
    {
        ++m_stats.rx_malformed;
        return opts.err();
    }

    ++m_stats.rx_na;

    const netif::ipv6_config& cfg = nif.ipv6();
    if ((!cfg.link_local_valid && !cfg.link_local.is_unspecified() && target == cfg.link_local) ||
        (!cfg.global_valid && !cfg.global.is_unspecified() && target == cfg.global))
    {
        return handle_dad_conflict(nif, target);
    }

    // RFC 4861 Section 7.2.5: Ignore NA if no Neighbor Cache entry or pending resolution exists.
    if (opts.value().has_tllao &&
        (has_cache_entry(nif.id(), target) || has_pending_entry(nif.id(), target)))
    {
        return update_cache_and_flush(nif, target, opts.value().tllao, override_flag);
    }

    return core::error::ok;
}

core::error icmpv6_layer::handle_ra(netif::network_interface& nif, const ipv6::header& hdr,
                                    const std::span<const uint8_t> msg) noexcept
{
    const core::result<ndp_options> opts = parse_ndp_options(msg.subspan(k_ra_min_size));
    if (!opts)
    {
        ++m_stats.rx_malformed;
        return opts.err();
    }

    ++m_stats.rx_ra;

    if (opts.value().has_sllao)
    {
        const core::error upd_err = update_cache_and_flush(nif, hdr.src, opts.value().sllao, true);
        if (upd_err != core::error::ok)
        {
            return upd_err;
        }
    }

    const uint16_t router_lifetime = core::load_be16(msg.subspan<6U, 2U>());
    netif::ipv6_config cfg = nif.ipv6();
    bool cfg_changed = false;

    // RFC 4861 Section 6.3.4: Router Lifetime == 0 removes this router as default gateway.
    if (router_lifetime == 0U)
    {
        if (cfg.gateway == hdr.src)
        {
            cfg.gateway = netif::ipv6_address::unspecified();
            cfg_changed = true;
        }
    }
    else if (cfg.gateway != hdr.src)
    {
        cfg.gateway = hdr.src;
        cfg_changed = true;
    }

    bool start_global_dad = false;
    netif::ipv6_address new_global{};

    if (opts.value().has_prefix_info && cfg.link_local_valid && !cfg.link_local.is_unspecified())
    {
        const prefix_info_option& pio = opts.value().prefix_info;
        // RFC 4862 Section 5.5.3: Autonomous /64 prefix with preferred <= valid and valid > 0.
        if (pio.autonomous && pio.prefix_len == 64U && pio.valid_lifetime > 0U &&
            pio.preferred_lifetime <= pio.valid_lifetime && !pio.prefix.is_link_local() &&
            !pio.prefix.is_multicast() && !pio.prefix.is_unspecified())
        {
            std::copy_n(pio.prefix.octets.begin(), 8, new_global.octets.begin());
            std::copy_n(cfg.link_local.octets.begin() + 8, 8, new_global.octets.begin() + 8);
            if (cfg.global != new_global)
            {
                cfg.global = new_global;
                cfg.prefix_len = 64U;
                cfg.global_valid = false;
                cfg_changed = true;
                start_global_dad = true;
            }
        }
    }

    if (cfg_changed)
    {
        const core::error cfg_err = nif.set_ipv6_config(cfg);
        if (cfg_err != core::error::ok)
        {
            return cfg_err;
        }
    }

    if (start_global_dad)
    {
        m_slaac_if = nif.id();
        m_state = slaac_state::probing_global;
        m_dad_deadline_ms =
            m_clock.now_ms() + static_cast<core::timestamp_ms>(m_config.dad_wait_ms);
        return send_ns(nif, new_global, true);
    }

    return core::error::ok;
}

// ── TX helpers ───────────────────────────────────────────────

core::error icmpv6_layer::send_ns(netif::network_interface& nif, const netif::ipv6_address& target,
                                  const bool dad_probe) noexcept
{
    const netif::ipv6_address dst = target.solicited_node_multicast();
    ipv6::tx_params tx{};
    tx.dst = dst;
    tx.next_hdr = ipv6::next_header::icmpv6;
    tx.hop_limit = k_ndp_hop_limit;
    tx.allow_unspecified_src = dad_probe;

    const core::result<netif::ipv6_address> src = m_ipv6.select_source(nif, tx);
    if (!src)
    {
        return src.err();
    }

    core::result<core::packet_lease> lease = core::acquire_packet(nif.allocator(), k_tx_headroom);
    if (!lease)
    {
        return lease.err();
    }

    // RFC 4861 Section 4.3: DAD NS (src == ::) MUST NOT include SLLAO.
    const size_t msg_len = dad_probe ? k_ns_na_min_size : (k_ns_na_min_size + k_lla_option_size);
    core::result<std::span<uint8_t>> body = lease.value()->append(msg_len);
    if (!body)
    {
        return body.err();
    }

    std::span<uint8_t> out = body.value();
    std::fill(out.begin(), out.end(), 0U);
    out[0] = static_cast<uint8_t>(message_type::neighbor_solicitation);
    std::copy_n(target.octets.begin(), 16, out.begin() + 8);

    if (!dad_probe)
    {
        const core::error opt_err =
            write_lla_option(ndp_option_type::source_link_layer_addr, nif.mac(),
                             out.subspan(k_ns_na_min_size, k_lla_option_size));
        if (opt_err != core::error::ok)
        {
            return opt_err;
        }
    }

    const uint16_t csum = compute_checksum(src.value(), dst, out);
    core::store_be16(out.subspan<2U, 2U>(), csum);

    tx.src = src.value();
    const core::error err = m_ipv6.transmit(nif, tx, std::move(lease.value()));
    if (err == core::error::ok)
    {
        ++m_stats.tx_ns;
    }
    return err;
}

core::error icmpv6_layer::send_na(netif::network_interface& nif, const netif::ipv6_address& dst,
                                  const netif::ipv6_address& target, const bool solicited) noexcept
{
    ipv6::tx_params tx{};
    tx.dst = dst;
    tx.src = target;
    tx.next_hdr = ipv6::next_header::icmpv6;
    tx.hop_limit = k_ndp_hop_limit;

    core::result<core::packet_lease> lease = core::acquire_packet(nif.allocator(), k_tx_headroom);
    if (!lease)
    {
        return lease.err();
    }

    // NA (24B) + TLLAO (8B) = 32 bytes.
    core::result<std::span<uint8_t>> body =
        lease.value()->append(k_ns_na_min_size + k_lla_option_size);
    if (!body)
    {
        return body.err();
    }

    std::span<uint8_t> out = body.value();
    std::fill(out.begin(), out.end(), 0U);
    out[0] = static_cast<uint8_t>(message_type::neighbor_advertisement);
    const uint32_t flags = k_na_flag_override | (solicited ? k_na_flag_solicited : 0U);
    core::store_be32(out.subspan<4U, 4U>(), flags);
    std::copy_n(target.octets.begin(), 16, out.begin() + 8);

    const core::error opt_err = write_lla_option(ndp_option_type::target_link_layer_addr, nif.mac(),
                                                 out.subspan(k_ns_na_min_size, k_lla_option_size));
    if (opt_err != core::error::ok)
    {
        return opt_err;
    }

    const uint16_t csum = compute_checksum(target, dst, out);
    core::store_be16(out.subspan<2U, 2U>(), csum);

    const core::error err = m_ipv6.transmit(nif, tx, std::move(lease.value()));
    if (err == core::error::ok)
    {
        ++m_stats.tx_na;
    }
    return err;
}

core::error icmpv6_layer::update_cache_and_flush(netif::network_interface& nif,
                                                 const netif::ipv6_address& addr,
                                                 const netif::mac_address mac,
                                                 const bool allow_override) noexcept
{
    const core::timestamp_ms now_ms = m_clock.now_ms();
    const core::timestamp_ms expires =
        now_ms + static_cast<core::timestamp_ms>(m_config.reachable_time_ms);

    cache_entry* target_slot = nullptr;
    cache_entry* free_slot = nullptr;
    cache_entry* lru_slot = nullptr;

    for (cache_entry& entry : m_cache)
    {
        if (entry.occupied && entry.if_id == nif.id() && entry.addr == addr)
        {
            target_slot = &entry;
            break;
        }
        if (!entry.occupied && free_slot == nullptr)
        {
            free_slot = &entry;
        }
        if (entry.occupied && (lru_slot == nullptr ||
                               !core::time_reached(entry.last_used_ms, lru_slot->last_used_ms)))
        {
            lru_slot = &entry;
        }
    }

    const bool is_existing = (target_slot != nullptr);
    if (!is_existing)
    {
        target_slot = (free_slot != nullptr) ? free_slot : lru_slot;
    }

    if (!is_existing || allow_override)
    {
        target_slot->occupied = true;
        target_slot->if_id = nif.id();
        target_slot->addr = addr;
        target_slot->mac = mac;
        target_slot->expires_ms = expires;
        target_slot->last_used_ms = now_ms;
    }

    const netif::mac_address resolved_mac = target_slot->mac;

    // Flush any queued IPv6 packets waiting on this neighbor.
    core::error first_err = core::error::ok;
    for (pending_entry& p : m_pending)
    {
        if (p.occupied && p.if_id == nif.id() && p.next_hop == addr)
        {
            core::packet_lease pkt = std::move(p.packet);
            p.occupied = false;
            const core::error tx_err =
                m_eth.transmit(nif, {resolved_mac, eth::ethertype::ipv6}, std::move(pkt));
            if (tx_err != core::error::ok && first_err == core::error::ok)
            {
                first_err = tx_err;
            }
        }
    }
    return first_err;
}

bool icmpv6_layer::has_cache_entry(const core::interface_id if_id,
                                   const netif::ipv6_address& addr) const noexcept
{
    for (const cache_entry& entry : m_cache)
    {
        if (entry.occupied && entry.if_id == if_id && entry.addr == addr)
        {
            return true;
        }
    }
    return false;
}

bool icmpv6_layer::has_pending_entry(const core::interface_id if_id,
                                     const netif::ipv6_address& addr) const noexcept
{
    for (const pending_entry& entry : m_pending)
    {
        if (entry.occupied && entry.if_id == if_id && entry.next_hop == addr)
        {
            return true;
        }
    }
    return false;
}

core::error icmpv6_layer::handle_dad_conflict(netif::network_interface& nif,
                                              const netif::ipv6_address& target) noexcept
{
    netif::ipv6_config cfg = nif.ipv6();
    if (cfg.link_local == target)
    {
        cfg.link_local = netif::ipv6_address::unspecified();
        cfg.link_local_valid = false;
    }
    if (cfg.global == target)
    {
        cfg.global = netif::ipv6_address::unspecified();
        cfg.global_valid = false;
    }

    const core::error cfg_err = nif.set_ipv6_config(cfg);
    if (cfg_err != core::error::ok)
    {
        return cfg_err;
    }

    ++m_stats.dad_conflicts;
    if (nif.id() == m_slaac_if)
    {
        m_state = slaac_state::conflict;
    }
    if (m_observer != nullptr)
    {
        m_observer->on_dad_conflict(nif.id(), target);
    }
    return core::error::ok;
}

} // namespace charon::icmpv6
