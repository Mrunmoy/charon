// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/udp/udp_layer.hpp"

#include "charon/eth/frame.hpp"

#include <algorithm>
#include <utility>

namespace charon::udp
{

// ── file-local ───────────────────────────────────────────────

namespace
{

inline constexpr size_t k_tx_headroom =
    eth::k_vlan_header_size + ipv4::k_min_header_size + k_header_size;
inline constexpr uint32_t k_ephemeral_span =
    static_cast<uint32_t>(k_ephemeral_port_max - k_ephemeral_port_min) + 1U;

[[nodiscard]] constexpr bool is_valid(const send_params& params) noexcept
{
    return params.src_port != 0U && params.dst_port != 0U && !params.dst_ip.is_unspecified();
}

} // namespace

// ── construction ─────────────────────────────────────────────

udp_layer::udp_layer(const udp_deps deps) noexcept
    : m_ipv4(deps.ipv4)
    , m_entropy(deps.entropy)
{
}

// ── observers ────────────────────────────────────────────────

const udp_stats& udp_layer::stats() const noexcept
{
    return m_stats;
}

size_t udp_layer::bound_count() const noexcept
{
    return static_cast<size_t>(m_bound_count);
}

// ── endpoint management ──────────────────────────────────────

core::result<uint16_t> udp_layer::bind(const bind_params& params) noexcept
{
    if (params.local_port != 0U && is_bound(params.local_port, params.local_ip))
    {
        return core::error::already_exists;
    }

    // Reserve a free slot before allocating an ephemeral port so table_full never shifts state.
    size_t slot_idx = k_max_endpoints;
    for (size_t i = 0U; i < k_max_endpoints; ++i)
    {
        if (m_endpoints[i].observer == nullptr)
        {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx == k_max_endpoints)
    {
        return core::error::table_full;
    }

    uint16_t port = params.local_port;
    if (port == 0U)
    {
        const core::result<uint16_t> eph = allocate_ephemeral_port();
        if (!eph)
        {
            return eph.err();
        }
        port = eph.value();
    }

    endpoint_entry& slot = m_endpoints[slot_idx];
    slot.local_port = port;
    slot.local_ip = params.local_ip;
    slot.observer = &params.observer;
    ++m_bound_count;
    if (!params.local_ip.is_unspecified())
    {
        ++m_exact_ip_count;
    }
    if (m_bound_count == 1U)
    {
        m_single_idx = static_cast<uint8_t>(slot_idx);
    }
    const uint8_t next_limit = static_cast<uint8_t>(slot_idx + 1U);
    if (next_limit > m_active_limit)
    {
        m_active_limit = next_limit;
    }
    return port;
}

core::error udp_layer::unbind(const uint16_t local_port,
                              const netif::ipv4_address local_ip) noexcept
{
    if (local_port == 0U)
    {
        return core::error::invalid_argument;
    }
    for (size_t i = 0U; i < m_active_limit; ++i)
    {
        endpoint_entry& entry = m_endpoints[i];
        if (entry.observer != nullptr && entry.local_port == local_port &&
            entry.local_ip == local_ip)
        {
            entry.local_port = 0U;
            entry.local_ip = netif::ipv4_address::any();
            entry.observer = nullptr;
            --m_bound_count;
            if (!local_ip.is_unspecified())
            {
                --m_exact_ip_count;
            }
            uint8_t new_limit = 0U;
            uint8_t last_idx = 0U;
            for (size_t j = 0U; j < m_active_limit; ++j)
            {
                if (m_endpoints[j].observer != nullptr)
                {
                    last_idx = static_cast<uint8_t>(j);
                    new_limit = static_cast<uint8_t>(j + 1U);
                }
            }
            m_active_limit = new_limit;
            m_single_idx = last_idx;
            return core::error::ok;
        }
    }
    return core::error::not_found;
}

// ── transmission ─────────────────────────────────────────────

core::error udp_layer::send(netif::network_interface& nif, const send_params& params,
                            const std::span<const uint8_t> payload) noexcept
{
    if (!is_valid(params))
    {
        ++m_stats.tx_errors;
        return core::error::invalid_argument;
    }

    core::result<core::packet_lease> lease = core::acquire_packet(nif.allocator(), k_tx_headroom);
    if (!lease)
    {
        ++m_stats.tx_errors;
        return lease.err();
    }

    if (!payload.empty())
    {
        core::result<std::span<uint8_t>> dst = lease.value()->append(payload.size());
        if (!dst)
        {
            ++m_stats.tx_errors;
            return dst.err();
        }
        std::copy(payload.begin(), payload.end(), dst.value().begin());
    }

    return send_buffer(nif, params, std::move(lease.value()));
}

core::error udp_layer::send_buffer(netif::network_interface& nif, const send_params& params,
                                   core::packet_lease payload) noexcept
{
    if (!payload || !is_valid(params))
    {
        ++m_stats.tx_errors;
        return core::error::invalid_argument;
    }

    const core::result<std::span<uint8_t>> hdr_span = payload->prepend(k_header_size);
    if (!hdr_span)
    {
        ++m_stats.tx_errors;
        return hdr_span.err();
    }

    const port_pair ports{params.src_port, params.dst_port};
    const ipv4_endpoints endpoints{nif.ipv4().address, params.dst_ip};
    const core::error write_err = write_segment_header(ports, endpoints, payload->data());
    if (write_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return write_err;
    }

    const ipv4::tx_params ip_tx{
        params.dst_ip, ipv4::protocol::udp, params.ttl, 0U, params.dont_fragment,
    };
    const core::error tx_err = m_ipv4.transmit(nif, ip_tx, std::move(payload));
    if (tx_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return tx_err;
    }

    ++m_stats.tx_sent;
    return core::error::ok;
}

// ── ipv4::protocol_handler interface ─────────────────────────

core::error udp_layer::on_ipv4_payload(netif::network_interface& nif, const ipv4::header& ip_hdr,
                                       core::packet_lease payload) noexcept
{
    if (!payload)
    {
        ++m_stats.rx_malformed;
        return core::error::invalid_argument;
    }

    const ipv4_endpoints endpoints{ip_hdr.src, ip_hdr.dst};
    const core::result<header> parsed = parse_header(endpoints, payload->data());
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
    if (hdr.dst_port == 0U)
    {
        ++m_stats.rx_malformed;
        return core::error::malformed_packet;
    }

    const core::error trim_err = payload->trim(hdr.length);
    if (trim_err != core::error::ok)
    {
        ++m_stats.rx_malformed;
        return trim_err;
    }

    const core::error pull_err = payload->pull(k_header_size);
    if (pull_err != core::error::ok)
    {
        ++m_stats.rx_malformed;
        return pull_err;
    }

    datagram_observer* observer = find_observer(hdr.dst_port, ip_hdr.dst);
    if (observer == nullptr)
    {
        ++m_stats.rx_no_port;
        return core::error::ok;
    }

    ++m_stats.rx_delivered;
    const datagram_info info{nif, ip_hdr.src, ip_hdr.dst, hdr.src_port, hdr.dst_port};
    observer->on_udp_datagram(info, payload->data());
    return core::error::ok;
}

// ── helpers ──────────────────────────────────────────────────

bool udp_layer::is_bound(const uint16_t port, const netif::ipv4_address local_ip) const noexcept
{
    for (const endpoint_entry& entry : m_endpoints)
    {
        if (entry.observer != nullptr && entry.local_port == port && entry.local_ip == local_ip)
        {
            return true;
        }
    }
    return false;
}

bool udp_layer::is_port_in_use(const uint16_t port) const noexcept
{
    for (const endpoint_entry& entry : m_endpoints)
    {
        if (entry.observer != nullptr && entry.local_port == port)
        {
            return true;
        }
    }
    return false;
}

core::result<uint16_t> udp_layer::allocate_ephemeral_port() noexcept
{
    uint16_t candidate = m_next_ephemeral;
    if (m_entropy != nullptr)
    {
        uint32_t rnd = 0U;
        if (m_entropy->next_u32(rnd) == core::error::ok)
        {
            candidate = static_cast<uint16_t>(k_ephemeral_port_min + (rnd % k_ephemeral_span));
        }
        else
        {
            // Keep UDP usable on embedded targets if an entropy source transiently fails,
            // while surfacing the degradation via udp_stats::entropy_failures.
            ++m_stats.entropy_failures;
        }
    }

    for (uint32_t attempt = 0U; attempt < k_ephemeral_span; ++attempt)
    {
        if (!is_port_in_use(candidate))
        {
            m_next_ephemeral = (candidate == k_ephemeral_port_max)
                                   ? k_ephemeral_port_min
                                   : static_cast<uint16_t>(candidate + 1U);
            return candidate;
        }
        candidate = (candidate == k_ephemeral_port_max) ? k_ephemeral_port_min
                                                        : static_cast<uint16_t>(candidate + 1U);
    }
    return core::error::table_full;
}

datagram_observer* udp_layer::find_observer(const uint16_t dst_port,
                                            const netif::ipv4_address dst_ip) const noexcept
{
    if (m_bound_count == 0U)
    {
        return nullptr;
    }
    if (m_bound_count == 1U)
    {
        const endpoint_entry& only = m_endpoints[m_single_idx];
        if (only.local_port == dst_port &&
            (only.local_ip == dst_ip || only.local_ip.is_unspecified()))
        {
            return only.observer;
        }
        return nullptr;
    }

    datagram_observer* wildcard = nullptr;
    for (size_t i = 0U; i < m_active_limit; ++i)
    {
        const endpoint_entry& entry = m_endpoints[i];
        if (entry.observer == nullptr || entry.local_port != dst_port)
        {
            continue;
        }
        if (entry.local_ip == dst_ip)
        {
            return entry.observer;
        }
        if (entry.local_ip.is_unspecified())
        {
            if (m_exact_ip_count == 0U)
            {
                return entry.observer;
            }
            wildcard = entry.observer;
        }
    }
    return wildcard;
}

} // namespace charon::udp
