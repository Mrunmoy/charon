// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/icmp/icmp_layer.hpp"

#include "charon/eth/frame.hpp"
#include "charon/ipv4/header.hpp"

#include <utility>

namespace charon::icmp
{

// ── file-local ───────────────────────────────────────────────

namespace
{

inline constexpr size_t k_tx_headroom = eth::k_header_size + ipv4::k_min_header_size;

[[nodiscard]] constexpr bool is_deprecated_type(const uint8_t type) noexcept
{
    // RFC 6633 (Source Quench = 4) and RFC 6918 (Info Req/Rep = 15/16, Addr Mask = 17/18).
    return type == static_cast<uint8_t>(message_type::source_quench) || type == 15U ||
           type == 16U || type == 17U || type == 18U;
}

[[nodiscard]] constexpr bool is_broadcast_or_multicast(const netif::ipv4_address dst,
                                                       const netif::ipv4_config& cfg) noexcept
{
    if (dst.is_limited_broadcast() || dst.is_multicast())
    {
        return true;
    }
    if (!cfg.address.is_unspecified() && !cfg.netmask.is_unspecified() &&
        (~cfg.netmask.value) > 1U && dst == cfg.address.subnet_broadcast(cfg.netmask))
    {
        return true;
    }
    return false;
}

} // namespace

// ── construction ─────────────────────────────────────────────

icmp_layer::icmp_layer(ipv4::ipv4_layer& ipv4) noexcept
    : m_ipv4(ipv4)
{
}

// ── observers ────────────────────────────────────────────────

const icmp_stats& icmp_layer::stats() const noexcept
{
    return m_stats;
}

// ── configuration ────────────────────────────────────────────

void icmp_layer::set_echo_reply_observer(echo_reply_observer* const observer) noexcept
{
    m_reply_observer = observer;
}

// ── data path ────────────────────────────────────────────────

core::error icmp_layer::send_echo_request(netif::network_interface& nif,
                                          const echo_request_params& params,
                                          const std::span<const uint8_t> payload) noexcept
{
    core::result<core::packet_lease> lease = core::acquire_packet(nif.allocator(), k_tx_headroom);
    if (!lease)
    {
        ++m_stats.tx_errors;
        return lease.err();
    }

    core::result<std::span<uint8_t>> hdr_space = lease.value()->append(k_header_size);
    if (!hdr_space)
    {
        ++m_stats.tx_errors;
        return hdr_space.err();
    }

    const core::error body_err = lease.value()->append_bytes(payload);
    if (body_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return body_err;
    }

    const header req{
        static_cast<uint8_t>(message_type::echo_request), 0U, 0U, params.id, params.seq,
    };
    const core::error write_err = write_message_header(req, lease.value()->data());
    if (write_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return write_err;
    }

    const ipv4::tx_params ip_tx{params.dst, ipv4::protocol::icmp};
    const core::error tx_err = m_ipv4.transmit(nif, ip_tx, std::move(lease.value()));
    if (tx_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return tx_err;
    }

    ++m_stats.tx_echo_requests;
    return core::error::ok;
}

// ── protocol_handler interface ───────────────────────────────

core::error icmp_layer::on_ipv4_payload(netif::network_interface& nif, const ipv4::header& ip_hdr,
                                        core::packet_lease payload) noexcept
{
    if (!payload)
    {
        ++m_stats.rx_malformed;
        return core::error::invalid_argument;
    }

    const core::result<header> parsed = parse_header(payload->data());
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

    if (is_deprecated_type(hdr.type))
    {
        ++m_stats.rx_deprecated_ignored;
        return core::error::ok;
    }

    if (hdr.type == static_cast<uint8_t>(message_type::echo_request))
    {
        if (hdr.code != 0U)
        {
            ++m_stats.rx_malformed;
            return core::error::malformed_packet;
        }
        ++m_stats.rx_echo_requests;

        // RFC 1122 Section 3.2.2.6: do not reply to broadcast/multicast Echo Requests.
        if (is_broadcast_or_multicast(ip_hdr.dst, nif.ipv4()) || ip_hdr.src.is_unspecified())
        {
            return core::error::ok;
        }

        const std::span<const uint8_t> echo_data = payload->data().subspan(k_header_size);
        return send_echo_reply(nif, ip_hdr.src, hdr, echo_data);
    }

    if (hdr.type == static_cast<uint8_t>(message_type::echo_reply))
    {
        if (hdr.code != 0U)
        {
            ++m_stats.rx_malformed;
            return core::error::malformed_packet;
        }
        ++m_stats.rx_echo_replies;

        if (m_reply_observer != nullptr)
        {
            const std::span<const uint8_t> echo_data = payload->data().subspan(k_header_size);
            m_reply_observer->on_echo_reply({ip_hdr.src, hdr.id, hdr.seq, echo_data});
        }
        return core::error::ok;
    }

    if (hdr.type == static_cast<uint8_t>(message_type::dest_unreachable) ||
        hdr.type == static_cast<uint8_t>(message_type::time_exceeded) ||
        hdr.type == static_cast<uint8_t>(message_type::parameter_problem))
    {
        ++m_stats.rx_errors;
        return core::error::ok;
    }

    return core::error::unsupported_protocol;
}

// ── helpers ──────────────────────────────────────────────────

core::error icmp_layer::send_echo_reply(netif::network_interface& nif,
                                        const netif::ipv4_address dst, const header& req_hdr,
                                        const std::span<const uint8_t> echo_data) noexcept
{
    core::result<core::packet_lease> lease = core::acquire_packet(nif.allocator(), k_tx_headroom);
    if (!lease)
    {
        ++m_stats.tx_errors;
        return lease.err();
    }

    core::result<std::span<uint8_t>> hdr_space = lease.value()->append(k_header_size);
    if (!hdr_space)
    {
        ++m_stats.tx_errors;
        return hdr_space.err();
    }

    const core::error body_err = lease.value()->append_bytes(echo_data);
    if (body_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return body_err;
    }

    const header reply{
        static_cast<uint8_t>(message_type::echo_reply), 0U, 0U, req_hdr.id, req_hdr.seq,
    };
    const core::error write_err = write_message_header(reply, lease.value()->data());
    if (write_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return write_err;
    }

    const ipv4::tx_params ip_tx{dst, ipv4::protocol::icmp};
    const core::error tx_err = m_ipv4.transmit(nif, ip_tx, std::move(lease.value()));
    if (tx_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return tx_err;
    }

    ++m_stats.tx_echo_replies;
    return core::error::ok;
}

} // namespace charon::icmp
