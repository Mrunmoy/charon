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

inline constexpr size_t k_tx_headroom = eth::k_vlan_header_size + ipv4::k_min_header_size;

[[nodiscard]] constexpr bool is_deprecated_type(const uint8_t type) noexcept
{
    return type == static_cast<uint8_t>(message_type::source_quench) ||
           type == static_cast<uint8_t>(message_type::info_request) ||
           type == static_cast<uint8_t>(message_type::info_reply) ||
           type == static_cast<uint8_t>(message_type::address_mask_request) ||
           type == static_cast<uint8_t>(message_type::address_mask_reply);
}

[[nodiscard]] constexpr bool is_broadcast_or_multicast(const netif::ipv4_address dst,
                                                       const netif::ipv4_config& cfg) noexcept
{
    return dst.is_limited_broadcast() || dst.is_multicast() ||
           dst.is_directed_broadcast(cfg.address, cfg.netmask);
}

[[nodiscard]] ipv4::tx_params make_icmp_tx_params(const netif::network_interface& nif,
                                                  const netif::ipv4_address dst,
                                                  const size_t icmp_message_len) noexcept
{
    ipv4::tx_params params{dst, ipv4::protocol::icmp};
    if (icmp_message_len + ipv4::k_min_header_size > nif.mtu())
    {
        params.dont_fragment = false;
    }
    return params;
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
    const header req{
        static_cast<uint8_t>(message_type::echo_request), 0U, 0U, params.id, params.seq,
    };
    const core::error err = transmit_echo(nif, params.dst, req, payload);
    if (err == core::error::ok)
    {
        ++m_stats.tx_echo_requests;
    }
    return err;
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

        // Fast path: reuse inbound packet buffer in-place with O(1) RFC 1624 incremental update.
        core::error tx_err = core::error::ok;
        if (payload->headroom() >= k_tx_headroom)
        {
            const std::span<uint8_t> icmp_buf = payload->data();
            icmp_buf[0] = static_cast<uint8_t>(message_type::echo_reply);
            constexpr uint16_t k_old_word =
                static_cast<uint16_t>(static_cast<uint16_t>(message_type::echo_request) << 8U);
            constexpr uint16_t k_new_word =
                static_cast<uint16_t>(static_cast<uint16_t>(message_type::echo_reply) << 8U);
            const uint16_t csum = core::checksum_adjust(hdr.checksum, k_old_word, k_new_word);
            icmp_buf[2] = static_cast<uint8_t>((csum >> 8U) & 0xFFU);
            icmp_buf[3] = static_cast<uint8_t>(csum & 0xFFU);
            const ipv4::tx_params ip_tx = make_icmp_tx_params(nif, ip_hdr.src, icmp_buf.size());
            tx_err = m_ipv4.transmit(nif, ip_tx, std::move(payload));
            if (tx_err != core::error::ok)
            {
                ++m_stats.tx_errors;
            }
        }
        else
        {
            const header reply{
                static_cast<uint8_t>(message_type::echo_reply), 0U, 0U, hdr.id, hdr.seq,
            };
            const std::span<const uint8_t> echo_data = payload->data().subspan(k_header_size);
            tx_err = transmit_echo(nif, ip_hdr.src, reply, echo_data);
        }
        if (tx_err == core::error::ok)
        {
            ++m_stats.tx_echo_replies;
        }
        return tx_err;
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

    if (is_deprecated_type(hdr.type))
    {
        ++m_stats.rx_deprecated_ignored;
        return core::error::ok;
    }

    if (hdr.type == static_cast<uint8_t>(message_type::dest_unreachable) ||
        hdr.type == static_cast<uint8_t>(message_type::time_exceeded) ||
        hdr.type == static_cast<uint8_t>(message_type::parameter_problem))
    {
        ++m_stats.rx_errors;
        return core::error::ok;
    }

    // RFC 1122 Section 3.2.2: unknown ICMP message types MUST be silently discarded.
    ++m_stats.rx_unknown_ignored;
    return core::error::ok;
}

// ── helpers ──────────────────────────────────────────────────

core::error icmp_layer::transmit_echo(netif::network_interface& nif, const netif::ipv4_address dst,
                                      const header& msg_hdr,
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

    const core::error write_err = write_message_header(msg_hdr, lease.value()->data());
    if (write_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return write_err;
    }

    const ipv4::tx_params ip_tx = make_icmp_tx_params(nif, dst, k_header_size + echo_data.size());
    const core::error tx_err = m_ipv4.transmit(nif, ip_tx, std::move(lease.value()));
    if (tx_err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return tx_err;
    }

    return core::error::ok;
}

} // namespace charon::icmp
