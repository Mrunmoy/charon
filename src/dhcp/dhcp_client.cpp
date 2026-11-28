// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/dhcp/dhcp_client.hpp"

#include <algorithm>
#include <array>
#include <limits>

namespace charon::dhcp
{

// ── file-local ───────────────────────────────────────────────

namespace
{

inline constexpr uint64_t k_min_renew_rebind_retry_ms = 60000ULL;

[[nodiscard]] constexpr bool is_valid_config(const dhcp_config& cfg) noexcept
{
    return cfg.initial_retry_ms > 0U && cfg.initial_retry_ms <= cfg.max_retry_ms &&
           cfg.max_request_retries > 0U;
}

[[nodiscard]] constexpr uint32_t clamp_backoff(const uint32_t current,
                                               const uint32_t max_ms) noexcept
{
    if (current >= max_ms)
    {
        return max_ms;
    }
    return (current > (max_ms / 2U)) ? max_ms : (current * 2U);
}

// RFC 2131 Section 4.4.5: Wait half the remaining time until T2/expiry, down to a 60 s floor.
[[nodiscard]] constexpr core::timestamp_ms
next_renew_retry_ms(const core::timestamp_ms now_ms, const core::timestamp_ms deadline_ms) noexcept
{
    const uint64_t remaining = (deadline_ms > now_ms) ? (deadline_ms - now_ms) : 0ULL;
    const uint64_t delay = std::max<uint64_t>(k_min_renew_rebind_retry_ms, remaining / 2U);
    return now_ms + delay;
}

} // namespace

// ── construction ─────────────────────────────────────────────

dhcp_client::dhcp_client(const dhcp_deps deps, const dhcp_config cfg) noexcept
    : m_udp(deps.udp)
    , m_clock(deps.clock)
    , m_entropy(deps.entropy)
    , m_config(cfg)
{
}

// ── observers ────────────────────────────────────────────────

dhcp_state dhcp_client::state() const noexcept
{
    return m_state;
}

uint32_t dhcp_client::xid() const noexcept
{
    return m_xid;
}

const lease_info& dhcp_client::lease() const noexcept
{
    return m_lease;
}

const dhcp_stats& dhcp_client::stats() const noexcept
{
    return m_stats;
}

// ── lifecycle ────────────────────────────────────────────────

core::error dhcp_client::start(netif::network_interface& nif,
                               dhcp_observer* const observer) noexcept
{
    if (!is_valid_config(m_config))
    {
        return core::error::invalid_argument;
    }

    if (!m_port_bound)
    {
        const core::result<uint16_t> bound =
            m_udp.bind({k_client_port, netif::ipv4_address::any(), *this});
        if (!bound)
        {
            return bound.err();
        }
        m_port_bound = true;
    }

    m_if_id = nif.id();
    m_observer = observer;
    m_lease = {};
    return enter_selecting(nif, m_clock.now_ms());
}

core::error dhcp_client::stop() noexcept
{
    m_state = dhcp_state::idle;
    m_observer = nullptr;
    m_lease = {};
    m_offered_ip = {};
    m_offered_server = {};
    if (m_port_bound)
    {
        const core::error err = m_udp.unbind(k_client_port, netif::ipv4_address::any());
        m_port_bound = false;
        return err;
    }
    return core::error::ok;
}

core::error dhcp_client::release(netif::network_interface& nif) noexcept
{
    if (m_state != dhcp_state::bound && m_state != dhcp_state::renewing &&
        m_state != dhcp_state::rebinding)
    {
        return core::error::invalid_state;
    }

    const build_params rel{
        .type = message_type::release,
        .xid = next_xid(),
        .secs = 0U,
        .flags = 0U,
        .client_mac = nif.mac(),
        .ciaddr = m_lease.address,
        .server_id = m_lease.server_id,
        .include_prl = false,
    };
    const core::error tx_err = send_dhcp(nif, m_lease.server_id, rel);
    if (tx_err == core::error::ok)
    {
        ++m_stats.tx_release;
    }

    const core::error cfg_err = clear_interface_ip(nif);
    const core::error stop_err = stop();
    if (tx_err != core::error::ok)
    {
        return tx_err;
    }
    if (cfg_err != core::error::ok)
    {
        return cfg_err;
    }
    return stop_err;
}

core::error dhcp_client::decline(netif::network_interface& nif) noexcept
{
    if (m_state != dhcp_state::bound && m_state != dhcp_state::requesting)
    {
        return core::error::invalid_state;
    }

    const netif::ipv4_address bad_ip =
        (m_state == dhcp_state::bound) ? m_lease.address : m_offered_ip;
    const netif::ipv4_address srv_ip =
        (m_state == dhcp_state::bound) ? m_lease.server_id : m_offered_server;

    const build_params dec{
        .type = message_type::decline,
        .xid = m_xid,
        .secs = 0U,
        .flags = 0U,
        .client_mac = nif.mac(),
        .requested_ip = bad_ip,
        .server_id = srv_ip,
        .include_prl = false,
    };
    const core::error tx_err = send_dhcp(nif, netif::ipv4_address::broadcast(), dec);
    if (tx_err == core::error::ok)
    {
        ++m_stats.tx_decline;
    }

    const core::error cfg_err = clear_interface_ip(nif);
    m_lease = {};

    // RFC 2131 Section 3.1.5: Wait at least 10 s (decline_backoff_ms) before restarting discovery.
    const core::timestamp_ms now_ms = m_clock.now_ms();
    m_state = dhcp_state::selecting;
    m_xid = next_xid();
    m_start_ms = now_ms;
    m_offered_ip = {};
    m_offered_server = {};
    m_request_retries = 0U;
    m_backoff_ms = m_config.initial_retry_ms;
    m_retry_ms = now_ms + static_cast<core::timestamp_ms>(m_config.decline_backoff_ms);

    if (tx_err != core::error::ok)
    {
        return tx_err;
    }
    return cfg_err;
}

core::error dhcp_client::service(netif::network_interface& nif) noexcept
{
    if (m_state == dhcp_state::idle || nif.id() != m_if_id)
    {
        return core::error::ok;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();

    if (m_state == dhcp_state::selecting)
    {
        if (!core::time_reached(now_ms, m_retry_ms))
        {
            return core::error::ok;
        }
        const build_params disc{
            .type = message_type::discover,
            .xid = m_xid,
            .secs = elapsed_secs(now_ms),
            .flags = k_flag_broadcast,
            .client_mac = nif.mac(),
            .include_prl = true,
        };
        const core::error tx_err = send_dhcp(nif, netif::ipv4_address::broadcast(), disc);
        if (tx_err != core::error::ok)
        {
            return tx_err;
        }
        ++m_stats.tx_discover;
        m_backoff_ms = clamp_backoff(m_backoff_ms, m_config.max_retry_ms);
        m_retry_ms = now_ms + static_cast<core::timestamp_ms>(m_backoff_ms);
        return core::error::ok;
    }

    if (m_state == dhcp_state::requesting)
    {
        if (!core::time_reached(now_ms, m_retry_ms))
        {
            return core::error::ok;
        }
        if (m_request_retries >= m_config.max_request_retries)
        {
            return enter_selecting(nif, now_ms);
        }
        const build_params req{
            .type = message_type::request,
            .xid = m_xid,
            .secs = elapsed_secs(now_ms),
            .flags = k_flag_broadcast,
            .client_mac = nif.mac(),
            .requested_ip = m_offered_ip,
            .server_id = m_offered_server,
            .include_prl = true,
        };
        m_request_sent_ms = now_ms;
        const core::error tx_err = send_dhcp(nif, netif::ipv4_address::broadcast(), req);
        if (tx_err != core::error::ok)
        {
            return tx_err;
        }
        ++m_stats.tx_request;
        ++m_request_retries;
        m_backoff_ms = clamp_backoff(m_backoff_ms, m_config.max_retry_ms);
        m_retry_ms = now_ms + static_cast<core::timestamp_ms>(m_backoff_ms);
        return core::error::ok;
    }

    if (m_state == dhcp_state::bound)
    {
        if (!core::time_reached(now_ms, m_t1_ms))
        {
            return core::error::ok;
        }
        m_state = dhcp_state::renewing;
        m_xid = next_xid();
        m_start_ms = now_ms;
        m_request_sent_ms = now_ms;
        m_retry_ms = next_renew_retry_ms(now_ms, m_t2_ms);

        const build_params req{
            .type = message_type::request,
            .xid = m_xid,
            .secs = 0U,
            .flags = 0U,
            .client_mac = nif.mac(),
            .ciaddr = m_lease.address,
            .include_prl = true,
        };
        const core::error tx_err = send_dhcp(nif, m_lease.server_id, req);
        if (tx_err != core::error::ok)
        {
            return tx_err;
        }
        ++m_stats.tx_request;
        return core::error::ok;
    }

    if (m_state == dhcp_state::renewing)
    {
        if (core::time_reached(now_ms, m_t2_ms))
        {
            m_state = dhcp_state::rebinding;
            m_request_sent_ms = now_ms;
            m_retry_ms = next_renew_retry_ms(now_ms, m_expiry_ms);

            const build_params req{
                .type = message_type::request,
                .xid = m_xid,
                .secs = elapsed_secs(now_ms),
                .flags = k_flag_broadcast,
                .client_mac = nif.mac(),
                .ciaddr = m_lease.address,
                .include_prl = true,
            };
            const core::error tx_err = send_dhcp(nif, netif::ipv4_address::broadcast(), req);
            if (tx_err != core::error::ok)
            {
                return tx_err;
            }
            ++m_stats.tx_request;
            return core::error::ok;
        }

        if (core::time_reached(now_ms, m_retry_ms))
        {
            m_request_sent_ms = now_ms;
            m_retry_ms = next_renew_retry_ms(now_ms, m_t2_ms);
            const build_params req{
                .type = message_type::request,
                .xid = m_xid,
                .secs = elapsed_secs(now_ms),
                .flags = 0U,
                .client_mac = nif.mac(),
                .ciaddr = m_lease.address,
                .include_prl = true,
            };
            const core::error tx_err = send_dhcp(nif, m_lease.server_id, req);
            if (tx_err != core::error::ok)
            {
                return tx_err;
            }
            ++m_stats.tx_request;
        }
        return core::error::ok;
    }

    // m_state == dhcp_state::rebinding
    if (core::time_reached(now_ms, m_expiry_ms))
    {
        const core::error cfg_err = clear_interface_ip(nif);
        m_lease = {};
        if (m_observer != nullptr)
        {
            m_observer->on_dhcp_event(dhcp_event::lease_lost, m_lease);
        }
        // Observer may have called stop() inside on_dhcp_event.
        if (m_state == dhcp_state::idle || !m_port_bound)
        {
            return cfg_err;
        }
        const core::error sel_err = enter_selecting(nif, now_ms);
        return (cfg_err != core::error::ok) ? cfg_err : sel_err;
    }

    if (core::time_reached(now_ms, m_retry_ms))
    {
        m_request_sent_ms = now_ms;
        m_retry_ms = next_renew_retry_ms(now_ms, m_expiry_ms);
        const build_params req{
            .type = message_type::request,
            .xid = m_xid,
            .secs = elapsed_secs(now_ms),
            .flags = k_flag_broadcast,
            .client_mac = nif.mac(),
            .ciaddr = m_lease.address,
            .include_prl = true,
        };
        const core::error tx_err = send_dhcp(nif, netif::ipv4_address::broadcast(), req);
        if (tx_err != core::error::ok)
        {
            return tx_err;
        }
        ++m_stats.tx_request;
    }
    return core::error::ok;
}

// ── udp::datagram_observer interface ─────────────────────────

void dhcp_client::on_udp_datagram(const udp::datagram_info& info,
                                  const std::span<const uint8_t> payload) noexcept
{
    if (m_state == dhcp_state::idle || info.nif.id() != m_if_id || info.src_port != k_server_port)
    {
        ++m_stats.rx_ignored;
        return;
    }

    const core::result<parsed_message> parsed = parse_message(payload);
    if (!parsed)
    {
        ++m_stats.rx_malformed;
        return;
    }

    const parsed_message& msg = parsed.value();
    if (msg.op != bootp_op::reply || msg.xid != m_xid || msg.chaddr != info.nif.mac())
    {
        ++m_stats.rx_ignored;
        return;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();

    if (m_state == dhcp_state::selecting)
    {
        if (msg.type != message_type::offer || msg.yiaddr.is_unspecified() ||
            msg.server_id.is_unspecified())
        {
            ++m_stats.rx_ignored;
            return;
        }

        ++m_stats.rx_offer;
        m_offered_ip = msg.yiaddr;
        m_offered_server = msg.server_id;
        m_state = dhcp_state::requesting;
        m_request_retries = 0U;
        m_backoff_ms = m_config.initial_retry_ms;
        m_retry_ms = now_ms + static_cast<core::timestamp_ms>(m_backoff_ms);
        m_request_sent_ms = now_ms;

        const build_params req{
            .type = message_type::request,
            .xid = m_xid,
            .secs = elapsed_secs(now_ms),
            .flags = k_flag_broadcast,
            .client_mac = info.nif.mac(),
            .requested_ip = m_offered_ip,
            .server_id = m_offered_server,
            .include_prl = true,
        };
        if (send_dhcp(info.nif, netif::ipv4_address::broadcast(), req) == core::error::ok)
        {
            ++m_stats.tx_request;
        }
        return;
    }

    if (m_state == dhcp_state::requesting || m_state == dhcp_state::renewing ||
        m_state == dhcp_state::rebinding)
    {
        // RFC 2131 Section 4.4.1: In REQUESTING, ignore replies from unselected servers.
        if (m_state == dhcp_state::requesting && !msg.server_id.is_unspecified() &&
            msg.server_id != m_offered_server)
        {
            ++m_stats.rx_ignored;
            return;
        }

        if (msg.type == message_type::nak)
        {
            ++m_stats.rx_nak;
            const bool had_lease =
                (m_state == dhcp_state::renewing || m_state == dhcp_state::rebinding);
            if (clear_interface_ip(info.nif) != core::error::ok)
            {
                ++m_stats.cfg_errors;
            }
            m_lease = {};
            if (had_lease && m_observer != nullptr)
            {
                m_observer->on_dhcp_event(dhcp_event::lease_lost, m_lease);
            }
            // Observer may have called stop() inside on_dhcp_event.
            if (m_state == dhcp_state::idle || !m_port_bound)
            {
                return;
            }
            if (enter_selecting(info.nif, now_ms) != core::error::ok)
            {
                ++m_stats.tx_errors;
            }
            return;
        }

        if (msg.type != message_type::ack || msg.yiaddr.is_unspecified() || msg.lease_time_s == 0U)
        {
            ++m_stats.rx_ignored;
            return;
        }

        ++m_stats.rx_ack;
        const bool is_renewal =
            (m_state == dhcp_state::renewing || m_state == dhcp_state::rebinding);

        lease_info next{};
        next.address = msg.yiaddr;
        next.netmask = msg.subnet_mask;
        next.gateway = msg.router;
        next.server_id = msg.server_id.is_unspecified() ? m_offered_server : msg.server_id;
        next.dns_servers = msg.dns_servers;
        next.dns_count = msg.dns_count;
        next.lease_time_s = msg.lease_time_s;
        // RFC 2131 Section 4.4.5: Default T1 = 0.5 * lease, T2 = 0.875 * lease.
        next.t1_s =
            (msg.t1_s > 0U && msg.t1_s < msg.lease_time_s) ? msg.t1_s : (msg.lease_time_s / 2U);
        next.t2_s =
            (msg.t2_s > next.t1_s && msg.t2_s < msg.lease_time_s)
                ? msg.t2_s
                : static_cast<uint32_t>((static_cast<uint64_t>(msg.lease_time_s) * 7ULL) / 8ULL);

        if (info.nif.set_ipv4_config({next.address, next.netmask, next.gateway}) != core::error::ok)
        {
            ++m_stats.cfg_errors;
            return;
        }

        // RFC 2131 Section 4.4.1: Anchor lease timers to the time DHCPREQUEST was transmitted.
        const core::timestamp_ms lease_base_ms = m_request_sent_ms;
        m_lease = next;
        m_state = dhcp_state::bound;
        m_t1_ms = lease_base_ms + (static_cast<core::timestamp_ms>(m_lease.t1_s) * 1000ULL);
        m_t2_ms = lease_base_ms + (static_cast<core::timestamp_ms>(m_lease.t2_s) * 1000ULL);
        m_expiry_ms =
            lease_base_ms + (static_cast<core::timestamp_ms>(m_lease.lease_time_s) * 1000ULL);

        if (m_observer != nullptr)
        {
            m_observer->on_dhcp_event(
                is_renewal ? dhcp_event::lease_renewed : dhcp_event::lease_bound, m_lease);
        }
        return;
    }

    ++m_stats.rx_ignored;
}

// ── helpers ──────────────────────────────────────────────────

uint32_t dhcp_client::next_xid() noexcept
{
    if (m_entropy != nullptr)
    {
        uint32_t rnd = 0U;
        if (m_entropy->next_u32(rnd) == core::error::ok)
        {
            return (rnd == 0U) ? 1U : rnd;
        }
        ++m_stats.entropy_failures;
    }
    ++m_xid_fallback;
    return (m_xid_fallback == 0U) ? 1U : m_xid_fallback;
}

uint16_t dhcp_client::elapsed_secs(const core::timestamp_ms now_ms) const noexcept
{
    if (now_ms <= m_start_ms)
    {
        return 0U;
    }
    const uint64_t secs = (now_ms - m_start_ms) / 1000ULL;
    if (secs > std::numeric_limits<uint16_t>::max())
    {
        return std::numeric_limits<uint16_t>::max();
    }
    return static_cast<uint16_t>(secs);
}

core::error dhcp_client::send_dhcp(netif::network_interface& nif, const netif::ipv4_address dst_ip,
                                   const build_params& params) noexcept
{
    std::array<uint8_t, k_max_tx_message_size> buf{};
    const core::result<size_t> len = write_message(params, buf);
    if (!len)
    {
        ++m_stats.tx_errors;
        return len.err();
    }

    const udp::send_params tx{k_client_port, dst_ip, k_server_port};
    const core::error err = m_udp.send(nif, tx, std::span<const uint8_t>(buf).first(len.value()));
    if (err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return err;
    }
    return core::error::ok;
}

core::error dhcp_client::enter_selecting(netif::network_interface& nif,
                                         const core::timestamp_ms now_ms) noexcept
{
    m_state = dhcp_state::selecting;
    m_xid = next_xid();
    m_start_ms = now_ms;
    m_offered_ip = {};
    m_offered_server = {};
    m_request_retries = 0U;
    m_backoff_ms = m_config.initial_retry_ms;
    m_retry_ms = now_ms + static_cast<core::timestamp_ms>(m_backoff_ms);

    const build_params disc{
        .type = message_type::discover,
        .xid = m_xid,
        .secs = 0U,
        .flags = k_flag_broadcast,
        .client_mac = nif.mac(),
        .include_prl = true,
    };
    const core::error tx_err = send_dhcp(nif, netif::ipv4_address::broadcast(), disc);
    if (tx_err != core::error::ok)
    {
        return tx_err;
    }
    ++m_stats.tx_discover;
    return core::error::ok;
}

core::error dhcp_client::clear_interface_ip(netif::network_interface& nif) noexcept
{
    return nif.set_ipv4_config(
        {netif::ipv4_address::any(), netif::ipv4_address::any(), netif::ipv4_address::any()});
}

} // namespace charon::dhcp
