// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/sntp/sntp_client.hpp"

#include "charon/core/byte_order.hpp"

#include <array>

namespace charon::sntp
{

// ── ntp_timestamp ────────────────────────────────────────────

core::result<uint64_t> ntp_timestamp::to_unix_ms() const noexcept
{
    if (seconds == 0U && fraction == 0U)
    {
        return core::error::invalid_argument;
    }

    // RFC 4330 Section 3: MSB == 1 denotes Era 0 (1968..2036); MSB == 0 denotes Era 1 (2036..2104).
    const uint64_t ntp_sec = ((seconds & 0x80000000U) == 0U)
                                 ? (static_cast<uint64_t>(seconds) + (1ULL << 32U))
                                 : static_cast<uint64_t>(seconds);
    if (ntp_sec < k_ntp_unix_epoch_delta)
    {
        return core::error::invalid_argument;
    }

    const uint64_t unix_sec = ntp_sec - k_ntp_unix_epoch_delta;
    const uint64_t ms_frac = (static_cast<uint64_t>(fraction) * 1000ULL) >> 32U;
    return (unix_sec * 1000ULL) + ms_frac;
}

ntp_timestamp ntp_timestamp::from_unix_ms(const uint64_t unix_ms) noexcept
{
    const uint64_t ntp_sec = (unix_ms / 1000ULL) + k_ntp_unix_epoch_delta;
    const uint64_t rem_ms = unix_ms % 1000ULL;
    const uint32_t frac = static_cast<uint32_t>((rem_ms << 32U) / 1000ULL);
    return {static_cast<uint32_t>(ntp_sec & 0xFFFFFFFFULL), frac};
}

// ── codec ────────────────────────────────────────────────────

core::result<packet> parse_packet(const std::span<const uint8_t> data) noexcept
{
    if (data.size() < k_packet_size)
    {
        return core::error::invalid_length;
    }

    packet pkt{};
    pkt.leap_indicator = static_cast<uint8_t>((data[0] >> 6U) & 0x03U);
    pkt.version = static_cast<uint8_t>((data[0] >> 3U) & 0x07U);
    pkt.mode = static_cast<uint8_t>(data[0] & 0x07U);
    pkt.stratum = data[1];
    pkt.poll = data[2];
    pkt.precision = static_cast<int8_t>(data[3]);
    pkt.root_delay = core::load_be32(data.subspan<4U, 4U>());
    pkt.root_dispersion = core::load_be32(data.subspan<8U, 4U>());
    pkt.ref_id = core::load_be32(data.subspan<12U, 4U>());
    pkt.ref_ts.seconds = core::load_be32(data.subspan<16U, 4U>());
    pkt.ref_ts.fraction = core::load_be32(data.subspan<20U, 4U>());
    pkt.orig_ts.seconds = core::load_be32(data.subspan<24U, 4U>());
    pkt.orig_ts.fraction = core::load_be32(data.subspan<28U, 4U>());
    pkt.rx_ts.seconds = core::load_be32(data.subspan<32U, 4U>());
    pkt.rx_ts.fraction = core::load_be32(data.subspan<36U, 4U>());
    pkt.tx_ts.seconds = core::load_be32(data.subspan<40U, 4U>());
    pkt.tx_ts.fraction = core::load_be32(data.subspan<44U, 4U>());
    return pkt;
}

core::error write_packet(const packet& pkt, const std::span<uint8_t> out) noexcept
{
    if (out.size() < k_packet_size)
    {
        return core::error::invalid_length;
    }

    out[0] = static_cast<uint8_t>(((pkt.leap_indicator & 0x03U) << 6U) |
                                  ((pkt.version & 0x07U) << 3U) | (pkt.mode & 0x07U));
    out[1] = pkt.stratum;
    out[2] = pkt.poll;
    out[3] = static_cast<uint8_t>(pkt.precision);
    core::store_be32(out.subspan<4U, 4U>(), pkt.root_delay);
    core::store_be32(out.subspan<8U, 4U>(), pkt.root_dispersion);
    core::store_be32(out.subspan<12U, 4U>(), pkt.ref_id);
    core::store_be32(out.subspan<16U, 4U>(), pkt.ref_ts.seconds);
    core::store_be32(out.subspan<20U, 4U>(), pkt.ref_ts.fraction);
    core::store_be32(out.subspan<24U, 4U>(), pkt.orig_ts.seconds);
    core::store_be32(out.subspan<28U, 4U>(), pkt.orig_ts.fraction);
    core::store_be32(out.subspan<32U, 4U>(), pkt.rx_ts.seconds);
    core::store_be32(out.subspan<36U, 4U>(), pkt.rx_ts.fraction);
    core::store_be32(out.subspan<40U, 4U>(), pkt.tx_ts.seconds);
    core::store_be32(out.subspan<44U, 4U>(), pkt.tx_ts.fraction);
    return core::error::ok;
}

// ── construction ─────────────────────────────────────────────

sntp_client::sntp_client(const sntp_deps deps, const sntp_config config) noexcept
    : m_udp(deps.udp)
    , m_clock(deps.clock)
    , m_entropy(deps.entropy)
    , m_observer(deps.observer)
    , m_config(config)
{
}

sntp_client::~sntp_client() noexcept
{
    if (m_busy && finish_request() != core::error::ok)
    {
        ++m_stats.unbind_errors;
    }
}

// ── observers ────────────────────────────────────────────────

bool sntp_client::busy() const noexcept
{
    return m_busy;
}

const sntp_stats& sntp_client::stats() const noexcept
{
    return m_stats;
}

// ── active operations ────────────────────────────────────────

core::error sntp_client::start_sync(netif::network_interface& nif,
                                    const netif::ipv4_address server_ip,
                                    const uint16_t server_port) noexcept
{
    if (m_busy)
    {
        return core::error::invalid_state;
    }
    if (server_ip.is_unspecified() || server_port == 0U)
    {
        return core::error::invalid_argument;
    }

    const core::result<uint16_t> bound_port = m_udp.bind({0U, netif::ipv4_address::any(), *this});
    if (!bound_port)
    {
        return bound_port.err();
    }

    m_busy = true;
    m_if_id = nif.id();
    m_local_port = bound_port.value();
    m_server_ip = server_ip;
    m_server_port = server_port;
    m_retries = 0U;

    const core::error tx_err = send_request(nif);
    if (tx_err != core::error::ok)
    {
        if (finish_request() != core::error::ok)
        {
            ++m_stats.unbind_errors;
        }
        return tx_err;
    }
    return core::error::ok;
}

core::error sntp_client::cancel() noexcept
{
    if (!m_busy)
    {
        return core::error::ok;
    }
    const core::error err = finish_request();
    if (err != core::error::ok)
    {
        ++m_stats.unbind_errors;
    }
    return err;
}

core::error sntp_client::service(netif::network_interface& nif) noexcept
{
    if (!m_busy || nif.id() != m_if_id)
    {
        return core::error::ok;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();
    if (!core::time_reached(now_ms, m_deadline_ms))
    {
        return core::error::ok;
    }

    if (m_retries >= m_config.max_retries)
    {
        ++m_stats.timeouts;
        const core::error fin_err = finish_request();
        if (fin_err != core::error::ok)
        {
            ++m_stats.unbind_errors;
        }
        if (m_observer != nullptr)
        {
            m_observer->on_sntp_error(core::error::timeout);
        }
        return fin_err;
    }

    ++m_retries;
    return send_request(nif);
}

// ── udp::datagram_observer interface ─────────────────────────

void sntp_client::on_udp_datagram(const udp::datagram_info& info,
                                  const std::span<const uint8_t> payload) noexcept
{
    if (!m_busy || info.nif.id() != m_if_id)
    {
        return;
    }

    if (info.src_ip != m_server_ip || info.src_port != m_server_port)
    {
        ++m_stats.rx_rejected;
        return;
    }

    const core::result<packet> parsed = parse_packet(payload);
    if (!parsed)
    {
        ++m_stats.rx_rejected;
        return;
    }

    const packet& pkt = parsed.value();

    // RFC 4330 Section 5: Validate server mode (4), originate timestamp nonce match, and leap.
    if (pkt.mode != 4U || pkt.orig_ts != m_orig_nonce)
    {
        ++m_stats.rx_rejected;
        return;
    }

    if (pkt.stratum == 0U)
    {
        ++m_stats.rx_kod;
        if (finish_request() != core::error::ok)
        {
            ++m_stats.unbind_errors;
        }
        if (m_observer != nullptr)
        {
            m_observer->on_sntp_error(core::error::invalid_state);
        }
        return;
    }

    if (pkt.leap_indicator == 3U || pkt.stratum > 15U)
    {
        ++m_stats.rx_rejected;
        return;
    }

    const core::result<uint64_t> t3_ms = pkt.tx_ts.to_unix_ms();
    if (!t3_ms)
    {
        ++m_stats.rx_rejected;
        return;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();
    const uint64_t raw_rtt = static_cast<uint64_t>(now_ms - m_sent_ms);
    uint64_t server_proc_ms = 0ULL;
    const core::result<uint64_t> t2_ms = pkt.rx_ts.to_unix_ms();
    if (t2_ms && t3_ms.value() >= t2_ms.value())
    {
        server_proc_ms = t3_ms.value() - t2_ms.value();
    }
    // RFC 4330 Section 5: d = (T4 - T1) - (T3 - T2), clamped at 0.
    const uint32_t rtt_ms =
        (raw_rtt > server_proc_ms) ? static_cast<uint32_t>(raw_rtt - server_proc_ms) : 0U;

    ++m_stats.rx_synced;

    const sync_result res{t3_ms.value(), rtt_ms, pkt.stratum, pkt.leap_indicator};
    if (finish_request() != core::error::ok)
    {
        ++m_stats.unbind_errors;
    }
    if (m_observer != nullptr)
    {
        m_observer->on_sntp_sync(res);
    }
}

// ── helpers ──────────────────────────────────────────────────

core::error sntp_client::send_request(netif::network_interface& nif) noexcept
{
    const core::timestamp_ms now_ms = m_clock.now_ms();
    uint32_t sec_nonce = static_cast<uint32_t>(now_ms) ^ (m_nonce_counter * 0x9E3779B9U);
    uint32_t frac_nonce = m_nonce_counter++;

    bool got_entropy = false;
    if (m_entropy != nullptr)
    {
        uint32_t r1 = 0U;
        uint32_t r2 = 0U;
        if (m_entropy->next_u32(r1) == core::error::ok &&
            m_entropy->next_u32(r2) == core::error::ok)
        {
            sec_nonce = r1;
            frac_nonce = r2;
            got_entropy = true;
        }
    }
    if (!got_entropy)
    {
        ++m_stats.entropy_failures;
    }

    m_orig_nonce = {sec_nonce, frac_nonce};

    packet req{};
    req.leap_indicator = 0U;
    req.version = 4U;
    req.mode = 3U; // Client
    req.tx_ts = m_orig_nonce;

    std::array<uint8_t, k_packet_size> wire{};
    const core::error enc_err = write_packet(req, wire);
    if (enc_err != core::error::ok)
    {
        return enc_err;
    }

    const udp::send_params tx{m_local_port, m_server_ip, m_server_port};
    const core::error tx_err = m_udp.send(nif, tx, wire);
    if (tx_err != core::error::ok)
    {
        return tx_err;
    }

    m_sent_ms = now_ms;
    m_deadline_ms = now_ms + static_cast<core::timestamp_ms>(m_config.timeout_ms);
    ++m_stats.tx_requests;
    return core::error::ok;
}

core::error sntp_client::finish_request() noexcept
{
    const uint16_t port = m_local_port;
    m_busy = false;
    m_local_port = 0U;
    if (port != 0U)
    {
        return m_udp.unbind(port);
    }
    return core::error::ok;
}

} // namespace charon::sntp
