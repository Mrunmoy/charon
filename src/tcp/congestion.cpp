// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/tcp/congestion.hpp"

#include "charon/tcp/seq.hpp"

#include <algorithm>
#include <limits>

namespace charon::tcp
{

// ── construction ─────────────────────────────────────────────

newreno_controller::newreno_controller(const uint16_t smss) noexcept
{
    reset(smss);
}

// ── observers ────────────────────────────────────────────────

uint32_t newreno_controller::cwnd() const noexcept
{
    return m_cwnd;
}

uint32_t newreno_controller::ssthresh() const noexcept
{
    return m_ssthresh;
}

uint16_t newreno_controller::smss() const noexcept
{
    return m_smss;
}

bool newreno_controller::in_recovery() const noexcept
{
    return m_in_recovery;
}

uint8_t newreno_controller::dup_acks() const noexcept
{
    return m_dup_acks;
}

// ── updates ──────────────────────────────────────────────────

void newreno_controller::reset(const uint16_t smss) noexcept
{
    m_smss = (smss == 0U) ? 536U : smss;
    m_cwnd = initial_window(m_smss);
    m_ssthresh = std::numeric_limits<uint32_t>::max();
    m_ca_bytes_acked = 0U;
    m_recover_seq = 0U;
    m_dup_acks = 0U;
    m_in_recovery = false;
}

cc_action newreno_controller::on_new_ack(const uint32_t ack_num,
                                         const uint32_t acked_bytes) noexcept
{
    if (acked_bytes == 0U)
    {
        return cc_action::none;
    }

    if (m_in_recovery)
    {
        // RFC 6582 Section 3.2: Full ACK exits Fast Recovery; partial ACK triggers retransmit.
        if (seq_ge(ack_num, m_recover_seq))
        {
            m_in_recovery = false;
            m_dup_acks = 0U;
            m_ca_bytes_acked = 0U;
            m_cwnd = m_ssthresh;
            return cc_action::none;
        }

        // Partial ACK: deflate cwnd by acked_bytes, add back 1 SMSS if >= SMSS acked, retransmit.
        const uint32_t smss32 = static_cast<uint32_t>(m_smss);
        if (m_cwnd > acked_bytes)
        {
            m_cwnd -= acked_bytes;
        }
        else
        {
            m_cwnd = smss32;
        }
        if (acked_bytes >= smss32)
        {
            m_cwnd += smss32;
        }
        m_cwnd = std::max(m_cwnd, smss32);
        return cc_action::fast_retransmit;
    }

    m_dup_acks = 0U;
    const uint32_t smss32 = static_cast<uint32_t>(m_smss);

    if (m_cwnd < m_ssthresh)
    {
        // Slow Start (RFC 5681 Section 3.1): cwnd += min(N, SMSS).
        const uint32_t inc = std::min(acked_bytes, smss32);
        if (m_cwnd <= (std::numeric_limits<uint32_t>::max() - inc))
        {
            m_cwnd += inc;
        }
    }
    else
    {
        // Congestion Avoidance (RFC 5681 Section 3.1 / RFC 3465 ABC):
        // Accumulate acked bytes and grow cwnd by 1 SMSS per full cwnd acknowledged.
        if (m_ca_bytes_acked <= (std::numeric_limits<uint32_t>::max() - acked_bytes))
        {
            m_ca_bytes_acked += acked_bytes;
        }
        if (m_ca_bytes_acked >= m_cwnd)
        {
            m_ca_bytes_acked -= m_cwnd;
            if (m_cwnd <= (std::numeric_limits<uint32_t>::max() - smss32))
            {
                m_cwnd += smss32;
            }
        }
    }

    return cc_action::none;
}

cc_action newreno_controller::on_dup_ack(const uint32_t flight_size,
                                         const uint32_t snd_nxt) noexcept
{
    const uint32_t smss32 = static_cast<uint32_t>(m_smss);
    if (m_in_recovery)
    {
        // RFC 5681 Section 3.2: Inflate cwnd by 1 SMSS for each additional duplicate ACK.
        if (m_cwnd <= (std::numeric_limits<uint32_t>::max() - smss32))
        {
            m_cwnd += smss32;
        }
        return cc_action::none;
    }

    if (m_dup_acks < 255U)
    {
        ++m_dup_acks;
    }

    if (m_dup_acks == 3U)
    {
        // RFC 5681 Section 3.2 / RFC 6582: Enter Fast Recovery.
        m_ssthresh = std::max(flight_size / 2U, 2U * smss32);
        m_cwnd = m_ssthresh + (3U * smss32);
        m_recover_seq = snd_nxt;
        m_in_recovery = true;
        return cc_action::fast_retransmit;
    }

    return cc_action::none;
}

void newreno_controller::on_timeout(const uint32_t flight_size, const uint32_t snd_nxt) noexcept
{
    const uint32_t smss32 = static_cast<uint32_t>(m_smss);
    // RFC 5681 Section 3.1: ssthresh = max(FlightSize / 2, 2 * SMSS), cwnd = 1 * SMSS.
    m_ssthresh = std::max(flight_size / 2U, 2U * smss32);
    m_cwnd = smss32;
    m_ca_bytes_acked = 0U;
    m_dup_acks = 0U;
    m_in_recovery = false;
    m_recover_seq = snd_nxt;
}

// ── helpers ──────────────────────────────────────────────────

uint32_t newreno_controller::initial_window(const uint16_t smss) noexcept
{
    // RFC 5681 Section 3.1:
    // If SMSS > 2190: IW = 2 * SMSS
    // If 1095 < SMSS <= 2190: IW = 3 * SMSS
    // If SMSS <= 1095: IW = 4 * SMSS (capped at 4380)
    const uint32_t s = static_cast<uint32_t>(smss);
    if (s > 2190U)
    {
        return 2U * s;
    }
    if (s > 1095U)
    {
        return std::min<uint32_t>(3U * s, 4380U);
    }
    return std::min<uint32_t>(4U * s, 4380U);
}

} // namespace charon::tcp
