// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/tcp/rtt.hpp"

#include <algorithm>

namespace charon::tcp
{

// ── observers ────────────────────────────────────────────────

bool rtt_estimator::initialized() const noexcept
{
    return m_initialized;
}

uint32_t rtt_estimator::srtt_ms() const noexcept
{
    return m_srtt_scaled >> 3U;
}

uint32_t rtt_estimator::rttvar_ms() const noexcept
{
    return m_rttvar_scaled >> 2U;
}

uint32_t rtt_estimator::rto_ms() const noexcept
{
    return m_rto_ms;
}

// ── updates ──────────────────────────────────────────────────

void rtt_estimator::update(const uint32_t sample_ms) noexcept
{
    // Clamp extreme samples to prevent uint32_t overflow in scaled fixed-point math.
    const uint32_t r = std::min(sample_ms, k_max_rto_ms);

    if (!m_initialized)
    {
        // RFC 6298 Section 2.2: SRTT = R (scaled *8), RTTVAR = R/2 (scaled *4 = 2*R).
        m_srtt_scaled = r << 3U;
        m_rttvar_scaled = r << 1U;
        m_initialized = true;
    }
    else
    {
        // RFC 6298 Section 2.3 (Jacobson fixed-point):
        // RTTVAR*4 <- RTTVAR*4 - (RTTVAR*4)/4 + |R - SRTT|
        // SRTT*8   <- SRTT*8   - (SRTT*8)/8   + R
        const uint32_t srtt = m_srtt_scaled >> 3U;
        const uint32_t diff = (srtt >= r) ? (srtt - r) : (r - srtt);
        m_rttvar_scaled = m_rttvar_scaled - (m_rttvar_scaled >> 2U) + diff;
        m_srtt_scaled = m_srtt_scaled - (m_srtt_scaled >> 3U) + r;
    }

    // RFC 6298 Section 2.2/2.3/2.4: RTO = SRTT + max(G, 4 * RTTVAR), clamped to [1s, 60s].
    // Note: m_rttvar_scaled already equals 4 * RTTVAR.
    const uint32_t k_var = std::max(k_clock_granularity_ms, m_rttvar_scaled);
    m_rto_ms = std::clamp((m_srtt_scaled >> 3U) + k_var, k_min_rto_ms, k_max_rto_ms);
}

void rtt_estimator::backoff() noexcept
{
    // RFC 6298 Section 5.5: RTO <- min(RTO * 2, 60 s).
    if (m_rto_ms >= k_max_rto_ms / 2U)
    {
        m_rto_ms = k_max_rto_ms;
    }
    else
    {
        m_rto_ms *= 2U;
    }
}

void rtt_estimator::reset() noexcept
{
    m_initialized = false;
    m_srtt_scaled = 0U;
    m_rttvar_scaled = 0U;
    m_rto_ms = k_initial_rto_ms;
}

} // namespace charon::tcp
