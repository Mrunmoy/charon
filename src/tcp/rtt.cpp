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
    return m_srtt_ms;
}

uint32_t rtt_estimator::rttvar_ms() const noexcept
{
    return m_rttvar_ms;
}

uint32_t rtt_estimator::rto_ms() const noexcept
{
    return m_rto_ms;
}

// ── updates ──────────────────────────────────────────────────

void rtt_estimator::update(const uint32_t sample_ms) noexcept
{
    // Clamp extreme samples to prevent uint32_t overflow in 4 * rttvar.
    const uint32_t r = std::min(sample_ms, k_max_rto_ms);

    if (!m_initialized)
    {
        // RFC 6298 Section 2.2: SRTT = R, RTTVAR = R / 2.
        m_srtt_ms = r;
        m_rttvar_ms = r / 2U;
        m_initialized = true;
    }
    else
    {
        // RFC 6298 Section 2.3:
        // RTTVAR <- (1 - 1/4) * RTTVAR + 1/4 * |SRTT - R|
        // SRTT   <- (1 - 1/8) * SRTT   + 1/8 * R
        const uint32_t diff = (m_srtt_ms >= r) ? (m_srtt_ms - r) : (r - m_srtt_ms);
        m_rttvar_ms = ((3U * m_rttvar_ms) + diff) / 4U;
        m_srtt_ms = ((7U * m_srtt_ms) + r) / 8U;
    }

    // RFC 6298 Section 2.2/2.3/2.4: RTO = SRTT + max(G, K * RTTVAR), K = 4, clamped to [1s, 60s].
    const uint32_t k_var = std::max(k_clock_granularity_ms, 4U * m_rttvar_ms);
    m_rto_ms = std::clamp(m_srtt_ms + k_var, k_min_rto_ms, k_max_rto_ms);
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
    m_srtt_ms = 0U;
    m_rttvar_ms = 0U;
    m_rto_ms = k_initial_rto_ms;
}

} // namespace charon::tcp
