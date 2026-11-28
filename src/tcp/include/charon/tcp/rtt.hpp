// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file rtt.hpp
/// @brief RFC 6298 Jacobson/Karels TCP Retransmission Timeout (RTO) estimator.

#pragma once

#include <cstdint>

namespace charon::tcp
{

/// @brief RFC 6298 Section 2.1 initial RTO before any RTT measurement (1 second).
inline constexpr uint32_t k_initial_rto_ms = 1000U;

/// @brief RFC 6298 Section 2.4 minimum RTO floor (1 second).
inline constexpr uint32_t k_min_rto_ms = 1000U;

/// @brief RFC 6298 Section 2.5 maximum RTO cap (60 seconds).
inline constexpr uint32_t k_max_rto_ms = 60000U;

/// @brief Clock granularity G in milliseconds (1 ms monotonic clock).
inline constexpr uint32_t k_clock_granularity_ms = 1U;

/// @brief RFC 6298 RTT/RTO estimator using BSD/Jacobson scaled fixed-point arithmetic (SRTT*8,
///        RTTVAR*4) to avoid low-RTT integer truncation drift.
class rtt_estimator
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct an uninitialized estimator with RTO = 1000 ms (RFC 6298 §2.1).
    constexpr rtt_estimator() noexcept = default;

    // ── observers ────────────────────────────────────────────

    /// @brief Return true after at least one RTT measurement has been recorded.
    [[nodiscard]] bool initialized() const noexcept;

    /// @brief Return smoothed RTT (SRTT) in milliseconds.
    [[nodiscard]] uint32_t srtt_ms() const noexcept;

    /// @brief Return RTT variation (RTTVAR) in milliseconds.
    [[nodiscard]] uint32_t rttvar_ms() const noexcept;

    /// @brief Return current retransmission timeout (RTO) in milliseconds, clamped to [1s, 60s].
    [[nodiscard]] uint32_t rto_ms() const noexcept;

    // ── updates ──────────────────────────────────────────────

    /// @brief Incorporate a new unambiguous RTT sample (in ms) per RFC 6298 Sections 2.2 & 2.3.
    /// @param sample_ms Measured round-trip time in milliseconds.
    void update(uint32_t sample_ms) noexcept;

    /// @brief Double the current RTO on retransmission timeout, capped at @ref k_max_rto_ms.
    void backoff() noexcept;

    /// @brief Reset estimator to initial state (RTO = 1000 ms).
    void reset() noexcept;

private:
    bool m_initialized{false};
    uint32_t m_srtt_scaled{0};   ///< SRTT scaled by 8 (1/8 ms resolution).
    uint32_t m_rttvar_scaled{0}; ///< RTTVAR scaled by 4 (1/4 ms resolution).
    uint32_t m_rto_ms{k_initial_rto_ms};
};

} // namespace charon::tcp
