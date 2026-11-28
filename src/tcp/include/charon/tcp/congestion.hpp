// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file congestion.hpp
/// @brief RFC 5681 / RFC 6582 / RFC 3390 TCP NewReno congestion control state machine.

#pragma once

#include "charon/tcp/header.hpp"

#include <cstdint>
#include <limits>

namespace charon::tcp
{

/// @brief Action requested by @ref newreno_controller after processing an ACK or duplicate ACK.
enum class cc_action : uint8_t
{
    none = 0,        ///< Normal ACK processed; continue sending within cwnd.
    fast_retransmit, ///< 3rd duplicate ACK or NewReno partial ACK: retransmit oldest unacked byte.
};

/// @brief Context passed to @ref newreno_controller::on_dup_ack (RFC 6582 Section 3.2).
struct dup_ack_params
{
    uint32_t ack_num{0};     ///< Cumulative acknowledgment number carried by the duplicate ACK.
    uint32_t flight_size{0}; ///< Currently unacknowledged bytes in flight (SND.NXT - SND.UNA).
    uint32_t snd_nxt{0};     ///< Highest sequence number transmitted so far.
};

/// @brief RFC 5681 / RFC 6582 NewReno congestion controller (Slow Start, CA, Fast Recovery).
class newreno_controller
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct a NewReno controller initialized for @p smss and initial sequence @p iss.
    /// @param smss Sender Maximum Segment Size (must be > 0; defaults to @ref k_default_mss).
    /// @param iss Initial send sequence number (seeds RFC 6582 `recover`).
    explicit newreno_controller(uint16_t smss = k_default_mss, uint32_t iss = 0U) noexcept;

    // ── observers ────────────────────────────────────────────

    /// @brief Return current congestion window (cwnd) in bytes.
    [[nodiscard]] uint32_t cwnd() const noexcept;

    /// @brief Return current slow-start threshold (ssthresh) in bytes.
    [[nodiscard]] uint32_t ssthresh() const noexcept;

    /// @brief Return sender MSS (SMSS) in bytes.
    [[nodiscard]] uint16_t smss() const noexcept;

    /// @brief Return true if currently in RFC 6582 Fast Recovery.
    [[nodiscard]] bool in_recovery() const noexcept;

    /// @brief Return consecutive duplicate ACK count.
    [[nodiscard]] uint8_t dup_acks() const noexcept;

    // ── updates ──────────────────────────────────────────────

    /// @brief Re-initialize cwnd, ssthresh, and RFC 6582 `recover` for @p smss and @p iss.
    void reset(uint16_t smss, uint32_t iss = 0U) noexcept;

    /// @brief Process an ACK advancing SND.UNA by @p acked_bytes.
    /// @param ack_num Newly acknowledged sequence number (SEG.ACK).
    /// @param acked_bytes Number of newly acknowledged bytes (> 0).
    /// @return @ref cc_action::fast_retransmit on a NewReno partial ACK, else @ref cc_action::none.
    [[nodiscard]] cc_action on_new_ack(uint32_t ack_num, uint32_t acked_bytes) noexcept;

    /// @brief Process a duplicate ACK per RFC 5681 Section 3.2 / RFC 6582 Section 3.2.
    /// @param params Duplicate ACK's ack_num, current flight_size, and snd_nxt.
    /// @return @ref cc_action::fast_retransmit on the 3rd duplicate ACK when `ack_num > recover`,
    ///         else @ref cc_action::none.
    [[nodiscard]] cc_action on_dup_ack(const dup_ack_params& params) noexcept;

    /// @brief Handle a Retransmission Timeout (RTO) per RFC 5681 Section 3.1 / RFC 6582.
    /// @param flight_size Currently unacknowledged bytes in flight.
    /// @param snd_nxt Highest sequence number transmitted so far (stored as `recover`).
    void on_timeout(uint32_t flight_size, uint32_t snd_nxt) noexcept;

private:
    /// @brief Compute RFC 3390 initial congestion window: min(4*SMSS, max(2*SMSS, 4380)).
    [[nodiscard]] static uint32_t initial_window(uint16_t smss) noexcept;

    uint16_t m_smss{k_default_mss};
    uint32_t m_cwnd{0};
    uint32_t m_ssthresh{std::numeric_limits<uint32_t>::max()};
    uint32_t m_ca_bytes_acked{0};
    uint32_t m_recover_seq{0};
    uint8_t m_dup_acks{0};
    bool m_in_recovery{false};
};

} // namespace charon::tcp
