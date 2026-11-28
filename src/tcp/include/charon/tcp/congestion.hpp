// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file congestion.hpp
/// @brief RFC 5681 / RFC 6582 TCP NewReno congestion control state machine.

#pragma once

#include <cstdint>

namespace charon::tcp
{

/// @brief Action requested by @ref newreno_controller after processing an ACK or duplicate ACK.
enum class cc_action : uint8_t
{
    none = 0,        ///< Normal ACK processed; continue sending within cwnd.
    fast_retransmit, ///< 3rd duplicate ACK or NewReno partial ACK: retransmit oldest unacked byte.
};

/// @brief RFC 5681 / RFC 6582 NewReno congestion controller (Slow Start, CA, Fast Recovery).
class newreno_controller
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct a NewReno controller initialized for @p smss (Sender MSS in bytes).
    /// @param smss Sender Maximum Segment Size (must be > 0; defaults to 536 bytes).
    explicit newreno_controller(uint16_t smss = 536U) noexcept;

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

    /// @brief Re-initialize cwnd and ssthresh for a negotiated @p smss (RFC 5681 Section 3.1).
    void reset(uint16_t smss) noexcept;

    /// @brief Process an ACK advancing SND.UNA by @p acked_bytes.
    /// @param ack_num Newly acknowledged sequence number (SEG.ACK).
    /// @param acked_bytes Number of newly acknowledged bytes (> 0).
    /// @return @ref cc_action::fast_retransmit on a NewReno partial ACK, else @ref cc_action::none.
    [[nodiscard]] cc_action on_new_ack(uint32_t ack_num, uint32_t acked_bytes) noexcept;

    /// @brief Process a duplicate ACK per RFC 5681 Section 3.2 / RFC 6582 Section 3.2.
    /// @param flight_size Currently unacknowledged bytes in flight (SND.NXT - SND.UNA).
    /// @param snd_nxt Highest sequence number transmitted so far (used as NewReno `recover`).
    /// @return @ref cc_action::fast_retransmit on the 3rd duplicate ACK, else @ref cc_action::none.
    [[nodiscard]] cc_action on_dup_ack(uint32_t flight_size, uint32_t snd_nxt) noexcept;

    /// @brief Handle a Retransmission Timeout (RTO) per RFC 5681 Section 3.1.
    /// @param flight_size Currently unacknowledged bytes in flight.
    /// @param snd_nxt Highest sequence number transmitted so far.
    void on_timeout(uint32_t flight_size, uint32_t snd_nxt) noexcept;

private:
    /// @brief Compute RFC 5681 Section 3.1 initial congestion window (IW) for @p smss.
    [[nodiscard]] static uint32_t initial_window(uint16_t smss) noexcept;

    uint16_t m_smss{536U};
    uint32_t m_cwnd{0};
    uint32_t m_ssthresh{0xFFFFFFFFU};
    uint32_t m_ca_bytes_acked{0};
    uint32_t m_recover_seq{0};
    uint8_t m_dup_acks{0};
    bool m_in_recovery{false};
};

} // namespace charon::tcp
