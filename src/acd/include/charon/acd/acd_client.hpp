// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file acd_client.hpp
/// @brief RFC 5227 IPv4 Address Conflict Detection (probing, announcing, and ongoing defense).

#pragma once

#include "charon/arp/arp_layer.hpp"
#include "charon/core/error.hpp"
#include "charon/core/timer_scheduler.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/monotonic_clock.hpp"

#include <cstdint>

namespace charon::acd
{

/// @brief Lifecycle states of the RFC 5227 ACD state machine.
enum class acd_state : uint8_t
{
    idle = 0,   ///< Not probing or defending any address.
    probing,    ///< Sending ARP Probes and waiting ANNOUNCE_WAIT for conflicts.
    announcing, ///< Address claimed; transmitting ARP Announcements.
    defending,  ///< Address active; monitoring for ongoing conflicts.
    conflict,   ///< Address conflict detected; caller must stop or restart with a new IP.
};

/// @brief Events emitted by @ref acd_client to its registered @ref acd_observer.
enum class acd_event : uint8_t
{
    bound = 0, ///< Probing succeeded with no conflict; address is safe to configure.
    conflict,  ///< Conflict detected (during probing or after defense retreat).
    defended,  ///< Active address defended once via a gratuitous ARP Announcement.
};

/// @brief RFC 5227 Section 2.4 conflict-defense policy once an address is active.
enum class defense_policy : uint8_t
{
    defend_once = 0, ///< Send one defensive announcement per DEFEND_INTERVAL; retreat on repeat.
    retreat_immediately, ///< Immediately signal conflict without transmitting a defense.
};

/// @brief Non-owning observer notified of RFC 5227 state transitions.
class acd_observer
{
public:
    /// @brief Invoked synchronously when the ACD state machine claims, defends, or retreats.
    /// @param event Transition event.
    /// @param addr Candidate or active IPv4 address associated with @p event.
    /// @note Invoked at the tail of @ref acd_client::service and @ref acd_client::on_arp_packet;
    ///       calling @ref acd_client::stop or @ref acd_client::start from inside this callback is
    ///       safe.
    virtual void on_acd_event(acd_event event, netif::ipv4_address addr) noexcept = 0;

protected:
    ~acd_observer() noexcept = default;
};

/// @brief Injected dependencies for @ref acd_client.
struct acd_deps
{
    eth::ethernet_layer& eth;              ///< Ethernet layer for sending ARP Probes/Announcements.
    pal::monotonic_clock& clock;           ///< Monotonic millisecond clock.
    pal::entropy_source* entropy{nullptr}; ///< Optional entropy for RFC 5227 random probe delays.
};

/// @brief RFC 5227 Section 1.1 timing constants and defense policy.
struct acd_config
{
    uint32_t probe_wait_ms{1000U};           ///< Maximum initial random delay before 1st probe.
    uint8_t probe_num{3U};                   ///< Number of ARP Probes transmitted.
    uint32_t probe_min_ms{1000U};            ///< Minimum delay between successive probes.
    uint32_t probe_max_ms{2000U};            ///< Maximum delay between successive probes.
    uint32_t announce_wait_ms{2000U};        ///< Wait after final probe before claiming address.
    uint8_t announce_num{2U};                ///< Number of ARP Announcements transmitted.
    uint32_t announce_interval_ms{2000U};    ///< Delay between successive announcements.
    uint8_t max_conflicts{10U};              ///< Conflicts before rate-limiting (RFC 5227 §2.1.1).
    uint32_t rate_limit_interval_ms{60000U}; ///< Delay between probe starts when rate-limited.
    uint32_t defend_interval_ms{10000U};     ///< Minimum interval between defensive announcements.
    defense_policy policy{defense_policy::defend_once}; ///< Active conflict-defense policy.
};

/// @brief Cumulative RFC 5227 ACD counters.
struct acd_stats
{
    uint32_t probes_sent{0};        ///< ARP Probes transmitted.
    uint32_t announcements_sent{0}; ///< ARP Announcements transmitted during claiming.
    uint32_t defenses_sent{0};      ///< Defensive ARP Announcements transmitted.
    uint32_t conflicts_detected{0}; ///< Total conflicts observed.
    uint32_t tx_errors{0};          ///< Ethernet/buffer errors when sending probes/announcements.
    uint32_t entropy_failures{0};   ///< Entropy errors that fell back to deterministic jitter.
};

/// @brief RFC 5227 IPv4 Address Conflict Detection client.
class acd_client final : public arp::arp_observer
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct an ACD client with injected dependencies and RFC 5227 config.
    /// @param deps Ethernet layer, monotonic clock, and optional entropy source.
    /// @param cfg Timing constants and defense policy (defaults to RFC 5227 Section 1.1).
    explicit acd_client(acd_deps deps, acd_config cfg = {}) noexcept;

    acd_client(const acd_client&) = delete;
    acd_client& operator=(const acd_client&) = delete;
    acd_client(acd_client&&) = delete;
    acd_client& operator=(acd_client&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return current ACD lifecycle state.
    [[nodiscard]] acd_state state() const noexcept;

    /// @brief Return the candidate or active IPv4 address currently tracked.
    [[nodiscard]] netif::ipv4_address target_ip() const noexcept;

    /// @brief Return cumulative ACD statistics.
    [[nodiscard]] const acd_stats& stats() const noexcept;

    // ── lifecycle ────────────────────────────────────────────

    /// @brief Begin RFC 5227 probing for @p candidate_ip on @p nif.
    /// @param nif Interface on which to probe and defend.
    /// @param candidate_ip Unicast IPv4 address to probe (must not be 0.0.0.0, broadcast, or
    /// mcast).
    /// @param observer Optional non-owning observer (must outlive active session or until @ref
    /// stop).
    /// @return @ref core::error::ok or @ref core::error::invalid_argument.
    /// @note Enforces RFC 5227 Section 2.1.1 rate limiting after @ref acd_config::max_conflicts
    ///       consecutive conflicts by delaying the first probe by @ref
    ///       acd_config::rate_limit_interval_ms.
    [[nodiscard]] core::error start(netif::network_interface& nif, netif::ipv4_address candidate_ip,
                                    acd_observer* observer = nullptr) noexcept;

    /// @brief Stop probing or defending and return to @ref acd_state::idle.
    void stop() noexcept;

    /// @brief Advance timers and transmit due ARP Probes or Announcements for @p nif.
    /// @param nif Network interface passed to @ref start.
    /// @return @ref core::error::ok or a transmission error.
    [[nodiscard]] core::error service(netif::network_interface& nif) noexcept;

    // ── arp::arp_observer interface ──────────────────────────

    /// @brief Inspect a validated inbound ARP packet for conflicts with the tracked address.
    /// @param nif Receiving network interface.
    /// @param pkt Decoded ARP packet.
    /// @return @ref core::error::ok or a defensive-announcement transmission error.
    [[nodiscard]] core::error on_arp_packet(netif::network_interface& nif,
                                            const arp::packet& pkt) noexcept override;

private:
    // ── helpers ──────────────────────────────────────────────

    /// @brief Compute a delay in [min_ms, max_ms] using entropy if available.
    [[nodiscard]] uint32_t random_delay_ms(uint32_t min_ms, uint32_t max_ms) noexcept;

    /// @brief Transmit one ARP Announcement, advance state, and optionally notify @ref
    /// acd_event::bound.
    [[nodiscard]] core::error send_announcement(netif::network_interface& nif,
                                                core::timestamp_ms now_ms,
                                                bool notify_bound) noexcept;

    /// @brief Build and broadcast an RFC 5227 ARP Probe or ARP Announcement.
    [[nodiscard]] core::error send_arp(netif::network_interface& nif,
                                       netif::ipv4_address sender_ip) noexcept;

    eth::ethernet_layer& m_eth;
    pal::monotonic_clock& m_clock;
    pal::entropy_source* m_entropy{nullptr};
    acd_config m_config;
    acd_observer* m_observer{nullptr};
    acd_state m_state{acd_state::idle};
    core::interface_id m_if_id{0};
    netif::ipv4_address m_target_ip{};
    core::timestamp_ms m_next_action_ms{0};
    core::timestamp_ms m_last_defend_ms{0};
    uint8_t m_probes_sent{0};
    uint8_t m_announces_sent{0};
    uint8_t m_recent_conflicts{0};
    bool m_has_defended{false};
    acd_stats m_stats{};
};

} // namespace charon::acd
