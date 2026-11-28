// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file igmp_layer.hpp
/// @brief RFC 2236 IGMPv2 wire codec and multicast host group membership state machine.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/core/result.hpp"
#include "charon/core/timer_scheduler.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/monotonic_clock.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::igmp
{

/// @brief Fixed IGMPv2 message size in bytes (RFC 2236 Section 2).
inline constexpr size_t k_message_size = 8U;

/// @brief IGMPv2 All-Systems multicast address (224.0.0.1).
inline constexpr netif::ipv4_address k_all_systems_group =
    netif::ipv4_address::from_octets(224U, 0U, 0U, 1U);

/// @brief IGMPv2 All-Routers multicast address (224.0.0.2, Leave Group destination).
inline constexpr netif::ipv4_address k_all_routers_group =
    netif::ipv4_address::from_octets(224U, 0U, 0U, 2U);

/// @brief IGMPv2 message types (RFC 2236 Section 2.1).
enum class message_type : uint8_t
{
    membership_query = 0x11U,     ///< General or Group-Specific Membership Query.
    v1_membership_report = 0x12U, ///< IGMPv1 Membership Report (for report suppression).
    v2_membership_report = 0x16U, ///< IGMPv2 Membership Report.
    leave_group = 0x17U           ///< IGMPv2 Leave Group.
};

/// @brief Decoded 8-byte IGMPv2 message.
struct message
{
    uint8_t type{0};             ///< IGMP message type (@ref message_type).
    uint8_t max_resp_time{0};    ///< Max Response Time in 1/10s units (queries only).
    uint16_t checksum{0};        ///< RFC 1071 ones'-complement checksum.
    netif::ipv4_address group{}; ///< Multicast group address (0.0.0.0 for General Query).

    /// @brief Memberwise equality comparison.
    [[nodiscard]] constexpr bool operator==(const message& other) const noexcept = default;
};

/// @brief Parse and checksum-validate an 8-byte IGMPv2 message from @p data.
/// @param data Raw IPv4 payload bytes.
/// @return Decoded @ref message, @ref core::error::invalid_length, or @ref
/// core::error::bad_checksum.
[[nodiscard]] core::result<message> parse_message(std::span<const uint8_t> data) noexcept;

/// @brief Serialize @p msg into @p out and compute the RFC 1071 checksum.
/// @param msg IGMPv2 message fields (checksum field ignored on input).
/// @param out Destination buffer of at least @ref k_message_size bytes.
/// @return @ref core::error::ok or @ref core::error::invalid_length.
[[nodiscard]] core::error write_message(const message& msg, std::span<uint8_t> out) noexcept;

/// @brief Injected dependencies for @ref igmp_layer.
struct igmp_deps
{
    ipv4::ipv4_layer& ipv4;                ///< IPv4 layer for transmitting IGMPv2 reports/leaves.
    pal::monotonic_clock& clock;           ///< Monotonic millisecond clock for delayed reports.
    pal::entropy_source* entropy{nullptr}; ///< Optional entropy source for report delay jitter.
};

/// @brief Tuning parameters for IGMPv2 host timers (RFC 2236 Section 8).
struct igmp_config
{
    uint32_t unsolicited_report_interval_ms{1000U}; ///< Delay before repeating initial Join report.
};

/// @brief Cumulative IGMPv2 layer statistics.
struct igmp_stats
{
    uint32_t rx_queries{0};      ///< Valid Membership Queries received.
    uint32_t rx_reports{0};      ///< Valid Membership Reports received.
    uint32_t tx_reports{0};      ///< Membership Reports transmitted.
    uint32_t tx_leaves{0};       ///< Leave Group messages transmitted.
    uint32_t suppressed{0};      ///< Delayed reports suppressed by peer reports (RFC 2236 §3).
    uint32_t rx_bad_checksum{0}; ///< Messages dropped for invalid checksum.
    uint32_t rx_malformed{0};    ///< Messages dropped for invalid length or group field.
};

/// @brief RFC 2236 IGMPv2 host group membership engine with fixed static group table.
class igmp_layer final : public ipv4::protocol_handler, public ipv4::multicast_filter
{
public:
    /// @brief Maximum simultaneously joined multicast groups.
    static constexpr size_t k_max_groups = 8U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct an IGMPv2 host layer.
    /// @param deps Injected IPv4, clock, and optional entropy dependencies.
    /// @param config Timer tuning configuration.
    explicit igmp_layer(igmp_deps deps, igmp_config config = {}) noexcept;

    igmp_layer(const igmp_layer&) = delete;
    igmp_layer& operator=(const igmp_layer&) = delete;
    igmp_layer(igmp_layer&&) = delete;
    igmp_layer& operator=(igmp_layer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative IGMPv2 statistics.
    [[nodiscard]] const igmp_stats& stats() const noexcept;

    /// @brief Return true if @p group is joined on @p if_id (224.0.0.1 is always joined).
    /// @param if_id Interface identifier.
    /// @param group Multicast group IPv4 address.
    /// @return True if currently a member.
    [[nodiscard]] bool is_member(core::interface_id if_id,
                                 netif::ipv4_address group) const noexcept override;

    // ── membership management ────────────────────────────────

    /// @brief Join IPv4 multicast @p group on @p nif and transmit an unsolicited IGMPv2 Report.
    /// @param nif Target network interface.
    /// @param group Multicast address in 224.0.0.0/4 (excluding 224.0.0.1).
    /// @return @ref core::error::ok, @ref core::error::invalid_argument,
    ///         @ref core::error::already_exists, @ref core::error::table_full, or TX error.
    [[nodiscard]] core::error join_group(netif::network_interface& nif,
                                         netif::ipv4_address group) noexcept;

    /// @brief Leave IPv4 multicast @p group on @p nif, sending Leave Group if last reporter.
    /// @param nif Target network interface.
    /// @param group Multicast address previously joined on @p nif.
    /// @return @ref core::error::ok, @ref core::error::not_found, or TX error.
    [[nodiscard]] core::error leave_group(netif::network_interface& nif,
                                          netif::ipv4_address group) noexcept;

    /// @brief Transmit any due delayed or unsolicited-repeat Membership Reports on @p nif.
    /// @param nif Target network interface.
    /// @return @ref core::error::ok or the first TX error encountered.
    [[nodiscard]] core::error service(netif::network_interface& nif) noexcept;

    // ── ipv4::protocol_handler interface ─────────────────────

    /// @brief Process an inbound IGMPv2 message delivered by @ref ipv4::ipv4_layer.
    /// @param nif Receiving network interface.
    /// @param hdr Decoded IPv4 header.
    /// @param payload Owned packet buffer positioned at the IGMPv2 message.
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] core::error on_ipv4_payload(netif::network_interface& nif,
                                              const ipv4::header& hdr,
                                              core::packet_lease payload) noexcept override;

private:
    struct group_entry
    {
        bool occupied{false};
        core::interface_id if_id{0};
        netif::ipv4_address group{};
        bool timer_armed{false};
        bool last_reporter{false};
        core::timestamp_ms report_deadline_ms{0};
    };

    // ── helpers ──────────────────────────────────────────────

    /// @brief Schedule a delayed report for @p entry within @p max_delay_ms.
    void schedule_report(group_entry& entry, core::timestamp_ms now_ms,
                         uint32_t max_delay_ms) noexcept;

    /// @brief Transmit an IGMPv2 Membership Report or Leave Group message (TTL = 1).
    [[nodiscard]] core::error send_igmp(netif::network_interface& nif, message_type type,
                                        netif::ipv4_address dst,
                                        netif::ipv4_address group) noexcept;

    ipv4::ipv4_layer& m_ipv4;
    pal::monotonic_clock& m_clock;
    pal::entropy_source* m_entropy{nullptr};
    igmp_config m_config{};
    std::array<group_entry, k_max_groups> m_groups{};
    igmp_stats m_stats{};
};

} // namespace charon::igmp
