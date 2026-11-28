// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file icmp_layer.hpp
/// @brief RFC 792 / RFC 6633 / RFC 6918 ICMPv4 Echo responder, client, and error handler.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/icmp/packet.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"

#include <cstdint>
#include <span>

namespace charon::icmp
{

/// @brief Echo Reply notification fields delivered to @ref echo_reply_observer.
struct echo_reply_info
{
    netif::ipv4_address src{};        ///< Responder's IPv4 address.
    uint16_t id{0};                   ///< Echo identifier.
    uint16_t seq{0};                  ///< Echo sequence number.
    std::span<const uint8_t> payload; ///< Non-owning view of echoed data bytes.
};

/// @brief Abstract observer notified when an ICMPv4 Echo Reply arrives.
class echo_reply_observer
{
public:
    /// @brief Called synchronously when a valid ICMPv4 Echo Reply is received.
    /// @param reply Decoded Echo Reply metadata and payload view (valid only during the callback).
    virtual void on_echo_reply(const echo_reply_info& reply) noexcept = 0;

protected:
    ~echo_reply_observer() noexcept = default;
};

/// @brief Parameters for sending an outbound ICMPv4 Echo Request.
struct echo_request_params
{
    netif::ipv4_address dst{}; ///< Target IPv4 address.
    uint16_t id{0};            ///< Echo identifier.
    uint16_t seq{0};           ///< Echo sequence number.
};

/// @brief Cumulative ICMPv4 layer counters.
struct icmp_stats
{
    uint32_t rx_echo_requests{0};      ///< Valid Echo Requests received.
    uint32_t rx_echo_replies{0};       ///< Valid Echo Replies received.
    uint32_t rx_errors{0};             ///< ICMP error messages received (unreachable/time/param).
    uint32_t rx_deprecated_ignored{0}; ///< Deprecated types silently ignored (RFC 6633 / 6918).
    uint32_t rx_unknown_ignored{0};    ///< Unknown/unhandled types silently discarded (RFC 1122).
    uint32_t rx_bad_checksum{0};       ///< Messages dropped for invalid checksum.
    uint32_t rx_malformed{0};          ///< Messages dropped for invalid length or code.
    uint32_t tx_echo_requests{0};      ///< Echo Requests transmitted.
    uint32_t tx_echo_replies{0};       ///< Echo Replies transmitted.
    uint32_t tx_errors{0};             ///< Outbound allocation or IPv4 transmission failures.
};

/// @brief Layer-3 ICMPv4 protocol handler registered with @ref ipv4::ipv4_layer.
class icmp_layer final : public ipv4::protocol_handler
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct an ICMPv4 layer bound to @p ipv4.
    /// @param ipv4 IPv4 layer used for transmitting Echo Requests and Replies.
    explicit icmp_layer(ipv4::ipv4_layer& ipv4) noexcept;

    icmp_layer(const icmp_layer&) = delete;
    icmp_layer& operator=(const icmp_layer&) = delete;
    icmp_layer(icmp_layer&&) = delete;
    icmp_layer& operator=(icmp_layer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative ICMPv4 statistics.
    [[nodiscard]] const icmp_stats& stats() const noexcept;

    // ── configuration ────────────────────────────────────────

    /// @brief Set or clear the optional observer for incoming Echo Replies.
    /// @param observer Non-owning pointer (must outlive registration), or nullptr to clear.
    void set_echo_reply_observer(echo_reply_observer* observer) noexcept;

    // ── data path ────────────────────────────────────────────

    /// @brief Build and transmit an ICMPv4 Echo Request via @ref ipv4::ipv4_layer.
    /// @param nif Outbound network interface.
    /// @param params Target IPv4 address, Echo ID, and sequence number.
    /// @param payload Optional Echo payload bytes.
    /// @return @ref core::error::ok or the underlying allocator/IPv4 error.
    [[nodiscard]] core::error send_echo_request(netif::network_interface& nif,
                                                const echo_request_params& params,
                                                std::span<const uint8_t> payload) noexcept;

    // ── protocol_handler interface ───────────────────────────

    /// @brief Process an inbound ICMPv4 payload delivered by @ref ipv4::ipv4_layer.
    /// @param nif Receiving network interface.
    /// @param ip_hdr Decoded IPv4 header.
    /// @param payload Owned packet buffer positioned at the ICMPv4 message.
    /// @return @ref core::error::ok on handled/ignored messages, or a validation/TX error.
    /// @note Silently ignores broadcast/multicast Echo Requests (RFC 1122 Section 3.2.2.6),
    ///       deprecated types (RFC 6633 / RFC 6918), and unknown types (RFC 1122 Section 3.2.2).
    [[nodiscard]] core::error on_ipv4_payload(netif::network_interface& nif,
                                              const ipv4::header& ip_hdr,
                                              core::packet_lease payload) noexcept override;

private:
    // ── helpers ──────────────────────────────────────────────

    /// @brief Lease a TX buffer, copy @p echo_data before the caller's lease is released, write
    ///        @p msg_hdr with checksum, and hand off to @ref ipv4::ipv4_layer.
    [[nodiscard]] core::error transmit_echo(netif::network_interface& nif, netif::ipv4_address dst,
                                            const header& msg_hdr,
                                            std::span<const uint8_t> echo_data) noexcept;

    ipv4::ipv4_layer& m_ipv4;
    echo_reply_observer* m_reply_observer{nullptr};
    icmp_stats m_stats{};
};

} // namespace charon::icmp
