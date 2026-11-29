// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file udp_layer.hpp
/// @brief Layer-4 UDP endpoint demultiplexer and datagram transmitter (RFC 768 / RFC 8085).

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/core/result.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/udp/header.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::udp
{

/// @brief Metadata delivered alongside an inbound UDP datagram payload.
struct datagram_info
{
    netif::network_interface& nif; ///< Network interface on which the datagram arrived.
    netif::ipv4_address src_ip{};  ///< Remote sender IPv4 address.
    netif::ipv4_address dst_ip{}; ///< Local destination IPv4 address (unicast/broadcast/multicast).
    uint16_t src_port{0};         ///< Remote sender UDP port.
    uint16_t dst_port{0};         ///< Local destination UDP port.
};

/// @brief Non-owning observer interface for receiving UDP datagrams on a bound port.
class datagram_observer
{
public:
    /// @brief Invoked when a valid UDP datagram matches the observer's bound endpoint.
    /// @param info Addressing and interface metadata for the datagram.
    /// @param payload Read-only view of the UDP payload (valid only during this callback).
    virtual void on_udp_datagram(const datagram_info& info,
                                 std::span<const uint8_t> payload) noexcept = 0;

protected:
    ~datagram_observer() noexcept = default;
};

/// @brief Injected dependencies for @ref udp_layer.
struct udp_deps
{
    ipv4::ipv4_layer& ipv4;                ///< Underlying IPv4 layer.
    pal::entropy_source* entropy{nullptr}; ///< Optional entropy source for RFC 6056 port choice.
};

/// @brief Parameters for binding a local UDP endpoint.
struct bind_params
{
    uint16_t local_port{0};         ///< Local port (0 requests an ephemeral port in 49152..65535).
    netif::ipv4_address local_ip{}; ///< Specific local IPv4 address, or 0.0.0.0 for wildcard.
    /// @brief Callback receiving matching datagrams.
    /// @warning The observer instance must remain alive until @ref udp_layer::unbind is called.
    /// @note Calling @ref udp_layer::send, @ref udp_layer::send_buffer, @ref udp_layer::bind, or
    ///       @ref udp_layer::unbind from inside @ref datagram_observer::on_udp_datagram is safe.
    datagram_observer& observer;
};

/// @brief Parameters for sending an outbound UDP datagram.
struct send_params
{
    uint16_t src_port{0};             ///< Source UDP port (must be non-zero).
    netif::ipv4_address dst_ip{};     ///< Destination IPv4 address (must be non-zero).
    uint16_t dst_port{0};             ///< Destination UDP port (must be non-zero).
    uint8_t ttl{ipv4::k_default_ttl}; ///< IPv4 time-to-live.
    bool dont_fragment{true};         ///< Set IPv4 DF flag.
};

/// @brief Cumulative UDP layer statistics.
struct udp_stats
{
    uint32_t rx_delivered{0};    ///< Valid datagrams delivered to a bound endpoint.
    uint32_t rx_malformed{0};    ///< Datagrams dropped for invalid length or zero dst_port.
    uint32_t rx_bad_checksum{0}; ///< Datagrams dropped for invalid UDP checksum.
    uint32_t rx_no_port{0};      ///< Valid datagrams with no matching bound endpoint.
    uint32_t tx_sent{0};         ///< Datagrams passed to IPv4 for transmission.
    uint32_t tx_errors{0};       ///< Outbound validation, buffer allocation, or IPv4 TX failures.
    uint32_t entropy_failures{
        0}; ///< Entropy source errors that fell back to sequential port selection.
};

/// @brief Layer-4 UDP demultiplexer and transmitter with fixed-capacity endpoint table.
class udp_layer final : public ipv4::protocol_handler
{
public:
    /// @brief Fixed compile-time capacity of the bound UDP endpoint table.
    static constexpr size_t k_max_endpoints = 8U;
    static_assert(k_max_endpoints <= 255U, "Endpoint index metadata uses uint8_t");

    // ── construction ─────────────────────────────────────────

    /// @brief Construct a UDP layer bound to an IPv4 layer and optional entropy source.
    /// @param deps Injected IPv4 layer and optional entropy source.
    explicit udp_layer(udp_deps deps) noexcept;

    udp_layer(const udp_layer&) = delete;
    udp_layer& operator=(const udp_layer&) = delete;
    udp_layer(udp_layer&&) = delete;
    udp_layer& operator=(udp_layer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative UDP statistics.
    [[nodiscard]] const udp_stats& stats() const noexcept;

    /// @brief Return the number of currently bound UDP endpoints.
    [[nodiscard]] size_t bound_count() const noexcept;

    // ── endpoint management ──────────────────────────────────

    /// @brief Bind a UDP endpoint to receive datagrams.
    /// @param params Port (0 for ephemeral), optional local IP filter, and observer reference.
    /// @return Bound local port number on success, @ref core::error::already_exists if the
    ///         (port, local_ip) tuple is already bound, or @ref core::error::table_full.
    [[nodiscard]] core::result<uint16_t> bind(const bind_params& params) noexcept;

    /// @brief Unbind a previously bound UDP endpoint.
    /// @param local_port Local port number to unbind.
    /// @param local_ip Local IPv4 address passed at @ref bind time (default wildcard 0.0.0.0).
    /// @return @ref core::error::ok or @ref core::error::not_found.
    [[nodiscard]] core::error
    unbind(uint16_t local_port, netif::ipv4_address local_ip = netif::ipv4_address::any()) noexcept;

    // ── transmission ─────────────────────────────────────────

    /// @brief Allocate a packet buffer, copy @p payload, encapsulate UDP, and transmit via IPv4.
    /// @param nif Outbound network interface.
    /// @param params Source port, destination IP/port, TTL, and DF flag.
    /// @param payload Application payload bytes (may be empty).
    /// @return @ref core::error::ok or an underlying validation/allocation/IPv4 error.
    [[nodiscard]] core::error send(netif::network_interface& nif, const send_params& params,
                                   std::span<const uint8_t> payload) noexcept;

    /// @brief Prepend a UDP header to an existing @p payload buffer and transmit via IPv4.
    /// @param nif Outbound network interface.
    /// @param params Source port, destination IP/port, TTL, and DF flag.
    /// @param payload Owned packet buffer with headroom >= Ethernet + IPv4 + UDP (42 bytes).
    /// @return @ref core::error::ok or an underlying validation/headroom/IPv4 error.
    [[nodiscard]] core::error send_buffer(netif::network_interface& nif, const send_params& params,
                                          core::packet_lease payload) noexcept;

    // ── ipv4::protocol_handler interface ─────────────────────

    /// @brief Process an inbound UDP segment delivered by @ref ipv4::ipv4_layer.
    /// @param nif Receiving network interface.
    /// @param ip_hdr Decoded IPv4 header.
    /// @param payload Owned packet buffer positioned at the UDP header.
    /// @return @ref core::error::ok on delivery or unbound port drop, or a parse/checksum error.
    [[nodiscard]] core::error on_ipv4_payload(netif::network_interface& nif,
                                              const ipv4::header& ip_hdr,
                                              core::packet_lease payload) noexcept override;

private:
    struct endpoint_entry
    {
        uint16_t local_port{0};
        netif::ipv4_address local_ip{};
        datagram_observer* observer{nullptr};
    };

    // ── helpers ──────────────────────────────────────────────

    /// @brief Check whether a specific (port, local_ip) binding already exists.
    [[nodiscard]] bool is_bound(uint16_t port, netif::ipv4_address local_ip) const noexcept;

    /// @brief Check whether any endpoint (exact or wildcard) is bound to @p port.
    [[nodiscard]] bool is_port_in_use(uint16_t port) const noexcept;

    /// @brief Select an unused ephemeral port in [49152, 65535].
    [[nodiscard]] core::result<uint16_t> allocate_ephemeral_port() noexcept;

    /// @brief Find the best-matching endpoint for (dst_port, dst_ip): exact IP before wildcard.
    [[nodiscard]] datagram_observer* find_observer(uint16_t dst_port,
                                                   netif::ipv4_address dst_ip) const noexcept;

    ipv4::ipv4_layer& m_ipv4;
    pal::entropy_source* m_entropy{nullptr};
    std::array<endpoint_entry, k_max_endpoints> m_endpoints{};
    udp_stats m_stats{};
    uint16_t m_next_ephemeral{k_ephemeral_port_min};
    uint8_t m_bound_count{0U};
    uint8_t m_exact_ip_count{0U};
    uint8_t m_active_limit{0U};
    /// @brief Valid index of the sole bound endpoint only when @ref m_bound_count == 1;
    ///        otherwise holds the last occupied slot index and must not be read for dispatch.
    uint8_t m_single_idx{0U};
};

} // namespace charon::udp
