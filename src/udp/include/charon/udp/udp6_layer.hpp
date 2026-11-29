// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file udp6_layer.hpp
/// @brief Layer-4 UDP over IPv6 endpoint demultiplexer and transmitter (RFC 768 / RFC 8200 §8.1).

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/core/result.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/udp/header.hpp"
#include "charon/udp/udp_layer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::udp
{

/// @brief Metadata delivered alongside an inbound UDP/IPv6 datagram payload.
struct datagram6_info
{
    netif::network_interface& nif; ///< Network interface on which the datagram arrived.
    netif::ipv6_address src_ip{};  ///< Remote sender IPv6 address.
    netif::ipv6_address dst_ip{};  ///< Local destination IPv6 address.
    uint16_t src_port{0};          ///< Remote sender UDP port.
    uint16_t dst_port{0};          ///< Local destination UDP port.
};

/// @brief Non-owning observer interface for receiving UDP/IPv6 datagrams on a bound port.
class datagram6_observer
{
public:
    /// @brief Invoked when a valid UDP/IPv6 datagram matches the observer's bound endpoint.
    /// @param info Addressing and interface metadata for the datagram.
    /// @param payload Read-only view of the UDP payload (valid only during this callback).
    virtual void on_udp6_datagram(const datagram6_info& info,
                                  std::span<const uint8_t> payload) noexcept = 0;

protected:
    ~datagram6_observer() noexcept = default;
};

/// @brief Injected dependencies for @ref udp6_layer.
struct udp6_deps
{
    ipv6::ipv6_layer& ipv6;                ///< Underlying IPv6 layer.
    pal::entropy_source* entropy{nullptr}; ///< Optional entropy source for ephemeral ports.
};

/// @brief Parameters for binding a local UDP/IPv6 endpoint.
struct bind6_params
{
    uint16_t local_port{0};         ///< Local port (0 requests ephemeral 49152..65535).
    netif::ipv6_address local_ip{}; ///< Specific local IPv6 address, or :: for wildcard.
    datagram6_observer& observer;   ///< Non-owning observer (must outlive binding).
};

/// @brief Parameters for sending an outbound UDP/IPv6 datagram.
struct send6_params
{
    uint16_t src_port{0};                         ///< Source UDP port (must be non-zero).
    netif::ipv6_address dst_ip{};                 ///< Destination IPv6 address (must be non-zero).
    uint16_t dst_port{0};                         ///< Destination UDP port (must be non-zero).
    uint8_t hop_limit{ipv6::k_default_hop_limit}; ///< IPv6 Hop Limit.
};

/// @brief Layer-4 UDP over IPv6 demultiplexer and transmitter with fixed-capacity endpoint table.
class udp6_layer final : public ipv6::protocol_handler
{
public:
    /// @brief Fixed compile-time capacity of the bound UDP/IPv6 endpoint table.
    static constexpr size_t k_max_endpoints = 8U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct a UDP/IPv6 layer bound to an IPv6 layer and optional entropy source.
    /// @param deps Injected IPv6 layer and optional entropy source.
    explicit udp6_layer(udp6_deps deps) noexcept;

    udp6_layer(const udp6_layer&) = delete;
    udp6_layer& operator=(const udp6_layer&) = delete;
    udp6_layer(udp6_layer&&) = delete;
    udp6_layer& operator=(udp6_layer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative UDP/IPv6 statistics.
    [[nodiscard]] const udp_stats& stats() const noexcept;

    /// @brief Return the number of currently bound UDP/IPv6 endpoints.
    [[nodiscard]] size_t bound_count() const noexcept;

    // ── endpoint management ──────────────────────────────────

    /// @brief Bind a UDP/IPv6 endpoint to receive datagrams.
    /// @param params Port (0 for ephemeral), optional local IPv6 filter, and observer reference.
    /// @return Bound local port number on success, or an error code.
    [[nodiscard]] core::result<uint16_t> bind(const bind6_params& params) noexcept;

    /// @brief Unbind the UDP/IPv6 endpoint on @p local_port (matching @p local_ip).
    /// @param local_port Bound port number.
    /// @param local_ip Bound local IPv6 address (default :: wildcard).
    /// @return @ref core::error::ok or @ref core::error::not_found.
    [[nodiscard]] core::error unbind(uint16_t local_port,
                                     netif::ipv6_address local_ip = {}) noexcept;

    // ── data path ────────────────────────────────────────────

    /// @brief Allocate a packet buffer, copy @p payload, encapsulate UDP/IPv6, and transmit.
    /// @param nif Outbound network interface.
    /// @param params Source/destination ports, destination IPv6 address, and hop limit.
    /// @param payload UDP payload bytes.
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] core::error send(netif::network_interface& nif, const send6_params& params,
                                   std::span<const uint8_t> payload) noexcept;

    /// @brief Prepend a UDP header to an owned @ref core::packet_lease and transmit over IPv6.
    /// @param nif Outbound network interface.
    /// @param params Source/destination ports, destination IPv6 address, and hop limit.
    /// @param payload Owned packet buffer with headroom >= Ethernet + IPv6 + UDP (62 bytes).
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] core::error send_buffer(netif::network_interface& nif, const send6_params& params,
                                          core::packet_lease payload) noexcept;

    // ── ipv6::protocol_handler interface ─────────────────────

    /// @brief Process an inbound UDP segment delivered by @ref ipv6::ipv6_layer.
    /// @param nif Receiving network interface.
    /// @param ip6_hdr Decoded 40-byte IPv6 base header.
    /// @param payload Owned packet buffer positioned at the UDP header.
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] core::error on_ipv6_payload(netif::network_interface& nif,
                                              const ipv6::header& ip6_hdr,
                                              core::packet_lease payload) noexcept override;

private:
    struct endpoint
    {
        bool bound{false};
        uint16_t port{0};
        netif::ipv6_address local_ip{};
        datagram6_observer* observer{nullptr};
    };

    [[nodiscard]] bool port_in_use(uint16_t port, const netif::ipv6_address& ip) const noexcept;
    [[nodiscard]] core::result<uint16_t> allocate_ephemeral_port() noexcept;

    ipv6::ipv6_layer& m_ipv6;
    pal::entropy_source* m_entropy{nullptr};
    std::array<endpoint, k_max_endpoints> m_endpoints{};
    udp_stats m_stats{};
    uint16_t m_next_ephemeral{k_ephemeral_port_min};
    uint8_t m_bound_count{0U};
};

} // namespace charon::udp
