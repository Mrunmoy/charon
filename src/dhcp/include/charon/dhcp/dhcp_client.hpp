// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file dhcp_client.hpp
/// @brief RFC 2131 / RFC 2132 DHCPv4 client state machine over @ref charon::udp::udp_layer.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/timer_scheduler.hpp"
#include "charon/dhcp/message.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/monotonic_clock.hpp"
#include "charon/udp/udp_layer.hpp"

#include <array>
#include <cstdint>

namespace charon::dhcp
{

/// @brief RFC 2131 Section 4.4 DHCPv4 client lifecycle states.
enum class dhcp_state : uint8_t
{
    idle = 0,   ///< Client stopped; UDP port 68 unbound.
    selecting,  ///< Sent DHCPDISCOVER; waiting for DHCPOFFER.
    requesting, ///< Sent DHCPREQUEST for an offer; waiting for DHCPACK/NAK.
    bound,      ///< Active lease configured on the network interface.
    renewing,   ///< T1 elapsed; unicasting DHCPREQUEST to leasing server.
    rebinding,  ///< T2 elapsed; broadcasting DHCPREQUEST to any server.
};

/// @brief Events emitted by @ref dhcp_client to its registered @ref dhcp_observer.
enum class dhcp_event : uint8_t
{
    lease_bound = 0, ///< New lease acquired and applied to the network interface.
    lease_renewed,   ///< Existing lease renewed or rebound.
    lease_lost,      ///< Lease expired or rejected via DHCPNAK; interface IP cleared.
};

/// @brief Active DHCPv4 lease parameters.
struct lease_info
{
    netif::ipv4_address address{};
    netif::ipv4_address netmask{};
    netif::ipv4_address gateway{};
    netif::ipv4_address server_id{};
    std::array<netif::ipv4_address, k_max_dns_servers> dns_servers{};
    uint8_t dns_count{0};
    uint32_t lease_time_s{0};
    uint32_t t1_s{0};
    uint32_t t2_s{0};
};

/// @brief Non-owning observer notified of DHCPv4 lease lifecycle events.
class dhcp_observer
{
public:
    /// @brief Invoked synchronously when a lease is bound, renewed, or lost.
    /// @param event Lease transition event.
    /// @param lease Active lease details (zeroed on @ref dhcp_event::lease_lost).
    /// @note Invoked at the tail of @ref dhcp_client::on_udp_datagram or @ref dhcp_client::service;
    ///       calling @ref dhcp_client::stop, @ref dhcp_client::release, or @ref
    ///       dhcp_client::decline from inside the callback is safe.
    virtual void on_dhcp_event(dhcp_event event, const lease_info& lease) noexcept = 0;

protected:
    ~dhcp_observer() noexcept = default;
};

/// @brief Injected dependencies for @ref dhcp_client.
struct dhcp_deps
{
    udp::udp_layer& udp;                   ///< Underlying UDP layer (binds client port 68).
    pal::monotonic_clock& clock;           ///< Monotonic millisecond clock.
    pal::entropy_source* entropy{nullptr}; ///< Optional entropy source for transaction IDs (xid).
};

/// @brief Configurable retry and backoff parameters for @ref dhcp_client.
struct dhcp_config
{
    uint32_t initial_retry_ms{4000U}; ///< Initial retransmission timeout (RFC 2131: 4 s).
    uint32_t max_retry_ms{64000U};    ///< Maximum exponential backoff cap (RFC 2131: 64 s).
    uint8_t max_request_retries{4U};  ///< REQUESTING retries before falling back to SELECTING.
};

/// @brief Cumulative DHCPv4 client counters.
struct dhcp_stats
{
    uint32_t tx_discover{0};
    uint32_t tx_request{0};
    uint32_t tx_release{0};
    uint32_t tx_decline{0};
    uint32_t rx_offer{0};
    uint32_t rx_ack{0};
    uint32_t rx_nak{0};
    uint32_t rx_ignored{0};
    uint32_t rx_malformed{0};
    uint32_t tx_errors{0};
    uint32_t entropy_failures{0};
};

/// @brief Zero-allocation RFC 2131 DHCPv4 client state machine.
class dhcp_client final : public udp::datagram_observer
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct a DHCPv4 client with injected dependencies and retry configuration.
    /// @param deps UDP layer, monotonic clock, and optional entropy source.
    /// @param cfg Retry and backoff configuration.
    explicit dhcp_client(dhcp_deps deps, dhcp_config cfg = {}) noexcept;

    dhcp_client(const dhcp_client&) = delete;
    dhcp_client& operator=(const dhcp_client&) = delete;
    dhcp_client(dhcp_client&&) = delete;
    dhcp_client& operator=(dhcp_client&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return current RFC 2131 client state.
    [[nodiscard]] dhcp_state state() const noexcept;

    /// @brief Return current transaction identifier (xid).
    [[nodiscard]] uint32_t xid() const noexcept;

    /// @brief Return active lease parameters (valid in BOUND, RENEWING, REBINDING).
    [[nodiscard]] const lease_info& lease() const noexcept;

    /// @brief Return cumulative DHCPv4 statistics.
    [[nodiscard]] const dhcp_stats& stats() const noexcept;

    // ── lifecycle ────────────────────────────────────────────

    /// @brief Bind UDP port 68, enter SELECTING, and broadcast an initial DHCPDISCOVER.
    /// @param nif Network interface to configure.
    /// @param observer Optional non-owning observer (must outlive session or until @ref stop).
    /// @return @ref core::error::ok or a UDP bind / TX error.
    [[nodiscard]] core::error start(netif::network_interface& nif,
                                    dhcp_observer* observer = nullptr) noexcept;

    /// @brief Stop the client, unbind UDP port 68, and return to @ref dhcp_state::idle.
    /// @return @ref core::error::ok or a UDP unbind error.
    [[nodiscard]] core::error stop() noexcept;

    /// @brief Send DHCPRELEASE for the active lease, clear interface IPv4 config, and stop.
    /// @param nif Network interface holding the lease.
    /// @return @ref core::error::ok, @ref core::error::invalid_state, or a TX/unbind error.
    [[nodiscard]] core::error release(netif::network_interface& nif) noexcept;

    /// @brief Send DHCPDECLINE (e.g., after RFC 5227 ACD conflict), clear IP, and restart
    /// discovery.
    /// @param nif Network interface whose offered/bound IP conflicted.
    /// @return @ref core::error::ok, @ref core::error::invalid_state, or a TX error.
    [[nodiscard]] core::error decline(netif::network_interface& nif) noexcept;

    /// @brief Advance retransmission, T1 renewal, T2 rebinding, and lease expiration timers.
    /// @param nif Network interface passed to @ref start.
    /// @return @ref core::error::ok or a transmission/interface error.
    [[nodiscard]] core::error service(netif::network_interface& nif) noexcept;

    // ── udp::datagram_observer interface ─────────────────────

    /// @brief Process an inbound DHCPv4 UDP datagram on port 68.
    /// @param info Source/destination IP and UDP port metadata.
    /// @param payload Raw DHCPv4 message bytes.
    void on_udp_datagram(const udp::datagram_info& info,
                         std::span<const uint8_t> payload) noexcept override;

private:
    // ── helpers ──────────────────────────────────────────────

    /// @brief Generate a fresh non-zero 32-bit transaction ID.
    [[nodiscard]] uint32_t next_xid() noexcept;

    /// @brief Compute elapsed seconds since acquisition began (clamped to UINT16_MAX).
    [[nodiscard]] uint16_t elapsed_secs(core::timestamp_ms now_ms) const noexcept;

    /// @brief Serialize and transmit a DHCPv4 message via @ref udp::udp_layer.
    [[nodiscard]] core::error send_dhcp(netif::network_interface& nif, netif::ipv4_address dst_ip,
                                        const build_params& params) noexcept;

    /// @brief Begin a fresh SELECTING cycle with a new xid and broadcast DHCPDISCOVER.
    [[nodiscard]] core::error enter_selecting(netif::network_interface& nif,
                                              core::timestamp_ms now_ms) noexcept;

    /// @brief Clear the interface's IPv4 configuration to 0.0.0.0.
    [[nodiscard]] core::error clear_interface_ip(netif::network_interface& nif) noexcept;

    udp::udp_layer& m_udp;
    pal::monotonic_clock& m_clock;
    pal::entropy_source* m_entropy{nullptr};
    dhcp_config m_config;
    dhcp_observer* m_observer{nullptr};
    dhcp_state m_state{dhcp_state::idle};
    bool m_port_bound{false};
    core::interface_id m_if_id{0};
    uint32_t m_xid{0};
    uint32_t m_xid_fallback{0x43484152U};
    core::timestamp_ms m_start_ms{0};
    core::timestamp_ms m_retry_ms{0};
    uint32_t m_backoff_ms{0};
    uint8_t m_request_retries{0};
    core::timestamp_ms m_t1_ms{0};
    core::timestamp_ms m_t2_ms{0};
    core::timestamp_ms m_expiry_ms{0};
    netif::ipv4_address m_offered_ip{};
    netif::ipv4_address m_offered_server{};
    lease_info m_lease{};
    dhcp_stats m_stats{};
};

} // namespace charon::dhcp
