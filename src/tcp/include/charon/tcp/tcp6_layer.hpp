// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file tcp6_layer.hpp
/// @brief Zero-allocation RFC 9293 / RFC 5961 / RFC 8200 TCP over IPv6 connection engine.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/core/result.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/monotonic_clock.hpp"
#include "charon/tcp/congestion.hpp"
#include "charon/tcp/header.hpp"
#include "charon/tcp/rtt.hpp"
#include "charon/tcp/tcp_layer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::tcp
{

/// @brief Injected dependencies for @ref tcp6_layer.
struct tcp6_deps
{
    ipv6::ipv6_layer& ipv6;                ///< Underlying IPv6 layer.
    pal::monotonic_clock& clock;           ///< Monotonic millisecond clock.
    pal::entropy_source* entropy{nullptr}; ///< Optional entropy for ISNs and ephemeral ports.
};

/// @brief Parameters for initiating an active TCP/IPv6 connection (@ref tcp6_layer::connect).
struct connect6_params
{
    netif::ipv6_address remote_ip{}; ///< Remote unicast IPv6 address.
    uint16_t remote_port{0};         ///< Remote TCP port (must be non-zero).
    uint16_t local_port{0};          ///< Local TCP port (0 allocates ephemeral 49152..65535).
    tcp_observer& observer;          ///< Non-owning observer (must outlive connection).
};

/// @brief Zero-allocation RFC 9293 / RFC 5961 TCP over IPv6 engine with fixed-capacity TCB pool.
class tcp6_layer final : public ipv6::protocol_handler
{
public:
    /// @brief Fixed compile-time capacity of concurrent TCP/IPv6 control blocks.
    static constexpr size_t k_max_connections = 8U;

    /// @brief Per-connection static TX ring buffer capacity in bytes.
    static constexpr size_t k_tx_buffer_size = 4096U;

    /// @brief Advertised receive window per connection in bytes.
    static constexpr uint16_t k_rx_window_size = 4096U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct a TCP/IPv6 layer with injected IPv6, clock, and optional entropy.
    /// @param deps Injected IPv6 layer, monotonic clock, and optional entropy source.
    /// @param cfg Timer and half-open connection limits.
    explicit tcp6_layer(tcp6_deps deps, tcp_config cfg = {}) noexcept;

    tcp6_layer(const tcp6_layer&) = delete;
    tcp6_layer& operator=(const tcp6_layer&) = delete;
    tcp6_layer(tcp6_layer&&) = delete;
    tcp6_layer& operator=(tcp6_layer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative TCP/IPv6 layer statistics.
    [[nodiscard]] const tcp_stats& stats() const noexcept;

    /// @brief Return the current @ref tcp_state of @p handle, or @ref tcp_state::closed if invalid.
    /// @param handle Generational handle to inspect.
    /// @return Active state of the TCB, or @ref tcp_state::closed if stale/closed.
    [[nodiscard]] tcp_state state_of(connection_handle handle) const noexcept;

    /// @brief Return the number of non-closed TCB slots.
    [[nodiscard]] size_t active_count() const noexcept;

    // ── connection API ───────────────────────────────────────

    /// @brief Open a passive TCP/IPv6 listener on @p params.local_port.
    /// @param params Local port and observer inherited by accepted connections.
    /// @return Listener handle on success, or an error code.
    [[nodiscard]] core::result<connection_handle> listen(const listen_params& params) noexcept;

    /// @brief Initiate an active 3-way TCP/IPv6 handshake to @p params.remote_ip:@p
    ///        params.remote_port.
    /// @param nif Outbound network interface (must have a configured non-tentative IPv6 address).
    /// @param params Remote IPv6 endpoint, optional local port, and observer.
    /// @return Connection handle on success, or an error code.
    [[nodiscard]] core::result<connection_handle> connect(netif::network_interface& nif,
                                                          const connect6_params& params) noexcept;

    /// @brief Queue up to @p data.size() bytes into the connection's TX ring and flush segments.
    /// @param nif Outbound network interface.
    /// @param handle Active connection handle.
    /// @param data Bytes to append to the outbound TCP stream.
    /// @return Number of bytes queued (may be partial; if flushing fails after queueing, RTO is
    ///         armed for retry and the queued count is returned to prevent caller duplication),
    ///         @ref core::error::would_block if TX ring is full, @ref core::error::not_found if
    ///         handle is stale, or @ref core::error::invalid_state.
    [[nodiscard]] core::result<size_t> send(netif::network_interface& nif, connection_handle handle,
                                            std::span<const uint8_t> data) noexcept;

    /// @brief Initiate a graceful FIN close (or close a listener/SYN-SENT socket immediately).
    /// @param nif Outbound network interface.
    /// @param handle Connection or listener handle to close.
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] core::error close(netif::network_interface& nif,
                                    connection_handle handle) noexcept;

    /// @brief Immediately abort a connection by transmitting RST and reclaiming the TCB.
    /// @param nif Outbound network interface.
    /// @param handle Connection handle to abort.
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] core::error abort(netif::network_interface& nif,
                                    connection_handle handle) noexcept;

    /// @brief Pause or resume inbound receive window advertisement for flow-control backpressure.
    /// @param nif Network interface used to transmit an immediate window-update ACK on resume.
    /// @param handle Connection handle to pause or resume.
    /// @param paused When true, advertises RCV.WND=0 (RFC 9293 §3.10.7.4); when false, restores
    ///               the receive window and transmits an immediate window-update ACK.
    /// @return @ref core::error::ok, @ref core::error::not_found, or a transmission error.
    [[nodiscard]] core::error set_recv_paused(netif::network_interface& nif,
                                              connection_handle handle, bool paused) noexcept;

    /// @brief Service RTO retransmissions, persist probes, and TIME-WAIT expirations for @p nif.
    /// @param nif Network interface whose TCB timers are serviced.
    /// @return @ref core::error::ok or the first transmission error encountered.
    [[nodiscard]] core::error service(netif::network_interface& nif) noexcept;

    // ── ipv6::protocol_handler interface ─────────────────────

    /// @brief Process an inbound TCP segment delivered by @ref ipv6::ipv6_layer.
    /// @param nif Receiving network interface.
    /// @param ip6_hdr Decoded 40-byte IPv6 base header.
    /// @param payload Owned packet buffer positioned at the TCP header.
    /// @return @ref core::error::ok or a codec/checksum/transmission error.
    [[nodiscard]] core::error on_ipv6_payload(netif::network_interface& nif,
                                              const ipv6::header& ip6_hdr,
                                              core::packet_lease payload) noexcept override;

private:
    struct tcb
    {
        tcp_state state{tcp_state::closed};
        uint16_t generation{1U};
        core::interface_id if_id{0};
        netif::ipv6_address local_ip{};
        netif::ipv6_address remote_ip{};
        uint16_t local_port{0};
        uint16_t remote_port{0};
        tcp_observer* observer{nullptr};

        uint32_t snd_una{0};
        uint32_t snd_nxt{0};
        uint32_t snd_wnd{0};
        uint32_t rcv_nxt{0};
        uint16_t peer_mss{k_default_ipv6_mss};
        bool rx_paused{false};

        std::array<uint8_t, k_tx_buffer_size> tx_buf{};
        size_t tx_head{0};
        size_t tx_len{0};
        bool fin_queued{false};
        bool fin_sent{false};

        rtt_estimator rtt{};
        newreno_controller cc{};
        bool rto_armed{false};
        core::timestamp_ms rto_deadline_ms{0};
        uint8_t retransmits{0};
        bool persist_armed{false};
        core::timestamp_ms persist_deadline_ms{0};
        uint32_t persist_interval_ms{1000U};
        bool rtt_timing{false};
        uint32_t rtt_seq{0};
        core::timestamp_ms rtt_sent_ms{0};
        bool seg_retransmitted{false};
        core::timestamp_ms time_wait_deadline_ms{0};
    };

    [[nodiscard]] tcb* lookup_handle(connection_handle handle) noexcept;
    [[nodiscard]] const tcb* lookup_handle(connection_handle handle) const noexcept;
    [[nodiscard]] size_t allocate_slot() noexcept;
    void release_slot(size_t idx) noexcept;
    [[nodiscard]] uint32_t generate_isn(const netif::ipv6_address& local_ip, uint16_t local_port,
                                        const netif::ipv6_address& remote_ip,
                                        uint16_t remote_port) noexcept;
    [[nodiscard]] core::result<uint16_t> allocate_ephemeral_port() noexcept;
    [[nodiscard]] bool local_port_in_use(uint16_t port) const noexcept;
    [[nodiscard]] core::error send_segment(netif::network_interface& nif,
                                           const ipv6_endpoints& endpoints, const header& hdr,
                                           std::span<const uint8_t> payload) noexcept;
    [[nodiscard]] core::error send_rst_for_unmatched(netif::network_interface& nif,
                                                     const ipv6::header& ip6_hdr,
                                                     const header& seg) noexcept;
    [[nodiscard]] core::error flush_tx(netif::network_interface& nif, size_t idx) noexcept;
    [[nodiscard]] core::error handle_listen(netif::network_interface& nif, size_t listen_idx,
                                            const ipv6::header& ip6_hdr,
                                            const header& seg) noexcept;
    [[nodiscard]] core::error handle_syn_sent(netif::network_interface& nif, size_t idx,
                                              const header& seg) noexcept;
    [[nodiscard]] core::error handle_connected(netif::network_interface& nif, size_t idx,
                                               const header& seg,
                                               std::span<const uint8_t> data) noexcept;

    ipv6::ipv6_layer& m_ipv6;
    pal::monotonic_clock& m_clock;
    pal::entropy_source* m_entropy{nullptr};
    tcp_config m_cfg{};
    std::array<tcb, k_max_connections> m_tcbs{};
    tcp_stats m_stats{};
    uint16_t m_next_ephemeral{49152U};
    uint32_t m_isn_counter{0x2468ACE0U};
};

} // namespace charon::tcp
