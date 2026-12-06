// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file tcp_layer.hpp
/// @brief Zero-allocation RFC 9293 / RFC 5961 / RFC 6298 / RFC 5681 TCP connection engine.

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
#include "charon/tcp/congestion.hpp"
#include "charon/tcp/header.hpp"
#include "charon/tcp/rtt.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::tcp
{

/// @brief RFC 9293 Section 3.3.2 TCP connection lifecycle states.
enum class tcp_state : uint8_t
{
    closed = 0,
    listen,
    syn_sent,
    syn_received,
    established,
    fin_wait_1,
    fin_wait_2,
    close_wait,
    closing,
    last_ack,
    time_wait,
};

/// @brief Generational handle referencing a TCB slot in @ref tcp_layer.
struct connection_handle
{
    uint16_t index{0xFFFFU}; ///< Slot index in the static TCB table.
    uint16_t generation{0U}; ///< Monotonic generation counter to detect stale handles.

    /// @brief Return true if this handle refers to a potentially valid slot.
    [[nodiscard]] constexpr bool valid() const noexcept
    {
        return index != 0xFFFFU;
    }

    /// @brief Compare two connection handles for exact slot and generation equality.
    [[nodiscard]] constexpr bool
    operator==(const connection_handle& other) const noexcept = default;
};

/// @brief Non-owning observer notified of TCP connection lifecycle and inbound stream data.
/// @note Callbacks execute synchronously inside @ref tcp_layer::on_ipv4_payload and
///       @ref tcp_layer::service. Calling @ref tcp_layer::send, @ref tcp_layer::close,
///       @ref tcp_layer::abort, @ref tcp_layer::connect, or @ref tcp_layer::listen from inside
///       a callback is safe; the engine validates TCB generation after every callback return.
class tcp_observer
{
public:
    /// @brief Invoked when an active or passive connection reaches @ref tcp_state::established.
    /// @param handle Connection handle for the established TCB.
    virtual void on_tcp_connected(connection_handle handle) noexcept = 0;

    /// @brief Invoked when contiguous in-order stream bytes arrive on @p handle.
    /// @param handle Connection handle.
    /// @param data Read-only view of received bytes (valid only during this callback).
    virtual void on_tcp_data(connection_handle handle, std::span<const uint8_t> data) noexcept = 0;

    /// @brief Invoked when the peer closes cleanly (FIN), resets (RST), or times out.
    /// @param handle Connection handle.
    /// @param reason @ref core::error::ok on graceful peer FIN, or @ref core::error::timeout /
    ///               @ref core::error::not_connected on reset/abort.
    /// @note Fires only for connections previously reported via @ref on_tcp_connected or actively
    ///       opened via @ref tcp_layer::connect (passive half-open @ref tcp_state::syn_received
    ///       TCBs that time out or receive RST are reclaimed silently).
    virtual void on_tcp_closed(connection_handle handle, core::error reason) noexcept = 0;

protected:
    ~tcp_observer() noexcept = default;
};

/// @brief Return true if aborting/timing out a TCB in @p state should notify
///        @ref tcp_observer::on_tcp_closed.
/// @param state Current TCP state prior to TCB teardown.
/// @return False for passive half-open @ref tcp_state::syn_received (never reported to the
///         observer via @ref tcp_observer::on_tcp_connected); true otherwise.
[[nodiscard]] constexpr bool notifies_close(const tcp_state state) noexcept
{
    return state != tcp_state::syn_received;
}

/// @brief Injected dependencies for @ref tcp_layer.
struct tcp_deps
{
    ipv4::ipv4_layer& ipv4;                ///< Underlying IPv4 layer.
    pal::monotonic_clock& clock;           ///< Monotonic millisecond clock.
    pal::entropy_source* entropy{nullptr}; ///< Optional entropy for ISNs and ephemeral ports.
};

/// @brief Configurable limits and timer constants for @ref tcp_layer.
struct tcp_config
{
    uint32_t time_wait_ms{60000U};   ///< 2*MSL TIME-WAIT duration in milliseconds.
    uint32_t persist_min_ms{1000U};  ///< Initial zero-window persist probe interval in ms.
    uint32_t persist_max_ms{60000U}; ///< Maximum zero-window persist probe interval in ms.
    uint8_t max_retransmits{8U};     ///< Max consecutive RTO retransmissions before aborting.
    uint8_t max_half_open{4U};       ///< Max concurrent SYN-RCVD children per listener port.
};

/// @brief Parameters for initiating an active TCP connection (@ref tcp_layer::connect).
struct connect_params
{
    netif::ipv4_address remote_ip{}; ///< Remote IPv4 address (must be unicast).
    uint16_t remote_port{0};         ///< Remote TCP port (must be non-zero).
    uint16_t local_port{0};          ///< Local TCP port (0 allocates ephemeral 49152..65535).
    tcp_observer& observer;          ///< Non-owning observer (must outlive connection).
};

/// @brief Parameters for binding a passive TCP listener (@ref tcp_layer::listen).
struct listen_params
{
    uint16_t local_port{0}; ///< Local TCP port to listen on (must be non-zero).
    tcp_observer& observer; ///< Non-owning observer inherited by accepted connections.
};

/// @brief Cumulative TCP layer statistics.
struct tcp_stats
{
    uint32_t rx_segments{0};       ///< Valid TCP segments received.
    uint32_t rx_malformed{0};      ///< Segments dropped for invalid header/options/length.
    uint32_t rx_bad_checksum{0};   ///< Segments dropped for invalid checksum.
    uint32_t rx_resets{0};         ///< Valid RST segments accepted.
    uint32_t rx_challenge_acks{0}; ///< RFC 5961 challenge ACKs sent for RST/SYN.
    uint32_t tx_segments{0};       ///< TCP segments transmitted.
    uint32_t tx_retransmits{0};    ///< Retransmitted segments (RTO or Fast Retransmit).
    uint32_t tx_persist_probes{0}; ///< Zero-window persist probes sent.
    uint32_t tx_resets{0};         ///< Outbound RST segments sent.
    uint32_t tx_errors{0};         ///< Outbound allocation/IPv4 transmission failures.
    uint32_t entropy_failures{0};  ///< Entropy failures falling back to 4-tuple hash mixing.
};

/// @def CHARON_TCP_MAX_CONNECTIONS
/// @brief Fixed compile-time capacity of concurrent TCP control blocks (listeners + connections,
///        propagated PUBLIC by CMake). Bounded to [2, 64] as a static-RAM guard; each TCB reserves
///        @ref CHARON_TCP_TX_BUFFER_SIZE bytes of TX ring storage (~8 KiB/TCB at default settings).
#ifndef CHARON_TCP_MAX_CONNECTIONS
#define CHARON_TCP_MAX_CONNECTIONS 8U
#endif

/// @def CHARON_TCP_TX_BUFFER_SIZE
/// @brief Per-connection static TCP TX ring capacity in bytes (propagated PUBLIC by CMake).
/// @note Default 8192 B uses 64 KiB across @ref charon::tcp::tcp_layer::k_max_connections = 8 TCBs
///       (+32 KiB vs the earlier 4096 B default); override via CMake cache for smaller MCUs.
#ifndef CHARON_TCP_TX_BUFFER_SIZE
#define CHARON_TCP_TX_BUFFER_SIZE 8192U
#endif

/// @def CHARON_TCP_RX_WINDOW_SIZE
/// @brief Advertised TCP receive window per connection in bytes (propagated PUBLIC by CMake).
#ifndef CHARON_TCP_RX_WINDOW_SIZE
#define CHARON_TCP_RX_WINDOW_SIZE 8192U
#endif

/// @def CHARON_TCP_OOO_SLOTS
/// @brief Per-connection out-of-order receive reassembly slot count in [0, 16] (propagated PUBLIC
///        by CMake). Set to 0 to disable out-of-order buffering completely.
#ifndef CHARON_TCP_OOO_SLOTS
#define CHARON_TCP_OOO_SLOTS 4U
#endif

/// @brief Zero-allocation RFC 9293 / RFC 5961 TCP connection engine with fixed-capacity TCB pool.
class tcp_layer final : public ipv4::protocol_handler
{
public:
    /// @brief Fixed compile-time capacity of concurrent TCP control blocks (listeners +
    /// connections).
    static constexpr size_t k_max_connections = CHARON_TCP_MAX_CONNECTIONS;
    static_assert(k_max_connections >= 2U && k_max_connections <= 64U,
                  "CHARON_TCP_MAX_CONNECTIONS must be in [2, 64]");

    /// @brief Per-connection static TX ring buffer capacity in bytes.
    static constexpr size_t k_tx_buffer_size = CHARON_TCP_TX_BUFFER_SIZE;
    static_assert(k_tx_buffer_size >= 1024U, "TCP TX buffer must hold at least 1024 bytes");

    /// @brief Advertised receive window per connection in bytes.
    static constexpr uint16_t k_rx_window_size = static_cast<uint16_t>(CHARON_TCP_RX_WINDOW_SIZE);
    static_assert(CHARON_TCP_RX_WINDOW_SIZE >= 1024U && CHARON_TCP_RX_WINDOW_SIZE <= 65535U,
                  "TCP RX window must be in [1024, 65535]");

    /// @brief Per-connection out-of-order receive reassembly slot count (0 disables OOO buffering).
    /// @note Across @ref k_max_connections TCBs, total held OOO leases are capped at
    ///       @ref k_max_total_ooo_leases and never consume the last @ref k_ooo_pool_reserve
    ///       buffers in the interface packet pool.
    static constexpr size_t k_ooo_slots = CHARON_TCP_OOO_SLOTS;
    static_assert(k_ooo_slots <= 16U, "CHARON_TCP_OOO_SLOTS must be <= 16");

    /// @brief Minimum free packet-pool leases kept in reserve so OOO buffering never starves
    ///        outbound ACKs, retransmits, or in-order RX frames.
    static constexpr size_t k_ooo_pool_reserve = 4U;

    /// @brief Layer-wide upper bound on concurrently held out-of-order RX packet leases across all
    ///        TCBs (prevents multiple peers from exhausting the shared packet pool).
    static constexpr size_t k_max_total_ooo_leases =
        (k_max_connections * k_ooo_slots < 16U) ? (k_max_connections * k_ooo_slots) : 16U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct a TCP layer with injected IPv4, clock, and optional entropy.
    /// @param deps Injected IPv4 layer, monotonic clock, and optional entropy source.
    /// @param cfg Timer and half-open connection limits.
    explicit tcp_layer(tcp_deps deps, tcp_config cfg = {}) noexcept;

    tcp_layer(const tcp_layer&) = delete;
    tcp_layer& operator=(const tcp_layer&) = delete;
    tcp_layer(tcp_layer&&) = delete;
    tcp_layer& operator=(tcp_layer&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return cumulative TCP layer statistics.
    [[nodiscard]] const tcp_stats& stats() const noexcept;

    /// @brief Return the current @ref tcp_state of @p handle, or @ref tcp_state::closed if invalid.
    /// @param handle Generational handle to inspect.
    /// @return Active state of the TCB, or @ref tcp_state::closed if stale/closed.
    [[nodiscard]] tcp_state state_of(connection_handle handle) const noexcept;

    /// @brief Return the number of non-closed TCB slots (listeners + connections + TIME-WAIT).
    [[nodiscard]] size_t active_count() const noexcept;

    // ── connection API ───────────────────────────────────────

    /// @brief Open a passive TCP listener on @p params.local_port.
    /// @param params Local port and observer inherited by accepted connections.
    /// @return Listener handle on success, @ref core::error::invalid_argument,
    ///         @ref core::error::already_exists, or @ref core::error::no_socket.
    [[nodiscard]] core::result<connection_handle> listen(const listen_params& params) noexcept;

    /// @brief Initiate an active 3-way TCP handshake to @p params.remote_ip:@p params.remote_port.
    /// @param nif Outbound network interface (must have a configured IPv4 address).
    /// @param params Remote endpoint, optional local port, and observer.
    /// @return Connection handle on success, @ref core::error::already_exists on port collision,
    ///         @ref core::error::no_socket, or a transmission error.
    [[nodiscard]] core::result<connection_handle> connect(netif::network_interface& nif,
                                                          const connect_params& params) noexcept;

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
    /// @return @ref core::error::ok, @ref core::error::not_found, or a transmission error.
    [[nodiscard]] core::error close(netif::network_interface& nif,
                                    connection_handle handle) noexcept;

    /// @brief Immediately abort a connection by transmitting RST and reclaiming the TCB.
    /// @param nif Outbound network interface.
    /// @param handle Connection handle to abort.
    /// @return @ref core::error::ok, @ref core::error::not_found, or a RST transmission error.
    [[nodiscard]] core::error abort(netif::network_interface& nif,
                                    connection_handle handle) noexcept;

    /// @brief Pause or resume inbound receive window advertisement for flow-control backpressure.
    /// @param nif Network interface used to transmit an immediate window-update ACK on resume.
    /// @param handle Connection handle to pause or resume.
    /// @param paused When true, advertises a zero receive window (RFC 9293 §3.10.7.4: inbound
    ///               payload segments are not delivered and elicit a window=0 ACK); when false,
    ///               restores the receive window and transmits a window-update ACK.
    /// @note Pausing snaps RCV.WND to 0 immediately rather than letting an in-flight window drain;
    ///       any already-in-flight segments from the peer are dropped without delivery and cleanly
    ///       retransmitted by the peer once resumed. Calling resume outside @c established or
    ///       @c close_wait clears the flag without emitting an ACK. If transmitting the resume ACK
    ///       fails, @c rx_paused remains true so the caller can retry. The flag resets when the
    ///       TCB is recycled.
    /// @return @ref core::error::ok, @ref core::error::not_found, or a transmission error.
    [[nodiscard]] core::error set_recv_paused(netif::network_interface& nif,
                                              connection_handle handle, bool paused) noexcept;

    /// @brief Service RTO retransmissions, persist probes, and TIME-WAIT expirations for @p nif.
    /// @param nif Network interface whose TCB timers are serviced.
    /// @return @ref core::error::ok or the first transmission error encountered.
    [[nodiscard]] core::error service(netif::network_interface& nif) noexcept;

    // ── ipv4::protocol_handler interface ─────────────────────

    /// @brief Process an inbound TCP segment delivered by @ref ipv4::ipv4_layer.
    /// @param nif Receiving network interface.
    /// @param ip_hdr Decoded IPv4 header.
    /// @param payload Owned packet buffer positioned at the TCP header.
    /// @return @ref core::error::ok or a codec/checksum/transmission error.
    [[nodiscard]] core::error on_ipv4_payload(netif::network_interface& nif,
                                              const ipv4::header& ip_hdr,
                                              core::packet_lease payload) noexcept override;

private:
    struct tcb
    {
        tcp_state state{tcp_state::closed};
        uint16_t generation{1U};
        core::interface_id if_id{0};
        netif::ipv4_address local_ip{};
        netif::ipv4_address remote_ip{};
        uint16_t local_port{0};
        uint16_t remote_port{0};
        tcp_observer* observer{nullptr};

        // Sequence & window variables (RFC 9293 Section 3.3.1).
        uint32_t snd_una{0};
        uint32_t snd_nxt{0};
        uint32_t snd_wnd{0};
        uint32_t snd_wl1{0};
        uint32_t snd_wl2{0};
        uint32_t rcv_nxt{0};
        uint16_t peer_mss{k_default_mss};
        bool rx_paused{false};

        // Static TX ring buffer: holds bytes from snd_una to snd_una + tx_len.
        std::array<uint8_t, k_tx_buffer_size> tx_buf{};
        size_t tx_head{0};      ///< Ring index corresponding to snd_una.
        size_t tx_len{0};       ///< Total unacknowledged + unsent bytes in tx_buf.
        bool fin_queued{false}; ///< Application called close(); FIN follows tx_len bytes.
        bool fin_sent{false};   ///< FIN has been transmitted (occupies 1 seq at snd_una + tx_len).

        // RFC 6298 RTT/RTO + Karn's algorithm + RFC 5681/6582 NewReno + separate persist timer.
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

        /// @brief Single out-of-order receive reassembly slot borrowing an inbound packet lease.
        struct ooo_slot
        {
            bool occupied{false}; ///< True when this slot holds a buffered OOO segment.
            bool has_fin{false};  ///< True if the buffered segment carried the TCP FIN flag.
            uint32_t seq{0};      ///< Sequence number of the first payload byte in @ref payload.
            core::packet_lease
                payload{}; ///< Borrowed RX pool lease; released on drain, pause, abort, or reset.
        };
        std::array<ooo_slot, k_ooo_slots> ooo{};
    };

    /// @brief Result of draining contiguous segments from a connection's OOO receive queue.
    struct ooo_drain_result
    {
        bool alive{true};     ///< False if the observer closed/aborted the connection during drain.
        bool send_ack{false}; ///< Updated pending-ACK flag after draining and any callback TX.
        bool has_fin{false};  ///< True if a drained OOO segment carried an in-order FIN.
    };

    // ── helpers ──────────────────────────────────────────────

    [[nodiscard]] tcb* lookup(connection_handle handle) noexcept;
    [[nodiscard]] const tcb* lookup(connection_handle handle) const noexcept;
    [[nodiscard]] tcb* allocate_tcb(uint16_t& out_index) noexcept;
    [[nodiscard]] tcb* find_matching_tcb(const ipv4::header& ip_hdr,
                                         const header& tcp_hdr) noexcept;
    [[nodiscard]] bool has_port_collision(uint16_t local_port, netif::ipv4_address remote_ip,
                                          uint16_t remote_port) const noexcept;
    [[nodiscard]] core::result<uint16_t> allocate_ephemeral_port(netif::ipv4_address remote_ip,
                                                                 uint16_t remote_port) noexcept;
    [[nodiscard]] uint32_t generate_isn(netif::ipv4_address local_ip, netif::ipv4_address remote_ip,
                                        uint16_t local_port, uint16_t remote_port) noexcept;
    [[nodiscard]] uint16_t local_mss_for(const netif::network_interface& nif) const noexcept;

    [[nodiscard]] core::error send_segment_parts(netif::network_interface& nif, const tcb& conn,
                                                 uint32_t seq, uint32_t ack, uint8_t flags,
                                                 std::span<const uint8_t> part1,
                                                 std::span<const uint8_t> part2,
                                                 const tcp_options& opts) noexcept;
    [[nodiscard]] core::error send_segment(netif::network_interface& nif, const tcb& conn,
                                           uint32_t seq, uint32_t ack, uint8_t flags,
                                           std::span<const uint8_t> payload,
                                           const tcp_options& opts) noexcept;
    [[nodiscard]] core::error send_rst(netif::network_interface& nif, netif::ipv4_address remote_ip,
                                       uint16_t local_port, uint16_t remote_port, uint32_t seq,
                                       uint32_t ack, bool has_ack) noexcept;
    [[nodiscard]] core::error flush_tx(netif::network_interface& nif, tcb& conn,
                                       core::timestamp_ms now_ms) noexcept;
    [[nodiscard]] core::error retransmit_oldest(netif::network_interface& nif, tcb& conn,
                                                core::timestamp_ms now_ms) noexcept;
    void store_ooo_segment(netif::network_interface& nif, tcb& conn, uint32_t seq, bool has_fin,
                           core::packet_lease payload) noexcept;
    [[nodiscard]] ooo_drain_result drain_ooo_segments(tcb& conn, connection_handle handle,
                                                      bool initial_send_ack) noexcept;
    void clear_ooo_segments(tcb& conn) noexcept;
    void advance_tx_ring(tcb& conn, size_t acked_data) noexcept;
    void reset_tcb(tcb& conn) noexcept;

    ipv4::ipv4_layer& m_ipv4;
    pal::monotonic_clock& m_clock;
    pal::entropy_source* m_entropy{nullptr};
    tcp_config m_config;
    std::array<tcb, k_max_connections> m_tcbs{};
    size_t m_ooo_leases_held{0U};
    uint16_t m_next_ephemeral{49152U};
    uint32_t m_isn_secret{0x6A09E667U};
    tcp_stats m_stats{};
};

} // namespace charon::tcp
