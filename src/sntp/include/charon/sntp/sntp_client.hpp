// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file sntp_client.hpp
/// @brief RFC 4330 SNTPv4 wire codec and zero-allocation UDP client.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/core/timer_scheduler.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/entropy_source.hpp"
#include "charon/pal/monotonic_clock.hpp"
#include "charon/udp/udp_layer.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace charon::sntp
{

/// @brief Fixed SNTPv4 packet size in bytes (RFC 4330 Section 4).
inline constexpr size_t k_packet_size = 48U;

/// @brief Standard NTP/SNTP UDP server port.
inline constexpr uint16_t k_server_port = 123U;

/// @brief Seconds between NTP epoch (1900-01-01) and Unix epoch (1970-01-01).
inline constexpr uint64_t k_ntp_unix_epoch_delta = 2208988800ULL;

/// @brief NTP 64-bit fixed-point timestamp (32-bit seconds + 32-bit fractional seconds).
struct ntp_timestamp
{
    uint32_t seconds{
        0}; ///< Seconds since NTP epoch (Era 0: MSB=1 -> 1968..2036, Era 1: MSB=0 -> 2036..2104).
    uint32_t fraction{0}; ///< Fractional second in units of 2^-32 seconds.

    /// @brief Convert an NTP timestamp (Era 0 or Era 1, RFC 4330 §3) to Unix epoch milliseconds.
    /// @return Unix milliseconds or @ref core::error::invalid_argument if unset (`seconds == 0`) or
    ///         prior to 1970-01-01.
    [[nodiscard]] core::result<uint64_t> to_unix_ms() const noexcept;

    /// @brief Construct an NTP timestamp (Era 0 or Era 1) from Unix epoch milliseconds.
    /// @param unix_ms Milliseconds since 1970-01-01 00:00:00 UTC.
    /// @return Corresponding @ref ntp_timestamp.
    [[nodiscard]] static ntp_timestamp from_unix_ms(uint64_t unix_ms) noexcept;

    /// @brief Memberwise equality comparison.
    [[nodiscard]] constexpr bool operator==(const ntp_timestamp& other) const noexcept = default;
};

/// @brief Decoded 48-byte RFC 4330 SNTPv4 packet.
struct packet
{
    uint8_t leap_indicator{0};   ///< 2-bit Leap Indicator (3 = alarm / unsynchronized).
    uint8_t version{4U};         ///< 3-bit NTP version number (4 for SNTPv4).
    uint8_t mode{3U};            ///< 3-bit mode (3 = client, 4 = server).
    uint8_t stratum{0};          ///< Stratum (0 = Kiss-o'-Death, 1..15 = synchronized).
    uint8_t poll{0};             ///< Log2 maximum interval between messages.
    int8_t precision{0};         ///< Log2 precision of local clock.
    uint32_t root_delay{0};      ///< Total round-trip delay to reference source.
    uint32_t root_dispersion{0}; ///< Maximum error relative to reference source.
    uint32_t ref_id{0};          ///< Reference identifier (ASCII Kiss code when stratum == 0).
    ntp_timestamp ref_ts{};      ///< Reference timestamp.
    ntp_timestamp orig_ts{};     ///< Originate timestamp (echoed client transmit timestamp).
    ntp_timestamp rx_ts{};       ///< Receive timestamp at server.
    ntp_timestamp tx_ts{};       ///< Transmit timestamp at server.

    /// @brief Memberwise equality comparison.
    [[nodiscard]] constexpr bool operator==(const packet& other) const noexcept = default;
};

/// @brief Parse a 48-byte SNTPv4 packet from @p data.
/// @param data Raw UDP payload bytes.
/// @return Decoded @ref packet or @ref core::error::invalid_length.
[[nodiscard]] core::result<packet> parse_packet(std::span<const uint8_t> data) noexcept;

/// @brief Serialize @p pkt into the first 48 bytes of @p out.
/// @param pkt SNTPv4 packet fields.
/// @param out Destination buffer of at least @ref k_packet_size bytes.
/// @return @ref core::error::ok or @ref core::error::invalid_length.
[[nodiscard]] core::error write_packet(const packet& pkt, std::span<uint8_t> out) noexcept;

/// @brief Result delivered upon successful SNTPv4 synchronization.
struct sync_result
{
    uint64_t unix_time_ms{0};  ///< Server transmit timestamp (T3) in Unix epoch milliseconds.
    uint32_t round_trip_ms{0}; ///< RFC 4330 §5 round-trip delay `(T4 - T1) - (T3 - T2)` (ms).
    uint8_t stratum{0};        ///< Server stratum (1..15).
    uint8_t leap_indicator{0}; ///< Server leap indicator (0..2).
};

/// @brief Observer interface notified on SNTP sync completion or error.
class sntp_observer
{
public:
    /// @brief Invoked when a valid SNTPv4 response is received.
    /// @param res Synchronized time and RTT measurement.
    virtual void on_sntp_sync(const sync_result& res) noexcept = 0;

    /// @brief Invoked when SNTP fails (timeout, Kiss-o'-Death, or TX failure).
    /// @param err Failure error code.
    virtual void on_sntp_error(core::error err) noexcept = 0;

protected:
    ~sntp_observer() noexcept = default;
};

/// @brief Injected dependencies for @ref sntp_client.
struct sntp_deps
{
    udp::udp_layer& udp;                   ///< UDP layer for port binding and datagram TX.
    pal::monotonic_clock& clock;           ///< Monotonic clock for RTT and retry timers.
    pal::entropy_source* entropy{nullptr}; ///< Optional entropy source for originate nonce.
    sntp_observer* observer{nullptr};      ///< Optional observer for sync/error callbacks.
};

/// @brief Tuning parameters for @ref sntp_client.
struct sntp_config
{
    uint32_t timeout_ms{2000U}; ///< Per-attempt response timeout (ms).
    uint8_t max_retries{3U};    ///< Maximum retry attempts after initial request.
};

/// @brief Cumulative SNTP client statistics.
struct sntp_stats
{
    uint32_t tx_requests{0};      ///< SNTPv4 requests transmitted.
    uint32_t rx_synced{0};        ///< Valid SNTPv4 responses accepted.
    uint32_t rx_kod{0};           ///< Kiss-o'-Death (stratum 0) packets received.
    uint32_t rx_rejected{0};      ///< Spoofed, unsynchronized, or malformed replies rejected.
    uint32_t timeouts{0};         ///< Requests abandoned after retry exhaustion.
    uint32_t entropy_failures{0}; ///< Entropy errors or missing entropy source on nonce creation.
    uint32_t unbind_errors{0};    ///< UDP unbind errors encountered while finishing a request.
};

/// @brief Zero-allocation RFC 4330 SNTPv4 client over @ref udp::udp_layer.
class sntp_client final : public udp::datagram_observer
{
public:
    // ── construction ─────────────────────────────────────────

    /// @brief Construct an SNTPv4 client.
    /// @param deps Injected UDP, clock, optional entropy, and observer dependencies.
    /// @param config Timeout and retry configuration.
    explicit sntp_client(sntp_deps deps, sntp_config config = {}) noexcept;

    /// @brief Unbind any active UDP port on destruction to prevent dangling observer pointers.
    ~sntp_client() noexcept;

    sntp_client(const sntp_client&) = delete;
    sntp_client& operator=(const sntp_client&) = delete;
    sntp_client(sntp_client&&) = delete;
    sntp_client& operator=(sntp_client&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return true if a synchronization request is currently in flight.
    [[nodiscard]] bool busy() const noexcept;

    /// @brief Return cumulative SNTP statistics.
    [[nodiscard]] const sntp_stats& stats() const noexcept;

    // ── active operations ────────────────────────────────────

    /// @brief Initiate an SNTPv4 time query to @p server_ip on @p nif.
    /// @param nif Outbound network interface.
    /// @param server_ip IPv4 address of the NTP/SNTP server.
    /// @param server_port Destination UDP port (defaults to 123).
    /// @return @ref core::error::ok, @ref core::error::invalid_state if busy,
    ///         @ref core::error::invalid_argument, or an underlying UDP error.
    [[nodiscard]] core::error start_sync(netif::network_interface& nif,
                                         netif::ipv4_address server_ip,
                                         uint16_t server_port = k_server_port) noexcept;

    /// @brief Cancel any in-flight SNTP request and release the bound UDP port.
    /// @return @ref core::error::ok or an underlying UDP unbind error.
    [[nodiscard]] core::error cancel() noexcept;

    /// @brief Drive retransmission and timeout timers.
    /// @param nif Network interface used for retries.
    /// @return @ref core::error::ok or an underlying TX/unbind error.
    [[nodiscard]] core::error service(netif::network_interface& nif) noexcept;

    // ── udp::datagram_observer interface ─────────────────────

    /// @brief Handle an inbound UDP datagram on the bound SNTP client port.
    /// @param info UDP source/destination metadata and interface reference.
    /// @param payload Read-only view of the SNTP payload bytes.
    void on_udp_datagram(const udp::datagram_info& info,
                         std::span<const uint8_t> payload) noexcept override;

private:
    // ── helpers ──────────────────────────────────────────────

    /// @brief Transmit an SNTPv4 client request using the current originate nonce.
    [[nodiscard]] core::error send_request(netif::network_interface& nif) noexcept;

    /// @brief Unbind the active UDP port and reset in-flight request state.
    [[nodiscard]] core::error finish_request() noexcept;

    udp::udp_layer& m_udp;
    pal::monotonic_clock& m_clock;
    pal::entropy_source* m_entropy{nullptr};
    sntp_observer* m_observer{nullptr};
    sntp_config m_config{};
    bool m_busy{false};
    core::interface_id m_if_id{0};
    uint16_t m_local_port{0};
    netif::ipv4_address m_server_ip{};
    uint16_t m_server_port{k_server_port};
    ntp_timestamp m_orig_nonce{};
    core::timestamp_ms m_sent_ms{0};
    core::timestamp_ms m_deadline_ms{0};
    uint8_t m_retries{0};
    uint32_t m_nonce_counter{1U};
    sntp_stats m_stats{};
};

} // namespace charon::sntp
