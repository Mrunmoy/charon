// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file mqtt_client.hpp
/// @brief Zero-allocation, event-driven OASIS MQTT v3.1.1 client over @ref charon::tcp::tcp_layer.

#pragma once

#include "charon/core/error.hpp"
#include "charon/core/result.hpp"
#include "charon/mqtt/packet.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/monotonic_clock.hpp"
#include "charon/tcp/tcp_layer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace charon::mqtt
{

/// @brief Lifecycle state of an @ref mqtt_client session.
enum class client_state : uint8_t
{
    disconnected = 0U, ///< No active TCP or MQTT session.
    tcp_connecting,    ///< Waiting for TCP 3-way handshake completion.
    mqtt_connecting,   ///< MQTT CONNECT sent; awaiting CONNACK.
    connected,         ///< MQTT session established; publish/subscribe active.
    disconnecting,     ///< MQTT DISCONNECT queued/sent; draining TX and closing TCP.
};

/// @brief Non-owning observer notified of MQTT session lifecycle and inbound messages.
class mqtt_observer
{
public:
    /// @brief Invoked when CONNACK (return code 0) establishes the MQTT session.
    /// @param session_present Session Present flag reported by the broker.
    virtual void on_mqtt_connected(bool session_present) noexcept = 0;

    /// @brief Invoked when a PUBLISH message arrives from the broker.
    /// @param msg Decoded message (topic and payload views are valid only during this callback).
    virtual void on_mqtt_message(const publish_packet& msg) noexcept = 0;

    /// @brief Invoked when a PUBACK is received for a QoS 1 publish.
    /// @param packet_id Acknowledged Packet Identifier.
    virtual void on_mqtt_puback(uint16_t packet_id) noexcept = 0;

    /// @brief Invoked when a SUBACK is received for a SUBSCRIBE request.
    /// @param packet_id Acknowledged Packet Identifier.
    /// @param return_code Granted QoS (0..2) or @ref k_suback_failure (0x80).
    virtual void on_mqtt_suback(uint16_t packet_id, uint8_t return_code) noexcept = 0;

    /// @brief Invoked when an UNSUBACK is received for an UNSUBSCRIBE request.
    /// @param packet_id Acknowledged Packet Identifier.
    virtual void on_mqtt_unsuback(uint16_t packet_id) noexcept = 0;

    /// @brief Invoked when the MQTT session closes cleanly or fails.
    /// @param reason @ref core::error::ok on clean disconnect, or an error code on failure.
    virtual void on_mqtt_disconnected(core::error reason) noexcept = 0;

protected:
    ~mqtt_observer() noexcept = default;
};

/// @brief Injected dependencies for @ref mqtt_client.
struct mqtt_deps
{
    tcp::tcp_layer& tcp;         ///< Underlying TCP transport engine.
    pal::monotonic_clock& clock; ///< Monotonic millisecond clock.
    mqtt_observer& observer;     ///< Non-owning application observer.
};

/// @brief Configurable timeout parameters for @ref mqtt_client.
struct mqtt_config
{
    uint32_t connect_timeout_ms{10000U}; ///< Max time to complete TCP + MQTT CONNACK.
    uint32_t ping_timeout_ms{5000U};     ///< Max time to await PINGRESP after PINGREQ.
};

/// @brief Cumulative MQTT client counters.
struct mqtt_stats
{
    uint32_t tx_packets{0U};     ///< MQTT control packets queued for transmission.
    uint32_t rx_packets{0U};     ///< Valid MQTT control packets processed.
    uint32_t rx_malformed{0U};   ///< Malformed or protocol-violating packets received.
    uint32_t pings_sent{0U};     ///< Keep-alive PINGREQ packets sent.
    uint32_t pings_received{0U}; ///< Keep-alive PINGRESP packets received.
    uint32_t tx_errors{0U};      ///< Underlying TCP transmission failures.
};

/// @brief Zero-allocation OASIS MQTT v3.1.1 client layered over @ref charon::tcp::tcp_layer.
class mqtt_client final : public tcp::tcp_observer
{
public:
    /// @brief Static inbound stream reassembly buffer capacity in bytes.
    static constexpr size_t k_rx_buffer_size = 1024U;

    /// @brief Static outbound packet staging buffer capacity in bytes.
    static constexpr size_t k_tx_buffer_size = 1024U;

    /// @brief Maximum stored Client ID length in bytes.
    static constexpr size_t k_max_client_id_len = 64U;

    /// @brief Maximum stored username length in bytes.
    static constexpr size_t k_max_username_len = 64U;

    /// @brief Maximum stored password length in bytes.
    static constexpr size_t k_max_password_len = 64U;

    /// @brief Maximum stored Last Will topic length in bytes.
    static constexpr size_t k_max_will_topic_len = 64U;

    /// @brief Maximum stored Last Will payload length in bytes.
    static constexpr size_t k_max_will_payload_len = 128U;

    // ── construction ─────────────────────────────────────────

    /// @brief Construct an MQTT client with injected TCP layer, clock, and observer.
    /// @param deps Non-owning references to TCP, clock, and observer.
    /// @param cfg Optional timeout configuration.
    explicit mqtt_client(mqtt_deps deps, mqtt_config cfg = {}) noexcept;

    mqtt_client(const mqtt_client&) = delete;
    mqtt_client& operator=(const mqtt_client&) = delete;
    mqtt_client(mqtt_client&&) = delete;
    mqtt_client& operator=(mqtt_client&&) = delete;

    // ── observers ────────────────────────────────────────────

    /// @brief Return the current MQTT client lifecycle state.
    [[nodiscard]] client_state state() const noexcept;

    /// @brief Return cumulative MQTT client statistics.
    [[nodiscard]] const mqtt_stats& stats() const noexcept;

    /// @brief Return the last CONNACK return code received from the broker.
    [[nodiscard]] connect_return_code last_connack_code() const noexcept;

    // ── session API ──────────────────────────────────────────

    /// @brief Initiate a TCP + MQTT v3.1.1 connection to a broker.
    /// @param nif Outbound network interface (must outlive the active session).
    /// @param broker_ip Broker IPv4 address.
    /// @param broker_port Broker TCP port (typically @ref k_default_port = 1883).
    /// @param opts MQTT CONNECT parameters (client_id, username, password, and optional Last Will
    ///             are copied into static storage until the session ends).
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] core::error connect(netif::network_interface& nif, netif::ipv4_address broker_ip,
                                      uint16_t broker_port, const connect_options& opts) noexcept;

    /// @brief Publish an application message on @p topic.
    /// @param topic Non-empty UTF-8 topic name (no wildcards).
    /// @param payload Message payload bytes.
    /// @param level QoS level (QoS 0 or QoS 1).
    /// @param retain Retain flag.
    /// @return Assigned Packet Identifier (0 for QoS 0, non-zero for QoS 1) or an error code.
    [[nodiscard]] core::result<uint16_t> publish(std::string_view topic,
                                                 std::span<const uint8_t> payload,
                                                 qos level = qos::at_most_once,
                                                 bool retain = false) noexcept;

    /// @brief Subscribe to a single topic filter.
    /// @param topic_filter Non-empty UTF-8 topic filter (wildcards allowed).
    /// @param max_qos Requested maximum QoS level (QoS 0 or QoS 1).
    /// @return Assigned non-zero Packet Identifier or an error code.
    [[nodiscard]] core::result<uint16_t> subscribe(std::string_view topic_filter,
                                                   qos max_qos = qos::at_most_once) noexcept;

    /// @brief Unsubscribe from a single topic filter.
    /// @param topic_filter Non-empty UTF-8 topic filter.
    /// @return Assigned non-zero Packet Identifier or an error code.
    [[nodiscard]] core::result<uint16_t> unsubscribe(std::string_view topic_filter) noexcept;

    /// @brief Send MQTT DISCONNECT and initiate graceful TCP close once TX drains.
    /// @return @ref core::error::ok or an error code.
    [[nodiscard]] core::error disconnect() noexcept;

    /// @brief Service pending TX flushes, graceful disconnect drain, connect timeout, and
    ///        keep-alive PINGREQ/PINGRESP timers.
    /// @return @ref core::error::ok or a transmission error.
    [[nodiscard]] core::error service() noexcept;

    // ── tcp::tcp_observer interface ──────────────────────────

    /// @brief Handle TCP 3-way handshake completion by sending MQTT CONNECT.
    /// @param handle Established TCP connection handle.
    void on_tcp_connected(tcp::connection_handle handle) noexcept override;

    /// @brief Feed incoming TCP stream bytes into the MQTT packet framer.
    /// @param handle Active TCP connection handle.
    /// @param data Contiguous stream bytes from TCP.
    void on_tcp_data(tcp::connection_handle handle,
                     std::span<const uint8_t> data) noexcept override;

    /// @brief Handle TCP peer close, reset, or timeout.
    /// @param handle Closed TCP connection handle.
    /// @param reason Underlying TCP close reason.
    void on_tcp_closed(tcp::connection_handle handle, core::error reason) noexcept override;

private:
    [[nodiscard]] uint16_t peek_next_packet_id() const noexcept;
    void advance_packet_id() noexcept;
    [[nodiscard]] core::error queue_tx(std::span<const uint8_t> packet) noexcept;
    [[nodiscard]] core::error flush_tx() noexcept;
    void process_rx_buffer() noexcept;
    [[nodiscard]] core::error handle_connack(std::span<const uint8_t> body,
                                             size_t total_pkt_len) noexcept;
    [[nodiscard]] core::error handle_publish(const fixed_header& fh,
                                             std::span<const uint8_t> body) noexcept;
    [[nodiscard]] core::error handle_control_packet(const fixed_header& fh,
                                                    std::span<const uint8_t> body) noexcept;
    void consume_rx(size_t total_pkt_len) noexcept;
    void fail_session(core::error reason) noexcept;
    void reset_session() noexcept;

    mqtt_deps m_deps;
    mqtt_config m_cfg;
    mqtt_stats m_stats{};

    client_state m_state{client_state::disconnected};
    tcp::connection_handle m_conn{};
    netif::network_interface* m_nif{nullptr};
    connect_return_code m_last_connack{connect_return_code::accepted};
    bool m_tcp_close_sent{false};

    // Stored CONNECT options (cleared when session resets).
    std::array<char, k_max_client_id_len> m_client_id{};
    size_t m_client_id_len{0U};
    std::array<char, k_max_username_len> m_username{};
    size_t m_username_len{0U};
    std::array<char, k_max_password_len> m_password{};
    size_t m_password_len{0U};
    std::array<char, k_max_will_topic_len> m_will_topic{};
    size_t m_will_topic_len{0U};
    std::array<uint8_t, k_max_will_payload_len> m_will_payload{};
    size_t m_will_payload_len{0U};
    qos m_will_qos{qos::at_most_once};
    bool m_will_retain{false};
    bool m_clean_session{true};
    uint16_t m_keep_alive_sec{60U};

    // Static RX, TX staging, and TX encode scratch buffers (no large stack allocations).
    std::array<uint8_t, k_rx_buffer_size> m_rx_buf{};
    size_t m_rx_len{0U};
    std::array<uint8_t, k_tx_buffer_size> m_tx_buf{};
    size_t m_tx_head{0U};
    size_t m_tx_len{0U};
    std::array<uint8_t, k_tx_buffer_size> m_tx_scratch{};

    uint16_t m_next_pkt_id{1U};
    core::timestamp_ms m_state_entered_ms{0U};
    core::timestamp_ms m_last_tx_ms{0U};
    core::timestamp_ms m_ping_sent_ms{0U};
    bool m_ping_outstanding{false};
};

} // namespace charon::mqtt
