// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief Zero-allocation OASIS MQTT v3.1.1 IoT telemetry & command example using
///        @ref charon::mqtt::mqtt_client.

#include "charon/core/byte_order.hpp"
#include "charon/mqtt/mqtt_client.hpp"
#include "charon/mqtt/packet.hpp"
#include "charon/netif/address.hpp"
#include "virtual_wire.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string_view>

namespace
{

/// @brief Minimal in-memory MQTT v3.1.1 broker handling CONNECT, SUBSCRIBE, PUBLISH QoS1, PINGREQ.
class mini_mqtt_broker final : public charon::tcp::tcp_observer
{
public:
    mini_mqtt_broker(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override {}

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        size_t offset = 0U;
        while (offset < data.size())
        {
            const auto slice = data.subspan(offset);
            const auto hdr = charon::mqtt::parse_fixed_header(slice);
            if (!hdr)
            {
                return;
            }
            const size_t total = hdr.value().header_bytes + hdr.value().remaining_length;
            if (slice.size() < total)
            {
                return;
            }
            const auto body = slice.subspan(hdr.value().header_bytes, hdr.value().remaining_length);

            if (hdr.value().type == charon::mqtt::packet_type::connect)
            {
                constexpr std::array<uint8_t, 4U> k_connack = {0x20U, 0x02U, 0x00U, 0x00U};
                if (!m_tcp.send(m_nif, handle, k_connack))
                {
                    m_had_error = true;
                }
            }
            else if (hdr.value().type == charon::mqtt::packet_type::subscribe && body.size() >= 2U)
            {
                const uint16_t pid = charon::core::load_be16(body.subspan<0U, 2U>());
                std::array<uint8_t, 5U> suback = {0x90U, 0x03U, 0U, 0U, 0x01U};
                charon::core::store_be16(std::span<uint8_t, 2U>(suback.data() + 2U, 2U), pid);
                if (!m_tcp.send(m_nif, handle, suback))
                {
                    m_had_error = true;
                }
                // Deliver a downlink command to the newly subscribed device.
                constexpr std::string_view k_cmd = "interval=500ms";
                const charon::mqtt::publish_packet cmd_pkt{
                    "devices/sensor-01/cmd",
                    std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(k_cmd.data()),
                                             k_cmd.size()),
                    0U,
                    charon::mqtt::qos::at_most_once,
                    false,
                    false,
                };
                std::array<uint8_t, 128U> wire{};
                const auto n = charon::mqtt::write_publish(cmd_pkt, wire);
                if (!n ||
                    !m_tcp.send(m_nif, handle, std::span<const uint8_t>(wire.data(), n.value())))
                {
                    m_had_error = true;
                }
            }
            else if (hdr.value().type == charon::mqtt::packet_type::publish)
            {
                const auto pub = charon::mqtt::parse_publish(hdr.value().flags, body);
                if (pub)
                {
                    ++m_telemetry_received;
                    if (pub.value().level == charon::mqtt::qos::at_least_once)
                    {
                        std::array<uint8_t, 4U> puback{};
                        const auto n = charon::mqtt::write_puback(pub.value().packet_id, puback);
                        if (!n || !m_tcp.send(m_nif, handle,
                                              std::span<const uint8_t>(puback.data(), n.value())))
                        {
                            m_had_error = true;
                        }
                    }
                }
            }
            else if (hdr.value().type == charon::mqtt::packet_type::pingreq)
            {
                constexpr std::array<uint8_t, 2U> k_pingresp = {0xD0U, 0x00U};
                if (!m_tcp.send(m_nif, handle, k_pingresp))
                {
                    m_had_error = true;
                }
            }
            offset += total;
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        const charon::core::error err = m_tcp.close(m_nif, handle);
        if (err != charon::core::error::ok && err != charon::core::error::not_found)
        {
            m_had_error = true;
        }
    }

    [[nodiscard]] uint32_t telemetry_received() const noexcept
    {
        return m_telemetry_received;
    }
    [[nodiscard]] bool had_error() const noexcept
    {
        return m_had_error;
    }

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    uint32_t m_telemetry_received{0U};
    bool m_had_error{false};
};

/// @brief Device-side MQTT observer handling downlink commands and QoS 1 acknowledgements.
class iot_mqtt_observer final : public charon::mqtt::mqtt_observer
{
public:
    void on_mqtt_connected(const bool /*session_present*/) noexcept override
    {
        m_connected = true;
    }

    void on_mqtt_message(const charon::mqtt::publish_packet& msg) noexcept override
    {
        const size_t n =
            (msg.payload.size() < m_last_cmd.size()) ? msg.payload.size() : m_last_cmd.size();
        if (n > 0U)
        {
            std::memcpy(m_last_cmd.data(), msg.payload.data(), n);
        }
        m_last_cmd_len = n;
        ++m_commands_received;
    }

    void on_mqtt_puback(const uint16_t /*packet_id*/) noexcept override
    {
        ++m_pubacks;
    }
    void on_mqtt_suback(const uint16_t /*packet_id*/, const uint8_t /*rc*/) noexcept override
    {
        m_subscribed = true;
    }
    void on_mqtt_unsuback(const uint16_t /*packet_id*/) noexcept override {}
    void on_mqtt_disconnected(const charon::core::error /*reason*/) noexcept override
    {
        m_disconnected = true;
    }

    [[nodiscard]] bool connected() const noexcept
    {
        return m_connected;
    }
    [[nodiscard]] bool subscribed() const noexcept
    {
        return m_subscribed;
    }
    [[nodiscard]] bool disconnected() const noexcept
    {
        return m_disconnected;
    }
    [[nodiscard]] uint32_t pubacks() const noexcept
    {
        return m_pubacks;
    }
    [[nodiscard]] uint32_t commands_received() const noexcept
    {
        return m_commands_received;
    }
    [[nodiscard]] std::string_view last_cmd() const noexcept
    {
        return {m_last_cmd.data(), m_last_cmd_len};
    }

private:
    std::array<char, 64U> m_last_cmd{};
    size_t m_last_cmd_len{0U};
    uint32_t m_pubacks{0U};
    uint32_t m_commands_received{0U};
    bool m_connected{false};
    bool m_subscribed{false};
    bool m_disconnected{false};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0xAABBCCDDEEFF0011ULL);

    charon_examples::ipv4_node broker_node(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x0AU, 0x01U}, clk,
                                           rng);
    charon_examples::ipv4_node device_node(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x0AU, 0x02U}, clk,
                                           rng);

    const auto broker_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const auto device_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 50U);
    const auto mask = charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);

    if (broker_node.init({broker_ip, mask, broker_ip}) != charon::core::error::ok ||
        device_node.init({device_ip, mask, broker_ip}) != charon::core::error::ok)
    {
        return 1;
    }

    mini_mqtt_broker broker(broker_node.tcp, broker_node.nif);
    if (!broker_node.tcp.listen({charon::mqtt::k_default_port, broker}))
    {
        return 1;
    }

    iot_mqtt_observer obs;
    charon::mqtt::mqtt_client client({device_node.tcp, clk, obs});

    charon::mqtt::connect_options opts{};
    opts.client_id = "sensor-01";
    opts.keep_alive_sec = 30U;

    // 1. Connect TCP + MQTT v3.1.1 session.
    if (client.connect(device_node.nif, broker_ip, charon::mqtt::k_default_port, opts) !=
            charon::core::error::ok ||
        charon_examples::pump_wire(device_node, broker_node) == 0U || !obs.connected())
    {
        std::fprintf(stderr, "MQTT connect failed\n");
        return 1;
    }

    // 2. Subscribe to command topic and receive downlink command.
    if (!client.subscribe("devices/sensor-01/cmd", charon::mqtt::qos::at_least_once) ||
        charon_examples::pump_wire(device_node, broker_node) == 0U || !obs.subscribed() ||
        obs.commands_received() != 1U)
    {
        std::fprintf(stderr, "MQTT subscribe/command delivery failed\n");
        return 1;
    }

    // 3. Publish QoS 1 sensor telemetry and verify PUBACK.
    constexpr std::string_view k_reading = "{\"temp\":23.8,\"rh\":49}";
    const auto payload = std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(k_reading.data()), k_reading.size());
    if (!client.publish("sensors/sensor-01/telemetry", payload, charon::mqtt::qos::at_least_once) ||
        charon_examples::pump_wire(device_node, broker_node) == 0U || obs.pubacks() != 1U)
    {
        std::fprintf(stderr, "MQTT QoS 1 publish/PUBACK failed\n");
        return 1;
    }

    // 4. Advance clock past keep-alive interval -> PINGREQ/PINGRESP.
    clk.advance_ms(30000U);
    if (client.service() != charon::core::error::ok ||
        charon_examples::pump_wire(device_node, broker_node) == 0U ||
        client.stats().pings_received != 1U)
    {
        std::fprintf(stderr, "MQTT keep-alive PINGREQ/PINGRESP failed\n");
        return 1;
    }

    // 5. Graceful MQTT DISCONNECT.
    if (client.disconnect() != charon::core::error::ok ||
        charon_examples::pump_wire(device_node, broker_node) == 0U || !obs.disconnected() ||
        broker.had_error())
    {
        return 1;
    }

    std::printf("[mqtt_iot_telemetry] OK: cmd='%.*s', QoS1 pubacks=%u, keepalive pings=%u\n",
                static_cast<int>(obs.last_cmd().size()), obs.last_cmd().data(), obs.pubacks(),
                client.stats().pings_received);
    return 0;
}
