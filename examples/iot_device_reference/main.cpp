// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief End-to-end embedded IoT device reference application tying together:
///        DHCPv4 lease -> SNTP time sync -> mDNS .local advertisement -> HTTP /status + MQTT
///        telemetry in a single zero-allocation superloop.

#include "charon/core/byte_order.hpp"
#include "charon/dhcp/dhcp_client.hpp"
#include "charon/dhcp/message.hpp"
#include "charon/http/codec.hpp"
#include "charon/igmp/igmp_layer.hpp"
#include "charon/mdns/mdns_responder.hpp"
#include "charon/mqtt/mqtt_client.hpp"
#include "charon/mqtt/packet.hpp"
#include "charon/netif/address.hpp"
#include "charon/sntp/sntp_client.hpp"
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

constexpr auto k_gateway_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
constexpr auto k_device_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 77U);
constexpr auto k_mask = charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
constexpr uint64_t k_unix_ms = 1796520000000ULL;

/// @brief Gateway-side DHCPv4 responder (UDP 67).
class gw_dhcp_server final : public charon::udp::datagram_observer
{
public:
    explicit gw_dhcp_server(charon::udp::udp_layer& udp) noexcept
        : m_udp(udp)
    {
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        const auto parsed = charon::dhcp::parse_message(payload);
        if (!parsed)
        {
            return;
        }
        const auto& req = parsed.value();
        const auto reply_type = (req.type == charon::dhcp::message_type::discover)
                                    ? charon::dhcp::message_type::offer
                                    : charon::dhcp::message_type::ack;
        std::array<uint8_t, 300U> out{};
        out[0] = static_cast<uint8_t>(charon::dhcp::bootp_op::reply);
        out[1] = 1U;
        out[2] = 6U;
        charon::core::store_be32(std::span<uint8_t, 4U>(out.data() + 4U, 4U), req.xid);
        charon::core::store_be16(std::span<uint8_t, 2U>(out.data() + 10U, 2U), req.flags);
        charon::core::store_be32(std::span<uint8_t, 4U>(out.data() + 16U, 4U), k_device_ip.value);
        std::memcpy(out.data() + 28U, req.chaddr.octets.data(), 6U);
        charon::core::store_be32(std::span<uint8_t, 4U>(out.data() + 236U, 4U),
                                 charon::dhcp::k_magic_cookie);

        size_t pos = 240U;
        const auto opt =
            [&](const charon::dhcp::option_code code, const std::span<const uint8_t> val) noexcept
        {
            out[pos++] = static_cast<uint8_t>(code);
            out[pos++] = static_cast<uint8_t>(val.size());
            std::memcpy(out.data() + pos, val.data(), val.size());
            pos += val.size();
        };
        const uint8_t mt = static_cast<uint8_t>(reply_type);
        opt(charon::dhcp::option_code::message_type, {&mt, 1U});
        std::array<uint8_t, 4U> ip4{};
        charon::core::store_be32(ip4, k_gateway_ip.value);
        opt(charon::dhcp::option_code::server_id, ip4);
        opt(charon::dhcp::option_code::router, ip4);
        charon::core::store_be32(ip4, k_mask.value);
        opt(charon::dhcp::option_code::subnet_mask, ip4);
        charon::core::store_be32(ip4, 3600U);
        opt(charon::dhcp::option_code::lease_time, ip4);
        out[pos++] = static_cast<uint8_t>(charon::dhcp::option_code::end);

        const charon::udp::send_params tx{charon::dhcp::k_server_port,
                                          charon::netif::ipv4_address::broadcast(),
                                          charon::dhcp::k_client_port};
        if (m_udp.send(info.nif, tx, out) != charon::core::error::ok)
        {
            m_err = true;
        }
    }

    [[nodiscard]] bool err() const noexcept
    {
        return m_err;
    }

private:
    charon::udp::udp_layer& m_udp;
    bool m_err{false};
};

/// @brief Gateway-side SNTPv4 server (UDP 123).
class gw_sntp_server final : public charon::udp::datagram_observer
{
public:
    explicit gw_sntp_server(charon::udp::udp_layer& udp) noexcept
        : m_udp(udp)
    {
    }

    void on_udp_datagram(const charon::udp::datagram_info& info,
                         const std::span<const uint8_t> payload) noexcept override
    {
        const auto req = charon::sntp::parse_packet(payload);
        if (!req)
        {
            return;
        }
        charon::sntp::packet resp{};
        resp.version = 4U;
        resp.mode = 4U;
        resp.stratum = 1U;
        resp.orig_ts = req.value().tx_ts;
        resp.rx_ts = charon::sntp::ntp_timestamp::from_unix_ms(k_unix_ms);
        resp.tx_ts = charon::sntp::ntp_timestamp::from_unix_ms(k_unix_ms + 1U);
        std::array<uint8_t, charon::sntp::k_packet_size> raw{};
        if (charon::sntp::write_packet(resp, raw) != charon::core::error::ok ||
            m_udp.send(info.nif, {charon::sntp::k_server_port, info.src_ip, info.src_port}, raw) !=
                charon::core::error::ok)
        {
            m_err = true;
        }
    }

    [[nodiscard]] bool err() const noexcept
    {
        return m_err;
    }

private:
    charon::udp::udp_layer& m_udp;
    bool m_err{false};
};

/// @brief Gateway-side minimal MQTT broker (TCP 1883).
class gw_mqtt_broker final : public charon::tcp::tcp_observer
{
public:
    gw_mqtt_broker(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override {}

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        const auto hdr = charon::mqtt::parse_fixed_header(data);
        if (!hdr)
        {
            return;
        }
        if (hdr.value().type == charon::mqtt::packet_type::connect)
        {
            constexpr std::array<uint8_t, 4U> k_connack = {0x20U, 0x02U, 0x00U, 0x00U};
            if (!m_tcp.send(m_nif, handle, k_connack))
            {
                m_err = true;
            }
        }
        else if (hdr.value().type == charon::mqtt::packet_type::publish)
        {
            const auto body = data.subspan(hdr.value().header_bytes, hdr.value().remaining_length);
            const auto pub = charon::mqtt::parse_publish(hdr.value().flags, body);
            if (pub && pub.value().level == charon::mqtt::qos::at_least_once)
            {
                std::array<uint8_t, 4U> puback{};
                const auto n = charon::mqtt::write_puback(pub.value().packet_id, puback);
                if (!n ||
                    !m_tcp.send(m_nif, handle, std::span<const uint8_t>(puback.data(), n.value())))
                {
                    m_err = true;
                }
                ++m_publishes;
            }
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        const charon::core::error err = m_tcp.close(m_nif, handle);
        if (err != charon::core::error::ok && err != charon::core::error::not_found)
        {
            m_err = true;
        }
    }

    [[nodiscard]] uint32_t publishes() const noexcept
    {
        return m_publishes;
    }
    [[nodiscard]] bool err() const noexcept
    {
        return m_err;
    }

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    uint32_t m_publishes{0U};
    bool m_err{false};
};

/// @brief Complete zero-allocation IoT device firmware state machine.
class iot_device_app final : public charon::dhcp::dhcp_observer,
                             public charon::sntp::sntp_observer,
                             public charon::mqtt::mqtt_observer,
                             public charon::tcp::tcp_observer
{
public:
    enum class phase : uint8_t
    {
        acquiring_ip,
        syncing_time,
        connecting_mqtt,
        running,
    };

    iot_device_app(charon_examples::ipv4_node& node, charon::pal::monotonic_clock& clk,
                   charon::pal::entropy_source& rng) noexcept
        : m_node(node)
        , m_igmp({node.ipv4, clk, &rng})
        , m_dhcp({node.udp, clk, &rng})
        , m_sntp({node.udp, clk, &rng, this})
        , m_mdns({node.udp, &m_igmp, nullptr})
        , m_mqtt({node.tcp, clk, *this})
    {
    }

    [[nodiscard]] charon::core::error start() noexcept
    {
        if (m_node.ipv4.register_handler(charon::ipv4::protocol::igmp, m_igmp) !=
            charon::core::error::ok)
        {
            return charon::core::error::invalid_state;
        }
        m_node.ipv4.set_multicast_filter(&m_igmp);
        if (!m_node.tcp.listen({80U, *this}))
        {
            return charon::core::error::no_socket;
        }
        m_phase = phase::acquiring_ip;
        return m_dhcp.start(m_node.nif, this);
    }

    [[nodiscard]] charon::core::error stop() noexcept
    {
        if (m_mdns.active() && m_mdns.stop() != charon::core::error::ok)
        {
            return charon::core::error::io_error;
        }
        return m_dhcp.stop();
    }

    void on_dhcp_event(const charon::dhcp::dhcp_event event,
                       const charon::dhcp::lease_info& lease) noexcept override
    {
        if (event != charon::dhcp::dhcp_event::lease_bound)
        {
            return;
        }
        m_gateway = lease.gateway;
        m_phase = phase::syncing_time;
        if (m_mdns.start(m_node.nif, "iot-node.local") != charon::core::error::ok ||
            m_mdns.register_service({"iot-node", "_http._tcp.local", 80U, {}}) !=
                charon::core::error::ok ||
            m_mdns.announce() != charon::core::error::ok ||
            m_sntp.start_sync(m_node.nif, m_gateway) != charon::core::error::ok)
        {
            m_err = true;
        }
    }

    void on_sntp_sync(const charon::sntp::sync_result& res) noexcept override
    {
        m_synced_unix_ms = res.unix_time_ms;
        m_phase = phase::connecting_mqtt;
        charon::mqtt::connect_options opts{};
        opts.client_id = "iot-node";
        if (m_mqtt.connect(m_node.nif, m_gateway, charon::mqtt::k_default_port, opts) !=
            charon::core::error::ok)
        {
            m_err = true;
        }
    }

    void on_sntp_error(const charon::core::error /*err*/) noexcept override
    {
        m_err = true;
    }

    void on_mqtt_connected(const bool /*session_present*/) noexcept override
    {
        m_phase = phase::running;
        constexpr std::string_view k_msg = "{\"status\":\"online\"}";
        const auto bytes =
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(k_msg.data()), k_msg.size());
        if (!m_mqtt.publish("devices/iot-node/status", bytes, charon::mqtt::qos::at_least_once))
        {
            m_err = true;
        }
    }

    void on_mqtt_message(const charon::mqtt::publish_packet& /*msg*/) noexcept override {}
    void on_mqtt_puback(const uint16_t /*pid*/) noexcept override
    {
        m_telemetry_acked = true;
    }
    void on_mqtt_suback(const uint16_t /*pid*/, const uint8_t /*rc*/) noexcept override {}
    void on_mqtt_unsuback(const uint16_t /*pid*/) noexcept override {}
    void on_mqtt_disconnected(const charon::core::error /*reason*/) noexcept override {}

    // Embedded HTTP /status server callback (TCP port 80).
    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override {}

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        const std::string_view req(reinterpret_cast<const char*>(data.data()), data.size());
        if (req.starts_with("GET /status "))
        {
            constexpr std::string_view k_resp = "HTTP/1.1 200 OK\r\n"
                                                "Content-Type: application/json\r\n"
                                                "Content-Length: 21\r\n"
                                                "Connection: close\r\n\r\n"
                                                "{\"node\":\"iot-node\"}";
            const auto out = std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(k_resp.data()), k_resp.size());
            if (!m_node.tcp.send(m_node.nif, handle, out) ||
                m_node.tcp.close(m_node.nif, handle) != charon::core::error::ok)
            {
                m_err = true;
            }
            ++m_http_served;
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle /*handle*/,
                       const charon::core::error /*reason*/) noexcept override
    {
    }

    [[nodiscard]] phase current_phase() const noexcept
    {
        return m_phase;
    }
    [[nodiscard]] bool telemetry_acked() const noexcept
    {
        return m_telemetry_acked;
    }
    [[nodiscard]] uint32_t http_served() const noexcept
    {
        return m_http_served;
    }
    [[nodiscard]] uint64_t synced_unix_ms() const noexcept
    {
        return m_synced_unix_ms;
    }
    [[nodiscard]] bool err() const noexcept
    {
        return m_err;
    }

private:
    charon_examples::ipv4_node& m_node;
    charon::igmp::igmp_layer m_igmp;
    charon::dhcp::dhcp_client m_dhcp;
    charon::sntp::sntp_client m_sntp;
    charon::mdns::mdns_responder m_mdns;
    charon::mqtt::mqtt_client m_mqtt;
    charon::netif::ipv4_address m_gateway{};
    phase m_phase{phase::acquiring_ip};
    uint64_t m_synced_unix_ms{0U};
    uint32_t m_http_served{0U};
    bool m_telemetry_acked{false};
    bool m_err{false};
};

/// @brief Gateway-side HTTP client observer verifying the device's /status endpoint.
class gw_http_probe final : public charon::tcp::tcp_observer
{
public:
    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override
    {
        m_connected = true;
    }

    void on_tcp_data(const charon::tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        const size_t n =
            (data.size() < m_buf.size() - m_len) ? data.size() : (m_buf.size() - m_len);
        if (n > 0U)
        {
            std::memcpy(m_buf.data() + m_len, data.data(), n);
            m_len += n;
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle /*handle*/,
                       const charon::core::error /*reason*/) noexcept override
    {
    }

    [[nodiscard]] bool connected() const noexcept
    {
        return m_connected;
    }
    [[nodiscard]] std::span<const uint8_t> bytes() const noexcept
    {
        return {m_buf.data(), m_len};
    }

private:
    std::array<uint8_t, 256U> m_buf{};
    size_t m_len{0U};
    bool m_connected{false};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0xDDEEFF0011223344ULL);

    charon_examples::ipv4_node gateway(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x0DU, 0x01U}, clk, rng);
    charon_examples::ipv4_node device(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x0DU, 0x02U}, clk, rng);

    if (gateway.init({k_gateway_ip, k_mask, k_gateway_ip}) != charon::core::error::ok ||
        device.init({charon::netif::ipv4_address::any(), charon::netif::ipv4_address::any(),
                     charon::netif::ipv4_address::any()}) != charon::core::error::ok)
    {
        return 1;
    }

    // Gateway services: DHCP (67), SNTP (123), MQTT broker (1883).
    gw_dhcp_server dhcp_srv(gateway.udp);
    gw_sntp_server sntp_srv(gateway.udp);
    gw_mqtt_broker mqtt_srv(gateway.tcp, gateway.nif);
    if (!gateway.udp.bind(
            {charon::dhcp::k_server_port, charon::netif::ipv4_address::any(), dhcp_srv}) ||
        !gateway.udp.bind({charon::sntp::k_server_port, k_gateway_ip, sntp_srv}) ||
        !gateway.tcp.listen({charon::mqtt::k_default_port, mqtt_srv}))
    {
        return 1;
    }

    // Boot the IoT device: DHCP -> mDNS announce + SNTP -> MQTT connect + QoS1 publish.
    iot_device_app app(device, clk, rng);
    if (app.start() != charon::core::error::ok)
    {
        return 1;
    }
    if (charon_examples::pump_wire(device, gateway) == 0U ||
        app.current_phase() != iot_device_app::phase::running || !app.telemetry_acked())
    {
        std::fprintf(stderr, "IoT device bring-up failed (phase=%u)\n",
                     static_cast<unsigned>(app.current_phase()));
        return 1;
    }

    // Query the device's HTTP /status endpoint from the gateway.
    gw_http_probe probe;
    const auto h = gateway.tcp.connect(gateway.nif, {k_device_ip, 80U, 0U, probe});
    if (!h || charon_examples::pump_wire(gateway, device) == 0U || !probe.connected())
    {
        return 1;
    }
    std::array<uint8_t, 128U> raw_req{};
    const auto req_len = charon::http::write_request(
        {charon::http::method::get, "/status", "iot-node.local", {}, {}}, raw_req);
    if (!req_len ||
        !gateway.tcp.send(gateway.nif, h.value(),
                          std::span<const uint8_t>(raw_req.data(), req_len.value())) ||
        charon_examples::pump_wire(gateway, device) == 0U)
    {
        return 1;
    }
    const auto resp = charon::http::parse_response(probe.bytes());
    if (!resp || resp.value().status_code != 200U || app.http_served() != 1U || app.err() ||
        dhcp_srv.err() || sntp_srv.err() || mqtt_srv.err())
    {
        std::fprintf(stderr, "HTTP /status probe failed\n");
        return 1;
    }

    if (app.stop() != charon::core::error::ok)
    {
        return 1;
    }

    std::printf("[iot_device_reference] OK: DHCP=%u.%u.%u.%u, SNTP=%llu, mDNS=iot-node.local, "
                "MQTT=%u, HTTP=%u (200 OK)\n",
                k_device_ip.octet(0U), k_device_ip.octet(1U), k_device_ip.octet(2U),
                k_device_ip.octet(3U), static_cast<unsigned long long>(app.synced_unix_ms()),
                mqtt_srv.publishes(), app.http_served());
    return 0;
}
