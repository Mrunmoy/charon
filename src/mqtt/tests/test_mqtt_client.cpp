// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/arp/arp_layer.hpp"
#include "charon/core/byte_order.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/mqtt/mqtt_client.hpp"
#include "charon/mqtt/packet.hpp"
#include "charon/netif/address.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/pal/mock_platform.hpp"
#include "charon/tcp/tcp_layer.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace
{

constexpr std::array<uint8_t, 6> k_client_mac = {0x02U, 0x88U, 0x00U, 0x00U, 0x00U, 0x01U};
constexpr std::array<uint8_t, 6> k_broker_mac = {0x02U, 0x88U, 0x00U, 0x00U, 0x00U, 0x02U};

struct node
{
    charon::pal::mock::mock_clock& clk;
    charon::pal::mock::mock_frame_driver<32U> drv;
    charon::core::packet_pool<1600U, 32U, 64U> pool;
    charon::core::event_bus<8U, 16U> bus;
    charon::netif::network_interface nif;
    charon::eth::ethernet_layer eth;
    charon::arp::arp_layer arp;
    charon::ipv4::ipv4_layer ipv4;
    charon::tcp::tcp_layer tcp;

    node(charon::pal::mock::mock_clock& clock_ref, const std::array<uint8_t, 6> mac,
         const charon::netif::ipv4_address ip)
        : clk(clock_ref)
        , drv(mac)
        , nif(0U, {drv, pool, bus})
        , arp({eth, bus, clk})
        , ipv4({eth, arp})
        , tcp({ipv4, clk, nullptr})
    {
        const charon::netif::ipv4_address mask =
            charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
        EXPECT_EQ(nif.set_ipv4_config({ip, mask, charon::netif::ipv4_address::any()}),
                  charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::arp, arp), charon::core::error::ok);
        EXPECT_EQ(eth.register_handler(charon::eth::ethertype::ipv4, ipv4),
                  charon::core::error::ok);
        EXPECT_EQ(ipv4.register_handler(charon::ipv4::protocol::tcp, tcp), charon::core::error::ok);
    }
};

struct two_peer_wire
{
    charon::pal::mock::mock_clock clk{1000U};
    charon::netif::ipv4_address client_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    charon::netif::ipv4_address broker_ip =
        charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 2U);
    node client{clk, k_client_mac, client_ip};
    node broker{clk, k_broker_mac, broker_ip};

    void pump(const size_t max_rounds = 32U)
    {
        for (size_t round = 0U; round < max_rounds; ++round)
        {
            bool moved = false;
            charon::pal::mock::captured_frame f{};
            while (client.drv.pop_tx(f))
            {
                moved = true;
                EXPECT_EQ(broker.drv.inject_rx(f.span()), charon::core::error::ok);
                charon::core::result<charon::core::packet_lease> rx = broker.nif.poll_rx();
                ASSERT_TRUE(rx.has_value());
                EXPECT_EQ(broker.eth.on_rx(broker.nif, std::move(rx.value())),
                          charon::core::error::ok);
            }
            while (broker.drv.pop_tx(f))
            {
                moved = true;
                EXPECT_EQ(client.drv.inject_rx(f.span()), charon::core::error::ok);
                charon::core::result<charon::core::packet_lease> rx = client.nif.poll_rx();
                ASSERT_TRUE(rx.has_value());
                EXPECT_EQ(client.eth.on_rx(client.nif, std::move(rx.value())),
                          charon::core::error::ok);
            }
            if (!moved)
            {
                break;
            }
        }
    }
};

class mock_broker final : public charon::tcp::tcp_observer
{
public:
    node& broker_node;
    charon::tcp::connection_handle active_conn{};
    std::vector<uint8_t> rx_stream{};
    std::vector<uint8_t> last_connect_body{};
    uint8_t connack_rc{0U};
    bool auto_reply{true};
    bool send_connack{true};
    uint32_t connect_count{0U};
    uint32_t publish_count{0U};
    uint32_t puback_count{0U};
    uint32_t subscribe_count{0U};
    uint32_t unsubscribe_count{0U};
    uint32_t pingreq_count{0U};
    uint32_t disconnect_count{0U};
    uint16_t last_puback_id{0U};

    explicit mock_broker(node& n)
        : broker_node(n)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        active_conn = handle;
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        active_conn = handle;
        rx_stream.insert(rx_stream.end(), data.begin(), data.end());
        if (!auto_reply)
        {
            return;
        }
        process_packets();
    }

    void on_tcp_closed(const charon::tcp::connection_handle handle,
                       const charon::core::error /*reason*/) noexcept override
    {
        // Complete TCP passive close when client sends FIN.
        const charon::core::error err = broker_node.tcp.close(broker_node.nif, handle);
        (void)err;
    }

    void send_raw(const std::span<const uint8_t> bytes)
    {
        ASSERT_TRUE(active_conn.valid());
        const charon::core::result<size_t> sent =
            broker_node.tcp.send(broker_node.nif, active_conn, bytes);
        ASSERT_TRUE(sent.has_value());
        ASSERT_EQ(sent.value(), bytes.size());
    }

private:
    void process_packets()
    {
        while (!rx_stream.empty())
        {
            const charon::core::result<charon::mqtt::fixed_header> fh_res =
                charon::mqtt::parse_fixed_header(rx_stream);
            if (!fh_res.has_value())
            {
                break;
            }
            const charon::mqtt::fixed_header fh = fh_res.value();
            const size_t total = fh.header_bytes + static_cast<size_t>(fh.remaining_length);
            if (rx_stream.size() < total)
            {
                break;
            }
            const std::span<const uint8_t> body(rx_stream.data() + fh.header_bytes,
                                                fh.remaining_length);

            switch (fh.type)
            {
                case charon::mqtt::packet_type::connect:
                {
                    ++connect_count;
                    last_connect_body.assign(body.begin(), body.end());
                    if (send_connack)
                    {
                        const std::array<uint8_t, 4U> connack = {0x20U, 0x02U, 0x00U, connack_rc};
                        send_raw(connack);
                    }
                    break;
                }
                case charon::mqtt::packet_type::subscribe:
                {
                    ++subscribe_count;
                    const uint16_t pid = charon::core::load_be16(body.subspan<0U, 2U>());
                    std::array<uint8_t, 5U> suback = {0x90U, 0x03U, 0x00U, 0x00U, 0x01U};
                    charon::core::store_be16(std::span<uint8_t>(suback).subspan<2U, 2U>(), pid);
                    send_raw(suback);
                    break;
                }
                case charon::mqtt::packet_type::unsubscribe:
                {
                    ++unsubscribe_count;
                    const uint16_t pid = charon::core::load_be16(body.subspan<0U, 2U>());
                    std::array<uint8_t, 4U> unsuback = {0xB0U, 0x02U, 0x00U, 0x00U};
                    charon::core::store_be16(std::span<uint8_t>(unsuback).subspan<2U, 2U>(), pid);
                    send_raw(unsuback);
                    break;
                }
                case charon::mqtt::packet_type::publish:
                {
                    ++publish_count;
                    const charon::core::result<charon::mqtt::publish_packet> pub =
                        charon::mqtt::parse_publish(fh.flags, body);
                    if (pub.has_value() && pub.value().level == charon::mqtt::qos::at_least_once)
                    {
                        std::array<uint8_t, 4U> puback{};
                        const charon::core::result<size_t> n =
                            charon::mqtt::write_puback(pub.value().packet_id, puback);
                        if (n.has_value())
                        {
                            send_raw(std::span<const uint8_t>(puback.data(), n.value()));
                        }
                    }
                    break;
                }
                case charon::mqtt::packet_type::puback:
                {
                    ++puback_count;
                    const charon::core::result<uint16_t> pid = charon::mqtt::parse_puback(body);
                    if (pid.has_value())
                    {
                        last_puback_id = pid.value();
                    }
                    break;
                }
                case charon::mqtt::packet_type::pingreq:
                {
                    ++pingreq_count;
                    const std::array<uint8_t, 2U> pingresp = {0xD0U, 0x00U};
                    send_raw(pingresp);
                    break;
                }
                case charon::mqtt::packet_type::disconnect:
                {
                    ++disconnect_count;
                    break;
                }
                default: break;
            }

            rx_stream.erase(rx_stream.begin(),
                            rx_stream.begin() + static_cast<std::ptrdiff_t>(total));
        }
    }
};

class client_sink final : public charon::mqtt::mqtt_observer
{
public:
    uint32_t connected_count{0U};
    uint32_t disconnected_count{0U};
    charon::core::error last_disconnect_reason{charon::core::error::ok};
    uint32_t message_count{0U};
    std::string last_topic{};
    std::string last_payload{};
    uint16_t last_puback_id{0U};
    uint16_t last_suback_id{0U};
    uint8_t last_suback_rc{0xFFU};
    uint16_t last_unsuback_id{0U};

    void on_mqtt_connected(const bool /*session_present*/) noexcept override
    {
        ++connected_count;
    }

    void on_mqtt_message(const charon::mqtt::publish_packet& msg) noexcept override
    {
        ++message_count;
        last_topic.assign(msg.topic.begin(), msg.topic.end());
        last_payload.assign(reinterpret_cast<const char*>(msg.payload.data()), msg.payload.size());
    }

    void on_mqtt_puback(const uint16_t packet_id) noexcept override
    {
        last_puback_id = packet_id;
    }

    void on_mqtt_suback(const uint16_t packet_id, const uint8_t return_code) noexcept override
    {
        last_suback_id = packet_id;
        last_suback_rc = return_code;
    }

    void on_mqtt_unsuback(const uint16_t packet_id) noexcept override
    {
        last_unsuback_id = packet_id;
    }

    void on_mqtt_disconnected(const charon::core::error reason) noexcept override
    {
        ++disconnected_count;
        last_disconnect_reason = reason;
    }
};

} // namespace

TEST(mqtt_client, full_session_lifecycle_qos1_streaming_and_keep_alive_over_wire)
{
    two_peer_wire wire;
    mock_broker broker(wire.broker);
    ASSERT_TRUE(wire.broker.tcp.listen({charon::mqtt::k_default_port, broker}).has_value());

    client_sink sink;
    charon::mqtt::mqtt_client client({wire.client.tcp, wire.clk, sink});

    const std::array<uint8_t, 7U> will_payload = {'o', 'f', 'f', 'l', 'i', 'n', 'e'};
    const charon::mqtt::connect_options opts{
        "charon-test-1",
        "user",
        "pass",
        "devices/test-1/lwt",
        will_payload,
        charon::mqtt::qos::at_least_once,
        true,
        true,
        10U,
    };
    ASSERT_EQ(client.connect(wire.client.nif, wire.broker_ip, charon::mqtt::k_default_port, opts),
              charon::core::error::ok);
    wire.pump();

    EXPECT_EQ(client.state(), charon::mqtt::client_state::connected);
    EXPECT_EQ(broker.connect_count, 1U);
    EXPECT_EQ(sink.connected_count, 1U);

    // Verify Last Will flags (Will Flag=0x04, Will QoS 1=0x08, Will Retain=0x20) were serialized.
    ASSERT_GE(broker.last_connect_body.size(), 10U);
    const uint8_t connect_flags = broker.last_connect_body[7];
    EXPECT_EQ(connect_flags & 0x2CU, 0x2CU);

    // 1. SUBSCRIBE -> SUBACK.
    const charon::core::result<uint16_t> sub_id =
        client.subscribe("sensors/+/temp", charon::mqtt::qos::at_least_once);
    ASSERT_TRUE(sub_id.has_value());
    wire.pump();
    EXPECT_EQ(broker.subscribe_count, 1U);
    EXPECT_EQ(sink.last_suback_id, sub_id.value());
    EXPECT_EQ(sink.last_suback_rc, 1U);

    // 2. Outbound QoS 1 PUBLISH -> PUBACK.
    const std::array<uint8_t, 5U> temp = {'2', '3', '.', '5', 'C'};
    const charon::core::result<uint16_t> pub_id =
        client.publish("sensors/1/temp", temp, charon::mqtt::qos::at_least_once, true);
    ASSERT_TRUE(pub_id.has_value());
    wire.pump();
    EXPECT_EQ(broker.publish_count, 1U);
    EXPECT_EQ(sink.last_puback_id, pub_id.value());

    // 3. Inbound QoS 1 PUBLISH split across 2 TCP segments -> streaming reassembly + auto PUBACK.
    std::array<uint8_t, 64U> broker_pub_buf{};
    const std::array<uint8_t, 4U> cmd = {'P', 'I', 'N', 'G'};
    const charon::mqtt::publish_packet broker_pub{
        "cmd/node1", cmd, 77U, charon::mqtt::qos::at_least_once, false, false,
    };
    const charon::core::result<size_t> broker_pub_len =
        charon::mqtt::write_publish(broker_pub, broker_pub_buf);
    ASSERT_TRUE(broker_pub_len.has_value());
    const size_t split = 6U;
    broker.send_raw(std::span<const uint8_t>(broker_pub_buf.data(), split));
    wire.pump();
    EXPECT_EQ(sink.message_count, 0U);
    broker.send_raw(
        std::span<const uint8_t>(broker_pub_buf.data() + split, broker_pub_len.value() - split));
    wire.pump();
    EXPECT_EQ(sink.message_count, 1U);
    EXPECT_EQ(sink.last_topic, "cmd/node1");
    EXPECT_EQ(sink.last_payload, "PING");
    EXPECT_EQ(broker.puback_count, 1U);
    EXPECT_EQ(broker.last_puback_id, 77U);

    // 4. UNSUBSCRIBE -> UNSUBACK.
    const charon::core::result<uint16_t> unsub_id = client.unsubscribe("sensors/+/temp");
    ASSERT_TRUE(unsub_id.has_value());
    wire.pump();
    EXPECT_EQ(broker.unsubscribe_count, 1U);
    EXPECT_EQ(sink.last_unsuback_id, unsub_id.value());

    // 5. Keep-alive PINGREQ -> PINGRESP.
    wire.clk.advance_ms(10000U);
    EXPECT_EQ(client.service(), charon::core::error::ok);
    wire.pump();
    EXPECT_EQ(broker.pingreq_count, 1U);
    EXPECT_EQ(client.stats().pings_sent, 1U);
    EXPECT_EQ(client.stats().pings_received, 1U);

    // 6. Clean DISCONNECT.
    EXPECT_EQ(client.disconnect(), charon::core::error::ok);
    wire.pump();
    EXPECT_EQ(client.state(), charon::mqtt::client_state::disconnected);
    EXPECT_EQ(broker.disconnect_count, 1U);
    EXPECT_EQ(sink.disconnected_count, 1U);
    EXPECT_EQ(sink.last_disconnect_reason, charon::core::error::ok);
}

TEST(mqtt_client, connack_rejection_notifies_disconnect)
{
    two_peer_wire wire;
    mock_broker broker(wire.broker);
    broker.connack_rc = static_cast<uint8_t>(charon::mqtt::connect_return_code::not_authorized);
    ASSERT_TRUE(wire.broker.tcp.listen({charon::mqtt::k_default_port, broker}).has_value());

    client_sink sink;
    charon::mqtt::mqtt_client client({wire.client.tcp, wire.clk, sink});
    const charon::mqtt::connect_options opts{"c1"};
    ASSERT_EQ(client.connect(wire.client.nif, wire.broker_ip, charon::mqtt::k_default_port, opts),
              charon::core::error::ok);
    wire.pump();

    EXPECT_EQ(client.state(), charon::mqtt::client_state::disconnected);
    EXPECT_EQ(client.last_connack_code(), charon::mqtt::connect_return_code::not_authorized);
    EXPECT_EQ(sink.connected_count, 0U);
    EXPECT_EQ(sink.disconnected_count, 1U);
    EXPECT_EQ(sink.last_disconnect_reason, charon::core::error::not_connected);
}

TEST(mqtt_client, connect_timeouts_in_tcp_connecting_and_mqtt_connecting)
{
    // 1. Timeout in tcp_connecting (no broker listening / packets not pumped).
    {
        two_peer_wire wire;
        client_sink sink;
        charon::mqtt::mqtt_client client({wire.client.tcp, wire.clk, sink}, {3000U, 2000U});
        const charon::mqtt::connect_options opts{"t1"};
        ASSERT_EQ(
            client.connect(wire.client.nif, wire.broker_ip, charon::mqtt::k_default_port, opts),
            charon::core::error::ok);
        EXPECT_EQ(client.state(), charon::mqtt::client_state::tcp_connecting);

        wire.clk.advance_ms(3000U);
        EXPECT_EQ(client.service(), charon::core::error::ok);
        EXPECT_EQ(client.state(), charon::mqtt::client_state::disconnected);
        EXPECT_EQ(sink.last_disconnect_reason, charon::core::error::timeout);
    }

    // 2. Timeout in mqtt_connecting (TCP establishes, broker never sends CONNACK).
    {
        two_peer_wire wire;
        mock_broker broker(wire.broker);
        broker.send_connack = false;
        ASSERT_TRUE(wire.broker.tcp.listen({charon::mqtt::k_default_port, broker}).has_value());

        client_sink sink;
        charon::mqtt::mqtt_client client({wire.client.tcp, wire.clk, sink}, {4000U, 2000U});
        const charon::mqtt::connect_options opts{"t2"};
        ASSERT_EQ(
            client.connect(wire.client.nif, wire.broker_ip, charon::mqtt::k_default_port, opts),
            charon::core::error::ok);
        wire.pump();
        ASSERT_EQ(client.state(), charon::mqtt::client_state::mqtt_connecting);
        ASSERT_EQ(broker.connect_count, 1U);

        wire.clk.advance_ms(4000U);
        EXPECT_EQ(client.service(), charon::core::error::ok);
        EXPECT_EQ(client.state(), charon::mqtt::client_state::disconnected);
        EXPECT_EQ(sink.last_disconnect_reason, charon::core::error::timeout);
    }
}

TEST(mqtt_client, keep_alive_pingresp_timeout_aborts_session)
{
    two_peer_wire wire;
    mock_broker broker(wire.broker);
    ASSERT_TRUE(wire.broker.tcp.listen({charon::mqtt::k_default_port, broker}).has_value());

    client_sink sink;
    charon::mqtt::mqtt_client client({wire.client.tcp, wire.clk, sink}, {10000U, 2000U});
    charon::mqtt::connect_options opts{"c2"};
    opts.keep_alive_sec = 5U;
    ASSERT_EQ(client.connect(wire.client.nif, wire.broker_ip, charon::mqtt::k_default_port, opts),
              charon::core::error::ok);
    wire.pump();
    ASSERT_EQ(client.state(), charon::mqtt::client_state::connected);

    broker.auto_reply = false;
    wire.clk.advance_ms(5000U);
    EXPECT_EQ(client.service(), charon::core::error::ok);
    wire.pump();
    EXPECT_EQ(client.stats().pings_sent, 1U);

    wire.clk.advance_ms(2000U);
    EXPECT_EQ(client.service(), charon::core::error::ok);
    EXPECT_EQ(client.state(), charon::mqtt::client_state::disconnected);
    EXPECT_EQ(sink.last_disconnect_reason, charon::core::error::timeout);
}

TEST(mqtt_client, malformed_and_oversized_inbound_packets_abort_session)
{
    // 1. Malformed PUBLISH with QoS 3.
    {
        two_peer_wire wire;
        mock_broker broker(wire.broker);
        ASSERT_TRUE(wire.broker.tcp.listen({charon::mqtt::k_default_port, broker}).has_value());

        client_sink sink;
        charon::mqtt::mqtt_client client({wire.client.tcp, wire.clk, sink});
        const charon::mqtt::connect_options opts{"c3"};
        ASSERT_EQ(
            client.connect(wire.client.nif, wire.broker_ip, charon::mqtt::k_default_port, opts),
            charon::core::error::ok);
        wire.pump();
        ASSERT_EQ(client.state(), charon::mqtt::client_state::connected);

        const std::array<uint8_t, 2U> malformed = {0x36U, 0x00U};
        broker.send_raw(malformed);
        wire.pump();
        EXPECT_EQ(client.state(), charon::mqtt::client_state::disconnected);
        EXPECT_EQ(client.stats().rx_malformed, 1U);
        EXPECT_EQ(sink.last_disconnect_reason, charon::core::error::malformed_packet);
    }

    // 2. Oversized PUBLISH whose total length exceeds k_rx_buffer_size -> no_buffer.
    {
        two_peer_wire wire;
        mock_broker broker(wire.broker);
        ASSERT_TRUE(wire.broker.tcp.listen({charon::mqtt::k_default_port, broker}).has_value());

        client_sink sink;
        charon::mqtt::mqtt_client client({wire.client.tcp, wire.clk, sink});
        const charon::mqtt::connect_options opts{"c4"};
        ASSERT_EQ(
            client.connect(wire.client.nif, wire.broker_ip, charon::mqtt::k_default_port, opts),
            charon::core::error::ok);
        wire.pump();
        ASSERT_EQ(client.state(), charon::mqtt::client_state::connected);

        // Fixed header claiming PUBLISH with remaining_length = 2048 (> k_rx_buffer_size = 1024).
        const std::array<uint8_t, 3U> oversized_hdr = {0x30U, 0x80U, 0x10U};
        broker.send_raw(oversized_hdr);
        wire.pump();
        EXPECT_EQ(client.state(), charon::mqtt::client_state::disconnected);
        EXPECT_EQ(client.stats().rx_malformed, 1U);
        EXPECT_EQ(sink.last_disconnect_reason, charon::core::error::no_buffer);
    }
}

TEST(mqtt_client, tx_backpressure_buffering_service_flush_and_graceful_disconnect)
{
    two_peer_wire wire;
    mock_broker broker(wire.broker);
    ASSERT_TRUE(wire.broker.tcp.listen({charon::mqtt::k_default_port, broker}).has_value());

    client_sink sink;
    charon::mqtt::mqtt_client client({wire.client.tcp, wire.clk, sink});
    const charon::mqtt::connect_options opts{"bp-client"};
    ASSERT_EQ(client.connect(wire.client.nif, wire.broker_ip, charon::mqtt::k_default_port, opts),
              charon::core::error::ok);
    wire.pump();
    ASSERT_EQ(client.state(), charon::mqtt::client_state::connected);

    // Saturate TCP's 4096 B TX ring without pumping ACKs so MQTT buffers overflow in m_tx_buf.
    std::array<uint8_t, 500U> big_payload{};
    big_payload.fill('X');
    size_t queued_count = 0U;
    for (size_t i = 0U; i < 9U; ++i)
    {
        const charon::core::result<uint16_t> res = client.publish("bulk/data", big_payload);
        ASSERT_TRUE(res.has_value());
        ++queued_count;
    }

    // Call disconnect() while m_tx_buf holds buffered bytes: must stay disconnecting until drained.
    ASSERT_EQ(client.disconnect(), charon::core::error::ok);
    EXPECT_EQ(client.state(), charon::mqtt::client_state::disconnecting);

    // Pump ACKs and service() until the staged PUBLISH tail + DISCONNECT + TCP FIN all complete.
    for (size_t step = 0U; step < 16U; ++step)
    {
        wire.pump();
        EXPECT_EQ(client.service(), charon::core::error::ok);
    }
    wire.pump();

    EXPECT_EQ(client.state(), charon::mqtt::client_state::disconnected);
    EXPECT_EQ(broker.publish_count, queued_count);
    EXPECT_EQ(broker.disconnect_count, 1U);
    EXPECT_EQ(sink.disconnected_count, 1U);
    EXPECT_EQ(sink.last_disconnect_reason, charon::core::error::ok);
}
