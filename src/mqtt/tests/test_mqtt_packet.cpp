// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/mqtt/packet.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

TEST(mqtt_packet, remaining_length_boundaries_and_malformed_rejections)
{
    const std::array<std::pair<uint32_t, size_t>, 8U> cases = {{
        {0U, 1U},
        {127U, 1U},
        {128U, 2U},
        {16383U, 2U},
        {16384U, 3U},
        {2097151U, 3U},
        {2097152U, 4U},
        {charon::mqtt::k_max_remaining_length, 4U},
    }};

    for (const auto& [val, expected_len] : cases)
    {
        std::array<uint8_t, 4U> buf{};
        const charon::core::result<size_t> enc = charon::mqtt::encode_remaining_length(val, buf);
        ASSERT_TRUE(enc.has_value());
        EXPECT_EQ(enc.value(), expected_len);

        uint32_t decoded = 0U;
        const charon::core::result<size_t> dec = charon::mqtt::decode_remaining_length(
            std::span<const uint8_t>(buf.data(), enc.value()), decoded);
        ASSERT_TRUE(dec.has_value());
        EXPECT_EQ(dec.value(), expected_len);
        EXPECT_EQ(decoded, val);
    }

    // Overflow (> 268435455) must be rejected.
    std::array<uint8_t, 4U> buf{};
    EXPECT_EQ(
        charon::mqtt::encode_remaining_length(charon::mqtt::k_max_remaining_length + 1U, buf).err(),
        charon::core::error::invalid_argument);

    // Truncated multi-byte encoding returns would_block.
    const std::array<uint8_t, 2U> partial = {0x80U, 0x80U};
    uint32_t out = 0U;
    EXPECT_EQ(charon::mqtt::decode_remaining_length(partial, out).err(),
              charon::core::error::would_block);

    // 5-byte encoding (4th byte has continuation bit set) is malformed.
    const std::array<uint8_t, 4U> five_bytes = {0x80U, 0x80U, 0x80U, 0x80U};
    EXPECT_EQ(charon::mqtt::decode_remaining_length(five_bytes, out).err(),
              charon::core::error::malformed_packet);

    // Non-minimal overlong encoding (0x80, 0x00) is malformed.
    const std::array<uint8_t, 2U> overlong = {0x80U, 0x00U};
    EXPECT_EQ(charon::mqtt::decode_remaining_length(overlong, out).err(),
              charon::core::error::malformed_packet);
}

TEST(mqtt_packet, fixed_header_reserved_flag_and_type_validation)
{
    // Reserved packet types 0 and 15 must be rejected.
    const std::array<uint8_t, 2U> type0 = {0x00U, 0x00U};
    EXPECT_EQ(charon::mqtt::parse_fixed_header(type0).err(), charon::core::error::malformed_packet);
    const std::array<uint8_t, 2U> type15 = {0xF0U, 0x00U};
    EXPECT_EQ(charon::mqtt::parse_fixed_header(type15).err(),
              charon::core::error::malformed_packet);

    // SUBSCRIBE with flags != 0x02 must be rejected.
    const std::array<uint8_t, 2U> bad_sub = {0x80U, 0x05U};
    EXPECT_EQ(charon::mqtt::parse_fixed_header(bad_sub).err(),
              charon::core::error::malformed_packet);

    // PUBLISH with QoS 3 (bits 2..1 == 0b11) or QoS 0 + DUP=1 must be rejected.
    const std::array<uint8_t, 2U> bad_qos3 = {0x36U, 0x04U};
    EXPECT_EQ(charon::mqtt::parse_fixed_header(bad_qos3).err(),
              charon::core::error::malformed_packet);
    const std::array<uint8_t, 2U> bad_dup0 = {0x38U, 0x04U};
    EXPECT_EQ(charon::mqtt::parse_fixed_header(bad_dup0).err(),
              charon::core::error::malformed_packet);

    // CONNACK with non-zero flags must be rejected.
    const std::array<uint8_t, 2U> bad_connack = {0x21U, 0x02U};
    EXPECT_EQ(charon::mqtt::parse_fixed_header(bad_connack).err(),
              charon::core::error::malformed_packet);
}

TEST(mqtt_packet, utf8_and_topic_filter_wildcard_validation)
{
    std::array<uint8_t, 128U> buf{};

    // MQTT 3.1.1 Section 1.5.3: Reject UTF-16 surrogate (ED A0 80), overlong (C0 AF), and NUL.
    const std::array<char, 3U> surrogate = {'\xED', '\xA0', '\x80'};
    const std::string_view surrogate_sv(surrogate.data(), surrogate.size());
    EXPECT_EQ(
        charon::mqtt::write_subscribe(1U, surrogate_sv, charon::mqtt::qos::at_most_once, buf).err(),
        charon::core::error::invalid_argument);

    const std::array<char, 2U> overlong_utf8 = {'\xC0', '\xAF'};
    const std::string_view overlong_sv(overlong_utf8.data(), overlong_utf8.size());
    EXPECT_EQ(
        charon::mqtt::write_subscribe(1U, overlong_sv, charon::mqtt::qos::at_most_once, buf).err(),
        charon::core::error::invalid_argument);

    // Valid multi-byte UTF-8 (e.g. "temp/°C") must succeed.
    EXPECT_TRUE(charon::mqtt::write_subscribe(1U,
                                              "temp/\xC2\xB0"
                                              "C",
                                              charon::mqtt::qos::at_most_once, buf)
                    .has_value());

    // MQTT 3.1.1 Section 4.7.1: Invalid wildcard placements must be rejected.
    EXPECT_EQ(charon::mqtt::write_subscribe(1U, "a#", charon::mqtt::qos::at_most_once, buf).err(),
              charon::core::error::invalid_argument);
    EXPECT_EQ(
        charon::mqtt::write_subscribe(1U, "sport/#/x", charon::mqtt::qos::at_most_once, buf).err(),
        charon::core::error::invalid_argument);
    EXPECT_EQ(charon::mqtt::write_subscribe(1U, "a+b", charon::mqtt::qos::at_most_once, buf).err(),
              charon::core::error::invalid_argument);
    EXPECT_EQ(charon::mqtt::write_unsubscribe(1U, "sport/#/x", buf).err(),
              charon::core::error::invalid_argument);

    // Valid wildcard filters (#, +, /+, sensors/+/temp/#) must succeed.
    EXPECT_TRUE(
        charon::mqtt::write_subscribe(1U, "#", charon::mqtt::qos::at_most_once, buf).has_value());
    EXPECT_TRUE(
        charon::mqtt::write_subscribe(2U, "+", charon::mqtt::qos::at_most_once, buf).has_value());
    EXPECT_TRUE(
        charon::mqtt::write_subscribe(3U, "sensors/+/temp/#", charon::mqtt::qos::at_most_once, buf)
            .has_value());
}

TEST(mqtt_packet, connect_connack_publish_subscribe_unsubscribe_round_trip)
{
    // 1. CONNECT with credentials and Will.
    const std::array<uint8_t, 4U> will_msg = {'d', 'e', 'a', 'd'};
    const charon::mqtt::connect_options opts{
        "charon-node-1",
        "alice",
        "s3cr3t",
        "devices/node-1/status",
        will_msg,
        charon::mqtt::qos::at_least_once,
        true,
        true,
        30U,
    };
    std::array<uint8_t, 256U> buf{};
    const charon::core::result<size_t> conn_len = charon::mqtt::write_connect(opts, buf);
    ASSERT_TRUE(conn_len.has_value());
    const charon::core::result<charon::mqtt::fixed_header> fh =
        charon::mqtt::parse_fixed_header(std::span<const uint8_t>(buf.data(), conn_len.value()));
    ASSERT_TRUE(fh.has_value());
    EXPECT_EQ(fh.value().type, charon::mqtt::packet_type::connect);
    EXPECT_EQ(fh.value().header_bytes + fh.value().remaining_length, conn_len.value());

    // Invalid CONNECT combinations.
    charon::mqtt::connect_options bad_opts = opts;
    bad_opts.client_id = "";
    bad_opts.clean_session = false;
    EXPECT_EQ(charon::mqtt::write_connect(bad_opts, buf).err(),
              charon::core::error::invalid_argument);
    bad_opts = opts;
    bad_opts.username = "";
    EXPECT_EQ(charon::mqtt::write_connect(bad_opts, buf).err(),
              charon::core::error::invalid_argument);

    // 2. CONNACK parsing and validation.
    const std::array<uint8_t, 2U> ok_connack = {0x01U, 0x00U};
    const charon::core::result<charon::mqtt::connack_packet> ca =
        charon::mqtt::parse_connack(ok_connack);
    ASSERT_TRUE(ca.has_value());
    EXPECT_TRUE(ca.value().session_present);
    EXPECT_EQ(ca.value().return_code, charon::mqtt::connect_return_code::accepted);

    const std::array<uint8_t, 2U> invalid_sp = {0x01U, 0x05U};
    EXPECT_EQ(charon::mqtt::parse_connack(invalid_sp).err(), charon::core::error::malformed_packet);
    const std::array<uint8_t, 2U> reserved_bits = {0x02U, 0x00U};
    EXPECT_EQ(charon::mqtt::parse_connack(reserved_bits).err(),
              charon::core::error::malformed_packet);

    // 3. PUBLISH QoS 1 round-trip.
    const std::array<uint8_t, 5U> payload = {'h', 'e', 'l', 'l', 'o'};
    const charon::mqtt::publish_packet out_pub{
        "home/temp", payload, 42U, charon::mqtt::qos::at_least_once, true, true,
    };
    const charon::core::result<size_t> pub_len = charon::mqtt::write_publish(out_pub, buf);
    ASSERT_TRUE(pub_len.has_value());
    const charon::core::result<charon::mqtt::fixed_header> pub_fh =
        charon::mqtt::parse_fixed_header(std::span<const uint8_t>(buf.data(), pub_len.value()));
    ASSERT_TRUE(pub_fh.has_value());
    const charon::core::result<charon::mqtt::publish_packet> in_pub = charon::mqtt::parse_publish(
        pub_fh.value().flags, std::span<const uint8_t>(buf.data() + pub_fh.value().header_bytes,
                                                       pub_fh.value().remaining_length));
    ASSERT_TRUE(in_pub.has_value());
    EXPECT_EQ(in_pub.value().topic, "home/temp");
    EXPECT_EQ(in_pub.value().packet_id, 42U);
    EXPECT_EQ(in_pub.value().level, charon::mqtt::qos::at_least_once);
    EXPECT_TRUE(in_pub.value().dup);
    EXPECT_TRUE(in_pub.value().retain);
    ASSERT_EQ(in_pub.value().payload.size(), 5U);
    EXPECT_EQ(in_pub.value().payload[0], 'h');

    // Wildcards in PUBLISH topic must be rejected.
    charon::mqtt::publish_packet bad_pub = out_pub;
    bad_pub.topic = "home/+/temp";
    EXPECT_EQ(charon::mqtt::write_publish(bad_pub, buf).err(),
              charon::core::error::invalid_argument);

    // 4. PUBACK, SUBSCRIBE/SUBACK, UNSUBSCRIBE/UNSUBACK, PINGREQ, DISCONNECT.
    const charon::core::result<size_t> pa_len = charon::mqtt::write_puback(7U, buf);
    ASSERT_TRUE(pa_len.has_value());
    EXPECT_EQ(pa_len.value(), 4U);
    const charon::core::result<uint16_t> pa_id =
        charon::mqtt::parse_puback(std::span<const uint8_t>(buf.data() + 2U, 2U));
    ASSERT_TRUE(pa_id.has_value());
    EXPECT_EQ(pa_id.value(), 7U);

    const charon::core::result<size_t> sub_len =
        charon::mqtt::write_subscribe(9U, "sensors/#", charon::mqtt::qos::at_least_once, buf);
    ASSERT_TRUE(sub_len.has_value());
    const charon::core::result<charon::mqtt::fixed_header> sub_fh =
        charon::mqtt::parse_fixed_header(std::span<const uint8_t>(buf.data(), sub_len.value()));
    ASSERT_TRUE(sub_fh.has_value());
    EXPECT_EQ(sub_fh.value().type, charon::mqtt::packet_type::subscribe);
    EXPECT_EQ(sub_fh.value().flags, 0x02U);

    const std::array<uint8_t, 3U> suback_body = {0x00U, 0x09U, 0x01U};
    uint16_t sa_pid = 0U;
    uint8_t sa_rc = 0U;
    EXPECT_EQ(charon::mqtt::parse_suback(suback_body, sa_pid, sa_rc), charon::core::error::ok);
    EXPECT_EQ(sa_pid, 9U);
    EXPECT_EQ(sa_rc, 1U);

    const std::array<uint8_t, 3U> bad_suback = {0x00U, 0x09U, 0x03U};
    EXPECT_EQ(charon::mqtt::parse_suback(bad_suback, sa_pid, sa_rc),
              charon::core::error::malformed_packet);

    const charon::core::result<size_t> unsub_len =
        charon::mqtt::write_unsubscribe(10U, "sensors/#", buf);
    ASSERT_TRUE(unsub_len.has_value());
    const std::array<uint8_t, 2U> unsuback_body = {0x00U, 0x0AU};
    const charon::core::result<uint16_t> ua_id = charon::mqtt::parse_unsuback(unsuback_body);
    ASSERT_TRUE(ua_id.has_value());
    EXPECT_EQ(ua_id.value(), 10U);

    EXPECT_EQ(charon::mqtt::write_pingreq(buf).value(), 2U);
    EXPECT_EQ(charon::mqtt::write_disconnect(buf).value(), 2U);
}
