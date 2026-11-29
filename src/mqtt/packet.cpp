// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/mqtt/packet.hpp"

#include "charon/core/byte_order.hpp"

#include <algorithm>
#include <array>
#include <limits>

namespace charon::mqtt
{

namespace
{

constexpr uint16_t k_max_utf8_len = std::numeric_limits<uint16_t>::max();
constexpr std::array<uint8_t, 6U> k_protocol_name_field = {0x00U, 0x04U, 'M', 'Q', 'T', 'T'};

// MQTT v3.1.1 Section 1.5.3: Well-formed UTF-8 without U+0000 or UTF-16 surrogates (D800..DFFF).
[[nodiscard]] bool is_valid_mqtt_utf8(const std::string_view text) noexcept
{
    if (text.size() > k_max_utf8_len)
    {
        return false;
    }

    size_t i = 0U;
    while (i < text.size())
    {
        const uint8_t b0 = static_cast<uint8_t>(text[i]);
        if (b0 == 0x00U)
        {
            return false;
        }
        if (b0 <= 0x7FU)
        {
            ++i;
            continue;
        }
        if (b0 >= 0xC2U && b0 <= 0xDFU)
        {
            if (i + 1U >= text.size())
            {
                return false;
            }
            const uint8_t b1 = static_cast<uint8_t>(text[i + 1U]);
            if ((b1 & 0xC0U) != 0x80U)
            {
                return false;
            }
            i += 2U;
            continue;
        }
        if (b0 >= 0xE0U && b0 <= 0xEFU)
        {
            if (i + 2U >= text.size())
            {
                return false;
            }
            const uint8_t b1 = static_cast<uint8_t>(text[i + 1U]);
            const uint8_t b2 = static_cast<uint8_t>(text[i + 2U]);
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U)
            {
                return false;
            }
            // Reject overlong (E0 80..9F) and UTF-16 surrogates (ED A0..BF).
            if ((b0 == 0xE0U && b1 < 0xA0U) || (b0 == 0xEDU && b1 >= 0xA0U))
            {
                return false;
            }
            i += 3U;
            continue;
        }
        if (b0 >= 0xF0U && b0 <= 0xF4U)
        {
            if (i + 3U >= text.size())
            {
                return false;
            }
            const uint8_t b1 = static_cast<uint8_t>(text[i + 1U]);
            const uint8_t b2 = static_cast<uint8_t>(text[i + 2U]);
            const uint8_t b3 = static_cast<uint8_t>(text[i + 3U]);
            if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U)
            {
                return false;
            }
            // Reject overlong (F0 80..8F) and > U+10FFFF (F4 90..BF).
            if ((b0 == 0xF0U && b1 < 0x90U) || (b0 == 0xF4U && b1 >= 0x90U))
            {
                return false;
            }
            i += 4U;
            continue;
        }
        return false;
    }
    return true;
}

[[nodiscard]] bool has_topic_wildcard(const std::string_view topic) noexcept
{
    for (const char ch : topic)
    {
        if (ch == '#' || ch == '+')
        {
            return true;
        }
    }
    return false;
}

// MQTT v3.1.1 Section 4.7.1: Validate '#' and '+' placement in Topic Filters.
[[nodiscard]] bool is_valid_topic_filter(const std::string_view filter) noexcept
{
    if (filter.empty() || !is_valid_mqtt_utf8(filter))
    {
        return false;
    }
    for (size_t i = 0U; i < filter.size(); ++i)
    {
        const char ch = filter[i];
        if (ch == '#')
        {
            // '#' MUST be the last character and either alone or preceded by '/'.
            if (i + 1U != filter.size())
            {
                return false;
            }
            if (i > 0U && filter[i - 1U] != '/')
            {
                return false;
            }
        }
        else if (ch == '+')
        {
            // '+' MUST occupy an entire level.
            if (i > 0U && filter[i - 1U] != '/')
            {
                return false;
            }
            if (i + 1U < filter.size() && filter[i + 1U] != '/')
            {
                return false;
            }
        }
    }
    return true;
}

[[nodiscard]] bool is_valid_qos(const qos level) noexcept
{
    return static_cast<uint8_t>(level) <= static_cast<uint8_t>(qos::exactly_once);
}

[[nodiscard]] core::result<size_t> write_utf8_string(const std::string_view text,
                                                     const std::span<uint8_t> out) noexcept
{
    if (!is_valid_mqtt_utf8(text))
    {
        return core::error::invalid_argument;
    }
    const size_t needed = 2U + text.size();
    if (out.size() < needed)
    {
        return core::error::invalid_length;
    }
    core::store_be16(out.subspan<0U, 2U>(), static_cast<uint16_t>(text.size()));
    std::copy(text.begin(), text.end(), out.begin() + 2);
    return needed;
}

[[nodiscard]] core::result<size_t> write_binary_field(const std::span<const uint8_t> data,
                                                      const std::span<uint8_t> out) noexcept
{
    if (data.size() > k_max_utf8_len)
    {
        return core::error::invalid_argument;
    }
    const size_t needed = 2U + data.size();
    if (out.size() < needed)
    {
        return core::error::invalid_length;
    }
    core::store_be16(out.subspan<0U, 2U>(), static_cast<uint16_t>(data.size()));
    std::copy(data.begin(), data.end(), out.begin() + 2);
    return needed;
}

[[nodiscard]] core::result<size_t> write_fixed_header(const packet_type type, const uint8_t flags,
                                                      const uint32_t remaining_len,
                                                      const std::span<uint8_t> out) noexcept
{
    if (out.size() < 2U)
    {
        return core::error::invalid_length;
    }
    out[0] = static_cast<uint8_t>((static_cast<uint8_t>(type) << 4U) | (flags & 0x0FU));
    const core::result<size_t> rem_bytes = encode_remaining_length(remaining_len, out.subspan(1U));
    if (!rem_bytes.has_value())
    {
        return rem_bytes.err();
    }
    return 1U + rem_bytes.value();
}

} // namespace

// ── fixed header & remaining length ──────────────────────────

core::result<size_t> encode_remaining_length(uint32_t len, const std::span<uint8_t> out) noexcept
{
    if (len > k_max_remaining_length)
    {
        return core::error::invalid_argument;
    }

    size_t idx = 0U;
    do
    {
        if (idx >= out.size())
        {
            return core::error::invalid_length;
        }
        uint8_t encoded = static_cast<uint8_t>(len % 128U);
        len /= 128U;
        if (len > 0U)
        {
            encoded = static_cast<uint8_t>(encoded | 0x80U);
        }
        out[idx] = encoded;
        ++idx;
    } while (len > 0U);

    return idx;
}

core::result<size_t> decode_remaining_length(const std::span<const uint8_t> buf,
                                             uint32_t& out_len) noexcept
{
    uint32_t multiplier = 1U;
    uint32_t value = 0U;

    for (size_t i = 0U; i < 4U; ++i)
    {
        if (i >= buf.size())
        {
            return core::error::would_block;
        }
        const uint8_t byte = buf[i];
        // Reject non-minimal overlong encodings (trailing 0x00 continuation byte).
        if (i > 0U && byte == 0U)
        {
            return core::error::malformed_packet;
        }
        value += static_cast<uint32_t>(byte & 0x7FU) * multiplier;
        if ((byte & 0x80U) == 0U)
        {
            out_len = value;
            return i + 1U;
        }
        multiplier *= 128U;
    }

    // 4th byte still had continuation bit set -> malformed (> 4 bytes).
    return core::error::malformed_packet;
}

core::result<fixed_header> parse_fixed_header(const std::span<const uint8_t> buf) noexcept
{
    if (buf.size() < 2U)
    {
        return core::error::would_block;
    }

    const uint8_t raw_type = static_cast<uint8_t>(buf[0] >> 4U);
    const uint8_t flags = static_cast<uint8_t>(buf[0] & 0x0FU);

    if (raw_type < static_cast<uint8_t>(packet_type::connect) ||
        raw_type > static_cast<uint8_t>(packet_type::disconnect))
    {
        return core::error::malformed_packet;
    }

    const packet_type type = static_cast<packet_type>(raw_type);

    // MQTT v3.1.1 Section 2.2.2 Table 2.2: Validate fixed header reserved flag bits.
    switch (type)
    {
        case packet_type::publish:
        {
            const uint8_t qos_bits = static_cast<uint8_t>((flags >> 1U) & 0x03U);
            if (qos_bits == 3U)
            {
                return core::error::malformed_packet;
            }
            if (qos_bits == 0U && ((flags & 0x08U) != 0U))
            {
                // MQTT 3.1.1 Section 3.3.1.2: DUP MUST be 0 for QoS 0.
                return core::error::malformed_packet;
            }
            break;
        }
        case packet_type::pubrel:
        case packet_type::subscribe:
        case packet_type::unsubscribe:
            if (flags != 0x02U)
            {
                return core::error::malformed_packet;
            }
            break;
        case packet_type::connect:
        case packet_type::connack:
        case packet_type::puback:
        case packet_type::pubrec:
        case packet_type::pubcomp:
        case packet_type::suback:
        case packet_type::unsuback:
        case packet_type::pingreq:
        case packet_type::pingresp:
        case packet_type::disconnect:
            if (flags != 0x00U)
            {
                return core::error::malformed_packet;
            }
            break;
    }

    uint32_t rem_len = 0U;
    const core::result<size_t> rem_bytes = decode_remaining_length(buf.subspan(1U), rem_len);
    if (!rem_bytes.has_value())
    {
        return rem_bytes.err();
    }

    return fixed_header{type, flags, rem_len, 1U + rem_bytes.value()};
}

// ── connect / connack ────────────────────────────────────────

core::result<size_t> write_connect(const connect_options& opts,
                                   const std::span<uint8_t> out) noexcept
{
    if (opts.client_id.empty() && !opts.clean_session)
    {
        // MQTT 3.1.1 Section 3.1.3.1: Zero-length ClientId requires CleanSession = 1.
        return core::error::invalid_argument;
    }
    if (!opts.password.empty() && opts.username.empty())
    {
        // MQTT 3.1.1 Section 3.1.2.9: Password Flag = 1 requires User Name Flag = 1.
        return core::error::invalid_argument;
    }
    if (!is_valid_qos(opts.will_qos))
    {
        return core::error::invalid_argument;
    }
    if (!is_valid_mqtt_utf8(opts.client_id) || !is_valid_mqtt_utf8(opts.username) ||
        !is_valid_mqtt_utf8(opts.password) || !is_valid_mqtt_utf8(opts.will_topic))
    {
        return core::error::invalid_argument;
    }
    if (!opts.will_topic.empty() && has_topic_wildcard(opts.will_topic))
    {
        return core::error::invalid_argument;
    }

    const bool has_will = !opts.will_topic.empty();
    const bool has_user = !opts.username.empty();
    const bool has_pass = !opts.password.empty();

    if (has_will && opts.will_payload.size() > k_max_utf8_len)
    {
        return core::error::invalid_argument;
    }

    // Variable header is always 10 bytes: Protocol Name (6) + Level (1) + Flags (1) + KeepAlive (2)
    size_t rem_len = 10U + 2U + opts.client_id.size();
    if (has_will)
    {
        rem_len += 2U + opts.will_topic.size() + 2U + opts.will_payload.size();
    }
    if (has_user)
    {
        rem_len += 2U + opts.username.size();
    }
    if (has_pass)
    {
        rem_len += 2U + opts.password.size();
    }
    if (rem_len > k_max_remaining_length)
    {
        return core::error::invalid_argument;
    }

    const core::result<size_t> hdr_len =
        write_fixed_header(packet_type::connect, 0U, static_cast<uint32_t>(rem_len), out);
    if (!hdr_len.has_value())
    {
        return hdr_len.err();
    }
    const size_t total_len = hdr_len.value() + rem_len;
    if (out.size() < total_len)
    {
        return core::error::invalid_length;
    }

    size_t pos = hdr_len.value();
    std::copy(k_protocol_name_field.begin(), k_protocol_name_field.end(),
              out.begin() + static_cast<std::ptrdiff_t>(pos));
    pos += k_protocol_name_field.size();

    out[pos++] = k_protocol_level_311;

    uint8_t connect_flags = 0U;
    if (opts.clean_session)
    {
        connect_flags = static_cast<uint8_t>(connect_flags | 0x02U);
    }
    if (has_will)
    {
        connect_flags = static_cast<uint8_t>(connect_flags | 0x04U);
        connect_flags = static_cast<uint8_t>(
            connect_flags |
            static_cast<uint8_t>((static_cast<uint8_t>(opts.will_qos) & 0x03U) << 3U));
        if (opts.will_retain)
        {
            connect_flags = static_cast<uint8_t>(connect_flags | 0x20U);
        }
    }
    if (has_pass)
    {
        connect_flags = static_cast<uint8_t>(connect_flags | 0x40U);
    }
    if (has_user)
    {
        connect_flags = static_cast<uint8_t>(connect_flags | 0x80U);
    }
    out[pos++] = connect_flags;

    core::store_be16(out.subspan(pos).subspan<0U, 2U>(), opts.keep_alive_sec);
    pos += 2U;

    const core::result<size_t> cid_written = write_utf8_string(opts.client_id, out.subspan(pos));
    if (!cid_written.has_value())
    {
        return cid_written.err();
    }
    pos += cid_written.value();

    if (has_will)
    {
        const core::result<size_t> wt = write_utf8_string(opts.will_topic, out.subspan(pos));
        if (!wt.has_value())
        {
            return wt.err();
        }
        pos += wt.value();
        const core::result<size_t> wp = write_binary_field(opts.will_payload, out.subspan(pos));
        if (!wp.has_value())
        {
            return wp.err();
        }
        pos += wp.value();
    }
    if (has_user)
    {
        const core::result<size_t> u = write_utf8_string(opts.username, out.subspan(pos));
        if (!u.has_value())
        {
            return u.err();
        }
        pos += u.value();
    }
    if (has_pass)
    {
        const core::result<size_t> p = write_utf8_string(opts.password, out.subspan(pos));
        if (!p.has_value())
        {
            return p.err();
        }
        pos += p.value();
    }

    return pos;
}

core::result<connack_packet> parse_connack(const std::span<const uint8_t> body) noexcept
{
    if (body.size() != 2U)
    {
        return core::error::malformed_packet;
    }
    // MQTT 3.1.1 Section 3.2.2.1: Bits 7..1 of Connect Acknowledge Flags MUST be 0.
    if ((body[0] & 0xFEU) != 0U)
    {
        return core::error::malformed_packet;
    }
    if (body[1] > static_cast<uint8_t>(connect_return_code::not_authorized))
    {
        return core::error::malformed_packet;
    }
    const bool session_present = (body[0] & 0x01U) != 0U;
    const connect_return_code rc = static_cast<connect_return_code>(body[1]);
    // MQTT 3.1.1 Section 3.2.2.2: If return code != 0, Session Present MUST be 0.
    if (rc != connect_return_code::accepted && session_present)
    {
        return core::error::malformed_packet;
    }
    return connack_packet{session_present, rc};
}

// ── publish / puback ─────────────────────────────────────────

core::result<size_t> write_publish(const publish_packet& pkt, const std::span<uint8_t> out) noexcept
{
    if (pkt.topic.empty() || !is_valid_mqtt_utf8(pkt.topic) || has_topic_wildcard(pkt.topic))
    {
        return core::error::invalid_argument;
    }
    if (!is_valid_qos(pkt.level))
    {
        return core::error::invalid_argument;
    }
    if (pkt.level != qos::at_most_once && pkt.packet_id == 0U)
    {
        return core::error::invalid_argument;
    }
    if (pkt.level == qos::at_most_once && pkt.dup)
    {
        return core::error::invalid_argument;
    }

    const size_t pkt_id_len = (pkt.level == qos::at_most_once) ? 0U : 2U;
    const size_t rem_len = 2U + pkt.topic.size() + pkt_id_len + pkt.payload.size();
    if (rem_len > k_max_remaining_length)
    {
        return core::error::invalid_argument;
    }

    uint8_t flags = static_cast<uint8_t>((static_cast<uint8_t>(pkt.level) & 0x03U) << 1U);
    if (pkt.dup)
    {
        flags = static_cast<uint8_t>(flags | 0x08U);
    }
    if (pkt.retain)
    {
        flags = static_cast<uint8_t>(flags | 0x01U);
    }

    const core::result<size_t> hdr_len =
        write_fixed_header(packet_type::publish, flags, static_cast<uint32_t>(rem_len), out);
    if (!hdr_len.has_value())
    {
        return hdr_len.err();
    }
    const size_t total_len = hdr_len.value() + rem_len;
    if (out.size() < total_len)
    {
        return core::error::invalid_length;
    }

    size_t pos = hdr_len.value();
    const core::result<size_t> tw = write_utf8_string(pkt.topic, out.subspan(pos));
    if (!tw.has_value())
    {
        return tw.err();
    }
    pos += tw.value();

    if (pkt.level != qos::at_most_once)
    {
        core::store_be16(out.subspan(pos).subspan<0U, 2U>(), pkt.packet_id);
        pos += 2U;
    }

    std::copy(pkt.payload.begin(), pkt.payload.end(),
              out.begin() + static_cast<std::ptrdiff_t>(pos));
    pos += pkt.payload.size();

    return pos;
}

core::result<publish_packet> parse_publish(const uint8_t fixed_flags,
                                           const std::span<const uint8_t> body) noexcept
{
    const uint8_t qos_raw = static_cast<uint8_t>((fixed_flags >> 1U) & 0x03U);
    if (qos_raw == 3U)
    {
        return core::error::malformed_packet;
    }
    const qos level = static_cast<qos>(qos_raw);
    const bool dup = (fixed_flags & 0x08U) != 0U;
    const bool retain = (fixed_flags & 0x01U) != 0U;
    if (level == qos::at_most_once && dup)
    {
        return core::error::malformed_packet;
    }

    if (body.size() < 2U)
    {
        return core::error::malformed_packet;
    }
    const uint16_t topic_len = core::load_be16(body.subspan<0U, 2U>());
    if (topic_len == 0U || body.size() < 2U + static_cast<size_t>(topic_len))
    {
        return core::error::malformed_packet;
    }

    const std::string_view topic(reinterpret_cast<const char*>(body.data() + 2U), topic_len);
    if (!is_valid_mqtt_utf8(topic) || has_topic_wildcard(topic))
    {
        return core::error::malformed_packet;
    }

    size_t pos = 2U + static_cast<size_t>(topic_len);
    uint16_t packet_id = 0U;
    if (level != qos::at_most_once)
    {
        if (body.size() < pos + 2U)
        {
            return core::error::malformed_packet;
        }
        packet_id = core::load_be16(body.subspan(pos).subspan<0U, 2U>());
        if (packet_id == 0U)
        {
            return core::error::malformed_packet;
        }
        pos += 2U;
    }

    return publish_packet{topic, body.subspan(pos), packet_id, level, dup, retain};
}

core::result<size_t> write_puback(const uint16_t packet_id, const std::span<uint8_t> out) noexcept
{
    if (packet_id == 0U)
    {
        return core::error::invalid_argument;
    }
    if (out.size() < 4U)
    {
        return core::error::invalid_length;
    }
    out[0] = static_cast<uint8_t>(static_cast<uint8_t>(packet_type::puback) << 4U);
    out[1] = 2U;
    core::store_be16(out.subspan<2U, 2U>(), packet_id);
    return 4U;
}

core::result<uint16_t> parse_puback(const std::span<const uint8_t> body) noexcept
{
    if (body.size() != 2U)
    {
        return core::error::malformed_packet;
    }
    const uint16_t packet_id = core::load_be16(body.subspan<0U, 2U>());
    if (packet_id == 0U)
    {
        return core::error::malformed_packet;
    }
    return packet_id;
}

// ── subscribe / unsubscribe ──────────────────────────────────

core::result<size_t> write_subscribe(const uint16_t packet_id, const std::string_view topic_filter,
                                     const qos max_qos, const std::span<uint8_t> out) noexcept
{
    if (packet_id == 0U || !is_valid_topic_filter(topic_filter) || !is_valid_qos(max_qos))
    {
        return core::error::invalid_argument;
    }

    const size_t rem_len = 2U + 2U + topic_filter.size() + 1U;
    if (rem_len > k_max_remaining_length)
    {
        return core::error::invalid_argument;
    }

    // MQTT 3.1.1 Section 3.8.1: SUBSCRIBE fixed header flags MUST be 0b0010 (0x02).
    const core::result<size_t> hdr_len =
        write_fixed_header(packet_type::subscribe, 0x02U, static_cast<uint32_t>(rem_len), out);
    if (!hdr_len.has_value())
    {
        return hdr_len.err();
    }
    const size_t total_len = hdr_len.value() + rem_len;
    if (out.size() < total_len)
    {
        return core::error::invalid_length;
    }

    size_t pos = hdr_len.value();
    core::store_be16(out.subspan(pos).subspan<0U, 2U>(), packet_id);
    pos += 2U;

    const core::result<size_t> tw = write_utf8_string(topic_filter, out.subspan(pos));
    if (!tw.has_value())
    {
        return tw.err();
    }
    pos += tw.value();

    out[pos++] = static_cast<uint8_t>(max_qos);
    return pos;
}

core::error parse_suback(const std::span<const uint8_t> body, uint16_t& out_packet_id,
                         uint8_t& out_return_code) noexcept
{
    if (body.size() < 3U)
    {
        return core::error::malformed_packet;
    }
    const uint16_t packet_id = core::load_be16(body.subspan<0U, 2U>());
    if (packet_id == 0U)
    {
        return core::error::malformed_packet;
    }
    // Validate every return code byte in the SUBACK payload (MQTT 3.1.1 Section 3.9.3).
    for (size_t i = 2U; i < body.size(); ++i)
    {
        const uint8_t rc = body[i];
        if (rc != 0x00U && rc != 0x01U && rc != 0x02U && rc != k_suback_failure)
        {
            return core::error::malformed_packet;
        }
    }
    out_packet_id = packet_id;
    out_return_code = body[2];
    return core::error::ok;
}

core::result<size_t> write_unsubscribe(const uint16_t packet_id,
                                       const std::string_view topic_filter,
                                       const std::span<uint8_t> out) noexcept
{
    if (packet_id == 0U || !is_valid_topic_filter(topic_filter))
    {
        return core::error::invalid_argument;
    }

    const size_t rem_len = 2U + 2U + topic_filter.size();
    if (rem_len > k_max_remaining_length)
    {
        return core::error::invalid_argument;
    }

    // MQTT 3.1.1 Section 3.10.1: UNSUBSCRIBE fixed header flags MUST be 0b0010 (0x02).
    const core::result<size_t> hdr_len =
        write_fixed_header(packet_type::unsubscribe, 0x02U, static_cast<uint32_t>(rem_len), out);
    if (!hdr_len.has_value())
    {
        return hdr_len.err();
    }
    const size_t total_len = hdr_len.value() + rem_len;
    if (out.size() < total_len)
    {
        return core::error::invalid_length;
    }

    size_t pos = hdr_len.value();
    core::store_be16(out.subspan(pos).subspan<0U, 2U>(), packet_id);
    pos += 2U;

    const core::result<size_t> tw = write_utf8_string(topic_filter, out.subspan(pos));
    if (!tw.has_value())
    {
        return tw.err();
    }
    pos += tw.value();
    return pos;
}

core::result<uint16_t> parse_unsuback(const std::span<const uint8_t> body) noexcept
{
    if (body.size() != 2U)
    {
        return core::error::malformed_packet;
    }
    const uint16_t packet_id = core::load_be16(body.subspan<0U, 2U>());
    if (packet_id == 0U)
    {
        return core::error::malformed_packet;
    }
    return packet_id;
}

// ── ping / disconnect ────────────────────────────────────────

core::result<size_t> write_pingreq(const std::span<uint8_t> out) noexcept
{
    if (out.size() < 2U)
    {
        return core::error::invalid_length;
    }
    out[0] = static_cast<uint8_t>(static_cast<uint8_t>(packet_type::pingreq) << 4U);
    out[1] = 0U;
    return 2U;
}

core::result<size_t> write_disconnect(const std::span<uint8_t> out) noexcept
{
    if (out.size() < 2U)
    {
        return core::error::invalid_length;
    }
    out[0] = static_cast<uint8_t>(static_cast<uint8_t>(packet_type::disconnect) << 4U);
    out[1] = 0U;
    return 2U;
}

} // namespace charon::mqtt
