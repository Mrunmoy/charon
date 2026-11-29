// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/mdns/packet.hpp"

#include "charon/core/byte_order.hpp"
#include "charon/dns/packet.hpp"

#include <algorithm>
#include <array>

namespace charon::mdns
{

namespace
{

constexpr uint16_t k_flag_qr = 0x8000U;
constexpr uint16_t k_flag_opcode_mask = 0x7800U;
constexpr uint16_t k_flag_aa = 0x0400U;
constexpr uint16_t k_flag_rcode_mask = 0x000FU;

// Decode an RFC 1035 wire name directly into dst; if it exceeds dst.size(), mark truncated and
// still advance offset cleanly past the wire name so subsequent records remain parseable.
[[nodiscard]] core::error decode_name_bounded(const std::span<const uint8_t> packet, size_t& offset,
                                              const std::span<char> dst, size_t& out_len,
                                              bool& truncated) noexcept
{
    size_t pos = offset;
    size_t jumped_next = 0U;
    bool jumped = false;
    size_t jumps = 0U;
    size_t write_pos = 0U;

    while (true)
    {
        if (pos >= packet.size())
        {
            return core::error::malformed_packet;
        }
        const uint8_t len = packet[pos];
        if (len == 0U)
        {
            if (!jumped)
            {
                offset = pos + 1U;
            }
            else
            {
                offset = jumped_next;
            }
            out_len = write_pos;
            return core::error::ok;
        }
        if ((len & 0xC0U) == 0xC0U)
        {
            if (pos + 1U >= packet.size())
            {
                return core::error::malformed_packet;
            }
            if (++jumps > dns::k_max_compression_jumps)
            {
                return core::error::malformed_packet;
            }
            const uint16_t ptr = static_cast<uint16_t>((static_cast<uint16_t>(len & 0x3FU) << 8U) |
                                                       packet[pos + 1U]);
            if (ptr >= packet.size())
            {
                return core::error::malformed_packet;
            }
            if (!jumped)
            {
                jumped_next = pos + 2U;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if ((len & 0xC0U) != 0U || len > dns::k_max_label_len)
        {
            return core::error::malformed_packet;
        }
        if (pos + 1U + static_cast<size_t>(len) > packet.size())
        {
            return core::error::malformed_packet;
        }
        if (write_pos > 0U)
        {
            if (write_pos < dst.size())
            {
                dst[write_pos++] = '.';
            }
            else
            {
                truncated = true;
            }
        }
        for (size_t i = 0U; i < static_cast<size_t>(len); ++i)
        {
            const char ch = static_cast<char>(packet[pos + 1U + i]);
            if (write_pos < dst.size())
            {
                dst[write_pos++] = ch;
            }
            else
            {
                truncated = true;
            }
        }
        pos += 1U + static_cast<size_t>(len);
    }
}

[[nodiscard]] core::error append_rr_prefix(const rr_common& common, const rr_type type,
                                           const uint16_t rdlength, rr_writer& writer) noexcept
{
    if (writer.offset > writer.buf.size())
    {
        return core::error::invalid_length;
    }
    const core::result<size_t> name_len =
        dns::encode_name(common.owner, writer.buf.subspan(writer.offset));
    if (!name_len.has_value())
    {
        return name_len.err();
    }
    const size_t fixed_off = writer.offset + name_len.value();
    if (writer.buf.size() < fixed_off + 10U + static_cast<size_t>(rdlength))
    {
        return core::error::invalid_length;
    }

    const uint16_t cls =
        common.cache_flush ? static_cast<uint16_t>(k_class_in | k_cache_flush_bit) : k_class_in;
    core::store_be16(writer.buf.subspan(fixed_off).subspan<0U, 2U>(), static_cast<uint16_t>(type));
    core::store_be16(writer.buf.subspan(fixed_off + 2U).subspan<0U, 2U>(), cls);
    core::store_be32(writer.buf.subspan(fixed_off + 4U).subspan<0U, 4U>(), common.ttl_s);
    core::store_be16(writer.buf.subspan(fixed_off + 8U).subspan<0U, 2U>(), rdlength);

    writer.offset = fixed_off + 10U;
    return core::error::ok;
}

} // namespace

// ── message header & query codec ─────────────────────────────

core::error write_header(const message_header& hdr, const std::span<uint8_t> out) noexcept
{
    if (out.size() < dns::k_header_size)
    {
        return core::error::invalid_length;
    }

    uint16_t flags = 0U;
    if (hdr.is_response)
    {
        flags = static_cast<uint16_t>(flags | k_flag_qr);
    }
    if (hdr.authoritative)
    {
        flags = static_cast<uint16_t>(flags | k_flag_aa);
    }

    core::store_be16(out.subspan<0U, 2U>(), hdr.id);
    core::store_be16(out.subspan<2U, 2U>(), flags);
    core::store_be16(out.subspan<4U, 2U>(), hdr.qdcount);
    core::store_be16(out.subspan<6U, 2U>(), hdr.ancount);
    core::store_be16(out.subspan<8U, 2U>(), hdr.nscount);
    core::store_be16(out.subspan<10U, 2U>(), hdr.arcount);
    return core::error::ok;
}

core::result<message_header> parse_header(const std::span<const uint8_t> packet) noexcept
{
    if (packet.size() < dns::k_header_size)
    {
        return core::error::invalid_length;
    }

    const uint16_t id = core::load_be16(packet.subspan<0U, 2U>());
    const uint16_t flags = core::load_be16(packet.subspan<2U, 2U>());

    // RFC 6762 Section 18.3: mDNS packets with non-zero OPCODE or non-zero RCODE MUST be ignored.
    if ((flags & k_flag_opcode_mask) != 0U || (flags & k_flag_rcode_mask) != 0U)
    {
        return core::error::malformed_packet;
    }

    message_header hdr{};
    hdr.id = id;
    hdr.is_response = (flags & k_flag_qr) != 0U;
    hdr.authoritative = (flags & k_flag_aa) != 0U;
    hdr.qdcount = core::load_be16(packet.subspan<4U, 2U>());
    hdr.ancount = core::load_be16(packet.subspan<6U, 2U>());
    hdr.nscount = core::load_be16(packet.subspan<8U, 2U>());
    hdr.arcount = core::load_be16(packet.subspan<10U, 2U>());
    return hdr;
}

core::error append_question(const std::string_view qname, const uint16_t qtype,
                            const uint16_t qclass, rr_writer& writer) noexcept
{
    if (qname.empty())
    {
        return core::error::invalid_argument;
    }
    if (writer.offset > writer.buf.size())
    {
        return core::error::invalid_length;
    }
    const core::result<size_t> name_len =
        dns::encode_name(qname, writer.buf.subspan(writer.offset));
    if (!name_len.has_value())
    {
        return name_len.err();
    }
    const size_t tail_off = writer.offset + name_len.value();
    if (writer.buf.size() < tail_off + 4U)
    {
        return core::error::invalid_length;
    }
    core::store_be16(writer.buf.subspan(tail_off).subspan<0U, 2U>(), qtype);
    core::store_be16(writer.buf.subspan(tail_off + 2U).subspan<0U, 2U>(), qclass);
    writer.offset = tail_off + 4U;
    return core::error::ok;
}

core::result<size_t> write_query(const std::string_view qname, const rr_type type,
                                 const bool unicast_response, const std::span<uint8_t> out) noexcept
{
    if (qname.empty())
    {
        return core::error::invalid_argument;
    }
    if (out.size() < dns::k_header_size)
    {
        return core::error::invalid_length;
    }

    const message_header hdr{0U, false, false, 1U, 0U, 0U, 0U};
    const core::error hdr_err = write_header(hdr, out);
    if (hdr_err != core::error::ok)
    {
        return hdr_err;
    }

    const uint16_t qclass =
        unicast_response ? static_cast<uint16_t>(k_class_in | k_unicast_response_bit) : k_class_in;
    rr_writer writer{out, dns::k_header_size};
    const core::error q_err = append_question(qname, static_cast<uint16_t>(type), qclass, writer);
    if (q_err != core::error::ok)
    {
        return q_err;
    }
    return writer.offset;
}

core::error parse_question(const std::span<const uint8_t> packet, size_t& offset,
                           question& out) noexcept
{
    out = {};
    const core::error name_err =
        decode_name_bounded(packet, offset, out.name, out.name_len, out.truncated);
    if (name_err != core::error::ok)
    {
        return name_err;
    }
    if (packet.size() < offset + 4U)
    {
        return core::error::malformed_packet;
    }

    out.qtype = core::load_be16(packet.subspan(offset).subspan<0U, 2U>());
    const uint16_t raw_qclass = core::load_be16(packet.subspan(offset + 2U).subspan<0U, 2U>());
    out.unicast_response = (raw_qclass & k_unicast_response_bit) != 0U;
    out.qclass = static_cast<uint16_t>(raw_qclass & ~k_unicast_response_bit);
    offset += 4U;
    return core::error::ok;
}

// ── resource record codec ────────────────────────────────────

core::error append_a_record(const rr_common& common, const netif::ipv4_address addr,
                            rr_writer& writer) noexcept
{
    rr_writer cur = writer;
    const core::error err = append_rr_prefix(common, rr_type::a, 4U, cur);
    if (err != core::error::ok)
    {
        return err;
    }
    core::store_be32(cur.buf.subspan(cur.offset).subspan<0U, 4U>(), addr.value);
    writer.offset = cur.offset + 4U;
    return core::error::ok;
}

core::error append_ptr_record(const rr_common& common, const std::string_view instance_fqdn,
                              rr_writer& writer) noexcept
{
    std::array<uint8_t, k_max_name_len + 2U> rdata{};
    const core::result<size_t> rdlen = dns::encode_name(instance_fqdn, rdata);
    if (!rdlen.has_value())
    {
        return rdlen.err();
    }

    rr_writer cur = writer;
    const core::error err =
        append_rr_prefix(common, rr_type::ptr, static_cast<uint16_t>(rdlen.value()), cur);
    if (err != core::error::ok)
    {
        return err;
    }
    std::copy(rdata.begin(), rdata.begin() + static_cast<std::ptrdiff_t>(rdlen.value()),
              cur.buf.begin() + static_cast<std::ptrdiff_t>(cur.offset));
    writer.offset = cur.offset + rdlen.value();
    return core::error::ok;
}

core::error append_srv_record(const rr_common& common, const srv_fields& srv,
                              rr_writer& writer) noexcept
{
    std::array<uint8_t, k_max_name_len + 2U> target_wire{};
    const core::result<size_t> tlen = dns::encode_name(srv.target, target_wire);
    if (!tlen.has_value())
    {
        return tlen.err();
    }

    const uint16_t rdlen = static_cast<uint16_t>(6U + tlen.value());
    rr_writer cur = writer;
    const core::error err = append_rr_prefix(common, rr_type::srv, rdlen, cur);
    if (err != core::error::ok)
    {
        return err;
    }

    core::store_be16(cur.buf.subspan(cur.offset).subspan<0U, 2U>(), srv.priority);
    core::store_be16(cur.buf.subspan(cur.offset + 2U).subspan<0U, 2U>(), srv.weight);
    core::store_be16(cur.buf.subspan(cur.offset + 4U).subspan<0U, 2U>(), srv.port);
    std::copy(target_wire.begin(), target_wire.begin() + static_cast<std::ptrdiff_t>(tlen.value()),
              cur.buf.begin() + static_cast<std::ptrdiff_t>(cur.offset + 6U));
    writer.offset = cur.offset + rdlen;
    return core::error::ok;
}

core::error append_txt_record(const rr_common& common, const std::span<const uint8_t> txt_bytes,
                              rr_writer& writer) noexcept
{
    if (txt_bytes.size() > k_max_txt_len)
    {
        return core::error::invalid_argument;
    }

    // RFC 6763 Section 6.1: Empty TXT record MUST contain a single zero-length byte (0x00).
    const uint16_t rdlen =
        txt_bytes.empty() ? static_cast<uint16_t>(1U) : static_cast<uint16_t>(txt_bytes.size());
    rr_writer cur = writer;
    const core::error err = append_rr_prefix(common, rr_type::txt, rdlen, cur);
    if (err != core::error::ok)
    {
        return err;
    }

    if (txt_bytes.empty())
    {
        cur.buf[cur.offset] = 0x00U;
    }
    else
    {
        std::copy(txt_bytes.begin(), txt_bytes.end(),
                  cur.buf.begin() + static_cast<std::ptrdiff_t>(cur.offset));
    }
    writer.offset = cur.offset + rdlen;
    return core::error::ok;
}

core::error parse_record(const std::span<const uint8_t> packet, size_t& offset,
                         resource_record& out) noexcept
{
    out = {};
    const core::error name_err =
        decode_name_bounded(packet, offset, out.name, out.name_len, out.truncated);
    if (name_err != core::error::ok)
    {
        return name_err;
    }
    if (packet.size() < offset + 10U)
    {
        return core::error::malformed_packet;
    }

    out.type = core::load_be16(packet.subspan(offset).subspan<0U, 2U>());
    const uint16_t raw_class = core::load_be16(packet.subspan(offset + 2U).subspan<0U, 2U>());
    out.cache_flush = (raw_class & k_cache_flush_bit) != 0U;
    out.rr_class = static_cast<uint16_t>(raw_class & ~k_cache_flush_bit);
    out.ttl_s = core::load_be32(packet.subspan(offset + 4U).subspan<0U, 4U>());
    const uint16_t rdlength = core::load_be16(packet.subspan(offset + 8U).subspan<0U, 2U>());
    offset += 10U;

    if (packet.size() < offset + static_cast<size_t>(rdlength))
    {
        return core::error::malformed_packet;
    }

    const size_t rdata_end = offset + static_cast<size_t>(rdlength);

    if (out.type == static_cast<uint16_t>(rr_type::a))
    {
        if (rdlength != 4U)
        {
            return core::error::malformed_packet;
        }
        out.a_addr = netif::ipv4_address{core::load_be32(packet.subspan(offset).subspan<0U, 4U>())};
    }
    else if (out.type == static_cast<uint16_t>(rr_type::ptr))
    {
        size_t ptr_off = offset;
        const core::error ptr_err =
            decode_name_bounded(packet, ptr_off, out.ptr_name, out.ptr_name_len, out.truncated);
        if (ptr_err != core::error::ok || ptr_off != rdata_end)
        {
            return core::error::malformed_packet;
        }
    }
    else if (out.type == static_cast<uint16_t>(rr_type::srv))
    {
        if (rdlength < 7U)
        {
            return core::error::malformed_packet;
        }
        out.srv.priority = core::load_be16(packet.subspan(offset).subspan<0U, 2U>());
        out.srv.weight = core::load_be16(packet.subspan(offset + 2U).subspan<0U, 2U>());
        out.srv.port = core::load_be16(packet.subspan(offset + 4U).subspan<0U, 2U>());
        size_t target_off = offset + 6U;
        const core::error t_err = decode_name_bounded(packet, target_off, out.srv.target,
                                                      out.srv.target_len, out.truncated);
        if (t_err != core::error::ok || target_off != rdata_end)
        {
            return core::error::malformed_packet;
        }
    }
    else if (out.type == static_cast<uint16_t>(rr_type::txt))
    {
        if (rdlength > k_max_txt_len)
        {
            out.truncated = true;
            std::copy(packet.begin() + static_cast<std::ptrdiff_t>(offset),
                      packet.begin() + static_cast<std::ptrdiff_t>(offset + k_max_txt_len),
                      out.txt.begin());
            out.txt_len = k_max_txt_len;
        }
        else
        {
            std::copy(packet.begin() + static_cast<std::ptrdiff_t>(offset),
                      packet.begin() + static_cast<std::ptrdiff_t>(rdata_end), out.txt.begin());
            out.txt_len = rdlength;
        }
    }

    offset = rdata_end;
    return core::error::ok;
}

} // namespace charon::mdns
