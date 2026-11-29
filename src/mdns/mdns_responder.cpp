// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/mdns/mdns_responder.hpp"

#include "charon/dns/packet.hpp"

#include <algorithm>
#include <array>

namespace charon::mdns
{

namespace
{

[[nodiscard]] char ascii_lower(const char ch) noexcept
{
    return (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + ('a' - 'A')) : ch;
}

[[nodiscard]] bool ends_with_local(std::string_view name) noexcept
{
    if (!name.empty() && name.back() == '.')
    {
        name.remove_suffix(1U);
    }
    constexpr std::string_view k_suffix = ".local";
    if (name.size() <= k_suffix.size())
    {
        return false;
    }
    const std::string_view tail = name.substr(name.size() - k_suffix.size());
    for (size_t i = 0U; i < k_suffix.size(); ++i)
    {
        if (ascii_lower(tail[i]) != k_suffix[i])
        {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool is_on_link(const netif::ipv4_address src, const netif::ipv4_config& cfg) noexcept
{
    if (cfg.netmask.value == 0U)
    {
        return true;
    }
    return (src.value & cfg.netmask.value) == (cfg.address.value & cfg.netmask.value);
}

} // namespace

// ── construction ─────────────────────────────────────────────

mdns_responder::mdns_responder(const mdns_deps deps) noexcept
    : m_deps(deps)
{
}

// ── observers ────────────────────────────────────────────────

bool mdns_responder::active() const noexcept
{
    return m_active;
}

std::string_view mdns_responder::hostname() const noexcept
{
    return m_active ? std::string_view(m_hostname.data(), m_hostname_len) : std::string_view{};
}

size_t mdns_responder::service_count() const noexcept
{
    return m_service_count;
}

const mdns_stats& mdns_responder::stats() const noexcept
{
    return m_stats;
}

// ── lifecycle & service API ──────────────────────────────────

core::error mdns_responder::start(netif::network_interface& nif,
                                  const std::string_view hostname_local) noexcept
{
    if (m_active)
    {
        return core::error::invalid_state;
    }
    if (hostname_local.empty() || hostname_local.size() > k_max_name_len ||
        !ends_with_local(hostname_local))
    {
        return core::error::invalid_argument;
    }
    if (nif.ipv4().address.value == 0U)
    {
        return core::error::invalid_state;
    }

    // Validate DNS label syntax up front.
    const core::result<size_t> probe = dns::encode_name(hostname_local, m_tx_buf);
    if (!probe.has_value())
    {
        return probe.err();
    }

    bool joined_here = false;
    if (m_deps.igmp != nullptr)
    {
        const core::error join_err = m_deps.igmp->join_group(nif, k_mdns_group);
        if (join_err == core::error::ok)
        {
            joined_here = true;
        }
        else if (join_err != core::error::already_exists)
        {
            return join_err;
        }
    }

    const core::result<uint16_t> bound =
        m_deps.udp.bind({k_mdns_port, netif::ipv4_address::any(), *this});
    if (!bound.has_value())
    {
        if (joined_here && m_deps.igmp != nullptr)
        {
            const core::error leave_err = m_deps.igmp->leave_group(nif, k_mdns_group);
            if (leave_err != core::error::ok)
            {
                ++m_stats.tx_errors;
            }
        }
        return bound.err();
    }

    std::copy(hostname_local.begin(), hostname_local.end(), m_hostname.begin());
    m_hostname_len = hostname_local.size();
    m_nif = &nif;
    m_igmp_joined = joined_here;
    m_active = true;
    return core::error::ok;
}

core::error mdns_responder::stop() noexcept
{
    if (!m_active || m_nif == nullptr)
    {
        return core::error::invalid_state;
    }

    // RFC 6762 Section 10.1: Broadcast goodbye records with TTL = 0 before shutting down.
    core::error first_err = send_records(0U, 0U);

    const core::error unbind_err = m_deps.udp.unbind(k_mdns_port);
    if (first_err == core::error::ok && unbind_err != core::error::ok)
    {
        first_err = unbind_err;
    }

    if (m_igmp_joined && m_deps.igmp != nullptr)
    {
        const core::error leave_err = m_deps.igmp->leave_group(*m_nif, k_mdns_group);
        if (first_err == core::error::ok && leave_err != core::error::ok &&
            leave_err != core::error::not_found)
        {
            first_err = leave_err;
        }
    }

    m_active = false;
    m_igmp_joined = false;
    m_nif = nullptr;
    m_hostname.fill('\0');
    m_hostname_len = 0U;
    return first_err;
}

core::error mdns_responder::register_service(const service_entry& svc) noexcept
{
    if (svc.instance_name.empty() || svc.service_type.empty() || svc.port == 0U ||
        svc.txt_data.size() > k_max_txt_len || !ends_with_local(svc.service_type))
    {
        return core::error::invalid_argument;
    }
    if (svc.instance_name.find('.') != std::string_view::npos)
    {
        return core::error::invalid_argument;
    }
    const size_t fqdn_len = svc.instance_name.size() + 1U + svc.service_type.size();
    if (fqdn_len > k_max_name_len || svc.service_type.size() > k_max_name_len)
    {
        return core::error::invalid_argument;
    }

    for (stored_service& slot : m_services)
    {
        if (!slot.used)
        {
            std::copy(svc.instance_name.begin(), svc.instance_name.end(), slot.fqdn.begin());
            slot.fqdn[svc.instance_name.size()] = '.';
            std::copy(svc.service_type.begin(), svc.service_type.end(),
                      slot.fqdn.begin() +
                          static_cast<std::ptrdiff_t>(svc.instance_name.size() + 1U));
            slot.fqdn_len = fqdn_len;

            // Verify combined FQDN encodes cleanly as a DNS name.
            if (!dns::encode_name(slot.fqdn_view(), m_tx_buf).has_value())
            {
                slot = {};
                return core::error::invalid_argument;
            }

            std::copy(svc.service_type.begin(), svc.service_type.end(), slot.service_type.begin());
            slot.service_type_len = svc.service_type.size();
            slot.port = svc.port;
            std::copy(svc.txt_data.begin(), svc.txt_data.end(), slot.txt.begin());
            slot.txt_len = svc.txt_data.size();
            slot.used = true;
            ++m_service_count;
            return core::error::ok;
        }
    }

    return core::error::table_full;
}

core::error mdns_responder::announce() noexcept
{
    if (!m_active || m_nif == nullptr)
    {
        return core::error::invalid_state;
    }
    return send_records(k_default_host_ttl_s, k_default_service_ttl_s);
}

core::error mdns_responder::query(const std::string_view name, const rr_type type,
                                  const bool unicast_response) noexcept
{
    if (!m_active || m_nif == nullptr)
    {
        return core::error::invalid_state;
    }
    const core::result<size_t> len = write_query(name, type, unicast_response, m_tx_buf);
    if (!len.has_value())
    {
        return len.err();
    }
    const core::error err = send_udp_packet(k_mdns_group, k_mdns_port,
                                            std::span<const uint8_t>(m_tx_buf.data(), len.value()));
    if (err == core::error::ok)
    {
        ++m_stats.tx_queries;
    }
    return err;
}

// ── udp::datagram_observer interface ─────────────────────────

void mdns_responder::on_udp_datagram(const udp::datagram_info& info,
                                     const std::span<const uint8_t> payload) noexcept
{
    if (!m_active || m_nif == nullptr)
    {
        return;
    }

    const core::result<message_header> hdr = parse_header(payload);
    if (!hdr.has_value())
    {
        ++m_stats.rx_malformed;
        return;
    }

    if (hdr.value().is_response)
    {
        // RFC 6762 Section 6 & 11: Silently ignore responses not from UDP port 5353 or off-link.
        if (info.src_port != k_mdns_port || !is_on_link(info.src_ip, m_nif->ipv4()))
        {
            return;
        }
        handle_response(hdr.value(), payload);
    }
    else
    {
        handle_query(info, hdr.value(), payload);
    }
}

// ── internal helpers ─────────────────────────────────────────

core::error mdns_responder::send_records(const uint32_t host_ttl_s,
                                         const uint32_t service_ttl_s) noexcept
{
    const netif::ipv4_address local_ip = m_nif->ipv4().address;
    rr_writer writer{m_tx_buf, dns::k_header_size};
    uint16_t ancount = 0U;

    const core::error a_err = append_a_record({hostname(), host_ttl_s, true}, local_ip, writer);
    if (a_err != core::error::ok)
    {
        return a_err;
    }
    ++ancount;

    for (const stored_service& svc : m_services)
    {
        if (!svc.used)
        {
            continue;
        }
        const core::error ptr_err =
            append_ptr_record({svc.type_view(), service_ttl_s, false}, svc.fqdn_view(), writer);
        if (ptr_err != core::error::ok)
        {
            return ptr_err;
        }
        ++ancount;

        const core::error srv_err = append_srv_record({svc.fqdn_view(), host_ttl_s, true},
                                                      {0U, 0U, svc.port, hostname()}, writer);
        if (srv_err != core::error::ok)
        {
            return srv_err;
        }
        ++ancount;

        const core::error txt_err =
            append_txt_record({svc.fqdn_view(), service_ttl_s, true}, svc.txt_view(), writer);
        if (txt_err != core::error::ok)
        {
            return txt_err;
        }
        ++ancount;
    }

    const message_header hdr{0U, true, true, 0U, ancount, 0U, 0U};
    const core::error hdr_err = write_header(hdr, m_tx_buf);
    if (hdr_err != core::error::ok)
    {
        return hdr_err;
    }

    const core::error tx_err = send_udp_packet(
        k_mdns_group, k_mdns_port, std::span<const uint8_t>(m_tx_buf.data(), writer.offset));
    if (tx_err == core::error::ok)
    {
        ++m_stats.tx_responses;
    }
    return tx_err;
}

void mdns_responder::handle_query(const udp::datagram_info& info, const message_header& hdr,
                                  const std::span<const uint8_t> payload) noexcept
{
    ++m_stats.rx_queries;

    const netif::ipv4_address local_ip = m_nif->ipv4().address;
    const bool legacy_unicast = (info.src_port != k_mdns_port);
    const bool cache_flush = !legacy_unicast;
    const uint32_t host_ttl = legacy_unicast ? k_legacy_unicast_max_ttl_s : k_default_host_ttl_s;
    const uint32_t service_ttl =
        legacy_unicast ? k_legacy_unicast_max_ttl_s : k_default_service_ttl_s;

    bool want_unicast = legacy_unicast;
    bool answer_a = false;
    std::array<bool, k_max_services> answer_ptr{};
    std::array<bool, k_max_services> answer_srv{};
    std::array<bool, k_max_services> answer_txt{};
    std::array<bool, k_max_services> add_srv_txt{};
    bool add_a = false;

    rr_writer writer{m_tx_buf, dns::k_header_size};
    uint16_t qdcount = 0U;
    size_t rx_off = dns::k_header_size;
    bool truncated = false;

    for (uint16_t q_idx = 0U; q_idx < hdr.qdcount; ++q_idx)
    {
        const core::error q_err = parse_question(payload, rx_off, m_rx_question);
        if (q_err != core::error::ok)
        {
            ++m_stats.rx_malformed;
            return;
        }
        if (m_rx_question.truncated)
        {
            continue;
        }
        if (m_rx_question.qclass != k_class_in && m_rx_question.qclass != k_class_any)
        {
            continue;
        }
        if (m_rx_question.unicast_response)
        {
            want_unicast = true;
        }

        // RFC 6762 Section 6.7: Legacy unicast replies MUST repeat the Question section.
        if (legacy_unicast && !truncated)
        {
            if (append_question(m_rx_question.qname(), m_rx_question.qtype, m_rx_question.qclass,
                                writer) == core::error::ok)
            {
                ++qdcount;
            }
            else
            {
                truncated = true;
            }
        }

        const bool want_a = (m_rx_question.qtype == static_cast<uint16_t>(rr_type::a) ||
                             m_rx_question.qtype == static_cast<uint16_t>(rr_type::any));
        const bool want_ptr = (m_rx_question.qtype == static_cast<uint16_t>(rr_type::ptr) ||
                               m_rx_question.qtype == static_cast<uint16_t>(rr_type::any));
        const bool want_srv = (m_rx_question.qtype == static_cast<uint16_t>(rr_type::srv) ||
                               m_rx_question.qtype == static_cast<uint16_t>(rr_type::any));
        const bool want_txt = (m_rx_question.qtype == static_cast<uint16_t>(rr_type::txt) ||
                               m_rx_question.qtype == static_cast<uint16_t>(rr_type::any));

        if (want_a && dns::names_equal_ci(m_rx_question.qname(), hostname()))
        {
            answer_a = true;
        }

        for (size_t i = 0U; i < k_max_services; ++i)
        {
            const stored_service& svc = m_services[i];
            if (!svc.used)
            {
                continue;
            }
            if (want_ptr && dns::names_equal_ci(m_rx_question.qname(), svc.type_view()))
            {
                answer_ptr[i] = true;
                add_srv_txt[i] = true;
                add_a = true;
            }
            else if (dns::names_equal_ci(m_rx_question.qname(), svc.fqdn_view()))
            {
                if (want_srv)
                {
                    answer_srv[i] = true;
                    add_a = true;
                }
                if (want_txt)
                {
                    answer_txt[i] = true;
                }
            }
        }
    }

    uint16_t ancount = 0U;
    uint16_t arcount = 0U;

    // 1. Answer section (de-duplicated).
    if (answer_a && !truncated)
    {
        if (append_a_record({hostname(), host_ttl, cache_flush}, local_ip, writer) ==
            core::error::ok)
        {
            ++ancount;
        }
        else
        {
            truncated = true;
        }
    }

    for (size_t i = 0U; i < k_max_services && !truncated; ++i)
    {
        const stored_service& svc = m_services[i];
        if (!svc.used)
        {
            continue;
        }
        if (answer_ptr[i])
        {
            if (append_ptr_record({svc.type_view(), service_ttl, false}, svc.fqdn_view(), writer) ==
                core::error::ok)
            {
                ++ancount;
            }
            else
            {
                truncated = true;
                break;
            }
        }
        if (answer_srv[i])
        {
            if (append_srv_record({svc.fqdn_view(), host_ttl, cache_flush},
                                  {0U, 0U, svc.port, hostname()}, writer) == core::error::ok)
            {
                ++ancount;
            }
            else
            {
                truncated = true;
                break;
            }
        }
        if (answer_txt[i])
        {
            if (append_txt_record({svc.fqdn_view(), service_ttl, cache_flush}, svc.txt_view(),
                                  writer) == core::error::ok)
            {
                ++ancount;
            }
            else
            {
                truncated = true;
                break;
            }
        }
    }

    // 2. Additional section (RFC 6763 Section 12): SRV, TXT, and de-duplicated A record.
    for (size_t i = 0U; i < k_max_services && !truncated; ++i)
    {
        const stored_service& svc = m_services[i];
        if (!svc.used || !add_srv_txt[i])
        {
            continue;
        }
        if (!answer_srv[i])
        {
            if (append_srv_record({svc.fqdn_view(), host_ttl, cache_flush},
                                  {0U, 0U, svc.port, hostname()}, writer) == core::error::ok)
            {
                ++arcount;
            }
            else
            {
                truncated = true;
                break;
            }
        }
        if (!answer_txt[i])
        {
            if (append_txt_record({svc.fqdn_view(), service_ttl, cache_flush}, svc.txt_view(),
                                  writer) == core::error::ok)
            {
                ++arcount;
            }
            else
            {
                truncated = true;
                break;
            }
        }
    }

    if (add_a && !answer_a && !truncated)
    {
        if (append_a_record({hostname(), host_ttl, cache_flush}, local_ip, writer) ==
            core::error::ok)
        {
            ++arcount;
        }
        else
        {
            truncated = true;
        }
    }

    if (truncated)
    {
        ++m_stats.tx_truncated;
    }

    if (ancount == 0U)
    {
        return;
    }

    const uint16_t resp_id = legacy_unicast ? hdr.id : 0U;
    const message_header resp_hdr{resp_id, true, true, qdcount, ancount, 0U, arcount};
    if (write_header(resp_hdr, m_tx_buf) != core::error::ok)
    {
        ++m_stats.tx_errors;
        return;
    }

    const netif::ipv4_address dst_ip = want_unicast ? info.src_ip : k_mdns_group;
    const uint16_t dst_port = want_unicast ? info.src_port : k_mdns_port;
    const core::error tx_err =
        send_udp_packet(dst_ip, dst_port, std::span<const uint8_t>(m_tx_buf.data(), writer.offset));
    if (tx_err == core::error::ok)
    {
        ++m_stats.tx_responses;
    }
}

void mdns_responder::handle_response(const message_header& hdr,
                                     const std::span<const uint8_t> payload) noexcept
{
    ++m_stats.rx_responses;
    if (m_deps.observer == nullptr)
    {
        return;
    }

    size_t offset = dns::k_header_size;
    for (uint16_t q_idx = 0U; q_idx < hdr.qdcount; ++q_idx)
    {
        if (parse_question(payload, offset, m_rx_question) != core::error::ok)
        {
            ++m_stats.rx_malformed;
            return;
        }
    }

    const uint32_t total_rrs = static_cast<uint32_t>(hdr.ancount) +
                               static_cast<uint32_t>(hdr.nscount) +
                               static_cast<uint32_t>(hdr.arcount);
    for (uint32_t r_idx = 0U; r_idx < total_rrs; ++r_idx)
    {
        const core::error rr_err = parse_record(payload, offset, m_rx_record);
        if (rr_err != core::error::ok)
        {
            ++m_stats.rx_malformed;
            return;
        }
        m_deps.observer->on_mdns_record(m_rx_record);
    }
}

core::error mdns_responder::send_udp_packet(const netif::ipv4_address dst_ip,
                                            const uint16_t dst_port,
                                            const std::span<const uint8_t> bytes) noexcept
{
    const udp::send_params params{k_mdns_port, dst_ip, dst_port, k_mdns_ip_ttl, true};
    const core::error err = m_deps.udp.send(*m_nif, params, bytes);
    if (err != core::error::ok)
    {
        ++m_stats.tx_errors;
    }
    return err;
}

} // namespace charon::mdns
