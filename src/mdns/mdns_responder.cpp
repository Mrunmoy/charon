// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/mdns/mdns_responder.hpp"

#include "charon/dns/packet.hpp"

#include <algorithm>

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

    if (m_deps.igmp != nullptr)
    {
        const core::error join_err = m_deps.igmp->join_group(nif, k_mdns_group);
        if (join_err != core::error::ok && join_err != core::error::already_exists)
        {
            return join_err;
        }
    }

    const core::result<uint16_t> bound =
        m_deps.udp.bind({k_mdns_port, netif::ipv4_address::any(), *this});
    if (!bound.has_value())
    {
        if (m_deps.igmp != nullptr)
        {
            const core::error leave_err = m_deps.igmp->leave_group(nif, k_mdns_group);
            (void)leave_err;
        }
        return bound.err();
    }

    std::copy(hostname_local.begin(), hostname_local.end(), m_hostname.begin());
    m_hostname_len = hostname_local.size();
    m_nif = &nif;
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

    if (m_deps.igmp != nullptr)
    {
        const core::error leave_err = m_deps.igmp->leave_group(*m_nif, k_mdns_group);
        if (first_err == core::error::ok && leave_err != core::error::ok &&
            leave_err != core::error::not_found)
        {
            first_err = leave_err;
        }
    }

    m_active = false;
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
    size_t offset = dns::k_header_size;
    uint16_t ancount = 0U;

    const core::error a_err =
        append_a_record(hostname(), local_ip, host_ttl_s, true, m_tx_buf, offset);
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
            append_ptr_record(svc.type_view(), svc.fqdn_view(), service_ttl_s, m_tx_buf, offset);
        if (ptr_err != core::error::ok)
        {
            break;
        }
        ++ancount;

        const core::error srv_err = append_srv_record(svc.fqdn_view(), 0U, 0U, svc.port, hostname(),
                                                      host_ttl_s, true, m_tx_buf, offset);
        if (srv_err != core::error::ok)
        {
            break;
        }
        ++ancount;

        const core::error txt_err = append_txt_record(svc.fqdn_view(), svc.txt_view(),
                                                      service_ttl_s, true, m_tx_buf, offset);
        if (txt_err != core::error::ok)
        {
            break;
        }
        ++ancount;
    }

    const message_header hdr{0U, true, true, 0U, ancount, 0U, 0U};
    const core::error hdr_err = write_header(hdr, m_tx_buf);
    if (hdr_err != core::error::ok)
    {
        return hdr_err;
    }

    const core::error tx_err = send_udp_packet(k_mdns_group, k_mdns_port,
                                               std::span<const uint8_t>(m_tx_buf.data(), offset));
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
    size_t rx_off = dns::k_header_size;
    size_t tx_off = dns::k_header_size;
    uint16_t ancount = 0U;
    bool want_unicast = (info.src_port != k_mdns_port);

    for (uint16_t q_idx = 0U; q_idx < hdr.qdcount; ++q_idx)
    {
        question q{};
        const core::error q_err = parse_question(payload, rx_off, q);
        if (q_err != core::error::ok)
        {
            ++m_stats.rx_malformed;
            return;
        }
        if (q.qclass != k_class_in && q.qclass != static_cast<uint16_t>(rr_type::any))
        {
            continue;
        }
        if (q.unicast_response)
        {
            want_unicast = true;
        }

        const bool want_a = (q.qtype == static_cast<uint16_t>(rr_type::a) ||
                             q.qtype == static_cast<uint16_t>(rr_type::any));
        const bool want_ptr = (q.qtype == static_cast<uint16_t>(rr_type::ptr) ||
                               q.qtype == static_cast<uint16_t>(rr_type::any));
        const bool want_srv = (q.qtype == static_cast<uint16_t>(rr_type::srv) ||
                               q.qtype == static_cast<uint16_t>(rr_type::any));
        const bool want_txt = (q.qtype == static_cast<uint16_t>(rr_type::txt) ||
                               q.qtype == static_cast<uint16_t>(rr_type::any));

        if (want_a && dns::names_equal_ci(q.qname(), hostname()))
        {
            if (append_a_record(hostname(), local_ip, k_default_host_ttl_s, true, m_tx_buf,
                                tx_off) == core::error::ok)
            {
                ++ancount;
            }
        }

        for (const stored_service& svc : m_services)
        {
            if (!svc.used)
            {
                continue;
            }
            if (want_ptr && dns::names_equal_ci(q.qname(), svc.type_view()))
            {
                if (append_ptr_record(svc.type_view(), svc.fqdn_view(), k_default_service_ttl_s,
                                      m_tx_buf, tx_off) == core::error::ok)
                {
                    ++ancount;
                }
                if (append_srv_record(svc.fqdn_view(), 0U, 0U, svc.port, hostname(),
                                      k_default_host_ttl_s, true, m_tx_buf,
                                      tx_off) == core::error::ok)
                {
                    ++ancount;
                }
                if (append_txt_record(svc.fqdn_view(), svc.txt_view(), k_default_service_ttl_s,
                                      true, m_tx_buf, tx_off) == core::error::ok)
                {
                    ++ancount;
                }
                if (append_a_record(hostname(), local_ip, k_default_host_ttl_s, true, m_tx_buf,
                                    tx_off) == core::error::ok)
                {
                    ++ancount;
                }
            }
            else if (dns::names_equal_ci(q.qname(), svc.fqdn_view()))
            {
                if (want_srv && append_srv_record(svc.fqdn_view(), 0U, 0U, svc.port, hostname(),
                                                  k_default_host_ttl_s, true, m_tx_buf,
                                                  tx_off) == core::error::ok)
                {
                    ++ancount;
                }
                if (want_txt &&
                    append_txt_record(svc.fqdn_view(), svc.txt_view(), k_default_service_ttl_s,
                                      true, m_tx_buf, tx_off) == core::error::ok)
                {
                    ++ancount;
                }
            }
        }
    }

    if (ancount == 0U)
    {
        return;
    }

    const uint16_t resp_id = (info.src_port != k_mdns_port) ? hdr.id : 0U;
    const message_header resp_hdr{resp_id, true, true, 0U, ancount, 0U, 0U};
    if (write_header(resp_hdr, m_tx_buf) != core::error::ok)
    {
        return;
    }

    const netif::ipv4_address dst_ip = want_unicast ? info.src_ip : k_mdns_group;
    const uint16_t dst_port = want_unicast ? info.src_port : k_mdns_port;
    const core::error tx_err =
        send_udp_packet(dst_ip, dst_port, std::span<const uint8_t>(m_tx_buf.data(), tx_off));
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
        question q{};
        if (parse_question(payload, offset, q) != core::error::ok)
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
        resource_record rr{};
        const core::error rr_err = parse_record(payload, offset, rr);
        if (rr_err != core::error::ok)
        {
            ++m_stats.rx_malformed;
            return;
        }
        m_deps.observer->on_mdns_record(rr);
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
