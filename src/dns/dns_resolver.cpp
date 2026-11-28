// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/dns/dns_resolver.hpp"

#include <algorithm>

namespace charon::dns
{

// ── file-local ───────────────────────────────────────────────

namespace
{

[[nodiscard]] constexpr bool is_valid_config(const dns_config& cfg) noexcept
{
    return cfg.query_timeout_ms > 0U && cfg.max_retries > 0U && cfg.min_ttl_s <= cfg.max_ttl_s;
}

[[nodiscard]] constexpr uint32_t clamp_ttl(const uint32_t ttl_s, const uint32_t min_s,
                                           const uint32_t max_s) noexcept
{
    return std::clamp(ttl_s, min_s, max_s);
}

[[nodiscard]] constexpr std::string_view normalize_hostname(const std::string_view name) noexcept
{
    if (!name.empty() && name.back() == '.')
    {
        return name.substr(0U, name.size() - 1U);
    }
    return name;
}

} // namespace

// ── construction ─────────────────────────────────────────────

dns_resolver::dns_resolver(const dns_deps deps, const dns_config cfg) noexcept
    : m_udp(deps.udp)
    , m_clock(deps.clock)
    , m_entropy(deps.entropy)
    , m_config(cfg)
{
}

// ── observers ────────────────────────────────────────────────

const dns_stats& dns_resolver::stats() const noexcept
{
    return m_stats;
}

size_t dns_resolver::pending_count() const noexcept
{
    size_t count = 0U;
    for (const pending_query& q : m_pending)
    {
        if (q.active)
        {
            ++count;
        }
    }
    return count;
}

size_t dns_resolver::cache_count() const noexcept
{
    size_t count = 0U;
    for (const cache_entry& e : m_cache)
    {
        if (e.occupied)
        {
            ++count;
        }
    }
    return count;
}

// ── configuration ────────────────────────────────────────────

core::error dns_resolver::set_servers(const std::span<const netif::ipv4_address> servers) noexcept
{
    if (pending_count() > 0U)
    {
        return core::error::invalid_state;
    }
    if (servers.empty() || servers.size() > k_max_servers)
    {
        return core::error::invalid_argument;
    }
    for (const netif::ipv4_address addr : servers)
    {
        if (addr.is_unspecified() || addr.is_limited_broadcast() || addr.is_multicast())
        {
            return core::error::invalid_argument;
        }
    }
    m_server_count = servers.size();
    for (size_t i = 0U; i < k_max_servers; ++i)
    {
        m_servers[i] = (i < m_server_count) ? servers[i] : netif::ipv4_address::any();
    }
    return core::error::ok;
}

void dns_resolver::clear_cache() noexcept
{
    for (cache_entry& e : m_cache)
    {
        e.occupied = false;
    }
}

core::error dns_resolver::cancel_all() noexcept
{
    core::error first_err = core::error::ok;
    for (pending_query& q : m_pending)
    {
        if (q.active)
        {
            const core::error unbind_err = m_udp.unbind(q.local_port, netif::ipv4_address::any());
            if (unbind_err != core::error::ok)
            {
                ++m_stats.unbind_errors;
                if (first_err == core::error::ok)
                {
                    first_err = unbind_err;
                }
            }
            q.active = false;
            q.observer = nullptr;
        }
    }
    return first_err;
}

// ── resolution & servicing ───────────────────────────────────

core::error dns_resolver::resolve_a(netif::network_interface& nif, const std::string_view hostname,
                                    resolve_observer& observer) noexcept
{
    const std::string_view norm_host = normalize_hostname(hostname);
    if (!is_valid_config(m_config) || norm_host.empty() || norm_host.size() > k_max_name_len)
    {
        return core::error::invalid_argument;
    }
    if (m_server_count == 0U)
    {
        return core::error::unreachable;
    }

    const core::timestamp_ms now_ms = m_clock.now_ms();
    cache_entry* cached = find_cache(norm_host, now_ms);
    if (cached != nullptr)
    {
        cached->last_used_ms = now_ms;
        const uint32_t rem_s = (cached->expiry_ms > now_ms)
                                   ? static_cast<uint32_t>((cached->expiry_ms - now_ms) / 1000ULL)
                                   : 0U;

        resolve_result res{};
        res.from_cache = true;
        res.ttl_s = rem_s;
        if (cached->negative)
        {
            ++m_stats.negative_cache_hits;
            res.status = core::error::not_found;
            res.dns_rcode = rcode::name_error;
        }
        else
        {
            ++m_stats.cache_hits;
            res.status = core::error::ok;
            res.dns_rcode = rcode::no_error;
            res.addresses = cached->addresses;
            res.address_count = cached->address_count;
        }
        observer.on_dns_result(hostname, res);
        return core::error::ok;
    }

    // Validate hostname encoding before reserving a slot or binding a UDP port.
    std::array<uint8_t, k_max_name_len + 2U> scratch{};
    const core::result<size_t> enc_check = encode_name(norm_host, scratch);
    if (!enc_check)
    {
        return enc_check.err();
    }

    pending_query* slot = nullptr;
    for (pending_query& q : m_pending)
    {
        if (!q.active)
        {
            slot = &q;
            break;
        }
    }
    if (slot == nullptr)
    {
        return core::error::table_full;
    }

    const core::result<uint16_t> local_port = m_udp.bind({0U, netif::ipv4_address::any(), *this});
    if (!local_port)
    {
        return local_port.err();
    }

    slot->active = true;
    slot->use_edns0 = m_config.enable_edns0;
    slot->if_id = nif.id();
    slot->txid = next_txid();
    slot->local_port = local_port.value();
    slot->server_idx = 0U;
    slot->attempts_left = static_cast<uint8_t>(m_config.max_retries - 1U);
    slot->deadline_ms = now_ms + static_cast<core::timestamp_ms>(m_config.query_timeout_ms);
    slot->name_len = norm_host.size();
    std::copy_n(norm_host.begin(), norm_host.size(), slot->name.begin());
    slot->observer = &observer;

    const core::error tx_err = send_query(nif, *slot);
    if (tx_err != core::error::ok)
    {
        if (m_udp.unbind(slot->local_port, netif::ipv4_address::any()) != core::error::ok)
        {
            ++m_stats.unbind_errors;
        }
        slot->active = false;
        slot->observer = nullptr;
        return tx_err;
    }

    ++m_stats.cache_misses;
    ++m_stats.queries_sent;
    return core::error::ok;
}

core::error dns_resolver::service(netif::network_interface& nif) noexcept
{
    const core::timestamp_ms now_ms = m_clock.now_ms();
    core::error first_err = core::error::ok;

    for (pending_query& q : m_pending)
    {
        if (!q.active || q.if_id != nif.id() || !core::time_reached(now_ms, q.deadline_ms))
        {
            continue;
        }

        if (q.attempts_left > 0U)
        {
            --q.attempts_left;
            if (m_server_count > 1U)
            {
                q.server_idx = static_cast<uint8_t>((q.server_idx + 1U) % m_server_count);
            }
            q.deadline_ms = now_ms + static_cast<core::timestamp_ms>(m_config.query_timeout_ms);
            const core::error tx_err = send_query(nif, q);
            if (tx_err == core::error::ok)
            {
                ++m_stats.queries_retried;
            }
            else if (first_err == core::error::ok)
            {
                first_err = tx_err;
            }
            continue;
        }

        // Retries exhausted: release slot and unbind port before invoking observer.
        std::array<char, k_max_name_len> name_copy = q.name;
        const size_t name_len = q.name_len;
        resolve_observer* const obs = q.observer;
        const uint16_t port = q.local_port;
        q.active = false;
        q.observer = nullptr;

        const core::error unbind_err = m_udp.unbind(port, netif::ipv4_address::any());
        if (unbind_err != core::error::ok)
        {
            ++m_stats.unbind_errors;
            if (first_err == core::error::ok)
            {
                first_err = unbind_err;
            }
        }

        ++m_stats.queries_timed_out;
        if (obs != nullptr)
        {
            resolve_result res{};
            res.status = core::error::timeout;
            obs->on_dns_result(std::string_view(name_copy.data(), name_len), res);
        }
    }

    return first_err;
}

// ── udp::datagram_observer interface ─────────────────────────

void dns_resolver::on_udp_datagram(const udp::datagram_info& info,
                                   const std::span<const uint8_t> payload) noexcept
{
    if (info.src_port != k_dns_port)
    {
        ++m_stats.rx_unmatched;
        return;
    }

    const core::result<parsed_response> parsed = parse_response(payload);
    if (!parsed)
    {
        ++m_stats.rx_malformed;
        return;
    }

    const parsed_response& resp = parsed.value();
    pending_query* matched = nullptr;
    for (pending_query& q : m_pending)
    {
        if (!q.active || q.if_id != info.nif.id())
        {
            continue;
        }
        const std::string_view q_sv(q.name.data(), q.name_len);
        if (q.local_port == info.dst_port && q.txid == resp.id &&
            m_servers[q.server_idx] == info.src_ip &&
            resp.qtype_val == static_cast<uint16_t>(qtype::a) &&
            names_equal_ci(resp.question_name(), q_sv))
        {
            matched = &q;
            break;
        }
    }

    if (matched == nullptr)
    {
        ++m_stats.rx_unmatched;
        return;
    }

    ++m_stats.rx_valid;
    const core::timestamp_ms now_ms = m_clock.now_ms();

    // RFC 6891 Section 7: Retry without EDNS0 OPT RR on FORMERR.
    if (resp.code == rcode::format_error && matched->use_edns0 && matched->attempts_left > 0U)
    {
        matched->use_edns0 = false;
        --matched->attempts_left;
        matched->txid = next_txid();
        matched->deadline_ms = now_ms + static_cast<core::timestamp_ms>(m_config.query_timeout_ms);
        if (send_query(info.nif, *matched) == core::error::ok)
        {
            ++m_stats.queries_retried;
        }
        return;
    }

    // RFC 1034 Section 5.3.3: Fail over to the next configured server on SERVFAIL/REFUSED/NOTIMP.
    const bool server_retryable =
        (resp.code == rcode::server_failure || resp.code == rcode::refused ||
         resp.code == rcode::not_implemented);
    if (server_retryable && m_server_count > 1U && matched->attempts_left > 0U)
    {
        --matched->attempts_left;
        matched->server_idx = static_cast<uint8_t>((matched->server_idx + 1U) % m_server_count);
        matched->txid = next_txid();
        matched->deadline_ms = now_ms + static_cast<core::timestamp_ms>(m_config.query_timeout_ms);
        if (send_query(info.nif, *matched) == core::error::ok)
        {
            ++m_stats.queries_retried;
        }
        return;
    }

    // Release pending slot and unbind ephemeral port before invoking observer (re-entrancy safe).
    std::array<char, k_max_name_len> name_copy = matched->name;
    const size_t name_len = matched->name_len;
    resolve_observer* const obs = matched->observer;
    const uint16_t port = matched->local_port;
    matched->active = false;
    matched->observer = nullptr;

    if (m_udp.unbind(port, netif::ipv4_address::any()) != core::error::ok)
    {
        ++m_stats.unbind_errors;
    }

    const std::string_view host_sv(name_copy.data(), name_len);
    resolve_result res{};
    res.dns_rcode = resp.code;
    res.from_cache = false;
    res.truncated = resp.truncated;

    // RFC 1035 Section 7.4 / RFC 2181 Section 9: Truncated (TC=1) responses MUST NOT be cached.
    if (resp.truncated)
    {
        res.status = core::error::invalid_length;
    }
    else if (resp.code == rcode::no_error && resp.address_count > 0U)
    {
        const uint32_t ttl_s = clamp_ttl(resp.min_ttl_s, m_config.min_ttl_s, m_config.max_ttl_s);
        res.status = core::error::ok;
        res.addresses = resp.addresses;
        res.address_count = resp.address_count;
        res.ttl_s = ttl_s;
        store_cache(host_sv, false,
                    std::span<const netif::ipv4_address>(resp.addresses).first(resp.address_count),
                    ttl_s, now_ms);
    }
    else if (resp.code == rcode::name_error)
    {
        res.status = core::error::not_found;
        res.ttl_s = m_config.negative_ttl_s;
        if (m_config.negative_ttl_s > 0U)
        {
            store_cache(host_sv, true, {}, m_config.negative_ttl_s, now_ms);
        }
    }
    else
    {
        res.status = core::error::not_found;
    }

    if (obs != nullptr)
    {
        obs->on_dns_result(host_sv, res);
    }
}

// ── helpers ──────────────────────────────────────────────────

uint16_t dns_resolver::next_txid() noexcept
{
    if (m_entropy != nullptr)
    {
        uint32_t rnd = 0U;
        if (m_entropy->next_u32(rnd) == core::error::ok)
        {
            const uint16_t id = static_cast<uint16_t>(rnd & 0xFFFFU);
            return (id == 0U) ? 1U : id;
        }
        ++m_stats.entropy_failures;
    }
    ++m_txid_fallback;
    return (m_txid_fallback == 0U) ? 1U : m_txid_fallback;
}

dns_resolver::cache_entry* dns_resolver::find_cache(const std::string_view hostname,
                                                    const core::timestamp_ms now_ms) noexcept
{
    for (cache_entry& e : m_cache)
    {
        if (!e.occupied)
        {
            continue;
        }
        if (core::time_reached(now_ms, e.expiry_ms))
        {
            e.occupied = false;
            continue;
        }
        if (names_equal_ci(std::string_view(e.name.data(), e.name_len), hostname))
        {
            return &e;
        }
    }
    return nullptr;
}

void dns_resolver::store_cache(const std::string_view hostname, const bool negative,
                               const std::span<const netif::ipv4_address> addrs,
                               const uint32_t ttl_s, const core::timestamp_ms now_ms) noexcept
{
    cache_entry* target = nullptr;
    for (cache_entry& e : m_cache)
    {
        if (e.occupied && names_equal_ci(std::string_view(e.name.data(), e.name_len), hostname))
        {
            target = &e;
            break;
        }
        if (!e.occupied && target == nullptr)
        {
            target = &e;
        }
    }
    if (target == nullptr)
    {
        // Evict least-recently-used entry.
        target = &m_cache[0];
        for (size_t i = 1U; i < m_cache.size(); ++i)
        {
            if (m_cache[i].last_used_ms < target->last_used_ms)
            {
                target = &m_cache[i];
            }
        }
    }

    target->occupied = true;
    target->negative = negative;
    target->name_len = hostname.size();
    std::copy_n(hostname.begin(), hostname.size(), target->name.begin());
    target->address_count = static_cast<uint8_t>(std::min(addrs.size(), k_max_answers));
    for (size_t i = 0U; i < target->address_count; ++i)
    {
        target->addresses[i] = addrs[i];
    }
    target->expiry_ms = now_ms + (static_cast<core::timestamp_ms>(ttl_s) * 1000ULL);
    target->last_used_ms = now_ms;
}

core::error dns_resolver::send_query(netif::network_interface& nif, const pending_query& q) noexcept
{
    std::array<uint8_t, k_max_query_size> buf{};
    const query_params qp{
        .id = q.txid,
        .hostname = std::string_view(q.name.data(), q.name_len),
        .type = qtype::a,
        .include_edns0 = q.use_edns0,
    };
    const core::result<size_t> len = write_query(qp, buf);
    if (!len)
    {
        ++m_stats.tx_errors;
        return len.err();
    }

    const udp::send_params tx{q.local_port, m_servers[q.server_idx], k_dns_port};
    const core::error err = m_udp.send(nif, tx, std::span<const uint8_t>(buf).first(len.value()));
    if (err != core::error::ok)
    {
        ++m_stats.tx_errors;
        return err;
    }
    return core::error::ok;
}

} // namespace charon::dns
