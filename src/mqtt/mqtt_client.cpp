// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/mqtt/mqtt_client.hpp"

#include <algorithm>
#include <cstring>

namespace charon::mqtt
{

mqtt_client::mqtt_client(const mqtt_deps deps, const mqtt_config cfg) noexcept
    : m_deps(deps)
    , m_cfg(cfg)
{
}

client_state mqtt_client::state() const noexcept
{
    return m_state;
}

const mqtt_stats& mqtt_client::stats() const noexcept
{
    return m_stats;
}

connect_return_code mqtt_client::last_connack_code() const noexcept
{
    return m_last_connack;
}

core::error mqtt_client::connect(netif::network_interface& nif, const netif::ipv4_address broker_ip,
                                 const uint16_t broker_port, const connect_options& opts) noexcept
{
    if (m_state != client_state::disconnected)
    {
        return core::error::invalid_state;
    }
    if (broker_port == 0U || opts.client_id.size() > k_max_client_id_len ||
        opts.username.size() > k_max_username_len || opts.password.size() > k_max_password_len)
    {
        return core::error::invalid_argument;
    }
    if (opts.client_id.empty() && !opts.clean_session)
    {
        return core::error::invalid_argument;
    }
    if (!opts.password.empty() && opts.username.empty())
    {
        return core::error::invalid_argument;
    }

    // Validate encoding up front against a temporary buffer before opening TCP.
    std::array<uint8_t, k_tx_buffer_size> probe{};
    const connect_options stored_opts{
        opts.client_id, opts.username,      opts.password,       {}, {}, qos::at_most_once,
        false,          opts.clean_session, opts.keep_alive_sec,
    };
    const core::result<size_t> encoded = write_connect(stored_opts, probe);
    if (!encoded.has_value())
    {
        return encoded.err();
    }

    reset_session();

    std::copy(opts.client_id.begin(), opts.client_id.end(), m_client_id.begin());
    m_client_id_len = opts.client_id.size();
    std::copy(opts.username.begin(), opts.username.end(), m_username.begin());
    m_username_len = opts.username.size();
    std::copy(opts.password.begin(), opts.password.end(), m_password.begin());
    m_password_len = opts.password.size();
    m_clean_session = opts.clean_session;
    m_keep_alive_sec = opts.keep_alive_sec;

    const core::result<tcp::connection_handle> conn =
        m_deps.tcp.connect(nif, {broker_ip, broker_port, 0U, *this});
    if (!conn.has_value())
    {
        return conn.err();
    }

    m_nif = &nif;
    m_conn = conn.value();
    m_state = client_state::tcp_connecting;
    m_state_entered_ms = m_deps.clock.now_ms();
    return core::error::ok;
}

core::result<uint16_t> mqtt_client::publish(netif::network_interface& nif,
                                            const std::string_view topic,
                                            const std::span<const uint8_t> payload, const qos level,
                                            const bool retain) noexcept
{
    if (m_state != client_state::connected)
    {
        return core::error::not_connected;
    }
    if (level == qos::exactly_once)
    {
        return core::error::unsupported_protocol;
    }

    const uint16_t pkt_id = (level == qos::at_least_once) ? next_packet_id() : 0U;
    std::array<uint8_t, k_tx_buffer_size> frame{};
    const publish_packet pkt{topic, payload, pkt_id, level, false, retain};
    const core::result<size_t> len = write_publish(pkt, frame);
    if (!len.has_value())
    {
        return len.err();
    }

    const core::error tx_err = queue_tx(nif, std::span<const uint8_t>(frame.data(), len.value()));
    if (tx_err != core::error::ok)
    {
        return tx_err;
    }
    return pkt_id;
}

core::result<uint16_t> mqtt_client::subscribe(netif::network_interface& nif,
                                              const std::string_view topic_filter,
                                              const qos max_qos) noexcept
{
    if (m_state != client_state::connected)
    {
        return core::error::not_connected;
    }
    if (max_qos == qos::exactly_once)
    {
        return core::error::unsupported_protocol;
    }

    const uint16_t pkt_id = next_packet_id();
    std::array<uint8_t, k_tx_buffer_size> frame{};
    const core::result<size_t> len = write_subscribe(pkt_id, topic_filter, max_qos, frame);
    if (!len.has_value())
    {
        return len.err();
    }

    const core::error tx_err = queue_tx(nif, std::span<const uint8_t>(frame.data(), len.value()));
    if (tx_err != core::error::ok)
    {
        return tx_err;
    }
    return pkt_id;
}

core::result<uint16_t> mqtt_client::unsubscribe(netif::network_interface& nif,
                                                const std::string_view topic_filter) noexcept
{
    if (m_state != client_state::connected)
    {
        return core::error::not_connected;
    }

    const uint16_t pkt_id = next_packet_id();
    std::array<uint8_t, k_tx_buffer_size> frame{};
    const core::result<size_t> len = write_unsubscribe(pkt_id, topic_filter, frame);
    if (!len.has_value())
    {
        return len.err();
    }

    const core::error tx_err = queue_tx(nif, std::span<const uint8_t>(frame.data(), len.value()));
    if (tx_err != core::error::ok)
    {
        return tx_err;
    }
    return pkt_id;
}

core::error mqtt_client::disconnect(netif::network_interface& nif) noexcept
{
    if (m_state == client_state::disconnected)
    {
        return core::error::not_connected;
    }

    if (m_state == client_state::connected)
    {
        std::array<uint8_t, 2U> frame{};
        const core::result<size_t> len = write_disconnect(frame);
        if (len.has_value())
        {
            const core::error tx_err =
                queue_tx(nif, std::span<const uint8_t>(frame.data(), len.value()));
            if (tx_err != core::error::ok)
            {
                ++m_stats.tx_errors;
            }
        }
    }

    const tcp::connection_handle conn = m_conn;
    m_state = client_state::disconnecting;
    const core::error close_err = m_deps.tcp.close(nif, conn);
    reset_session();
    m_deps.observer.on_mqtt_disconnected(core::error::ok);
    return close_err;
}

core::error mqtt_client::service(netif::network_interface& nif) noexcept
{
    if (m_state == client_state::disconnected)
    {
        return core::error::ok;
    }

    if (m_tx_len > 0U)
    {
        const core::error flush_err = flush_tx(nif);
        if (flush_err != core::error::ok && flush_err != core::error::would_block)
        {
            return flush_err;
        }
    }

    const core::timestamp_ms now_ms = m_deps.clock.now_ms();

    if (m_state == client_state::tcp_connecting || m_state == client_state::mqtt_connecting)
    {
        if ((now_ms - m_state_entered_ms) >= m_cfg.connect_timeout_ms)
        {
            fail_session(core::error::timeout);
            return core::error::ok;
        }
        return core::error::ok;
    }

    if (m_state == client_state::connected && m_keep_alive_sec > 0U)
    {
        if (m_ping_outstanding)
        {
            if ((now_ms - m_ping_sent_ms) >= m_cfg.ping_timeout_ms)
            {
                fail_session(core::error::timeout);
                return core::error::ok;
            }
        }
        else
        {
            const uint32_t keep_alive_ms = static_cast<uint32_t>(m_keep_alive_sec) * 1000U;
            if ((now_ms - m_last_tx_ms) >= keep_alive_ms)
            {
                std::array<uint8_t, 2U> ping{};
                const core::result<size_t> len = write_pingreq(ping);
                if (len.has_value())
                {
                    const core::error tx_err =
                        queue_tx(nif, std::span<const uint8_t>(ping.data(), len.value()));
                    if (tx_err != core::error::ok)
                    {
                        return tx_err;
                    }
                    m_ping_outstanding = true;
                    m_ping_sent_ms = now_ms;
                    ++m_stats.pings_sent;
                }
            }
        }
    }

    return core::error::ok;
}

void mqtt_client::on_tcp_connected(const tcp::connection_handle handle) noexcept
{
    if (m_state != client_state::tcp_connecting || handle != m_conn || m_nif == nullptr)
    {
        return;
    }

    const connect_options opts{
        std::string_view(m_client_id.data(), m_client_id_len),
        std::string_view(m_username.data(), m_username_len),
        std::string_view(m_password.data(), m_password_len),
        {},
        {},
        qos::at_most_once,
        false,
        m_clean_session,
        m_keep_alive_sec,
    };

    std::array<uint8_t, k_tx_buffer_size> frame{};
    const core::result<size_t> len = write_connect(opts, frame);
    if (!len.has_value())
    {
        fail_session(len.err());
        return;
    }

    m_state = client_state::mqtt_connecting;
    const core::error tx_err =
        queue_tx(*m_nif, std::span<const uint8_t>(frame.data(), len.value()));
    if (tx_err != core::error::ok)
    {
        fail_session(tx_err);
    }
}

void mqtt_client::on_tcp_data(const tcp::connection_handle handle,
                              const std::span<const uint8_t> data) noexcept
{
    if (handle != m_conn ||
        (m_state != client_state::mqtt_connecting && m_state != client_state::connected))
    {
        return;
    }

    size_t offset = 0U;
    while (offset < data.size())
    {
        if (m_state != client_state::mqtt_connecting && m_state != client_state::connected)
        {
            return;
        }
        const size_t space = k_rx_buffer_size - m_rx_len;
        if (space == 0U)
        {
            ++m_stats.rx_malformed;
            fail_session(core::error::no_buffer);
            return;
        }
        const size_t chunk = std::min(space, data.size() - offset);
        std::copy(data.begin() + static_cast<std::ptrdiff_t>(offset),
                  data.begin() + static_cast<std::ptrdiff_t>(offset + chunk),
                  m_rx_buf.begin() + static_cast<std::ptrdiff_t>(m_rx_len));
        m_rx_len += chunk;
        offset += chunk;

        process_rx_buffer();
    }
}

void mqtt_client::on_tcp_closed(const tcp::connection_handle handle,
                                const core::error reason) noexcept
{
    if (handle != m_conn || m_state == client_state::disconnected)
    {
        return;
    }

    const core::error notify_reason =
        (m_state == client_state::disconnecting) ? core::error::ok : reason;
    reset_session();
    m_deps.observer.on_mqtt_disconnected(notify_reason);
}

uint16_t mqtt_client::next_packet_id() noexcept
{
    const uint16_t id = m_next_pkt_id;
    m_next_pkt_id = (m_next_pkt_id == 0xFFFFU) ? 1U : static_cast<uint16_t>(m_next_pkt_id + 1U);
    return id;
}

core::error mqtt_client::queue_tx(netif::network_interface& nif,
                                  const std::span<const uint8_t> packet) noexcept
{
    if (m_tx_len > 0U)
    {
        const core::error flush_err = flush_tx(nif);
        if (flush_err != core::error::ok && flush_err != core::error::would_block)
        {
            return flush_err;
        }
    }

    if (m_tx_len == 0U)
    {
        const core::result<size_t> sent = m_deps.tcp.send(nif, m_conn, packet);
        if (!sent.has_value())
        {
            if (sent.err() != core::error::would_block)
            {
                ++m_stats.tx_errors;
                return sent.err();
            }
            if (packet.size() > k_tx_buffer_size)
            {
                return core::error::no_buffer;
            }
            std::copy(packet.begin(), packet.end(), m_tx_buf.begin());
            m_tx_head = 0U;
            m_tx_len = packet.size();
        }
        else if (sent.value() < packet.size())
        {
            const size_t remaining = packet.size() - sent.value();
            if (remaining > k_tx_buffer_size)
            {
                return core::error::no_buffer;
            }
            std::copy(packet.begin() + static_cast<std::ptrdiff_t>(sent.value()), packet.end(),
                      m_tx_buf.begin());
            m_tx_head = 0U;
            m_tx_len = remaining;
        }
        ++m_stats.tx_packets;
        m_last_tx_ms = m_deps.clock.now_ms();
        return core::error::ok;
    }

    // Compact existing pending buffer if needed, then append.
    if (m_tx_len + packet.size() > k_tx_buffer_size)
    {
        return core::error::would_block;
    }
    if (m_tx_head > 0U)
    {
        std::memmove(m_tx_buf.data(), m_tx_buf.data() + m_tx_head, m_tx_len);
        m_tx_head = 0U;
    }
    std::copy(packet.begin(), packet.end(),
              m_tx_buf.begin() + static_cast<std::ptrdiff_t>(m_tx_len));
    m_tx_len += packet.size();
    ++m_stats.tx_packets;
    m_last_tx_ms = m_deps.clock.now_ms();
    return core::error::ok;
}

core::error mqtt_client::flush_tx(netif::network_interface& nif) noexcept
{
    if (m_tx_len == 0U)
    {
        return core::error::ok;
    }

    const std::span<const uint8_t> pending(m_tx_buf.data() + m_tx_head, m_tx_len);
    const core::result<size_t> sent = m_deps.tcp.send(nif, m_conn, pending);
    if (!sent.has_value())
    {
        if (sent.err() != core::error::would_block)
        {
            ++m_stats.tx_errors;
        }
        return sent.err();
    }

    m_tx_head += sent.value();
    m_tx_len -= sent.value();
    if (m_tx_len == 0U)
    {
        m_tx_head = 0U;
    }
    return core::error::ok;
}

void mqtt_client::process_rx_buffer() noexcept
{
    while (m_rx_len > 0U)
    {
        if (m_state != client_state::mqtt_connecting && m_state != client_state::connected)
        {
            return;
        }

        const std::span<const uint8_t> view(m_rx_buf.data(), m_rx_len);
        const core::result<fixed_header> fh_res = parse_fixed_header(view);
        if (!fh_res.has_value())
        {
            if (fh_res.err() == core::error::would_block)
            {
                return;
            }
            ++m_stats.rx_malformed;
            fail_session(fh_res.err());
            return;
        }

        const fixed_header fh = fh_res.value();
        const size_t total_pkt_len = fh.header_bytes + static_cast<size_t>(fh.remaining_length);
        if (total_pkt_len > k_rx_buffer_size)
        {
            ++m_stats.rx_malformed;
            fail_session(core::error::no_buffer);
            return;
        }
        if (m_rx_len < total_pkt_len)
        {
            // Wait for remaining TCP stream bytes.
            return;
        }

        const std::span<const uint8_t> body =
            view.subspan(fh.header_bytes, static_cast<size_t>(fh.remaining_length));

        // MQTT 3.1.1 Section 3.2: First packet sent from server MUST be CONNACK.
        if (m_state == client_state::mqtt_connecting)
        {
            if (fh.type != packet_type::connack)
            {
                ++m_stats.rx_malformed;
                fail_session(core::error::malformed_packet);
                return;
            }
            const core::result<connack_packet> connack = parse_connack(body);
            if (!connack.has_value())
            {
                ++m_stats.rx_malformed;
                fail_session(connack.err());
                return;
            }

            ++m_stats.rx_packets;
            m_last_connack = connack.value().return_code;

            // Consume packet before invoking observer callback.
            const size_t leftover = m_rx_len - total_pkt_len;
            if (leftover > 0U)
            {
                std::memmove(m_rx_buf.data(), m_rx_buf.data() + total_pkt_len, leftover);
            }
            m_rx_len = leftover;

            if (connack.value().return_code != connect_return_code::accepted)
            {
                fail_session(core::error::not_connected);
                return;
            }

            m_state = client_state::connected;
            m_last_tx_ms = m_deps.clock.now_ms();
            m_ping_outstanding = false;
            m_deps.observer.on_mqtt_connected(connack.value().session_present);
            continue;
        }

        // State == connected: dispatch valid broker-to-client control packets.
        switch (fh.type)
        {
            case packet_type::publish:
            {
                const core::result<publish_packet> pub = parse_publish(fh.flags, body);
                if (!pub.has_value())
                {
                    ++m_stats.rx_malformed;
                    fail_session(pub.err());
                    return;
                }
                ++m_stats.rx_packets;
                const publish_packet msg = pub.value();

                // Auto-send PUBACK for QoS 1 before delivering callback.
                if (msg.level == qos::at_least_once && m_nif != nullptr)
                {
                    std::array<uint8_t, 4U> ack{};
                    const core::result<size_t> ack_len = write_puback(msg.packet_id, ack);
                    if (ack_len.has_value())
                    {
                        const core::error tx_err =
                            queue_tx(*m_nif, std::span<const uint8_t>(ack.data(), ack_len.value()));
                        if (tx_err != core::error::ok)
                        {
                            ++m_stats.tx_errors;
                        }
                    }
                }

                // Deliver callback while msg views into m_rx_buf are valid, then compact.
                m_deps.observer.on_mqtt_message(msg);
                if (m_state != client_state::connected)
                {
                    return;
                }
                break;
            }
            case packet_type::puback:
            {
                const core::result<uint16_t> pid = parse_puback(body);
                if (!pid.has_value())
                {
                    ++m_stats.rx_malformed;
                    fail_session(pid.err());
                    return;
                }
                ++m_stats.rx_packets;
                m_deps.observer.on_mqtt_puback(pid.value());
                if (m_state != client_state::connected)
                {
                    return;
                }
                break;
            }
            case packet_type::suback:
            {
                uint16_t pid = 0U;
                uint8_t rc = 0U;
                const core::error err = parse_suback(body, pid, rc);
                if (err != core::error::ok)
                {
                    ++m_stats.rx_malformed;
                    fail_session(err);
                    return;
                }
                ++m_stats.rx_packets;
                m_deps.observer.on_mqtt_suback(pid, rc);
                if (m_state != client_state::connected)
                {
                    return;
                }
                break;
            }
            case packet_type::unsuback:
            {
                const core::result<uint16_t> pid = parse_unsuback(body);
                if (!pid.has_value())
                {
                    ++m_stats.rx_malformed;
                    fail_session(pid.err());
                    return;
                }
                ++m_stats.rx_packets;
                m_deps.observer.on_mqtt_unsuback(pid.value());
                if (m_state != client_state::connected)
                {
                    return;
                }
                break;
            }
            case packet_type::pingresp:
            {
                if (fh.remaining_length != 0U)
                {
                    ++m_stats.rx_malformed;
                    fail_session(core::error::malformed_packet);
                    return;
                }
                ++m_stats.rx_packets;
                ++m_stats.pings_received;
                m_ping_outstanding = false;
                break;
            }
            case packet_type::connect:
            case packet_type::connack:
            case packet_type::pubrec:
            case packet_type::pubrel:
            case packet_type::pubcomp:
            case packet_type::subscribe:
            case packet_type::unsubscribe:
            case packet_type::pingreq:
            case packet_type::disconnect:
                ++m_stats.rx_malformed;
                fail_session(core::error::malformed_packet);
                return;
        }

        const size_t leftover = m_rx_len - total_pkt_len;
        if (leftover > 0U)
        {
            std::memmove(m_rx_buf.data(), m_rx_buf.data() + total_pkt_len, leftover);
        }
        m_rx_len = leftover;
    }
}

void mqtt_client::fail_session(const core::error reason) noexcept
{
    netif::network_interface* const nif = m_nif;
    const tcp::connection_handle conn = m_conn;
    reset_session();
    if (nif != nullptr && conn.valid())
    {
        const core::error abort_err = m_deps.tcp.abort(*nif, conn);
        if (abort_err != core::error::ok && abort_err != core::error::not_found)
        {
            ++m_stats.tx_errors;
        }
    }
    m_deps.observer.on_mqtt_disconnected(reason);
}

void mqtt_client::reset_session() noexcept
{
    m_state = client_state::disconnected;
    m_conn = {};
    m_nif = nullptr;
    m_rx_len = 0U;
    m_tx_head = 0U;
    m_tx_len = 0U;
    m_ping_outstanding = false;
}

} // namespace charon::mqtt
