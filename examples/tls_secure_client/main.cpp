// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief Pluggable zero-allocation TLS boundary example wiring @ref charon::tls::tls_session
///        and @ref charon::tls::tcp_ciphertext_transport over @ref charon::tcp::tcp_layer.
///
/// @note This standalone example uses a minimal XOR-record loopback @ref charon::tls::tls_session
///       so it compiles and runs without external crypto libraries. In production builds, swap
///       @c demo_tls_session for @c charon::tls::mbedtls_session (CHARON_ENABLE_MBEDTLS=ON) or
///       @c charon::tls::wolfssl_session (CHARON_ENABLE_WOLFSSL=ON) with zero changes to the TCP
///       transport or application observer wiring.

#include "charon/netif/address.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/tls/tcp_tls_transport.hpp"
#include "charon/tls/tls_session.hpp"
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

constexpr uint8_t k_record_handshake = 0x16U;
constexpr uint8_t k_record_appdata = 0x17U;
constexpr uint8_t k_record_close = 0x15U;
constexpr uint8_t k_demo_mask = 0x5AU;

/// @brief Minimal teaching-only @ref charon::tls::tls_session demonstrating the exact record
///        boundary contract (NEVER use in production; use mbedtls_session or wolfssl_session).
class demo_tls_session final : public charon::tls::tls_session
{
public:
    [[nodiscard]] charon::core::error
    bind(const charon::tls::tls_session_deps& deps) noexcept override
    {
        if (m_state != charon::tls::tls_state::closed)
        {
            return charon::core::error::invalid_state;
        }
        m_transport = &deps.transport;
        m_observer = &deps.observer;
        return charon::core::error::ok;
    }

    [[nodiscard]] charon::tls::tls_state state() const noexcept override
    {
        return m_state;
    }

    [[nodiscard]] charon::core::error
    start_handshake(const charon::tls::tls_config& /*cfg*/) noexcept override
    {
        if (m_transport == nullptr || m_observer == nullptr)
        {
            return charon::core::error::invalid_state;
        }
        m_state = charon::tls::tls_state::handshaking;
        constexpr std::array<uint8_t, 3U> k_client_hello = {k_record_handshake, 1U, 'H'};
        const auto sent = m_transport->send_ciphertext(k_client_hello);
        return sent ? charon::core::error::ok : sent.err();
    }

    [[nodiscard]] charon::core::error
    feed_ciphertext(const std::span<const uint8_t> ciphertext) noexcept override
    {
        size_t pos = 0U;
        while (pos + 2U <= ciphertext.size())
        {
            const uint8_t rec_type = ciphertext[pos];
            const uint8_t rec_len = ciphertext[pos + 1U];
            if (pos + 2U + rec_len > ciphertext.size())
            {
                return charon::core::error::malformed_packet;
            }
            const auto body = ciphertext.subspan(pos + 2U, rec_len);
            if (rec_type == k_record_handshake && m_state == charon::tls::tls_state::handshaking)
            {
                m_state = charon::tls::tls_state::established;
                m_observer->on_tls_connected();
            }
            else if (rec_type == k_record_appdata && m_state == charon::tls::tls_state::established)
            {
                std::array<uint8_t, 128U> plain{};
                const size_t n = (body.size() < plain.size()) ? body.size() : plain.size();
                for (size_t i = 0U; i < n; ++i)
                {
                    plain[i] = static_cast<uint8_t>(body[i] ^ k_demo_mask);
                }
                m_observer->on_tls_data(std::span<const uint8_t>(plain.data(), n));
            }
            else if (rec_type == k_record_close)
            {
                m_state = charon::tls::tls_state::closed;
                m_observer->on_tls_closed(charon::core::error::ok);
            }
            pos += 2U + rec_len;
        }
        return charon::core::error::ok;
    }

    [[nodiscard]] charon::core::result<size_t>
    write_plaintext(const std::span<const uint8_t> plaintext) noexcept override
    {
        if (m_state != charon::tls::tls_state::established || plaintext.size() > 120U)
        {
            return charon::core::error::invalid_state;
        }
        std::array<uint8_t, 128U> rec{};
        rec[0] = k_record_appdata;
        rec[1] = static_cast<uint8_t>(plaintext.size());
        for (size_t i = 0U; i < plaintext.size(); ++i)
        {
            rec[2U + i] = static_cast<uint8_t>(plaintext[i] ^ k_demo_mask);
        }
        const auto sent = m_transport->send_ciphertext(
            std::span<const uint8_t>(rec.data(), plaintext.size() + 2U));
        if (!sent)
        {
            return sent.err();
        }
        return plaintext.size();
    }

    [[nodiscard]] charon::core::error close_notify() noexcept override
    {
        m_state = charon::tls::tls_state::closing;
        constexpr std::array<uint8_t, 2U> k_alert = {k_record_close, 0U};
        const auto sent = m_transport->send_ciphertext(k_alert);
        return sent ? charon::core::error::ok : sent.err();
    }

private:
    charon::tls::ciphertext_transport* m_transport{nullptr};
    charon::tls::tls_observer* m_observer{nullptr};
    charon::tls::tls_state m_state{charon::tls::tls_state::closed};
};

/// @brief Echoes demo TLS records back to the client on port 443.
class demo_tls_server final : public charon::tcp::tcp_observer
{
public:
    demo_tls_server(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override {}

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (!m_tcp.send(m_nif, handle, data))
        {
            m_had_error = true;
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

    [[nodiscard]] bool had_error() const noexcept
    {
        return m_had_error;
    }

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    bool m_had_error{false};
};

/// @brief Bridges TCP callbacks directly into a @ref charon::tls::tls_session.
class tcp_to_tls_bridge final : public charon::tcp::tcp_observer, public charon::tls::tls_observer
{
public:
    tcp_to_tls_bridge(charon::tls::tls_session& session,
                      charon::tls::tcp_ciphertext_transport& transport) noexcept
        : m_session(session)
        , m_transport(transport)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle handle) noexcept override
    {
        m_transport.set_handle(handle);
        const charon::tls::tls_config cfg{"api.example.local", true};
        if (m_session.start_handshake(cfg) != charon::core::error::ok)
        {
            m_had_error = true;
        }
    }

    void on_tcp_data(const charon::tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        if (m_session.feed_ciphertext(data) != charon::core::error::ok)
        {
            m_had_error = true;
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle /*handle*/,
                       const charon::core::error /*reason*/) noexcept override
    {
    }

    void on_tls_connected() noexcept override
    {
        m_tls_ready = true;
    }

    void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
    {
        const size_t n = (plaintext.size() < m_plain.size()) ? plaintext.size() : m_plain.size();
        if (n > 0U)
        {
            std::memcpy(m_plain.data(), plaintext.data(), n);
        }
        m_plain_len = n;
    }

    void on_tls_closed(const charon::core::error /*reason*/) noexcept override
    {
        m_tls_closed = true;
    }

    [[nodiscard]] bool tls_ready() const noexcept
    {
        return m_tls_ready;
    }
    [[nodiscard]] bool tls_closed() const noexcept
    {
        return m_tls_closed;
    }
    [[nodiscard]] bool had_error() const noexcept
    {
        return m_had_error;
    }
    [[nodiscard]] std::string_view decrypted_text() const noexcept
    {
        return {m_plain.data(), m_plain_len};
    }

private:
    charon::tls::tls_session& m_session;
    charon::tls::tcp_ciphertext_transport& m_transport;
    std::array<char, 128U> m_plain{};
    size_t m_plain_len{0U};
    bool m_tls_ready{false};
    bool m_tls_closed{false};
    bool m_had_error{false};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0xBBCCDDEEFF001122ULL);

    charon_examples::ipv4_node server_node(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x0BU, 0x01U}, clk,
                                           rng);
    charon_examples::ipv4_node client_node(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x0BU, 0x02U}, clk,
                                           rng);

    const auto server_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const auto client_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 50U);
    const auto mask = charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
    constexpr uint16_t k_tls_port = 443U;

    if (server_node.init({server_ip, mask, server_ip}) != charon::core::error::ok ||
        client_node.init({client_ip, mask, server_ip}) != charon::core::error::ok)
    {
        return 1;
    }

    demo_tls_server srv(server_node.tcp, server_node.nif);
    if (!server_node.tcp.listen({k_tls_port, srv}))
    {
        return 1;
    }

    // Wire tcp_ciphertext_transport + tls_session + application observer.
    charon::tls::tcp_ciphertext_transport transport(client_node.tcp, client_node.nif);
    demo_tls_session session;
    tcp_to_tls_bridge bridge(session, transport);
    if (session.bind({transport, bridge}) != charon::core::error::ok)
    {
        return 1;
    }

    // 1. Open TCP connection -> bridge automatically initiates TLS handshake.
    const auto handle =
        client_node.tcp.connect(client_node.nif, {server_ip, k_tls_port, 0U, bridge});
    if (!handle || charon_examples::pump_wire(client_node, server_node) == 0U ||
        !bridge.tls_ready())
    {
        std::fprintf(stderr, "TLS handshake failed\n");
        return 1;
    }

    // 2. Write encrypted plaintext through tls_session and verify decrypted echo.
    constexpr std::string_view k_secret = "token=secure-embedded-payload";
    const auto plain = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(k_secret.data()),
                                                k_secret.size());
    if (!session.write_plaintext(plain) ||
        charon_examples::pump_wire(client_node, server_node) == 0U ||
        bridge.decrypted_text() != k_secret)
    {
        std::fprintf(stderr, "TLS encrypted exchange failed\n");
        return 1;
    }

    // 3. Send close_notify and close TCP cleanly.
    if (session.close_notify() != charon::core::error::ok ||
        charon_examples::pump_wire(client_node, server_node) == 0U || !bridge.tls_closed() ||
        client_node.tcp.close(client_node.nif, handle.value()) != charon::core::error::ok ||
        charon_examples::pump_wire(client_node, server_node) == 0U || bridge.had_error() ||
        srv.had_error())
    {
        return 1;
    }

    std::printf("[tls_secure_client] OK: TLS boundary handshake, encrypted '%.*s', and "
                "close_notify verified\n",
                static_cast<int>(bridge.decrypted_text().size()), bridge.decrypted_text().data());
    return 0;
}
