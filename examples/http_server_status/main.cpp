// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief Zero-allocation embedded HTTP/1.1 REST status & config server over @ref
///        charon::tcp::tcp_layer.

#include "charon/http/codec.hpp"
#include "charon/netif/address.hpp"
#include "charon/tcp/tcp_layer.hpp"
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

/// @brief Minimal embedded HTTP/1.1 REST server serving GET /status and POST /config.
class embedded_http_server final : public charon::tcp::tcp_observer
{
public:
    embedded_http_server(charon::tcp::tcp_layer& tcp,
                         charon::netif::network_interface& nif) noexcept
        : m_tcp(tcp)
        , m_nif(nif)
    {
    }

    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override
    {
        m_rx_len = 0U;
    }

    void on_tcp_data(const charon::tcp::connection_handle handle,
                     const std::span<const uint8_t> data) noexcept override
    {
        const size_t space = m_rx.size() - m_rx_len;
        const size_t take = (data.size() < space) ? data.size() : space;
        if (take > 0U)
        {
            std::memcpy(m_rx.data() + m_rx_len, data.data(), take);
            m_rx_len += take;
        }

        const std::string_view req_view(m_rx.data(), m_rx_len);
        const size_t hdr_end = req_view.find("\r\n\r\n");
        if (hdr_end == std::string_view::npos)
        {
            return;
        }

        std::array<char, 256U> resp{};
        int n = 0;
        if (req_view.starts_with("GET /status "))
        {
            const int body_len = std::snprintf(m_body.data(), m_body.size(),
                                               "{\"ok\":true,\"sample_ms\":%u}", m_sample_ms);
            if (body_len > 0)
            {
                n = std::snprintf(resp.data(), resp.size(),
                                  "HTTP/1.1 200 OK\r\n"
                                  "Content-Type: application/json\r\n"
                                  "Content-Length: %d\r\n"
                                  "Connection: close\r\n\r\n%s",
                                  body_len, m_body.data());
            }
        }
        else if (req_view.starts_with("POST /config "))
        {
            m_sample_ms = 250U;
            constexpr std::string_view k_body = "{\"updated\":true}";
            n = std::snprintf(resp.data(), resp.size(),
                              "HTTP/1.1 200 OK\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: %zu\r\n"
                              "Connection: close\r\n\r\n%.*s",
                              k_body.size(), static_cast<int>(k_body.size()), k_body.data());
        }
        else
        {
            constexpr std::string_view k_body = "not found";
            n = std::snprintf(resp.data(), resp.size(),
                              "HTTP/1.1 404 Not Found\r\n"
                              "Content-Type: text/plain\r\n"
                              "Content-Length: %zu\r\n"
                              "Connection: close\r\n\r\n%.*s",
                              k_body.size(), static_cast<int>(k_body.size()), k_body.data());
        }

        if (n > 0)
        {
            const auto out = std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(resp.data()),
                                                      static_cast<size_t>(n));
            if (m_tcp.send(m_nif, handle, out))
            {
                ++m_served;
            }
        }
        if (m_tcp.close(m_nif, handle) != charon::core::error::ok)
        {
            m_had_error = true;
        }
        m_rx_len = 0U;
    }

    void on_tcp_closed(const charon::tcp::connection_handle /*handle*/,
                       const charon::core::error /*reason*/) noexcept override
    {
    }

    [[nodiscard]] uint32_t served() const noexcept
    {
        return m_served;
    }
    [[nodiscard]] uint32_t sample_ms() const noexcept
    {
        return m_sample_ms;
    }
    [[nodiscard]] bool had_error() const noexcept
    {
        return m_had_error;
    }

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    std::array<char, 512U> m_rx{};
    std::array<char, 128U> m_body{};
    size_t m_rx_len{0U};
    uint32_t m_sample_ms{1000U};
    uint32_t m_served{0U};
    bool m_had_error{false};
};

/// @brief Minimal HTTP/1.1 client helper capturing a single response over TCP.
class http_response_capture final : public charon::tcp::tcp_observer
{
public:
    void reset() noexcept
    {
        m_rx_len = 0U;
        m_connected = false;
        m_closed = false;
    }

    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override
    {
        m_connected = true;
    }

    void on_tcp_data(const charon::tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        const size_t space = m_rx.size() - m_rx_len;
        const size_t copy_len = (data.size() < space) ? data.size() : space;
        if (copy_len > 0U)
        {
            std::memcpy(m_rx.data() + m_rx_len, data.data(), copy_len);
            m_rx_len += copy_len;
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle /*handle*/,
                       const charon::core::error /*reason*/) noexcept override
    {
        m_closed = true;
    }

    [[nodiscard]] bool connected() const noexcept
    {
        return m_connected;
    }
    [[nodiscard]] std::span<const uint8_t> bytes() const noexcept
    {
        return {m_rx.data(), m_rx_len};
    }

private:
    std::array<uint8_t, 512U> m_rx{};
    size_t m_rx_len{0U};
    bool m_connected{false};
    bool m_closed{false};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0x8899AABBCCDDEEFFULL);

    charon_examples::ipv4_node device(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x08U, 0x01U}, clk, rng);
    charon_examples::ipv4_node client(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x08U, 0x02U}, clk, rng);

    const auto dev_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 50U);
    const auto cli_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 10U);
    const auto mask = charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
    constexpr uint16_t k_http_port = 80U;

    if (device.init({dev_ip, mask, cli_ip}) != charon::core::error::ok ||
        client.init({cli_ip, mask, cli_ip}) != charon::core::error::ok)
    {
        return 1;
    }

    embedded_http_server server(device.tcp, device.nif);
    if (!device.tcp.listen({k_http_port, server}))
    {
        return 1;
    }

    http_response_capture cap;
    const auto run_request = [&](const charon::http::method meth, const std::string_view target,
                                 const std::string_view body, uint16_t& out_status) noexcept -> bool
    {
        cap.reset();
        const auto conn = client.tcp.connect(client.nif, {dev_ip, k_http_port, 0U, cap});
        if (!conn || charon_examples::pump_wire(client, device) == 0U || !cap.connected())
        {
            return false;
        }
        std::array<uint8_t, 256U> raw_req{};
        const charon::http::request req{
            meth,
            target,
            "sensor.local",
            {},
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(body.data()), body.size()),
        };
        const auto len = charon::http::write_request(req, raw_req);
        if (!len || !client.tcp.send(client.nif, conn.value(),
                                     std::span<const uint8_t>(raw_req.data(), len.value())))
        {
            return false;
        }
        if (charon_examples::pump_wire(client, device) == 0U)
        {
            return false;
        }
        const auto parsed = charon::http::parse_response(cap.bytes());
        if (!parsed)
        {
            return false;
        }
        out_status = parsed.value().status_code;
        return true;
    };

    uint16_t s1 = 0U;
    uint16_t s2 = 0U;
    uint16_t s3 = 0U;
    if (!run_request(charon::http::method::post, "/config", "{\"sample_ms\":250}", s1) ||
        !run_request(charon::http::method::get, "/status", "", s2) ||
        !run_request(charon::http::method::get, "/unknown", "", s3))
    {
        std::fprintf(stderr, "HTTP request exchange failed\n");
        return 1;
    }

    if (s1 != 200U || s2 != 200U || s3 != 404U || server.sample_ms() != 250U || server.had_error())
    {
        std::fprintf(stderr, "Unexpected HTTP statuses: %u, %u, %u\n", static_cast<unsigned>(s1),
                     static_cast<unsigned>(s2), static_cast<unsigned>(s3));
        return 1;
    }

    std::printf("[http_server_status] OK: served %u requests (POST /config=%u, GET /status=%u, "
                "GET /unknown=%u, sample_ms=%u)\n",
                server.served(), static_cast<unsigned>(s1), static_cast<unsigned>(s2),
                static_cast<unsigned>(s3), server.sample_ms());
    return 0;
}
