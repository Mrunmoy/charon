// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

/// @file main.cpp
/// @brief Zero-allocation outbound HTTP/1.1 client (GET OTA manifest + POST JSON telemetry)
///        using @ref charon::http::write_request and @ref charon::http::parse_response.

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

/// @brief Minimal cloud API mock responding to /firmware/manifest.json and /api/v1/telemetry.
class cloud_api_server final : public charon::tcp::tcp_observer
{
public:
    cloud_api_server(charon::tcp::tcp_layer& tcp, charon::netif::network_interface& nif) noexcept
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
        const std::string_view req(m_rx.data(), m_rx_len);
        if (req.find("\r\n\r\n") == std::string_view::npos)
        {
            return;
        }

        std::string_view reply{};
        if (req.starts_with("GET /firmware/manifest.json "))
        {
            reply = "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/json\r\n"
                    "Content-Length: 27\r\n"
                    "Connection: close\r\n\r\n"
                    "{\"version\":\"1.2.0\",\"crc\":7}";
        }
        else
        {
            reply = "HTTP/1.1 201 Created\r\n"
                    "Content-Type: application/json\r\n"
                    "Content-Length: 14\r\n"
                    "Connection: close\r\n\r\n"
                    "{\"stored\":true}";
        }
        const auto bytes =
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(reply.data()), reply.size());
        if (!m_tcp.send(m_nif, handle, bytes) ||
            m_tcp.close(m_nif, handle) != charon::core::error::ok)
        {
            m_had_error = true;
        }
        m_rx_len = 0U;
    }

    void on_tcp_closed(const charon::tcp::connection_handle /*handle*/,
                       const charon::core::error /*reason*/) noexcept override
    {
    }

    [[nodiscard]] bool had_error() const noexcept
    {
        return m_had_error;
    }

private:
    charon::tcp::tcp_layer& m_tcp;
    charon::netif::network_interface& m_nif;
    std::array<char, 512U> m_rx{};
    size_t m_rx_len{0U};
    bool m_had_error{false};
};

/// @brief Captures an HTTP/1.1 response stream into a fixed static buffer.
class http_client_observer final : public charon::tcp::tcp_observer
{
public:
    void reset() noexcept
    {
        m_rx_len = 0U;
        m_connected = false;
    }

    void on_tcp_connected(const charon::tcp::connection_handle /*handle*/) noexcept override
    {
        m_connected = true;
    }

    void on_tcp_data(const charon::tcp::connection_handle /*handle*/,
                     const std::span<const uint8_t> data) noexcept override
    {
        const size_t space = m_rx.size() - m_rx_len;
        const size_t take = (data.size() < space) ? data.size() : space;
        if (take > 0U)
        {
            std::memcpy(m_rx.data() + m_rx_len, data.data(), take);
            m_rx_len += take;
        }
    }

    void on_tcp_closed(const charon::tcp::connection_handle /*handle*/,
                       const charon::core::error /*reason*/) noexcept override
    {
    }

    [[nodiscard]] bool connected() const noexcept
    {
        return m_connected;
    }
    [[nodiscard]] std::span<const uint8_t> response() const noexcept
    {
        return {m_rx.data(), m_rx_len};
    }

private:
    std::array<uint8_t, 512U> m_rx{};
    size_t m_rx_len{0U};
    bool m_connected{false};
};

} // namespace

int main()
{
    charon::pal::mock::mock_clock clk(1000U);
    charon::pal::mock::mock_entropy rng(0x99AABBCCDDEEFF00ULL);

    charon_examples::ipv4_node api_node(0U, {0x02U, 0x00U, 0x00U, 0x00U, 0x09U, 0x01U}, clk, rng);
    charon_examples::ipv4_node device(1U, {0x02U, 0x00U, 0x00U, 0x00U, 0x09U, 0x02U}, clk, rng);

    const auto api_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 1U);
    const auto dev_ip = charon::netif::ipv4_address::from_octets(10U, 0U, 0U, 50U);
    const auto mask = charon::netif::ipv4_address::from_octets(255U, 255U, 255U, 0U);
    constexpr uint16_t k_port = 8080U;

    if (api_node.init({api_ip, mask, api_ip}) != charon::core::error::ok ||
        device.init({dev_ip, mask, api_ip}) != charon::core::error::ok)
    {
        return 1;
    }

    cloud_api_server api_srv(api_node.tcp, api_node.nif);
    if (!api_node.tcp.listen({k_port, api_srv}))
    {
        return 1;
    }

    http_client_observer obs;
    const auto do_http = [&](const charon::http::request& req,
                             charon::http::response_view& out_view) noexcept -> bool
    {
        obs.reset();
        const auto h = device.tcp.connect(device.nif, {api_ip, k_port, 0U, obs});
        if (!h || charon_examples::pump_wire(device, api_node) == 0U || !obs.connected())
        {
            return false;
        }
        std::array<uint8_t, 512U> wire{};
        const auto n = charon::http::write_request(req, wire);
        if (!n || !device.tcp.send(device.nif, h.value(),
                                   std::span<const uint8_t>(wire.data(), n.value())))
        {
            return false;
        }
        if (charon_examples::pump_wire(device, api_node) == 0U)
        {
            return false;
        }
        const auto parsed = charon::http::parse_response(obs.response());
        if (!parsed)
        {
            return false;
        }
        out_view = parsed.value();
        return true;
    };

    // 1. GET OTA manifest.
    charon::http::response_view get_resp{};
    const charon::http::request get_req{
        charon::http::method::get, "/firmware/manifest.json", "ota.example.local", {}, {},
    };
    if (!do_http(get_req, get_resp) || get_resp.status_code != 200U)
    {
        std::fprintf(stderr, "HTTP GET failed\n");
        return 1;
    }
    const auto content_type = get_resp.find_header("content-type");
    if (!content_type || content_type.value() != "application/json")
    {
        std::fprintf(stderr, "Missing/unexpected Content-Type header\n");
        return 1;
    }

    // 2. POST JSON telemetry with custom Authorization header.
    constexpr std::array<charon::http::header_view, 2U> k_post_hdrs = {{
        {"Content-Type", "application/json"},
        {"X-Device-Id", "sensor-01"},
    }};
    constexpr std::string_view k_telemetry = "{\"temp_c\":24.1,\"mv\":3310}";
    charon::http::response_view post_resp{};
    const charon::http::request post_req{
        charon::http::method::post,
        "/api/v1/telemetry",
        "ota.example.local",
        k_post_hdrs,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(k_telemetry.data()),
                                 k_telemetry.size()),
    };
    if (!do_http(post_req, post_resp) || post_resp.status_code != 201U || api_srv.had_error())
    {
        std::fprintf(stderr, "HTTP POST failed\n");
        return 1;
    }

    std::printf("[http_client] OK: GET /firmware/manifest.json -> %u (%zu B), POST "
                "/api/v1/telemetry -> %u\n",
                static_cast<unsigned>(get_resp.status_code), get_resp.body.size(),
                static_cast<unsigned>(post_resp.status_code));
    return 0;
}
