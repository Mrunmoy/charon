// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/http/codec.hpp"
#include "charon/tls/tls_session.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>
#include <string_view>

namespace
{

class loopback_tls_session final : public charon::tls::tls_session
{
public:
    explicit loopback_tls_session(charon::tls::tls_observer& obs) noexcept
        : m_obs(obs)
    {
    }

    [[nodiscard]] charon::tls::tls_state state() const noexcept override
    {
        return m_state;
    }

    [[nodiscard]] charon::core::error
    start_handshake(const charon::tls::tls_config& cfg) noexcept override
    {
        if (cfg.server_name.empty())
        {
            return charon::core::error::invalid_argument;
        }
        m_state = charon::tls::tls_state::established;
        m_obs.on_tls_connected();
        return charon::core::error::ok;
    }

    [[nodiscard]] charon::core::error
    feed_ciphertext(const std::span<const uint8_t> ciphertext) noexcept override
    {
        m_obs.on_tls_data(ciphertext);
        return charon::core::error::ok;
    }

    [[nodiscard]] charon::core::result<size_t>
    write_plaintext(const std::span<const uint8_t> plaintext) noexcept override
    {
        return plaintext.size();
    }

    [[nodiscard]] charon::core::error close_notify() noexcept override
    {
        m_state = charon::tls::tls_state::closed;
        m_obs.on_tls_closed(charon::core::error::ok);
        return charon::core::error::ok;
    }

private:
    charon::tls::tls_observer& m_obs;
    charon::tls::tls_state m_state{charon::tls::tls_state::closed};
};

class recording_tls_observer final : public charon::tls::tls_observer
{
public:
    void on_tls_connected() noexcept override
    {
        ++connected;
    }

    void on_tls_data(const std::span<const uint8_t> plaintext) noexcept override
    {
        rx_bytes += plaintext.size();
    }

    void on_tls_closed(const charon::core::error reason) noexcept override
    {
        ++closed;
        close_reason = reason;
    }

    size_t connected{0};
    size_t rx_bytes{0};
    size_t closed{0};
    charon::core::error close_reason{charon::core::error::ok};
};

} // namespace

TEST(http_codec, request_serialization_and_crlf_injection_rejection)
{
    const std::array<charon::http::header_view, 1> extra = {{{"Accept", "application/json"}}};
    const std::array<uint8_t, 5> body = {'h', 'e', 'l', 'l', 'o'};
    const charon::http::request req{charon::http::method::post, "/api/v1/data", "sensor.local",
                                    extra, body};

    std::array<uint8_t, 256> buf{};
    const charon::core::result<size_t> n = charon::http::write_request(req, buf);
    ASSERT_TRUE(n.has_value());

    const std::string_view wire(reinterpret_cast<const char*>(buf.data()), n.value());
    EXPECT_EQ(wire, "POST /api/v1/data HTTP/1.1\r\n"
                    "Host: sensor.local\r\n"
                    "Accept: application/json\r\n"
                    "Content-Length: 5\r\n"
                    "\r\n"
                    "hello");

    // CR/LF header injection in target, host, or header value MUST be rejected.
    charon::http::request bad_req = req;
    bad_req.target = "/ok\r\nEvil: injected";
    EXPECT_EQ(charon::http::write_request(bad_req, buf).err(),
              charon::core::error::invalid_argument);

    bad_req = req;
    bad_req.host = "bad\nhost";
    EXPECT_EQ(charon::http::write_request(bad_req, buf).err(),
              charon::core::error::invalid_argument);

    EXPECT_EQ(charon::http::write_request(req, std::span<uint8_t>(buf).first(16U)).err(),
              charon::core::error::invalid_length);
}

TEST(http_codec, response_parsing_case_insensitive_lookup_and_smuggling_defense)
{
    const std::string_view raw = "HTTP/1.1 200 OK\r\n"
                                 "Content-Type: text/plain\r\n"
                                 "Content-Length: 4\r\n"
                                 "\r\n"
                                 "pong";
    const std::span<const uint8_t> bytes(reinterpret_cast<const uint8_t*>(raw.data()), raw.size());

    // Partial header without CRLFCRLF returns would_block.
    EXPECT_EQ(charon::http::parse_response(bytes.first(25U)).err(),
              charon::core::error::would_block);

    const charon::core::result<charon::http::response_view> resp =
        charon::http::parse_response(bytes);
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp.value().status_code, 200U);
    EXPECT_EQ(resp.value().reason, "OK");
    EXPECT_TRUE(resp.value().has_content_length);
    EXPECT_EQ(resp.value().content_length, 4U);
    EXPECT_FALSE(resp.value().chunked);
    EXPECT_EQ(resp.value().body.size(), 4U);

    const charon::core::result<std::string_view> ct = resp.value().find_header("content-type");
    ASSERT_TRUE(ct.has_value());
    EXPECT_EQ(ct.value(), "text/plain");
    EXPECT_EQ(resp.value().find_header("X-Missing").err(), charon::core::error::not_found);

    // RFC 9112 §6.3: Simultaneous Transfer-Encoding: chunked + Content-Length MUST be rejected.
    const std::string_view smuggled = "HTTP/1.1 200 OK\r\n"
                                      "Transfer-Encoding: chunked\r\n"
                                      "Content-Length: 4\r\n"
                                      "\r\n"
                                      "0\r\n\r\n";
    const std::span<const uint8_t> sm_bytes(reinterpret_cast<const uint8_t*>(smuggled.data()),
                                            smuggled.size());
    EXPECT_EQ(charon::http::parse_response(sm_bytes).err(), charon::core::error::malformed_packet);

    // Conflicting duplicate Content-Length headers MUST be rejected.
    const std::string_view dup_cl = "HTTP/1.1 200 OK\r\n"
                                    "Content-Length: 4\r\n"
                                    "Content-Length: 8\r\n"
                                    "\r\n"
                                    "pong";
    const std::span<const uint8_t> dup_bytes(reinterpret_cast<const uint8_t*>(dup_cl.data()),
                                             dup_cl.size());
    EXPECT_EQ(charon::http::parse_response(dup_bytes).err(), charon::core::error::malformed_packet);
}

TEST(tls_boundary, session_interface_lifecycle_smoke_test)
{
    recording_tls_observer obs;
    loopback_tls_session sess(obs);
    EXPECT_EQ(sess.state(), charon::tls::tls_state::closed);
    EXPECT_EQ(sess.start_handshake({"", true}), charon::core::error::invalid_argument);
    ASSERT_EQ(sess.start_handshake({"example.com", true}), charon::core::error::ok);
    EXPECT_EQ(sess.state(), charon::tls::tls_state::established);
    EXPECT_EQ(obs.connected, 1U);

    const std::array<uint8_t, 3> data = {1U, 2U, 3U};
    ASSERT_EQ(sess.feed_ciphertext(data), charon::core::error::ok);
    EXPECT_EQ(obs.rx_bytes, 3U);
    ASSERT_EQ(sess.close_notify(), charon::core::error::ok);
    EXPECT_EQ(obs.closed, 1U);
}
