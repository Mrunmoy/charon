// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/http/codec.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <span>
#include <string_view>

namespace
{

std::span<const uint8_t> as_bytes(const std::string_view sv) noexcept
{
    return {reinterpret_cast<const uint8_t*>(sv.data()), sv.size()};
}

} // namespace

TEST(http_codec, request_serialization_and_security_validation)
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

    // CR/LF header injection in target, host, header name, and header value MUST be rejected.
    charon::http::request bad_req = req;
    bad_req.target = "/ok\r\nEvil: injected";
    EXPECT_EQ(charon::http::write_request(bad_req, buf).err(),
              charon::core::error::invalid_argument);

    bad_req = req;
    bad_req.host = "bad\nhost";
    EXPECT_EQ(charon::http::write_request(bad_req, buf).err(),
              charon::core::error::invalid_argument);

    const std::array<charon::http::header_view, 1> bad_hdr_val = {{{"X-Test", "ok\r\nBad: 1"}}};
    bad_req = req;
    bad_req.headers = bad_hdr_val;
    EXPECT_EQ(charon::http::write_request(bad_req, buf).err(),
              charon::core::error::invalid_argument);

    const std::array<charon::http::header_view, 1> bad_hdr_name = {{{"Bad Name", "val"}}};
    bad_req = req;
    bad_req.headers = bad_hdr_name;
    EXPECT_EQ(charon::http::write_request(bad_req, buf).err(),
              charon::core::error::invalid_argument);

    // Caller-supplied Host / Content-Length / Transfer-Encoding rejected (writer owns framing).
    const std::array<charon::http::header_view, 1> caller_cl = {{{"Content-Length", "999"}}};
    bad_req = req;
    bad_req.headers = caller_cl;
    EXPECT_EQ(charon::http::write_request(bad_req, buf).err(),
              charon::core::error::invalid_argument);

    const std::array<charon::http::header_view, 1> caller_te = {{{"Transfer-Encoding", "chunked"}}};
    bad_req = req;
    bad_req.headers = caller_te;
    EXPECT_EQ(charon::http::write_request(bad_req, buf).err(),
              charon::core::error::invalid_argument);

    EXPECT_EQ(charon::http::write_request(req, std::span<uint8_t>(buf).first(16U)).err(),
              charon::core::error::invalid_length);
}

TEST(http_codec, response_parsing_case_insensitive_lookup_and_chunked_list)
{
    const std::string_view raw = "HTTP/1.1 200 OK\r\n"
                                 "Content-Type: text/plain\r\n"
                                 "Content-Length: 4\r\n"
                                 "\r\n"
                                 "pong";
    const std::span<const uint8_t> bytes = as_bytes(raw);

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

    // Comma-separated Transfer-Encoding ending in chunked sets chunked = true.
    const std::string_view te_list = "HTTP/1.1 200 OK\r\n"
                                     "Transfer-Encoding: gzip, chunked\r\n"
                                     "\r\n"
                                     "0\r\n\r\n";
    const charon::core::result<charon::http::response_view> te_resp =
        charon::http::parse_response(as_bytes(te_list));
    ASSERT_TRUE(te_resp.has_value());
    EXPECT_TRUE(te_resp.value().chunked);
}

TEST(http_codec, response_smuggling_obs_fold_overflow_and_malformed_rejections)
{
    // RFC 9112 §6.3: Transfer-Encoding: gzip, chunked + Content-Length MUST be rejected.
    EXPECT_EQ(charon::http::parse_response(as_bytes("HTTP/1.1 200 OK\r\n"
                                                    "Transfer-Encoding: gzip, chunked\r\n"
                                                    "Content-Length: 4\r\n\r\n"))
                  .err(),
              charon::core::error::malformed_packet);

    // Conflicting duplicate Content-Length headers MUST be rejected.
    EXPECT_EQ(charon::http::parse_response(as_bytes("HTTP/1.1 200 OK\r\n"
                                                    "Content-Length: 4\r\n"
                                                    "Content-Length: 8\r\n\r\n"))
                  .err(),
              charon::core::error::malformed_packet);

    // Whitespace before colon (RFC 9112 §5.1) and obs-fold leading space (§5.2) rejected.
    EXPECT_EQ(charon::http::parse_response(as_bytes("HTTP/1.1 200 OK\r\n"
                                                    "Content-Length : 4\r\n\r\n"))
                  .err(),
              charon::core::error::malformed_packet);
    EXPECT_EQ(charon::http::parse_response(as_bytes("HTTP/1.1 200 OK\r\n"
                                                    "  Content-Length: 4\r\n\r\n"))
                  .err(),
              charon::core::error::malformed_packet);

    // Bare LF inside header value rejected (RFC 9110 §5.5).
    EXPECT_EQ(
        charon::http::parse_response(as_bytes("HTTP/1.1 200 OK\r\n"
                                              "X-Test: a\nTransfer-Encoding: chunked\r\n\r\n"))
            .err(),
        charon::core::error::malformed_packet);

    // Malformed status lines rejected.
    EXPECT_EQ(charon::http::parse_response(as_bytes("HTTP/1.1 20\r\n\r\n")).err(),
              charon::core::error::malformed_packet);
    EXPECT_EQ(charon::http::parse_response(as_bytes("HTTP/1.1 2000 OK\r\n\r\n")).err(),
              charon::core::error::malformed_packet);

    // Content-Length overflow rejected.
    EXPECT_EQ(
        charon::http::parse_response(as_bytes("HTTP/1.1 200 OK\r\n"
                                              "Content-Length: 9999999999999999999999999\r\n\r\n"))
            .err(),
        charon::core::error::overflow);

    // More than k_max_headers (16) headers returns table_full.
    const std::string_view too_many =
        "HTTP/1.1 200 OK\r\n"
        "H1: v\r\nH2: v\r\nH3: v\r\nH4: v\r\nH5: v\r\nH6: v\r\nH7: v\r\nH8: v\r\n"
        "H9: v\r\nH10: v\r\nH11: v\r\nH12: v\r\nH13: v\r\nH14: v\r\nH15: v\r\nH16: v\r\n"
        "H17: v\r\n\r\n";
    EXPECT_EQ(charon::http::parse_response(as_bytes(too_many)).err(),
              charon::core::error::table_full);
}
