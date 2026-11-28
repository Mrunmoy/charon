// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "fuzz_parsers.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* const data, const size_t size)
{
    const size_t ok_count = charon::fuzz::fuzz_all_parsers(std::span<const uint8_t>(data, size));
    return (ok_count <= charon::fuzz::k_parser_count) ? 0 : 1;
}
