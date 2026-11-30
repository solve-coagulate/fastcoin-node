// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#pragma once

#include <cstdint>
#include <optional>

#include <nano/lib/numbers.hpp>

namespace nano::fastcoin
{
// Bitcoin's maximum monetary supply, expressed in satoshis.
constexpr uint64_t max_bitcoin_satoshis = 21'000'000ULL * 100'000'000ULL;

/** Convert a positive Bitcoin output value to Nano raw units at exactly 1 FAST / BTC.
 * Values beyond Bitcoin's 21-million-BTC supply bound are rejected. */
std::optional<nano::amount> amount_from_satoshis (uint64_t satoshis) noexcept;
}
