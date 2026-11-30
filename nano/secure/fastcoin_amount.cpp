// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/secure/fastcoin_amount.hpp>

#include <limits>

namespace nano::fastcoin
{
std::optional<nano::amount> amount_from_satoshis (uint64_t satoshis) noexcept
{
	if (satoshis == 0 || satoshis > max_bitcoin_satoshis)
	{
		return std::nullopt;
	}

	// 10^22 raw/satoshi, formed without an out-of-range integer literal.
	constexpr nano::uint128_t raw_per_satoshi = nano::uint128_t{ 10'000'000'000'000'000'000ULL } * 1'000;
	auto const wide_satoshis = nano::uint128_t{ satoshis };
	auto const max_raw = std::numeric_limits<nano::uint128_t>::max ();
	if (wide_satoshis > max_raw / raw_per_satoshi)
	{
		return std::nullopt;
	}

	return nano::amount{ wide_satoshis * raw_per_satoshi };
}
}
