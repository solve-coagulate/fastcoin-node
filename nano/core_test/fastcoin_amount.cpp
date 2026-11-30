// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/secure/fastcoin_amount.hpp>

#include <gtest/gtest.h>

#include <limits>

TEST (fastcoin_amount, satoshi_conversion)
{
	constexpr nano::uint128_t raw_per_satoshi = nano::uint128_t{ 10'000'000'000'000'000'000ULL } * 1'000;
	auto one_sat = nano::fastcoin::amount_from_satoshis (1);
	auto quarter_coin = nano::fastcoin::amount_from_satoshis (25'000'000);
	auto one_coin = nano::fastcoin::amount_from_satoshis (100'000'000);
	ASSERT_TRUE (one_sat);
	ASSERT_TRUE (quarter_coin);
	ASSERT_TRUE (one_coin);
	ASSERT_EQ (nano::amount{ raw_per_satoshi }, *one_sat);
	ASSERT_EQ (nano::amount{ nano::uint128_t{ 25'000'000 } * raw_per_satoshi }, *quarter_coin);
	ASSERT_EQ (nano::amount{ nano::uint128_t{ 100'000'000 } * raw_per_satoshi }, *one_coin);
}

TEST (fastcoin_amount, rejects_zero_and_values_above_bitcoin_supply)
{
	ASSERT_FALSE (nano::fastcoin::amount_from_satoshis (0));
	ASSERT_FALSE (nano::fastcoin::amount_from_satoshis (nano::fastcoin::max_bitcoin_satoshis + 1));
	ASSERT_TRUE (nano::fastcoin::amount_from_satoshis (nano::fastcoin::max_bitcoin_satoshis));

	auto const maximum = nano::fastcoin::amount_from_satoshis (nano::fastcoin::max_bitcoin_satoshis);
	ASSERT_EQ (nano::uint128_t{ nano::fastcoin::max_bitcoin_satoshis } * (nano::uint128_t{ 10'000'000'000'000'000'000ULL } * 1'000),
		maximum->number ());
	ASSERT_LT (maximum->number (), std::numeric_limits<nano::uint128_t>::max ());
}
