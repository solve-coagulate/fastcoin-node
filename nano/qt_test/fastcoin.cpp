// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/qt/bitcoin_address.hpp>
#include <nano/lib/numbers.hpp>

#include <gtest/gtest.h>

TEST (qt_wallet, fastcoin_burn_address_available_without_wallet_discovery)
{
	nano::account account{ 42 };
	EXPECT_TRUE (nano_qt::bitcoin_burn_address ("mainnet", account.bytes).starts_with ("bc1"));
	EXPECT_TRUE (nano_qt::bitcoin_burn_address ("testnet4", account.bytes).starts_with ("tb1"));
	EXPECT_TRUE (nano_qt::bitcoin_burn_address ("regtest", account.bytes).starts_with ("bcrt1"));
}
