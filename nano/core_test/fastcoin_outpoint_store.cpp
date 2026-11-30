#include <nano/store/ledger/fastcoin_outpoint.hpp>
#include <nano/store/ledger_store.hpp>
#include <nano/test_common/make_store.hpp>

#include <gtest/gtest.h>

namespace
{
nano::store::ledger::fastcoin_outpoint_key sample_key (uint8_t genesis_byte, uint8_t txid_byte, uint32_t vout)
{
	nano::store::ledger::fastcoin_outpoint_key key;
	key.bitcoin_genesis.fill (genesis_byte);
	key.txid.fill (txid_byte);
	key.vout = vout;
	return key;
}

nano::store::ledger::fastcoin_outpoint_info sample_info (uint64_t claim, uint64_t account, uint64_t amount)
{
	return { nano::block_hash{ claim }, nano::account{ account }, nano::amount{ amount } };
}
}

TEST (fastcoin_outpoint_store, unique_key_round_trip_and_total)
{
	auto store = nano::test::make_store ();
	auto const key = sample_key (0x11, 0x22, 3);
	auto const info = sample_info (100, 200, 1234);

	{
		auto tx = store->tx_begin_write ();
		EXPECT_TRUE (store->fastcoin_outpoint.put (tx, key, info));
		EXPECT_FALSE (store->fastcoin_outpoint.put (tx, key, sample_info (101, 201, 1)));
		EXPECT_TRUE (store->fastcoin_outpoint.put (tx, sample_key (0x11, 0x23, 0), info)); // Second output in the same claim.
		EXPECT_TRUE (store->fastcoin_outpoint.put (tx, sample_key (0x12, 0x22, 3), sample_info (102, 202, 2000)));
		EXPECT_TRUE (store->fastcoin_outpoint.put (tx, sample_key (0x11, 0x22, 4), sample_info (103, 203, 3000)));
	}

	auto tx = store->tx_begin_read ();
	EXPECT_TRUE (store->fastcoin_outpoint.exists (tx, key));
	EXPECT_EQ (store->fastcoin_outpoint.total_issued (tx), nano::amount{ 7468 });
	auto claims = store->fastcoin_outpoint.claims (tx);
	ASSERT_EQ (claims.size (), 3);
	EXPECT_EQ (claims[0].claim_block, nano::block_hash{ 100 });
	EXPECT_EQ (claims[1].claim_block, nano::block_hash{ 102 });
	EXPECT_EQ (claims[2].claim_block, nano::block_hash{ 103 });
	EXPECT_EQ (store->fastcoin_outpoint.for_claim_block (tx, info.claim_block).size (), 2);
}

TEST (fastcoin_outpoint_store, delete_reflects_in_transaction_scoped_total)
{
	auto store = nano::test::make_store ();
	auto const first = sample_key (0x31, 0x41, 0);
	auto const second = sample_key (0x31, 0x41, 1);
	{
		auto tx = store->tx_begin_write ();
		ASSERT_TRUE (store->fastcoin_outpoint.put (tx, first, sample_info (1, 2, 10)));
		ASSERT_TRUE (store->fastcoin_outpoint.put (tx, second, sample_info (3, 4, 25)));
	}
	{
		auto tx = store->tx_begin_write ();
		EXPECT_TRUE (store->fastcoin_outpoint.del (tx, first));
		EXPECT_FALSE (store->fastcoin_outpoint.del (tx, first));
	}
	auto tx = store->tx_begin_read ();
	EXPECT_FALSE (store->fastcoin_outpoint.exists (tx, first));
	EXPECT_EQ (store->fastcoin_outpoint.total_issued (tx), nano::amount{ 25 });
}

TEST (fastcoin_outpoint_store, claim_index_and_supply_persist_and_follow_rollback_deletion)
{
	auto store = nano::test::make_store ();
	auto key = sample_key (0x51, 0x61, 2);
	auto info = sample_info (11, 22, 77);
	{
		auto tx = store->tx_begin_write ();
		ASSERT_TRUE (store->fastcoin_outpoint.put (tx, key, info));
		EXPECT_EQ (store->fastcoin_outpoint.total_issued (tx), nano::amount{ 77 });
		EXPECT_EQ (store->fastcoin_outpoint.for_claim_block (tx, info.claim_block).size (), 1);
	}
	{
		auto tx = store->tx_begin_read ();
		EXPECT_TRUE (store->fastcoin_outpoint.exists (tx, key));
		EXPECT_EQ (store->fastcoin_outpoint.total_issued (tx), nano::amount{ 77 });
		EXPECT_EQ (store->fastcoin_outpoint.for_claim_block (tx, info.claim_block).size (), 1);
	}
	{
		auto tx = store->tx_begin_write ();
		ASSERT_TRUE (store->fastcoin_outpoint.del (tx, key));
		EXPECT_EQ (store->fastcoin_outpoint.total_issued (tx), nano::amount{});
		EXPECT_TRUE (store->fastcoin_outpoint.for_claim_block (tx, info.claim_block).empty ());
	}
	auto tx = store->tx_begin_read ();
	EXPECT_FALSE (store->fastcoin_outpoint.exists (tx, key));
	EXPECT_EQ (store->fastcoin_outpoint.total_issued (tx), nano::amount{});
	EXPECT_TRUE (store->fastcoin_outpoint.for_claim_block (tx, info.claim_block).empty ());
}
