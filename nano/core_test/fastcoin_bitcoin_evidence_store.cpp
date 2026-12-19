#include <nano/lib/numbers.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_evidence.hpp>
#include <nano/store/ledger_store.hpp>
#include <nano/test_common/make_store.hpp>

#include <gtest/gtest.h>

#include <filesystem>
#include <string>

namespace
{
std::filesystem::path test_store_path ()
{
	static uint64_t sequence{};
	return std::filesystem::path{ "build/fastcoin-pending-evidence-" + std::to_string (nano::seconds_since_epoch ()) + "-" + std::to_string (sequence++) };
}

nano::store::ledger::fastcoin_bitcoin_evidence sample_evidence (uint8_t genesis_byte, uint8_t txid_byte)
{
	nano::store::ledger::fastcoin_bitcoin_evidence evidence;
	evidence.bitcoin_genesis.fill (genesis_byte);
	evidence.txid.fill (txid_byte);
	evidence.raw_transaction = { 0x02, 0x00, 0x00, 0x00, 0x01 };
	evidence.inclusion_height = 12345;
	evidence.inclusion_block_hash.fill (0x33);
	nano::bitcoin::hash_bytes first{};
	first.fill (0x44);
	nano::bitcoin::hash_bytes second{};
	second.fill (0x55);
	evidence.merkle_branch = { first, second };
	evidence.transaction_position = 7;
	return evidence;
}
}

TEST (fastcoin_bitcoin_evidence_store, round_trip_replace_and_delete)
{
	auto store = nano::test::make_store ();
	auto evidence = sample_evidence (0x11, 0x22);
	{
		auto tx = store->tx_begin_write ();
		store->fastcoin_bitcoin_evidence.put (tx, evidence);
	}
	{
		auto tx = store->tx_begin_read ();
		EXPECT_EQ (store->fastcoin_bitcoin_evidence.get (tx, evidence.bitcoin_genesis, evidence.txid), evidence);
		EXPECT_FALSE (store->fastcoin_bitcoin_evidence.get (tx, sample_evidence (0x12, 0x22).bitcoin_genesis, evidence.txid));
	}

	evidence.inclusion_height++;
	{
		auto tx = store->tx_begin_write ();
		store->fastcoin_bitcoin_evidence.put (tx, evidence);
	}
	{
		auto tx = store->tx_begin_read ();
		EXPECT_EQ (store->fastcoin_bitcoin_evidence.get (tx, evidence.bitcoin_genesis, evidence.txid), evidence);
	}
	{
		auto tx = store->tx_begin_write ();
		EXPECT_TRUE (store->fastcoin_bitcoin_evidence.del (tx, evidence.bitcoin_genesis, evidence.txid));
		EXPECT_FALSE (store->fastcoin_bitcoin_evidence.del (tx, evidence.bitcoin_genesis, evidence.txid));
	}
	{
		auto tx = store->tx_begin_read ();
		EXPECT_FALSE (store->fastcoin_bitcoin_evidence.get (tx, evidence.bitcoin_genesis, evidence.txid));
	}
}

TEST (fastcoin_bitcoin_evidence_store, rejects_invalid_record_bounds)
{
	auto store = nano::test::make_store ();
	auto evidence = sample_evidence (0x11, 0x22);
	evidence.raw_transaction.clear ();
	auto tx = store->tx_begin_write ();
	EXPECT_THROW (store->fastcoin_bitcoin_evidence.put (tx, evidence), std::invalid_argument);
}

TEST (fastcoin_bitcoin_evidence_store, retains_and_deletes_each_inclusion_independently)
{
	auto store = nano::test::make_store (test_store_path ());
	auto first = sample_evidence (0x11, 0x22);
	auto second = first;
	second.inclusion_height++;
	second.inclusion_block_hash.fill (0x66);
	{
		auto tx = store->tx_begin_write ();
		store->fastcoin_bitcoin_evidence.put (tx, first);
		store->fastcoin_bitcoin_evidence.put (tx, second);
	}
	{
		auto tx = store->tx_begin_read ();
		auto const all = store->fastcoin_bitcoin_evidence.get_all (tx, first.bitcoin_genesis, first.txid);
		ASSERT_EQ (all.size (), 2);
		EXPECT_TRUE (store->fastcoin_bitcoin_evidence.get_for_inclusion (tx, first.bitcoin_genesis, first.txid, first.inclusion_block_hash) == first);
		EXPECT_TRUE (store->fastcoin_bitcoin_evidence.get_for_inclusion (tx, second.bitcoin_genesis, second.txid, second.inclusion_block_hash) == second);
	}
	{
		auto tx = store->tx_begin_write ();
		EXPECT_TRUE (store->fastcoin_bitcoin_evidence.del_inclusion (tx, first.bitcoin_genesis, first.txid, first.inclusion_block_hash));
	}
	{
		auto tx = store->tx_begin_read ();
		auto const all = store->fastcoin_bitcoin_evidence.get_all (tx, first.bitcoin_genesis, first.txid);
		ASSERT_EQ (all.size (), 1);
		EXPECT_EQ (all.front (), second);
	}
}

TEST (fastcoin_pending_bitcoin_evidence, duplicate_preserves_arrival_time)
{
	auto store = nano::test::make_store (test_store_path ());
	auto first = sample_evidence (0x11, 0x21);
	first.received_at = 10;
	auto duplicate = first;
	duplicate.received_at = 100;
	auto tx = store->tx_begin_write ();
	ASSERT_TRUE (store->fastcoin_pending_bitcoin_evidence.put_if_capacity (tx, first, 2));
	ASSERT_TRUE (store->fastcoin_pending_bitcoin_evidence.put_if_capacity (tx, duplicate, 2));
	auto const stored = store->fastcoin_pending_bitcoin_evidence.get_for_inclusion (tx, first.bitcoin_genesis, first.txid, first.inclusion_block_hash);
	ASSERT_TRUE (stored);
	EXPECT_EQ (stored->received_at, first.received_at);
}

TEST (fastcoin_pending_bitcoin_evidence, evicts_oldest_record_when_full)
{
	auto store = nano::test::make_store (test_store_path ());
	auto oldest = sample_evidence (0x11, 0x21);
	oldest.received_at = 10;
	auto middle = sample_evidence (0x11, 0x22);
	middle.received_at = 20;
	auto newest = sample_evidence (0x11, 0x23);
	newest.received_at = 30;
	{
		auto tx = store->tx_begin_write ();
		ASSERT_TRUE (store->fastcoin_pending_bitcoin_evidence.put_if_capacity (tx, oldest, 2));
		ASSERT_TRUE (store->fastcoin_pending_bitcoin_evidence.put_if_capacity (tx, middle, 2));
		std::optional<nano::store::ledger::fastcoin_bitcoin_evidence> evicted;
		ASSERT_TRUE (store->fastcoin_pending_bitcoin_evidence.put_if_capacity (tx, newest, 2, &evicted));
		ASSERT_TRUE (evicted);
		EXPECT_EQ (evicted->txid, oldest.txid);
	}
	{
		auto tx = store->tx_begin_read ();
		EXPECT_FALSE (store->fastcoin_pending_bitcoin_evidence.get (tx, oldest.bitcoin_genesis, oldest.txid));
		EXPECT_TRUE (store->fastcoin_pending_bitcoin_evidence.get (tx, middle.bitcoin_genesis, middle.txid));
		EXPECT_TRUE (store->fastcoin_pending_bitcoin_evidence.get (tx, newest.bitcoin_genesis, newest.txid));
		EXPECT_EQ (store->fastcoin_pending_bitcoin_evidence.count (tx), 2);
	}
}

TEST (fastcoin_pending_bitcoin_evidence, evicts_one_inclusion_without_deleting_its_sibling)
{
	auto store = nano::test::make_store (test_store_path ());
	auto first = sample_evidence (0x11, 0x21);
	first.received_at = 10;
	auto second = first;
	second.inclusion_block_hash.fill (0x66);
	second.received_at = 20;
	{
		auto tx = store->tx_begin_write ();
		ASSERT_TRUE (store->fastcoin_pending_bitcoin_evidence.put_if_capacity (tx, first, 1));
		std::optional<nano::store::ledger::fastcoin_bitcoin_evidence> evicted;
		ASSERT_TRUE (store->fastcoin_pending_bitcoin_evidence.put_if_capacity (tx, second, 1, &evicted));
		ASSERT_TRUE (evicted);
		EXPECT_EQ (evicted->inclusion_block_hash, first.inclusion_block_hash);
	}
	{
		auto tx = store->tx_begin_read ();
		EXPECT_FALSE (store->fastcoin_pending_bitcoin_evidence.get_for_inclusion (tx, first.bitcoin_genesis, first.txid, first.inclusion_block_hash));
		EXPECT_EQ (store->fastcoin_pending_bitcoin_evidence.get_for_inclusion (tx, second.bitcoin_genesis, second.txid, second.inclusion_block_hash), second);
	}
}

TEST (fastcoin_bitcoin_peer_replay, suppresses_replays_until_expiry_and_is_bounded)
{
	auto const path = test_store_path ();
	auto store = nano::test::make_store (path);
	auto first = sample_evidence (0x11, 0x21);
	auto second = sample_evidence (0x11, 0x22);
	{
		auto tx = store->tx_begin_write ();
		EXPECT_TRUE (store->fastcoin_bitcoin_peer_replay.try_record (tx, first.bitcoin_genesis, first.txid, 100, 50, 1));
		EXPECT_FALSE (store->fastcoin_bitcoin_peer_replay.try_record (tx, first.bitcoin_genesis, first.txid, 120, 50, 1));
	}
	store.reset ();
	store = nano::test::make_store (path);
	{
		auto tx = store->tx_begin_write ();
		EXPECT_FALSE (store->fastcoin_bitcoin_peer_replay.try_record (tx, first.bitcoin_genesis, first.txid, 120, 50, 1));
		EXPECT_FALSE (store->fastcoin_bitcoin_peer_replay.try_record (tx, first.bitcoin_genesis, first.txid, 120, 50, 10, 1)); // Legacy candidate replay key
	}
	{
		auto tx = store->tx_begin_write ();
		EXPECT_TRUE (store->fastcoin_bitcoin_peer_replay.try_record (tx, second.bitcoin_genesis, second.txid, 130, 50, 1));
	}
	{
		auto tx = store->tx_begin_write ();
		EXPECT_TRUE (store->fastcoin_bitcoin_peer_replay.try_record (tx, first.bitcoin_genesis, first.txid, 151, 50, 1));
		EXPECT_TRUE (store->fastcoin_bitcoin_peer_replay.try_record (tx, second.bitcoin_genesis, second.txid, 151, 50, 1));
	}
}

TEST (fastcoin_bitcoin_peer_replay, candidate_and_spend_alert_replays_are_scoped_separately)
{
	auto store = nano::test::make_store (test_store_path ());
	auto evidence = sample_evidence (0x11, 0x22);
	auto tx = store->tx_begin_write ();
	EXPECT_TRUE (store->fastcoin_bitcoin_peer_replay.try_record (tx, evidence.bitcoin_genesis, evidence.txid, 100, 50, 10, 1));
	EXPECT_TRUE (store->fastcoin_bitcoin_peer_replay.try_record (tx, evidence.bitcoin_genesis, evidence.txid, 100, 50, 10, 2));
	EXPECT_FALSE (store->fastcoin_bitcoin_peer_replay.try_record (tx, evidence.bitcoin_genesis, evidence.txid, 120, 50, 10, 1));
	EXPECT_FALSE (store->fastcoin_bitcoin_peer_replay.try_record (tx, evidence.bitcoin_genesis, evidence.txid, 120, 50, 10, 2));
}
