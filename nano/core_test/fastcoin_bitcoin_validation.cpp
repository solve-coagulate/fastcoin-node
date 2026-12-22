// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/lib/keypair.hpp>
#include <nano/lib/numbers.hpp>
#include <nano/node/fastcoin_bitcoin_service.hpp>
#include <nano/node/fastcoin_bitcoin_validation.hpp>
#include <nano/secure/account_info.hpp>
#include <nano/secure/fastcoin_amount.hpp>
#include <nano/store/ledger/account.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_candidate.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_evidence.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_header.hpp>
#include <nano/test_common/make_store.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include <cryptopp/sha.h>

namespace
{
using header_record = nano::store::ledger::fastcoin_bitcoin_header;
using raw_header = nano::store::ledger::fastcoin_bitcoin_raw_header;
using hash_bytes = nano::bitcoin::hash_bytes;

std::filesystem::path test_store_path ()
{
	static uint64_t sequence{};
	return std::filesystem::path{ "build/fastcoin-bitcoin-validation-" + std::to_string (nano::seconds_since_epoch ()) + "-" + std::to_string (sequence++) };
}

class canned_claim_source final : public nano::fastcoin::claim_verifier
{
public:
	explicit canned_claim_source (nano::fastcoin::claim_verification_status status_a) :
		status{ status_a }
	{
	}

	nano::fastcoin::state_claim_verification_result verify_state_claim (nano::account const &, nano::link const & link) const override
	{
		++calls;
		nano::fastcoin::state_claim_verification_result result;
		result.status = status;
		result.bitcoin_genesis = nano::fastcoin::bitcoin_genesis ("regtest");
		std::reverse_copy (link.bytes.begin (), link.bytes.end (), result.txid.begin ());
		result.outputs.push_back ({ 0, *nano::fastcoin::amount_from_satoshis (999) });
		return result;
	}

	nano::fastcoin::claim_verification_status status;
	mutable unsigned calls{};
};

class evidence_claim_source final : public nano::fastcoin::claim_verifier
{
public:
	evidence_claim_source (nano::store::ledger_store & store_a, nano::store::ledger::fastcoin_bitcoin_evidence evidence_a) :
		store{ store_a },
		evidence{ std::move (evidence_a) }
	{
	}

	nano::fastcoin::state_claim_verification_result verify_state_claim (nano::account const &, nano::link const &) const override
	{
		++calls;
		auto txn = store.tx_begin_write ();
		store.fastcoin_bitcoin_evidence.put (txn, evidence);
		nano::fastcoin::state_claim_verification_result result;
		result.status = nano::fastcoin::claim_verification_status::invalid; // Provider verdict must not override its proof data.
		return result;
	}

	nano::store::ledger_store & store;
	nano::store::ledger::fastcoin_bitcoin_evidence evidence;
	mutable unsigned calls{};
};

void write_le32 (uint8_t * destination, uint32_t value)
{
	for (size_t i = 0; i < 4; ++i)
		destination[i] = static_cast<uint8_t> (value >> (8 * i));
}

void write_le64 (std::vector<uint8_t> & destination, uint64_t value)
{
	for (size_t i = 0; i < 8; ++i)
		destination.push_back (static_cast<uint8_t> (value >> (8 * i)));
}

bool meets_target (hash_bytes const & hash, uint32_t bits)
{
	auto const exponent = bits >> 24;
	auto const mantissa = bits & 0x007fffff;
	if ((bits & 0x00800000) != 0 || mantissa == 0 || exponent < 3 || exponent > 32)
		return false;
	std::array<uint8_t, 32> target{};
	for (size_t i = 0; i < 3; ++i)
		target[exponent - 3 + i] = static_cast<uint8_t> (mantissa >> (8 * i));
	for (size_t i = hash.size (); i > 0; --i)
	{
		if (hash[i - 1] != target[i - 1])
			return hash[i - 1] < target[i - 1];
	}
	return true;
}

hash_bytes hash_from_display (std::string const & display)
{
	EXPECT_EQ (display.size (), 64);
	hash_bytes result{};
	auto nibble = [] (char c) -> uint8_t {
		if (c >= '0' && c <= '9')
			return static_cast<uint8_t> (c - '0');
		if (c >= 'a' && c <= 'f')
			return static_cast<uint8_t> (c - 'a' + 10);
		if (c >= 'A' && c <= 'F')
			return static_cast<uint8_t> (c - 'A' + 10);
		return 0;
	};
	for (size_t i = 0; i < result.size (); ++i)
		result[result.size () - 1 - i] = static_cast<uint8_t> ((nibble (display[2 * i]) << 4) | nibble (display[2 * i + 1]));
	return result;
}

hash_bytes merkle_parent (hash_bytes const & left, hash_bytes const & right)
{
	std::array<uint8_t, 64> pair{};
	std::copy (left.begin (), left.end (), pair.begin ());
	std::copy (right.begin (), right.end (), pair.begin () + 32);
	std::array<uint8_t, CryptoPP::SHA256::DIGESTSIZE> first{};
	hash_bytes result{};
	CryptoPP::SHA256{}.CalculateDigest (first.data (), pair.data (), pair.size ());
	CryptoPP::SHA256{}.CalculateDigest (result.data (), first.data (), first.size ());
	return result;
}

raw_header regtest_genesis_raw ()
{
	raw_header raw{};
	write_le32 (raw.data (), 1);
	auto const merkle_root = hash_from_display ("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
	std::copy (merkle_root.begin (), merkle_root.end (), raw.begin () + 36);
	write_le32 (raw.data () + 68, 1'296'688'602);
	write_le32 (raw.data () + 72, 0x207fffff);
	write_le32 (raw.data () + 76, 2);
	return raw;
}

header_record regtest_genesis ()
{
	auto const raw = regtest_genesis_raw ();
	auto const hash = nano::store::ledger::fastcoin_bitcoin_header_hash (raw);
	return { nano::fastcoin::bitcoin_genesis ("regtest"), hash, 0, raw };
}

header_record mine_regtest_header (hash_bytes const & genesis, uint32_t height, hash_bytes const & parent,
hash_bytes const & merkle_root, uint32_t timestamp, uint32_t version = 4, uint32_t bits = 0x207fffff)
{
	raw_header raw{};
	write_le32 (raw.data (), version);
	std::copy (parent.begin (), parent.end (), raw.begin () + 4);
	std::copy (merkle_root.begin (), merkle_root.end (), raw.begin () + 36);
	write_le32 (raw.data () + 68, timestamp);
	write_le32 (raw.data () + 72, bits);
	for (uint32_t nonce = 0; nonce < 1'000'000; ++nonce)
	{
		write_le32 (raw.data () + 76, nonce);
		auto const hash = nano::store::ledger::fastcoin_bitcoin_header_hash (raw);
		if (meets_target (hash, bits))
			return { genesis, hash, height, raw };
	}
	ADD_FAILURE () << "failed to mine an easy regtest header";
	return {};
}

void add_regtest_genesis (nano::store::ledger_store & store, nano::store::write_transaction const & txn, header_record const & genesis)
{
	EXPECT_EQ (genesis.hash, genesis.bitcoin_genesis);
	EXPECT_EQ (nano::fastcoin::validate_bitcoin_header (store, txn, "regtest", genesis.bitcoin_genesis, genesis), nano::fastcoin::bitcoin_header_result::valid);
}

std::vector<uint8_t> make_burn_transaction (nano::account const & account, uint64_t op0_satoshis = 1, uint64_t op_return_satoshis = 2)
{
	std::vector<uint8_t> raw;
	raw.insert (raw.end (), { 2, 0, 0, 0 }); // version
	raw.push_back (1); // one input
	raw.insert (raw.end (), 32, 0); // previous txid
	raw.insert (raw.end (), { 0xff, 0xff, 0xff, 0xff }); // previous output index
	raw.push_back (0); // empty scriptSig
	raw.insert (raw.end (), { 0xff, 0xff, 0xff, 0xff }); // sequence
	raw.push_back (2); // two outputs
	for (auto const [value, opcode] : { std::pair<uint64_t, uint8_t>{ op0_satoshis, 0 }, { op_return_satoshis, 0x6a } })
	{
		write_le64 (raw, value);
		raw.push_back (34);
		raw.push_back (opcode);
		raw.push_back (32);
		raw.insert (raw.end (), account.bytes.begin (), account.bytes.end ());
	}
	raw.insert (raw.end (), { 0, 0, 0, 0 }); // lock time
	return raw;
}

TEST (fastcoin_bitcoin_evidence_validation, zero_value_outputs_are_not_claimable_and_purge_from_persisted_records)
{
	auto store = nano::test::make_store (test_store_path ());
	auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	nano::keypair owner;
	nano::keypair another_owner;
	auto const zero_raw = make_burn_transaction (owner.pub, 0, 0);
	auto const positive_raw = make_burn_transaction (owner.pub, 1, 2);
	auto const mixed_raw = make_burn_transaction (owner.pub, 0, 2);
	hash_bytes zero_txid{};
	hash_bytes positive_txid{};
	hash_bytes mixed_txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> zero_outputs;
	std::vector<nano::fastcoin::bitcoin_transaction_output> positive_outputs;
	std::vector<nano::fastcoin::bitcoin_transaction_output> mixed_outputs;
	std::vector<nano::fastcoin::bitcoin_transaction_output> other_account_outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (zero_raw, zero_txid, zero_outputs));
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (positive_raw, positive_txid, positive_outputs));
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (mixed_raw, mixed_txid, mixed_outputs));
	auto const other_account_raw = make_burn_transaction (another_owner.pub, 3, 4);
	hash_bytes other_account_txid{};
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (other_account_raw, other_account_txid, other_account_outputs));
	EXPECT_FALSE (nano::fastcoin::has_valid_claim_outputs (zero_outputs, owner.pub));
	EXPECT_TRUE (nano::fastcoin::has_valid_claim_outputs (positive_outputs, owner.pub));
	EXPECT_TRUE (nano::fastcoin::has_valid_claim_outputs (mixed_outputs, owner.pub));
	EXPECT_FALSE (nano::fastcoin::has_valid_claim_outputs (positive_outputs, another_owner.pub));
	auto combined_outputs = mixed_outputs;
	combined_outputs.insert (combined_outputs.end (), other_account_outputs.begin (), other_account_outputs.end ());
	auto const totals = nano::fastcoin::claimable_output_totals (combined_outputs);
	ASSERT_EQ (totals.size (), 2);
	EXPECT_EQ (totals.at (owner.pub), 2);
	EXPECT_EQ (totals.at (another_owner.pub), 7);

	nano::store::ledger::fastcoin_bitcoin_evidence zero_evidence;
	zero_evidence.bitcoin_genesis = genesis;
	zero_evidence.txid = zero_txid;
	zero_evidence.raw_transaction = zero_raw;
	zero_evidence.inclusion_height = 1;
	zero_evidence.inclusion_block_hash[0] = 1;
	nano::store::ledger::fastcoin_bitcoin_evidence positive_evidence;
	positive_evidence.bitcoin_genesis = genesis;
	positive_evidence.txid = positive_txid;
	positive_evidence.raw_transaction = positive_raw;
	positive_evidence.inclusion_height = 1;
	positive_evidence.inclusion_block_hash[0] = 2;
	auto mixed_evidence = positive_evidence;
	mixed_evidence.txid = mixed_txid;
	mixed_evidence.raw_transaction = mixed_raw;
	mixed_evidence.inclusion_block_hash[0] = 3;
	{
		auto write = store->tx_begin_write ();
		store->fastcoin_bitcoin_candidate.put (write, { genesis, owner.pub, zero_txid, zero_raw }, 100);
		store->fastcoin_bitcoin_candidate.put (write, { genesis, owner.pub, positive_txid, positive_raw }, 100);
		store->fastcoin_bitcoin_candidate.put (write, { genesis, owner.pub, mixed_txid, mixed_raw }, 100);
		store->fastcoin_bitcoin_evidence.put (write, zero_evidence);
		store->fastcoin_bitcoin_evidence.put (write, positive_evidence);
		store->fastcoin_bitcoin_evidence.put (write, mixed_evidence);
		store->fastcoin_pending_bitcoin_evidence.put (write, zero_evidence);
		store->fastcoin_pending_bitcoin_evidence.put (write, positive_evidence);
		store->fastcoin_pending_bitcoin_evidence.put (write, mixed_evidence);
		write.commit ();
	}

	EXPECT_TRUE (nano::fastcoin::purge_unclaimable_bitcoin_records (*store));
	{
		auto read = store->tx_begin_read ();
		EXPECT_FALSE (store->fastcoin_bitcoin_candidate.get (read, genesis, owner.pub, zero_txid));
		EXPECT_TRUE (store->fastcoin_bitcoin_candidate.get (read, genesis, owner.pub, positive_txid));
		EXPECT_TRUE (store->fastcoin_bitcoin_candidate.get (read, genesis, owner.pub, mixed_txid));
		EXPECT_FALSE (store->fastcoin_bitcoin_evidence.get_for_inclusion (read, genesis, zero_txid, zero_evidence.inclusion_block_hash));
		EXPECT_TRUE (store->fastcoin_bitcoin_evidence.get_for_inclusion (read, genesis, positive_txid, positive_evidence.inclusion_block_hash));
		EXPECT_TRUE (store->fastcoin_bitcoin_evidence.get_for_inclusion (read, genesis, mixed_txid, mixed_evidence.inclusion_block_hash));
		EXPECT_FALSE (store->fastcoin_pending_bitcoin_evidence.get_for_inclusion (read, genesis, zero_txid, zero_evidence.inclusion_block_hash));
		EXPECT_TRUE (store->fastcoin_pending_bitcoin_evidence.get_for_inclusion (read, genesis, positive_txid, positive_evidence.inclusion_block_hash));
		EXPECT_TRUE (store->fastcoin_pending_bitcoin_evidence.get_for_inclusion (read, genesis, mixed_txid, mixed_evidence.inclusion_block_hash));
	}
	EXPECT_FALSE (nano::fastcoin::purge_unclaimable_bitcoin_records (*store));
}

std::vector<uint8_t> add_witness (std::vector<uint8_t> const & legacy)
{
	std::vector<uint8_t> result;
	result.insert (result.end (), legacy.begin (), legacy.begin () + 4);
	result.insert (result.end (), { 0, 1 }); // SegWit marker and flag
	result.insert (result.end (), legacy.begin () + 4, legacy.end () - 4);
	result.insert (result.end (), { 1, 1, 0x42 }); // one witness item containing one byte
	result.insert (result.end (), legacy.end () - 4, legacy.end ());
	return result;
}

}

TEST (fastcoin_bitcoin_header_validation, peer_batch_publishes_only_valid_prefix)
{
	auto store = nano::test::make_store (test_store_path ());
	auto const genesis = regtest_genesis ();
	auto const child = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, {}, 1'296'689'202);
	auto invalid = mine_regtest_header (genesis.bitcoin_genesis, 2, child.hash, {}, 1'296'689'802, 3);
	{
		auto txn = store->tx_begin_write ();
		add_regtest_genesis (*store, txn, genesis);
		store->fastcoin_bitcoin_header.set_tip (txn, genesis.bitcoin_genesis, { genesis.hash, 0 });
		store->fastcoin_bitcoin_header.set_active (txn, genesis.bitcoin_genesis, 0, genesis.hash);
	}
	{
		auto txn = store->tx_begin_write ();
		std::vector<header_record> batch{ child, invalid };
		EXPECT_FALSE (nano::fastcoin::apply_peer_bitcoin_headers (*store, txn, "regtest", genesis.bitcoin_genesis, genesis.hash, batch));
	}
	{
		auto txn = store->tx_begin_read ();
		auto const tip = store->fastcoin_bitcoin_header.tip (txn, genesis.bitcoin_genesis);
		ASSERT_TRUE (tip);
		EXPECT_EQ (tip->height, 1);
		EXPECT_EQ (tip->hash, child.hash);
		EXPECT_EQ (store->fastcoin_bitcoin_header.active_hash (txn, genesis.bitcoin_genesis, 1), child.hash);
		EXPECT_FALSE (store->fastcoin_bitcoin_header.get (txn, genesis.bitcoin_genesis, invalid.hash));
	}
}

TEST (fastcoin_bitcoin_header_validation, validates_regtest_genesis_and_child_and_tracks_work)
{
	auto store = nano::test::make_store (test_store_path ());
	auto genesis = regtest_genesis ();
	ASSERT_EQ (genesis.hash, genesis.bitcoin_genesis);
	{
		auto txn = store->tx_begin_write ();
		add_regtest_genesis (*store, txn, genesis);
		auto const child = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, {}, 1'296'689'202);
		EXPECT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, child), nano::fastcoin::bitcoin_header_result::valid);
		auto const tip = store->fastcoin_bitcoin_header.best_tip (txn, genesis.bitcoin_genesis);
		ASSERT_TRUE (tip);
		EXPECT_EQ (tip->height, 1);
		EXPECT_EQ (tip->hash, child.hash);
		EXPECT_EQ (store->fastcoin_bitcoin_header.best_active_hash (txn, genesis.bitcoin_genesis, 0), genesis.hash);
		auto const stored_genesis = store->fastcoin_bitcoin_header.get (txn, genesis.bitcoin_genesis, genesis.hash);
		auto const stored_child = store->fastcoin_bitcoin_header.get (txn, genesis.bitcoin_genesis, child.hash);
		ASSERT_TRUE (stored_genesis && stored_genesis->chain_work);
		ASSERT_TRUE (stored_child && stored_child->chain_work);
		EXPECT_GT (*stored_child->chain_work, *stored_genesis->chain_work);
		EXPECT_EQ (store->fastcoin_bitcoin_header.count (txn), 2);
		auto raw_child = child;
		raw_child.hash = {};
		EXPECT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, raw_child), nano::fastcoin::bitcoin_header_result::invalid);
		EXPECT_EQ (nano::fastcoin::validate_raw_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, raw_child), nano::fastcoin::bitcoin_header_result::valid);
		EXPECT_EQ (raw_child.hash, child.hash);
		EXPECT_EQ (store->fastcoin_bitcoin_header.count (txn), 2);
		// Revalidating a stored header must not consume another record.
		EXPECT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, child), nano::fastcoin::bitcoin_header_result::valid);
		EXPECT_EQ (store->fastcoin_bitcoin_header.count (txn), 2);
	}
}

TEST (fastcoin_bitcoin_header_validation, rejects_wrong_version_median_time_and_difficulty)
{
	auto store = nano::test::make_store (test_store_path ());
	auto genesis = regtest_genesis ();
	auto txn = store->tx_begin_write ();
	add_regtest_genesis (*store, txn, genesis);
	auto const wrong_version = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, {}, 1'296'689'202, 3);
	EXPECT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, wrong_version), nano::fastcoin::bitcoin_header_result::invalid);
	auto const wrong_time = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, {}, 1'296'688'602);
	EXPECT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, wrong_time), nano::fastcoin::bitcoin_header_result::invalid);
	auto const wrong_difficulty = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, {}, 1'296'689'202, 4, 0x1f7fffff);
	EXPECT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, wrong_difficulty), nano::fastcoin::bitcoin_header_result::invalid);
	auto wrong_pow = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, {}, 1'296'689'202);
	for (uint32_t nonce = 0; nonce < 1'000'000; ++nonce)
	{
		write_le32 (wrong_pow.raw.data () + 76, nonce);
		wrong_pow.hash = nano::store::ledger::fastcoin_bitcoin_header_hash (wrong_pow.raw);
		if (!meets_target (wrong_pow.hash, 0x207fffff))
			break;
	}
	ASSERT_FALSE (meets_target (wrong_pow.hash, 0x207fffff));
	EXPECT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, wrong_pow), nano::fastcoin::bitcoin_header_result::invalid);
	auto const future_time = static_cast<uint32_t> (std::time (nullptr) + 3 * 60 * 60);
	auto const future = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, {}, future_time);
	EXPECT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, future), nano::fastcoin::bitcoin_header_result::invalid);
}

TEST (fastcoin_bitcoin_header_validation, selects_more_working_fork_and_reorganizes)
{
	auto store = nano::test::make_store (test_store_path ());
	auto genesis = regtest_genesis ();
	auto txn = store->tx_begin_write ();
	add_regtest_genesis (*store, txn, genesis);
	auto const first = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, {}, 1'296'689'202);
	auto const fork = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, hash_from_display ("0000000000000000000000000000000000000000000000000000000000000001"), 1'296'689'202);
	ASSERT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, first), nano::fastcoin::bitcoin_header_result::valid);
	ASSERT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, fork), nano::fastcoin::bitcoin_header_result::valid);
	auto const fork_child = mine_regtest_header (genesis.bitcoin_genesis, 2, fork.hash, {}, 1'296'689'802);
	ASSERT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, fork_child), nano::fastcoin::bitcoin_header_result::valid);
	EXPECT_EQ (store->fastcoin_bitcoin_header.best_active_hash (txn, genesis.bitcoin_genesis, 1), fork.hash);
	EXPECT_EQ (store->fastcoin_bitcoin_header.best_active_hash (txn, genesis.bitcoin_genesis, 2), fork_child.hash);
}

TEST (fastcoin_bitcoin_evidence_validation, checks_merkle_proof_maturity_and_burn_outputs)
{
	auto store = nano::test::make_store (test_store_path ());
	nano::keypair owner;
	auto const raw_transaction = make_burn_transaction (owner.pub, 1, 2);
	hash_bytes txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw_transaction, txid, outputs));
	ASSERT_EQ (outputs.size (), 2);

	auto genesis = regtest_genesis ();
	nano::store::ledger::fastcoin_bitcoin_evidence evidence;
	{
		auto txn = store->tx_begin_write ();
		add_regtest_genesis (*store, txn, genesis);
		hash_bytes sibling{};
		sibling[0] = 0x7a;
		auto const inclusion_root = merkle_parent (txid, sibling);
		auto const inclusion = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, inclusion_root, 1'296'689'202);
		ASSERT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, inclusion), nano::fastcoin::bitcoin_header_result::valid);
		auto const extension = mine_regtest_header (genesis.bitcoin_genesis, 2, inclusion.hash, {}, 1'296'689'802);
		ASSERT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, extension), nano::fastcoin::bitcoin_header_result::valid);
		auto const side_fork = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, inclusion_root, 1'296'689'203);
		ASSERT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, side_fork), nano::fastcoin::bitcoin_header_result::valid);

		evidence.bitcoin_genesis = genesis.bitcoin_genesis;
		evidence.txid = txid;
		evidence.raw_transaction = raw_transaction;
		evidence.inclusion_height = 1;
		evidence.inclusion_block_hash = inclusion.hash;
		evidence.transaction_position = 0;
		evidence.merkle_branch = { sibling };
		auto stale_fork_evidence = evidence;
		stale_fork_evidence.inclusion_block_hash = side_fork.hash;
		store->fastcoin_bitcoin_evidence.put (txn, stale_fork_evidence);
		store->fastcoin_bitcoin_evidence.put (txn, evidence);
		EXPECT_EQ (nano::fastcoin::validate_bitcoin_evidence (*store, txn, genesis.bitcoin_genesis, stale_fork_evidence, 1), nano::fastcoin::bitcoin_evidence_result::inactive_chain);
		EXPECT_EQ (nano::fastcoin::validate_bitcoin_evidence (*store, txn, genesis.bitcoin_genesis, evidence, 3), nano::fastcoin::bitcoin_evidence_result::immature);
		EXPECT_EQ (nano::fastcoin::validate_bitcoin_evidence (*store, txn, genesis.bitcoin_genesis, evidence, 2), nano::fastcoin::bitcoin_evidence_result::valid);

		auto wrong_merkle = evidence;
		wrong_merkle.merkle_branch[0][0] ^= 1;
		EXPECT_EQ (nano::fastcoin::validate_bitcoin_evidence (*store, txn, genesis.bitcoin_genesis, wrong_merkle, 1), nano::fastcoin::bitcoin_evidence_result::invalid);
		auto wrong_position = evidence;
		wrong_position.transaction_position = 1;
		EXPECT_EQ (nano::fastcoin::validate_bitcoin_evidence (*store, txn, genesis.bitcoin_genesis, wrong_position, 1), nano::fastcoin::bitcoin_evidence_result::invalid);
		auto wrong_txid = evidence;
		wrong_txid.txid[0] ^= 1;
		EXPECT_EQ (nano::fastcoin::validate_bitcoin_evidence (*store, txn, genesis.bitcoin_genesis, wrong_txid, 1), nano::fastcoin::bitcoin_evidence_result::invalid);
	}

	nano::link link{};
	std::reverse_copy (txid.begin (), txid.end (), link.bytes.begin ());
	auto source = std::make_shared<evidence_claim_source> (*store, evidence);
	nano::fastcoin::stored_bitcoin_claim_verifier verifier{ *store, "regtest", 2, source };
	auto const result = verifier.verify_state_claim (owner.pub, link);
	EXPECT_EQ (result.status, nano::fastcoin::claim_verification_status::valid);
	EXPECT_EQ (source->calls, 0);
	ASSERT_EQ (result.outputs.size (), 2);
	EXPECT_EQ (result.outputs[0].vout, 0);
	EXPECT_EQ (result.outputs[0].raw_amount, *nano::fastcoin::amount_from_satoshis (1));
	EXPECT_EQ (result.outputs[1].vout, 1);
	EXPECT_EQ (result.outputs[1].raw_amount, *nano::fastcoin::amount_from_satoshis (2));

	nano::keypair other;
	auto const mismatch = verifier.verify_state_claim (other.pub, link);
	EXPECT_EQ (mismatch.status, nano::fastcoin::claim_verification_status::invalid);
}

TEST (fastcoin_bitcoin_evidence_validation, does_not_trust_source_verdict_without_local_evidence)
{
	auto store = nano::test::make_store (test_store_path ());
	nano::keypair owner;
	nano::block_hash txid{ 123 };
	nano::link link{ txid };
	auto source = std::make_shared<canned_claim_source> (nano::fastcoin::claim_verification_status::valid);
	nano::fastcoin::stored_bitcoin_claim_verifier verifier{ *store, "regtest", 1, source };
	auto const result = verifier.verify_state_claim (owner.pub, link);
	EXPECT_EQ (result.status, nano::fastcoin::claim_verification_status::not_yet_synced);
	EXPECT_TRUE (result.outputs.empty ());
	EXPECT_EQ (source->calls, 1);
}

TEST (fastcoin_bitcoin_transaction, strips_witness_for_txid_and_rejects_unknown_witness_flags)
{
	nano::keypair owner;
	auto const legacy = make_burn_transaction (owner.pub);
	auto const witness = add_witness (legacy);
	hash_bytes legacy_txid{};
	hash_bytes witness_txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (legacy, legacy_txid, outputs));
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (witness, witness_txid, outputs));
	EXPECT_EQ (legacy_txid, witness_txid);
	std::vector<nano::fastcoin::bitcoin_transaction_input> inputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (witness, witness_txid, outputs, &inputs));
	ASSERT_EQ (inputs.size (), 1);
	EXPECT_EQ (inputs.front ().previous_output_index, 0xffffffff);
	EXPECT_EQ (inputs.front ().witness, (std::vector<std::vector<uint8_t>>{ { 0x42 } }));

	auto invalid_witness = witness;
	invalid_witness[5] = 2;
	EXPECT_FALSE (nano::fastcoin::parse_bitcoin_transaction (invalid_witness, witness_txid, outputs));
}

TEST (fastcoin_bitcoin_transaction, detects_known_op0_witness_script_preimages)
{
	auto store = nano::test::make_store (test_store_path ());
	auto const witness_script = std::vector<uint8_t>{ 0x51 }; // OP_TRUE; script execution is intentionally outside this alert check.
	nano::account account;
	CryptoPP::SHA256{}.CalculateDigest (account.bytes.data (), witness_script.data (), witness_script.size ());
	auto const raw_parent = make_burn_transaction (account);
	nano::bitcoin::hash_bytes parent_txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> parent_outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw_parent, parent_txid, parent_outputs));
	auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	{
		auto txn = store->tx_begin_write ();
		store->account.put (txn, account, nano::account_info{});
		nano::store::ledger::fastcoin_bitcoin_candidate candidate;
		candidate.bitcoin_genesis = genesis;
		candidate.account = account;
		candidate.txid = parent_txid;
		candidate.raw_transaction = raw_parent;
		candidate.account_announcement = { 1, 2, 3, 4 };
		store->fastcoin_bitcoin_candidate.put (txn, candidate, 10);
		ASSERT_EQ (store->fastcoin_bitcoin_candidate.get (txn, genesis, account, parent_txid)->account_announcement, candidate.account_announcement);
		auto const all_ids = store->fastcoin_bitcoin_candidate.all_ids (txn);
		ASSERT_EQ (all_ids.size (), 1);
		EXPECT_TRUE (all_ids.front ().has_account_announcement);
		auto const account_ids = store->fastcoin_bitcoin_candidate.for_account_ids (txn, genesis, account);
		ASSERT_EQ (account_ids.size (), 1);
		EXPECT_EQ (account_ids.front ().txid, parent_txid);
		store->fastcoin_bitcoin_candidate.clear_account_announcement (txn, genesis, account);
		EXPECT_TRUE (store->fastcoin_bitcoin_candidate.get (txn, genesis, account, parent_txid)->account_announcement.empty ());
	}
	nano::fastcoin::bitcoin_transaction_input input;
	input.previous_txid = parent_txid;
	input.previous_output_index = 0;
	input.witness = { witness_script };
	{
		auto txn = store->tx_begin_read ();
		auto const matches = nano::fastcoin::detect_op0_witness_preimages (*store, txn, genesis, { input });
		ASSERT_EQ (matches.size (), 1);
		EXPECT_EQ (matches.front ().account, account);
		EXPECT_EQ (matches.front ().previous_output_index, 0);
	}
	input.witness.front ()[0] ^= 1;
	{
		auto txn = store->tx_begin_read ();
		EXPECT_TRUE (nano::fastcoin::detect_op0_witness_preimages (*store, txn, genesis, { input }).empty ());
	}
}

TEST (fastcoin_bitcoin_header_validation, cached_median_matches_uncached_and_handles_forks)
{
	auto store = nano::test::make_store (test_store_path ());
	auto genesis = regtest_genesis ();
	auto txn = store->tx_begin_write ();
	add_regtest_genesis (*store, txn, genesis);
	nano::fastcoin::bitcoin_header_validation_cache cache;
	auto parent = genesis.hash;
	for (uint32_t height = 1; height <= 20; ++height)
	{
		auto child = mine_regtest_header (genesis.bitcoin_genesis, height, parent, {}, 1'296'688'602 + height * 600);
		ASSERT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, child, &cache), nano::fastcoin::bitcoin_header_result::valid);
		parent = child.hash;
	}
	auto fork = mine_regtest_header (genesis.bitcoin_genesis, 1, genesis.hash, {}, 1'296'689'203);
	ASSERT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, fork, &cache), nano::fastcoin::bitcoin_header_result::valid);
	auto invalid = mine_regtest_header (genesis.bitcoin_genesis, 2, fork.hash, {}, 1'296'688'602);
	EXPECT_EQ (nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, invalid, &cache),
	nano::fastcoin::validate_bitcoin_header (*store, txn, "regtest", genesis.bitcoin_genesis, invalid));
}
