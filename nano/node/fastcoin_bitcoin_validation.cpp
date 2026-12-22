// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/node/fastcoin_bitcoin_service.hpp>
#include <nano/node/fastcoin_bitcoin_validation.hpp>
#include <nano/secure/fastcoin_amount.hpp>
#include <nano/store/ledger/account.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_header.hpp>

#include <boost/multiprecision/cpp_int.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <ctime>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <tuple>
#include <utility>

#include <cryptopp/sha.h>

namespace
{
using bigint = boost::multiprecision::cpp_int;
using raw_header = nano::store::ledger::fastcoin_bitcoin_raw_header;
using header_record = nano::store::ledger::fastcoin_bitcoin_header;
using hash_bytes = nano::bitcoin::hash_bytes;

constexpr uint32_t max_future_seconds = 2 * 60 * 60;

struct network_rules
{
	uint32_t pow_limit_bits{};
	uint32_t target_spacing{};
	uint32_t target_timespan{};
	uint32_t retarget_interval{};
	bool allow_min_difficulty{};
	bool no_retarget{};
	bool bip94{};
};

std::optional<network_rules> rules_for (std::string_view network)
{
	if (network == "mainnet")
		return network_rules{ 0x1d00ffff, 600, 14 * 24 * 60 * 60, 2016, false, false, false };
	if (network == "testnet4")
		return network_rules{ 0x1d00ffff, 600, 14 * 24 * 60 * 60, 2016, true, false, true };
	if (network == "regtest")
		return network_rules{ 0x207fffff, 600, 24 * 60 * 60, 144, true, true, false };
	return std::nullopt;
}

uint32_t read_le32 (uint8_t const * bytes)
{
	return static_cast<uint32_t> (bytes[0])
	| (static_cast<uint32_t> (bytes[1]) << 8)
	| (static_cast<uint32_t> (bytes[2]) << 16)
	| (static_cast<uint32_t> (bytes[3]) << 24);
}

uint64_t read_le64 (uint8_t const * bytes)
{
	uint64_t value{};
	for (unsigned i = 0; i < 8; ++i)
		value |= static_cast<uint64_t> (bytes[i]) << (8 * i);
	return value;
}

std::array<uint8_t, 32> to_big_endian (bigint value)
{
	std::array<uint8_t, 32> result{};
	for (size_t i = result.size (); i > 0; --i)
	{
		result[i - 1] = static_cast<uint8_t> (value & 0xff);
		value >>= 8;
	}
	return result;
}

std::optional<bigint> decode_compact_target (uint32_t compact)
{
	auto const size = compact >> 24;
	auto word = compact & 0x007fffff;
	bool const negative = (compact & 0x00800000) != 0 && word != 0;
	bool const overflow = word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
	if (negative || overflow || word == 0)
		return std::nullopt;
	bigint target = word;
	if (size <= 3)
		target >>= 8 * (3 - size);
	else
		target <<= 8 * (size - 3);
	if (target <= 0 || target >= (bigint{ 1 } << 256))
		return std::nullopt;
	return target;
}

uint32_t encode_compact_target (bigint target)
{
	if (target <= 0)
		return 0;
	auto size = static_cast<uint32_t> ((boost::multiprecision::msb (target) + 8) / 8);
	uint32_t compact{};
	if (size <= 3)
		compact = static_cast<uint32_t> (target) << (8 * (3 - size));
	else
		compact = static_cast<uint32_t> (target >> (8 * (size - 3)));
	if (compact & 0x00800000)
	{
		compact >>= 8;
		++size;
	}
	return (size << 24) | (compact & 0x007fffff);
}

std::optional<header_record> parent_of (nano::store::ledger_store & store, nano::store::transaction const & txn, hash_bytes const & genesis, header_record const & header)
{
	hash_bytes parent_hash{};
	std::copy (header.raw.begin () + 4, header.raw.begin () + 36, parent_hash.begin ());
	return store.fastcoin_bitcoin_header.get (txn, genesis, parent_hash);
}

std::optional<header_record> ancestor (nano::store::ledger_store & store, nano::store::transaction const & txn, hash_bytes const & genesis, header_record current, uint32_t target_height)
{
	if (target_height > current.height)
		return std::nullopt;
	while (current.height > target_height)
	{
		auto parent = parent_of (store, txn, genesis, current);
		if (!parent || parent->height + 1 != current.height)
			return std::nullopt;
		current = std::move (*parent);
	}
	return current;
}

std::optional<uint32_t> expected_bits (nano::store::ledger_store & store, nano::store::transaction const & txn, hash_bytes const & genesis, network_rules const & rules, header_record const & parent, uint32_t new_time)
{
	auto const height = parent.height + 1;
	if (height % rules.retarget_interval != 0)
	{
		if (rules.no_retarget)
			return read_le32 (parent.raw.data () + 72);
		if (!rules.allow_min_difficulty)
			return read_le32 (parent.raw.data () + 72);
		if (static_cast<uint64_t> (new_time) > static_cast<uint64_t> (read_le32 (parent.raw.data () + 68)) + rules.target_spacing * 2)
			return rules.pow_limit_bits;
		auto cursor = parent;
		auto bits = read_le32 (cursor.raw.data () + 72);
		while (cursor.height % rules.retarget_interval != 0 && bits == rules.pow_limit_bits)
		{
			auto previous = parent_of (store, txn, genesis, cursor);
			if (!previous)
				return std::nullopt;
			cursor = std::move (*previous);
			bits = read_le32 (cursor.raw.data () + 72);
		}
		return bits;
	}
	if (rules.no_retarget)
		return read_le32 (parent.raw.data () + 72);
	auto first = ancestor (store, txn, genesis, parent, height - rules.retarget_interval);
	if (!first)
		return std::nullopt;
	int64_t actual = static_cast<int64_t> (read_le32 (parent.raw.data () + 68)) - read_le32 (first->raw.data () + 68);
	actual = std::clamp<int64_t> (actual, rules.target_timespan / 4, rules.target_timespan * 4);
	uint32_t base_bits = rules.bip94 ? read_le32 (first->raw.data () + 72) : read_le32 (parent.raw.data () + 72);
	auto target = decode_compact_target (base_bits);
	auto limit = decode_compact_target (rules.pow_limit_bits);
	if (!target || !limit)
		return std::nullopt;
	*target *= actual;
	*target /= rules.target_timespan;
	if (*target > *limit)
		*target = *limit;
	return encode_compact_target (*target);
}

bool read_compact_size (std::vector<uint8_t> const & raw, size_t & offset, uint64_t & value)
{
	if (offset >= raw.size ())
		return false;
	auto prefix = raw[offset++];
	if (prefix < 253)
	{
		value = prefix;
		return true;
	}
	size_t bytes = prefix == 253 ? 2 : prefix == 254 ? 4
													 : 8;
	if (raw.size () - offset < bytes)
		return false;
	value = 0;
	for (size_t i = 0; i < bytes; ++i)
		value |= static_cast<uint64_t> (raw[offset++]) << (8 * i);
	return !((prefix == 253 && value < 253) || (prefix == 254 && value <= 0xffff) || (prefix == 255 && value <= 0xffffffffULL));
}

bool skip_bytes (std::vector<uint8_t> const & raw, size_t & offset, uint64_t count)
{
	if (count > raw.size () - offset)
		return false;
	offset += static_cast<size_t> (count);
	return true;
}

hash_bytes sha256d (uint8_t const * data, size_t size)
{
	std::array<uint8_t, CryptoPP::SHA256::DIGESTSIZE> first{};
	hash_bytes result{};
	CryptoPP::SHA256{}.CalculateDigest (first.data (), data, size);
	CryptoPP::SHA256{}.CalculateDigest (result.data (), first.data (), first.size ());
	return result;
}

}

namespace nano::fastcoin
{
bool matches_burn_script (std::vector<uint8_t> const & script, nano::account const & account)
{
	return script.size () == 34 && (script[0] == 0 || script[0] == 0x6a) && script[1] == 32
	&& std::equal (account.bytes.begin (), account.bytes.end (), script.begin () + 2);
}

std::map<nano::account, uint64_t> claimable_output_totals (std::vector<bitcoin_transaction_output> const & outputs)
{
	std::map<nano::account, uint64_t> totals;
	std::set<nano::account> invalid_accounts;
	for (auto const & output : outputs)
	{
		auto const & script = output.script;
		if (script.size () != 34 || (script[0] != 0 && script[0] != 0x6a) || script[1] != 32 || output.satoshis == 0)
			continue;
		nano::account account;
		std::copy_n (script.begin () + 2, account.bytes.size (), account.bytes.begin ());
		if (invalid_accounts.contains (account))
			continue;
		auto const amount = amount_from_satoshis (output.satoshis);
		auto & total = totals[account];
		if (!amount || output.satoshis > max_bitcoin_satoshis - total)
		{
			totals.erase (account);
			invalid_accounts.insert (account);
			continue;
		}
		total += output.satoshis;
	}
	return totals;
}

bool has_valid_claim_outputs (std::vector<bitcoin_transaction_output> const & outputs, nano::account const & account)
{
	uint64_t total_satoshis{};
	bool found_matching_output{};
	for (auto const & output : outputs)
	{
		if (!matches_burn_script (output.script, account) || output.satoshis == 0)
			continue;
		found_matching_output = true;
		if (!amount_from_satoshis (output.satoshis) || output.satoshis > max_bitcoin_satoshis - total_satoshis)
			return false;
		total_satoshis += output.satoshis;
	}
	return found_matching_output;
}

bool purge_unclaimable_bitcoin_records (nano::store::ledger_store & store)
{
	using candidate_key = std::tuple<nano::bitcoin::hash_bytes, nano::account, nano::bitcoin::hash_bytes>;
	using evidence_key = std::tuple<nano::bitcoin::hash_bytes, nano::bitcoin::hash_bytes, nano::bitcoin::hash_bytes>;
	std::vector<candidate_key> invalid_candidates;
	std::vector<evidence_key> invalid_evidence;
	std::vector<evidence_key> invalid_pending_evidence;
	auto has_any_valid_claim_output = [] (std::vector<bitcoin_transaction_output> const & outputs) {
		return !claimable_output_totals (outputs).empty ();
	};
	{
		auto read = store.tx_begin_read ();
		for (auto const & candidate_id : store.fastcoin_bitcoin_candidate.all_ids (read))
		{
			auto const candidate = store.fastcoin_bitcoin_candidate.get (read, candidate_id.bitcoin_genesis, candidate_id.account, candidate_id.txid);
			if (!candidate)
				continue;
			nano::bitcoin::hash_bytes parsed_txid{};
			std::vector<bitcoin_transaction_output> outputs;
			if (!parse_bitcoin_transaction (candidate->raw_transaction, parsed_txid, outputs)
			|| parsed_txid != candidate->txid || !has_valid_claim_outputs (outputs, candidate->account))
				invalid_candidates.emplace_back (candidate->bitcoin_genesis, candidate->account, candidate->txid);
		}
		auto collect_unclaimable_evidence = [&] (nano::store::ledger::fastcoin_bitcoin_evidence_view & evidence_store, std::vector<evidence_key> & invalid) {
			evidence_store.for_each (read, [&] (nano::store::ledger::fastcoin_bitcoin_evidence const & evidence) {
				nano::bitcoin::hash_bytes parsed_txid{};
				std::vector<bitcoin_transaction_output> outputs;
				if (!parse_bitcoin_transaction (evidence.raw_transaction, parsed_txid, outputs) || parsed_txid != evidence.txid)
				{
					invalid.emplace_back (evidence.bitcoin_genesis, evidence.txid, evidence.inclusion_block_hash);
					return;
				}
				if (!has_any_valid_claim_output (outputs))
					invalid.emplace_back (evidence.bitcoin_genesis, evidence.txid, evidence.inclusion_block_hash);
			});
		};
		collect_unclaimable_evidence (store.fastcoin_bitcoin_evidence, invalid_evidence);
		collect_unclaimable_evidence (store.fastcoin_pending_bitcoin_evidence, invalid_pending_evidence);
	}
	if (invalid_candidates.empty () && invalid_evidence.empty () && invalid_pending_evidence.empty ())
		return false;
	bool removed{};
	auto write = store.tx_begin_write ();
	for (auto const & [genesis, account, txid] : invalid_candidates)
	{
		auto const current = store.fastcoin_bitcoin_candidate.get (write, genesis, account, txid);
		if (!current)
			continue;
		nano::bitcoin::hash_bytes parsed_txid{};
		std::vector<bitcoin_transaction_output> outputs;
		if (!parse_bitcoin_transaction (current->raw_transaction, parsed_txid, outputs)
		|| parsed_txid != current->txid || !has_valid_claim_outputs (outputs, current->account))
			removed |= store.fastcoin_bitcoin_candidate.del (write, genesis, account, txid);
	}
	auto delete_invalid_evidence = [&] (nano::store::ledger::fastcoin_bitcoin_evidence_view & evidence_store, std::vector<evidence_key> const & invalid) {
		for (auto const & [genesis, txid, block_hash] : invalid)
		{
			auto const current = evidence_store.get_for_inclusion (write, genesis, txid, block_hash);
			if (!current)
				continue;
			nano::bitcoin::hash_bytes parsed_txid{};
			std::vector<bitcoin_transaction_output> outputs;
			if (!parse_bitcoin_transaction (current->raw_transaction, parsed_txid, outputs) || parsed_txid != current->txid
			|| !has_any_valid_claim_output (outputs))
				removed |= evidence_store.del_inclusion (write, genesis, txid, block_hash);
		}
	};
	delete_invalid_evidence (store.fastcoin_bitcoin_evidence, invalid_evidence);
	delete_invalid_evidence (store.fastcoin_pending_bitcoin_evidence, invalid_pending_evidence);
	write.commit ();
	return removed;
}

std::vector<bitcoin_op0_spend_match> detect_op0_witness_preimages (nano::store::ledger_store & store,
nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis, std::vector<bitcoin_transaction_input> const & inputs)
{
	std::map<nano::bitcoin::hash_bytes, std::vector<uint8_t>> parents;
	std::vector<bitcoin_op0_spend_match> result;
	for (auto const & input : inputs)
	{
		if (!input.script_sig.empty () || input.witness.empty ())
			continue;
		auto const & witness_script = input.witness.back ();
		if (witness_script.empty ())
			continue;
		std::array<uint8_t, CryptoPP::SHA256::DIGESTSIZE> witness_hash{};
		CryptoPP::SHA256{}.CalculateDigest (witness_hash.data (), witness_script.data (), witness_script.size ());
		nano::account account;
		std::copy (witness_hash.begin (), witness_hash.end (), account.bytes.begin ());
		if (!store.account.get (txn, account))
			continue;
		auto parent = parents.find (input.previous_txid);
		if (parent == parents.end ())
		{
			auto candidate = store.fastcoin_bitcoin_candidate.get (txn, genesis, account, input.previous_txid);
			if (candidate)
				parent = parents.emplace (input.previous_txid, std::move (candidate->raw_transaction)).first;
			else
			{
				auto evidence = store.fastcoin_bitcoin_evidence.get_all (txn, genesis, input.previous_txid);
				if (evidence.empty ())
					continue;
				parent = parents.emplace (input.previous_txid, std::move (evidence.front ().raw_transaction)).first;
			}
		}
		nano::bitcoin::hash_bytes parsed_parent_txid{};
		std::vector<bitcoin_transaction_output> parent_outputs;
		if (!parse_bitcoin_transaction (parent->second, parsed_parent_txid, parent_outputs) || parsed_parent_txid != input.previous_txid
		|| input.previous_output_index >= parent_outputs.size ())
			continue;
		auto const & output_script = parent_outputs[input.previous_output_index].script;
		if (output_script.size () != 34 || output_script[0] != 0x00 || output_script[1] != 0x20
		|| !std::equal (witness_hash.begin (), witness_hash.end (), output_script.begin () + 2))
			continue;
		bitcoin_op0_spend_match match{ account, input.previous_txid, input.previous_output_index };
		if (std::find_if (result.begin (), result.end (), [&] (auto const & existing) {
				return existing.account == match.account && existing.previous_txid == match.previous_txid && existing.previous_output_index == match.previous_output_index;
			})
		== result.end ())
			result.push_back (match);
	}
	return result;
}

hash_bytes electrum_script_hash (std::vector<uint8_t> const & script)
{
	hash_bytes result{};
	CryptoPP::SHA256{}.CalculateDigest (result.data (), script.data (), script.size ());
	std::reverse (result.begin (), result.end ());
	return result;
}

static bitcoin_header_result validate_header_impl (nano::store::ledger_store & store, nano::store::write_transaction const & txn,
std::string_view network, nano::bitcoin::hash_bytes const & genesis, nano::store::ledger::fastcoin_bitcoin_header const & candidate, bitcoin_header_validation_cache * cache)
{
	auto const rules = rules_for (network);
	if (!rules || candidate.bitcoin_genesis != genesis || candidate.height > 10'000'000)
		return bitcoin_header_result::invalid;
	if (cache && (cache->genesis != genesis || cache->network != network))
	{
		*cache = {};
		cache->genesis = genesis;
		cache->network = network;
	}

	auto const time = read_le32 (candidate.raw.data () + 68);
	auto const bits = read_le32 (candidate.raw.data () + 72);
	std::array<uint8_t, 32> target_bytes{};
	if (cache && cache->target_bits == bits)
		target_bytes = cache->target;
	else
	{
		auto const target = decode_compact_target (bits);
		auto const limit = decode_compact_target (rules->pow_limit_bits);
		if (!target || !limit || *target > *limit)
			return bitcoin_header_result::invalid;
		target_bytes = to_big_endian (*target);
		if (cache)
		{
			cache->target = target_bytes;
			cache->target_bits = bits;
		}
	}
	// Compare the little-endian hash to the target without allocating a
	// multiprecision integer for every header.
	if (std::lexicographical_compare (target_bytes.begin (), target_bytes.end (), candidate.hash.rbegin (), candidate.hash.rend ())
	|| static_cast<uint64_t> (time) > static_cast<uint64_t> (std::time (nullptr)) + max_future_seconds)
		return bitcoin_header_result::invalid;

	std::array<uint8_t, 32> total_work{};
	if (candidate.height == 0)
	{
		hash_bytes zero{};
		if (candidate.hash != genesis || !std::equal (zero.begin (), zero.end (), candidate.raw.begin () + 4))
			return bitcoin_header_result::invalid;
	}
	else
	{
		auto parent = [&] () -> std::optional<header_record> {
			if (cache && cache->parent && cache->parent->bitcoin_genesis == genesis
			&& std::equal (cache->parent->hash.begin (), cache->parent->hash.end (), candidate.raw.begin () + 4))
				return cache->parent;
			return parent_of (store, txn, genesis, candidate);
		} ();
		if (!parent || parent->height + 1 != candidate.height || !parent->chain_work)
			return bitcoin_header_result::missing_parent;
		if (!std::equal (parent->hash.begin (), parent->hash.end (), candidate.raw.begin () + 4))
			return bitcoin_header_result::invalid;
		auto const version = static_cast<int32_t> (read_le32 (candidate.raw.data ()));
		int32_t minimum_version = 1;
		if (network == "mainnet")
		{
			if (candidate.height >= 227'931)
				minimum_version = 2;
			if (candidate.height >= 363'725)
				minimum_version = 3;
			if (candidate.height >= 388'381)
				minimum_version = 4;
		}
		else if (candidate.height >= 1)
		{
			minimum_version = 4;
		}
		if (version < minimum_version)
			return bitcoin_header_result::invalid;
		if (rules->bip94 && candidate.height % rules->retarget_interval == 0
		&& static_cast<uint64_t> (time) + 2 * 60 * 60 < static_cast<uint64_t> (read_le32 (parent->raw.data () + 68)))
			return bitcoin_header_result::invalid;
		auto const expected = expected_bits (store, txn, genesis, *rules, *parent, time);
		if (!expected)
			return bitcoin_header_result::missing_parent;
		if (bits != *expected)
			return bitcoin_header_result::invalid;
		std::vector<uint32_t> times;
		if (cache && cache->tip == parent->hash && !cache->times.empty ())
			times.assign (cache->times.begin (), cache->times.end ());
		else
		{
			auto cursor = *parent;
			for (size_t i = 0; i < 11; ++i)
			{
				times.push_back (read_le32 (cursor.raw.data () + 68));
				if (cursor.height == 0 || i == 10)
					break;
				auto previous = parent_of (store, txn, genesis, cursor);
				if (!previous)
					return bitcoin_header_result::missing_parent;
				cursor = std::move (*previous);
			}
		}
		if (cache)
		{
			cache->times.assign (times.begin (), times.end ());
			cache->times.push_front (time);
			if (cache->times.size () > 11)
				cache->times.pop_back ();
			cache->tip = candidate.hash;
		}
		std::sort (times.begin (), times.end ());
		if (time <= times[times.size () / 2])
		{
			if (cache)
				cache->times.clear ();
			return bitcoin_header_result::invalid;
		}
		if (std::all_of (parent->chain_work->begin (), parent->chain_work->end (), [] (uint8_t b) { return b == 0; }))
			return bitcoin_header_result::invalid;
		total_work = *parent->chain_work;
	}
	std::array<uint8_t, 32> work{};
	if (cache && cache->work_bits == bits)
	{
		work = cache->work;
	}
	else
	{
		work = to_big_endian ((bigint{ 1 } << 256) / (*decode_compact_target (bits) + 1));
		if (cache)
		{
			cache->work_bits = bits;
			cache->work = work;
		}
	}
	unsigned carry = 0;
	for (size_t i = total_work.size (); i-- > 0;)
	{
		auto const sum = unsigned{ total_work[i] } + work[i] + carry;
		total_work[i] = static_cast<uint8_t> (sum);
		carry = sum >> 8;
	}
	if (carry)
		return bitcoin_header_result::invalid;

	auto stored = candidate;
	stored.chain_work = total_work;
	store.fastcoin_bitcoin_header.put (txn, stored);
	if (cache)
		cache->parent = stored;
	// The cache is scoped to the caller's write transaction.
	if (cache && !cache->best_tip_loaded)
	{
		cache->best_tip = store.fastcoin_bitcoin_header.best_tip (txn, genesis);
		cache->best_tip_loaded = true;
	}
	auto const best_tip = cache ? cache->best_tip : store.fastcoin_bitcoin_header.best_tip (txn, genesis);
	// The overwhelmingly common case is a direct extension of the best chain.
	// Its parent is already the best tip, so no ancestry walk is necessary.
	if (best_tip && candidate.height == best_tip->height + 1
	&& std::equal (best_tip->hash.begin (), best_tip->hash.end (), candidate.raw.begin () + 4))
	{
		store.fastcoin_bitcoin_header.set_best_active (txn, genesis, candidate.height, candidate.hash);
		store.fastcoin_bitcoin_header.set_best_tip (txn, genesis, { candidate.hash, candidate.height });
		if (cache)
			cache->best_tip = nano::store::ledger::fastcoin_bitcoin_header_tip{ candidate.hash, candidate.height };
		return bitcoin_header_result::valid;
	}
	std::optional<std::array<uint8_t, 32>> best_work;
	if (best_tip)
	{
		auto const best_header = store.fastcoin_bitcoin_header.get (txn, genesis, best_tip->hash);
		if (!best_header || !best_header->chain_work)
			return bitcoin_header_result::invalid;
		best_work = best_header->chain_work;
	}
	if (!best_work || total_work > *best_work)
	{
		std::vector<nano::store::ledger::fastcoin_bitcoin_header> path;
		auto cursor = stored;
		while (true)
		{
			auto const current_best = store.fastcoin_bitcoin_header.best_active_hash (txn, genesis, cursor.height);
			if (current_best && *current_best == cursor.hash)
				break;
			path.push_back (cursor);
			if (cursor.height == 0)
				break;
			auto previous = parent_of (store, txn, genesis, cursor);
			if (!previous || !previous->chain_work)
				return bitcoin_header_result::missing_parent;
			cursor = std::move (*previous);
		}
		for (auto it = path.rbegin (); it != path.rend (); ++it)
			store.fastcoin_bitcoin_header.set_best_active (txn, genesis, it->height, it->hash);
		store.fastcoin_bitcoin_header.set_best_tip (txn, genesis, { stored.hash, stored.height });
		if (cache)
			cache->best_tip = nano::store::ledger::fastcoin_bitcoin_header_tip{ stored.hash, stored.height };
	}
	return bitcoin_header_result::valid;
}

bitcoin_header_result validate_bitcoin_header (nano::store::ledger_store & store, nano::store::write_transaction const & txn,
std::string_view network, nano::bitcoin::hash_bytes const & genesis, nano::store::ledger::fastcoin_bitcoin_header const & candidate, bitcoin_header_validation_cache * cache)
{
	if (nano::store::ledger::fastcoin_bitcoin_header_hash (candidate.raw) != candidate.hash)
		return bitcoin_header_result::invalid;
	return validate_header_impl (store, txn, network, genesis, candidate, cache);
}

bitcoin_header_result validate_raw_bitcoin_header (nano::store::ledger_store & store, nano::store::write_transaction const & txn,
std::string_view network, nano::bitcoin::hash_bytes const & genesis, nano::store::ledger::fastcoin_bitcoin_header & candidate, bitcoin_header_validation_cache * cache)
{
	candidate.hash = nano::store::ledger::fastcoin_bitcoin_header_hash (candidate.raw);
	return validate_header_impl (store, txn, network, genesis, candidate, cache);
}

bool apply_peer_bitcoin_headers (nano::store::ledger_store & store, nano::store::write_transaction const & txn,
std::string_view network, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & base_hash,
std::vector<nano::store::ledger::fastcoin_bitcoin_header> & candidates, nano::bitcoin::hash_bytes * last_hash)
{
	auto const source_tip = store.fastcoin_bitcoin_header.source_tip (txn, genesis);
	nano::fastcoin::bitcoin_header_validation_cache cache;
	auto parent = base_hash;
	std::optional<nano::store::ledger::fastcoin_bitcoin_header_tip> prefix;
	auto publish = [&] {
		if (prefix && (!source_tip || prefix->height > source_tip->height))
			store.fastcoin_bitcoin_header.set_tip (txn, genesis, *prefix);
	};
	try
	{
		for (auto & candidate : candidates)
		{
			if ((candidate.height > 0 && !std::equal (parent.begin (), parent.end (), candidate.raw.begin () + 4))
			|| validate_raw_bitcoin_header (store, txn, network, genesis, candidate, &cache) != bitcoin_header_result::valid)
			{
				publish ();
				return false;
			}
			parent = candidate.hash;
			prefix = nano::store::ledger::fastcoin_bitcoin_header_tip{ candidate.hash, candidate.height };
			if (!source_tip || candidate.height > source_tip->height)
				store.fastcoin_bitcoin_header.set_active (txn, genesis, candidate.height, candidate.hash);
		}
	}
	catch (...)
	{
		publish ();
		throw;
	}
	publish ();
	if (prefix && last_hash)
		*last_hash = prefix->hash;
	return true;
}

bool parse_bitcoin_transaction (std::vector<uint8_t> const & raw, nano::bitcoin::hash_bytes & txid,
std::vector<bitcoin_transaction_output> & outputs, std::vector<bitcoin_transaction_input> * inputs)
{
	outputs.clear ();
	if (inputs)
		inputs->clear ();
	if (raw.size () < 10 || raw.size () > nano::store::ledger::fastcoin_bitcoin_evidence_view::max_raw_transaction_size)
		return false;
	size_t offset = 4;
	if (offset >= raw.size ())
		return false;
	bool const witness = raw[offset] == 0 && offset + 1 < raw.size () && raw[offset + 1] != 0;
	if (witness && raw[offset + 1] != 1)
		return false;
	if (witness)
		offset += 2;
	auto const inputs_start = offset;
	uint64_t input_count{};
	if (!read_compact_size (raw, offset, input_count) || input_count == 0 || input_count > raw.size () / 41)
		return false;
	if (inputs)
		inputs->reserve (static_cast<size_t> (input_count));
	for (uint64_t i = 0; i < input_count; ++i)
	{
		if (raw.size () - offset < 36)
			return false;
		bitcoin_transaction_input input;
		std::copy_n (raw.begin () + offset, input.previous_txid.size (), input.previous_txid.begin ());
		offset += input.previous_txid.size ();
		input.previous_output_index = read_le32 (raw.data () + offset);
		offset += 4;
		uint64_t script_size{};
		if (!read_compact_size (raw, offset, script_size) || script_size > raw.size () - offset)
			return false;
		if (inputs)
			input.script_sig.assign (raw.begin () + offset, raw.begin () + offset + static_cast<size_t> (script_size));
		offset += static_cast<size_t> (script_size);
		if (!skip_bytes (raw, offset, 4))
			return false;
		if (inputs)
			inputs->push_back (std::move (input));
	}
	uint64_t output_count{};
	if (!read_compact_size (raw, offset, output_count) || output_count == 0 || output_count > raw.size () / 9)
		return false;
	for (uint64_t i = 0; i < output_count; ++i)
	{
		if (raw.size () - offset < 8)
			return false;
		auto const satoshis = read_le64 (raw.data () + offset);
		offset += 8;
		uint64_t script_size{};
		if (!read_compact_size (raw, offset, script_size) || script_size > raw.size () - offset)
			return false;
		bitcoin_transaction_output output;
		output.satoshis = satoshis;
		output.script.assign (raw.begin () + offset, raw.begin () + offset + static_cast<size_t> (script_size));
		outputs.push_back (std::move (output));
		offset += static_cast<size_t> (script_size);
	}
	auto const outputs_end = offset;
	bool any_witness{};
	if (witness)
	{
		for (uint64_t i = 0; i < input_count; ++i)
		{
			uint64_t item_count{};
			if (!read_compact_size (raw, offset, item_count) || item_count > raw.size ())
				return false;
			any_witness = any_witness || item_count != 0;
			if (inputs)
				(*inputs)[static_cast<size_t> (i)].witness.reserve (static_cast<size_t> (item_count));
			for (uint64_t item = 0; item < item_count; ++item)
			{
				uint64_t item_size{};
				if (!read_compact_size (raw, offset, item_size) || item_size > raw.size () - offset)
					return false;
				if (inputs)
					(*inputs)[static_cast<size_t> (i)].witness.emplace_back (raw.begin () + offset, raw.begin () + offset + static_cast<size_t> (item_size));
				offset += static_cast<size_t> (item_size);
			}
		}
		if (!any_witness)
			return false;
	}
	if (raw.size () - offset != 4)
		return false;
	std::vector<uint8_t> stripped;
	stripped.reserve (4 + outputs_end - inputs_start + 4);
	stripped.insert (stripped.end (), raw.begin (), raw.begin () + 4);
	stripped.insert (stripped.end (), raw.begin () + inputs_start, raw.begin () + outputs_end);
	stripped.insert (stripped.end (), raw.end () - 4, raw.end ());
	txid = sha256d (stripped.data (), stripped.size ());
	return true;
}

bitcoin_evidence_result validate_bitcoin_evidence (nano::store::ledger_store & store, nano::store::transaction const & txn,
nano::bitcoin::hash_bytes const & genesis, nano::store::ledger::fastcoin_bitcoin_evidence const & evidence, uint32_t required_confirmations)
{
	if (evidence.bitcoin_genesis != genesis || evidence.inclusion_height == 0 || evidence.merkle_branch.size () > 32)
		return bitcoin_evidence_result::invalid;
	nano::bitcoin::hash_bytes txid{};
	std::vector<bitcoin_transaction_output> outputs;
	if (!parse_bitcoin_transaction (evidence.raw_transaction, txid, outputs) || txid != evidence.txid)
		return bitcoin_evidence_result::invalid;
	auto const tip = store.fastcoin_bitcoin_header.best_tip (txn, genesis);
	if (!tip || tip->height < evidence.inclusion_height)
		return bitcoin_evidence_result::missing_header;
	auto const block_hash = store.fastcoin_bitcoin_header.best_active_hash (txn, genesis, evidence.inclusion_height);
	auto const header = store.fastcoin_bitcoin_header.get (txn, genesis, evidence.inclusion_block_hash);
	if (!header || !header->chain_work)
		return bitcoin_evidence_result::missing_header;
	auto root = txid;
	auto position = evidence.transaction_position;
	if (evidence.merkle_branch.size () < 32 && (position >> evidence.merkle_branch.size ()) != 0)
		return bitcoin_evidence_result::invalid;
	for (auto const & sibling : evidence.merkle_branch)
	{
		std::array<uint8_t, 64> pair{};
		if (position & 1)
		{
			std::copy (sibling.begin (), sibling.end (), pair.begin ());
			std::copy (root.begin (), root.end (), pair.begin () + 32);
		}
		else
		{
			std::copy (root.begin (), root.end (), pair.begin ());
			std::copy (sibling.begin (), sibling.end (), pair.begin () + 32);
		}
		root = sha256d (pair.data (), pair.size ());
		position >>= 1;
	}
	if (root.size () != 32 || !std::equal (root.begin (), root.end (), header->raw.begin () + 36))
		return bitcoin_evidence_result::invalid;
	if (!block_hash || *block_hash != evidence.inclusion_block_hash)
		return bitcoin_evidence_result::inactive_chain;
	auto const confirmations = static_cast<uint64_t> (tip->height) - evidence.inclusion_height + 1;
	return confirmations >= required_confirmations ? bitcoin_evidence_result::valid : bitcoin_evidence_result::immature;
}

stored_bitcoin_claim_verifier::stored_bitcoin_claim_verifier (nano::store::ledger_store & store_a, std::string network_a, uint32_t required_confirmations_a,
std::shared_ptr<nano::fastcoin::claim_verifier const> primary_a) :
	store{ store_a },
	network{ std::move (network_a) },
	genesis{ nano::fastcoin::bitcoin_genesis (network) },
	required_confirmations{ required_confirmations_a },
	primary{ std::move (primary_a) }
{
}

nano::fastcoin::state_claim_verification_result stored_bitcoin_claim_verifier::verify_state_claim (nano::account const & account, nano::link const & link) const
{
	state_claim_verification_result result;
	result.bitcoin_genesis = genesis;
	std::reverse_copy (link.bytes.begin (), link.bytes.end (), result.txid.begin ());
	result.status = claim_verification_status::not_yet_synced;
	auto evidences = [&] {
		auto transaction = store.tx_begin_read ();
		return store.fastcoin_bitcoin_evidence.get_all (transaction, genesis, result.txid);
	}();
	if (evidences.empty () && primary)
	{
		// The configured source is an evidence discoverer, not a claim authority.
		// Its positive verdict is ignored; only locally stored data can establish
		// a claim. A txid-committed output mismatch is independently conclusive.
		try
		{
			auto const discovered = primary->verify_state_claim (account, link);
			if (discovered.status == claim_verification_status::invalid
			&& discovered.txid == result.txid
			&& discovered.txid_commits_to_non_matching_outputs)
			{
				result.status = claim_verification_status::invalid;
				return result;
			}
		}
		catch (...)
		{
			// A source failure must not mask evidence that can be checked locally.
		}
		auto transaction = store.tx_begin_read ();
		evidences = store.fastcoin_bitcoin_evidence.get_all (transaction, genesis, result.txid);
	}
	if (evidences.empty ())
		return result;
	std::optional<nano::store::ledger::fastcoin_bitcoin_evidence> selected;
	bitcoin_evidence_result proof{ bitcoin_evidence_result::invalid };
	uint32_t selected_confirmations{};
	bool has_unresolved{};
	for (unsigned attempt = 0; attempt < 2; ++attempt)
	{
		selected.reset ();
		proof = bitcoin_evidence_result::invalid;
		selected_confirmations = 0;
		has_unresolved = false;
		auto transaction = store.tx_begin_read ();
		for (auto const & candidate : evidences)
		{
			auto const candidate_result = validate_bitcoin_evidence (store, transaction, genesis, candidate, required_confirmations);
			if (candidate_result == bitcoin_evidence_result::valid)
			{
				selected = candidate;
				proof = candidate_result;
				auto const tip = store.fastcoin_bitcoin_header.best_tip (transaction, genesis);
				if (tip && tip->height >= candidate.inclusion_height)
					selected_confirmations = tip->height - candidate.inclusion_height + 1;
				break;
			}
			if (candidate_result == bitcoin_evidence_result::immature)
			{
				selected = candidate;
				proof = candidate_result;
				auto const tip = store.fastcoin_bitcoin_header.best_tip (transaction, genesis);
				if (tip && tip->height >= candidate.inclusion_height)
					selected_confirmations = tip->height - candidate.inclusion_height + 1;
			}
			else if (candidate_result == bitcoin_evidence_result::missing_header || candidate_result == bitcoin_evidence_result::inactive_chain)
			{
				has_unresolved = true;
			}
		}
		if (selected || !has_unresolved || !primary || attempt != 0)
			break;
		try
		{
			(void)primary->verify_state_claim (account, link);
		}
		catch (...)
		{
			// The stored proof remains unresolved until headers or fresher evidence arrive.
		}
		auto refresh_transaction = store.tx_begin_read ();
		evidences = store.fastcoin_bitcoin_evidence.get_all (refresh_transaction, genesis, result.txid);
	}
	if (!selected && has_unresolved)
		return result;
	if (!selected)
	{
		result.status = claim_verification_status::invalid;
		return result;
	}
	auto const & evidence = *selected;
	result.inclusion_height = evidence.inclusion_height;
	result.confirmations = selected_confirmations;
	nano::bitcoin::hash_bytes parsed_txid{};
	std::vector<bitcoin_transaction_output> parsed_outputs;
	if (!parse_bitcoin_transaction (evidence.raw_transaction, parsed_txid, parsed_outputs) || parsed_txid != result.txid)
	{
		result.status = claim_verification_status::invalid;
		return result;
	}
	if (!has_valid_claim_outputs (parsed_outputs, account))
	{
		result.status = claim_verification_status::invalid;
		return result;
	}
	for (size_t i = 0; i < parsed_outputs.size (); ++i)
	{
		auto const & output = parsed_outputs[i];
		if (!nano::fastcoin::matches_burn_script (output.script, account) || output.satoshis == 0)
			continue;
		auto const amount = nano::fastcoin::amount_from_satoshis (output.satoshis);
		if (!amount || i > std::numeric_limits<uint32_t>::max ())
		{
			result.status = claim_verification_status::invalid;
			result.outputs.clear ();
			return result;
		}
		result.outputs.push_back ({ static_cast<uint32_t> (i), *amount });
	}
	if (result.outputs.empty ())
	{
		result.status = claim_verification_status::invalid;
		return result;
	}
	result.status = proof == bitcoin_evidence_result::valid ? claim_verification_status::valid : claim_verification_status::valid_immature;
	return result;
}
}
