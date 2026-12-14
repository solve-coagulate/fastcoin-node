// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/lib/stream.hpp>
#include <nano/store/db_val_templ.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_candidate.hpp>

#include <boost/endian/conversion.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <limits>
#include <memory>
#include <stdexcept>

namespace
{
using candidate = nano::store::ledger::fastcoin_bitcoin_candidate;
constexpr size_t key_size{ 96 };
constexpr size_t max_candidates{ 1'000 };

std::vector<uint8_t> key (nano::bitcoin::hash_bytes const & genesis, nano::account const & account, nano::bitcoin::hash_bytes const & txid)
{
	std::vector<uint8_t> result;
	result.reserve (key_size);
	nano::vectorstream stream{ result };
	nano::write (stream, genesis);
	nano::write (stream, account.bytes);
	nano::write (stream, txid);
	release_assert (stream.pubsync () == 0);
	return result;
}

std::vector<uint8_t> value (candidate const & record)
{
	if (record.raw_transaction.empty () || record.raw_transaction.size () > nano::store::ledger::fastcoin_bitcoin_candidate_view::max_raw_transaction_size)
		throw std::invalid_argument{ "invalid Fastcoin Bitcoin candidate bounds" };
	std::vector<uint8_t> result;
	nano::vectorstream stream{ result };
	nano::write (stream, uint8_t{ 3 });
	nano::write_big_endian (stream, static_cast<uint32_t> (record.raw_transaction.size ()));
	nano::write (stream, record.raw_transaction);
	nano::write_big_endian (stream, record.provider_height);
	nano::write_big_endian (stream, record.first_seen);
	nano::write_big_endian (stream, record.last_seen);
	nano::write (stream, static_cast<uint8_t> (record.peer_received));
	if (record.account_announcement.size () > 512)
		throw std::invalid_argument{ "invalid Fastcoin Bitcoin account announcement bounds" };
	nano::write_big_endian (stream, static_cast<uint16_t> (record.account_announcement.size ()));
	nano::write (stream, record.account_announcement);
	release_assert (stream.pubsync () == 0);
	return result;
}

nano::store::ledger::fastcoin_bitcoin_candidate_id id_from_item (nano::store::iterator::value_type const & item)
{
	if (item.first.size () != key_size)
		throw std::runtime_error{ "invalid Fastcoin Bitcoin candidate key size" };
	nano::store::ledger::fastcoin_bitcoin_candidate_id result;
	nano::bufferstream key_stream{ reinterpret_cast<uint8_t const *> (item.first.data ()), item.first.size () };
	nano::read (key_stream, result.bitcoin_genesis);
	nano::read (key_stream, result.account.bytes);
	nano::read (key_stream, result.txid);
	nano::bufferstream value_stream{ reinterpret_cast<uint8_t const *> (item.second.data ()), item.second.size () };
	auto skip_bytes = [&] (size_t size) {
		std::array<uint8_t, 4096> scratch{};
		while (size > 0)
		{
			auto const chunk = std::min (size, scratch.size ());
			if (value_stream.sgetn (scratch.data (), chunk) != static_cast<std::streamsize> (chunk))
				return false;
			size -= chunk;
		}
		return true;
	};
	uint8_t version{};
	uint32_t raw_size{};
	nano::read (value_stream, version);
	nano::read_big_endian (value_stream, raw_size);
	if (version < 1 || version > 3 || raw_size == 0 || raw_size > nano::store::ledger::fastcoin_bitcoin_candidate_view::max_raw_transaction_size
	|| !skip_bytes (raw_size))
		throw std::runtime_error{ "invalid Fastcoin Bitcoin candidate value" };
	uint32_t provider_height{};
	uint64_t first_seen{};
	uint64_t last_seen{};
	nano::read_big_endian (value_stream, provider_height);
	nano::read_big_endian (value_stream, first_seen);
	nano::read_big_endian (value_stream, last_seen);
	(void)provider_height;
	(void)first_seen;
	(void)last_seen;
	if (version >= 2)
	{
		uint8_t peer_received{};
		nano::read (value_stream, peer_received);
		if (peer_received > 1)
			throw std::runtime_error{ "invalid Fastcoin Bitcoin candidate source" };
	}
	if (version >= 3)
	{
		uint16_t announcement_size{};
		nano::read_big_endian (value_stream, announcement_size);
		if (announcement_size > 512 || !skip_bytes (announcement_size))
			throw std::runtime_error{ "invalid Fastcoin Bitcoin account announcement bounds" };
		result.has_account_announcement = announcement_size > 0;
	}
	if (!nano::at_end (value_stream))
		throw std::runtime_error{ "trailing bytes in Fastcoin Bitcoin candidate" };
	return result;
}

candidate decode (nano::store::db_val const & data, nano::bitcoin::hash_bytes const & genesis, nano::account const & account, nano::bitcoin::hash_bytes const & txid)
{
	if (data.size () < 1 + 4 + 1 + 4 + 8 + 8)
		throw std::runtime_error{ "truncated Fastcoin Bitcoin candidate" };
	nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (data.data ()), data.size () };
	candidate result;
	uint8_t version{};
	uint32_t raw_size{};
	nano::read (stream, version);
	nano::read_big_endian (stream, raw_size);
	if ((version < 1 || version > 3) || raw_size == 0 || raw_size > nano::store::ledger::fastcoin_bitcoin_candidate_view::max_raw_transaction_size)
		throw std::runtime_error{ "unsupported or malformed Fastcoin Bitcoin candidate" };
	nano::read (stream, result.raw_transaction, raw_size);
	nano::read_big_endian (stream, result.provider_height);
	nano::read_big_endian (stream, result.first_seen);
	nano::read_big_endian (stream, result.last_seen);
	if (version >= 2)
	{
		uint8_t peer_received{};
		nano::read (stream, peer_received);
		if (peer_received > 1)
			throw std::runtime_error{ "invalid Fastcoin Bitcoin candidate source" };
		result.peer_received = peer_received != 0;
	}
	if (version >= 3)
	{
		uint16_t announcement_size{};
		nano::read_big_endian (stream, announcement_size);
		if (announcement_size > 512)
			throw std::runtime_error{ "invalid Fastcoin Bitcoin account announcement bounds" };
		nano::read (stream, result.account_announcement, announcement_size);
	}
	if (!nano::at_end (stream))
		throw std::runtime_error{ "trailing bytes in Fastcoin Bitcoin candidate" };
	result.bitcoin_genesis = genesis;
	result.account = account;
	result.txid = txid;
	return result;
}

uint64_t now_seconds ()
{
	return static_cast<uint64_t> (std::chrono::duration_cast<std::chrono::seconds> (std::chrono::system_clock::now ().time_since_epoch ()).count ());
}
}

namespace nano::store::ledger
{
fastcoin_bitcoin_candidate_view::fastcoin_bitcoin_candidate_view (nano::store::backend & backend_a) :
	backend{ backend_a }
{
}

void fastcoin_bitcoin_candidate_view::put (nano::store::write_transaction const & txn, fastcoin_bitcoin_candidate const & record_a, size_t max_records)
{
	auto record = record_a;
	auto const key_bytes = ::key (record.bitcoin_genesis, record.account, record.txid);
	auto const db_key = nano::store::db_val{ key_bytes.size (), key_bytes.data () };
	auto const existing = get (txn, record.bitcoin_genesis, record.account, record.txid);
	if (existing)
	{
		record.first_seen = existing->first_seen;
		if (record.account_announcement.empty ())
			record.account_announcement = existing->account_announcement;
		record.peer_received = record.peer_received || existing->peer_received;
	}
	else
		record.first_seen = now_seconds ();
	record.last_seen = now_seconds ();
	if (record.raw_transaction.size () > max_total_raw_transaction_bytes)
		return;
	auto const count_limit = std::min (max_records, max_candidates);
	auto count = static_cast<size_t> (backend.count (txn, nano::store::table::fastcoin_bitcoin_candidates));
	size_t total_bytes{};
	for (auto const & item : all (txn))
	{
		if (::key (item.bitcoin_genesis, item.account, item.txid) != key_bytes)
			total_bytes += item.raw_transaction.size ();
	}
	while ((!existing && count >= count_limit) || total_bytes + record.raw_transaction.size () > max_total_raw_transaction_bytes)
	{
		std::vector<uint8_t> oldest_key;
		uint64_t oldest_seen = std::numeric_limits<uint64_t>::max ();
		for (auto const & item : all (txn))
		{
			auto const candidate_key = ::key (item.bitcoin_genesis, item.account, item.txid);
			if (candidate_key == key_bytes)
				continue;
			if (item.last_seen < oldest_seen)
			{
				oldest_seen = item.last_seen;
				oldest_key = std::move (candidate_key);
			}
		}
		if (oldest_key.empty ())
			return;
		for (auto const & item : all (txn))
		{
			if (::key (item.bitcoin_genesis, item.account, item.txid) == oldest_key)
			{
				total_bytes -= item.raw_transaction.size ();
				break;
			}
		}
		backend.release_assert_success (backend.del (txn, nano::store::table::fastcoin_bitcoin_candidates, nano::store::db_val{ oldest_key.size (), oldest_key.data () }));
		--count;
	}
	auto const bytes = std::make_shared<std::vector<uint8_t>> (value (record));
	backend.release_assert_success (backend.put (txn, nano::store::table::fastcoin_bitcoin_candidates,
	nano::store::db_val{ key_bytes.size (), key_bytes.data () }, nano::store::db_val{ bytes }));
}

std::optional<fastcoin_bitcoin_candidate> fastcoin_bitcoin_candidate_view::get (nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis, nano::account const & account, nano::bitcoin::hash_bytes const & txid) const
{
	auto const key_bytes = ::key (genesis, account, txid);
	nano::store::db_val data;
	auto const status = backend.get (txn, nano::store::table::fastcoin_bitcoin_candidates, nano::store::db_val{ key_bytes.size (), key_bytes.data () }, data);
	if (backend.not_found (status))
		return std::nullopt;
	backend.release_assert_success (status);
	return decode (data, genesis, account, txid);
}

bool fastcoin_bitcoin_candidate_view::del (nano::store::write_transaction const & txn, nano::bitcoin::hash_bytes const & genesis, nano::account const & account, nano::bitcoin::hash_bytes const & txid)
{
	auto const key_bytes = ::key (genesis, account, txid);
	auto const db_key = nano::store::db_val{ key_bytes.size (), key_bytes.data () };
	if (!backend.exists (txn, nano::store::table::fastcoin_bitcoin_candidates, db_key))
		return false;
	backend.release_assert_success (backend.del (txn, nano::store::table::fastcoin_bitcoin_candidates, db_key));
	return true;
}

void fastcoin_bitcoin_candidate_view::clear_account_announcement (nano::store::write_transaction const & txn, nano::bitcoin::hash_bytes const & genesis, nano::account const & account)
{
	for (auto record : all (txn))
	{
		if (record.bitcoin_genesis != genesis || record.account != account || record.account_announcement.empty ())
			continue;
		record.account_announcement.clear ();
		auto const key_bytes = ::key (record.bitcoin_genesis, record.account, record.txid);
		auto const bytes = std::make_shared<std::vector<uint8_t>> (value (record));
		backend.release_assert_success (backend.put (txn, nano::store::table::fastcoin_bitcoin_candidates,
		nano::store::db_val{ key_bytes.size (), key_bytes.data () }, nano::store::db_val{ bytes }));
	}
}

std::vector<fastcoin_bitcoin_candidate> fastcoin_bitcoin_candidate_view::all (nano::store::transaction const & txn) const
{
	std::vector<fastcoin_bitcoin_candidate> result;
	for (auto iterator = backend.begin (txn, nano::store::table::fastcoin_bitcoin_candidates), end = backend.end (txn, nano::store::table::fastcoin_bitcoin_candidates); iterator != end; ++iterator)
	{
		auto const item = *iterator;
		if (item.first.size () != key_size)
			throw std::runtime_error{ "invalid Fastcoin Bitcoin candidate key size" };
		nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (item.first.data ()), item.first.size () };
		nano::bitcoin::hash_bytes genesis{};
		nano::account account;
		nano::bitcoin::hash_bytes txid{};
		nano::read (stream, genesis);
		nano::read (stream, account.bytes);
		nano::read (stream, txid);
		result.push_back (decode (nano::store::db_val{ item.second }, genesis, account, txid));
	}
	return result;
}

std::vector<fastcoin_bitcoin_candidate> fastcoin_bitcoin_candidate_view::for_account (nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis, nano::account const & account) const
{
	std::vector<uint8_t> prefix;
	nano::vectorstream prefix_stream{ prefix };
	nano::write (prefix_stream, genesis);
	nano::write (prefix_stream, account.bytes);
	release_assert (prefix_stream.pubsync () == 0);
	std::vector<fastcoin_bitcoin_candidate> result;
	for (auto iterator = backend.begin (txn, nano::store::table::fastcoin_bitcoin_candidates, nano::store::db_val{ prefix.size (), prefix.data () }), end = backend.end (txn, nano::store::table::fastcoin_bitcoin_candidates); iterator != end; ++iterator)
	{
		auto const item = *iterator;
		if (item.first.size () != key_size || !std::equal (prefix.begin (), prefix.end (), static_cast<uint8_t const *> (item.first.data ())))
			break;
		nano::bitcoin::hash_bytes txid{};
		std::copy_n (static_cast<uint8_t const *> (item.first.data ()) + prefix.size (), txid.size (), txid.begin ());
		result.push_back (decode (nano::store::db_val{ item.second }, genesis, account, txid));
	}
	return result;
}

std::vector<fastcoin_bitcoin_candidate_id> fastcoin_bitcoin_candidate_view::all_ids (nano::store::transaction const & txn) const
{
	std::vector<fastcoin_bitcoin_candidate_id> result;
	for (auto iterator = backend.begin (txn, nano::store::table::fastcoin_bitcoin_candidates), end = backend.end (txn, nano::store::table::fastcoin_bitcoin_candidates); iterator != end; ++iterator)
		result.push_back (id_from_item (*iterator));
	return result;
}

std::vector<fastcoin_bitcoin_candidate_id> fastcoin_bitcoin_candidate_view::for_account_ids (nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis, nano::account const & account) const
{
	std::vector<uint8_t> prefix;
	nano::vectorstream prefix_stream{ prefix };
	nano::write (prefix_stream, genesis);
	nano::write (prefix_stream, account.bytes);
	release_assert (prefix_stream.pubsync () == 0);
	std::vector<fastcoin_bitcoin_candidate_id> result;
	for (auto iterator = backend.begin (txn, nano::store::table::fastcoin_bitcoin_candidates, nano::store::db_val{ prefix.size (), prefix.data () }), end = backend.end (txn, nano::store::table::fastcoin_bitcoin_candidates); iterator != end; ++iterator)
	{
		auto const item = *iterator;
		if (item.first.size () != key_size || !std::equal (prefix.begin (), prefix.end (), item.first.begin ()))
			break;
		result.push_back (id_from_item (item));
	}
	return result;
}
}
