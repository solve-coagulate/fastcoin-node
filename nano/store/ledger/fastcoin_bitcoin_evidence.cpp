#include <nano/lib/stream.hpp>
#include <nano/store/db_val_templ.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_evidence.hpp>
#include <nano/store/ledger_store.hpp>

#include <boost/endian/conversion.hpp>

#include <chrono>
#include <limits>
#include <stdexcept>

namespace
{
constexpr uint8_t value_version{ 2 };
constexpr uint8_t legacy_value_version{ 1 };
constexpr size_t legacy_key_size{ 64 };
constexpr size_t inclusion_key_size{ 96 };

std::vector<uint8_t> serialize_key_prefix (nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid)
{
	std::vector<uint8_t> bytes;
	bytes.reserve (legacy_key_size);
	nano::vectorstream stream{ bytes };
	nano::write (stream, genesis);
	nano::write (stream, txid);
	release_assert (stream.pubsync () == 0);
	return bytes;
}

std::vector<uint8_t> serialize_key (nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid, nano::bitcoin::hash_bytes const & block_hash)
{
	auto bytes = serialize_key_prefix (genesis, txid);
	bytes.insert (bytes.end (), block_hash.begin (), block_hash.end ());
	return bytes;
}

std::vector<uint8_t> serialize_value (nano::store::ledger::fastcoin_bitcoin_evidence const & evidence)
{
	if (evidence.raw_transaction.empty () || evidence.raw_transaction.size () > nano::store::ledger::fastcoin_bitcoin_evidence_view::max_raw_transaction_size
	|| evidence.inclusion_height == 0 || evidence.merkle_branch.size () > nano::store::ledger::fastcoin_bitcoin_evidence_view::max_merkle_branch_length)
	{
		throw std::invalid_argument{ "invalid Fastcoin Bitcoin evidence bounds" };
	}

	std::vector<uint8_t> bytes;
	bytes.reserve (1 + 4 + evidence.raw_transaction.size () + 4 + 32 + 1 + evidence.merkle_branch.size () * 32 + 4);
	nano::vectorstream stream{ bytes };
	nano::write (stream, value_version);
	nano::write_big_endian (stream, static_cast<uint32_t> (evidence.raw_transaction.size ()));
	nano::write (stream, evidence.raw_transaction);
	nano::write_big_endian (stream, evidence.inclusion_height);
	nano::write (stream, evidence.inclusion_block_hash);
	nano::write (stream, static_cast<uint8_t> (evidence.merkle_branch.size ()));
	for (auto const & hash : evidence.merkle_branch)
	{
		nano::write (stream, hash);
	}
	nano::write_big_endian (stream, evidence.transaction_position);
	nano::write_big_endian (stream, evidence.received_at);
	release_assert (stream.pubsync () == 0);
	return bytes;
}

nano::store::ledger::fastcoin_bitcoin_evidence deserialize_value (
nano::store::db_val const & value,
nano::bitcoin::hash_bytes const & genesis,
nano::bitcoin::hash_bytes const & txid)
{
	if (value.size () < 1 + 4 + 1 + 4 + 32 + 1 + 4)
		throw std::runtime_error{ "truncated Fastcoin Bitcoin evidence record" };

	nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (value.data ()), value.size () };
	nano::store::ledger::fastcoin_bitcoin_evidence result;
	result.bitcoin_genesis = genesis;
	result.txid = txid;
	uint8_t version{};
	uint32_t raw_size{};
	uint8_t branch_size{};
	nano::read (stream, version);
	nano::read_big_endian (stream, raw_size);
	if ((version != value_version && version != legacy_value_version) || raw_size == 0 || raw_size > nano::store::ledger::fastcoin_bitcoin_evidence_view::max_raw_transaction_size)
		throw std::runtime_error{ "unsupported or malformed Fastcoin Bitcoin evidence record" };
	nano::read (stream, result.raw_transaction, raw_size);
	nano::read_big_endian (stream, result.inclusion_height);
	nano::read (stream, result.inclusion_block_hash);
	nano::read (stream, branch_size);
	if (result.inclusion_height == 0 || branch_size > nano::store::ledger::fastcoin_bitcoin_evidence_view::max_merkle_branch_length)
		throw std::runtime_error{ "invalid Fastcoin Bitcoin evidence proof bounds" };
	result.merkle_branch.resize (branch_size);
	for (auto & hash : result.merkle_branch)
	{
		nano::read (stream, hash);
	}
	nano::read_big_endian (stream, result.transaction_position);
	if (version >= value_version)
		nano::read_big_endian (stream, result.received_at);
	if (!nano::at_end (stream))
		throw std::runtime_error{ "trailing bytes in Fastcoin Bitcoin evidence record" };
	return result;
}
}

namespace nano::store::ledger
{
fastcoin_bitcoin_evidence_view::fastcoin_bitcoin_evidence_view (nano::store::backend & backend_a, nano::store::table table_a) :
	backend{ backend_a },
	table{ table_a }
{
}

void fastcoin_bitcoin_evidence_view::put (nano::store::write_transaction const & txn, fastcoin_bitcoin_evidence const & evidence)
{
	auto key_bytes = serialize_key (evidence.bitcoin_genesis, evidence.txid, evidence.inclusion_block_hash);
	auto value_bytes = std::make_shared<std::vector<uint8_t>> (serialize_value (evidence));
	auto status = backend.put (txn, table,
	nano::store::db_val{ key_bytes.size (), key_bytes.data () }, nano::store::db_val{ value_bytes });
	backend.release_assert_success (status);

	// Upgrade a legacy (genesis, txid) entry in place when its block identity is known.
	auto legacy_key = serialize_key_prefix (evidence.bitcoin_genesis, evidence.txid);
	nano::store::db_val legacy_value;
	auto const legacy_status = backend.get (txn, table, nano::store::db_val{ legacy_key.size (), legacy_key.data () }, legacy_value);
	if (!backend.not_found (legacy_status))
	{
		backend.release_assert_success (legacy_status);
		auto const legacy = deserialize_value (legacy_value, evidence.bitcoin_genesis, evidence.txid);
		if (legacy.inclusion_block_hash == evidence.inclusion_block_hash)
			backend.release_assert_success (backend.del (txn, table, nano::store::db_val{ legacy_key.size (), legacy_key.data () }));
	}
}

std::optional<fastcoin_bitcoin_evidence> fastcoin_bitcoin_evidence_view::get (
nano::store::transaction const & txn,
nano::bitcoin::hash_bytes const & genesis,
nano::bitcoin::hash_bytes const & txid) const
{
	auto records = get_all (txn, genesis, txid);
	return records.empty () ? std::nullopt : std::optional<fastcoin_bitcoin_evidence>{ std::move (records.front ()) };
}

std::optional<fastcoin_bitcoin_evidence> fastcoin_bitcoin_evidence_view::select (
nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid,
std::function<bool (uint32_t, nano::bitcoin::hash_bytes const &)> const & preferred) const
{
	auto prefix = serialize_key_prefix (genesis, txid);
	std::optional<fastcoin_bitcoin_evidence> fallback;
	for (auto it = backend.begin (txn, table, nano::store::db_val{ prefix.size (), prefix.data () }), end = backend.end (txn, table); it != end; ++it)
	{
		auto const entry = *it;
		if (entry.first.size () < legacy_key_size || !std::equal (prefix.begin (), prefix.end (), static_cast<uint8_t const *> (entry.first.data ())))
			break;
		auto const value = nano::store::db_val{ entry.second };
		auto const * data = static_cast<uint8_t const *> (value.data ());
		if (value.size () < 5 || (data[0] != value_version && data[0] != legacy_value_version)
		|| (entry.first.size () != legacy_key_size && entry.first.size () != inclusion_key_size))
			throw std::runtime_error{ "invalid Fastcoin Bitcoin evidence record" };
		uint32_t raw_size = (uint32_t{ data[1] } << 24) | (uint32_t{ data[2] } << 16) | (uint32_t{ data[3] } << 8) | data[4];
		if (raw_size == 0 || raw_size > max_raw_transaction_size || value.size () < 5 + raw_size + 4 + 32)
			throw std::runtime_error{ "invalid Fastcoin Bitcoin evidence record" };
		auto const * metadata = data + 5 + raw_size;
		uint32_t height = (uint32_t{ metadata[0] } << 24) | (uint32_t{ metadata[1] } << 16) | (uint32_t{ metadata[2] } << 8) | metadata[3];
		nano::bitcoin::hash_bytes hash{};
		std::copy_n (metadata + 4, hash.size (), hash.begin ());
		if (entry.first.size () == inclusion_key_size
		&& !std::equal (hash.begin (), hash.end (), static_cast<uint8_t const *> (entry.first.data ()) + legacy_key_size))
			throw std::runtime_error{ "Fastcoin Bitcoin evidence key does not match its inclusion block" };
		if (preferred (height, hash))
			return deserialize_value (value, genesis, txid);
		if (!fallback)
			fallback = deserialize_value (value, genesis, txid);
	}
	return fallback;
}

std::optional<fastcoin_bitcoin_evidence> fastcoin_bitcoin_evidence_view::get_for_inclusion (
nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid, nano::bitcoin::hash_bytes const & block_hash) const
{
	auto key_bytes = serialize_key (genesis, txid, block_hash);
	nano::store::db_val value;
	auto status = backend.get (txn, table, nano::store::db_val{ key_bytes.size (), key_bytes.data () }, value);
	if (backend.not_found (status))
	{
		auto legacy_key = serialize_key_prefix (genesis, txid);
		status = backend.get (txn, table, nano::store::db_val{ legacy_key.size (), legacy_key.data () }, value);
		if (backend.not_found (status))
			return std::nullopt;
		backend.release_assert_success (status);
		auto legacy = deserialize_value (value, genesis, txid);
		return legacy.inclusion_block_hash == block_hash ? std::optional<fastcoin_bitcoin_evidence>{ std::move (legacy) } : std::nullopt;
	}
	backend.release_assert_success (status);
	auto record = deserialize_value (value, genesis, txid);
	if (record.inclusion_block_hash != block_hash)
		throw std::runtime_error{ "Fastcoin Bitcoin evidence key does not match its inclusion block" };
	return record;
}

std::vector<fastcoin_bitcoin_evidence> fastcoin_bitcoin_evidence_view::get_all (
nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid) const
{
	std::vector<fastcoin_bitcoin_evidence> result;
	auto prefix = serialize_key_prefix (genesis, txid);
	for (auto iterator = backend.begin (txn, table, nano::store::db_val{ prefix.size (), prefix.data () }), end = backend.end (txn, table); iterator != end; ++iterator)
	{
		auto const entry = *iterator;
		if (entry.first.size () < legacy_key_size || !std::equal (prefix.begin (), prefix.end (), static_cast<uint8_t const *> (entry.first.data ())))
			break;
		if (entry.first.size () == legacy_key_size)
			result.push_back (deserialize_value (nano::store::db_val{ entry.second }, genesis, txid));
		else if (entry.first.size () == inclusion_key_size)
		{
			auto record = deserialize_value (nano::store::db_val{ entry.second }, genesis, txid);
			if (!std::equal (record.inclusion_block_hash.begin (), record.inclusion_block_hash.end (), static_cast<uint8_t const *> (entry.first.data ()) + legacy_key_size))
				throw std::runtime_error{ "Fastcoin Bitcoin evidence key does not match its inclusion block" };
			result.push_back (std::move (record));
		}
		else
			throw std::runtime_error{ "invalid Fastcoin Bitcoin evidence key size" };
	}
	return result;
}

bool fastcoin_bitcoin_evidence_view::del (nano::store::write_transaction const & txn,
nano::bitcoin::hash_bytes const & genesis,
nano::bitcoin::hash_bytes const & txid)
{
	auto records = get_all (txn, genesis, txid);
	bool deleted{};
	for (auto const & record : records)
		deleted = del_inclusion (txn, genesis, txid, record.inclusion_block_hash) || deleted;
	auto legacy_key = serialize_key_prefix (genesis, txid);
	auto const legacy = nano::store::db_val{ legacy_key.size (), legacy_key.data () };
	if (backend.exists (txn, table, legacy))
	{
		backend.release_assert_success (backend.del (txn, table, legacy));
		deleted = true;
	}
	return deleted;
}

bool fastcoin_bitcoin_evidence_view::del_inclusion (nano::store::write_transaction const & txn,
nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid, nano::bitcoin::hash_bytes const & block_hash)
{
	auto key_bytes = serialize_key (genesis, txid, block_hash);
	auto const key = nano::store::db_val{ key_bytes.size (), key_bytes.data () };
	if (backend.exists (txn, table, key))
	{
		backend.release_assert_success (backend.del (txn, table, key));
		return true;
	}
	auto legacy_key = serialize_key_prefix (genesis, txid);
	auto const legacy = nano::store::db_val{ legacy_key.size (), legacy_key.data () };
	if (!backend.exists (txn, table, legacy))
		return false;
	auto record = get_for_inclusion (txn, genesis, txid, block_hash);
	if (!record)
		return false;
	backend.release_assert_success (backend.del (txn, table, legacy));
	return true;
}

bool fastcoin_bitcoin_evidence_view::put_if_capacity (nano::store::write_transaction const & txn, fastcoin_bitcoin_evidence const & evidence, size_t max_records, std::optional<fastcoin_bitcoin_evidence> * evicted)
{
	if (max_records == 0)
		return false;

	auto record = evidence;
	auto const existing = get_for_inclusion (txn, record.bitcoin_genesis, record.txid, record.inclusion_block_hash);
	if (existing && *existing == record)
		return true;
	if (existing)
		record.received_at = existing->received_at;
	if (record.received_at == 0)
	{
		record.received_at = static_cast<uint64_t> (std::chrono::duration_cast<std::chrono::seconds> (std::chrono::system_clock::now ().time_since_epoch ()).count ());
	}
	if (!existing && backend.count (txn, table) >= max_records)
	{
		std::optional<fastcoin_bitcoin_evidence> oldest_record;
		uint64_t oldest_received_at = std::numeric_limits<uint64_t>::max ();
		for (auto const & stored : all (txn))
		{
			if (stored.received_at <= oldest_received_at)
			{
				oldest_record = stored;
				oldest_received_at = stored.received_at;
			}
		}
		if (!oldest_record)
			return false;
		if (evicted)
			*evicted = oldest_record;
		release_assert (del_inclusion (txn, oldest_record->bitcoin_genesis, oldest_record->txid, oldest_record->inclusion_block_hash));
	}
	put (txn, record);
	return true;
}

std::vector<fastcoin_bitcoin_evidence> fastcoin_bitcoin_evidence_view::all (nano::store::transaction const & txn) const
{
	std::vector<fastcoin_bitcoin_evidence> result;
	for (auto iterator = backend.begin (txn, table), end = backend.end (txn, table); iterator != end; ++iterator)
	{
		auto const entry = *iterator;
		if (entry.first.size () != legacy_key_size && entry.first.size () != inclusion_key_size)
			throw std::runtime_error{ "invalid Fastcoin Bitcoin evidence key size" };
		nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (entry.first.data ()), entry.first.size () };
		nano::bitcoin::hash_bytes genesis{};
		nano::bitcoin::hash_bytes txid{};
		nano::read (stream, genesis);
		nano::read (stream, txid);
		auto record = deserialize_value (nano::store::db_val{ entry.second }, genesis, txid);
		if (entry.first.size () == inclusion_key_size
		&& !std::equal (record.inclusion_block_hash.begin (), record.inclusion_block_hash.end (), static_cast<uint8_t const *> (entry.first.data ()) + legacy_key_size))
			throw std::runtime_error{ "Fastcoin Bitcoin evidence key does not match its inclusion block" };
		result.push_back (std::move (record));
	}
	return result;
}

void fastcoin_bitcoin_evidence_view::for_each (nano::store::transaction const & txn, std::function<void (fastcoin_bitcoin_evidence const &)> const & action) const
{
	for (auto iterator = backend.begin (txn, table), end = backend.end (txn, table); iterator != end; ++iterator)
	{
		auto const entry = *iterator;
		if (entry.first.size () != legacy_key_size && entry.first.size () != inclusion_key_size)
			throw std::runtime_error{ "invalid Fastcoin Bitcoin evidence key size" };
		nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (entry.first.data ()), entry.first.size () };
		nano::bitcoin::hash_bytes genesis{};
		nano::bitcoin::hash_bytes txid{};
		nano::read (stream, genesis);
		nano::read (stream, txid);
		auto record = deserialize_value (nano::store::db_val{ entry.second }, genesis, txid);
		if (entry.first.size () == inclusion_key_size
		&& !std::equal (record.inclusion_block_hash.begin (), record.inclusion_block_hash.end (), static_cast<uint8_t const *> (entry.first.data ()) + legacy_key_size))
			throw std::runtime_error{ "Fastcoin Bitcoin evidence key does not match its inclusion block" };
		action (record);
	}
}

size_t fastcoin_bitcoin_evidence_view::count (nano::store::transaction const & txn) const
{
	return backend.count (txn, table);
}
}
