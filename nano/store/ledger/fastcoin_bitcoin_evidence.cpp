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
constexpr size_t key_size{ 64 };

std::vector<uint8_t> serialize_key (nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid)
{
	std::vector<uint8_t> bytes;
	bytes.reserve (key_size);
	nano::vectorstream stream{ bytes };
	nano::write (stream, genesis);
	nano::write (stream, txid);
	release_assert (stream.pubsync () == 0);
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
	auto key_bytes = serialize_key (evidence.bitcoin_genesis, evidence.txid);
	auto value_bytes = std::make_shared<std::vector<uint8_t>> (serialize_value (evidence));
	auto status = backend.put (txn, table,
	nano::store::db_val{ key_bytes.size (), key_bytes.data () }, nano::store::db_val{ value_bytes });
	backend.release_assert_success (status);
}

std::optional<fastcoin_bitcoin_evidence> fastcoin_bitcoin_evidence_view::get (
nano::store::transaction const & txn,
nano::bitcoin::hash_bytes const & genesis,
nano::bitcoin::hash_bytes const & txid) const
{
	auto key_bytes = serialize_key (genesis, txid);
	nano::store::db_val value;
	auto status = backend.get (txn, table,
	nano::store::db_val{ key_bytes.size (), key_bytes.data () }, value);
	if (backend.not_found (status))
		return std::nullopt;
	backend.release_assert_success (status);
	return deserialize_value (value, genesis, txid);
}

bool fastcoin_bitcoin_evidence_view::del (nano::store::write_transaction const & txn,
nano::bitcoin::hash_bytes const & genesis,
nano::bitcoin::hash_bytes const & txid)
{
	auto key_bytes = serialize_key (genesis, txid);
	auto const key = nano::store::db_val{ key_bytes.size (), key_bytes.data () };
	if (!backend.exists (txn, table, key))
		return false;
	auto status = backend.del (txn, table, key);
	backend.release_assert_success (status);
	return true;
}

bool fastcoin_bitcoin_evidence_view::put_if_capacity (nano::store::write_transaction const & txn, fastcoin_bitcoin_evidence const & evidence, size_t max_records, std::optional<fastcoin_bitcoin_evidence> * evicted)
{
	if (max_records == 0)
		return false;

	auto record = evidence;
	if (record.received_at == 0)
	{
		record.received_at = static_cast<uint64_t> (std::chrono::duration_cast<std::chrono::seconds> (std::chrono::system_clock::now ().time_since_epoch ()).count ());
	}
	if (!get (txn, record.bitcoin_genesis, record.txid) && backend.count (txn, table) >= max_records)
	{
		std::vector<uint8_t> oldest_key;
		std::optional<fastcoin_bitcoin_evidence> oldest_record;
		uint64_t oldest_received_at = std::numeric_limits<uint64_t>::max ();
		for (auto const & stored : all (txn))
		{
			if (stored.received_at <= oldest_received_at)
			{
				oldest_key = serialize_key (stored.bitcoin_genesis, stored.txid);
				oldest_record = stored;
				oldest_received_at = stored.received_at;
			}
		}
		if (oldest_key.empty ())
			return false;
		if (evicted)
			*evicted = oldest_record;
		backend.release_assert_success (backend.del (txn, table, nano::store::db_val{ oldest_key.size (), oldest_key.data () }));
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
		if (entry.first.size () != key_size)
			throw std::runtime_error{ "invalid Fastcoin Bitcoin evidence key size" };
		nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (entry.first.data ()), entry.first.size () };
		nano::bitcoin::hash_bytes genesis{};
		nano::bitcoin::hash_bytes txid{};
		nano::read (stream, genesis);
		nano::read (stream, txid);
		result.push_back (deserialize_value (nano::store::db_val{ entry.second }, genesis, txid));
	}
	return result;
}

size_t fastcoin_bitcoin_evidence_view::count (nano::store::transaction const & txn) const
{
	return backend.count (txn, table);
}
}
