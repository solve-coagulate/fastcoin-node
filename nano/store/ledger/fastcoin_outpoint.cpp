#include <nano/lib/stream.hpp>
#include <nano/store/db_val_templ.hpp>
#include <nano/store/ledger/fastcoin_outpoint.hpp>
#include <nano/store/ledger_store.hpp>
#include <nano/store/typed_iterator.hpp>
#include <nano/store/typed_iterator_templ.hpp>

#include <boost/endian/conversion.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <utility>

namespace
{
constexpr uint8_t value_version{ 1 };
constexpr size_t key_size{ 68 };
constexpr size_t value_size{ 1 + 32 + 32 + 16 };
constexpr size_t index_key_size{ 32 + key_size };

std::vector<uint8_t> serialize_key (nano::store::ledger::fastcoin_outpoint_key const & key);

std::vector<uint8_t> serialize_index_key (nano::block_hash const & claim, nano::store::ledger::fastcoin_outpoint_key const & key)
{
	auto bytes = std::vector<uint8_t>{ claim.bytes.begin (), claim.bytes.end () };
	auto primary = serialize_key (key);
	bytes.insert (bytes.end (), primary.begin (), primary.end ());
	return bytes;
}

nano::amount checked_add (nano::amount const & total, nano::amount const & increment)
{
	auto const current = static_cast<nano::uint128_t> (total);
	auto const value = static_cast<nano::uint128_t> (increment);
	release_assert (value <= std::numeric_limits<nano::uint128_t>::max () - current, "Fastcoin issued amount overflow");
	return nano::amount{ current + value };
}

nano::amount checked_subtract (nano::amount const & total, nano::amount const & decrement)
{
	auto const current = static_cast<nano::uint128_t> (total);
	auto const value = static_cast<nano::uint128_t> (decrement);
	release_assert (current >= value, "Fastcoin issued amount underflow");
	return nano::amount{ current - value };
}

nano::amount read_supply (nano::uint256_union const & value)
{
	auto const number = value.number ();
	release_assert (number <= std::numeric_limits<nano::uint128_t>::max (), "Fastcoin issued supply counter exceeds 128 bits");
	return nano::amount{ static_cast<nano::uint128_t> (number) };
}

std::vector<uint8_t> serialize_key (nano::store::ledger::fastcoin_outpoint_key const & key)
{
	std::vector<uint8_t> bytes;
	bytes.reserve (key_size);
	nano::vectorstream stream{ bytes };
	nano::write (stream, key.bitcoin_genesis);
	nano::write (stream, key.txid);
	auto vout = key.vout;
	boost::endian::native_to_big_inplace (vout);
	nano::write (stream, vout);
	return bytes;
}

std::vector<uint8_t> serialize_value (nano::store::ledger::fastcoin_outpoint_info const & value)
{
	std::vector<uint8_t> bytes;
	bytes.reserve (value_size);
	nano::vectorstream stream{ bytes };
	nano::write (stream, value_version);
	nano::write (stream, value.claim_block.bytes);
	nano::write (stream, value.account.bytes);
	nano::write (stream, value.raw_amount.bytes);
	return bytes;
}

nano::store::ledger::fastcoin_outpoint_info deserialize_value (nano::store::db_val const & value)
{
	release_assert (value.size () == value_size, "invalid Fastcoin outpoint record size");
	nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (value.data ()), value.size () };
	nano::store::ledger::fastcoin_outpoint_info result;
	uint8_t version{};
	auto error = false;
	try
	{
		nano::read (stream, version);
		nano::read (stream, result.claim_block.bytes);
		nano::read (stream, result.account.bytes);
		nano::read (stream, result.raw_amount.bytes);
	}
	catch (std::runtime_error const &)
	{
		error = true;
	}
	release_assert (!error && version == value_version, "unsupported or malformed Fastcoin outpoint record version");
	return result;
}
}

namespace nano::store::ledger
{
fastcoin_outpoint_view::fastcoin_outpoint_view (nano::store::backend & backend_a) :
	backend{ backend_a },
	meta{ backend_a }
{
}

bool fastcoin_outpoint_view::put (nano::store::write_transaction const & txn, fastcoin_outpoint_key const & key, fastcoin_outpoint_info const & value)
{
	auto key_bytes = serialize_key (key);
	auto db_key = nano::store::db_val{ key_bytes.size (), key_bytes.data () };
	if (backend.exists (txn, nano::store::table::fastcoin_outpoints, db_key))
	{
		return false;
	}
	auto total_value = meta.get_value (txn, nano::store::meta_key::fastcoin_issued_supply);
	if (!total_value)
	{
		release_assert (backend.empty (txn, nano::store::table::fastcoin_outpoints), "Fastcoin outpoint database requires reindexing before writes");
		meta.put_value (txn, nano::store::meta_key::fastcoin_issued_supply, nano::uint256_union{});
		total_value = nano::uint256_union{};
	}
	auto const total = read_supply (*total_value);
	auto const new_total = checked_add (total, value.raw_amount);
	auto index_key = serialize_index_key (value.claim_block, key);
	auto value_bytes = std::make_shared<std::vector<uint8_t>> (serialize_value (value));
	auto status = backend.put (txn, nano::store::table::fastcoin_outpoints, db_key, nano::store::db_val{ value_bytes });
	backend.release_assert_success (status);
	status = backend.put (txn, nano::store::table::fastcoin_claim_index, nano::store::db_val{ index_key.size (), index_key.data () }, nano::store::db_val{ value_bytes });
	backend.release_assert_success (status);
	meta.put_value (txn, nano::store::meta_key::fastcoin_issued_supply, nano::uint256_union{ nano::uint256_t{ static_cast<nano::uint128_t> (new_total) } });
	return true;
}

bool fastcoin_outpoint_view::del (nano::store::write_transaction const & txn, fastcoin_outpoint_key const & key)
{
	auto key_bytes = serialize_key (key);
	auto db_key = nano::store::db_val{ key_bytes.size (), key_bytes.data () };
	if (!backend.exists (txn, nano::store::table::fastcoin_outpoints, db_key))
	{
		return false;
	}
	nano::store::db_val stored;
	auto get_status = backend.get (txn, nano::store::table::fastcoin_outpoints, db_key, stored);
	backend.release_assert_success (get_status);
	auto info = deserialize_value (stored);
	auto total_value = meta.get_value (txn, nano::store::meta_key::fastcoin_issued_supply);
	release_assert (total_value.has_value (), "Fastcoin issued supply counter missing for populated outpoint database");
	auto index_key = serialize_index_key (info.claim_block, key);
	auto index_db_key = nano::store::db_val{ index_key.size (), index_key.data () };
	release_assert (backend.exists (txn, nano::store::table::fastcoin_claim_index, index_db_key), "Fastcoin claim index is inconsistent");
	auto new_total = checked_subtract (read_supply (*total_value), info.raw_amount);
	auto index_status = backend.del (txn, nano::store::table::fastcoin_claim_index, index_db_key);
	backend.release_assert_success (index_status);
	meta.put_value (txn, nano::store::meta_key::fastcoin_issued_supply, nano::uint256_union{ nano::uint256_t{ static_cast<nano::uint128_t> (new_total) } });
	auto status = backend.del (txn, nano::store::table::fastcoin_outpoints, db_key);
	backend.release_assert_success (status);
	return true;
}

bool fastcoin_outpoint_view::exists (nano::store::transaction const & txn, fastcoin_outpoint_key const & key) const
{
	auto key_bytes = serialize_key (key);
	return backend.exists (txn, nano::store::table::fastcoin_outpoints, nano::store::db_val{ key_bytes.size (), key_bytes.data () });
}

bool fastcoin_outpoint_view::has_claim (nano::store::transaction const & txn, nano::block_hash const & claim) const
{
	auto const & prefix = claim.bytes;
	auto iterator = backend.begin (txn, nano::store::table::fastcoin_claim_index, nano::store::db_val{ prefix.size (), prefix.data () });
	if (iterator == backend.end (txn, nano::store::table::fastcoin_claim_index))
		return false;
	auto const key = (*iterator).first;
	return key.size () == index_key_size && std::equal (prefix.begin (), prefix.end (), key.begin ());
}

std::vector<fastcoin_outpoint_info> fastcoin_outpoint_view::claims (nano::store::transaction const & txn) const
{
	std::vector<fastcoin_outpoint_info> result;
	for (auto iterator = backend.begin (txn, nano::store::table::fastcoin_claim_index), end = backend.end (txn, nano::store::table::fastcoin_claim_index); iterator != end; ++iterator)
	{
		release_assert ((*iterator).first.size () == index_key_size, "malformed Fastcoin claim index key");
		if (result.empty () || !std::equal (result.back ().claim_block.bytes.begin (), result.back ().claim_block.bytes.end (), (*iterator).first.begin ()))
		{
			result.push_back (deserialize_value (nano::store::db_val{ (*iterator).second }));
		}
	}
	return result;
}

std::vector<std::pair<fastcoin_outpoint_key, fastcoin_outpoint_info>> fastcoin_outpoint_view::for_claim_block (
nano::store::transaction const & txn, nano::block_hash const & claim_block) const
{
	std::vector<std::pair<fastcoin_outpoint_key, fastcoin_outpoint_info>> result;
	std::array<uint8_t, 32> prefix = claim_block.bytes;
	for (auto iterator = backend.begin (txn, nano::store::table::fastcoin_claim_index, nano::store::db_val{ prefix.size (), prefix.data () }), end = backend.end (txn, nano::store::table::fastcoin_claim_index); iterator != end; ++iterator)
	{
		auto const entry = *iterator;
		if (entry.first.size () != index_key_size || !std::equal (prefix.begin (), prefix.end (), entry.first.begin ()))
			break;
		nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (entry.first.data () + prefix.size ()), key_size };
		fastcoin_outpoint_key key;
		auto error = false;
		try
		{
			nano::read (stream, key.bitcoin_genesis);
			nano::read (stream, key.txid);
			nano::read (stream, key.vout);
		}
		catch (std::runtime_error const &)
		{
			error = true;
		}
		release_assert (!error, "malformed Fastcoin outpoint key");
		boost::endian::big_to_native_inplace (key.vout);
		auto info = deserialize_value (nano::store::db_val{ entry.second });
		result.emplace_back (key, std::move (info));
	}
	return result;
}

nano::amount fastcoin_outpoint_view::total_issued (nano::store::transaction const & txn) const
{
	auto value = meta.get_value (txn, nano::store::meta_key::fastcoin_issued_supply);
	if (value)
		return read_supply (*value);
	release_assert (backend.empty (txn, nano::store::table::fastcoin_outpoints), "Fastcoin issued supply counter missing for populated outpoint database");
	return {};
}
}
