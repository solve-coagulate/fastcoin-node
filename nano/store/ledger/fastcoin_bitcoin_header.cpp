// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/lib/stream.hpp>
#include <nano/store/db_val_templ.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_header.hpp>

#include <boost/endian/conversion.hpp>

#include <algorithm>
#include <array>
#include <stdexcept>
#include <string>

#include <cryptopp/sha.h>
#if defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#endif

namespace
{
constexpr uint8_t record_version{ 2 };
constexpr uint8_t legacy_record_version{ 1 };

std::vector<uint8_t> header_key (nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & hash)
{
	std::vector<uint8_t> result;
	result.reserve (64);
	nano::vectorstream stream{ result };
	nano::write (stream, genesis);
	nano::write (stream, hash);
	release_assert (stream.pubsync () == 0);
	return result;
}

std::vector<uint8_t> chain_key (nano::bitcoin::hash_bytes const & genesis, uint32_t height)
{
	std::vector<uint8_t> result;
	result.reserve (37);
	result.push_back (0);
	result.insert (result.end (), genesis.begin (), genesis.end ());
	auto encoded_height = height;
	boost::endian::native_to_big_inplace (encoded_height);
	auto const * begin = reinterpret_cast<uint8_t const *> (&encoded_height);
	result.insert (result.end (), begin, begin + sizeof (encoded_height));
	return result;
}

std::vector<uint8_t> tip_key (nano::bitcoin::hash_bytes const & genesis, uint8_t kind)
{
	std::vector<uint8_t> result;
	result.reserve (33);
	result.push_back (kind);
	result.insert (result.end (), genesis.begin (), genesis.end ());
	return result;
}

std::vector<uint8_t> header_value (nano::store::ledger::fastcoin_bitcoin_header const & header)
{
	std::vector<uint8_t> result;
	result.reserve (1 + 4 + header.raw.size () + 1 + 32);
	nano::vectorstream stream{ result };
	nano::write (stream, record_version);
	nano::write_big_endian (stream, header.height);
	nano::write (stream, header.raw);
	nano::write (stream, static_cast<uint8_t> (header.chain_work.has_value ()));
	if (header.chain_work)
		nano::write (stream, *header.chain_work);
	release_assert (stream.pubsync () == 0);
	return result;
}

nano::store::ledger::fastcoin_bitcoin_header decode_header (nano::store::db_val const & value, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & hash)
{
	if (value.size () < 1 + 4 + 80)
		throw std::runtime_error{ "invalid Fastcoin Bitcoin header record size" };
	nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (value.data ()), value.size () };
	nano::store::ledger::fastcoin_bitcoin_header result;
	uint8_t version{};
	nano::read (stream, version);
	nano::read_big_endian (stream, result.height);
	nano::read (stream, result.raw);
	if (version == record_version)
	{
		uint8_t has_chain_work{};
		nano::read (stream, has_chain_work);
		if (has_chain_work > 1)
			throw std::runtime_error{ "invalid Fastcoin Bitcoin header validation flag" };
		if (has_chain_work)
		{
			result.chain_work.emplace ();
			nano::read (stream, *result.chain_work);
		}
	}
	if ((version != record_version && version != legacy_record_version) || !nano::at_end (stream))
		throw std::runtime_error{ "unsupported or malformed Fastcoin Bitcoin header record" };
	result.bitcoin_genesis = genesis;
	result.hash = hash;
	return result;
}
}

namespace nano::store::ledger
{
nano::bitcoin::hash_bytes fastcoin_bitcoin_header_hash (fastcoin_bitcoin_raw_header const & raw)
{
	std::array<uint8_t, CryptoPP::SHA256::DIGESTSIZE> first{};
	nano::bitcoin::hash_bytes result{};
#if defined(__APPLE__)
	CC_SHA256 (raw.data (), raw.size (), first.data ());
	CC_SHA256 (first.data (), first.size (), result.data ());
#else
	CryptoPP::SHA256{}.CalculateDigest (first.data (), raw.data (), raw.size ());
	CryptoPP::SHA256{}.CalculateDigest (result.data (), first.data (), first.size ());
#endif
	return result;
}

fastcoin_bitcoin_header_view::fastcoin_bitcoin_header_view (nano::store::backend & backend_a) :
	backend{ backend_a }
{
}

void fastcoin_bitcoin_header_view::put (nano::store::write_transaction const & txn, fastcoin_bitcoin_header const & header)
{
	if (header.height > 10'000'000)
		throw std::invalid_argument{ "invalid Bitcoin header height" };
	auto record = header;
	auto const existing = get (txn, header.bitcoin_genesis, header.hash);
	if (existing)
	{
		if (existing->raw != header.raw || existing->height != header.height)
			throw std::runtime_error{ "Bitcoin header hash maps to conflicting header data" };
		if (!record.chain_work)
			record.chain_work = existing->chain_work;
	}
	// Initialize the counter once for databases created before it existed.
	auto const previous_count = existing ? std::optional<size_t>{} : std::optional<size_t>{ count (txn) };
	if (previous_count && *previous_count >= max_records)
		throw std::runtime_error{ "Bitcoin header store capacity exceeded" };
	auto const key = header_key (header.bitcoin_genesis, header.hash);
	auto const value = std::make_shared<std::vector<uint8_t>> (header_value (record));
	auto const status = backend.put (txn, nano::store::table::fastcoin_bitcoin_headers,
	nano::store::db_val{ key.size (), key.data () }, nano::store::db_val{ value });
	backend.release_assert_success (status);
	if (previous_count)
	{
		std::vector<uint8_t> value;
		nano::vectorstream stream{ value };
		nano::write_big_endian (stream, static_cast<uint64_t> (*previous_count + 1));
		release_assert (stream.pubsync () == 0);
		uint8_t const key{ 5 };
		backend.release_assert_success (backend.put (txn, nano::store::table::fastcoin_bitcoin_header_chain,
		nano::store::db_val{ 1, &key }, nano::store::db_val{ std::make_shared<std::vector<uint8_t>> (std::move (value)) }));
	}
}

bool fastcoin_bitcoin_header_view::put_if_capacity (nano::store::write_transaction const & txn, fastcoin_bitcoin_header const & header, size_t max_records)
{
	auto const key = header_key (header.bitcoin_genesis, header.hash);
	if (!backend.exists (txn, nano::store::table::fastcoin_bitcoin_headers, nano::store::db_val{ key.size (), key.data () })
	&& count (txn) >= max_records)
		return false;
	put (txn, header);
	return true;
}

std::optional<fastcoin_bitcoin_header> fastcoin_bitcoin_header_view::get (nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & hash) const
{
	auto const key = header_key (genesis, hash);
	nano::store::db_val value;
	auto const status = backend.get (txn, nano::store::table::fastcoin_bitcoin_headers, nano::store::db_val{ key.size (), key.data () }, value);
	if (backend.not_found (status))
		return std::nullopt;
	backend.release_assert_success (status);
	return decode_header (value, genesis, hash);
}

void fastcoin_bitcoin_header_view::set_active (nano::store::write_transaction const & txn, nano::bitcoin::hash_bytes const & genesis, uint32_t height, nano::bitcoin::hash_bytes const & hash)
{
	auto const key = chain_key (genesis, height);
	auto const value = std::make_shared<std::vector<uint8_t>> (hash.begin (), hash.end ());
	auto const status = backend.put (txn, nano::store::table::fastcoin_bitcoin_header_chain,
	nano::store::db_val{ key.size (), key.data () }, nano::store::db_val{ value });
	backend.release_assert_success (status);
}

std::optional<nano::bitcoin::hash_bytes> fastcoin_bitcoin_header_view::active_hash (nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis, uint32_t height) const
{
	auto const key = chain_key (genesis, height);
	nano::store::db_val value;
	auto const status = backend.get (txn, nano::store::table::fastcoin_bitcoin_header_chain, nano::store::db_val{ key.size (), key.data () }, value);
	if (backend.not_found (status))
		return std::nullopt;
	backend.release_assert_success (status);
	if (value.size () != 32)
		throw std::runtime_error{ "invalid Fastcoin Bitcoin active-chain index" };
	nano::bitcoin::hash_bytes result{};
	std::copy (reinterpret_cast<uint8_t const *> (value.data ()), reinterpret_cast<uint8_t const *> (value.data ()) + value.size (), result.begin ());
	return result;
}

void fastcoin_bitcoin_header_view::set_tip (nano::store::write_transaction const & txn, nano::bitcoin::hash_bytes const & genesis, fastcoin_bitcoin_header_tip const & tip)
{
	auto const key = tip_key (genesis, 1);
	std::vector<uint8_t> bytes;
	nano::vectorstream stream{ bytes };
	nano::write_big_endian (stream, tip.height);
	nano::write (stream, tip.hash);
	release_assert (stream.pubsync () == 0);
	release_assert (bytes.size () == 36, "invalid serialized Bitcoin chain tip");
	auto const value = std::make_shared<std::vector<uint8_t>> (std::move (bytes));
	auto const status = backend.put (txn, nano::store::table::fastcoin_bitcoin_header_chain,
	nano::store::db_val{ key.size (), key.data () }, nano::store::db_val{ value });
	backend.release_assert_success (status);
}

std::optional<fastcoin_bitcoin_header_tip> fastcoin_bitcoin_header_view::tip (nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis) const
{
	auto const key = tip_key (genesis, 1);
	nano::store::db_val value;
	auto const status = backend.get (txn, nano::store::table::fastcoin_bitcoin_header_chain, nano::store::db_val{ key.size (), key.data () }, value);
	if (backend.not_found (status))
		return std::nullopt;
	backend.release_assert_success (status);
	if (value.size () != 36)
		throw std::runtime_error{ "invalid Fastcoin Bitcoin chain tip" };
	nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (value.data ()), value.size () };
	fastcoin_bitcoin_header_tip result;
	nano::read_big_endian (stream, result.height);
	nano::read (stream, result.hash);
	return result;
}

void fastcoin_bitcoin_header_view::set_source_tip (nano::store::write_transaction const & txn, nano::bitcoin::hash_bytes const & genesis, fastcoin_bitcoin_header_tip const & tip)
{
	auto const key = tip_key (genesis, 2);
	std::vector<uint8_t> bytes;
	nano::vectorstream stream{ bytes };
	nano::write_big_endian (stream, tip.height);
	nano::write (stream, tip.hash);
	release_assert (stream.pubsync () == 0);
	release_assert (bytes.size () == 36, "invalid serialized Bitcoin source tip");
	auto const value = std::make_shared<std::vector<uint8_t>> (std::move (bytes));
	auto const status = backend.put (txn, nano::store::table::fastcoin_bitcoin_header_chain,
	nano::store::db_val{ key.size (), key.data () }, nano::store::db_val{ value });
	backend.release_assert_success (status);
}

std::optional<fastcoin_bitcoin_header_tip> fastcoin_bitcoin_header_view::source_tip (nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis) const
{
	auto const key = tip_key (genesis, 2);
	nano::store::db_val value;
	auto const status = backend.get (txn, nano::store::table::fastcoin_bitcoin_header_chain, nano::store::db_val{ key.size (), key.data () }, value);
	if (backend.not_found (status))
		return std::nullopt;
	backend.release_assert_success (status);
	if (value.size () != 36)
		throw std::runtime_error{ "invalid Fastcoin Bitcoin source tip" };
	nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (value.data ()), value.size () };
	fastcoin_bitcoin_header_tip result;
	nano::read_big_endian (stream, result.height);
	nano::read (stream, result.hash);
	return result;
}

void fastcoin_bitcoin_header_view::set_best_active (nano::store::write_transaction const & txn, nano::bitcoin::hash_bytes const & genesis, uint32_t height, nano::bitcoin::hash_bytes const & hash)
{
	auto key = chain_key (genesis, height);
	key[0] = 3;
	auto const value = std::make_shared<std::vector<uint8_t>> (hash.begin (), hash.end ());
	backend.release_assert_success (backend.put (txn, nano::store::table::fastcoin_bitcoin_header_chain,
	nano::store::db_val{ key.size (), key.data () }, nano::store::db_val{ value }));
}

std::optional<nano::bitcoin::hash_bytes> fastcoin_bitcoin_header_view::best_active_hash (nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis, uint32_t height) const
{
	auto key = chain_key (genesis, height);
	key[0] = 3;
	nano::store::db_val value;
	auto const status = backend.get (txn, nano::store::table::fastcoin_bitcoin_header_chain, nano::store::db_val{ key.size (), key.data () }, value);
	if (backend.not_found (status))
		return std::nullopt;
	backend.release_assert_success (status);
	if (value.size () != 32)
		throw std::runtime_error{ "invalid Fastcoin Bitcoin validated-chain index" };
	nano::bitcoin::hash_bytes result{};
	std::copy (reinterpret_cast<uint8_t const *> (value.data ()), reinterpret_cast<uint8_t const *> (value.data ()) + value.size (), result.begin ());
	return result;
}

void fastcoin_bitcoin_header_view::set_best_tip (nano::store::write_transaction const & txn, nano::bitcoin::hash_bytes const & genesis, fastcoin_bitcoin_header_tip const & tip)
{
	auto const key = tip_key (genesis, 4);
	std::vector<uint8_t> bytes;
	nano::vectorstream stream{ bytes };
	nano::write_big_endian (stream, tip.height);
	nano::write (stream, tip.hash);
	release_assert (stream.pubsync () == 0);
	release_assert (bytes.size () == 36, "invalid serialized Bitcoin validated-chain tip");
	auto const value = std::make_shared<std::vector<uint8_t>> (std::move (bytes));
	backend.release_assert_success (backend.put (txn, nano::store::table::fastcoin_bitcoin_header_chain,
	nano::store::db_val{ key.size (), key.data () }, nano::store::db_val{ value }));
}

std::optional<fastcoin_bitcoin_header_tip> fastcoin_bitcoin_header_view::best_tip (nano::store::transaction const & txn, nano::bitcoin::hash_bytes const & genesis) const
{
	auto const key = tip_key (genesis, 4);
	nano::store::db_val value;
	auto const status = backend.get (txn, nano::store::table::fastcoin_bitcoin_header_chain, nano::store::db_val{ key.size (), key.data () }, value);
	if (backend.not_found (status))
		return std::nullopt;
	backend.release_assert_success (status);
	if (value.size () != 36)
		throw std::runtime_error{ "invalid Fastcoin Bitcoin validated-chain tip size: " + std::to_string (value.size ()) };
	nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (value.data ()), value.size () };
	fastcoin_bitcoin_header_tip result;
	nano::read_big_endian (stream, result.height);
	nano::read (stream, result.hash);
	return result;
}

size_t fastcoin_bitcoin_header_view::count (nano::store::transaction const & txn) const
{
	uint8_t const key{ 5 };
	nano::store::db_val value;
	auto const status = backend.get (txn, nano::store::table::fastcoin_bitcoin_header_chain, nano::store::db_val{ 1, &key }, value);
	if (!backend.not_found (status))
	{
		backend.release_assert_success (status);
		nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (value.data ()), value.size () };
		uint64_t result{};
		nano::read_big_endian (stream, result);
		return static_cast<size_t> (result);
	}
	return static_cast<size_t> (backend.count (txn, nano::store::table::fastcoin_bitcoin_headers));
}
}
