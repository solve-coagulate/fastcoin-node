#include <nano/lib/stream.hpp>
#include <nano/store/db_val_templ.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_peer_replay.hpp>
#include <nano/store/ledger_store.hpp>

#include <algorithm>
#include <limits>
#include <memory>
#include <stdexcept>
#include <vector>

namespace
{
std::vector<uint8_t> key (nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid, uint8_t purpose)
{
	std::vector<uint8_t> result;
	result.reserve (genesis.size () + txid.size () + (purpose == 0 ? 0 : 1));
	result.insert (result.end (), genesis.begin (), genesis.end ());
	if (purpose != 0)
		result.push_back (purpose);
	result.insert (result.end (), txid.begin (), txid.end ());
	return result;
}

uint64_t decode_expiry (nano::store::db_val const & value)
{
	if (value.size () != sizeof (uint64_t))
		throw std::runtime_error{ "invalid Fastcoin Bitcoin peer replay record" };
	uint64_t expiry{};
	nano::bufferstream stream{ reinterpret_cast<uint8_t const *> (value.data ()), value.size () };
	nano::read_big_endian (stream, expiry);
	return expiry;
}
}

namespace nano::store::ledger
{
fastcoin_bitcoin_peer_replay_view::fastcoin_bitcoin_peer_replay_view (nano::store::backend & backend_a) :
	backend{ backend_a }
{
}

bool fastcoin_bitcoin_peer_replay_view::try_record (nano::store::write_transaction const & txn, nano::bitcoin::hash_bytes const & genesis,
nano::bitcoin::hash_bytes const & txid, uint64_t now, uint64_t suppression_seconds, size_t max_records, uint8_t purpose)
{
	if (max_records == 0)
		return false;
	auto const key_bytes = ::key (genesis, txid, purpose);
	auto const db_key = nano::store::db_val{ key_bytes.size (), key_bytes.data () };
	nano::store::db_val current;
	auto status = backend.get (txn, nano::store::table::fastcoin_bitcoin_peer_replays, db_key, current);
	if (!backend.not_found (status))
	{
		backend.release_assert_success (status);
		if (decode_expiry (current) >= now)
			return false;
	}
	else if (purpose == 1)
	{
		// Migrate the original unscoped candidate-replay key without allowing old entries to renew a lease.
		auto legacy_key = ::key (genesis, txid, 0);
		status = backend.get (txn, nano::store::table::fastcoin_bitcoin_peer_replays,
		nano::store::db_val{ legacy_key.size (), legacy_key.data () }, current);
		if (!backend.not_found (status))
		{
			backend.release_assert_success (status);
			if (decode_expiry (current) >= now)
				return false;
			backend.release_assert_success (backend.del (txn, nano::store::table::fastcoin_bitcoin_peer_replays,
			nano::store::db_val{ legacy_key.size (), legacy_key.data () }));
		}
	}
	if (backend.count (txn, nano::store::table::fastcoin_bitcoin_peer_replays) >= max_records
	&& backend.not_found (backend.get (txn, nano::store::table::fastcoin_bitcoin_peer_replays, db_key, current)))
	{
		std::vector<uint8_t> oldest_key;
		uint64_t oldest_expiry = std::numeric_limits<uint64_t>::max ();
		for (auto iterator = backend.begin (txn, nano::store::table::fastcoin_bitcoin_peer_replays), end = backend.end (txn, nano::store::table::fastcoin_bitcoin_peer_replays); iterator != end; ++iterator)
		{
			auto const entry = *iterator;
			auto const expiry = decode_expiry (nano::store::db_val{ entry.second });
			if (expiry < oldest_expiry)
			{
				oldest_expiry = expiry;
				oldest_key.assign (static_cast<uint8_t const *> (entry.first.data ()), static_cast<uint8_t const *> (entry.first.data ()) + entry.first.size ());
			}
		}
		if (oldest_key.empty ())
			return false;
		backend.release_assert_success (backend.del (txn, nano::store::table::fastcoin_bitcoin_peer_replays, nano::store::db_val{ oldest_key.size (), oldest_key.data () }));
	}
	std::vector<uint8_t> encoded;
	nano::vectorstream stream{ encoded };
	auto const expiry = suppression_seconds > std::numeric_limits<uint64_t>::max () - now
	? std::numeric_limits<uint64_t>::max ()
	: now + suppression_seconds;
	nano::write_big_endian (stream, expiry);
	release_assert (stream.pubsync () == 0);
	auto const value = std::make_shared<std::vector<uint8_t>> (std::move (encoded));
	backend.release_assert_success (backend.put (txn, nano::store::table::fastcoin_bitcoin_peer_replays, db_key, nano::store::db_val{ value }));
	return true;
}
}
