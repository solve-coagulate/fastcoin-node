#pragma once

#include <nano/secure/fastcoin_bitcoin_types.hpp>
#include <nano/store/backend.hpp>

#include <cstdint>

namespace nano::store::ledger
{
/** Persistent suppression for recently received peer Bitcoin candidate gossip. */
class fastcoin_bitcoin_peer_replay_view
{
public:
	explicit fastcoin_bitcoin_peer_replay_view (nano::store::backend &);

	/** Returns true and records the txid if it has not been recorded within the suppression window. */
	bool try_record (nano::store::write_transaction const &, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid, uint64_t now, uint64_t suppression_seconds, size_t max_records = 10'000);

	static constexpr uint64_t default_suppression_seconds = 48 * 60 * 60;

private:
	nano::store::backend & backend;
};
}
