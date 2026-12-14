// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#pragma once

#include <nano/lib/numbers.hpp>
#include <nano/secure/fastcoin_bitcoin_types.hpp>
#include <nano/store/backend.hpp>

#include <cstdint>
#include <optional>
#include <vector>

namespace nano::store::ledger
{
/** Unconfirmed Bitcoin transaction retained because it pays a signed Fastcoin account. */
struct fastcoin_bitcoin_candidate
{
	nano::bitcoin::hash_bytes bitcoin_genesis{};
	nano::account account{};
	nano::bitcoin::hash_bytes txid{};
	std::vector<uint8_t> raw_transaction;
	uint32_t provider_height{};
	uint64_t first_seen{};
	uint64_t last_seen{};
	bool peer_received{};
	// Canonically serialized signed state-block announcement; empty for ordinary candidates.
	std::vector<uint8_t> account_announcement;
};

struct fastcoin_bitcoin_candidate_id
{
	nano::bitcoin::hash_bytes bitcoin_genesis{};
	nano::account account{};
	nano::bitcoin::hash_bytes txid{};
	bool has_account_announcement{};
};

class fastcoin_bitcoin_candidate_view
{
public:
	explicit fastcoin_bitcoin_candidate_view (nano::store::backend &);
	void put (nano::store::write_transaction const &, fastcoin_bitcoin_candidate const &, size_t max_records);
	std::optional<fastcoin_bitcoin_candidate> get (nano::store::transaction const &, nano::bitcoin::hash_bytes const &, nano::account const &, nano::bitcoin::hash_bytes const &) const;
	bool del (nano::store::write_transaction const &, nano::bitcoin::hash_bytes const &, nano::account const &, nano::bitcoin::hash_bytes const &);
	void clear_account_announcement (nano::store::write_transaction const &, nano::bitcoin::hash_bytes const &, nano::account const &);
	std::vector<fastcoin_bitcoin_candidate> all (nano::store::transaction const &) const;
	std::vector<fastcoin_bitcoin_candidate> for_account (nano::store::transaction const &, nano::bitcoin::hash_bytes const &, nano::account const &) const;
	std::vector<fastcoin_bitcoin_candidate_id> all_ids (nano::store::transaction const &) const;
	std::vector<fastcoin_bitcoin_candidate_id> for_account_ids (nano::store::transaction const &, nano::bitcoin::hash_bytes const &, nano::account const &) const;

	static constexpr size_t max_raw_transaction_size = 4'000'000;
	static constexpr size_t max_total_raw_transaction_bytes = 64 * 1024 * 1024;

private:
	nano::store::backend & backend;
};
}
