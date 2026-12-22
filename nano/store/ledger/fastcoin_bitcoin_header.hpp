// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#pragma once

#include <nano/secure/fastcoin_bitcoin_types.hpp>
#include <nano/store/backend.hpp>

#include <array>
#include <cstdint>
#include <optional>

namespace nano::store::ledger
{
using fastcoin_bitcoin_raw_header = std::array<uint8_t, 80>;

/** A Bitcoin header received from Electrum or a peer. Peer records remain untrusted until chain validation. */
struct fastcoin_bitcoin_header
{
	nano::bitcoin::hash_bytes bitcoin_genesis{};
	nano::bitcoin::hash_bytes hash{};
	uint32_t height{};
	fastcoin_bitcoin_raw_header raw{};
	std::optional<std::array<uint8_t, 32>> chain_work;

	bool operator== (fastcoin_bitcoin_header const &) const = default;
};

struct fastcoin_bitcoin_header_tip
{
	nano::bitcoin::hash_bytes hash{};
	uint32_t height{};
};

/** Compute Bitcoin's SHA256d header identifier in internal byte order. */
nano::bitcoin::hash_bytes fastcoin_bitcoin_header_hash (fastcoin_bitcoin_raw_header const &);

class fastcoin_bitcoin_header_view
{
public:
	explicit fastcoin_bitcoin_header_view (nano::store::backend &);

	void put (nano::store::write_transaction const &, fastcoin_bitcoin_header const &);
	bool put_if_capacity (nano::store::write_transaction const &, fastcoin_bitcoin_header const &, size_t max_records = 1'000'000);
	std::optional<fastcoin_bitcoin_header> get (nano::store::transaction const &, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & hash) const;
	void set_active (nano::store::write_transaction const &, nano::bitcoin::hash_bytes const & genesis, uint32_t height, nano::bitcoin::hash_bytes const & hash);
	std::optional<nano::bitcoin::hash_bytes> active_hash (nano::store::transaction const &, nano::bitcoin::hash_bytes const & genesis, uint32_t height) const;
	void set_tip (nano::store::write_transaction const &, nano::bitcoin::hash_bytes const & genesis, fastcoin_bitcoin_header_tip const &);
	std::optional<fastcoin_bitcoin_header_tip> tip (nano::store::transaction const &, nano::bitcoin::hash_bytes const & genesis) const;
	void set_source_tip (nano::store::write_transaction const &, nano::bitcoin::hash_bytes const & genesis, fastcoin_bitcoin_header_tip const &);
	std::optional<fastcoin_bitcoin_header_tip> source_tip (nano::store::transaction const &, nano::bitcoin::hash_bytes const & genesis) const;
	void set_best_active (nano::store::write_transaction const &, nano::bitcoin::hash_bytes const & genesis, uint32_t height, nano::bitcoin::hash_bytes const & hash);
	std::optional<nano::bitcoin::hash_bytes> best_active_hash (nano::store::transaction const &, nano::bitcoin::hash_bytes const & genesis, uint32_t height) const;
	void set_best_tip (nano::store::write_transaction const &, nano::bitcoin::hash_bytes const & genesis, fastcoin_bitcoin_header_tip const &);
	std::optional<fastcoin_bitcoin_header_tip> best_tip (nano::store::transaction const &, nano::bitcoin::hash_bytes const & genesis) const;
	size_t count (nano::store::transaction const &) const;

	// Allow the full supported height range plus a bounded allowance for forks.
	static constexpr size_t max_records = 10'000'001 + 1'000'000;

private:
	nano::store::backend & backend;
};
}
