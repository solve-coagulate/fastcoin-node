#pragma once

#include <nano/secure/fastcoin_bitcoin_types.hpp>
#include <nano/store/backend.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

namespace nano::store::ledger
{
/** Raw Bitcoin transaction and its Merkle inclusion proof. The header chain is stored separately. */
struct fastcoin_bitcoin_evidence
{
	nano::bitcoin::hash_bytes bitcoin_genesis{};
	nano::bitcoin::hash_bytes txid{};
	std::vector<uint8_t> raw_transaction;
	uint32_t inclusion_height{};
	nano::bitcoin::hash_bytes inclusion_block_hash{};
	std::vector<nano::bitcoin::hash_bytes> merkle_branch;
	uint32_t transaction_position{};
	/** Arrival time used to age out pending peer evidence. Zero for trusted records and legacy values. */
	uint64_t received_at{};

	bool operator== (fastcoin_bitcoin_evidence const & other) const
	{
		return bitcoin_genesis == other.bitcoin_genesis && txid == other.txid && raw_transaction == other.raw_transaction
		&& inclusion_height == other.inclusion_height && inclusion_block_hash == other.inclusion_block_hash
		&& merkle_branch == other.merkle_branch && transaction_position == other.transaction_position;
	}
};

class fastcoin_bitcoin_evidence_view
{
public:
	explicit fastcoin_bitcoin_evidence_view (nano::store::backend &, nano::store::table = nano::store::table::fastcoin_bitcoin_evidence);

	/** Store or replace one inclusion proof by (Bitcoin genesis, txid, block hash). */
	void put (nano::store::write_transaction const &, fastcoin_bitcoin_evidence const &);
	/** Return every retained inclusion proof for a transaction, including legacy single-proof records. */
	std::vector<fastcoin_bitcoin_evidence> get_all (nano::store::transaction const &, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid) const;
	/** Select a proof by header metadata without copying every raw transaction. */
	std::optional<fastcoin_bitcoin_evidence> select (nano::store::transaction const &, nano::bitcoin::hash_bytes const &, nano::bitcoin::hash_bytes const &,
	std::function<bool (uint32_t, nano::bitcoin::hash_bytes const &)> const &) const;
	std::optional<fastcoin_bitcoin_evidence> get_for_inclusion (nano::store::transaction const &, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid, nano::bitcoin::hash_bytes const & block_hash) const;
	std::optional<fastcoin_bitcoin_evidence> get (nano::store::transaction const &, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid) const;
	bool del (nano::store::write_transaction const &, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid);
	bool del_inclusion (nano::store::write_transaction const &, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid, nano::bitcoin::hash_bytes const & block_hash);
	/** Insert into a bounded pending table, evicting its oldest record when full. */
	bool put_if_capacity (nano::store::write_transaction const &, fastcoin_bitcoin_evidence const &, size_t max_records, std::optional<fastcoin_bitcoin_evidence> * evicted = nullptr);
	std::vector<fastcoin_bitcoin_evidence> all (nano::store::transaction const &) const;
	void for_each (nano::store::transaction const &, std::function<void (fastcoin_bitcoin_evidence const &)> const &) const;
	size_t count (nano::store::transaction const &) const;

	static constexpr size_t max_raw_transaction_size = 4'000'000;
	static constexpr size_t max_merkle_branch_length = 32;

private:
	nano::store::backend & backend;
	nano::store::table table;
};
}
