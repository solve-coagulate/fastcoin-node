#pragma once

#include <nano/lib/numbers.hpp>
#include <nano/secure/fastcoin_bitcoin_types.hpp>
#include <nano/store/backend.hpp>
#include <nano/store/meta.hpp>

#include <cstdint>
#include <vector>

namespace nano::store::ledger
{
/**
 * Globally unique Bitcoin output identity. Hash byte arrays use Bitcoin's
 * internal/wire order, and vout is encoded big-endian in the database key.
 */
struct fastcoin_outpoint_key
{
	nano::bitcoin::hash_bytes bitcoin_genesis{};
	nano::bitcoin::hash_bytes txid{};
	uint32_t vout{};

	bool operator== (fastcoin_outpoint_key const &) const = default;
};

/** The Fastcoin ledger claim that consumed an outpoint and its minted amount. */
struct fastcoin_outpoint_info
{
	nano::block_hash claim_block{};
	nano::account account{};
	nano::amount raw_amount{};

	bool operator== (fastcoin_outpoint_info const &) const = default;
};

class fastcoin_outpoint_view
{
public:
	explicit fastcoin_outpoint_view (nano::store::backend &);

	/** Insert only if unconsumed. The caller's write transaction covers this operation and related ledger updates. */
	bool put (nano::store::write_transaction const &, fastcoin_outpoint_key const &, fastcoin_outpoint_info const &);
	/** Delete a reservation/claim as part of rollback in the caller's write transaction. */
	bool del (nano::store::write_transaction const &, fastcoin_outpoint_key const &);
	bool exists (nano::store::transaction const &, fastcoin_outpoint_key const &) const;
	bool has_claim (nano::store::transaction const &, nano::block_hash const &) const;
	/** Unique persisted claims; used to revalidate ledger claims after Bitcoin reorganizations. */
	std::vector<fastcoin_outpoint_info> claims (nano::store::transaction const &) const;
	std::vector<std::pair<fastcoin_outpoint_key, fastcoin_outpoint_info>> for_claim_block (nano::store::transaction const &, nano::block_hash const &) const;
	/** Read the transactionally maintained issuance counter under the caller's snapshot. */
	nano::amount total_issued (nano::store::transaction const &) const;

private:
	nano::store::backend & backend;
	nano::store::meta_view meta;
};
}
