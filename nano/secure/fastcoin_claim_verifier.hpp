// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#pragma once

#include <nano/lib/blocks.hpp>
#include <nano/secure/fastcoin_bitcoin_types.hpp>

#include <vector>

namespace nano::fastcoin
{
enum class claim_verification_status
{
	valid,
	/** The mempool transaction or Bitcoin inclusion and account output are verified, but maturity is below threshold. */
	valid_immature,
	not_yet_synced,
	invalid
};

struct state_claim_output
{
	std::uint32_t vout{};
	nano::amount raw_amount{};
};

struct state_claim_verification_result
{
	claim_verification_status status{ claim_verification_status::invalid };
	nano::bitcoin::hash_bytes bitcoin_genesis{};
	nano::bitcoin::hash_bytes txid{};
	std::vector<state_claim_output> outputs;
};

/** Node-local verification of Bitcoin txids referenced by ordinary state blocks. */
class claim_verifier
{
public:
	virtual ~claim_verifier () = default;
	/** Verify an ordinary state block's unresolved link as a Bitcoin txid. */
	virtual state_claim_verification_result verify_state_claim (nano::account const &, nano::link const &) const { return {}; }
	/** Track an unfinalized claim for maturity activation and disappearance checks. */
	virtual void track_immature_claim (nano::account const &, nano::link const &, nano::block_hash const &) const {}
	virtual void forget_immature_claim (nano::block_hash const &) const {}
};
}
