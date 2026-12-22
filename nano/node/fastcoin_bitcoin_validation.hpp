// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#pragma once

#include <nano/secure/fastcoin_claim_verifier.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_evidence.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_header.hpp>
#include <nano/store/ledger_store.hpp>

#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace nano::fastcoin
{
enum class bitcoin_header_result
{
	valid,
	missing_parent,
	invalid
};

enum class bitcoin_evidence_result
{
	valid,
	immature,
	missing_header,
	inactive_chain,
	invalid
};

struct bitcoin_transaction_output
{
	uint64_t satoshis{};
	std::vector<uint8_t> script;
};

struct bitcoin_transaction_input
{
	nano::bitcoin::hash_bytes previous_txid{};
	uint32_t previous_output_index{};
	std::vector<uint8_t> script_sig;
	std::vector<std::vector<uint8_t>> witness;
};

struct bitcoin_op0_spend_match
{
	nano::account account{};
	nano::bitcoin::hash_bytes previous_txid{};
	uint32_t previous_output_index{};
};

// Use within one write transaction for one chain. Discard after commit or
// any external modification to the best-chain index.
struct bitcoin_header_validation_cache
{
	std::optional<nano::bitcoin::hash_bytes> genesis;
	std::string network;
	nano::bitcoin::hash_bytes tip{};
	std::deque<uint32_t> times;
	std::optional<nano::store::ledger::fastcoin_bitcoin_header> parent;
	std::optional<uint32_t> work_bits;
	std::array<uint8_t, 32> work{};
	std::optional<uint32_t> target_bits;
	std::array<uint8_t, 32> target{};
	bool best_tip_loaded{};
	std::optional<nano::store::ledger::fastcoin_bitcoin_header_tip> best_tip;
};

/** Validate a candidate header, persist its cumulative work, and update the best-work chain. */
bitcoin_header_result validate_bitcoin_header (
nano::store::ledger_store &, nano::store::write_transaction const &, std::string_view network,
nano::bitcoin::hash_bytes const & genesis, nano::store::ledger::fastcoin_bitcoin_header const &, bitcoin_header_validation_cache * = nullptr);

/** Derive the hash from raw bytes and validate before storing the header. */
bitcoin_header_result validate_raw_bitcoin_header (
nano::store::ledger_store &, nano::store::write_transaction const &, std::string_view network,
nano::bitcoin::hash_bytes const & genesis, nano::store::ledger::fastcoin_bitcoin_header &, bitcoin_header_validation_cache * = nullptr);

/** Apply a peer batch, publishing the validated prefix even if a later header fails. */
bool apply_peer_bitcoin_headers (nano::store::ledger_store &, nano::store::write_transaction const &,
std::string_view network, nano::bitcoin::hash_bytes const & genesis,
nano::bitcoin::hash_bytes const & base_hash, std::vector<nano::store::ledger::fastcoin_bitcoin_header> &,
nano::bitcoin::hash_bytes * last_hash = nullptr);

/** Check raw transaction txid and its Merkle branch against the validated best chain and maturity. */
bitcoin_evidence_result validate_bitcoin_evidence (
nano::store::ledger_store &, nano::store::transaction const &, nano::bitcoin::hash_bytes const & genesis,
nano::store::ledger::fastcoin_bitcoin_evidence const &, uint32_t required_confirmations);

/** Parse a serialized Bitcoin transaction and return its non-witness txid and outputs. */
bool parse_bitcoin_transaction (
std::vector<uint8_t> const &, nano::bitcoin::hash_bytes & txid, std::vector<bitcoin_transaction_output> & outputs,
std::vector<bitcoin_transaction_input> * inputs = nullptr);

/** Find known OP_0 outputs whose witness reveals a P2WSH script preimage. This does not execute the script. */
std::vector<bitcoin_op0_spend_match> detect_op0_witness_preimages (
nano::store::ledger_store &, nano::store::transaction const &, nano::bitcoin::hash_bytes const & genesis,
std::vector<bitcoin_transaction_input> const & inputs);

/** Match a Fastcoin account's exact OP_0 or OP_RETURN burn script. */
bool matches_burn_script (std::vector<uint8_t> const &, nano::account const &);

/** Sum valid positive outputs once per account. Accounts with an unsupported or overflowing total are omitted. */
std::map<nano::account, uint64_t> claimable_output_totals (std::vector<bitcoin_transaction_output> const &);

/** Require at least one matching output, with every matching amount and their total claimable. */
bool has_valid_claim_outputs (std::vector<bitcoin_transaction_output> const &, nano::account const &);

/** Remove stored account candidates and Bitcoin evidence that cannot support any positive Fastcoin output. */
bool purge_unclaimable_bitcoin_records (nano::store::ledger_store &);

/** Electrum script hashes are SHA256(script) with the digest bytes reversed for display. */
nano::bitcoin::hash_bytes electrum_script_hash (std::vector<uint8_t> const & script);

/** Claim verifier backed by independently validated headers and trusted evidence in the node store. */
class stored_bitcoin_claim_verifier final : public nano::fastcoin::claim_verifier
{
public:
	stored_bitcoin_claim_verifier (nano::store::ledger_store &, std::string network, uint32_t required_confirmations,
	std::shared_ptr<nano::fastcoin::claim_verifier const> primary = {});
	state_claim_verification_result verify_state_claim (nano::account const &, nano::link const &) const override;

private:
	nano::store::ledger_store & store;
	std::string network;
	nano::bitcoin::hash_bytes genesis;
	uint32_t required_confirmations;
	std::shared_ptr<nano::fastcoin::claim_verifier const> primary;
};
}
