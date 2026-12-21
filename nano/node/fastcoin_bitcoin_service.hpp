// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#pragma once

#include <nano/secure/fastcoin_claim_verifier.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_candidate.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_evidence.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace nano
{
class logger;
class node;
class node_config;
namespace store
{
	class ledger_store;
}
namespace fastcoin
{
	enum class bitcoin_evidence_result;

	/** Return the configured Bitcoin chain ID in outpoint-key byte order. */
	nano::bitcoin::hash_bytes bitcoin_genesis (std::string const & network);

	struct wallet_deposit
	{
		struct output
		{
			uint32_t vout{};
			uint64_t satoshis{};
			bool claimed{};
			std::string script_type;
		};

		nano::link txid;
		uint64_t satoshis{};
		uint32_t output_count{};
		uint32_t confirmations{};
		bool provider_reports_confirmed{};
		bool proof_verified{};
		bool mature{};
		bool claim_eligible{};
		uint32_t claimed_output_count{};
		uint64_t unclaimed_satoshis{};
		uint32_t provider_height{};
		uint32_t provider_transaction_position{};
		uint64_t provider_history_order{};
		uint64_t first_seen{};
		std::vector<uint8_t> raw_transaction;
		std::vector<output> outputs;
	};

	struct wallet_deposit_page
	{
		std::vector<wallet_deposit> deposits;
		bool providers_available{};
		bool local_scan_complete{ true };
		bool provider_scan_complete{};
	};

	/** Fetches candidate data from optional, untrusted Electrum SPV providers. */
	class bitcoin_service final : public claim_verifier
	{
	public:
		bitcoin_service (nano::node_config const &, nano::logger &, nano::store::ledger_store &);
		~bitcoin_service () override;

		bitcoin_service (bitcoin_service const &) = delete;
		bitcoin_service & operator= (bitcoin_service const &) = delete;

		void start ();
		void stop ();
		/** Refresh headers, pending claim evidence, and bounded Bitcoin candidates for signed ledger accounts. */
		void synchronize_once ();
		nano::fastcoin::state_claim_verification_result verify_state_claim (nano::account const &, nano::link const &) const override;
		void set_deferred_claim_trigger (std::function<void (nano::block_hash const &)>);
		void set_claim_revalidation_trigger (std::function<void ()>);
		void set_candidate_broadcast_trigger (std::function<void (nano::store::ledger::fastcoin_bitcoin_candidate const &)>);
		void set_spend_alert_broadcast_trigger (std::function<void (nano::bitcoin::hash_bytes const &, nano::bitcoin::hash_bytes const &, std::vector<uint8_t> const &)>);
		void set_evidence_broadcast_trigger (std::function<void (nano::store::ledger::fastcoin_bitcoin_evidence const &)>);
		bool is_synchronized () const;
		std::optional<uint32_t> bitcoin_header_height () const;
		/** List local claims and retained candidates, with optional provider history discovery and local proof checks.
		 * Candidate and proof persistence follows the existing signed-account policy; callers cannot override it.
		 */
		wallet_deposit_page wallet_deposits (nano::account const &, bool query_spv = true, std::size_t max_results = 100'000,
		bool include_raw_transactions = false,
		std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt);

	private:
		friend class nano::node;
		void run ();
		void claim_worker ();
		bool refresh_claim ();
		void set_view (std::string revision, std::string tip);
		/** Called with mutex held; retain capacity only for current unchecked/pending work. */
		void trim_claim_cache (std::size_t spare = 0) const;
		state_claim_verification_result fetch_state_claim (nano::account const &, nano::link const &, std::string const & revision,
		std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt, bool persist_evidence = true, bool require_stored_account = false);
		nano::fastcoin::bitcoin_evidence_result persist_claim_evidence (
		nano::account const &, nano::link const &, uint32_t height, std::string const & server, std::optional<std::vector<uint8_t>> raw_transaction = std::nullopt,
		std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt, bool persist_evidence = true, bool require_stored_account = false, uint32_t * confirmations = nullptr,
		bool * txid_commits_to_non_matching_outputs = nullptr);
		void synchronize_headers (std::string const & server, uint32_t source_tip_height, nano::bitcoin::hash_bytes const & source_tip_hash);
		void scan_signed_account_candidates ();

		nano::node_config const & config;
		nano::logger & logger;
		nano::store::ledger_store & store;
		mutable std::mutex mutex;
		mutable std::condition_variable condition;
		std::mutex refresh_mutex;
		// Header-sync candidates learned from Electrum peer lists, guarded by refresh_mutex.
		std::vector<std::string> discovered_header_peers;
		std::atomic_bool stop_requested{ false };
		std::thread worker;
		std::vector<std::thread> claim_workers;
		std::string view_revision;
		std::string view_tip;
		std::uint64_t view_epoch{};
		using claim_key = std::pair<nano::account, nano::link>;
		using clock = std::chrono::steady_clock;
		using claim_schedule = std::multimap<clock::time_point, claim_key>;
		mutable claim_schedule scheduled_claims;
		struct cached_claim
		{
			state_claim_verification_result result{ claim_verification_status::not_yet_synced };
			std::uint64_t view_epoch{};
			bool in_flight{};
			std::list<claim_key>::iterator position;
			claim_schedule::iterator scheduled;
		};
		mutable std::map<claim_key, cached_claim> claim_cache;
		// Only untracked verdicts may be evicted; an end position denotes a tracked key.
		mutable std::list<claim_key> claim_order;
		std::function<void (nano::block_hash const &)> deferred_claim_trigger;
		std::function<void ()> claim_revalidation_trigger;
		std::function<void (nano::store::ledger::fastcoin_bitcoin_candidate const &)> candidate_broadcast_trigger;
		std::function<void (nano::bitcoin::hash_bytes const &, nano::bitcoin::hash_bytes const &, std::vector<uint8_t> const &)> spend_alert_broadcast_trigger;
		std::function<void (nano::store::ledger::fastcoin_bitcoin_evidence const &)> evidence_broadcast_trigger;
		nano::account account_scan_cursor{};
		bool account_scan_cursor_set{};
		std::optional<nano::account> watch_scan_cursor;
		std::map<nano::account, nano::link> bitcoin_transaction_scan_cursors;
	};
}
}
