// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#pragma once

#include <nano/secure/fastcoin_claim_verifier.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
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
namespace fastcoin
{
	/** Return the configured Bitcoin chain ID in outpoint-key byte order. */
	nano::bitcoin::hash_bytes bitcoin_genesis (std::string const & network);

	struct wallet_deposit
	{
		nano::link txid;
		std::uint32_t vout;
		std::uint64_t satoshis;
		std::uint32_t confirmations;
		bool mature;
	};

	struct deposit_cursor
	{
		std::uint32_t history{};
		std::uint32_t output{};
	};

	struct wallet_deposit_page
	{
		std::string address;
		std::vector<wallet_deposit> deposits;
		std::optional<deposit_cursor> next;
		bool ready{};
	};

	/** Thin adapter to the operator-owned loopback Bitcoin verifier. */
	class bitcoin_service final : public claim_verifier
	{
	public:
		bitcoin_service (nano::node_config const &, nano::logger &);
		~bitcoin_service () override;

		bitcoin_service (bitcoin_service const &) = delete;
		bitcoin_service & operator= (bitcoin_service const &) = delete;

		void start ();
		void stop ();
		/** Refresh the local verifier's health and selected Bitcoin tip. */
		void synchronize_once ();
		nano::fastcoin::state_claim_verification_result verify_state_claim (nano::account const &, nano::link const &) const override;
		void set_deferred_claim_trigger (std::function<void (nano::block_hash const &)>);
		void set_claim_revalidation_trigger (std::function<void ()>);
		bool is_synchronized () const;
		/** Account history for display in the embedded wallet. Admission uses exact claim verdicts. */
		wallet_deposit_page wallet_deposits (nano::account const &, deposit_cursor) const;

	private:
		friend class nano::node;
		void run ();
		bool refresh_claim ();
		void set_view (std::string revision, std::string tip);
		/** Called with mutex held; retain capacity only for current unchecked/pending work. */
		void trim_claim_cache (std::size_t spare = 0) const;
		state_claim_verification_result fetch_state_claim (nano::account const &, nano::link const &, std::string const & revision);
		std::string request_json (std::string const &, std::uint32_t timeout_ms = 0) const;

		nano::node_config const & config;
		nano::logger & logger;
		mutable std::mutex mutex;
		mutable std::condition_variable condition;
		std::mutex refresh_mutex;
		std::atomic_bool stop_requested{ false };
		std::thread worker;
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
			std::list<claim_key>::iterator position;
			claim_schedule::iterator scheduled;
		};
		mutable std::map<claim_key, cached_claim> claim_cache;
		// Only untracked verdicts may be evicted; an end position denotes a tracked key.
		mutable std::list<claim_key> claim_order;
		std::function<void (nano::block_hash const &)> deferred_claim_trigger;
		std::function<void ()> claim_revalidation_trigger;
	};
}
}
