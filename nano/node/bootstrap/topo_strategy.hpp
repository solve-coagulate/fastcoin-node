#pragma once

#include <nano/lib/interval.hpp>
#include <nano/lib/rate_limiting.hpp>
#include <nano/lib/thread_pool.hpp>
#include <nano/messages/fwd.hpp>
#include <nano/node/bootstrap/bootstrap_context.hpp>
#include <nano/node/bootstrap/topo_blocks.hpp>
#include <nano/node/bootstrap/topo_gaps.hpp>
#include <nano/node/bootstrap/topo_scan.hpp>
#include <nano/node/bootstrap/topo_skip_policy.hpp>
#include <nano/secure/fwd.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_candidate.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_evidence.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <unordered_set>

namespace nano::bootstrap
{
/*
 * Topology bootstrap strategy.
 *
 * Owns three driver threads and a background worker pool, and drives two engines:
 *  - topo_scan walks the peers' topo index across heads and retires pages to the worker pool for
 *    a ledger pre-check (already-present blocks are dropped, the rest become fetch candidates).
 *  - topo_blocks fetches the candidates via random-block requests and releases them to the block
 *    processor in topological order.
 */
class topo_strategy
{
public:
	explicit topo_strategy (bootstrap_context &);

	void start ();
	void stop ();

	void reset ();

	void maintenance (nano::unique_lock<nano::mutex> &);

	nano::container_info container_info () const;

	// Response/conclusion hooks
	bool process (nano::messages::asc_pull_ack::topo_index_payload const & response, async_tag const & tag);
	bool process (nano::messages::asc_pull_ack::blocks_payload const & response, async_tag const & tag);
	bool process (nano::messages::asc_pull_ack::blocks_random_evidence_payload const & response, async_tag const & tag);
	bool process (nano::messages::asc_pull_ack::bitcoin_headers_payload const & response, async_tag const & tag, nano::unique_lock<nano::mutex> * lock = nullptr);
	void gossip_candidate (nano::store::ledger::fastcoin_bitcoin_candidate const &);
	void gossip_evidence (nano::store::ledger::fastcoin_bitcoin_evidence const &);
	void gossip_spend_alert (nano::bitcoin::hash_bytes const &, nano::bitcoin::hash_bytes const &, std::vector<uint8_t> const &);
	bool announce_bitcoin_account (nano::state_block const &);
	bool has_evidence_continuation (async_tag const &) const;
	bool holds_header_range_channel (id_t id) const;
	bool process_evidence_page (nano::messages::asc_pull_ack::blocks_random_evidence_payload const &, async_tag const &);
	bool process_gossip (nano::messages::asc_pull_ack::blocks_random_evidence_payload const &, std::shared_ptr<nano::transport::channel> const &);
	bool has_bitcoin_account_discovery_route (nano::account const &);
	void timeout (async_tag const & tag);
	void failure (async_tag const & tag);

	// Block-processor feedback
	void inspect (nano::block_status result, nano::block const & block, nano::bootstrap::strategy tag);
	void rollback (nano::account const & account);

private:
	// Driver loops (one thread each) and their single-iteration bodies
	void run_scan ();
	void run_fetch ();
	void run_bitcoin_header_sync ();
	void run_bitcoin_evidence_promotion ();
	void run_submit ();
	void scan_one ();
	void fetch_one ();
	void submit_one ();
	void promote_pending_bitcoin_evidence ();
	bool send_gossip_record (uint8_t kind, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid,
	nano::bitcoin::hash_bytes const & block_hash, std::span<uint8_t const> body, std::shared_ptr<nano::transport::channel> const & exclude = {}, std::shared_ptr<nano::transport::channel> const & target = {});
	void sync_bitcoin_account_inventories ();
	void schedule_bitcoin_unclaimable_cleanup ();
	void cleanup_unclaimable_bitcoin_data ();
	bool reserve_discovery_result (nano::account const &, nano::bitcoin::hash_bytes const &, nano::bitcoin::hash_bytes const &,
	std::shared_ptr<nano::transport::channel> const &, bool & already_reserved);
	bool reserve_discovery_proof (nano::account const &, nano::bitcoin::hash_bytes const &, nano::bitcoin::hash_bytes const &, nano::bitcoin::hash_bytes const &, std::shared_ptr<nano::transport::channel> const &);
	void schedule_discovery_fallback (nano::account const &, nano::bitcoin::hash_bytes const &, std::vector<uint8_t>, std::vector<std::shared_ptr<nano::transport::channel>>);
	bool process_gossip_complete (uint8_t kind, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid,
	nano::bitcoin::hash_bytes const & block_hash, std::vector<uint8_t> const & body, std::shared_ptr<nano::transport::channel> const & source);

	// Route a retired page to its head class's pre-check pool (spearhead vs repair)
	void post_precheck (topo_scan::page page);

	// Worker-pool task: drop already-present blocks, hand the rest to the fetch engine
	void precheck (head_index head, std::deque<nano::topo_key> entries);

private:
	bootstrap_context & ctx;

	topo_scan scan;
	topo_blocks blocks;
	topo_gaps gaps;
	topo_skip_policy skip_policy;

	std::thread scan_thread;
	std::thread fetch_thread;
	std::thread bitcoin_header_sync_thread;
	std::thread bitcoin_evidence_promotion_thread;
	std::map<std::string, std::map<nano::account, std::vector<uint8_t>>> bitcoin_inventory_advertised;
	std::map<std::pair<std::string, nano::account>, std::chrono::steady_clock::time_point> bitcoin_inventory_retry;
	std::mutex bitcoin_inventory_sync_mutex;
	std::chrono::steady_clock::time_point bitcoin_inventory_refresh{};
	std::atomic_bool bitcoin_inventory_snapshot_dirty{ true };
	struct bitcoin_inventory_snapshot_entry
	{
		std::vector<uint8_t> summary;
		std::vector<nano::bitcoin::hash_bytes> txids;
		std::vector<std::pair<nano::bitcoin::hash_bytes, nano::bitcoin::hash_bytes>> proof_ids;
	};
	std::map<nano::account, bitcoin_inventory_snapshot_entry> bitcoin_inventory_snapshot;
	std::map<std::pair<std::string, nano::account>, std::chrono::steady_clock::time_point> bitcoin_inventory_requests;
	std::map<std::string, std::deque<std::chrono::steady_clock::time_point>> bitcoin_inventory_peer_requests;
	struct bitcoin_inventory_response_cursor
	{
		std::size_t candidate_index{};
		std::size_t proof_index{};
		bool proofs_first{};
	};
	std::map<std::pair<std::string, nano::account>, bitcoin_inventory_response_cursor> bitcoin_inventory_response_cursors;
	std::map<std::tuple<std::string, nano::account, std::vector<uint8_t>>, std::chrono::steady_clock::time_point> bitcoin_inventory_summaries;
	std::map<std::tuple<std::string, nano::account, nano::bitcoin::hash_bytes>, std::chrono::steady_clock::time_point> bitcoin_inventory_pending;
	std::thread submit_thread;

	// Claim-link hashes that should be looked up as Bitcoin evidence rather than Nano blocks
	std::deque<nano::block_hash> peer_evidence_requests;
	struct evidence_page_transfer
	{
		std::vector<uint8_t> bytes;
		nano::bitcoin::hash_bytes inclusion{};
		uint32_t total{};
		std::chrono::steady_clock::time_point deadline;
	};
	// Protected by ctx.mutex, with at most one transfer per requested txid.
	std::map<nano::block_hash, evidence_page_transfer> evidence_pages;
	std::deque<std::pair<bitcoin_evidence_query, std::shared_ptr<nano::transport::channel>>> evidence_continuations;
	std::unordered_set<nano::block_hash> peer_evidence_requested;
	std::map<nano::block_hash, nano::account> evidence_retry_exclude;
	// Accessed under ctx.mutex, including from the header sync driver.
	struct header_range_session
	{
		std::shared_ptr<nano::transport::channel> channel;
		uint32_t anchor_height{};
		nano::bitcoin::hash_bytes anchor_hash{};
		uint64_t id{};
		id_t locator_id{};
		uint32_t next_fetch{};
		uint32_t next_apply{};
		nano::bitcoin::hash_bytes applied_hash{};
		bool applying{};
		std::map<uint32_t, nano::messages::asc_pull_ack::bitcoin_headers_payload> completed;
		std::set<uint32_t> retry;
		std::map<uint32_t, unsigned> retry_attempts;
		unsigned in_flight{};
		std::map<nano::account, unsigned> peer_load;
	};
	std::optional<header_range_session> header_ranges;
	void retry_header_range (bitcoin_headers_query const &, nano::account const &);
	uint64_t next_header_range_session{};
	std::chrono::steady_clock::time_point header_range_retry{};
	bool apply_bitcoin_headers (nano::messages::asc_pull_ack::bitcoin_headers_payload const &, bitcoin_headers_query const &, nano::bitcoin::hash_bytes * last_hash = nullptr);
	std::atomic<bool> bitcoin_header_sync_requested{ false };
	std::atomic<bool> bitcoin_evidence_promotion_requested{ false };
	struct gossip_transfer_key
	{
		std::string peer;
		uint8_t version{};
		uint8_t kind{};
		nano::bitcoin::hash_bytes genesis{};
		nano::bitcoin::hash_bytes txid{};
		nano::bitcoin::hash_bytes block_hash{};
		nano::bitcoin::hash_bytes account{};
		nano::bitcoin::hash_bytes inclusion_hash{};
		bool operator< (gossip_transfer_key const & other) const
		{
			return std::tie (peer, version, kind, genesis, txid, block_hash, account, inclusion_hash) < std::tie (other.peer, other.version, other.kind, other.genesis, other.txid, other.block_hash, other.account, other.inclusion_hash);
		}
	};
	struct gossip_transfer
	{
		uint32_t total_size{};
		std::vector<uint8_t> bytes;
		std::map<uint32_t, uint32_t> ranges;
		std::chrono::steady_clock::time_point expires;
	};
	std::mutex gossip_mutex;
	std::map<gossip_transfer_key, gossip_transfer> gossip_transfers;
	std::map<nano::account, std::chrono::steady_clock::time_point> discovery_cooldowns;
	struct discovery_route
	{
		std::chrono::steady_clock::time_point expires;
		nano::bitcoin::hash_bytes request_id{};
		std::unordered_set<std::string> peers;
		std::vector<std::shared_ptr<nano::transport::channel>> fallback_peers;
		std::shared_ptr<nano::transport::channel> upstream;
		std::vector<uint8_t> announcement;
		std::set<nano::bitcoin::hash_bytes> results_forwarded;
		std::set<std::pair<nano::bitcoin::hash_bytes, nano::bitcoin::hash_bytes>> proofs_forwarded;
	};
	using discovery_route_key = std::pair<nano::account, nano::bitcoin::hash_bytes>;
	std::map<discovery_route_key, discovery_route> discovery_routes;
	std::atomic<std::size_t> active_discovery_searches{ 0 };

	// Pre-check ledger reads run here, off the message thread
	nano::thread_pool spearhead_workers;
	nano::thread_pool repair_workers;

	// Paces repair-head page scans: the repair sweep re-verifies the discovered range indefinitely, and each page is a
	// ledger read, so it must not run at line rate like the spearhead does
	nano::rate_limiter repair_limiter;

	// Rate-limits the "not enough peers" warning while discovery is starved
	nano::interval starvation_warning_interval;
	nano::interval peer_candidate_expiry_interval;
	std::atomic_bool bitcoin_unclaimable_cleanup_started{ false };
};
}
