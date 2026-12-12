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
#include <string>
#include <tuple>
#include <thread>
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

	void maintenance ();

	nano::container_info container_info () const;

	// Response/conclusion hooks
	bool process (nano::messages::asc_pull_ack::topo_index_payload const & response, async_tag const & tag);
	bool process (nano::messages::asc_pull_ack::blocks_payload const & response, async_tag const & tag);
	bool process (nano::messages::asc_pull_ack::blocks_random_evidence_payload const & response, async_tag const & tag);
	bool process (nano::messages::asc_pull_ack::bitcoin_headers_payload const & response, async_tag const & tag);
	void gossip_candidate (nano::store::ledger::fastcoin_bitcoin_candidate const &);
	void gossip_evidence (nano::store::ledger::fastcoin_bitcoin_evidence const &);
	void gossip_spend_alert (nano::bitcoin::hash_bytes const &, nano::bitcoin::hash_bytes const &, std::vector<uint8_t> const &);
	bool process_gossip (nano::messages::asc_pull_ack::blocks_random_evidence_payload const &, std::shared_ptr<nano::transport::channel> const &);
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
	void send_gossip_record (uint8_t kind, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid,
	nano::bitcoin::hash_bytes const & block_hash, std::span<uint8_t const> body, std::shared_ptr<nano::transport::channel> const & exclude = {});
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
	std::thread submit_thread;

	// Claim-link hashes that should be looked up as Bitcoin evidence rather than Nano blocks
	std::deque<nano::block_hash> peer_evidence_requests;
	std::unordered_set<nano::block_hash> peer_evidence_requested;
	std::atomic<bool> bitcoin_header_sync_requested{ false };
	std::atomic<bool> bitcoin_evidence_promotion_requested{ false };
	struct gossip_transfer_key
	{
		std::string peer;
		uint8_t kind{};
		nano::bitcoin::hash_bytes genesis{};
		nano::bitcoin::hash_bytes txid{};
		nano::bitcoin::hash_bytes block_hash{};
		bool operator< (gossip_transfer_key const & other) const
		{
			return std::tie (peer, kind, genesis, txid, block_hash) < std::tie (other.peer, other.kind, other.genesis, other.txid, other.block_hash);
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

	// Pre-check ledger reads run here, off the message thread
	nano::thread_pool spearhead_workers;
	nano::thread_pool repair_workers;

	// Paces repair-head page scans: the repair sweep re-verifies the discovered range indefinitely, and each page is a
	// ledger read, so it must not run at line rate like the spearhead does
	nano::rate_limiter repair_limiter;

	// Rate-limits the "not enough peers" warning while discovery is starved
	nano::interval starvation_warning_interval;
	nano::interval peer_candidate_expiry_interval;
};
}
