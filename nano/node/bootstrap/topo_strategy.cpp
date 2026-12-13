#include <nano/lib/blocks.hpp>
#include <nano/lib/container_info.hpp>
#include <nano/lib/logging.hpp>
#include <nano/lib/node_capabilities.hpp>
#include <nano/lib/saturate.hpp>
#include <nano/lib/stats.hpp>
#include <nano/lib/stream.hpp>
#include <nano/lib/thread_roles.hpp>
#include <nano/lib/threading.hpp>
#include <nano/messages/asc_pull.hpp>
#include <nano/node/block_processor.hpp>
#include <nano/node/bootstrap/queries.hpp>
#include <nano/node/bootstrap/topo_strategy.hpp>
#include <nano/node/bootstrap/verify.hpp>
#include <nano/node/fastcoin_bitcoin_validation.hpp>
#include <nano/node/unchecked_map.hpp>
#include <nano/secure/common.hpp>
#include <nano/secure/ledger.hpp>
#include <nano/secure/ledger_set_any.hpp>
#include <nano/store/ledger/topology.hpp>
#include <nano/store/ledger_store.hpp>

#include <algorithm>
#include <set>
#include <stdexcept>
#include <utility>
#include <vector>

using namespace std::chrono_literals;

namespace
{
// Per-pool cap on pre-check pages in flight; the scan loop back-pressures each head class on this so pages are never dropped
constexpr std::size_t max_precheck_tasks = 64;
// Maximum blocks released to the block processor per submit iteration
constexpr std::size_t max_submit_batch = 256;
constexpr std::size_t max_pending_peer_evidence = 1024;
constexpr std::size_t max_queued_peer_evidence_requests = 256;

std::optional<nano::store::ledger::fastcoin_bitcoin_evidence> decode_peer_evidence (std::vector<uint8_t> const & record)
{
	try
	{
		nano::bufferstream stream{ record.data (), record.size () };
		nano::store::ledger::fastcoin_bitcoin_evidence result;
		uint8_t version{};
		uint32_t raw_size{};
		uint8_t branch_size{};
		nano::read (stream, version);
		if (version != 1)
			return std::nullopt;
		nano::read (stream, result.bitcoin_genesis);
		nano::read (stream, result.txid);
		nano::read_big_endian (stream, raw_size);
		if (raw_size == 0 || raw_size > nano::store::ledger::fastcoin_bitcoin_evidence_view::max_raw_transaction_size)
			return std::nullopt;
		nano::read (stream, result.raw_transaction, raw_size);
		nano::read_big_endian (stream, result.inclusion_height);
		nano::read (stream, result.inclusion_block_hash);
		nano::read (stream, branch_size);
		if (result.inclusion_height == 0 || branch_size > nano::store::ledger::fastcoin_bitcoin_evidence_view::max_merkle_branch_length)
			return std::nullopt;
		result.merkle_branch.resize (branch_size);
		for (auto & hash : result.merkle_branch)
			nano::read (stream, hash);
		nano::read_big_endian (stream, result.transaction_position);
		if (!nano::at_end (stream))
			return std::nullopt;
		return result;
	}
	catch (std::runtime_error const &)
	{
		return std::nullopt;
	}
}
}

namespace nano::bootstrap
{
topo_strategy::topo_strategy (bootstrap_context & ctx_a) :
	ctx{ ctx_a },
	scan{ ctx.config.topo_scan, ctx.stats },
	blocks{ ctx.config.topo_scan, ctx.stats, ctx.logger },
	gaps{ ctx.config.topo_scan, ctx.stats },
	skip_policy{ ctx.config.topo_scan },
	spearhead_workers{ 1, nano::thread_role::name::bootstrap_topo_processing },
	repair_workers{ 1, nano::thread_role::name::bootstrap_topo_processing },
	repair_limiter{ ctx.config.topo_scan.repair_rate_limit }
{
	// Retire completed pages straight into the pre-check pipeline
	scan.sink = [this] (topo_scan::page page) {
		ctx.stats.inc (nano::stat::type::bootstrap_topo, nano::stat::detail::retire);
		post_precheck (std::move (page));
	};
}

void topo_strategy::start ()
{
	debug_assert (!scan_thread.joinable ());

	spearhead_workers.start ();
	repair_workers.start ();

	scan_thread = std::thread ([this] () {
		nano::thread_role::set (nano::thread_role::name::bootstrap_topo_scan);
		run_scan ();
	});
	fetch_thread = std::thread ([this] () {
		nano::thread_role::set (nano::thread_role::name::bootstrap_topo_fetch);
		run_fetch ();
	});
	if (ctx.fastcoin_bitcoin_enabled)
	{
		bitcoin_header_sync_thread = std::thread ([this] () {
			nano::thread_role::set (nano::thread_role::name::bootstrap_topo_fetch);
			run_bitcoin_header_sync ();
		});
		bitcoin_evidence_promotion_thread = std::thread ([this] () {
			nano::thread_role::set (nano::thread_role::name::bootstrap_topo_processing);
			run_bitcoin_evidence_promotion ();
		});
	}
	submit_thread = std::thread ([this] () {
		nano::thread_role::set (nano::thread_role::name::bootstrap_topo_submit);
		run_submit ();
	});
}

void topo_strategy::stop ()
{
	join_or_pass (scan_thread);
	join_or_pass (fetch_thread);
	join_or_pass (bitcoin_header_sync_thread);
	join_or_pass (bitcoin_evidence_promotion_thread);
	join_or_pass (submit_thread);
	spearhead_workers.stop ();
	repair_workers.stop ();
}

void topo_strategy::reset ()
{
	scan.reset ();
	blocks.reset ();
	gaps.reset ();
	skip_policy.reset ();
}

void topo_strategy::maintenance ()
{
	debug_assert (!ctx.mutex.try_lock ());

	gaps.evict (); // Drop stale gaps so a permanently-missing dependency can't wedge the spearhead
	scan.reconcile_heads (); // Grow the repair head count as the spearhead pushes the frontier higher

	// Periodically warn while discovery is stalled because the peer pool can't supply a scan's redundancy floor
	if (scan.starved () && starvation_warning_interval.elapse (5min))
	{
		ctx.logger.warn (nano::log::type::bootstrap, "Topology bootstrap: not enough topo-capable peers to reach the scan redundancy floor; discovery is stalled");
	}
}

/*
 * Scan
 */

void topo_strategy::run_scan ()
{
	nano::unique_lock<nano::mutex> lock{ ctx.mutex };
	while (!ctx.stopped)
	{
		lock.unlock ();
		ctx.stats.inc (nano::stat::type::bootstrap, nano::stat::detail::loop_topo_scan);
		scan_one ();
		lock.lock ();
	}
}

void topo_strategy::scan_one ()
{
	// Back-pressure: pause discovery while the fetch buffer is full
	ctx.wait ([this] () {
		return blocks.total_count () < ctx.config.topo_scan.max_buffered;
	});

	// Back-pressure each head class on its own pre-check pool (spearhead also on the gap backlog) so a saturated
	// pool gates only its class; next () never drops a page, which would strand its blocks out of the buffer.
	// Repair heads are additionally paced by their own rate limiter. The broad sweep needs the topo index: without it
	// the pre-check probes every entry by hash, a random-read storm when perpetual. The trailing band is a few pages
	// per spearhead fast-forward and heals what the jump skipped, so it stays on either way.
	std::optional<topo_scan::request> req;
	ctx.wait ([this, &req] () {
		bool const repair_open = repair_workers.queued_tasks () < max_precheck_tasks && repair_limiter.can_consume ();
		topo_scan::head_gates gates{
			.include_spearhead = gaps.count () < ctx.config.topo_scan.max_gaps && spearhead_workers.queued_tasks () < max_precheck_tasks,
			.include_trailing_repair = repair_open,
			.include_broad_repair = repair_open && ctx.ledger.flags.topo_index,
		};
		req = scan.next (gates);
		if (req && req->head != 0)
		{
			// Charge one page scan per repair round issued; a top-up of a partial round pays again, erring on the slow side
			// This thread is the limiter's only consumer, so the token the gate above saw is still there
			[[maybe_unused]] bool const charged = repair_limiter.try_consume ();
			debug_assert (charged);
		}
		return req.has_value ();
	});
	if (!req)
	{
		return;
	}

	// Acquire up to `fanout` distinct peers (topo index requests need the capability); the cross-round
	// `exclude` keeps a top-up from re-sampling peers already used for this cursor
	auto acquired = ctx.wait_channels (strategy::topology, { nano::node_capabilities::topo_index }, req->exclude, req->fanout);

	std::vector<std::pair<std::shared_ptr<nano::transport::channel>, id_t>> sends;
	{
		nano::lock_guard<nano::mutex> lock{ ctx.mutex };

		for (auto const & lease : acquired.leases)
		{
			auto const id = nano::bootstrap::generate_id ();

			bool dispatched = scan.dispatch (req->head, req->start, id, lease.node_id);
			if (dispatched)
			{
				sends.emplace_back (lease.channel, id);
			}
			else
			{
				ctx.stats.inc (nano::stat::type::bootstrap_topo, nano::stat::detail::stale);
			}
		}

		// An exhausted round may complete the spearhead immediately; the sink retires whatever it produces
		if (acquired.exhausted)
		{
			scan.exhausted (req->head, req->start);
			ctx.stats.inc (nano::stat::type::bootstrap_topo, nano::stat::detail::exhausted);
		}
	}

	topo_index_query query{};
	query.start = req->start;
	query.count = req->count;

	for (auto const & [channel, id] : sends)
	{
		ctx.send (channel, query, strategy::topology, id);
	}
}

/*
 * Fetch
 */

void topo_strategy::run_fetch ()
{
	nano::unique_lock<nano::mutex> lock{ ctx.mutex };
	while (!ctx.stopped)
	{
		lock.unlock ();
		ctx.stats.inc (nano::stat::type::bootstrap, nano::stat::detail::loop_topo_fetch);
		fetch_one ();
		lock.lock ();
	}
}

void topo_strategy::run_bitcoin_header_sync ()
{
	auto next_sync = std::chrono::steady_clock::time_point{};
	while (true)
	{
		ctx.wait ([this, &next_sync] () {
			if (ctx.stopped)
				return true;
			if (bitcoin_header_sync_requested.exchange (false) || std::chrono::steady_clock::now () >= next_sync)
				return true;
			return false;
		});
		{
			nano::lock_guard<nano::mutex> lock{ ctx.mutex };
			if (ctx.stopped)
				return;
		}

		bitcoin_headers_query query;
		query.bitcoin_genesis = ctx.bitcoin_genesis;
		{
			auto transaction = ctx.ledger.store.tx_begin_read ();
			if (auto const tip = ctx.ledger.store.fastcoin_bitcoin_header.best_tip (transaction, ctx.bitcoin_genesis))
			{
				uint32_t height = tip->height;
				uint32_t step = 1;
				while (query.locator.size () < nano::messages::asc_pull_req::bitcoin_headers_payload::max_locators)
				{
					if (auto const hash = ctx.ledger.store.fastcoin_bitcoin_header.best_active_hash (transaction, ctx.bitcoin_genesis, height))
						query.locator.push_back ({ height, *hash });
					if (height == 0)
						break;
					height = height > step ? height - step : 0;
					step = std::min<uint32_t> (step * 2, tip->height);
				}
				if (query.locator.empty () || query.locator.back ().height != 0)
				{
					if (auto const genesis_hash = ctx.ledger.store.fastcoin_bitcoin_header.best_active_hash (transaction, ctx.bitcoin_genesis, 0))
						query.locator.push_back ({ 0, *genesis_hash });
				}
			}
		}
		auto acquired = ctx.wait_channels (strategy::topology, { nano::node_capabilities::bitcoin_headers }, {}, 1);
		if (!acquired.leases.empty ())
		{
			ctx.send (acquired.leases.front ().channel, query, strategy::topology);
			next_sync = std::chrono::steady_clock::now () + 30s;
		}
	}
}

void topo_strategy::run_bitcoin_evidence_promotion ()
{
	auto next_sweep = std::chrono::steady_clock::now () + 30s;
	while (true)
	{
		ctx.wait ([this, &next_sweep] () {
			return ctx.stopped || bitcoin_evidence_promotion_requested.exchange (false)
			|| std::chrono::steady_clock::now () >= next_sweep;
		});
		{
			nano::lock_guard<nano::mutex> lock{ ctx.mutex };
			if (ctx.stopped)
				return;
		}
		promote_pending_bitcoin_evidence ();
		next_sweep = std::chrono::steady_clock::now () + 30s;
	}
}

void topo_strategy::fetch_one ()
{
	std::optional<topo_blocks::request> req;
	std::optional<nano::block_hash> evidence_txid;
	ctx.wait ([this, &req, &evidence_txid] () {
		req = blocks.next (ctx.config.topo_scan.fetch_batch);
		if (!req && !peer_evidence_requests.empty ())
		{
			evidence_txid = peer_evidence_requests.front ();
			peer_evidence_requests.pop_front ();
			return true;
		}
		return req.has_value () || evidence_txid.has_value ();
	});
	if (evidence_txid)
	{
		// Bitcoin evidence is optional for bootstrap progress. Do not park the topology
		// fetch thread indefinitely when the connected peer set has no evidence providers.
		nano::bootstrap::peer_probe_status const peer_status = [&] {
			nano::lock_guard<nano::mutex> lock{ ctx.mutex };
			return ctx.peers.probe ({ nano::node_capabilities::bitcoin_evidence });
		}();
		if (peer_status == nano::bootstrap::peer_probe_status::none)
		{
			nano::lock_guard<nano::mutex> lock{ ctx.mutex };
			peer_evidence_requested.erase (*evidence_txid);
			return;
		}

		auto acquired = ctx.wait_channels (strategy::topology, { nano::node_capabilities::bitcoin_evidence }, {}, 1);
		if (!acquired.leases.empty ())
		{
			bitcoin_evidence_query query{ *evidence_txid };
			ctx.send (acquired.leases.front ().channel, query, strategy::topology);
		}
		else
		{
			peer_evidence_requested.erase (*evidence_txid);
		}
		return;
	}
	if (!req)
	{
		return;
	}

	// Random block pulls are supported from protocol version 0x16 onward
	auto acquired = ctx.wait_channels (strategy::topology, { .minimum_protocol_version = ctx.network_constants.topo_bootstrap_protocol_version_min }, req->exclude, 1);

	std::vector<std::pair<std::shared_ptr<nano::transport::channel>, id_t>> sends;
	{
		nano::lock_guard<nano::mutex> lock{ ctx.mutex };

		for (auto const & lease : acquired.leases)
		{
			auto const id = nano::bootstrap::generate_id ();

			if (blocks.dispatch (*req, id, lease.node_id))
			{
				sends.emplace_back (lease.channel, id);
			}
			else
			{
				ctx.stats.inc (nano::stat::type::bootstrap_topo, nano::stat::detail::stale);
			}
		}

		if (acquired.exhausted)
		{
			blocks.exhausted (*req);
			ctx.stats.inc (nano::stat::type::bootstrap_topo, nano::stat::detail::exhausted);
		}
	}

	blocks_random_query query{};
	query.hashes = std::move (req->hashes);

	for (auto const & [channel, id] : sends)
	{
		ctx.send (channel, query, strategy::topology, id);
	}
}

/*
 * Submit
 */

void topo_strategy::run_submit ()
{
	nano::unique_lock<nano::mutex> lock{ ctx.mutex };
	while (!ctx.stopped)
	{
		lock.unlock ();
		ctx.stats.inc (nano::stat::type::bootstrap, nano::stat::detail::loop_topo_submit);
		submit_one ();
		lock.lock ();
	}
}

void topo_strategy::submit_one ()
{
	std::deque<std::shared_ptr<nano::block>> batch;
	ctx.wait ([this, &batch] () {
		batch = blocks.next_submit (max_submit_batch);
		return !batch.empty ();
	});
	if (batch.empty ())
	{
		return;
	}

	// Respect the topology strategy's own block processor fair-queue bucket before releasing
	ctx.wait_block_processor (strategy::topology);

	ctx.stats.add (nano::stat::type::bootstrap_topo, nano::stat::detail::submitted, batch.size ());

	auto const result = ctx.block_processor.add_many (batch, nano::block_source::bootstrap, ctx.submission_channel (strategy::topology), {}, strategy::topology);
	if (result.dropped > 0)
	{
		ctx.logger.warn (nano::log::type::bootstrap, "Topology bootstrap block processor rejected {} fetched blocks (accepted {} of {})", result.dropped, result.added, batch.size ());
	}
}

/*
 * Response handling
 */

bool topo_strategy::process (nano::messages::asc_pull_ack::topo_index_payload const & response, async_tag const & tag)
{
	debug_assert (!ctx.mutex.try_lock ());
	debug_assert (tag.type () == query_type::topo_index);

	release_assert (std::holds_alternative<topo_index_query> (tag.query));
	auto const & query = std::get<topo_index_query> (tag.query);

	auto const result = verify (response, query);

	if (result == verify_result::invalid)
	{
		ctx.stats.inc (nano::stat::type::bootstrap_verify_topo, nano::stat::detail::invalid);
		scan.cancel (tag.id); // the sink retires any page this completes
		return false;
	}

	ctx.stats.inc (nano::stat::type::bootstrap_verify_topo, result == verify_result::ok ? nano::stat::detail::ok : nano::stat::detail::nothing_new);
	ctx.stats.add (nano::stat::type::bootstrap_topo, nano::stat::detail::topo_indexes, response.entries.size ());

	scan.process (tag.id, response.entries); // the sink retires any page this completes

	return true;
}

bool topo_strategy::process (nano::messages::asc_pull_ack::blocks_payload const & response, async_tag const & tag)
{
	debug_assert (!ctx.mutex.try_lock ());
	debug_assert (tag.type () == query_type::blocks_random);

	release_assert (std::holds_alternative<blocks_random_query> (tag.query));
	auto const & query = std::get<blocks_random_query> (tag.query);

	auto result = verify (response, query);
	switch (result)
	{
		case verify_result::ok:
		{
			ctx.stats.inc (nano::stat::type::bootstrap_verify_topo, nano::stat::detail::ok);
			ctx.stats.add (nano::stat::type::bootstrap_topo, nano::stat::detail::fetched, response.blocks.size ());
			blocks.process (tag.id, response.blocks);
		}
		break;
		case verify_result::nothing_new:
		{
			ctx.stats.inc (nano::stat::type::bootstrap_verify_topo, nano::stat::detail::nothing_new);
			// No blocks returned; the requested entries stay pending and will be retried after cooldown
			blocks.process (tag.id, {});
		}
		break;
		case verify_result::invalid:
		{
			ctx.stats.inc (nano::stat::type::bootstrap_verify_topo, nano::stat::detail::invalid);
			blocks.process (tag.id, {});
		}
		break;
	}

	return result != verify_result::invalid;
}

bool topo_strategy::process (nano::messages::asc_pull_ack::blocks_random_evidence_payload const & response, async_tag const & tag)
{
	debug_assert (!ctx.mutex.try_lock ());
	bool const is_claim_evidence_request = tag.type () == query_type::bitcoin_evidence;
	debug_assert (tag.type () == query_type::blocks_random || is_claim_evidence_request);
	std::deque<nano::block_hash> requested_hashes;
	if (is_claim_evidence_request)
	{
		release_assert (std::holds_alternative<bitcoin_evidence_query> (tag.query));
		requested_hashes.push_back (std::get<bitcoin_evidence_query> (tag.query).txid);
	}
	else
	{
		release_assert (std::holds_alternative<blocks_random_query> (tag.query));
		requested_hashes = std::get<blocks_random_query> (tag.query).hashes;
	}
	blocks_random_query query{ requested_hashes };

	nano::messages::asc_pull_ack::blocks_payload block_response{};
	block_response.blocks = response.blocks;
	auto const block_result = verify (block_response, query);
	if (block_result == verify_result::invalid)
	{
		if (!is_claim_evidence_request)
			blocks.process (tag.id, {});
		else
			peer_evidence_requested.erase (requested_hashes.front ());
		return false;
	}

	std::set<nano::block_hash> requested{ query.hashes.begin (), query.hashes.end () };
	std::set<nano::block_hash> seen_evidence;
	std::vector<nano::store::ledger::fastcoin_bitcoin_evidence> pending;
	// Keep proof data only when a state claim explicitly requested it. Evidence
	// attached to ordinary random-block replies has no claim lifecycle to follow.
	if (is_claim_evidence_request)
	{
		for (auto const & record : response.evidence_records)
		{
			auto evidence = decode_peer_evidence (record);
			if (!evidence || evidence->bitcoin_genesis != ctx.bitcoin_genesis)
			{
				peer_evidence_requested.erase (requested_hashes.front ());
				return false;
			}
			nano::block_hash requested_hash{};
			std::reverse_copy (evidence->txid.begin (), evidence->txid.end (), requested_hash.bytes.begin ());
			if (!requested.contains (requested_hash) || !seen_evidence.insert (requested_hash).second)
			{
				peer_evidence_requested.erase (requested_hashes.front ());
				return false;
			}
			auto const waiting_claims = ctx.unchecked.get (requested_hash);
			auto const has_matching_claim = std::any_of (waiting_claims.begin (), waiting_claims.end (), [&] (nano::unchecked_info const & info) {
				return info.block && info.block->type () == nano::block_type::state
				&& info.block->link_field ().value_or (0).as_block_hash () == requested_hash;
			});
			if (!has_matching_claim)
				continue; // The claim was rolled back or otherwise left the unchecked dependency queue.
			pending.push_back (std::move (*evidence));
		}
	}

	if (!pending.empty () && ctx.ledger.store.get_mode () == nano::store::open_mode::read_write)
	{
		auto transaction = ctx.ledger.store.tx_begin_write ();
		// Reclaim records whose claim has disappeared before applying FIFO pressure.
		for (auto const & stored : ctx.ledger.store.fastcoin_pending_bitcoin_evidence.all (transaction))
		{
			nano::block_hash requested_hash{};
			std::reverse_copy (stored.txid.begin (), stored.txid.end (), requested_hash.bytes.begin ());
			auto const waiting_claims = ctx.unchecked.get (requested_hash);
			auto const has_matching_claim = std::any_of (waiting_claims.begin (), waiting_claims.end (), [&] (nano::unchecked_info const & info) {
				return info.block && info.block->type () == nano::block_type::state
				&& info.block->link_field ().value_or (0).as_block_hash () == requested_hash;
			});
			if (!has_matching_claim)
				ctx.ledger.store.fastcoin_pending_bitcoin_evidence.del (transaction, stored.bitcoin_genesis, stored.txid);
		}
		for (auto const & evidence : pending)
		{
			std::optional<nano::store::ledger::fastcoin_bitcoin_evidence> evicted;
			if (ctx.ledger.store.fastcoin_pending_bitcoin_evidence.put_if_capacity (transaction, evidence, max_pending_peer_evidence, &evicted)
			&& evicted)
			{
				nano::block_hash evicted_link{};
				std::reverse_copy (evicted->txid.begin (), evicted->txid.end (), evicted_link.bytes.begin ());
				auto const waiting_claims = ctx.unchecked.get (evicted_link);
				auto const still_waiting = std::any_of (waiting_claims.begin (), waiting_claims.end (), [&] (nano::unchecked_info const & info) {
					return info.block && info.block->type () == nano::block_type::state
					&& info.block->link_field ().value_or (0).as_block_hash () == evicted_link;
				});
				if (still_waiting && peer_evidence_requested.size () < max_queued_peer_evidence_requests
				&& peer_evidence_requested.insert (evicted_link).second)
					peer_evidence_requests.push_back (evicted_link);
			}
		}
		ctx.stats.add (nano::stat::type::bootstrap, nano::stat::detail::blocks, nano::stat::dir::in, pending.size ());
	}
	if (!peer_evidence_requests.empty ())
		ctx.condition.notify_all ();

	if (block_result == verify_result::ok)
	{
		ctx.stats.inc (nano::stat::type::bootstrap_verify_topo, nano::stat::detail::ok);
		ctx.stats.add (nano::stat::type::bootstrap_topo, nano::stat::detail::fetched, response.blocks.size ());
	}
	else
	{
		ctx.stats.inc (nano::stat::type::bootstrap_verify_topo, nano::stat::detail::nothing_new);
	}
	if (is_claim_evidence_request)
	{
		peer_evidence_requested.erase (requested_hashes.front ());
		if (!response.blocks.empty ())
		{
			ctx.block_processor.add_many (response.blocks, nano::block_source::bootstrap, ctx.submission_channel (strategy::topology), {}, strategy::topology);
		}
	}
	else
	{
		blocks.process (tag.id, response.blocks);
	}
	if (!pending.empty ())
	{
		bitcoin_evidence_promotion_requested.store (true);
		ctx.condition.notify_all ();
	}
	return true;
}

bool topo_strategy::process (nano::messages::asc_pull_ack::bitcoin_headers_payload const & response, async_tag const & tag)
{
	debug_assert (!ctx.mutex.try_lock ());
	if (tag.type () != query_type::bitcoin_headers || !std::holds_alternative<bitcoin_headers_query> (tag.query))
		return false;
	auto const & query = std::get<bitcoin_headers_query> (tag.query);
	if (response.bitcoin_genesis != ctx.bitcoin_genesis || response.bitcoin_genesis != query.bitcoin_genesis
	|| response.headers.size () > nano::messages::asc_pull_ack::bitcoin_headers_payload::max_headers
	|| response.tip_height > 10'000'000 || response.start_height > response.tip_height + uint64_t{ 1 })
		return false;
	if (response.start_height == 0)
	{
		if (response.base_hash != nano::bitcoin::hash_bytes{})
			return false;
	}
	else if (std::none_of (query.locator.begin (), query.locator.end (), [&] (auto const & point) {
				 return point.height == response.start_height - 1 && point.hash == response.base_hash;
			 }))
	{
		return false;
	}
	if (response.headers.empty ())
		return true;
	if (response.start_height + response.headers.size () - 1 > response.tip_height)
		return false;

	auto expected_parent = response.base_hash;
	std::vector<nano::store::ledger::fastcoin_bitcoin_header> candidates;
	candidates.reserve (response.headers.size ());
	uint32_t height = response.start_height;
	for (auto const & raw : response.headers)
	{
		if (height == 0)
		{
			if (std::any_of (raw.begin () + 4, raw.begin () + 36, [] (uint8_t byte) { return byte != 0; }))
				return false;
		}
		else if (!std::equal (expected_parent.begin (), expected_parent.end (), raw.begin () + 4))
			return false;
		auto const hash = nano::store::ledger::fastcoin_bitcoin_header_hash (raw);
		if (height == 0 && hash != ctx.bitcoin_genesis)
			return false;
		candidates.push_back ({ ctx.bitcoin_genesis, hash, height, raw });
		expected_parent = hash;
		++height;
	}
	if (ctx.ledger.store.get_mode () == nano::store::open_mode::read_write)
	{
		auto transaction = ctx.ledger.store.tx_begin_write ();
		auto const source_tip = ctx.ledger.store.fastcoin_bitcoin_header.source_tip (transaction, ctx.bitcoin_genesis);
		for (auto const & candidate : candidates)
		{
			if (!ctx.ledger.store.fastcoin_bitcoin_header.put_if_capacity (transaction, candidate))
				return false;
			if (nano::fastcoin::validate_bitcoin_header (ctx.ledger.store, transaction, ctx.bitcoin_network, ctx.bitcoin_genesis, candidate) != nano::fastcoin::bitcoin_header_result::valid)
				return false;
			// Preserve the direct source's active chain while it exists. Peer branches
			// are retained as candidates and can be selected after independent validation.
			if (!source_tip || candidate.height > source_tip->height)
				ctx.ledger.store.fastcoin_bitcoin_header.set_active (transaction, ctx.bitcoin_genesis, candidate.height, candidate.hash);
		}
		auto const & last = candidates.back ();
		if (!source_tip || last.height > source_tip->height)
			ctx.ledger.store.fastcoin_bitcoin_header.set_tip (transaction, ctx.bitcoin_genesis, { last.hash, last.height });
		ctx.stats.add (nano::stat::type::bootstrap, nano::stat::detail::bitcoin_headers, nano::stat::dir::in, candidates.size ());
	}
	if (response.headers.size () == nano::messages::asc_pull_ack::bitcoin_headers_payload::max_headers)
	{
		bitcoin_header_sync_requested.store (true);
	}
	bitcoin_evidence_promotion_requested.store (true);
	ctx.condition.notify_all ();
	return true;
}

void topo_strategy::promote_pending_bitcoin_evidence ()
{
	if (ctx.ledger.store.get_mode () != nano::store::open_mode::read_write)
		return;
	std::vector<nano::block_hash> trigger;
	{
		auto transaction = ctx.ledger.store.tx_begin_write ();
		for (auto evidence : ctx.ledger.store.fastcoin_pending_bitcoin_evidence.all (transaction))
		{
			nano::block_hash link{};
			std::reverse_copy (evidence.txid.begin (), evidence.txid.end (), link.bytes.begin ());
			auto const waiting = ctx.unchecked.get (link);
			auto const has_claim = std::any_of (waiting.begin (), waiting.end (), [&] (nano::unchecked_info const & info) {
				return info.block && info.block->type () == nano::block_type::state
				&& info.block->link_field ().value_or (0).as_block_hash () == link;
			});
			if (!has_claim)
			{
				ctx.ledger.store.fastcoin_pending_bitcoin_evidence.del (transaction, evidence.bitcoin_genesis, evidence.txid);
				continue;
			}

			switch (nano::fastcoin::validate_bitcoin_evidence (ctx.ledger.store, transaction, ctx.bitcoin_genesis, evidence, ctx.bitcoin_required_confirmations))
			{
				case nano::fastcoin::bitcoin_evidence_result::valid:
					evidence.received_at = 0;
					ctx.ledger.store.fastcoin_bitcoin_evidence.put (transaction, evidence);
					ctx.ledger.store.fastcoin_pending_bitcoin_evidence.del (transaction, evidence.bitcoin_genesis, evidence.txid);
					trigger.push_back (link);
					break;
				case nano::fastcoin::bitcoin_evidence_result::invalid:
					ctx.ledger.store.fastcoin_pending_bitcoin_evidence.del (transaction, evidence.bitcoin_genesis, evidence.txid);
					break;
				case nano::fastcoin::bitcoin_evidence_result::immature:
				case nano::fastcoin::bitcoin_evidence_result::missing_header:
					break;
			}
		}
	}
	std::sort (trigger.begin (), trigger.end ());
	trigger.erase (std::unique (trigger.begin (), trigger.end ()), trigger.end ());
	for (auto const & link : trigger)
		ctx.unchecked.trigger (link);
}

void topo_strategy::timeout (async_tag const & tag)
{
	debug_assert (!ctx.mutex.try_lock ());
	switch (tag.type ())
	{
		case query_type::topo_index:
		{
			scan.cancel (tag.id); // the sink retires any page this completes
		}
		break;
		case query_type::blocks_random:
		{
			blocks.cancel (tag.id);
		}
		break;
		case query_type::bitcoin_evidence:
		{
			if (auto const * query = std::get_if<bitcoin_evidence_query> (&tag.query))
				peer_evidence_requested.erase (query->txid);
		}
		break;
		default:
			break;
	}
}

void topo_strategy::failure (async_tag const & tag)
{
	timeout (tag);
}

/*
 * Pre-check (runs on the worker pool, off the message thread)
 */

void topo_strategy::post_precheck (topo_scan::page page)
{
	if (page.entries.empty ())
	{
		return;
	}

	// Record the number of distinct replies the spearhead advanced on, for observability
	if (page.head == 0)
	{
		ctx.stats.sample (nano::stat::sample::bootstrap_topo_redundancy, page.redundancy, { 0, ctx.config.topo_scan.consideration_count });
	}

	// Never drop: the scan loop back-pressures on this same queue, so it can't run away.
	// Dropping a page here would strand its blocks out of the buffer and release later topo blocks ahead of them (a false gap).
	auto & pool = (page.head == 0) ? spearhead_workers : repair_workers;
	pool.post ([this, head = page.head, entries = std::move (page.entries)] () mutable {
		precheck (head, std::move (entries));
	});
}

void topo_strategy::precheck (head_index head, std::deque<nano::topo_key> entries)
{
	debug_assert (!entries.empty ());

	std::deque<nano::topo_key> missing;
	{
		auto transaction = ctx.ledger.tx_begin_read ();

		if (ctx.ledger.flags.topo_index)
		{
			// With the topo index the table holds a key per block (and pruning is disabled), so a present key implies the block is present.
			// Entries arrive in topo order, matching the table, so crawl it in lockstep rather than a random block lookup per entry.
			auto crawler = ctx.ledger.store.topology.crawl (transaction, entries.front ());
			for (auto const & key : entries)
			{
				if (!crawler.find (key))
				{
					missing.push_back (key);
				}
			}
		}
		else
		{
			// No topo index: fall back to probing each block by hash
			for (auto const & key : entries)
			{
				if (!ctx.ledger.any.block_exists_or_pruned (transaction, key.hash))
				{
					missing.push_back (key);
				}
			}
		}
	}

	ctx.stats.add (nano::stat::type::bootstrap_topo, nano::stat::detail::prechecked, entries.size ());

	// The spearhead (head 0) turns up new tip blocks; repair heads turn up gaps in the already-swept range
	ctx.stats.add (nano::stat::type::bootstrap_topo, (head == 0) ? nano::stat::detail::redundant : nano::stat::detail::rescanned, entries.size () - missing.size ());
	ctx.stats.add (nano::stat::type::bootstrap_topo, (head == 0) ? nano::stat::detail::missing : nano::stat::detail::gap, missing.size ());

	if (!missing.empty ())
	{
		{
			nano::lock_guard<nano::mutex> lock{ ctx.mutex };
			if (head == 0)
			{
				// A need-fetch spearhead page raises recent pressure and breaks the redundant-page streak
				skip_policy.observe (true);
			}
			blocks.add (missing);
		}
		ctx.condition.notify_all (); // Wake the fetch loop
	}
	else if (head == 0) // Only the spearhead is eligible for fast-forwarding
	{
		bool fast_forwarded = false;
		{
			nano::lock_guard<nano::mutex> lock{ ctx.mutex };

			// Recent pages that needed fetching raise the number of fully redundant pages required before a skip.
			if (skip_policy.observe (false) && ctx.config.topo_scan.redundant_skip_stride > 0)
			{
				auto const target_height = nano::add_sat (entries.back ().topo_height, ctx.config.topo_scan.redundant_skip_stride);
				auto const target = nano::topo_key{ target_height, nano::block_hash{} };

				// Precheck can trail the scan queue. Do not restart all heads when this page's target is already stale.
				if (scan.fast_forward (target))
				{
					ctx.stats.inc (nano::stat::type::bootstrap_topo, nano::stat::detail::skip);
					ctx.logger.debug (nano::log::type::bootstrap, "Topology bootstrap fast-forwarded to height {} with redundant-page threshold {}", target_height, skip_policy.threshold ());
					fast_forwarded = true;
				}
				else
				{
					ctx.stats.inc (nano::stat::type::bootstrap_topo, nano::stat::detail::skip_stale);
				}
			}
		}
		if (fast_forwarded)
		{
			ctx.condition.notify_all (); // Wake the scan loop
		}
	}
}

/*
 * Block-processor feedback
 */

void topo_strategy::inspect (nano::block_status result, nano::block const & block, strategy tag)
{
	debug_assert (!ctx.mutex.try_lock ());

	if (result == nano::block_status::gap_source && ctx.fastcoin_bitcoin_enabled
	&& block.type () == nano::block_type::state)
	{
		auto const txid = block.link_field ().value_or (0).as_block_hash ();
		if (!txid.is_zero () && peer_evidence_requested.size () < max_queued_peer_evidence_requests
		&& peer_evidence_requested.insert (txid).second)
		{
			peer_evidence_requests.push_back (txid);
			ctx.condition.notify_all ();
		}
	}

	// Any source: admitted blocks and recognized Bitcoin dependencies need no peer lookup.
	if (result == nano::block_status::progress || result == nano::block_status::gap_bitcoin)
	{
		gaps.resolve (block.hash ());
		return;
	}

	// Only our own submissions count toward the spearhead back-pressure
	if (tag != strategy::topology)
	{
		return;
	}

	auto const account = block.account_field ().value_or (0);

	// Log the gap type for observability
	switch (result)
	{
		case nano::block_status::gap_previous:
		{
			ctx.logger.debug (nano::log::type::bootstrap, "Topo gap (previous): block {} account {} missing previous {}", block.hash (), account, block.previous ());
		}
		break;
		case nano::block_status::gap_source:
		{
			ctx.logger.debug (nano::log::type::bootstrap, "Topo gap (source): block {} account {} missing source {}", block.hash (), account, block.source_field ().value_or (block.link_field ().value_or (0).as_block_hash ()));
		}
		break;
		default:
			return; // Not a gap we track
	}

	gaps.track (block.hash (), account);
}

void topo_strategy::rollback (nano::account const & account)
{
	debug_assert (!ctx.mutex.try_lock ());
	gaps.rollback (account);
}

/*
 *
 */

nano::container_info topo_strategy::container_info () const
{
	nano::container_info info;
	info.add ("scan", scan.container_info ());
	info.add ("blocks", blocks.container_info ());
	info.add ("gaps", gaps.container_info ());
	info.add ("skip_policy", skip_policy.container_info ());
	info.add ("spearhead_workers", spearhead_workers.container_info ());
	info.add ("repair_workers", repair_workers.container_info ());
	return info;
}
}
