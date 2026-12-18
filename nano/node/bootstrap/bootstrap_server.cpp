#include <nano/lib/blocks.hpp>
#include <nano/lib/node_capabilities.hpp>
#include <nano/lib/stream.hpp>
#include <nano/lib/thread_roles.hpp>
#include <nano/lib/tomlconfig.hpp>
#include <nano/lib/utility.hpp>
#include <nano/messages/asc_pull.hpp>
#include <nano/node/bootstrap/bootstrap_server.hpp>
#include <nano/node/transport/channel.hpp>
#include <nano/node/transport/transport.hpp>
#include <nano/secure/ledger.hpp>
#include <nano/secure/ledger_set_any.hpp>
#include <nano/store/ledger/account.hpp>
#include <nano/store/ledger/block.hpp>
#include <nano/store/ledger/confirmation_height.hpp>
#include <nano/store/ledger/successor.hpp>
#include <nano/store/ledger/topology.hpp>
#include <nano/store/ledger_store.hpp>

#include <algorithm>
#include <limits>

nano::bootstrap_server::bootstrap_server (bootstrap_server_config const & config_a, nano::store::ledger_store & store_a, nano::ledger & ledger_a,
nano::network_constants const & network_constants_a, nano::bitcoin::hash_bytes const & bitcoin_genesis_a, nano::stats & stats_a, bool bitcoin_headers_enabled_a, bool bitcoin_evidence_enabled_a) :
	config{ config_a },
	store{ store_a },
	ledger{ ledger_a },
	network_constants{ network_constants_a },
	bitcoin_genesis{ bitcoin_genesis_a },
	bitcoin_headers_enabled{ bitcoin_headers_enabled_a },
	bitcoin_evidence_enabled{ bitcoin_evidence_enabled_a },
	stats{ stats_a },
	queue{ nano::dead_origin_policy::discard },
	limiter{ config.limiter, /* allow bursts */ 3.0 } // Batches larger than the bucket capacity are granted when the bucket is full
{
	queue.max_size_query = [this] (auto const & origin) {
		return config.channel_limit;
	};

	queue.priority_query = [this] (auto const & origin) {
		return size_t{ 1 };
	};
}

nano::bootstrap_server::~bootstrap_server ()
{
	debug_assert (threads.empty ());
}

void nano::bootstrap_server::start ()
{
	debug_assert (threads.empty ());

	if (!config.enable)
	{
		return;
	}

	for (auto i = 0u; i < config.threads; ++i)
	{
		threads.push_back (std::thread ([this] () {
			nano::thread_role::set (nano::thread_role::name::bootstrap_server);
			run ();
		}));
	}
}

void nano::bootstrap_server::stop ()
{
	{
		nano::lock_guard<nano::mutex> guard{ mutex };
		stopped = true;
	}
	condition.notify_all ();

	for (auto & thread : threads)
	{
		thread.join ();
	}
	threads.clear ();
}

bool nano::bootstrap_server::verify_request_type (nano::messages::asc_pull_type type) const
{
	switch (type)
	{
		case nano::messages::asc_pull_type::invalid:
			return false;
		case nano::messages::asc_pull_type::blocks:
		case nano::messages::asc_pull_type::account_info:
		case nano::messages::asc_pull_type::frontiers:
		case nano::messages::asc_pull_type::blocks_random:
		case nano::messages::asc_pull_type::topo_index:
		case nano::messages::asc_pull_type::bitcoin_headers:
		case nano::messages::asc_pull_type::bitcoin_evidence_page:
			return true;
		case nano::messages::asc_pull_type::blocks_random_evidence:
		case nano::messages::asc_pull_type::bitcoin_gossip:
		case nano::messages::asc_pull_type::bitcoin_evidence_page_ack:
			return false; // Response-only type
	}
	return false;
}

bool nano::bootstrap_server::verify (const nano::messages::asc_pull_req & message) const
{
	if (!verify_request_type (message.type))
	{
		return false;
	}

	struct verify_visitor
	{
		static bool valid (nano::messages::asc_pull_req::hash_type type)
		{
			return type == nano::messages::asc_pull_req::hash_type::account || type == nano::messages::asc_pull_req::hash_type::block;
		}
		bool operator() (nano::messages::empty_payload const &) const
		{
			return false;
		}
		bool operator() (nano::messages::asc_pull_req::blocks_payload const & pld) const
		{
			return pld.count > 0 && pld.count <= max_blocks && valid (pld.start_type);
		}
		bool operator() (nano::messages::asc_pull_req::account_info_payload const & pld) const
		{
			return !pld.target.is_zero () && valid (pld.target_type);
		}
		bool operator() (nano::messages::asc_pull_req::frontiers_payload const & pld) const
		{
			return pld.count > 0 && pld.count <= max_frontiers;
		}
		bool operator() (nano::messages::asc_pull_req::blocks_random_payload const & pld) const
		{
			return !pld.hashes.empty () && pld.hashes.size () <= max_random_hashes;
		}
		bool operator() (nano::messages::asc_pull_req::topo_index_payload const & pld) const
		{
			return pld.count > 0 && pld.count <= max_topo_entries;
		}
		bool operator() (nano::messages::asc_pull_req::bitcoin_evidence_page_payload const & pld) const
		{
			return pld.genesis != nano::bitcoin::hash_bytes{} && pld.txid != nano::bitcoin::hash_bytes{}
			&& pld.offset % nano::messages::asc_pull_ack::blocks_random_evidence_payload::evidence_page_size == 0
			&& pld.offset <= nano::store::ledger::fastcoin_bitcoin_evidence_view::max_raw_transaction_size + 2048
			&& (pld.offset == 0 || pld.inclusion != nano::bitcoin::hash_bytes{});
		}
		bool operator() (nano::messages::asc_pull_req::bitcoin_headers_payload const & pld) const
		{
			return std::any_of (pld.bitcoin_genesis.begin (), pld.bitcoin_genesis.end (), [] (uint8_t byte) { return byte != 0; })
			&& pld.count > 0 && pld.count <= pld.max_headers && pld.locator.size () <= pld.max_locators;
		}
	};

	return std::visit (verify_visitor{}, message.payload);
}

bool nano::bootstrap_server::request (nano::messages::asc_pull_req const & message, std::shared_ptr<nano::transport::channel> const & channel)
{
	if (!config.enable)
	{
		return false;
	}
	if (message.type == nano::messages::asc_pull_type::bitcoin_headers
	&& (!bitcoin_headers_enabled || !channel->get_flags ().test (nano::node_capabilities::bitcoin_headers)))
		return false;

	if (message.type == nano::messages::asc_pull_type::bitcoin_evidence_page
	&& (!bitcoin_evidence_enabled || !channel->get_flags ().test (nano::node_capabilities::bitcoin_evidence_pages)))
		return false;

	if (!verify (message))
	{
		stats.inc (nano::stat::type::bootstrap_server, nano::stat::detail::invalid);
		return false;
	}

	// A full channel makes room by dropping its oldest request, the client has most likely given up on it already
	queue_type::push_evicting_result result;
	{
		std::lock_guard guard{ mutex };
		result = queue.push_evicting ({ message, channel }, { nano::no_value{}, channel });
	}
	if (result.added)
	{
		stats.inc (nano::stat::type::bootstrap_server, nano::stat::detail::request);
		stats.inc (nano::stat::type::bootstrap_server_request, to_stat_detail (message.type));

		condition.notify_one ();
	}
	else
	{
		stats.inc (nano::stat::type::bootstrap_server, nano::stat::detail::overfill);
		stats.inc (nano::stat::type::bootstrap_server_overfill, to_stat_detail (message.type));
	}
	if (result.evicted)
	{
		stats.inc (nano::stat::type::bootstrap_server, nano::stat::detail::overfill);
		stats.inc (nano::stat::type::bootstrap_server_overfill, to_stat_detail (result.evicted->first.type));
	}
	return result.added;
}

void nano::bootstrap_server::respond (nano::messages::asc_pull_ack & response, std::shared_ptr<nano::transport::channel> const & channel)
{
	stats.inc (nano::stat::type::bootstrap_server, nano::stat::detail::response, nano::stat::dir::out);
	stats.inc (nano::stat::type::bootstrap_server_response, to_stat_detail (response.type));

	// Increase relevant stats depending on payload type
	struct stat_visitor
	{
		nano::stats & stats;

		void operator() (nano::messages::empty_payload const &)
		{
			debug_assert (false, "missing payload");
		}
		void operator() (nano::messages::asc_pull_ack::blocks_payload const & pld)
		{
			stats.add (nano::stat::type::bootstrap_server, nano::stat::detail::blocks, nano::stat::dir::out, pld.blocks.size ());
		}
		void operator() (nano::messages::asc_pull_ack::blocks_random_evidence_payload const & pld)
		{
			stats.add (nano::stat::type::bootstrap_server, nano::stat::detail::blocks, nano::stat::dir::out, pld.blocks.size ());
		}
		void operator() (nano::messages::asc_pull_ack::account_info_payload const & pld)
		{
			stats.inc (nano::stat::type::bootstrap_server, nano::stat::detail::account_info, nano::stat::dir::out);
		}
		void operator() (nano::messages::asc_pull_ack::frontiers_payload const & pld)
		{
			stats.add (nano::stat::type::bootstrap_server, nano::stat::detail::frontiers, nano::stat::dir::out, pld.frontiers.size ());
		}
		void operator() (nano::messages::asc_pull_ack::topo_index_payload const & pld)
		{
			stats.add (nano::stat::type::bootstrap_server, nano::stat::detail::topo_indexes, nano::stat::dir::out, pld.entries.size ());
		}
		void operator() (nano::messages::asc_pull_ack::bitcoin_headers_payload const & pld)
		{
			stats.add (nano::stat::type::bootstrap_server, nano::stat::detail::bitcoin_headers, nano::stat::dir::out, pld.headers.size ());
		}
	};
	std::visit (stat_visitor{ stats }, response.payload);

	on_response.notify (response, channel);

	channel->send (
	response, nano::transport::traffic_type::bootstrap_server, [this] (auto const & ec) {
		stats.inc (nano::stat::type::bootstrap_server_ec, to_stat_detail (ec), nano::stat::dir::out);
	});
}

void nano::bootstrap_server::run ()
{
	nano::unique_lock<nano::mutex> lock{ mutex };
	while (!stopped)
	{
		condition.wait (lock, [this] () {
			return stopped || !queue.empty ();
		});

		if (stopped)
		{
			return;
		}

		if (!queue.empty ())
		{
			stats.inc (nano::stat::type::bootstrap_server, nano::stat::detail::loop);

			// Budget is secured before the pop, so no worker holds requests it cannot serve yet while later batches pass it
			auto const wanted = std::min (config.batch_size, queue.size ());
			if (auto const cooldown = limiter.time_to_consume (wanted); cooldown > 0ms)
			{
				stats.inc (nano::stat::type::bootstrap_server, nano::stat::detail::cooldown);
				condition.wait_for (lock, cooldown); // A stop or a new request ends the wait early
				continue;
			}

			auto batch = next_batch ();
			if (!batch.empty ())
			{
				// Charged for the requests actually popped, at most `wanted`, so the budget just checked covers them
				[[maybe_unused]] auto const granted = limiter.try_consume (batch.size ());
				debug_assert (granted);

				lock.unlock ();
				run_batch (batch);
				lock.lock ();
			}
			else
			{
				// Every queued request waits on a channel with no room for a response, give the sockets time to drain before trying again
				stats.inc (nano::stat::type::bootstrap_server, nano::stat::detail::channel_full);
				condition.wait_for (lock, nano::transport::capacity_wait); // A stop or a new request ends the wait early
			}
		}
	}
}

auto nano::bootstrap_server::next_batch () -> queue_type::batch
{
	debug_assert (!mutex.try_lock ());
	debug_assert (config.batch_size > 0);

	// A dead channel counts as ready so its requests come out and get discarded instead of lingering
	return queue.next_ready_batch (config.batch_size, [] (auto const & origin) {
		return !origin.channel->alive () || !origin.channel->max (nano::transport::traffic_type::bootstrap_server);
	});
}

void nano::bootstrap_server::run_batch (queue_type::batch const & batch)
{
	debug_assert (!batch.empty ());

	auto transaction = ledger.tx_begin_read ();

	for (auto const & [value, origin] : batch)
	{
		auto const & [request, channel] = value;

		transaction.refresh_if_needed ();

		if (channel->alive ())
		{
			auto response = [&] {
				if (bitcoin_evidence_enabled && request.type == nano::messages::asc_pull_type::blocks_random
				&& channel->get_flags ().test (nano::node_capabilities::bitcoin_evidence))
				{
					return process (transaction, request.id, std::get<nano::messages::asc_pull_req::blocks_random_payload> (request.payload), true);
				}
				if (request.type == nano::messages::asc_pull_type::bitcoin_evidence_page)
				{
					if (!bitcoin_evidence_enabled || !channel->get_flags ().test (nano::node_capabilities::bitcoin_evidence_pages))
						return nano::messages::asc_pull_ack{ network_constants };
					return process (transaction, request.id, std::get<nano::messages::asc_pull_req::bitcoin_evidence_page_payload> (request.payload));
				}
				if (request.type == nano::messages::asc_pull_type::bitcoin_headers)
				{
					return process (transaction, request.id, std::get<nano::messages::asc_pull_req::bitcoin_headers_payload> (request.payload));
				}
				return process (transaction, request);
			}();
			if (response.type != nano::messages::asc_pull_type::invalid)
				respond (response, channel);
		}
		else
		{
			stats.inc (nano::stat::type::bootstrap_server, nano::stat::detail::channel_dead);
		}
	}
}

nano::messages::asc_pull_ack nano::bootstrap_server::process (secure::transaction const & transaction, nano::messages::asc_pull_req const & message)
{
	return std::visit ([this, &transaction, &message] (auto && request) { return process (transaction, message.id, request); }, message.payload);
}

nano::messages::asc_pull_ack nano::bootstrap_server::process (secure::transaction const &, nano::messages::asc_pull_req::id_t id, nano::messages::empty_payload const & request)
{
	// Empty payload should never be possible, but return empty response anyway
	debug_assert (false, "missing payload");
	nano::messages::asc_pull_ack response{ network_constants };
	response.id = id;
	response.type = nano::messages::asc_pull_type::invalid;
	return response;
}

/*
 * Blocks request
 */

nano::messages::asc_pull_ack nano::bootstrap_server::process (secure::transaction const & transaction, nano::messages::asc_pull_req::id_t id, nano::messages::asc_pull_req::blocks_payload const & request) const
{
	const std::size_t count = std::min (static_cast<std::size_t> (request.count), max_blocks);

	switch (request.start_type)
	{
		case messages::asc_pull_req::hash_type::block:
		{
			if (ledger.any.block_exists (transaction, request.start.as_block_hash ()))
			{
				return prepare_response (transaction, id, request.start.as_block_hash (), count);
			}
		}
		break;
		case messages::asc_pull_req::hash_type::account:
		{
			auto info = ledger.any.account_get (transaction, request.start.as_account ());
			if (info)
			{
				// Start from open block if pulling by account
				return prepare_response (transaction, id, info->open_block, count);
			}
		}
		break;
	}

	// Neither block nor account found, send empty response to indicate that
	return prepare_empty_blocks_response (id);
}

nano::messages::asc_pull_ack nano::bootstrap_server::prepare_response (secure::transaction const & transaction, nano::messages::asc_pull_req::id_t id, nano::block_hash start_block, std::size_t count) const
{
	debug_assert (count <= max_blocks); // Should be filtered out earlier

	auto blocks = prepare_blocks (transaction, start_block, count);
	debug_assert (blocks.size () <= count);

	nano::messages::asc_pull_ack response{ network_constants };
	response.id = id;
	response.type = nano::messages::asc_pull_type::blocks;

	nano::messages::asc_pull_ack::blocks_payload response_payload{};
	response_payload.blocks = blocks;
	response.payload = response_payload;

	response.update_header ();
	return response;
}

nano::messages::asc_pull_ack nano::bootstrap_server::prepare_empty_blocks_response (nano::messages::asc_pull_req::id_t id) const
{
	nano::messages::asc_pull_ack response{ network_constants };
	response.id = id;
	response.type = nano::messages::asc_pull_type::blocks;

	nano::messages::asc_pull_ack::blocks_payload empty_payload{};
	response.payload = empty_payload;

	response.update_header ();
	return response;
}

std::deque<std::shared_ptr<nano::block>> nano::bootstrap_server::prepare_blocks (secure::transaction const & transaction, nano::block_hash start_block, std::size_t count) const
{
	debug_assert (count <= max_blocks); // Should be filtered out earlier

	std::deque<std::shared_ptr<nano::block>> result;
	if (!start_block.is_zero ())
	{
		std::shared_ptr<nano::block> current = ledger.any.block_get (transaction, start_block);
		while (current && result.size () < count)
		{
			result.push_back (current);

			auto successor_hash = ledger.store.successor.get (transaction, current->hash ());
			current = successor_hash ? ledger.any.block_get (transaction, *successor_hash) : nullptr;
		}
	}
	return result;
}

/*
 * Account info request
 */

nano::messages::asc_pull_ack nano::bootstrap_server::process (secure::transaction const & transaction, nano::messages::asc_pull_req::id_t id, nano::messages::asc_pull_req::account_info_payload const & request) const
{
	nano::messages::asc_pull_ack response{ network_constants };
	response.id = id;
	response.type = nano::messages::asc_pull_type::account_info;

	nano::account target{ 0 };
	switch (request.target_type)
	{
		case messages::asc_pull_req::hash_type::account:
		{
			target = request.target.as_account ();
		}
		break;
		case messages::asc_pull_req::hash_type::block:
		{
			// Try to lookup account assuming target is block hash
			target = ledger.any.block_account (transaction, request.target.as_block_hash ()).value_or (0);
		}
		break;
	}

	nano::messages::asc_pull_ack::account_info_payload response_payload{};
	response_payload.account = target;

	auto account_info = ledger.any.account_get (transaction, target);
	if (account_info)
	{
		response_payload.account_open = account_info->open_block;
		response_payload.account_head = account_info->head;
		response_payload.account_block_count = account_info->block_count;

		auto conf_info = store.confirmation_height.get (transaction, target);
		if (conf_info)
		{
			response_payload.account_conf_frontier = conf_info->frontier;
			response_payload.account_conf_height = conf_info->height;
		}
	}
	// If account is missing the response payload will contain all 0 fields, except for the target

	response.payload = response_payload;
	response.update_header ();
	return response;
}

/*
 * Frontiers request
 */

nano::messages::asc_pull_ack nano::bootstrap_server::process (secure::transaction const & transaction, nano::messages::asc_pull_req::id_t id, nano::messages::asc_pull_req::frontiers_payload const & request) const
{
	debug_assert (request.count <= max_frontiers); // Should be filtered out earlier

	nano::messages::asc_pull_ack response{ network_constants };
	response.id = id;
	response.type = nano::messages::asc_pull_type::frontiers;

	nano::messages::asc_pull_ack::frontiers_payload response_payload{};
	for (auto it = store.account.begin (transaction, request.start), end = store.account.end (transaction); it != end && response_payload.frontiers.size () < request.count; ++it)
	{
		response_payload.frontiers.emplace_back (it->first, it->second.head);
	}

	response.payload = response_payload;
	response.update_header ();
	return response;
}

/*
 * Blocks random request
 */

nano::messages::asc_pull_ack nano::bootstrap_server::process (secure::transaction const & transaction, nano::messages::asc_pull_req::id_t id, nano::messages::asc_pull_req::blocks_random_payload const & request) const
{
	nano::messages::asc_pull_ack response{ network_constants };
	response.id = id;
	response.type = nano::messages::asc_pull_type::blocks_random;

	nano::messages::asc_pull_ack::blocks_payload response_payload{};
	for (auto const & hash : request.hashes)
	{
		if (response_payload.blocks.size () >= max_random_blocks)
		{
			break;
		}
		auto block = ledger.any.block_get (transaction, hash);
		if (block)
		{
			response_payload.blocks.push_back (block);
		}
	}

	response.payload = response_payload;
	response.update_header ();
	return response;
}

nano::messages::asc_pull_ack nano::bootstrap_server::process (secure::transaction const & transaction, nano::messages::asc_pull_req::id_t id, nano::messages::asc_pull_req::bitcoin_evidence_page_payload const & request) const
{
	nano::messages::asc_pull_ack response{ network_constants };
	response.id = id;
	response.type = nano::messages::asc_pull_type::bitcoin_evidence_page_ack;
	nano::messages::asc_pull_ack::blocks_random_evidence_payload payload;
	// Reuse the bounded gossip chunk codec, but correlate pages to the pull tag.
	if (request.genesis == bitcoin_genesis)
	{
		using proof_t = nano::store::ledger::fastcoin_bitcoin_evidence;
		std::shared_ptr<proof_t const> evidence;
		auto const now = std::chrono::steady_clock::now ();
		if (request.inclusion != nano::bitcoin::hash_bytes{})
		{
			std::lock_guard guard{ evidence_cache_mutex };
			auto it = evidence_cache.find ({ request.txid, request.inclusion });
			if (it != evidence_cache.end () && it->second.expires > now)
				evidence = it->second.proof;
		}
		if (!evidence)
		{
			std::optional<proof_t> stored;
			if (request.inclusion == nano::bitcoin::hash_bytes{} && request.offset == 0)
				stored = store.fastcoin_bitcoin_evidence.select (transaction, bitcoin_genesis, request.txid, [&] (uint32_t height, auto const & hash) {
					return store.fastcoin_bitcoin_header.best_active_hash (transaction, bitcoin_genesis, height) == hash;
				});
			else if (request.inclusion != nano::bitcoin::hash_bytes{})
				stored = store.fastcoin_bitcoin_evidence.get_for_inclusion (transaction, bitcoin_genesis, request.txid, request.inclusion);
			if (stored)
			{
				evidence = std::make_shared<proof_t const> (std::move (*stored));
				std::lock_guard guard{ evidence_cache_mutex };
				for (auto it = evidence_cache.begin (); it != evidence_cache.end ();)
					if (it->second.expires <= now)
						it = evidence_cache.erase (it);
					else
						++it;
				auto const key = evidence_cache_key{ request.txid, evidence->inclusion_block_hash };
				if (evidence_cache.size () >= 8 && !evidence_cache.contains (key))
					evidence_cache.erase (evidence_cache.begin ());
				evidence_cache[key] = { evidence, now + std::chrono::seconds{ 60 } };
			}
		}
		if (evidence)
		{
			// Serialize the small metadata separately so each page copies only its
			// portion of the raw transaction into the wire buffer.
			std::vector<uint8_t> prefix, suffix;
			nano::vectorstream prefix_stream{ prefix };
			nano::write (prefix_stream, uint8_t{ 1 });
			nano::write (prefix_stream, evidence->bitcoin_genesis);
			nano::write (prefix_stream, evidence->txid);
			nano::write_big_endian (prefix_stream, static_cast<uint32_t> (evidence->raw_transaction.size ()));
			nano::vectorstream suffix_stream{ suffix };
			nano::write_big_endian (suffix_stream, evidence->inclusion_height);
			nano::write (suffix_stream, evidence->inclusion_block_hash);
			nano::write (suffix_stream, static_cast<uint8_t> (evidence->merkle_branch.size ()));
			for (auto const & hash : evidence->merkle_branch)
				nano::write (suffix_stream, hash);
			nano::write_big_endian (suffix_stream, evidence->transaction_position);
			release_assert (prefix_stream.pubsync () == 0 && suffix_stream.pubsync () == 0);
			auto const total = prefix.size () + evidence->raw_transaction.size () + suffix.size ();
			constexpr auto chunk_size = nano::messages::asc_pull_ack::blocks_random_evidence_payload::evidence_page_size;
			if (request.offset < total && request.offset % chunk_size == 0)
			{
				std::vector<uint8_t> record;
				nano::vectorstream out{ record };
				nano::write (out, uint8_t{ 1 });
				nano::write (out, uint8_t{ 2 });
				nano::write (out, request.genesis);
				nano::write (out, request.txid);
				nano::write (out, evidence->inclusion_block_hash);
				nano::write_big_endian (out, static_cast<uint32_t> (total));
				nano::write_big_endian (out, request.offset);
				std::size_t position = 0;
				auto append = [&] (std::vector<uint8_t> const & segment) {
					auto const begin = std::max<std::size_t> (position, request.offset);
					auto const end = std::min (position + segment.size (), static_cast<std::size_t> (request.offset) + chunk_size);
					if (begin < end)
						out.sputn (segment.data () + (begin - position), end - begin);
					position += segment.size ();
				};
				append (prefix);
				append (evidence->raw_transaction);
				append (suffix);
				release_assert (out.pubsync () == 0);
				payload.evidence_records.push_back (std::move (record));
			}
		}
	}
	response.payload = std::move (payload);
	response.update_header ();
	return response;
}

nano::messages::asc_pull_ack nano::bootstrap_server::process (secure::transaction const & transaction, nano::messages::asc_pull_req::id_t id, nano::messages::asc_pull_req::blocks_random_payload const & request, bool peer_supports_evidence) const
{
	if (!peer_supports_evidence)
		return process (transaction, id, request);

	using payload_t = nano::messages::asc_pull_ack::blocks_random_evidence_payload;
	nano::messages::asc_pull_ack response{ network_constants };
	response.id = id;
	response.type = nano::messages::asc_pull_type::blocks_random_evidence;

	payload_t response_payload{};
	std::size_t payload_bytes = 1; // Terminator
	for (auto const & hash : request.hashes)
	{
		auto block = ledger.any.block_get (transaction, hash);
		if (block)
		{
			auto const size = nano::block::size (block->type ()) + sizeof (nano::block_type);
			if (response_payload.blocks.size () < max_random_blocks && payload_bytes + size <= std::numeric_limits<uint16_t>::max ())
			{
				response_payload.blocks.push_back (std::move (block));
				payload_bytes += size;
			}
			continue;
		}

		nano::bitcoin::hash_bytes txid{};
		std::reverse_copy (hash.bytes.begin (), hash.bytes.end (), txid.begin ());
		auto evidences = store.fastcoin_bitcoin_evidence.get_all (transaction, bitcoin_genesis, txid);
		if (evidences.empty ())
			continue;
		auto evidence = std::find_if (evidences.begin (), evidences.end (), [&] (auto const & candidate) {
			return store.fastcoin_bitcoin_header.best_active_hash (transaction, bitcoin_genesis, candidate.inclusion_height) == candidate.inclusion_block_hash;
		});
		if (evidence == evidences.end ())
			evidence = evidences.begin ();

		std::vector<uint8_t> record;
		nano::vectorstream stream{ record };
		nano::write (stream, uint8_t{ 1 });
		nano::write (stream, evidence->bitcoin_genesis);
		nano::write (stream, evidence->txid);
		nano::write_big_endian (stream, static_cast<uint32_t> (evidence->raw_transaction.size ()));
		nano::write (stream, evidence->raw_transaction);
		nano::write_big_endian (stream, evidence->inclusion_height);
		nano::write (stream, evidence->inclusion_block_hash);
		nano::write (stream, static_cast<uint8_t> (evidence->merkle_branch.size ()));
		for (auto const & branch_hash : evidence->merkle_branch)
			nano::write (stream, branch_hash);
		nano::write_big_endian (stream, evidence->transaction_position);
		release_assert (stream.pubsync () == 0);

		auto const framed_size = 1 + sizeof (uint32_t) + record.size ();
		if (record.size () <= payload_t::max_evidence_record_size
		&& response_payload.evidence_records.size () < payload_t::max_evidence_records
		&& payload_bytes + framed_size <= std::numeric_limits<uint16_t>::max ())
		{
			response_payload.evidence_records.push_back (std::move (record));
			payload_bytes += framed_size;
		}
	}

	response.payload = std::move (response_payload);
	response.update_header ();
	return response;
}

/*
 * Topo index request
 */

nano::messages::asc_pull_ack nano::bootstrap_server::process (secure::transaction const & transaction, nano::messages::asc_pull_req::id_t id, nano::messages::asc_pull_req::topo_index_payload const & request) const
{
	debug_assert (request.count <= max_topo_entries); // Should be filtered out earlier

	nano::messages::asc_pull_ack response{ network_constants };
	response.id = id;
	response.type = nano::messages::asc_pull_type::topo_index;

	nano::messages::asc_pull_ack::topo_index_payload response_payload{};

	auto begin = (request.start == nano::topo_key{})
	? store.topology.begin (transaction)
	: store.topology.begin (transaction, request.start);

	auto end = store.topology.end (transaction);

	for (auto it = std::move (begin); it != end && response_payload.entries.size () < request.count; ++it)
	{
		response_payload.entries.push_back (it->first);
	}

	response.payload = response_payload;
	response.update_header ();
	return response;
}

nano::messages::asc_pull_ack nano::bootstrap_server::process (secure::transaction const & transaction, nano::messages::asc_pull_req::id_t id, nano::messages::asc_pull_req::bitcoin_headers_payload const & request) const
{
	using response_payload_t = nano::messages::asc_pull_ack::bitcoin_headers_payload;
	nano::messages::asc_pull_ack response{ network_constants };
	response.id = id;
	response.type = nano::messages::asc_pull_type::bitcoin_headers;
	response_payload_t payload;
	payload.bitcoin_genesis = request.bitcoin_genesis;
	auto const tip = store.fastcoin_bitcoin_header.best_tip (transaction, request.bitcoin_genesis);
	if (tip)
	{
		payload.tip_height = tip->height;
		payload.tip_hash = tip->hash;
		for (auto const & point : request.locator)
		{
			if (auto const local_hash = store.fastcoin_bitcoin_header.best_active_hash (transaction, request.bitcoin_genesis, point.height);
				local_hash && *local_hash == point.hash)
			{
				payload.start_height = point.height + 1;
				payload.base_hash = point.hash;
				break;
			}
		}
		if (request.locator.empty () || payload.start_height == 0)
		{
			payload.start_height = 0;
			payload.base_hash = {};
		}
		auto expected_parent = payload.base_hash;
		for (uint32_t height = payload.start_height; height <= tip->height && payload.headers.size () < request.count; ++height)
		{
			auto const hash = store.fastcoin_bitcoin_header.best_active_hash (transaction, request.bitcoin_genesis, height);
			if (!hash)
				break;
			auto const header = store.fastcoin_bitcoin_header.get (transaction, request.bitcoin_genesis, *hash);
			if (!header || header->height != height)
				break;
			if ((height == 0 && std::any_of (header->raw.begin () + 4, header->raw.begin () + 36, [] (uint8_t byte) { return byte != 0; }))
			|| (height > 0 && !std::equal (expected_parent.begin (), expected_parent.end (), header->raw.begin () + 4)))
				break;
			payload.headers.push_back (header->raw);
			expected_parent = *hash;
		}
	}
	else
	{
		payload.tip_hash = request.bitcoin_genesis;
		payload.start_height = 0;
	}
	response.payload = std::move (payload);
	response.update_header ();
	return response;
}

/*
 *
 */

nano::container_info nano::bootstrap_server::container_info () const
{
	nano::lock_guard<nano::mutex> guard{ mutex };

	nano::container_info info;
	info.add ("queue", queue.container_info ());
	return info;
}

nano::stat::detail nano::to_stat_detail (nano::messages::asc_pull_type type)
{
	switch (type)
	{
		case messages::asc_pull_type::blocks:
			return nano::stat::detail::blocks;
		case messages::asc_pull_type::account_info:
			return nano::stat::detail::account_info;
		case messages::asc_pull_type::frontiers:
			return nano::stat::detail::frontiers;
		case messages::asc_pull_type::blocks_random:
			return nano::stat::detail::blocks_random;
		case messages::asc_pull_type::topo_index:
			return nano::stat::detail::topo_index;
		case messages::asc_pull_type::blocks_random_evidence:
			return nano::stat::detail::blocks_random;
		case messages::asc_pull_type::bitcoin_headers:
			return nano::stat::detail::bitcoin_headers;
		case messages::asc_pull_type::bitcoin_evidence_page:
		case messages::asc_pull_type::bitcoin_evidence_page_ack:
			return nano::stat::detail::bitcoin_evidence;
		case messages::asc_pull_type::bitcoin_gossip:
			return nano::stat::detail::blocks_random;
		default:
			return nano::stat::detail::invalid;
	}
}

/*
 * bootstrap_server_config
 */

nano::error nano::bootstrap_server_config::serialize (nano::tomlconfig & toml) const
{
	toml.put ("enable", enable, "Enable bootstrap server. \ntype:bool");
	toml.put ("channel_limit", channel_limit, "Maximum number of queued requests per channel. \ntype:uint64");
	toml.put ("threads", threads, "Number of threads to process requests. \ntype:uint64");
	toml.put ("batch_size", batch_size, "Maximum number of requests to process in a single batch. \ntype:uint64");
	toml.put ("limiter", limiter, "Rate limit for processing requests. Use 0 for unlimited. \ntype:uint64");

	return toml.get_error ();
}

nano::error nano::bootstrap_server_config::deserialize (nano::tomlconfig & toml)
{
	toml.get ("enable", enable);
	toml.get ("channel_limit", channel_limit);
	toml.get ("threads", threads);
	toml.get ("batch_size", batch_size);
	toml.get ("limiter", limiter);

	return toml.get_error ();
}
