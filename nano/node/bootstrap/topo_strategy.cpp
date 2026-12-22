#include <nano/crypto/blake2/blake2.h>
#include <nano/crypto_lib/random_pool.hpp>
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
#include <nano/node/fastcoin_bitcoin_service.hpp>
#include <nano/node/fastcoin_bitcoin_validation.hpp>
#include <nano/node/network.hpp>
#include <nano/node/node.hpp>
#include <nano/node/transport/channel.hpp>
#include <nano/node/unchecked_map.hpp>
#include <nano/secure/common.hpp>
#include <nano/secure/ledger.hpp>
#include <nano/secure/ledger_set_any.hpp>
#include <nano/store/ledger/account.hpp>
#include <nano/store/ledger/topology.hpp>
#include <nano/store/ledger_store.hpp>

#include <algorithm>
#include <chrono>
#include <set>
#include <stdexcept>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

using namespace std::chrono_literals;

namespace
{
constexpr unsigned bitcoin_header_range_per_peer = 4;
constexpr unsigned bitcoin_header_range_window = 16;
constexpr unsigned bitcoin_header_reorder_window = bitcoin_header_range_window * 8;
constexpr unsigned bitcoin_header_range_retries = 3;
// Per-pool cap on pre-check pages in flight; the scan loop back-pressures each head class on this so pages are never dropped
constexpr std::size_t max_precheck_tasks = 64;
// Maximum blocks released to the block processor per submit iteration
constexpr std::size_t max_submit_batch = 256;
constexpr std::size_t max_pending_peer_evidence = 1024;
constexpr std::size_t max_queued_peer_evidence_requests = 256;
constexpr uint8_t bitcoin_gossip_version = 2;
constexpr uint8_t bitcoin_gossip_legacy_version = 1;
constexpr uint8_t bitcoin_gossip_candidate = 1;
constexpr uint8_t bitcoin_gossip_proof = 2;
constexpr uint8_t bitcoin_gossip_spend_alert = 3;
constexpr uint8_t bitcoin_account_announcement = 4;
constexpr uint8_t bitcoin_account_result = 5;
constexpr uint8_t bitcoin_account_evidence = 6;
constexpr uint8_t bitcoin_account_inventory = 7;
constexpr uint8_t bitcoin_account_inventory_request = 8;
constexpr uint8_t bitcoin_account_inventory_candidate = 9;
constexpr uint8_t bitcoin_account_inventory_raw = 10;
constexpr uint8_t bitcoin_account_inventory_proof = 11;
constexpr std::size_t bitcoin_gossip_legacy_header_size = 1 + 1 + 32 + 32 + 32 + 4 + 4;
constexpr std::size_t bitcoin_gossip_header_size = bitcoin_gossip_legacy_header_size + 32 + 32;
constexpr std::size_t bitcoin_gossip_chunk_size = nano::messages::asc_pull_ack::blocks_random_evidence_payload::max_evidence_record_size - bitcoin_gossip_header_size;
constexpr std::size_t max_gossip_transfers = 64;
constexpr std::size_t max_gossip_transfers_per_peer = 4;
constexpr std::size_t max_gossip_fragments_per_transfer = 256;
constexpr std::size_t max_discovery_results_per_route = 16;
constexpr std::size_t max_discovery_proofs_per_route = 64;
constexpr std::size_t max_inventory_response_records = 128;
constexpr std::size_t max_inventory_response_bytes = 8 * 1024 * 1024;
constexpr uint32_t max_inventory_proof_ids = 50'000;
constexpr std::size_t max_inventory_peer_requests_per_minute = 4'096;
constexpr std::size_t max_gossip_bytes = 64 * 1024 * 1024;
constexpr std::size_t max_gossip_bytes_per_peer = 8 * 1024 * 1024;
constexpr auto gossip_transfer_lifetime = 30s;
constexpr uint64_t peer_candidate_lease_seconds = 24 * 60 * 60;

struct bitcoin_gossip_chunk
{
	uint8_t version{};
	uint8_t kind{};
	nano::bitcoin::hash_bytes genesis{};
	nano::bitcoin::hash_bytes txid{};
	nano::bitcoin::hash_bytes block_hash{};
	nano::bitcoin::hash_bytes account{};
	nano::bitcoin::hash_bytes inclusion_hash{};
	uint32_t total_size{};
	uint32_t offset{};
	std::vector<uint8_t> data;
};

std::optional<bitcoin_gossip_chunk> decode_gossip_chunk (std::vector<uint8_t> const & record)
{
	try
	{
		if (record.size () <= bitcoin_gossip_legacy_header_size || record.size () > nano::messages::asc_pull_ack::blocks_random_evidence_payload::max_evidence_record_size)
			return std::nullopt;
		nano::bufferstream stream{ record.data (), record.size () };
		bitcoin_gossip_chunk result;
		uint8_t version{};
		nano::read (stream, version);
		result.version = version;
		nano::read (stream, result.kind);
		nano::read (stream, result.genesis);
		nano::read (stream, result.txid);
		nano::read (stream, result.block_hash);
		if (version == bitcoin_gossip_version)
		{
			nano::read (stream, result.account);
			nano::read (stream, result.inclusion_hash);
		}
		nano::read_big_endian (stream, result.total_size);
		nano::read_big_endian (stream, result.offset);
		auto const header_size = version == bitcoin_gossip_version ? bitcoin_gossip_header_size : bitcoin_gossip_legacy_header_size;
		bool const kind_valid = (version == bitcoin_gossip_legacy_version && result.kind >= bitcoin_gossip_candidate && result.kind <= bitcoin_gossip_spend_alert)
		|| (version == bitcoin_gossip_version && result.kind >= bitcoin_gossip_candidate && result.kind <= bitcoin_account_inventory_proof);
		if (!kind_valid
		|| result.total_size == 0 || result.total_size > nano::store::ledger::fastcoin_bitcoin_evidence_view::max_raw_transaction_size + 16 * 1024
		|| (result.kind == bitcoin_account_announcement && result.total_size != nano::block::size (nano::block_type::state) + 1)
		|| result.offset > result.total_size || record.size () - header_size > result.total_size - result.offset)
			return std::nullopt;
		if (version == bitcoin_gossip_version)
		{
			auto const data_size = record.size () - header_size;
			if (result.offset % bitcoin_gossip_chunk_size != 0
			|| data_size != std::min<std::size_t> (bitcoin_gossip_chunk_size, result.total_size - result.offset))
				return std::nullopt;
		}
		result.data.assign (record.begin () + header_size, record.end ());
		return result;
	}
	catch (std::runtime_error const &)
	{
		return std::nullopt;
	}
}

std::vector<uint8_t> encode_gossip_chunk (uint8_t kind, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid,
nano::bitcoin::hash_bytes const & block_hash, nano::bitcoin::hash_bytes const & inclusion_hash, std::span<uint8_t const> body, uint32_t offset)
{
	std::vector<uint8_t> record;
	nano::vectorstream stream{ record };
	auto const version = kind <= bitcoin_gossip_spend_alert ? bitcoin_gossip_legacy_version : bitcoin_gossip_version;
	nano::write (stream, version);
	nano::write (stream, kind);
	nano::write (stream, genesis);
	nano::write (stream, txid);
	nano::write (stream, block_hash);
	if (version == bitcoin_gossip_version)
	{
		nano::bitcoin::hash_bytes account{};
		if (kind == bitcoin_account_announcement)
			account = txid;
		else if ((kind == bitcoin_account_result || kind == bitcoin_account_evidence || (kind >= bitcoin_account_inventory && kind <= bitcoin_account_inventory_proof)) && body.size () >= account.size ())
			std::copy_n (body.begin (), account.size (), account.begin ());
		nano::write (stream, account);
		nano::write (stream, inclusion_hash);
	}
	nano::write_big_endian (stream, static_cast<uint32_t> (body.size ()));
	nano::write_big_endian (stream, offset);
	auto const chunk_size = std::min (bitcoin_gossip_chunk_size, body.size () - offset);
	auto const written = stream.sputn (body.data () + offset, chunk_size);
	debug_assert (written == chunk_size);
	release_assert (stream.pubsync () == 0);
	return record;
}

std::optional<nano::store::ledger::fastcoin_bitcoin_evidence> decode_peer_evidence (std::vector<uint8_t> const & record);

std::vector<uint8_t> encode_evidence_body (nano::store::ledger::fastcoin_bitcoin_evidence const & evidence)
{
	std::vector<uint8_t> result;
	nano::vectorstream stream{ result };
	nano::write (stream, uint8_t{ 1 });
	nano::write (stream, evidence.bitcoin_genesis);
	nano::write (stream, evidence.txid);
	nano::write_big_endian (stream, static_cast<uint32_t> (evidence.raw_transaction.size ()));
	nano::write (stream, evidence.raw_transaction);
	nano::write_big_endian (stream, evidence.inclusion_height);
	nano::write (stream, evidence.inclusion_block_hash);
	nano::write (stream, static_cast<uint8_t> (evidence.merkle_branch.size ()));
	for (auto const & branch_hash : evidence.merkle_branch)
		nano::write (stream, branch_hash);
	nano::write_big_endian (stream, evidence.transaction_position);
	release_assert (stream.pubsync () == 0);
	return result;
}

std::optional<nano::account> burn_script_account (std::vector<uint8_t> const & script)
{
	if (script.size () != 34 || (script[0] != 0x00 && script[0] != 0x6a) || script[1] != 0x20)
		return std::nullopt;
	nano::account result;
	std::copy_n (script.begin () + 2, 32, result.bytes.begin ());
	return result;
}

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

std::vector<uint8_t> with_account (nano::account const & account, std::span<uint8_t const> payload)
{
	std::vector<uint8_t> result;
	result.reserve (account.bytes.size () + payload.size ());
	result.insert (result.end (), account.bytes.begin (), account.bytes.end ());
	result.insert (result.end (), payload.begin (), payload.end ());
	return result;
}

nano::bitcoin::hash_bytes inventory_proof_identity (nano::bitcoin::hash_bytes const & txid, nano::bitcoin::hash_bytes const & inclusion_hash)
{
	constexpr std::string_view prefix{ "fastcoin bitcoin proof inventory" };
	nano::bitcoin::hash_bytes result{};
	blake2b_state state;
	blake2b_init (&state, result.size ());
	blake2b_update (&state, prefix.data (), prefix.size ());
	blake2b_update (&state, txid.data (), txid.size ());
	blake2b_update (&state, inclusion_hash.data (), inclusion_hash.size ());
	blake2b_final (&state, result.data (), result.size ());
	return result;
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

bool topo_strategy::send_gossip_record (uint8_t kind, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid,
nano::bitcoin::hash_bytes const & block_hash, std::span<uint8_t const> body, std::shared_ptr<nano::transport::channel> const & exclude, std::shared_ptr<nano::transport::channel> const & target)
{
	auto const inventory = kind >= bitcoin_account_inventory && kind <= bitcoin_account_inventory_proof;
	auto const discovery = kind == bitcoin_account_announcement || kind == bitcoin_account_result || kind == bitcoin_account_evidence;
	if ((inventory ? !ctx.fastcoin_bitcoin_account_inventory_enabled : (discovery ? !ctx.fastcoin_bitcoin_account_discovery_enabled : !ctx.fastcoin_bitcoin_gossip_enabled))
	|| body.empty () || body.size () > std::numeric_limits<uint32_t>::max ())
		return false;
	auto const required_capability = inventory ? nano::node_capabilities::bitcoin_account_inventory : (discovery ? nano::node_capabilities::bitcoin_account_discovery : nano::node_capabilities::bitcoin_candidate_gossip);
	std::deque<std::shared_ptr<nano::transport::channel>> channels;
	if (target)
	{
		if (target != exclude && target->get_flags ().test (required_capability))
			channels.push_back (target);
	}
	else
	{
		channels = ctx.network.list (0, [&] (auto const & channel) {
			return channel != exclude && channel->get_flags ().test (required_capability);
		});
	}
	if (channels.empty ())
		return false;
	nano::bitcoin::hash_bytes inclusion_hash{};
	if (kind == bitcoin_gossip_proof)
		inclusion_hash = block_hash;
	else if (kind == bitcoin_account_evidence && body.size () > 32)
	{
		std::vector<uint8_t> proof_body (body.begin () + 32, body.end ());
		if (auto const evidence = decode_peer_evidence (proof_body))
			inclusion_hash = evidence->inclusion_block_hash;
	}
	else if (kind == bitcoin_account_inventory_proof && body.size () > 32)
	{
		std::vector<uint8_t> proof_body (body.begin () + 32, body.end ());
		if (auto const evidence = decode_peer_evidence (proof_body))
			inclusion_hash = evidence->inclusion_block_hash;
	}
	for (std::size_t offset = 0; offset < body.size (); offset += bitcoin_gossip_chunk_size)
	{
		auto record = encode_gossip_chunk (kind, genesis, txid, block_hash, inclusion_hash, body, static_cast<uint32_t> (offset));
		nano::messages::asc_pull_ack message{ ctx.network_constants };
		message.type = nano::messages::asc_pull_type::bitcoin_gossip;
		message.id = 0;
		nano::messages::asc_pull_ack::blocks_random_evidence_payload payload;
		payload.evidence_records.push_back (std::move (record));
		message.payload = std::move (payload);
		message.update_header ();
		auto const buffer = message.to_shared_const_buffer ();
		std::erase_if (channels, [&] (auto const & channel) {
			return !channel->send_buffer (buffer, nano::messages::message_type::asc_pull_ack, nano::transport::traffic_type::bootstrap);
		});
		if (channels.empty ())
			return false;
	}
	return true;
}

void topo_strategy::schedule_discovery_fallback (nano::account const & account, nano::bitcoin::hash_bytes const & request_id,
std::vector<uint8_t> announcement, std::vector<std::shared_ptr<nano::transport::channel>> fallback_peers)
{
	if (fallback_peers.empty ())
		return;
	try
	{
		ctx.node.workers.post_delayed (2s, [this, account, request_id, announcement = std::move (announcement), fallback_peers = std::move (fallback_peers)] {
			std::vector<std::shared_ptr<nano::transport::channel>> targets;
			{
				std::lock_guard guard{ gossip_mutex };
				auto const route = discovery_routes.find ({ account, request_id });
				if (route == discovery_routes.end () || route->second.expires <= std::chrono::steady_clock::now ()
				|| !route->second.results_forwarded.empty () || !route->second.proofs_forwarded.empty ())
					return;
				for (auto const & peer : fallback_peers)
					if (route->second.peers.insert (peer->to_string ()).second)
						targets.push_back (peer);
				route->second.fallback_peers.clear ();
			}
			nano::bitcoin::hash_bytes account_bytes{};
			std::copy (account.bytes.begin (), account.bytes.end (), account_bytes.begin ());
			for (auto const & peer : targets)
				send_gossip_record (bitcoin_account_announcement, ctx.bitcoin_genesis, account_bytes, request_id, announcement, {}, peer);
		});
	}
	catch (...)
	{
		ctx.logger.warn (nano::log::type::node, "Could not schedule Bitcoin account discovery fallback for {}", account.to_account ());
	}
}

bool topo_strategy::announce_bitcoin_account (nano::state_block const & announcement)
{
	if (!ctx.fastcoin_bitcoin_account_discovery_enabled)
		return false;
	auto const now = std::chrono::steady_clock::now ();
	{
		std::lock_guard guard{ gossip_mutex };
		for (auto it = discovery_routes.begin (); it != discovery_routes.end ();)
			if (it->second.expires <= now)
				it = discovery_routes.erase (it);
			else
				++it;
		auto const local_route = std::find_if (discovery_routes.begin (), discovery_routes.end (), [&] (auto const & entry) {
			return entry.first.first == announcement.hashables.account && entry.second.upstream == nullptr && entry.second.expires > now;
		});
		if (local_route != discovery_routes.end ())
			return true;
	}
	std::vector<uint8_t> body;
	nano::vectorstream stream{ body };
	nano::serialize_block (stream, announcement);
	release_assert (stream.pubsync () == 0);
	nano::bitcoin::hash_bytes account_bytes{};
	std::copy (announcement.hashables.account.bytes.begin (), announcement.hashables.account.bytes.end (), account_bytes.begin ());
	auto const random_request_id = nano::random_pool::generate<nano::uint256_union> ();
	nano::bitcoin::hash_bytes request_id{};
	std::copy (random_request_id.bytes.begin (), random_request_id.bytes.end (), request_id.begin ());
	auto channels = ctx.network.list (0, [] (auto const & channel) { return channel->get_flags ().test (nano::node_capabilities::bitcoin_account_discovery); });
	std::vector<std::shared_ptr<nano::transport::channel>> search_peers;
	std::vector<std::shared_ptr<nano::transport::channel>> relay_peers;
	for (auto const & channel : channels)
		(channel->get_flags ().test (nano::node_capabilities::bitcoin_account_search) ? search_peers : relay_peers).push_back (channel);
	auto initial_peers = search_peers;
	if (initial_peers.empty ())
		initial_peers.assign (channels.begin (), channels.end ());
	std::unordered_set<std::string> peers;
	for (auto const & channel : initial_peers)
		peers.insert (channel->to_string ());
	if (peers.empty ())
		return false;
	{
		std::lock_guard guard{ gossip_mutex };
		auto const key = discovery_route_key{ announcement.hashables.account, request_id };
		auto const duplicate = discovery_routes.find (key);
		if (duplicate != discovery_routes.end () && duplicate->second.expires > now)
			return false;
		for (auto it = discovery_cooldowns.begin (); it != discovery_cooldowns.end ();)
			if (it->second <= now)
				it = discovery_cooldowns.erase (it);
			else
				++it;
		discovery_cooldowns[announcement.hashables.account] = now + std::chrono::seconds{ 30 };
		if (discovery_cooldowns.size () > 10'000)
			discovery_cooldowns.erase (discovery_cooldowns.begin ());
		discovery_route route;
		route.expires = now + std::chrono::minutes{ 2 };
		route.request_id = request_id;
		route.peers = std::move (peers);
		route.fallback_peers = search_peers.empty () ? std::vector<std::shared_ptr<nano::transport::channel>>{} : relay_peers;
		route.announcement = body;
		discovery_routes[{ announcement.hashables.account, request_id }] = std::move (route);
		if (discovery_routes.size () > 1'000)
		{
			auto oldest = std::min_element (discovery_routes.begin (), discovery_routes.end (), [] (auto const & lhs, auto const & rhs) { return lhs.second.expires < rhs.second.expires; });
			if (oldest != discovery_routes.end ())
				discovery_routes.erase (oldest);
		}
	}
	for (auto const & peer : initial_peers)
		send_gossip_record (bitcoin_account_announcement, ctx.bitcoin_genesis, account_bytes, request_id, body, {}, peer);
	schedule_discovery_fallback (announcement.hashables.account, request_id, body,
	search_peers.empty () ? std::vector<std::shared_ptr<nano::transport::channel>>{} : relay_peers);
	return true;
}

void topo_strategy::gossip_candidate (nano::store::ledger::fastcoin_bitcoin_candidate const & candidate)
{
	if (candidate.bitcoin_genesis != ctx.bitcoin_genesis || candidate.raw_transaction.empty ())
		return;
	nano::bitcoin::hash_bytes parsed_txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	if (!nano::fastcoin::parse_bitcoin_transaction (candidate.raw_transaction, parsed_txid, outputs) || parsed_txid != candidate.txid)
		return;
	if (!nano::fastcoin::has_valid_claim_outputs (outputs, candidate.account))
		return;
	if (!candidate.account_announcement.empty ())
	{
		nano::bitcoin::hash_bytes no_request{};
		auto const body = with_account (candidate.account, candidate.raw_transaction);
		send_gossip_record (bitcoin_account_result, candidate.bitcoin_genesis, candidate.txid, no_request, body);
		return;
	}
	nano::bitcoin::hash_bytes no_block{};
	send_gossip_record (bitcoin_gossip_candidate, candidate.bitcoin_genesis, candidate.txid, no_block, candidate.raw_transaction);
}

void topo_strategy::gossip_evidence (nano::store::ledger::fastcoin_bitcoin_evidence const & evidence)
{
	if (evidence.bitcoin_genesis != ctx.bitcoin_genesis)
		return;
	nano::bitcoin::hash_bytes parsed_txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	if (!nano::fastcoin::parse_bitcoin_transaction (evidence.raw_transaction, parsed_txid, outputs) || parsed_txid != evidence.txid)
		return;
	auto const paid_accounts = nano::fastcoin::claimable_output_totals (outputs);
	if (paid_accounts.empty ())
		return;
	auto body = encode_evidence_body (evidence);
	std::vector<nano::account> watched_accounts;
	{
		auto transaction = ctx.ledger.store.tx_begin_read ();
		for (auto const & candidate : ctx.ledger.store.fastcoin_bitcoin_candidate.all (transaction))
		{
			if (candidate.bitcoin_genesis == evidence.bitcoin_genesis && candidate.txid == evidence.txid
			&& !candidate.account_announcement.empty () && paid_accounts.contains (candidate.account))
				watched_accounts.push_back (candidate.account);
		}
	}
	for (auto const & account : watched_accounts)
	{
		nano::bitcoin::hash_bytes no_request{};
		auto const update = with_account (account, body);
		send_gossip_record (bitcoin_account_evidence, evidence.bitcoin_genesis, evidence.txid, no_request, update);
	}
	send_gossip_record (bitcoin_gossip_proof, evidence.bitcoin_genesis, evidence.txid, evidence.inclusion_block_hash, body);
}

void topo_strategy::gossip_spend_alert (nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid, std::vector<uint8_t> const & raw_transaction)
{
	if (genesis == ctx.bitcoin_genesis && !raw_transaction.empty ())
		send_gossip_record (bitcoin_gossip_spend_alert, genesis, txid, {}, raw_transaction);
}

bool topo_strategy::has_bitcoin_account_discovery_route (nano::account const & account)
{
	std::lock_guard guard{ gossip_mutex };
	auto const now = std::chrono::steady_clock::now ();
	return std::any_of (discovery_routes.begin (), discovery_routes.end (), [&] (auto const & entry) {
		return entry.first.first == account && entry.second.upstream == nullptr && entry.second.expires > now;
	});
}

bool topo_strategy::reserve_discovery_result (nano::account const & account, nano::bitcoin::hash_bytes const & request_id,
nano::bitcoin::hash_bytes const & txid, std::shared_ptr<nano::transport::channel> const & upstream, bool & already_reserved)
{
	std::lock_guard guard{ gossip_mutex };
	auto const route = discovery_routes.find ({ account, request_id });
	if (route == discovery_routes.end () || route->second.expires <= std::chrono::steady_clock::now ()
	|| route->second.request_id != request_id || route->second.upstream != upstream)
		return false;
	if (route->second.results_forwarded.contains (txid))
	{
		already_reserved = true;
		return true;
	}
	if (route->second.results_forwarded.size () >= max_discovery_results_per_route)
		return false;
	route->second.results_forwarded.insert (txid);
	already_reserved = false;
	return true;
}

bool topo_strategy::reserve_discovery_proof (nano::account const & account, nano::bitcoin::hash_bytes const & request_id,
nano::bitcoin::hash_bytes const & txid, nano::bitcoin::hash_bytes const & inclusion_hash, std::shared_ptr<nano::transport::channel> const & upstream)
{
	std::lock_guard guard{ gossip_mutex };
	auto const route = discovery_routes.find ({ account, request_id });
	return route != discovery_routes.end () && route->second.expires > std::chrono::steady_clock::now ()
	&& route->second.request_id == request_id && route->second.upstream == upstream && route->second.proofs_forwarded.size () < max_discovery_proofs_per_route
	&& route->second.proofs_forwarded.insert ({ txid, inclusion_hash }).second;
}

bool topo_strategy::process_gossip (nano::messages::asc_pull_ack::blocks_random_evidence_payload const & payload, std::shared_ptr<nano::transport::channel> const & source)
{
	if (!source || !payload.blocks.empty () || payload.evidence_records.empty () || payload.evidence_records.size () > nano::messages::asc_pull_ack::blocks_random_evidence_payload::max_evidence_records)
		return false;
	std::set<gossip_transfer_key> buffered_keys;
	bool buffered{};
	std::string const peer = source->to_string ();
	std::vector<std::tuple<uint8_t, nano::bitcoin::hash_bytes, nano::bitcoin::hash_bytes, nano::bitcoin::hash_bytes, nano::bitcoin::hash_bytes, std::vector<uint8_t>>> completed;
	{
		std::lock_guard guard{ gossip_mutex };
		auto const now = std::chrono::steady_clock::now ();
		for (auto it = gossip_transfers.begin (); it != gossip_transfers.end ();)
		{
			if (it->second.expires <= now)
				it = gossip_transfers.erase (it);
			else
				++it;
		}
		for (auto const & record : payload.evidence_records)
		{
			auto const chunk = decode_gossip_chunk (record);
			if (!chunk || chunk->genesis != ctx.bitcoin_genesis)
				continue;
			auto const discovery = chunk->kind == bitcoin_account_announcement || chunk->kind == bitcoin_account_result || chunk->kind == bitcoin_account_evidence;
			auto const inventory = chunk->kind >= bitcoin_account_inventory && chunk->kind <= bitcoin_account_inventory_proof;
			if ((discovery && (!ctx.fastcoin_bitcoin_account_discovery_enabled || !source->get_flags ().test (nano::node_capabilities::bitcoin_account_discovery)))
			|| (inventory && (!ctx.fastcoin_bitcoin_account_inventory_enabled || !source->get_flags ().test (nano::node_capabilities::bitcoin_account_inventory)))
			|| (!discovery && !inventory && (!ctx.fastcoin_bitcoin_gossip_enabled || !source->get_flags ().test (nano::node_capabilities::bitcoin_candidate_gossip))))
				continue;
			gossip_transfer_key key{ peer, chunk->version, chunk->kind, chunk->genesis, chunk->txid, chunk->block_hash, chunk->account, chunk->inclusion_hash };
			auto it = gossip_transfers.find (key);
			if (it == gossip_transfers.end ())
			{
				std::size_t peer_count{};
				std::size_t peer_bytes{};
				std::size_t total_bytes{};
				for (auto const & [existing_key, transfer] : gossip_transfers)
				{
					total_bytes += transfer.total_size;
					if (existing_key.peer == peer)
					{
						++peer_count;
						peer_bytes += transfer.total_size;
					}
				}
				if (gossip_transfers.size () >= max_gossip_transfers || peer_count >= max_gossip_transfers_per_peer
				|| total_bytes + chunk->total_size > max_gossip_bytes || peer_bytes + chunk->total_size > max_gossip_bytes_per_peer)
					continue;
				gossip_transfer transfer;
				transfer.total_size = chunk->total_size;
				transfer.bytes.resize (chunk->total_size);
				transfer.expires = now + gossip_transfer_lifetime;
				it = gossip_transfers.emplace (key, std::move (transfer)).first;
			}
			auto & transfer = it->second;
			if (transfer.total_size != chunk->total_size)
			{
				gossip_transfers.erase (it);
				continue;
			}
			if (transfer.ranges.size () >= max_gossip_fragments_per_transfer)
			{
				gossip_transfers.erase (it);
				continue;
			}
			auto const end = chunk->offset + static_cast<uint32_t> (chunk->data.size ());
			auto next = transfer.ranges.lower_bound (chunk->offset);
			if (next != transfer.ranges.end () && next->first < end)
			{
				if (next->first == chunk->offset && next->second == chunk->data.size ()
				&& std::equal (chunk->data.begin (), chunk->data.end (), transfer.bytes.begin () + chunk->offset))
				{
					buffered_keys.insert (key); // Idempotent duplicate chunk
					continue;
				}
				gossip_transfers.erase (it);
				continue;
			}
			if (next != transfer.ranges.begin ())
			{
				auto previous = std::prev (next);
				if (previous->first + previous->second > chunk->offset)
				{
					gossip_transfers.erase (it);
					continue;
				}
			}
			std::copy (chunk->data.begin (), chunk->data.end (), transfer.bytes.begin () + chunk->offset);
			transfer.ranges.emplace (chunk->offset, static_cast<uint32_t> (chunk->data.size ()));
			transfer.expires = now + gossip_transfer_lifetime;
			std::size_t received{};
			for (auto const & [_, size] : transfer.ranges)
				received += size;
			if (received == transfer.total_size)
			{
				uint32_t cursor{};
				for (auto const & [offset, size] : transfer.ranges)
				{
					if (offset != cursor)
						break;
					cursor += size;
				}
				if (cursor == transfer.total_size)
					completed.emplace_back (chunk->kind, chunk->genesis, chunk->txid, chunk->block_hash, chunk->inclusion_hash, std::move (transfer.bytes));
				gossip_transfers.erase (it);
			}
			else
			{
				buffered_keys.insert (key);
			}
		}
		buffered = std::any_of (buffered_keys.begin (), buffered_keys.end (), [this] (auto const & key) {
			return gossip_transfers.find (key) != gossip_transfers.end ();
		});
	}
	bool accepted{};
	for (auto & [kind, genesis, txid, block_hash, inclusion_hash, body] : completed)
	{
		if (kind == bitcoin_account_inventory_proof)
		{
			if (body.size () <= 32)
				continue;
			std::vector<uint8_t> proof_body (body.begin () + 32, body.end ());
			auto const evidence = decode_peer_evidence (proof_body);
			if (!evidence || evidence->inclusion_block_hash != inclusion_hash)
				continue;
		}
		accepted = process_gossip_complete (kind, genesis, txid, block_hash, body, source) || accepted;
	}
	return accepted || buffered;
}

bool topo_strategy::process_gossip_complete (uint8_t kind, nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid,
nano::bitcoin::hash_bytes const & block_hash, std::vector<uint8_t> const & body, std::shared_ptr<nano::transport::channel> const & source)
{
	if (genesis != ctx.bitcoin_genesis || body.empty ())
		return false;
	if (kind == bitcoin_account_inventory)
	{
		if (body.size () != 112)
			return false;
		nano::account account;
		std::copy_n (body.begin (), account.bytes.size (), account.bytes.begin ());
		uint64_t remote_height{};
		uint32_t remote_count{};
		nano::bitcoin::hash_bytes remote_digest{};
		uint32_t remote_proof_count{};
		nano::bitcoin::hash_bytes remote_proof_digest{};
		try
		{
			nano::bufferstream stream{ body.data () + 32, body.size () - 32 };
			nano::read_big_endian (stream, remote_height);
			nano::read_big_endian (stream, remote_count);
			nano::read (stream, remote_digest);
			nano::read_big_endian (stream, remote_proof_count);
			nano::read (stream, remote_proof_digest);
		}
		catch (std::runtime_error const &)
		{
			return false;
		}
		if (remote_count > 1'000 || remote_proof_count > max_inventory_proof_ids)
			return false;
		(void)remote_digest;
		(void)remote_proof_digest;
		(void)remote_height; // Nano height is inventory metadata; Bitcoin reconciliation compares the two txid sets.
		std::vector<nano::bitcoin::hash_bytes> local_txids;
		std::vector<std::pair<nano::bitcoin::hash_bytes, nano::bitcoin::hash_bytes>> local_proof_ids;
		nano::bitcoin::hash_bytes request_id{};
		{
			std::lock_guard guard{ gossip_mutex };
			auto const now = std::chrono::steady_clock::now ();
			for (auto it = bitcoin_inventory_summaries.begin (); it != bitcoin_inventory_summaries.end ();)
				if (it->second + 30s <= now)
					it = bitcoin_inventory_summaries.erase (it);
				else
					++it;
			auto const peer = source->to_string ();
			auto const local_entry = bitcoin_inventory_snapshot.find (account);
			std::vector<uint8_t> empty_summary (112, 0);
			auto const & local_summary = local_entry == bitcoin_inventory_snapshot.end () ? empty_summary : local_entry->second.summary;
			if (std::equal (body.begin () + 40, body.end (), local_summary.begin () + 40))
				return true;
			for (auto it = bitcoin_inventory_pending.begin (); it != bitcoin_inventory_pending.end ();)
				if (it->second <= now)
					it = bitcoin_inventory_pending.erase (it);
				else
					++it;
			if (std::any_of (bitcoin_inventory_pending.begin (), bitcoin_inventory_pending.end (), [&] (auto const & pending) {
					return std::get<0> (pending.first) == peer && std::get<1> (pending.first) == account;
				}))
				return true;
			auto const summary_key = std::make_tuple (peer, account, body);
			if (auto const it = bitcoin_inventory_summaries.find (summary_key); it != bitcoin_inventory_summaries.end () && it->second + 1s > now)
				return true;
			auto const peer_summary_count = std::count_if (bitcoin_inventory_summaries.begin (), bitcoin_inventory_summaries.end (), [&] (auto const & item) { return std::get<0> (item.first) == peer; });
			if (bitcoin_inventory_pending.size () >= 4'096 || bitcoin_inventory_summaries.size () >= 4'096 || peer_summary_count >= 64)
				return false;
			auto const random_id = nano::random_pool::generate<nano::uint256_union> ();
			request_id = random_id.bytes;
			bitcoin_inventory_pending[{ peer, account, request_id }] = now + 5s;
			bitcoin_inventory_summaries[summary_key] = now;
			if (local_entry != bitcoin_inventory_snapshot.end ())
			{
				local_txids = local_entry->second.txids;
				local_proof_ids = local_entry->second.proof_ids;
			}
		}
		std::vector<uint8_t> request_body;
		nano::vectorstream request_stream{ request_body };
		nano::write (request_stream, account);
		{
			auto transaction = ctx.ledger.store.tx_begin_read ();
			nano::write (request_stream, static_cast<uint8_t> (ctx.ledger.store.account.get (transaction, account).has_value ()));
			// Pending proofs are not advertised as validated, but need not be
			// downloaded again while their headers are being synchronized.
			ctx.ledger.store.fastcoin_pending_bitcoin_evidence.for_each (transaction, [&] (auto const & evidence) {
				if (evidence.bitcoin_genesis != genesis || local_proof_ids.size () >= max_inventory_proof_ids)
					return;
				nano::bitcoin::hash_bytes parsed{};
				std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
				if (nano::fastcoin::parse_bitcoin_transaction (evidence.raw_transaction, parsed, outputs)
				&& parsed == evidence.txid && nano::fastcoin::has_valid_claim_outputs (outputs, account))
					local_proof_ids.emplace_back (evidence.txid, evidence.inclusion_block_hash);
			});
		}
		std::sort (local_proof_ids.begin (), local_proof_ids.end ());
		local_proof_ids.erase (std::unique (local_proof_ids.begin (), local_proof_ids.end ()), local_proof_ids.end ());
		nano::write_big_endian (request_stream, static_cast<uint32_t> (local_txids.size ()));
		for (auto const & local_txid : local_txids)
			nano::write (request_stream, local_txid);
		nano::write_big_endian (request_stream, static_cast<uint32_t> (local_proof_ids.size ()));
		for (auto const & [local_txid, inclusion_hash] : local_proof_ids)
		{
			nano::write (request_stream, local_txid);
			nano::write (request_stream, inclusion_hash);
		}
		release_assert (request_stream.pubsync () == 0);
		if (!send_gossip_record (bitcoin_account_inventory_request, genesis, {}, request_id, request_body, {}, source))
		{
			std::lock_guard guard{ gossip_mutex };
			bitcoin_inventory_pending.erase ({ source->to_string (), account, request_id });
			return false;
		}
		return true;
	}
	if (kind == bitcoin_account_inventory_request)
	{
		if (block_hash == nano::bitcoin::hash_bytes{} || body.size () < 41)
			return false;
		nano::account account;
		std::copy_n (body.begin (), account.bytes.size (), account.bytes.begin ());
		bool requester_open = body[32] != 0;
		uint32_t requested_count{};
		try
		{
			nano::bufferstream stream{ body.data () + 33, 4 };
			nano::read_big_endian (stream, requested_count);
		}
		catch (std::runtime_error const &)
		{
			return false;
		}
		if (requested_count > 1'000 || body.size () < 41 + static_cast<std::size_t> (requested_count) * 32)
			return false;
		std::set<nano::bitcoin::hash_bytes> requester_txids;
		for (uint32_t i = 0; i < requested_count; ++i)
		{
			nano::bitcoin::hash_bytes item{};
			std::copy_n (body.begin () + 37 + i * item.size (), item.size (), item.begin ());
			requester_txids.insert (item);
		}
		auto const proof_count_offset = 37 + static_cast<std::size_t> (requested_count) * 32;
		uint32_t requested_proof_count{};
		try
		{
			nano::bufferstream stream{ body.data () + proof_count_offset, 4 };
			nano::read_big_endian (stream, requested_proof_count);
		}
		catch (std::runtime_error const &)
		{
			return false;
		}
		if (requested_proof_count > max_inventory_proof_ids || body.size () != proof_count_offset + 4 + static_cast<std::size_t> (requested_proof_count) * 64)
			return false;
		std::set<std::pair<nano::bitcoin::hash_bytes, nano::bitcoin::hash_bytes>> requester_proof_ids;
		for (uint32_t i = 0; i < requested_proof_count; ++i)
		{
			nano::bitcoin::hash_bytes txid{};
			nano::bitcoin::hash_bytes inclusion_hash{};
			std::copy_n (body.begin () + proof_count_offset + 4 + i * 64, 32, txid.begin ());
			std::copy_n (body.begin () + proof_count_offset + 4 + i * 64 + 32, 32, inclusion_hash.begin ());
			requester_proof_ids.emplace (txid, inclusion_hash);
		}
		bitcoin_inventory_response_cursor response_cursor{};
		{
			std::lock_guard guard{ gossip_mutex };
			auto const now = std::chrono::steady_clock::now ();
			auto & peer_requests = bitcoin_inventory_peer_requests[source->to_string ()];
			while (!peer_requests.empty () && peer_requests.front () + 1min <= now)
				peer_requests.pop_front ();
			if (peer_requests.size () >= max_inventory_peer_requests_per_minute)
				return false;
			for (auto it = bitcoin_inventory_requests.begin (); it != bitcoin_inventory_requests.end ();)
				if (it->second + 30s <= now)
					it = bitcoin_inventory_requests.erase (it);
				else
					++it;
			auto const key = std::make_pair (source->to_string (), account);
			if (auto const it = bitcoin_inventory_requests.find (key); it != bitcoin_inventory_requests.end () && it->second + 10s > now)
				return true;
			if (bitcoin_inventory_requests.size () >= 4'096)
			{
				auto oldest = std::min_element (bitcoin_inventory_requests.begin (), bitcoin_inventory_requests.end (), [] (auto const & lhs, auto const & rhs) { return lhs.second < rhs.second; });
				if (oldest != bitcoin_inventory_requests.end ())
					bitcoin_inventory_requests.erase (oldest);
			}
			bitcoin_inventory_requests[key] = now;
			if (auto const cursor = bitcoin_inventory_response_cursors.find (key); cursor != bitcoin_inventory_response_cursors.end ())
				response_cursor = cursor->second;
			peer_requests.push_back (now);
		}
		auto transaction = ctx.ledger.store.tx_begin_read ();
		std::size_t response_bytes{};
		std::size_t response_records{};
		auto send_limited = [&] (uint8_t record_kind, nano::bitcoin::hash_bytes const & record_txid, std::span<uint8_t const> record_body) {
			if (response_records >= max_inventory_response_records || record_body.size () > max_inventory_response_bytes - response_bytes)
				return false;
			if (!send_gossip_record (record_kind, genesis, record_txid, block_hash, record_body, {}, source))
				return false;
			response_bytes += record_body.size ();
			++response_records;
			return true;
		};
		bool response_incomplete{};
		auto const candidate_ids = ctx.ledger.store.fastcoin_bitcoin_candidate.for_account_ids (transaction, genesis, account);
		auto candidate_index = response_cursor.candidate_index;
		auto send_candidate = [&] (std::size_t index) {
			candidate_index = index;
			auto const & candidate_id = candidate_ids[index];
			if (requester_txids.contains (candidate_id.txid))
				return true;
			auto const candidate = ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, candidate_id.txid);
			if (!candidate)
				return true;
			nano::bitcoin::hash_bytes parsed_txid{};
			std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
			if (!nano::fastcoin::parse_bitcoin_transaction (candidate->raw_transaction, parsed_txid, outputs)
			|| parsed_txid != candidate->txid || !nano::fastcoin::has_valid_claim_outputs (outputs, account))
				return true;
			if (requester_open)
			{
				auto const raw_body = with_account (account, candidate->raw_transaction);
				if (!send_limited (bitcoin_account_inventory_raw, candidate->txid, raw_body))
					return false;
			}
			else if (!candidate->account_announcement.empty ())
			{
				std::vector<uint8_t> record_body;
				nano::vectorstream record_stream{ record_body };
				nano::write (record_stream, account);
				nano::write_big_endian (record_stream, static_cast<uint16_t> (candidate->account_announcement.size ()));
				nano::write (record_stream, candidate->account_announcement);
				nano::write (record_stream, candidate->raw_transaction);
				release_assert (record_stream.pubsync () == 0);
				if (!send_limited (bitcoin_account_inventory_candidate, candidate->txid, record_body))
					return false;
			}
			return true;
		};
		std::vector<std::pair<nano::bitcoin::hash_bytes, nano::bitcoin::hash_bytes>> account_proof_ids;
		{
			std::lock_guard guard{ gossip_mutex };
			if (auto const entry = bitcoin_inventory_snapshot.find (account); entry != bitcoin_inventory_snapshot.end ())
				account_proof_ids = entry->second.proof_ids;
		}
		auto proof_index = response_cursor.proof_index;
		auto send_proof = [&] (std::size_t index) {
			proof_index = index;
			auto const & proof_id = account_proof_ids[index];
			if (requester_proof_ids.contains (proof_id))
				return true;
			auto evidence = ctx.ledger.store.fastcoin_bitcoin_evidence.get_for_inclusion (transaction, genesis, proof_id.first, proof_id.second);
			if (!evidence)
				return true;
			auto const evidence_body = encode_evidence_body (*evidence);
			auto const account_evidence_body = with_account (account, evidence_body);
			return send_limited (bitcoin_account_inventory_proof, proof_id.first, account_evidence_body);
		};
		auto send_candidates = [&] {
			auto const start = std::min (candidate_index, candidate_ids.size ());
			for (std::size_t index = start; index < candidate_ids.size (); ++index)
			{
				if (!send_candidate (index))
				{
					response_incomplete = true;
					return;
				}
				candidate_index = index + 1;
			}
			for (std::size_t index = 0; index < start; ++index)
			{
				if (!send_candidate (index))
				{
					response_incomplete = true;
					return;
				}
				candidate_index = index + 1;
			}
			candidate_index = candidate_ids.size ();
		};
		auto send_proofs = [&] {
			auto const start = std::min (proof_index, account_proof_ids.size ());
			for (std::size_t index = start; index < account_proof_ids.size (); ++index)
			{
				if (!send_proof (index))
				{
					response_incomplete = true;
					return;
				}
				proof_index = index + 1;
			}
			for (std::size_t index = 0; index < start; ++index)
			{
				if (!send_proof (index))
				{
					response_incomplete = true;
					return;
				}
				proof_index = index + 1;
			}
			proof_index = account_proof_ids.size ();
		};
		if (response_cursor.proofs_first)
		{
			send_proofs ();
			if (!response_incomplete)
				send_candidates ();
		}
		else
		{
			send_candidates ();
			if (!response_incomplete)
				send_proofs ();
		}
		if (response_incomplete)
		{
			{
				std::lock_guard guard{ gossip_mutex };
				bitcoin_inventory_requests.erase ({ source->to_string (), account });
				auto const key = std::make_pair (source->to_string (), account);
				if (!bitcoin_inventory_response_cursors.contains (key) && bitcoin_inventory_response_cursors.size () >= 4'096)
					bitcoin_inventory_response_cursors.erase (bitcoin_inventory_response_cursors.begin ());
				bitcoin_inventory_response_cursors[key] = { candidate_index, proof_index, !response_cursor.proofs_first };
			}
			std::lock_guard guard{ bitcoin_inventory_sync_mutex };
			if (!bitcoin_inventory_retry.contains ({ source->to_string (), account }) && bitcoin_inventory_retry.size () >= 4'096)
				bitcoin_inventory_retry.erase (bitcoin_inventory_retry.begin ());
			bitcoin_inventory_retry[{ source->to_string (), account }] = std::chrono::steady_clock::now () + 6s;
		}
		else
		{
			std::lock_guard guard{ gossip_mutex };
			bitcoin_inventory_response_cursors.erase ({ source->to_string (), account });
		}
		if (!response_incomplete)
		{
			// A final page may have been partly dropped downstream. Allow one
			// follow-up for this peer/account after the request rate limit expires.
			std::lock_guard guard{ bitcoin_inventory_sync_mutex };
			if (bitcoin_inventory_retry.size () < 4'096)
				bitcoin_inventory_retry.try_emplace ({ source->to_string (), account }, std::chrono::steady_clock::now () + 11s);
		}
		return true;
	}
	if (kind == bitcoin_account_inventory_raw)
	{
		if (body.size () <= 32)
			return false;
		nano::account account;
		std::copy_n (body.begin (), account.bytes.size (), account.bytes.begin ());
		{
			std::lock_guard guard{ gossip_mutex };
			auto const key = std::make_tuple (source->to_string (), account, block_hash);
			auto const pending = bitcoin_inventory_pending.find (key);
			if (pending == bitcoin_inventory_pending.end () || pending->second <= std::chrono::steady_clock::now ())
			{
				return false;
			}
		}
		std::vector<uint8_t> raw_transaction (body.begin () + account.bytes.size (), body.end ());
		nano::bitcoin::hash_bytes parsed_txid{};
		std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
		if (!nano::fastcoin::parse_bitcoin_transaction (raw_transaction, parsed_txid, outputs) || parsed_txid != txid
		|| !nano::fastcoin::has_valid_claim_outputs (outputs, account))
			return false;
		{
			auto transaction = ctx.ledger.store.tx_begin_read ();
			if (!ctx.ledger.store.account.get (transaction, account))
				return false;
		}
		auto transaction = ctx.ledger.store.tx_begin_write ();
		auto const existing = ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid);
		if (existing)
			return existing->raw_transaction == raw_transaction;
		nano::store::ledger::fastcoin_bitcoin_candidate candidate;
		candidate.bitcoin_genesis = genesis;
		candidate.account = account;
		candidate.txid = txid;
		candidate.raw_transaction = std::move (raw_transaction);
		candidate.peer_received = true;
		ctx.ledger.store.fastcoin_bitcoin_candidate.put (transaction, candidate, 1'000);
		bitcoin_inventory_snapshot_dirty.store (true);
		return ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid).has_value ();
	}
	if (kind == bitcoin_account_inventory_proof)
	{
		if (body.size () <= 32)
			return false;
		nano::account account;
		std::copy_n (body.begin (), account.bytes.size (), account.bytes.begin ());
		{
			std::lock_guard guard{ gossip_mutex };
			auto const key = std::make_tuple (source->to_string (), account, block_hash);
			auto const pending = bitcoin_inventory_pending.find (key);
			if (pending == bitcoin_inventory_pending.end () || pending->second <= std::chrono::steady_clock::now ())
				return false;
		}
		std::vector<uint8_t> proof_body (body.begin () + account.bytes.size (), body.end ());
		auto const evidence = decode_peer_evidence (proof_body);
		if (!evidence || evidence->bitcoin_genesis != genesis || evidence->txid != txid)
			return false;
		bool account_open{};
		{
			auto transaction = ctx.ledger.store.tx_begin_read ();
			account_open = ctx.ledger.store.account.get (transaction, account).has_value ();
		}
		if (account_open)
			return process_gossip_complete (bitcoin_gossip_proof, genesis, txid, evidence->inclusion_block_hash, proof_body, source);
		return process_gossip_complete (bitcoin_account_evidence, genesis, txid, {}, body, source);
	}
	if (kind == bitcoin_account_inventory_candidate)
	{
		if (body.size () < 35)
			return false;
		nano::account account;
		std::copy_n (body.begin (), account.bytes.size (), account.bytes.begin ());
		{
			std::lock_guard guard{ gossip_mutex };
			auto const key = std::make_tuple (source->to_string (), account, block_hash);
			auto const pending = bitcoin_inventory_pending.find (key);
			if (pending == bitcoin_inventory_pending.end () || pending->second <= std::chrono::steady_clock::now ())
			{
				return false;
			}
		}
		uint16_t announcement_size{};
		try
		{
			nano::bufferstream stream{ body.data () + 32, 2 };
			nano::read_big_endian (stream, announcement_size);
		}
		catch (std::runtime_error const &)
		{
			return false;
		}
		if (announcement_size == 0 || body.size () <= 34 + announcement_size)
		{
			return false;
		}
		std::vector<uint8_t> announcement (body.begin () + 34, body.begin () + 34 + announcement_size);
		std::vector<uint8_t> raw_transaction (body.begin () + 34 + announcement_size, body.end ());
		try
		{
			nano::bufferstream stream{ announcement.data (), announcement.size () };
			auto block = nano::deserialize_block (stream);
			auto state = std::dynamic_pointer_cast<nano::state_block> (block);
			if (!state || !nano::at_end (stream) || state->hashables.account != account || !state->hashables.previous.is_zero ()
			|| !state->hashables.representative.is_zero () || !state->hashables.balance.is_zero () || !state->hashables.link.is_zero ()
			|| nano::validate_message (account, state->hash (), state->signature)
			|| ctx.node.network_params.work.difficulty (*state) < ctx.node.network_params.work.threshold_entry (state->work_version (), nano::block_type::state))
			{
				return false;
			}
		}
		catch (std::runtime_error const &)
		{
			return false;
		}
		nano::bitcoin::hash_bytes parsed_txid{};
		std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
		if (!nano::fastcoin::parse_bitcoin_transaction (raw_transaction, parsed_txid, outputs) || parsed_txid != txid
		|| !nano::fastcoin::has_valid_claim_outputs (outputs, account))
		{
			return false;
		}
		auto transaction = ctx.ledger.store.tx_begin_write ();
		if (ctx.ledger.store.account.get (transaction, account))
			return false;
		auto const existing = ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid);
		if (existing)
		{
			if (existing->raw_transaction != raw_transaction)
				return false;
			if (!existing->account_announcement.empty ())
				return true;
			auto updated = *existing;
			updated.account_announcement = std::move (announcement);
			ctx.ledger.store.fastcoin_bitcoin_candidate.put (transaction, updated, 1'000);
			bitcoin_inventory_snapshot_dirty.store (true);
			return true;
		}
		nano::store::ledger::fastcoin_bitcoin_candidate candidate;
		candidate.bitcoin_genesis = genesis;
		candidate.account = account;
		candidate.txid = txid;
		candidate.raw_transaction = std::move (raw_transaction);
		candidate.account_announcement = std::move (announcement);
		candidate.peer_received = true;
		ctx.ledger.store.fastcoin_bitcoin_candidate.put (transaction, candidate, 1'000);
		bitcoin_inventory_snapshot_dirty.store (true);
		return ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid).has_value ();
	}
	if (kind == bitcoin_account_announcement)
	{
		if (block_hash == nano::bitcoin::hash_bytes{})
			return false;
		try
		{
			nano::bufferstream stream{ body.data (), body.size () };
			auto block = nano::deserialize_block (stream);
			auto state = std::dynamic_pointer_cast<nano::state_block> (block);
			if (!state || !nano::at_end (stream) || state->hashables.account.is_zero () || state->hashables.previous != nano::block_hash{}
			|| state->hashables.representative != nano::account{} || !state->hashables.balance.is_zero () || state->hashables.link != nano::link{}
			|| nano::validate_message (state->hashables.account, state->hash (), state->signature)
			|| ctx.node.network_params.work.difficulty (*state) < ctx.node.network_params.work.threshold_entry (state->work_version (), nano::block_type::state))
				return false;
			nano::bitcoin::hash_bytes announced_account{};
			std::copy (state->hashables.account.bytes.begin (), state->hashables.account.bytes.end (), announced_account.begin ());
			if (announced_account != txid)
				return false;
			{
				auto transaction = ctx.ledger.store.tx_begin_read ();
				if (ctx.ledger.store.account.get (transaction, state->hashables.account))
					return false;
			}
			{
				std::lock_guard guard{ gossip_mutex };
				auto const now = std::chrono::steady_clock::now ();
				for (auto it = discovery_cooldowns.begin (); it != discovery_cooldowns.end ();)
					if (it->second <= now)
						it = discovery_cooldowns.erase (it);
					else
						++it;
				auto const recent = discovery_cooldowns.find (state->hashables.account);
				if (recent != discovery_cooldowns.end () && recent->second > now)
					return false;
				discovery_cooldowns[state->hashables.account] = now + std::chrono::seconds{ 30 };
				if (discovery_cooldowns.size () > 10'000)
					discovery_cooldowns.erase (discovery_cooldowns.begin ());
			}
			auto const downstream = ctx.network.list (0, [&] (auto const & channel) {
				return channel != source && channel->get_flags ().test (nano::node_capabilities::bitcoin_account_discovery);
			});
			std::vector<std::shared_ptr<nano::transport::channel>> search_peers;
			std::vector<std::shared_ptr<nano::transport::channel>> relay_peers;
			for (auto const & channel : downstream)
				(channel->get_flags ().test (nano::node_capabilities::bitcoin_account_search) ? search_peers : relay_peers).push_back (channel);
			auto initial_peers = search_peers;
			if (initial_peers.empty ())
				initial_peers.assign (downstream.begin (), downstream.end ());
			discovery_route route;
			route.expires = std::chrono::steady_clock::now () + std::chrono::minutes{ 2 };
			route.request_id = block_hash;
			route.upstream = source;
			route.announcement = body;
			for (auto const & channel : initial_peers)
				route.peers.insert (channel->to_string ());
			route.fallback_peers = search_peers.empty () ? std::vector<std::shared_ptr<nano::transport::channel>>{} : relay_peers;
			{
				std::lock_guard guard{ gossip_mutex };
				auto const now = std::chrono::steady_clock::now ();
				auto const key = discovery_route_key{ state->hashables.account, block_hash };
				auto const duplicate = discovery_routes.find (key);
				if (duplicate != discovery_routes.end () && duplicate->second.expires > now)
					return false;
				for (auto it = discovery_routes.begin (); it != discovery_routes.end ();)
					if (it->second.expires <= now)
						it = discovery_routes.erase (it);
					else
						++it;
				if (discovery_routes.size () >= 1'000)
				{
					auto oldest = std::min_element (discovery_routes.begin (), discovery_routes.end (), [] (auto const & lhs, auto const & rhs) { return lhs.second.expires < rhs.second.expires; });
					if (oldest != discovery_routes.end ())
						discovery_routes.erase (oldest);
				}
				discovery_routes[{ state->hashables.account, block_hash }] = std::move (route);
			}
			for (auto const & peer : initial_peers)
				send_gossip_record (bitcoin_account_announcement, genesis, txid, block_hash, body, {}, peer);
			schedule_discovery_fallback (state->hashables.account, block_hash, body,
			search_peers.empty () ? std::vector<std::shared_ptr<nano::transport::channel>>{} : relay_peers);
			std::vector<nano::store::ledger::fastcoin_bitcoin_candidate> cached_candidates;
			{
				auto transaction = ctx.ledger.store.tx_begin_read ();
				for (auto const & candidate : ctx.ledger.store.fastcoin_bitcoin_candidate.all (transaction))
					if (candidate.bitcoin_genesis == genesis && candidate.account == state->hashables.account)
						cached_candidates.push_back (candidate);
			}
			for (std::size_t i = 0; i < cached_candidates.size () && i < 16; ++i)
			{
				auto candidate = cached_candidates[i];
				nano::bitcoin::hash_bytes parsed_txid{};
				std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
				if (!nano::fastcoin::parse_bitcoin_transaction (candidate.raw_transaction, parsed_txid, outputs)
				|| parsed_txid != candidate.txid || !nano::fastcoin::has_valid_claim_outputs (outputs, candidate.account))
					continue;
				{
					auto write = ctx.ledger.store.tx_begin_write ();
					if (ctx.ledger.store.account.get (write, candidate.account))
						continue;
					candidate.account_announcement = body;
					ctx.ledger.store.fastcoin_bitcoin_candidate.put (write, candidate, 1'000);
					bitcoin_inventory_snapshot_dirty.store (true);
				}
				auto const result_body = with_account (candidate.account, candidate.raw_transaction);
				bool result_already_reserved{};
				bool const result_route_reserved = reserve_discovery_result (candidate.account, block_hash, candidate.txid, source, result_already_reserved);
				if (result_route_reserved && !result_already_reserved)
					send_gossip_record (bitcoin_account_result, genesis, candidate.txid, block_hash, result_body, {}, source);
				if (!result_route_reserved)
					continue;
				auto evidence_tx = ctx.ledger.store.tx_begin_read ();
				for (auto const & evidence : ctx.ledger.store.fastcoin_bitcoin_evidence.get_all (evidence_tx, genesis, candidate.txid))
				{
					if (!reserve_discovery_proof (candidate.account, block_hash, candidate.txid, evidence.inclusion_block_hash, source))
						continue;
					auto const proof_body = with_account (candidate.account, encode_evidence_body (evidence));
					send_gossip_record (bitcoin_account_evidence, genesis, candidate.txid, block_hash, proof_body, {}, source);
				}
			}
			if (ctx.node.get_capabilities ().test (nano::node_capabilities::bitcoin_account_search) && ctx.node.fastcoin_bitcoin_service_impl)
			{
				auto searches = active_discovery_searches.load ();
				while (searches < 8 && !active_discovery_searches.compare_exchange_weak (searches, searches + 1))
				{
				}
				if (searches >= 8)
					return true;
				auto const account = state->hashables.account;
				auto const announcement_bytes = body;
				try
				{
					ctx.node.workers.post ([this, account, announcement_bytes, source, genesis, request_id = block_hash] {
						struct search_guard
						{
							std::atomic<std::size_t> & counter;
							~search_guard ()
							{
								counter.fetch_sub (1);
							}
						} guard{ active_discovery_searches };
						try
						{
							auto const page = ctx.node.fastcoin_bitcoin_service_impl->wallet_deposits (account, true, 16, true);
							for (std::size_t i = 0; i < page.deposits.size () && i < 16; ++i)
							{
								auto const & deposit = page.deposits[i];
								if (deposit.raw_transaction.empty ())
									continue;
								nano::store::ledger::fastcoin_bitcoin_candidate candidate;
								candidate.bitcoin_genesis = genesis;
								candidate.account = account;
								std::reverse_copy (deposit.txid.bytes.begin (), deposit.txid.bytes.end (), candidate.txid.begin ());
								candidate.raw_transaction = deposit.raw_transaction;
								candidate.provider_height = deposit.provider_height;
								candidate.account_announcement = announcement_bytes;
								bool matched{};
								{
									std::lock_guard guard{ gossip_mutex };
									auto const route = discovery_routes.find ({ account, request_id });
									if (route == discovery_routes.end () || route->second.expires <= std::chrono::steady_clock::now ()
									|| route->second.request_id != request_id || route->second.upstream != source)
										continue;
									auto write = ctx.ledger.store.tx_begin_write ();
									if (ctx.ledger.store.account.get (write, account))
										continue;
									ctx.ledger.store.fastcoin_bitcoin_candidate.put (write, candidate, 1'000);
									bitcoin_inventory_snapshot_dirty.store (true);
									matched = ctx.ledger.store.fastcoin_bitcoin_candidate.get (write, genesis, account, candidate.txid).has_value ();
									write.commit ();
								}
								if (!matched)
									continue;
								auto const result_body = with_account (account, candidate.raw_transaction);
								bool result_already_reserved{};
								bool const result_route_reserved = reserve_discovery_result (account, request_id, candidate.txid, source, result_already_reserved);
								if (result_route_reserved && !result_already_reserved)
									send_gossip_record (bitcoin_account_result, genesis, candidate.txid, request_id, result_body, {}, source);
								if (!result_route_reserved)
									continue;
								auto evidence_tx = ctx.ledger.store.tx_begin_read ();
								for (auto const & evidence : ctx.ledger.store.fastcoin_bitcoin_evidence.get_all (evidence_tx, genesis, candidate.txid))
								{
									if (!reserve_discovery_proof (account, request_id, candidate.txid, evidence.inclusion_block_hash, source))
										continue;
									auto const encoded = encode_evidence_body (evidence);
									auto const proof_body = with_account (account, encoded);
									send_gossip_record (bitcoin_account_evidence, genesis, candidate.txid, request_id, proof_body, {}, source);
								}
							}
						}
						catch (std::exception const & error)
						{
							ctx.logger.debug (nano::log::type::node, "Bitcoin account discovery search failed for {}: {}", account.to_account (), error.what ());
						}
					});
				}
				catch (...)
				{
					active_discovery_searches.fetch_sub (1);
					throw;
				}
			}
			sync_bitcoin_account_inventories ();
			return true;
		}
		catch (std::runtime_error const &)
		{
			return false;
		}
	}
	if (kind == bitcoin_account_result)
	{
		if (body.size () <= 32)
			return false;
		nano::account account;
		std::copy_n (body.begin (), account.bytes.size (), account.bytes.begin ());
		bool expected_peer{};
		std::vector<uint8_t> announcement;
		std::shared_ptr<nano::transport::channel> upstream;
		{
			std::lock_guard guard{ gossip_mutex };
			auto route = discovery_routes.find ({ account, block_hash });
			auto const now = std::chrono::steady_clock::now ();
			if (route != discovery_routes.end () && route->second.expires > now)
			{
				if (route->second.peers.contains (source->to_string ()) && route->second.request_id == block_hash)
				{
					expected_peer = true;
					announcement = route->second.announcement;
					upstream = route->second.upstream;
				}
			}
		}
		auto const raw_transaction = std::span<uint8_t const>{ body }.subspan (account.bytes.size ());
		std::vector<uint8_t> raw_bytes (raw_transaction.begin (), raw_transaction.end ());
		nano::bitcoin::hash_bytes parsed_txid{};
		std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
		if (!nano::fastcoin::parse_bitcoin_transaction (raw_bytes, parsed_txid, outputs) || parsed_txid != txid
		|| !nano::fastcoin::has_valid_claim_outputs (outputs, account))
			return false;
		auto transaction = ctx.ledger.store.tx_begin_write ();
		if (ctx.ledger.store.account.get (transaction, account))
			return false;
		auto const existing = ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid);
		if (announcement.empty ())
		{
			for (auto const & watch : ctx.ledger.store.fastcoin_bitcoin_candidate.all (transaction))
				if (watch.bitcoin_genesis == genesis && watch.account == account && !watch.account_announcement.empty ())
				{
					announcement = watch.account_announcement;
					break;
				}
		}
		auto const active_watch = !announcement.empty ();
		if (!expected_peer && (!active_watch || block_hash != nano::bitcoin::hash_bytes{}))
			return false;
		bool const already_stored = existing && existing->raw_transaction == raw_bytes && existing->account_announcement == announcement;
		if (!already_stored)
		{
			nano::store::ledger::fastcoin_bitcoin_candidate candidate;
			candidate.bitcoin_genesis = genesis;
			candidate.account = account;
			candidate.txid = txid;
			candidate.raw_transaction = std::move (raw_bytes);
			candidate.peer_received = true;
			candidate.account_announcement = std::move (announcement);
			ctx.ledger.store.fastcoin_bitcoin_candidate.put (transaction, candidate, 1'000);
			bitcoin_inventory_snapshot_dirty.store (true);
		}
		auto const accepted = ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid).has_value ();
		transaction.commit ();
		if (accepted && expected_peer)
		{
			bool forward{};
			{
				std::lock_guard guard{ gossip_mutex };
				auto const route = discovery_routes.find ({ account, block_hash });
				if (route != discovery_routes.end () && route->second.expires > std::chrono::steady_clock::now ()
				&& route->second.peers.contains (source->to_string ()) && route->second.upstream == upstream)
					forward = route->second.results_forwarded.size () < max_discovery_results_per_route && route->second.results_forwarded.insert (txid).second;
			}
			if (forward && upstream)
				send_gossip_record (bitcoin_account_result, genesis, txid, block_hash, body, {}, upstream);
		}
		else if (accepted && !already_stored)
			send_gossip_record (bitcoin_account_result, genesis, txid, block_hash, body, source);
		return accepted || expected_peer;
	}
	if (kind == bitcoin_account_evidence)
	{
		if (body.size () <= 32)
			return false;
		nano::account account;
		std::copy_n (body.begin (), account.bytes.size (), account.bytes.begin ());
		auto const candidate = [&] {
			auto transaction = ctx.ledger.store.tx_begin_read ();
			return ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid);
		}();
		bool route_peer{};
		std::shared_ptr<nano::transport::channel> upstream;
		{
			std::lock_guard guard{ gossip_mutex };
			auto const route = discovery_routes.find ({ account, block_hash });
			if (route != discovery_routes.end () && route->second.expires > std::chrono::steady_clock::now ())
			{
				if (route->second.peers.contains (source->to_string ()) && route->second.request_id == block_hash)
				{
					route_peer = true;
					upstream = route->second.upstream;
				}
			}
		}
		std::vector<uint8_t> announcement = candidate ? candidate->account_announcement : std::vector<uint8_t>{};
		if (announcement.empty ())
		{
			auto transaction = ctx.ledger.store.tx_begin_read ();
			for (auto const & watch : ctx.ledger.store.fastcoin_bitcoin_candidate.all (transaction))
				if (watch.bitcoin_genesis == genesis && watch.account == account && !watch.account_announcement.empty ())
				{
					announcement = watch.account_announcement;
					break;
				}
		}
		auto const valid_route = route_peer;
		auto const valid_watch_update = !announcement.empty () && block_hash == nano::bitcoin::hash_bytes{};
		if (!valid_route && !valid_watch_update)
			return false;
		{
			auto transaction = ctx.ledger.store.tx_begin_write ();
			if (ctx.ledger.store.account.get (transaction, account))
			{
				ctx.ledger.store.fastcoin_bitcoin_candidate.clear_account_announcement (transaction, genesis, account);
				return false;
			}
			if (!route_peer)
			{
				auto const watches = ctx.ledger.store.fastcoin_bitcoin_candidate.all (transaction);
				auto const watch_exists = std::any_of (watches.begin (), watches.end (), [&] (auto const & watch) {
					return watch.bitcoin_genesis == genesis && watch.account == account && !watch.account_announcement.empty ();
				});
				if (!watch_exists)
					return false;
			}
		}
		auto const proof_body = std::span<uint8_t const>{ body }.subspan (account.bytes.size ());
		std::vector<uint8_t> proof_bytes (proof_body.begin (), proof_body.end ());
		auto evidence = decode_peer_evidence (proof_bytes);
		if (!evidence || evidence->bitcoin_genesis != genesis || evidence->txid != txid)
			return false;
		nano::bitcoin::hash_bytes parsed_txid{};
		std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
		if (!nano::fastcoin::parse_bitcoin_transaction (evidence->raw_transaction, parsed_txid, outputs) || parsed_txid != txid
		|| !nano::fastcoin::has_valid_claim_outputs (outputs, account))
			return false;
		bool association_already_present{};
		{
			auto transaction = ctx.ledger.store.tx_begin_read ();
			for (auto const & watch : ctx.ledger.store.fastcoin_bitcoin_candidate.all (transaction))
				if (watch.bitcoin_genesis == genesis && watch.account == account && watch.txid == txid && !watch.account_announcement.empty ())
				{
					association_already_present = true;
					break;
				}
		}
		if (!candidate || candidate->account_announcement.empty ())
		{
			if (announcement.empty () && route_peer)
			{
				std::lock_guard guard{ gossip_mutex };
				auto const route = discovery_routes.find ({ account, block_hash });
				if (route != discovery_routes.end ())
					announcement = route->second.announcement;
			}
			auto transaction = ctx.ledger.store.tx_begin_write ();
			if (ctx.ledger.store.account.get (transaction, account))
				return false;
			if (!route_peer)
			{
				auto const watches = ctx.ledger.store.fastcoin_bitcoin_candidate.all (transaction);
				if (std::none_of (watches.begin (), watches.end (), [&] (auto const & watch) {
						return watch.bitcoin_genesis == genesis && watch.account == account && !watch.account_announcement.empty ();
					}))
					return false;
			}
			auto candidate_record = candidate.value_or (nano::store::ledger::fastcoin_bitcoin_candidate{});
			candidate_record.bitcoin_genesis = genesis;
			candidate_record.account = account;
			candidate_record.txid = txid;
			candidate_record.raw_transaction = evidence->raw_transaction;
			candidate_record.peer_received = true;
			candidate_record.account_announcement = std::move (announcement);
			ctx.ledger.store.fastcoin_bitcoin_candidate.put (transaction, candidate_record, 1'000);
			bitcoin_inventory_snapshot_dirty.store (true);
			transaction.commit ();
		}
		// The raw transaction independently satisfies discovery. Deliver it on the
		// correlated route even if its Merkle proof must wait for Bitcoin headers.
		if (route_peer)
		{
			auto const raw_result = with_account (account, evidence->raw_transaction);
			process_gossip_complete (bitcoin_account_result, genesis, txid, block_hash, raw_result, source);
		}
		// The common proof path performs all local header, Merkle, and maturity checks.
		auto const accepted = process_gossip_complete (bitcoin_gossip_proof, genesis, txid, evidence->inclusion_block_hash, proof_bytes, source);
		auto const canonical_evidence = [&] () -> std::optional<nano::store::ledger::fastcoin_bitcoin_evidence> {
			auto transaction = ctx.ledger.store.tx_begin_read ();
			auto const stored = ctx.ledger.store.fastcoin_bitcoin_evidence.get_for_inclusion (transaction, genesis, txid, evidence->inclusion_block_hash);
			if (!stored)
				return std::nullopt;
			auto const validation = nano::fastcoin::validate_bitcoin_evidence (ctx.ledger.store, transaction, genesis, *stored, ctx.bitcoin_required_confirmations);
			return validation == nano::fastcoin::bitcoin_evidence_result::valid || validation == nano::fastcoin::bitcoin_evidence_result::immature
			? stored
			: std::nullopt;
		}();
		bool const proof_already_valid = canonical_evidence.has_value ();
		// A valid proof may be reannounced to associate a newly watched account, but do not
		// relay an already known account/proof pair again on every peer update.
		if (accepted || (proof_already_valid && (!association_already_present || route_peer)))
		{
			{
				auto transaction = ctx.ledger.store.tx_begin_read ();
				if (ctx.ledger.store.account.get (transaction, account))
					return accepted || proof_already_valid;
			}
			auto const verified_body = with_account (account, encode_evidence_body (canonical_evidence.value_or (*evidence)));
			if (route_peer)
			{
				bool forward{};
				{
					std::lock_guard guard{ gossip_mutex };
					auto const route = discovery_routes.find ({ account, block_hash });
					if (route != discovery_routes.end () && route->second.expires > std::chrono::steady_clock::now ()
					&& route->second.peers.contains (source->to_string ()) && route->second.upstream == upstream)
						forward = route->second.proofs_forwarded.size () < max_discovery_proofs_per_route
						&& route->second.proofs_forwarded.insert ({ txid, evidence->inclusion_block_hash }).second;
				}
				if (forward && upstream)
					send_gossip_record (bitcoin_account_evidence, genesis, txid, block_hash, verified_body, {}, upstream);
			}
			else if (accepted || !association_already_present)
				send_gossip_record (bitcoin_account_evidence, genesis, txid, block_hash, verified_body, source);
		}
		return accepted;
	}
	if (kind == bitcoin_gossip_candidate)
	{
		nano::bitcoin::hash_bytes parsed_txid{};
		std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
		if (!nano::fastcoin::parse_bitcoin_transaction (body, parsed_txid, outputs) || parsed_txid != txid)
			return false;
		auto const eligible_accounts = nano::fastcoin::claimable_output_totals (outputs);
		if (eligible_accounts.empty ())
			return false;
		bool inserted{};
		{
			auto transaction = ctx.ledger.store.tx_begin_write ();
			std::vector<nano::account> relevant_accounts;
			for (auto const & account_total : eligible_accounts)
			{
				auto const & account = account_total.first;
				if (!ctx.ledger.store.account.get (transaction, account))
					continue;
				relevant_accounts.push_back (account);
			}
			if (!relevant_accounts.empty () && ctx.ledger.store.fastcoin_bitcoin_peer_replay.try_record (transaction, genesis, txid, nano::seconds_since_epoch (), nano::store::ledger::fastcoin_bitcoin_peer_replay_view::default_suppression_seconds, 10'000, 1))
			{
				for (auto const & account : relevant_accounts)
				{
					auto const existing = ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid);
					if (existing && existing->raw_transaction == body)
						continue;
					nano::store::ledger::fastcoin_bitcoin_candidate candidate;
					candidate.bitcoin_genesis = genesis;
					candidate.account = account;
					candidate.txid = txid;
					candidate.raw_transaction = body;
					candidate.peer_received = true;
					ctx.ledger.store.fastcoin_bitcoin_candidate.put (transaction, candidate, 1'000);
					bitcoin_inventory_snapshot_dirty.store (true);
					if (ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid))
						inserted = true;
				}
			}
		}
		if (inserted)
			send_gossip_record (bitcoin_gossip_candidate, genesis, txid, {}, body, source);
		return inserted;
	}
	if (kind == bitcoin_gossip_spend_alert)
	{
		if (block_hash != nano::bitcoin::hash_bytes{})
			return false;
		nano::bitcoin::hash_bytes parsed_txid{};
		std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
		std::vector<nano::fastcoin::bitcoin_transaction_input> inputs;
		if (!nano::fastcoin::parse_bitcoin_transaction (body, parsed_txid, outputs, &inputs) || parsed_txid != txid)
			return false;
		std::vector<nano::fastcoin::bitcoin_op0_spend_match> matches;
		{
			auto transaction = ctx.ledger.store.tx_begin_read ();
			matches = nano::fastcoin::detect_op0_witness_preimages (ctx.ledger.store, transaction, genesis, inputs);
		}
		if (matches.empty ())
			return false;
		auto transaction = ctx.ledger.store.tx_begin_write ();
		if (!ctx.ledger.store.fastcoin_bitcoin_peer_replay.try_record (transaction, genesis, txid,
			nano::seconds_since_epoch (), nano::store::ledger::fastcoin_bitcoin_peer_replay_view::default_suppression_seconds, 10'000, 2))
			return false;
		nano::link spender_link{};
		std::reverse_copy (txid.begin (), txid.end (), spender_link.bytes.begin ());
		for (auto const & match : matches)
		{
			nano::link previous_link{};
			std::reverse_copy (match.previous_txid.begin (), match.previous_txid.end (), previous_link.bytes.begin ());
			ctx.logger.warn (nano::log::type::node, "Potential Fastcoin OP_0 spend: Bitcoin transaction {} reveals a P2WSH script preimage for account {} outpoint {}:{}; script execution and chain inclusion are not checked",
			spender_link.to_string (), match.account.to_account (), previous_link.to_string (), match.previous_output_index);
		}
		send_gossip_record (bitcoin_gossip_spend_alert, genesis, txid, {}, body, source);
		return true;
	}
	if (kind != bitcoin_gossip_proof)
		return false;
	auto evidence = decode_peer_evidence (body);
	if (!evidence || evidence->bitcoin_genesis != genesis || evidence->txid != txid || evidence->inclusion_block_hash != block_hash)
		return false;
	nano::bitcoin::hash_bytes parsed_txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	if (!nano::fastcoin::parse_bitcoin_transaction (evidence->raw_transaction, parsed_txid, outputs) || parsed_txid != txid)
		return false;
	auto const eligible_accounts = nano::fastcoin::claimable_output_totals (outputs);
	{
		auto transaction = ctx.ledger.store.tx_begin_read ();
		bool locally_relevant{};
		for (auto const & account_total : eligible_accounts)
		{
			auto const & account = account_total.first;
			auto const candidate = ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid);
			if (ctx.ledger.store.account.get (transaction, account) || (candidate && !candidate->account_announcement.empty ()))
			{
				locally_relevant = true;
				break;
			}
		}
		if (!locally_relevant)
			return false;
	}
	// The proof also carries the raw candidate; retain it only for locally signed accounts.
	process_gossip_complete (bitcoin_gossip_candidate, genesis, txid, {}, evidence->raw_transaction, source);
	auto transaction = ctx.ledger.store.tx_begin_write ();
	auto const validation = nano::fastcoin::validate_bitcoin_evidence (ctx.ledger.store, transaction, genesis, *evidence, ctx.bitcoin_required_confirmations);
	if (validation == nano::fastcoin::bitcoin_evidence_result::invalid)
		return false;
	if (validation == nano::fastcoin::bitcoin_evidence_result::missing_header || validation == nano::fastcoin::bitcoin_evidence_result::inactive_chain)
	{
		auto const existing = ctx.ledger.store.fastcoin_pending_bitcoin_evidence.get_for_inclusion (transaction, genesis, txid, evidence->inclusion_block_hash);
		if (existing && *existing == *evidence)
			return false;
		evidence->received_at = existing ? existing->received_at : nano::seconds_since_epoch ();
		ctx.ledger.store.fastcoin_pending_bitcoin_evidence.put_if_capacity (transaction, *evidence, max_pending_peer_evidence);
		bitcoin_inventory_snapshot_dirty.store (true);
		if (validation == nano::fastcoin::bitcoin_evidence_result::missing_header)
			bitcoin_header_sync_requested.store (true);
		bitcoin_evidence_promotion_requested.store (true);
		ctx.condition.notify_all ();
		return false;
	}
	auto const existing = ctx.ledger.store.fastcoin_bitcoin_evidence.get_for_inclusion (transaction, genesis, txid, evidence->inclusion_block_hash);
	if (existing && *existing == *evidence)
		return false;
	evidence->received_at = 0;
	ctx.ledger.store.fastcoin_bitcoin_evidence.put (transaction, *evidence);
	bitcoin_inventory_snapshot_dirty.store (true);
	ctx.ledger.store.fastcoin_pending_bitcoin_evidence.del_inclusion (transaction, genesis, txid, evidence->inclusion_block_hash);
	transaction.commit ();
	nano::block_hash link{};
	std::reverse_copy (txid.begin (), txid.end (), link.bytes.begin ());
	ctx.unchecked.trigger (link);
	ctx.node.retry_deferred_bitcoin_claims ();
	auto body_relay = encode_evidence_body (*evidence);
	send_gossip_record (bitcoin_gossip_proof, genesis, txid, evidence->inclusion_block_hash, body_relay, source);
	return true;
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
		if (ctx.fastcoin_bitcoin_headers_enabled)
		{
			bitcoin_header_sync_thread = std::thread ([this] () {
				nano::thread_role::set (nano::thread_role::name::bootstrap_topo_fetch);
				run_bitcoin_header_sync ();
			});
		}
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
	bitcoin_inventory_snapshot_dirty.store (true);
}

void topo_strategy::maintenance (nano::unique_lock<nano::mutex> & lock)
{
	debug_assert (lock.owns_lock ());
	debug_assert (!ctx.mutex.try_lock ());

	gaps.evict (); // Drop stale gaps so a permanently-missing dependency can't wedge the spearhead
	scan.reconcile_heads (); // Grow the repair head count as the spearhead pushes the frontier higher
	schedule_bitcoin_unclaimable_cleanup ();
	if (peer_candidate_expiry_interval.elapse (5min) && ctx.ledger.store.get_mode () == nano::store::open_mode::read_write)
	{
		auto transaction = ctx.ledger.store.tx_begin_write ();
		auto const now = nano::seconds_since_epoch ();
		for (auto const & candidate : ctx.ledger.store.fastcoin_bitcoin_candidate.all (transaction))
		{
			if (!candidate.peer_received || now <= candidate.first_seen || now - candidate.first_seen < peer_candidate_lease_seconds)
				continue;
			bool active_evidence{};
			for (auto const & evidence : ctx.ledger.store.fastcoin_bitcoin_evidence.get_all (transaction, candidate.bitcoin_genesis, candidate.txid))
			{
				auto const result = nano::fastcoin::validate_bitcoin_evidence (ctx.ledger.store, transaction, candidate.bitcoin_genesis, evidence, ctx.bitcoin_required_confirmations);
				if (result == nano::fastcoin::bitcoin_evidence_result::valid || result == nano::fastcoin::bitcoin_evidence_result::immature)
				{
					active_evidence = true;
					break;
				}
			}
			if (!active_evidence)
				ctx.ledger.store.fastcoin_bitcoin_candidate.del (transaction, candidate.bitcoin_genesis, candidate.account, candidate.txid);
		}
	}
	// Periodically warn while discovery is stalled because the peer pool can't supply a scan's redundancy floor
	if (scan.starved () && starvation_warning_interval.elapse (5min))
	{
		ctx.logger.warn (nano::log::type::bootstrap, "Topology bootstrap: not enough topo-capable peers to reach the scan redundancy floor; discovery is stalled");
	}
	lock.unlock ();
	sync_bitcoin_account_inventories ();
	lock.lock ();
}

void topo_strategy::schedule_bitcoin_unclaimable_cleanup ()
{
	if (ctx.ledger.store.get_mode () != nano::store::open_mode::read_write || bitcoin_unclaimable_cleanup_started.exchange (true))
		return;
	try
	{
		ctx.node.workers.post ([this] {
			try
			{
				cleanup_unclaimable_bitcoin_data ();
				ctx.stats.inc (nano::stat::type::bootstrap, nano::stat::detail::cleanup);
			}
			catch (std::exception const & error)
			{
				bitcoin_unclaimable_cleanup_started.store (false);
				ctx.logger.warn (nano::log::type::bootstrap, "Could not clean unclaimable Bitcoin records: {}", error.what ());
			}
			catch (...)
			{
				bitcoin_unclaimable_cleanup_started.store (false);
				ctx.logger.warn (nano::log::type::bootstrap, "Could not clean unclaimable Bitcoin records");
			}
		});
	}
	catch (std::exception const & error)
	{
		bitcoin_unclaimable_cleanup_started.store (false);
		ctx.logger.warn (nano::log::type::bootstrap, "Could not schedule Bitcoin record cleanup: {}", error.what ());
	}
}

void topo_strategy::cleanup_unclaimable_bitcoin_data ()
{
	if (nano::fastcoin::purge_unclaimable_bitcoin_records (ctx.ledger.store))
		bitcoin_inventory_snapshot_dirty.store (true);
}

void topo_strategy::sync_bitcoin_account_inventories ()
{
	std::lock_guard sync_guard{ bitcoin_inventory_sync_mutex };
	if (!ctx.fastcoin_bitcoin_account_inventory_enabled)
	{
		bitcoin_inventory_advertised.clear ();
		return;
	}
	auto channels = ctx.network.list (0, [] (auto const & channel) { return channel->get_flags ().test (nano::node_capabilities::bitcoin_account_inventory); });
	if (channels.empty ())
	{
		bitcoin_inventory_advertised.clear ();
		return;
	}
	auto const now = std::chrono::steady_clock::now ();
	bool const refresh_snapshot = bitcoin_inventory_snapshot_dirty.exchange (false) || bitcoin_inventory_snapshot.empty () || now - bitcoin_inventory_refresh >= 60s;
	if (refresh_snapshot)
	{
		bitcoin_inventory_advertised.clear ();
		bitcoin_inventory_refresh = now;
		auto transaction = ctx.ledger.store.tx_begin_read ();
		std::map<nano::account, bitcoin_inventory_snapshot_entry> snapshot;
		std::set<nano::account> inventory_accounts;
		std::map<nano::bitcoin::hash_bytes, std::map<nano::account, uint64_t>> candidate_claimable_totals;
		for (auto const & candidate : ctx.ledger.store.fastcoin_bitcoin_candidate.all_ids (transaction))
		{
			if (candidate.bitcoin_genesis != ctx.bitcoin_genesis
			|| (!ctx.ledger.store.account.get (transaction, candidate.account).has_value () && !candidate.has_account_announcement))
				continue;
			auto const stored_candidate = ctx.ledger.store.fastcoin_bitcoin_candidate.get (transaction, candidate.bitcoin_genesis, candidate.account, candidate.txid);
			if (!stored_candidate)
				continue;
			auto totals = candidate_claimable_totals.find (candidate.txid);
			if (totals == candidate_claimable_totals.end ())
			{
				nano::bitcoin::hash_bytes parsed_txid{};
				std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
				std::map<nano::account, uint64_t> parsed_totals;
				if (nano::fastcoin::parse_bitcoin_transaction (stored_candidate->raw_transaction, parsed_txid, outputs)
				&& parsed_txid == candidate.txid)
					parsed_totals = nano::fastcoin::claimable_output_totals (outputs);
				totals = candidate_claimable_totals.emplace (candidate.txid, std::move (parsed_totals)).first;
			}
			if (!totals->second.contains (candidate.account))
				continue;
			auto & entry = snapshot[candidate.account];
			entry.txids.push_back (candidate.txid);
			inventory_accounts.insert (candidate.account);
		}
		ctx.ledger.store.fastcoin_bitcoin_evidence.for_each (transaction, [&] (nano::store::ledger::fastcoin_bitcoin_evidence const & evidence) {
			if (evidence.bitcoin_genesis != ctx.bitcoin_genesis)
				return;
			nano::bitcoin::hash_bytes parsed_txid{};
			std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
			if (!nano::fastcoin::parse_bitcoin_transaction (evidence.raw_transaction, parsed_txid, outputs) || parsed_txid != evidence.txid)
				return;
			auto const eligible_accounts = nano::fastcoin::claimable_output_totals (outputs);
			for (auto const & account_total : eligible_accounts)
			{
				auto const & account = account_total.first;
				if (!inventory_accounts.contains (account) && !ctx.ledger.store.account.get (transaction, account).has_value ())
					continue;
				auto & entry = snapshot[account];
				entry.proof_ids.emplace_back (evidence.txid, evidence.inclusion_block_hash);
			}
		});
		for (auto & [account, entry] : snapshot)
		{
			std::sort (entry.txids.begin (), entry.txids.end ());
			entry.txids.erase (std::unique (entry.txids.begin (), entry.txids.end ()), entry.txids.end ());
			std::sort (entry.proof_ids.begin (), entry.proof_ids.end ());
			entry.proof_ids.erase (std::unique (entry.proof_ids.begin (), entry.proof_ids.end ()), entry.proof_ids.end ());
			nano::bitcoin::hash_bytes digest{};
			for (auto const & txid : entry.txids)
				for (std::size_t i = 0; i < digest.size (); ++i)
					digest[i] ^= txid[i];
			nano::bitcoin::hash_bytes proof_digest{};
			for (auto const & [txid, inclusion_hash] : entry.proof_ids)
			{
				auto const identity = inventory_proof_identity (txid, inclusion_hash);
				for (std::size_t i = 0; i < proof_digest.size (); ++i)
					proof_digest[i] ^= identity[i];
			}
			uint64_t height{};
			if (auto const info = ctx.ledger.store.account.get (transaction, account))
				height = info->block_count;
			nano::vectorstream stream{ entry.summary };
			nano::write (stream, account);
			nano::write_big_endian (stream, height);
			nano::write_big_endian (stream, static_cast<uint32_t> (entry.txids.size ()));
			nano::write (stream, digest);
			nano::write_big_endian (stream, static_cast<uint32_t> (entry.proof_ids.size ()));
			nano::write (stream, proof_digest);
			release_assert (stream.pubsync () == 0);
		}
		std::set<nano::account> current_accounts;
		for (auto const & [account, _] : snapshot)
			current_accounts.insert (account);
		{
			std::lock_guard guard{ gossip_mutex };
			for (auto it = bitcoin_inventory_response_cursors.begin (); it != bitcoin_inventory_response_cursors.end ();)
			{
				auto const account = it->first.second;
				auto const previous = bitcoin_inventory_snapshot.find (account);
				auto const current = snapshot.find (account);
				if (current == snapshot.end () || previous == bitcoin_inventory_snapshot.end () || previous->second.summary != current->second.summary)
					it = bitcoin_inventory_response_cursors.erase (it);
				else
					++it;
			}
			bitcoin_inventory_snapshot = std::move (snapshot);
		}
		for (auto it = bitcoin_inventory_retry.begin (); it != bitcoin_inventory_retry.end ();)
			if (!current_accounts.contains (it->first.second))
				it = bitcoin_inventory_retry.erase (it);
			else
				++it;
	}
	std::set<std::string> connected;
	for (auto const & channel : channels)
		connected.insert (channel->to_string ());
	{
		std::lock_guard guard{ gossip_mutex };
		for (auto it = bitcoin_inventory_peer_requests.begin (); it != bitcoin_inventory_peer_requests.end ();)
			if (!connected.contains (it->first))
				it = bitcoin_inventory_peer_requests.erase (it);
			else
				++it;
		for (auto it = bitcoin_inventory_requests.begin (); it != bitcoin_inventory_requests.end ();)
			if (!connected.contains (it->first.first))
				it = bitcoin_inventory_requests.erase (it);
			else
				++it;
		for (auto it = bitcoin_inventory_summaries.begin (); it != bitcoin_inventory_summaries.end ();)
			if (!connected.contains (std::get<0> (it->first)))
				it = bitcoin_inventory_summaries.erase (it);
			else
				++it;
		for (auto it = bitcoin_inventory_pending.begin (); it != bitcoin_inventory_pending.end ();)
			if (!connected.contains (std::get<0> (it->first)))
				it = bitcoin_inventory_pending.erase (it);
			else
				++it;
		for (auto it = bitcoin_inventory_response_cursors.begin (); it != bitcoin_inventory_response_cursors.end ();)
			if (!connected.contains (it->first.first))
				it = bitcoin_inventory_response_cursors.erase (it);
			else
				++it;
	}
	for (auto it = bitcoin_inventory_advertised.begin (); it != bitcoin_inventory_advertised.end ();)
		if (!connected.contains (it->first))
			it = bitcoin_inventory_advertised.erase (it);
		else
			++it;
	for (auto it = bitcoin_inventory_retry.begin (); it != bitcoin_inventory_retry.end ();)
		if (!connected.contains (it->first.first))
			it = bitcoin_inventory_retry.erase (it);
		else
			++it;
	std::map<nano::account, bitcoin_inventory_snapshot_entry> snapshot;
	{
		std::lock_guard guard{ gossip_mutex };
		snapshot = bitcoin_inventory_snapshot;
	}
	for (auto const & channel : channels)
	{
		auto & advertised = bitcoin_inventory_advertised[channel->to_string ()];
		for (auto const & [account, entry] : snapshot)
		{
			auto const previous = advertised.find (account);
			auto const retry = bitcoin_inventory_retry.find ({ channel->to_string (), account });
			bool const retry_due = retry != bitcoin_inventory_retry.end () && retry->second <= now;
			if (previous != advertised.end () && previous->second == entry.summary && !retry_due)
				continue;
			if (send_gossip_record (bitcoin_account_inventory, ctx.bitcoin_genesis, {}, {}, entry.summary, {}, channel))
			{
				advertised[account] = entry.summary;
				auto const retry = bitcoin_inventory_retry.find ({ channel->to_string (), account });
				if (retry != bitcoin_inventory_retry.end ())
					bitcoin_inventory_retry.erase (retry);
			}
		}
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
			if (header_ranges)
				return header_ranges->in_flight < bitcoin_header_range_window
				&& (!header_ranges->retry.empty () || header_ranges->in_flight + header_ranges->completed.size () < bitcoin_header_reorder_window)
				&& (!header_ranges->retry.empty () || header_ranges->next_fetch <= header_ranges->anchor_height);
			return bitcoin_header_sync_requested.exchange (false) || std::chrono::steady_clock::now () >= next_sync;
		});
		{
			nano::lock_guard<nano::mutex> lock{ ctx.mutex };
			if (ctx.stopped)
				return;
		}

		// Each range owns a peer-pool reservation. The anchor retains its locator
		// reservation until the session ends.
		using request = std::pair<std::shared_ptr<nano::transport::channel>, bitcoin_headers_query>;
		std::vector<request> ranges;
		bool range_session = false;
		{
			nano::lock_guard<nano::mutex> lock{ ctx.mutex };
			if (header_ranges)
			{
				range_session = true;
				auto & session = *header_ranges;
				while (session.in_flight < bitcoin_header_range_window
				&& (!session.retry.empty () || session.in_flight + session.completed.size () < bitcoin_header_reorder_window)
				&& (!session.retry.empty () || session.next_fetch <= session.anchor_height))
				{
					std::vector<nano::account> excluded;
					for (auto const & [peer, count] : session.peer_load)
						if (count >= bitcoin_header_range_per_peer)
							excluded.push_back (peer);
					auto acquired = ctx.peers.acquire ({ nano::node_capabilities::bitcoin_headers }, excluded);
					if (!acquired.channel)
						break;
					auto const start = session.retry.empty () ? session.next_fetch : *session.retry.begin ();
					auto const count = static_cast<uint16_t> (std::min<uint64_t> (700, uint64_t{ session.anchor_height } + 1 - start));
					bitcoin_headers_query range;
					range.bitcoin_genesis = ctx.bitcoin_genesis;
					range.range_start = start;
					range.anchor_height = session.anchor_height;
					range.anchor_hash = session.anchor_hash;
					range.range_session = session.id;
					range.count = count;
					ranges.emplace_back (acquired.channel, range);
					++session.peer_load[acquired.node_id];
					if (session.retry.empty ())
						session.next_fetch += count;
					else
						session.retry.erase (session.retry.begin ());
					++session.in_flight;
				}
			}
		}
		if (range_session)
		{
			for (auto const & [channel, range] : ranges)
			{
				// A failed send is concluded by the bootstrap timeout/failure path.
				ctx.send (channel, range, strategy::topology);
			}
			// Avoid spinning when all peers are busy.
			if (ranges.empty ())
				std::this_thread::sleep_for (50ms);
			continue;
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
	std::shared_ptr<nano::transport::channel> evidence_channel;
	std::optional<bitcoin_evidence_query> continuation;
	ctx.wait ([this, &req, &evidence_txid, &evidence_channel, &continuation] () {
		for (auto it = evidence_continuations.begin (); it != evidence_continuations.end ();)
		{
			auto const & [query, channel] = *it;
			auto transfer = evidence_pages.find (query.txid);
			if (transfer == evidence_pages.end () || transfer->second.deadline <= std::chrono::steady_clock::now () || !channel->alive ())
			{
				ctx.peers.release (channel);
				evidence_pages.erase (query.txid);
				evidence_retry_exclude.erase (query.txid);
				peer_evidence_requested.erase (query.txid);
				it = evidence_continuations.erase (it);
				continue;
			}
			if (!channel->max (nano::transport::traffic_type::bootstrap)
			&& ctx.tags.size () < ctx.config.max_requests && ctx.topo_limiter.try_consume (1))
			{
				continuation = query;
				evidence_channel = channel;
				evidence_continuations.erase (it);
				return true;
			}
			++it;
		}
		req = blocks.next (ctx.config.topo_scan.fetch_batch);
		if (req)
			return true;
		if (peer_evidence_requests.empty ())
			return false;
		if (ctx.peers.probe ({ nano::node_capabilities::bitcoin_evidence_pages }) == peer_probe_status::none)
		{
			evidence_retry_exclude.erase (peer_evidence_requests.front ());
			peer_evidence_requested.erase (peer_evidence_requests.front ());
			peer_evidence_requests.pop_front ();
			return false;
		}
		// Reserve assembly capacity before asking for the first page.
		if (evidence_pages.size () >= 8 || ctx.tags.size () >= ctx.config.max_requests)
			return false;
		auto const txid = peer_evidence_requests.front ();
		auto retry = evidence_retry_exclude.find (txid);
		std::span<nano::account const> exclude;
		if (retry != evidence_retry_exclude.end ())
			exclude = { &retry->second, 1 };
		auto acquired = ctx.peers.acquire ({ nano::node_capabilities::bitcoin_evidence_pages }, exclude);
		if (acquired.status == peer_acquire_status::exhausted || (retry != evidence_retry_exclude.end () && acquired.status == peer_acquire_status::no_peers))
		{
			evidence_retry_exclude.erase (txid);
			peer_evidence_requested.erase (txid);
			peer_evidence_requests.pop_front ();
			return false;
		}
		if (!acquired.channel)
			return false;
		if (!ctx.topo_limiter.try_consume (1))
		{
			ctx.peers.release (acquired.channel);
			return false;
		}
		evidence_channel = acquired.channel;
		evidence_txid = peer_evidence_requests.front ();
		evidence_pages.emplace (*evidence_txid, evidence_page_transfer{ {}, {}, 0, std::chrono::steady_clock::now () + std::chrono::seconds (60) });
		peer_evidence_requests.pop_front ();
		return true;
	});
	if (continuation && evidence_channel)
	{
		ctx.send (evidence_channel, *continuation, strategy::topology);
		return;
	}
	if (evidence_txid && evidence_channel)
	{
		bitcoin_evidence_query query{ *evidence_txid };
		query.genesis = ctx.bitcoin_genesis;
		ctx.send (evidence_channel, query, strategy::topology);
		return;
	}

	if (!req)
	{
		return;
	}

	// Never wait here while holding work selected by the sole fetch worker.
	// A continuation may need that same peer slot to make progress.
	std::vector<std::pair<std::shared_ptr<nano::transport::channel>, id_t>> sends;
	{
		nano::lock_guard<nano::mutex> lock{ ctx.mutex };
		auto acquired = ctx.peers.acquire ({ .minimum_protocol_version = ctx.network_constants.topo_bootstrap_protocol_version_min }, req->exclude);
		if (acquired.status == peer_acquire_status::exhausted)
		{
			blocks.exhausted (*req);
			ctx.stats.inc (nano::stat::type::bootstrap_topo, nano::stat::detail::exhausted);
		}
		else if (acquired.channel)
		{
			if (ctx.tags.size () < ctx.config.max_requests && ctx.topo_limiter.try_consume (1))
			{
				auto const id = nano::bootstrap::generate_id ();
				if (blocks.dispatch (*req, id, acquired.node_id))
					sends.emplace_back (acquired.channel, id);
				else
					ctx.peers.release (acquired.channel);
			}
			else
				ctx.peers.release (acquired.channel);
		}
	}

	if (sends.empty ())
	{
		// Back off when peers or rate capacity are unavailable.
		nano::unique_lock<nano::mutex> lock{ ctx.mutex };
		ctx.condition.wait_for (lock, std::chrono::milliseconds{ 25 });
		return;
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

bool topo_strategy::has_evidence_continuation (async_tag const & tag) const
{
	auto const & query = std::get<bitcoin_evidence_query> (tag.query);
	return std::any_of (evidence_continuations.begin (), evidence_continuations.end (), [&] (auto const & item) { return item.first.txid == query.txid; });
}

bool topo_strategy::process_evidence_page (nano::messages::asc_pull_ack::blocks_random_evidence_payload const & payload, async_tag const & tag)
{
	debug_assert (!ctx.mutex.try_lock ());
	auto const & query = std::get<bitcoin_evidence_query> (tag.query);
	if (payload.blocks.empty () && payload.evidence_records.empty () && query.offset == 0)
	{
		evidence_pages.erase (query.txid);
		if (!evidence_retry_exclude.contains (query.txid) && !tag.node_id.is_zero ())
		{
			std::array<nano::account, 1> excluded{ tag.node_id };
			if (ctx.peers.probe ({ nano::node_capabilities::bitcoin_evidence_pages }, excluded) != peer_probe_status::none)
			{
				evidence_retry_exclude[query.txid] = tag.node_id;
				peer_evidence_requests.push_back (query.txid);
				ctx.condition.notify_all ();
				return true;
			}
		}
		evidence_retry_exclude.erase (query.txid);
		peer_evidence_requested.erase (query.txid);
		return true;
	}
	if (!payload.blocks.empty () || payload.evidence_records.size () != 1)
		return false;
	auto chunk = decode_gossip_chunk (payload.evidence_records.front ());
	nano::bitcoin::hash_bytes txid{};
	std::reverse_copy (query.txid.bytes.begin (), query.txid.bytes.end (), txid.begin ());
	if (!chunk || chunk->version != bitcoin_gossip_legacy_version || chunk->kind != bitcoin_gossip_proof
	|| chunk->genesis != ctx.bitcoin_genesis || chunk->txid != txid || chunk->offset != query.offset
	|| chunk->offset % nano::messages::asc_pull_ack::blocks_random_evidence_payload::evidence_page_size != 0
	|| chunk->block_hash == nano::bitcoin::hash_bytes{}
	|| (query.inclusion != nano::bitcoin::hash_bytes{} && chunk->block_hash != query.inclusion)
	|| chunk->total_size > nano::store::ledger::fastcoin_bitcoin_evidence_view::max_raw_transaction_size + 2048
	|| chunk->data.size () != std::min<std::size_t> (nano::messages::asc_pull_ack::blocks_random_evidence_payload::max_evidence_record_size - bitcoin_gossip_legacy_header_size, chunk->total_size - chunk->offset)
	|| !peer_evidence_requested.contains (query.txid))
		return false;
	auto const now = std::chrono::steady_clock::now ();

	auto it = evidence_pages.find (query.txid);
	if (it == evidence_pages.end ())
		return false;
	auto & transfer = it->second;
	if (query.offset == 0 && transfer.total == 0)
	{
		transfer.inclusion = chunk->block_hash;
		transfer.total = chunk->total_size;
	}
	if (transfer.deadline <= now || transfer.inclusion != chunk->block_hash || transfer.total != chunk->total_size || transfer.bytes.size () != query.offset)
	{
		evidence_pages.erase (it);
		return false;
	}
	transfer.bytes.insert (transfer.bytes.end (), chunk->data.begin (), chunk->data.end ());
	if (transfer.bytes.size () < transfer.total)
	{
		auto next = query;
		next.inclusion = transfer.inclusion;
		next.offset = static_cast<uint32_t> (transfer.bytes.size ());
		evidence_continuations.emplace_back (next, tag.channel);
		ctx.condition.notify_all ();
		return true;
	}
	auto bytes = std::move (transfer.bytes);
	evidence_pages.erase (it);
	evidence_retry_exclude.erase (query.txid);
	auto evidence = decode_peer_evidence (bytes);
	if (!evidence || evidence->txid != txid || evidence->bitcoin_genesis != ctx.bitcoin_genesis || evidence->inclusion_block_hash != chunk->block_hash)
		return false;
	// Reuse the existing claim association and pending-proof validation path.
	nano::messages::asc_pull_ack::blocks_random_evidence_payload complete;
	complete.evidence_records.push_back (std::move (bytes));
	return process (complete, tag);
}

bool topo_strategy::process (nano::messages::asc_pull_ack::blocks_random_evidence_payload const & response, async_tag const & tag)
{
	debug_assert (!ctx.mutex.try_lock ());
	bool const is_claim_evidence_request = tag.type () == query_type::bitcoin_evidence;
	debug_assert (tag.type () == query_type::blocks_random || is_claim_evidence_request);
	if (is_claim_evidence_request && !ctx.fastcoin_bitcoin_evidence_enabled)
	{
		if (auto const * query = std::get_if<bitcoin_evidence_query> (&tag.query))
			peer_evidence_requested.erase (query->txid);
		return true;
	}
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
				auto const account = info.block && info.block->type () == nano::block_type::state ? info.block->account_field () : std::nullopt;
				return account && info.block->link_field ().value_or (0).as_block_hash () == requested_hash;
			});
			if (!has_matching_claim)
				continue; // The claim was rolled back or otherwise left the unchecked dependency queue.
			pending.push_back (std::move (*evidence));
		}
	}

	bool pending_persisted{};
	if (!pending.empty () && ctx.ledger.store.get_mode () == nano::store::open_mode::read_write)
	{
		auto transaction = ctx.ledger.store.tx_begin_write ();
		auto & pending_store = ctx.ledger.store.fastcoin_pending_bitcoin_evidence;
		// Keep the reply path bounded: association and full tx parsing belong to
		// promotion. If the bounded table fills, put_if_capacity evicts FIFO.
		for (auto const & evidence : pending)
		{
			std::optional<nano::store::ledger::fastcoin_bitcoin_evidence> evicted;
			if (pending_store.put_if_capacity (transaction, evidence, max_pending_peer_evidence, &evicted)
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
		pending_persisted = true;
	}
	if (pending_persisted)
	{
		ctx.stats.add (nano::stat::type::bootstrap, nano::stat::detail::blocks, nano::stat::dir::in, pending.size ());
		ctx.stats.add (nano::stat::type::bootstrap, nano::stat::detail::bitcoin_evidence, nano::stat::dir::in, pending.size ());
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

bool topo_strategy::holds_header_range_channel (id_t id) const
{
	return header_ranges && header_ranges->locator_id == id;
}

bool topo_strategy::process (nano::messages::asc_pull_ack::bitcoin_headers_payload const & response, async_tag const & tag, nano::unique_lock<nano::mutex> * lock)
{
	debug_assert (!ctx.mutex.try_lock ());
	if (!ctx.fastcoin_bitcoin_headers_enabled)
		return true;
	if (tag.type () != query_type::bitcoin_headers || !std::holds_alternative<bitcoin_headers_query> (tag.query))
		return false;
	auto const & query = std::get<bitcoin_headers_query> (tag.query);
	if (query.range_start != 0)
	{
		if (!header_ranges || header_ranges->anchor_height != query.anchor_height
		|| header_ranges->anchor_hash != query.anchor_hash || header_ranges->id != query.range_session)
			return false;
		auto & session = *header_ranges;
		auto fail = [this] () {
			ctx.peers.release (header_ranges->channel);
			header_ranges.reset ();
			header_range_retry = std::chrono::steady_clock::now () + 5min;
			bitcoin_header_sync_requested.store (true);
			ctx.condition.notify_all ();
			return false;
		};
		if (response.bitcoin_genesis != query.bitcoin_genesis || response.start_height != query.range_start
		|| response.tip_height != query.anchor_height || response.tip_hash != query.anchor_hash
		|| response.headers.size () != query.count)
		{
			retry_header_range (query, tag.node_id);
			return false;
		}
		if (session.completed.contains (query.range_start))
			return fail ();
		if (session.in_flight == 0)
			return fail ();
		--session.in_flight;
		session.retry_attempts.erase (query.range_start);
		auto load = session.peer_load.find (tag.node_id);
		if (load != session.peer_load.end () && --load->second == 0)
			session.peer_load.erase (load);
		session.completed.emplace (query.range_start, response);
		if (session.applying)
			return true;
		session.applying = true;
		while (true)
		{
			auto it = session.completed.find (session.next_apply);
			if (it == session.completed.end ())
				break;
			bitcoin_headers_query ordered;
			ordered.bitcoin_genesis = query.bitcoin_genesis;
			ordered.locator.push_back ({ it->second.start_height - 1, it->second.base_hash });
			// Follow the validated peer branch even before it has more work
			// than the incumbent best chain.
			{
				auto transaction = ctx.ledger.store.tx_begin_read ();
				auto const parent = ctx.ledger.store.fastcoin_bitcoin_header.get (transaction, ctx.bitcoin_genesis, session.applied_hash);
				if (!parent || !parent->chain_work || parent->height != it->second.start_height - 1 || session.applied_hash != it->second.base_hash)
					return fail ();
			}
			auto batch = std::move (it->second);
			session.completed.erase (it);
			auto const session_id = session.id;
			if (lock)
				lock->unlock ();
			nano::bitcoin::hash_bytes hash{};
			bool applied;
			try
			{
				applied = apply_bitcoin_headers (batch, ordered, &hash);
			}
			catch (...)
			{
				if (lock)
					lock->lock ();
				if (header_ranges && header_ranges->id == session_id)
					return fail ();
				return false;
			}
			if (lock)
				lock->lock ();
			// The session may have been retired while validation ran.
			if (!header_ranges || header_ranges->id != session_id)
				return false;
			if (!applied)
				return fail ();
			session.applied_hash = hash;
			session.next_apply += static_cast<uint32_t> (batch.headers.size ());
		}
		session.applying = false;
		if (session.next_apply > session.anchor_height)
		{
			auto transaction = ctx.ledger.store.tx_begin_read ();
			if (session.applied_hash != session.anchor_hash)
				return fail ();
			ctx.peers.release (session.channel);
			header_ranges.reset ();
		}
		ctx.condition.notify_all ();
		return true;
	}
	// Locator batches can be validated and committed without blocking
	// unrelated bootstrap responses. Session state is accessed after relocking.
	if (lock)
		lock->unlock ();
	nano::bitcoin::hash_bytes last_hash{};
	bool applied;
	try
	{
		applied = apply_bitcoin_headers (response, query, &last_hash);
	}
	catch (...)
	{
		if (lock)
			lock->lock ();
		throw;
	}
	if (lock)
		lock->lock ();
	if (!applied)
		return false;
	if (response.headers.size () == nano::messages::asc_pull_ack::bitcoin_headers_payload::max_headers)
	{
		auto transaction = ctx.ledger.store.tx_begin_read ();
		auto const end_height = uint64_t{ response.start_height } + response.headers.size ();
		if (!header_ranges && end_height <= response.tip_height && tag.channel->get_network_version () >= 0x17
		&& std::chrono::steady_clock::now () >= header_range_retry)
		{
			header_ranges = header_range_session{ tag.channel, response.tip_height, response.tip_hash,
				++next_header_range_session, tag.id, static_cast<uint32_t> (end_height), static_cast<uint32_t> (end_height), last_hash, false, {}, {}, {}, 0, {} };
			// Transfer this request's peer reservation to the range session.
			ctx.condition.notify_all ();
			return true;
		}
		bitcoin_header_sync_requested.store (true);
	}
	ctx.condition.notify_all ();
	return true;
}

bool topo_strategy::apply_bitcoin_headers (nano::messages::asc_pull_ack::bitcoin_headers_payload const & response, bitcoin_headers_query const & query, nano::bitcoin::hash_bytes * last_hash)
{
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
		candidates.push_back ({ ctx.bitcoin_genesis, {}, height, raw });
		++height;
	}
	if (ctx.ledger.store.get_mode () == nano::store::open_mode::read_write)
	{
		auto transaction = ctx.ledger.store.tx_begin_write ();
		auto const source_tip = ctx.ledger.store.fastcoin_bitcoin_header.source_tip (transaction, ctx.bitcoin_genesis);
		nano::fastcoin::bitcoin_header_validation_cache validation_cache;
		auto expected_parent = response.base_hash;
		for (auto & candidate : candidates)
		{
			if (candidate.height > 0 && !std::equal (expected_parent.begin (), expected_parent.end (), candidate.raw.begin () + 4))
				return false;
			// The raw validator derives the hash before checking proof of work.
			if (nano::fastcoin::validate_raw_bitcoin_header (ctx.ledger.store, transaction, ctx.bitcoin_network, ctx.bitcoin_genesis, candidate, &validation_cache) != nano::fastcoin::bitcoin_header_result::valid)
				return false;
			expected_parent = candidate.hash;
			// Preserve the direct source's active chain while it exists. Peer branches
			// are retained as candidates and can be selected after independent validation.
			if (!source_tip || candidate.height > source_tip->height)
				ctx.ledger.store.fastcoin_bitcoin_header.set_active (transaction, ctx.bitcoin_genesis, candidate.height, candidate.hash);
		}
		auto const & last = candidates.back ();
		if (last_hash)
			*last_hash = last.hash;
		if (!source_tip || last.height > source_tip->height)
			ctx.ledger.store.fastcoin_bitcoin_header.set_tip (transaction, ctx.bitcoin_genesis, { last.hash, last.height });
		ctx.stats.add (nano::stat::type::bootstrap, nano::stat::detail::bitcoin_headers, nano::stat::dir::in, candidates.size ());
	}
	ctx.node.retry_deferred_bitcoin_claims ();
	bitcoin_evidence_promotion_requested.store (true);
	ctx.condition.notify_all ();
	return true;
}

void topo_strategy::promote_pending_bitcoin_evidence ()
{
	if (ctx.ledger.store.get_mode () != nano::store::open_mode::read_write)
		return;
	std::vector<nano::block_hash> trigger;
	std::vector<nano::store::ledger::fastcoin_bitcoin_evidence> relay;
	{
		auto transaction = ctx.ledger.store.tx_begin_write ();
		std::map<std::pair<nano::bitcoin::hash_bytes, nano::bitcoin::hash_bytes>, std::set<nano::account>> watched_transactions;
		for (auto const & candidate : ctx.ledger.store.fastcoin_bitcoin_candidate.all (transaction))
			if (!candidate.account_announcement.empty ())
				watched_transactions[{ candidate.bitcoin_genesis, candidate.txid }].insert (candidate.account);
		for (auto evidence : ctx.ledger.store.fastcoin_pending_bitcoin_evidence.all (transaction))
		{
			auto const now = nano::seconds_since_epoch ();
			if (evidence.received_at != 0 && now > evidence.received_at && now - evidence.received_at > 24 * 60 * 60)
			{
				ctx.ledger.store.fastcoin_pending_bitcoin_evidence.del_inclusion (transaction, evidence.bitcoin_genesis, evidence.txid, evidence.inclusion_block_hash);
				continue;
			}
			nano::block_hash link{};
			std::reverse_copy (evidence.txid.begin (), evidence.txid.end (), link.bytes.begin ());
			nano::bitcoin::hash_bytes parsed_txid{};
			std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
			if (!nano::fastcoin::parse_bitcoin_transaction (evidence.raw_transaction, parsed_txid, outputs) || parsed_txid != evidence.txid)
			{
				ctx.ledger.store.fastcoin_pending_bitcoin_evidence.del_inclusion (transaction, evidence.bitcoin_genesis, evidence.txid, evidence.inclusion_block_hash);
				continue;
			}
			auto const eligible_accounts = nano::fastcoin::claimable_output_totals (outputs);
			if (eligible_accounts.empty ())
			{
				ctx.ledger.store.fastcoin_pending_bitcoin_evidence.del_inclusion (transaction, evidence.bitcoin_genesis, evidence.txid, evidence.inclusion_block_hash);
				continue;
			}
			auto const waiting = ctx.unchecked.get (link);
			auto const has_claim = std::any_of (waiting.begin (), waiting.end (), [&] (nano::unchecked_info const & info) {
				auto const account = info.block && info.block->type () == nano::block_type::state ? info.block->account_field () : std::nullopt;
				return account && info.block->link_field ().value_or (0).as_block_hash () == link && eligible_accounts.contains (*account);
			});
			auto const watch = watched_transactions.find ({ evidence.bitcoin_genesis, evidence.txid });
			auto const has_discovery_watch = watch != watched_transactions.end ()
			&& std::any_of (watch->second.begin (), watch->second.end (), [&eligible_accounts] (auto const & account) { return eligible_accounts.contains (account); });
			bool has_signed_account{};
			for (auto const & account_total : eligible_accounts)
				if (ctx.ledger.store.account.get (transaction, account_total.first))
				{
					has_signed_account = true;
					break;
				}
			if (!has_claim && !has_discovery_watch && !has_signed_account)
			{
				ctx.ledger.store.fastcoin_pending_bitcoin_evidence.del (transaction, evidence.bitcoin_genesis, evidence.txid);
				continue;
			}

			switch (nano::fastcoin::validate_bitcoin_evidence (ctx.ledger.store, transaction, ctx.bitcoin_genesis, evidence, ctx.bitcoin_required_confirmations))
			{
				case nano::fastcoin::bitcoin_evidence_result::valid:
				case nano::fastcoin::bitcoin_evidence_result::immature:
				{
					evidence.received_at = 0;
					ctx.ledger.store.fastcoin_bitcoin_evidence.put (transaction, evidence);
					ctx.ledger.store.fastcoin_pending_bitcoin_evidence.del_inclusion (transaction, evidence.bitcoin_genesis, evidence.txid, evidence.inclusion_block_hash);
					if (has_claim)
						trigger.push_back (link);
					relay.push_back (std::move (evidence));
					break;
				}
				case nano::fastcoin::bitcoin_evidence_result::invalid:
					ctx.ledger.store.fastcoin_pending_bitcoin_evidence.del_inclusion (transaction, evidence.bitcoin_genesis, evidence.txid, evidence.inclusion_block_hash);
					break;
				case nano::fastcoin::bitcoin_evidence_result::missing_header:
				case nano::fastcoin::bitcoin_evidence_result::inactive_chain:
					break;
			}
		}
	}
	std::sort (trigger.begin (), trigger.end ());
	trigger.erase (std::unique (trigger.begin (), trigger.end ()), trigger.end ());
	for (auto const & link : trigger)
		ctx.unchecked.trigger (link);
	for (auto const & evidence : relay)
		gossip_evidence (evidence);
	if (!relay.empty ())
		ctx.node.retry_deferred_bitcoin_claims ();
}

void topo_strategy::retry_header_range (bitcoin_headers_query const & query, nano::account const & node_id)
{
	if (!header_ranges || header_ranges->id != query.range_session)
		return;
	auto & session = *header_ranges;
	if (session.in_flight > 0)
		--session.in_flight;
	auto load = session.peer_load.find (node_id);
	if (load != session.peer_load.end () && --load->second == 0)
		session.peer_load.erase (load);
	if (++session.retry_attempts[query.range_start] <= bitcoin_header_range_retries)
		session.retry.insert (query.range_start);
	else
	{
		ctx.peers.release (session.channel);
		header_ranges.reset ();
		header_range_retry = std::chrono::steady_clock::now () + 5min;
		bitcoin_header_sync_requested.store (true);
	}
	ctx.condition.notify_all ();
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
		case query_type::bitcoin_headers:
		{
			auto const * query = std::get_if<bitcoin_headers_query> (&tag.query);
			if (query && query->range_start != 0)
				ctx.peers.release (tag.channel);
			if (query && query->range_start != 0 && header_ranges
			&& header_ranges->id == query->range_session)
			{
				retry_header_range (*query, tag.node_id);
			}
		}
		break;
		case query_type::bitcoin_evidence:
		{
			if (auto const * query = std::get_if<bitcoin_evidence_query> (&tag.query))
			{
				peer_evidence_requested.erase (query->txid);
				evidence_pages.erase (query->txid);
				evidence_retry_exclude.erase (query->txid);
			}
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
	if (result == nano::block_status::progress)
	{
		if (block.previous ().is_zero ())
		{
			if (auto const account = block.account_field ())
			{
				auto transaction = ctx.ledger.store.tx_begin_write ();
				ctx.ledger.store.fastcoin_bitcoin_candidate.clear_account_announcement (transaction, ctx.bitcoin_genesis, *account);
			}
		}
	}

	if (result == nano::block_status::gap_source && ctx.fastcoin_bitcoin_evidence_enabled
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
