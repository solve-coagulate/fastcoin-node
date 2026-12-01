// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/node/fastcoin_bitcoin_service.hpp>

#include <nano/boost/beast/core.hpp>
#include <nano/boost/beast/http.hpp>
#include <nano/lib/assert.hpp>
#include <nano/lib/logging.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/secure/fastcoin_amount.hpp>

#include <boost/property_tree/json_parser.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <set>
#include <sstream>
#include <stdexcept>

namespace
{
using json_tree = boost::property_tree::ptree;
namespace beast = boost::beast;
namespace http = beast::http;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;

std::optional<nano::bitcoin::hash_bytes> decode_display_hash (std::string const & hex)
{
	if (hex.size () != 64) return std::nullopt;
	nano::uint256_union decoded;
	if (decoded.decode_hex (hex)) return std::nullopt;
	nano::bitcoin::hash_bytes result{};
	std::reverse_copy (decoded.bytes.begin (), decoded.bytes.end (), result.begin ());
	return result;
}

json_tree parse_json (std::string const & text)
{
	std::istringstream input{ text };
	json_tree result;
	boost::property_tree::read_json (input, result);
	return result;
}

std::string read_revision (json_tree const & response)
{
	auto revision = response.get<std::string> ("view_revision");
	if (revision.empty () || revision.size () > 100
		|| !std::all_of (revision.begin (), revision.end (), [] (char character) {
			return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') || character == '-' || character == ':';
		}))
	{
		throw std::runtime_error{ "invalid local Bitcoin verifier view revision" };
	}
	return revision;
}

template <typename Integer>
Integer read_unsigned (json_tree const & response, char const * key)
{
	auto const text = response.get<std::string> (key);
	Integer result{};
	auto const [end, error] = std::from_chars (text.data (), text.data () + text.size (), result);
	if (error != std::errc{} || end != text.data () + text.size ())
	{
		throw std::runtime_error{ "invalid unsigned integer from local Bitcoin verifier" };
	}
	return result;
}

}

nano::bitcoin::hash_bytes nano::fastcoin::bitcoin_genesis (std::string const & network)
{
	// Bitcoin display-order genesis identifiers. Convert to Bitcoin's internal
	// byte order, which is also the order used by Fastcoin's outpoint keys.
	auto const display = network == "regtest"
		? "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
		: network == "testnet4"
		? "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
		: network == "mainnet"
		? "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
		: "";
	auto result = decode_display_hash (display);
	if (!result) throw std::invalid_argument{ "unsupported Bitcoin network for Fastcoin verifier" };
	return *result;
}

nano::fastcoin::bitcoin_service::bitcoin_service (nano::node_config const & config_a, nano::logger & logger_a) :
	config{ config_a },
	logger{ logger_a }
{
}

nano::fastcoin::bitcoin_service::~bitcoin_service ()
{
	stop ();
}

std::string nano::fastcoin::bitcoin_service::request_json (std::string const & path, std::uint32_t timeout_ms) const
{
	if (stop_requested.load ())
	{
		throw std::runtime_error{ "local Bitcoin verifier request cancelled during shutdown" };
	}
	asio::io_context io;
	tcp::resolver resolver{ io };
	beast::tcp_stream stream{ io };
	auto const timeout = std::chrono::milliseconds{ timeout_ms == 0 ? config.fastcoin_bitcoin_verifier_timeout_ms : timeout_ms };
	// Beast stream expiry applies only to asynchronous operations. Keep one
	// deadline across resolve, connect, write, and read so every phase is bounded.
	asio::steady_timer deadline{ io, timeout };
	bool timed_out = false;
	boost::system::error_code result_ec;
	auto finish = [&] (boost::system::error_code const & ec) {
		result_ec = ec;
		deadline.cancel ();
	};
	http::request<http::string_body> request{ http::verb::get, path, 11 };
	request.set (http::field::host, config.fastcoin_bitcoin_verifier_host);
	request.set (http::field::user_agent, "Fastcoin-Nano/1");
	request.set (http::field::connection, "close");
	beast::flat_buffer buffer;
	http::response_parser<http::string_body> parser;
	parser.body_limit (1U << 20);
	deadline.async_wait ([&] (boost::system::error_code const & ec) {
		if (!ec)
		{
			timed_out = true;
			resolver.cancel ();
			boost::system::error_code ignored;
			stream.socket ().cancel (ignored);
			stream.socket ().close (ignored);
		}
	});
	resolver.async_resolve (config.fastcoin_bitcoin_verifier_host, config.fastcoin_bitcoin_verifier_port,
		[&] (boost::system::error_code const & ec, tcp::resolver::results_type results) {
			if (ec)
			{
				finish (ec);
				return;
			}
			stream.async_connect (results, [&] (boost::system::error_code const & connect_ec, tcp::endpoint const &) {
				if (connect_ec)
				{
					finish (connect_ec);
					return;
				}
				http::async_write (stream, request, [&] (boost::system::error_code const & write_ec, std::size_t) {
					if (write_ec)
					{
						finish (write_ec);
						return;
					}
					http::async_read (stream, buffer, parser, [&] (boost::system::error_code const & read_ec, std::size_t) {
						if (read_ec)
						{
							finish (read_ec);
							return;
						}
						finish ({});
					});
				});
			});
		});
	io.run ();
	deadline.cancel ();
	if (timed_out)
	{
		throw std::runtime_error{ "local Bitcoin verifier request timed out" };
	}
	if (result_ec)
	{
		throw boost::system::system_error{ result_ec };
	}
	auto response = parser.release ();
	if (response.result () != http::status::ok)
	{
		throw std::runtime_error{ "local Bitcoin verifier returned HTTP " + std::to_string (response.result_int ()) };
	}
	return response.body ();
}

void nano::fastcoin::bitcoin_service::start ()
{
	if (worker.joinable ()) return;
	stop_requested = false;
	worker = std::thread{ [this] { run (); } };
}

void nano::fastcoin::bitcoin_service::stop ()
{
	stop_requested = true;
	condition.notify_all ();
	if (worker.joinable ()) worker.join ();
}

void nano::fastcoin::bitcoin_service::run ()
{
	auto next_status = clock::time_point{};
	auto const interval = std::chrono::seconds{ std::min<std::uint32_t> (30, config.fastcoin_bitcoin_sync_interval_seconds) };
	while (!stop_requested.load ())
	{
		try
		{
			if (clock::now () >= next_status)
			{
				synchronize_once ();
				next_status = clock::now () + interval;
			}

			std::string revision;
			bool work_due;
			{
				std::unique_lock lock{ mutex };
				revision = view_revision;
				if (revision.empty ())
				{
					next_status = clock::time_point{};
					condition.wait_for (lock, std::chrono::seconds{ 1 }, [this] { return stop_requested.load (); });
					continue;
				}
				work_due = !scheduled_claims.empty () && scheduled_claims.begin ()->first <= clock::now ();
			}
			auto const event = parse_json (request_json (
				std::string{ "/v1/events?wait=" } + (work_due ? "0" : "1") + "&since=" + revision, 2'000));
			if (read_revision (event) != revision)
			{
				set_view ({}, {});
				next_status = clock::time_point{};
				continue;
			}
			std::lock_guard refresh_guard{ refresh_mutex };
			refresh_claim ();
		}
		catch (std::exception const & error)
		{
			set_view ({}, {});
			logger.warn (nano::log::type::node, "Fastcoin local Bitcoin verifier unavailable: {}", error.what ());
			next_status = clock::time_point{};
			std::unique_lock lock{ mutex };
			condition.wait_for (lock, std::chrono::seconds{ 1 }, [this] { return stop_requested.load (); });
		}
	}
}

void nano::fastcoin::bitcoin_service::synchronize_once ()
{
	std::lock_guard refresh_guard{ refresh_mutex };
	try
	{
		auto const status = parse_json (request_json ("/v1/status"));
		if (status.get<std::string> ("bitcoin_network") != config.fastcoin_bitcoin_network
			|| decode_display_hash (status.get<std::string> ("bitcoin_genesis")) != bitcoin_genesis (config.fastcoin_bitcoin_network)
			|| read_unsigned<std::uint32_t> (status, "maturity_confirmations") != config.fastcoin_bitcoin_required_confirmations)
		{
			throw std::runtime_error{ "local Bitcoin verifier network, genesis, or maturity setting does not match this node" };
		}
		auto const available = status.get<bool> ("bitcoin_view_available");
		auto const tip = status.get<std::string> ("verified_tip_hash", "");
		if (available && !decode_display_hash (tip))
		{
			throw std::runtime_error{ "local Bitcoin verifier reported an invalid tip" };
		}
		set_view (available ? read_revision (status) : std::string{}, available ? tip : std::string{});
		refresh_claim ();
	}
	catch (...)
	{
		set_view ({}, {});
		throw;
	}
}

nano::fastcoin::wallet_deposit_page nano::fastcoin::bitcoin_service::wallet_deposits (nano::account const & account, deposit_cursor cursor) const
{
	constexpr std::size_t limit{ 16 };
	auto const response = parse_json (request_json ("/v1/account/" + account.to_string () + "/deposits?limit=" + std::to_string (limit)
		+ "&history_offset=" + std::to_string (cursor.history) + "&history_output_offset=" + std::to_string (cursor.output)));
	auto const genesis = bitcoin_genesis (config.fastcoin_bitcoin_network);
	auto const state = response.get<std::string> ("status");
	auto const & deposits = response.get_child ("deposits");
	if (decode_display_hash (response.get<std::string> ("bitcoin_genesis")) != genesis
		|| response.get<std::string> ("bitcoin_network") != config.fastcoin_bitcoin_network
		|| read_unsigned<std::uint32_t> (response, "maturity_confirmations") != config.fastcoin_bitcoin_required_confirmations
		|| read_unsigned<std::uint32_t> (response, "history_offset") != cursor.history
		|| read_unsigned<std::uint32_t> (response, "history_output_offset") != cursor.output
		|| (state != "ready" && state != "syncing") || deposits.size () > limit || !deposits.data ().empty ())
	{
		throw std::runtime_error{ "invalid Bitcoin deposit page" };
	}

	wallet_deposit_page result;
	result.address = response.get<std::string> ("address");
	result.ready = state == "ready";
	std::set<std::pair<nano::link, std::uint32_t>> seen;
	for (auto const & [name, item] : deposits)
	{
		auto const txid_text = item.get<std::string> ("txid");
		nano::link txid;
		auto const output = read_unsigned<std::uint32_t> (item, "vout");
		auto const satoshis = read_unsigned<std::uint64_t> (item, "output_value_satoshis");
		if (!name.empty () || txid_text.size () != 64 || txid.decode_hex (txid_text) || txid.is_zero ()
			|| !satoshis || !amount_from_satoshis (satoshis) || !seen.emplace (txid, output).second)
		{
			throw std::runtime_error{ "invalid Bitcoin deposit output" };
		}
		auto const confirmations = read_unsigned<std::uint32_t> (item, "confirmations");
		auto const mature = result.ready && item.get<bool> ("mature") && item.get<bool> ("verified_inclusion")
			&& item.get<std::string> ("status") == "confirmed" && confirmations >= config.fastcoin_bitcoin_required_confirmations;
		result.deposits.push_back ({ txid, output, satoshis, confirmations, mature });
	}
	if (response.get<bool> ("has_more"))
	{
		deposit_cursor next{ read_unsigned<std::uint32_t> (response, "next_history_offset"),
			read_unsigned<std::uint32_t> (response, "next_history_output_offset") };
		if (std::pair{ next.history, next.output } <= std::pair{ cursor.history, cursor.output }
			|| next.history > 1'000'000 || next.output > 100'000)
		{
			throw std::runtime_error{ "invalid Bitcoin deposit page cursor" };
		}
		result.next = next;
	}
	return result;
}

nano::fastcoin::state_claim_verification_result nano::fastcoin::bitcoin_service::fetch_state_claim (
	nano::account const & account, nano::link const & link, std::string const & revision)
{
	state_claim_verification_result result{ claim_verification_status::not_yet_synced };
	try
	{
		auto const response = parse_json (request_json ("/v1/deposit/" + link.to_string () + "/" + account.to_string ()));
		if (read_revision (response) != revision)
		{
			set_view ({}, {});
			return result;
		}
		result.bitcoin_genesis = bitcoin_genesis (config.fastcoin_bitcoin_network);
		std::reverse_copy (link.bytes.begin (), link.bytes.end (), result.txid.begin ());
		if (decode_display_hash (response.get<std::string> ("bitcoin_genesis")) != result.bitcoin_genesis
			|| decode_display_hash (response.get<std::string> ("txid")) != result.txid
			|| decode_display_hash (response.get<std::string> ("account_public_key")) != decode_display_hash (account.to_string ())
			|| response.get<std::string> ("bitcoin_network") != config.fastcoin_bitcoin_network
			|| read_unsigned<std::uint32_t> (response, "maturity_confirmations") != config.fastcoin_bitcoin_required_confirmations)
		{
			return result;
		}

		auto const state = response.get<std::string> ("status");
		if (state == "local" || state == "nonmatching")
		{
			if (read_unsigned<std::uint32_t> (response, "confirmations") == 0
				&& !response.get<bool> ("verified_inclusion") && !response.get<bool> ("mature")
				&& response.get_child ("matching_outputs").empty ())
			{
				result.status = claim_verification_status::invalid;
			}
			return result;
		}
		if (state != "mempool" && state != "confirmed")
		{
			return result;
		}

		auto const confirmations = read_unsigned<std::uint32_t> (response, "confirmations");
		auto const inclusion = response.get<bool> ("verified_inclusion");
		auto const mature = response.get<bool> ("mature");
		bool const confirmed = state == "confirmed";
		if (confirmed != inclusion || confirmed != (confirmations != 0)
			|| mature != (confirmations >= config.fastcoin_bitcoin_required_confirmations))
		{
			return result;
		}
		std::set<std::uint32_t> indices;
		std::vector<state_claim_output> outputs;
		for (auto const & [name, output] : response.get_child ("matching_outputs"))
		{
			auto const vout = read_unsigned<std::uint32_t> (output, "vout");
			auto const raw = amount_from_satoshis (read_unsigned<std::uint64_t> (output, "value_sats"));
			if (!name.empty () || !raw || raw->number () == 0 || !indices.insert (vout).second)
			{
				return result;
			}
			outputs.push_back ({ vout, *raw });
		}
		if (outputs.empty ()) return result;
		result.outputs = std::move (outputs);
		result.status = mature ? claim_verification_status::valid : claim_verification_status::valid_immature;
	}
	catch (std::exception const &)
	{
		// Malformed and unavailable verdicts leave ordinary Nano source lookup open.
	}
	return result;
}

void nano::fastcoin::bitcoin_service::trim_claim_cache (std::size_t spare) const
{
	auto const capacity = std::max<std::size_t> (1, config.max_unchecked_blocks);
	while (claim_cache.size () + spare > capacity)
	{
		auto const & entry = claim_cache.at (claim_order.front ());
		if (entry.scheduled != scheduled_claims.end ()) scheduled_claims.erase (entry.scheduled);
		claim_cache.erase (claim_order.front ());
		claim_order.pop_front ();
	}
}

nano::fastcoin::state_claim_verification_result nano::fastcoin::bitcoin_service::verify_state_claim (
	nano::account const & account, nano::link const & link) const
{
	std::lock_guard guard{ mutex };
	claim_key const key{ account, link };
	auto it = claim_cache.find (key);
	if (it == claim_cache.end ())
	{
		trim_claim_cache (1);
		cached_claim entry;
		claim_order.push_back (key);
		entry.position = std::prev (claim_order.end ());
		entry.scheduled = scheduled_claims.emplace (clock::now (), key);
		it = claim_cache.emplace (key, std::move (entry)).first;
	}
	else
	{
		claim_order.splice (claim_order.end (), claim_order, it->second.position);
	}
	auto & entry = it->second;
	if (entry.view_epoch != view_epoch || view_revision.empty () || stop_requested.load ())
	{
		if (entry.scheduled == scheduled_claims.end ())
		{
			entry.scheduled = scheduled_claims.emplace (clock::now (), key);
		}
		// A stale result never authorizes admission. Remember an already identified
		// Bitcoin txid so bootstrap does not start asking Fastcoin peers for it.
		auto const known = entry.result.status == claim_verification_status::valid || entry.result.status == claim_verification_status::valid_immature;
		return state_claim_verification_result{ known ? claim_verification_status::valid_immature : claim_verification_status::not_yet_synced };
	}
	return entry.result;
}

void nano::fastcoin::bitcoin_service::set_view (std::string revision, std::string tip)
{
	std::function<void ()> revalidate;
	{
		std::lock_guard guard{ mutex };
		if (view_revision == revision && view_tip == tip) return;
		view_revision = std::move (revision);
		view_tip = std::move (tip);
		++view_epoch;
		revalidate = claim_revalidation_trigger;
	}
	if (revalidate) revalidate ();
}

bool nano::fastcoin::bitcoin_service::refresh_claim ()
{
	claim_key key;
	std::string revision;
	std::uint64_t epoch;
	{
		std::lock_guard guard{ mutex };
		if (view_revision.empty () || scheduled_claims.empty () || scheduled_claims.begin ()->first > clock::now ())
		{
			return false;
		}
		key = scheduled_claims.begin ()->second;
		revision = view_revision;
		epoch = view_epoch;
	}
	auto result = fetch_state_claim (key.first, key.second, revision);
	std::function<void (nano::block_hash const &)> retry;
	auto const after = result.status;
	{
		std::lock_guard guard{ mutex };
		auto it = claim_cache.find (key);
		if (view_epoch != epoch || it == claim_cache.end ()) return true;
		auto & entry = it->second;
		auto const before = entry.view_epoch == view_epoch ? entry.result.status : claim_verification_status::not_yet_synced;
		entry.result = std::move (result);
		entry.view_epoch = view_epoch;
		scheduled_claims.erase (entry.scheduled);
		entry.scheduled = scheduled_claims.end ();
		if (after == claim_verification_status::not_yet_synced || after == claim_verification_status::valid_immature)
		{
			auto const delay = std::chrono::milliseconds{ 500 * std::min<std::uint32_t> (30, config.fastcoin_bitcoin_sync_interval_seconds) };
			entry.scheduled = scheduled_claims.emplace (clock::now () + delay, key);
		}
		if (before != after) retry = deferred_claim_trigger;
	}
	if (retry) retry (key.second.as_block_hash ());
	return true;
}

void nano::fastcoin::bitcoin_service::set_deferred_claim_trigger (std::function<void (nano::block_hash const &)> trigger)
{
	std::lock_guard guard{ mutex };
	deferred_claim_trigger = std::move (trigger);
}

void nano::fastcoin::bitcoin_service::set_claim_revalidation_trigger (std::function<void ()> trigger)
{
	std::lock_guard guard{ mutex };
	claim_revalidation_trigger = std::move (trigger);
}

bool nano::fastcoin::bitcoin_service::is_synchronized () const
{
	std::lock_guard guard{ mutex };
	return !view_revision.empty ();
}
