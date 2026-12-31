// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/boost/beast/core.hpp>
#include <nano/lib/asio.hpp>
#include <nano/lib/assert.hpp>
#include <nano/lib/logging.hpp>
#include <nano/node/fastcoin_bitcoin_service.hpp>
#include <nano/node/fastcoin_bitcoin_validation.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/secure/fastcoin_amount.hpp>
#include <nano/store/ledger/account.hpp>
#include <nano/store/ledger/block.hpp>
#include <nano/store/ledger/fastcoin_outpoint.hpp>
#include <nano/store/ledger_store.hpp>

#include <boost/asio.hpp>
#include <boost/property_tree/json_parser.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <deque>
#include <future>
#include <limits>
#include <memory>
#include <sstream>
#include <stdexcept>

namespace
{
// Bound responses even when an untrusted Electrum server advertises a larger limit.
constexpr uint32_t max_header_batch{ 10000 };
constexpr uint32_t default_header_batch{ 2000 };
constexpr std::size_t max_header_fetches_per_peer{ 8 };
constexpr std::size_t max_parallel_header_fetches{ 32 };
constexpr std::size_t max_header_sources{ 4 };
constexpr std::size_t max_discovered_spv_attempts{ 12 };
constexpr std::size_t max_parallel_claim_lookups{ 4 };
constexpr std::size_t max_signed_accounts_per_sync{ 8 };
constexpr std::size_t max_bitcoin_transactions_per_account_per_sync{ 16 };
constexpr std::size_t max_bitcoin_history_entries_per_account{ 100'000 };
constexpr std::size_t max_persisted_bitcoin_candidates{ 1'000 };
using json_tree = boost::property_tree::ptree;
namespace beast = boost::beast;
namespace asio = boost::asio;
using tcp = asio::ip::tcp;

bool is_verified_txid_mismatch (nano::fastcoin::state_claim_verification_result const & result, nano::link const & link)
{
	nano::bitcoin::hash_bytes txid{};
	std::reverse_copy (link.bytes.begin (), link.bytes.end (), txid.begin ());
	return result.status == nano::fastcoin::claim_verification_status::invalid
	&& result.txid_commits_to_non_matching_outputs
	&& result.txid == txid;
}

json_tree parse_json (std::string const & text);

std::optional<char> top_level_result_type (std::string const & json)
{
	size_t position{};
	auto skip_space = [&] {
		while (position < json.size () && std::isspace (static_cast<unsigned char> (json[position])))
			++position;
	};
	auto skip_string = [&] {
		if (position >= json.size () || json[position] != '"')
			return false;
		++position;
		while (position < json.size ())
		{
			if (json[position] == '\\')
			{
				position += 2;
				continue;
			}
			if (json[position++] == '"')
				return true;
		}
		return false;
	};
	auto skip_value = [&] {
		if (position >= json.size ())
			return false;
		if (json[position] == '"')
			return skip_string ();
		if (json[position] == '{' || json[position] == '[')
		{
			std::vector<char> closers;
			do
			{
				if (json[position] == '"')
				{
					if (!skip_string ())
						return false;
					continue;
				}
				if (json[position] == '{')
					closers.push_back ('}');
				else if (json[position] == '[')
					closers.push_back (']');
				else if (!closers.empty () && json[position] == closers.back ())
					closers.pop_back ();
				++position;
			} while (position < json.size () && !closers.empty ());
			return closers.empty ();
		}
		while (position < json.size () && json[position] != ',' && json[position] != '}')
			++position;
		return true;
	};
	skip_space ();
	if (position >= json.size () || json[position++] != '{')
		return std::nullopt;
	while (position < json.size ())
	{
		skip_space ();
		if (json[position] == '}')
			return std::nullopt;
		auto const key_start = position;
		if (!skip_string ())
			return std::nullopt;
		auto const is_result = json.compare (key_start, position - key_start, "\"result\"") == 0;
		skip_space ();
		if (position >= json.size () || json[position++] != ':')
			return std::nullopt;
		skip_space ();
		if (position >= json.size ())
			return std::nullopt;
		if (is_result)
			return json[position];
		if (!skip_value ())
			return std::nullopt;
		skip_space ();
		if (position < json.size () && json[position] == ',')
			++position;
		else
			return std::nullopt;
	}
	return std::nullopt;
}

struct electrum_endpoint
{
	std::string host;
	std::string port;
};

electrum_endpoint parse_electrum_endpoint (std::string const & value)
{
	auto const separator = value.rfind (':');
	if (separator == std::string::npos || separator == 0 || separator + 1 == value.size ())
		throw std::runtime_error{ "Electrum endpoint must use host:port syntax" };
	auto host = value.substr (0, separator);
	if (host.starts_with ('[') && host.ends_with (']'))
		host = host.substr (1, host.size () - 2);
	if (host.find_first_of (" /\\") != std::string::npos || value.substr (separator + 1).find_first_not_of ("0123456789") != std::string::npos)
		throw std::runtime_error{ "invalid Electrum endpoint" };
	return { std::move (host), value.substr (separator + 1) };
}

std::string json_quote (std::string const & value)
{
	std::string result{ "\"" };
	for (auto const character : value)
	{
		if (character == '"' || character == '\\')
		{
			result.push_back ('\\');
			result.push_back (character);
		}
		else if (static_cast<unsigned char> (character) < 0x20)
		{
			static constexpr char digits[] = "0123456789abcdef";
			result += "\\u00";
			result.push_back (digits[(static_cast<unsigned char> (character) >> 4) & 0x0f]);
			result.push_back (digits[static_cast<unsigned char> (character) & 0x0f]);
		}
		else
		{
			result.push_back (character);
		}
	}
	result.push_back ('"');
	return result;
}

std::string electrum_request (uint32_t id, std::string const & method, std::string const & params_json)
{
	return "{\"id\":" + std::to_string (id) + ",\"method\":" + json_quote (method) + ",\"params\":" + params_json + "}\n";
}

class electrum_client
{
public:
	explicit electrum_client (electrum_endpoint endpoint_a) :
		endpoint{ std::move (endpoint_a) }, resolver{ io }, stream{ io }
	{
	}

	json_tree call (std::string const & method, std::string const & params_json, uint32_t timeout_ms,
	std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt)
	{
		std::lock_guard guard{ mutex };
		try
		{
			return call_once (method, params_json, timeout_ms);
		}
		catch (electrum_transport_error const &)
		{
			// A provider may have closed an idle persistent connection. Reconnect and
			// retry this read-only request once before reporting the source unavailable.
			close ();
			if (deadline)
			{
				auto const remaining = std::chrono::duration_cast<std::chrono::milliseconds> (*deadline - std::chrono::steady_clock::now ()).count ();
				if (remaining <= 0)
					throw std::runtime_error{ "Fastcoin deposit SPV lookup deadline exceeded" };
				timeout_ms = std::min<uint32_t> (timeout_ms, static_cast<uint32_t> (std::min<int64_t> (remaining, std::numeric_limits<uint32_t>::max ())));
			}
			return call_once (method, params_json, timeout_ms);
		}
	}

private:
	class electrum_transport_error : public std::runtime_error
	{
	public:
		using std::runtime_error::runtime_error;
	};

	json_tree call_once (std::string const & method, std::string const & params_json, uint32_t timeout_ms)
	{
		io.restart ();
		json_tree response_result;
		bool has_result{};
		bool timed_out{};
		boost::system::error_code result_ec;
		std::string stage{ "resolve" };
		asio::steady_timer deadline{ io, std::chrono::milliseconds{ timeout_ms } };
		auto finish = [&] (boost::system::error_code const & ec) {
			result_ec = ec;
			// Drain the cancelled timer handler before its stack captures expire.
			deadline.cancel ();
		};
		deadline.async_wait ([&] (boost::system::error_code const & ec) {
			if (!ec)
			{
				timed_out = true;
				resolver.cancel ();
				boost::system::error_code ignored;
				stream.socket ().cancel (ignored);
				stream.socket ().close (ignored);
				connected = false;
			}
		});

		std::function<void (uint32_t, std::function<void (json_tree)>)> read_reply;
		read_reply = [&] (uint32_t expected_id, std::function<void (json_tree)> next) {
			auto const newline = incoming.find ('\n');
			if (newline == std::string::npos)
			{
				if (incoming.size () > 10U * 1024 * 1024)
				{
					finish (asio::error::message_size);
					return;
				}
				stream.socket ().async_read_some (asio::buffer (read_chunk), [&, expected_id, next = std::move (next)] (boost::system::error_code const & ec, std::size_t size) mutable {
					if (ec)
					{
						finish (ec);
						return;
					}
					incoming.append (read_chunk.data (), size);
					read_reply (expected_id, std::move (next));
				});
				return;
			}
			auto line = incoming.substr (0, newline);
			incoming.erase (0, newline + 1);
			if (!line.empty () && line.back () == '\r')
				line.pop_back ();
			if (line.empty ())
			{
				read_reply (expected_id, std::move (next));
				return;
			}
			json_tree reply;
			try
			{
				// Keep large header hex strings out of the general JSON parser.
				// The header decoder still validates every character and length.
				std::string header_hex;
				if (stage == "method response read" && method == "blockchain.block.headers")
				{
					auto const key = line.find ("\"hex\"");
					if (key != std::string::npos && line.find ("\"hex\"", key + 5) == std::string::npos)
					{
						auto colon = line.find (':', key + 5);
						auto quote = colon == std::string::npos ? colon : line.find_first_not_of (" \t\r\n", colon + 1);
						auto end = quote == std::string::npos || line[quote] != '"' ? std::string::npos : line.find ('"', quote + 1);
						if (end != std::string::npos && end - quote > 128
						&& std::all_of (line.begin () + quote + 1, line.begin () + end, [] (unsigned char c) { return std::isxdigit (c) != 0; }))
						{
							header_hex = line.substr (quote + 1, end - quote - 1);
							line.erase (quote + 1, end - quote - 1);
						}
					}
				}
				reply = parse_json (line);
				if (!header_hex.empty ())
				{
					auto & hex = reply.get_child ("result.hex");
					if (!hex.get_value<std::string> ().empty ())
						throw std::runtime_error{ "ambiguous Electrum header response" };
					hex.put_value (std::move (header_hex));
				}
			}
			catch (std::exception const & error)
			{
				throw std::runtime_error{ std::string{ "invalid Electrum reply JSON: " } + error.what () + " [" + line.substr (0, 240) + "]" };
			}
			auto const error = reply.get_child_optional ("error");
			auto const error_value = error ? error->get_value<std::string> () : std::string{};
			auto const response_id = reply.get_optional<uint32_t> ("id");
			if (!response_id)
			{
				read_reply (expected_id, std::move (next));
				return;
			}
			if (*response_id != expected_id)
				throw std::runtime_error{ "Electrum reply ID mismatch (expected " + std::to_string (expected_id) + ", received " + std::to_string (*response_id) + ")" };
			if (error && error_value != "null")
				throw std::runtime_error{ "Electrum provider returned an error for " + method };
			if (stage == "method response read" && method == "blockchain.scripthash.get_history")
			{
				if (top_level_result_type (line) != std::optional<char>{ '[' })
					throw std::runtime_error{ "Electrum script history result is not an array" };
			}
			next (reply);
		};

		auto send_method = [&] {
			stage = "method write";
			auto const request_id = next_id++;
			auto request = std::make_shared<std::string> (electrum_request (request_id, method, params_json));
			nano::unsafe_async_write (stream.socket (), asio::buffer (*request), [&, request, request_id] (boost::system::error_code const & ec, std::size_t) {
				if (ec)
				{
					finish (ec);
					return;
				}
				stage = "method response read";
				read_reply (request_id, [&] (json_tree const & reply) {
					response_result = reply.get_child ("result");
					has_result = true;
					finish ({});
				});
			});
		};

		auto start_method = [&] {
			if (connected && stream.socket ().is_open ())
			{
				send_method ();
				return;
			}
			resolver.async_resolve (endpoint.host, endpoint.port, [&] (boost::system::error_code const & ec, tcp::resolver::results_type results) {
				if (ec)
				{
					finish (ec);
					return;
				}
				stage = "connect";
				stream.async_connect (results, [&] (boost::system::error_code const & connect_ec, tcp::endpoint const &) {
					if (connect_ec)
					{
						finish (connect_ec);
						return;
					}
					stage = "server.version write";
					auto const version_id = next_id++;
					auto version_request = std::make_shared<std::string> (electrum_request (version_id, "server.version", "[\"Fastcoin-Nano\",\"1.4\"]"));
					nano::unsafe_async_write (stream.socket (), asio::buffer (*version_request), [&, version_request, version_id] (boost::system::error_code const & write_ec, std::size_t) {
						if (write_ec)
						{
							finish (write_ec);
							return;
						}
						stage = "server.version read";
						read_reply (version_id, [&] (json_tree const &) {
							connected = true;
							send_method ();
						});
					});
				});
			});
		};

		try
		{
			start_method ();
			io.run ();
		}
		catch (...)
		{
			// Cancel and drain outstanding handlers while their stack captures are alive.
			deadline.cancel ();
			close ();
			io.restart ();
			io.run ();
			throw;
		}
		if (timed_out || result_ec)
		{
			close ();
			if (timed_out)
				throw electrum_transport_error{ "Electrum SPV provider request timed out" };
			throw electrum_transport_error{ "Electrum " + stage + " failed: " + result_ec.message () };
		}
		if (!has_result)
		{
			close ();
			throw std::runtime_error{ "Electrum method response did not contain a result" };
		}
		return response_result;
	}

	void close ()
	{
		boost::system::error_code ignored;
		stream.socket ().cancel (ignored);
		stream.socket ().close (ignored);
		connected = false;
		incoming.clear ();
		next_id = 1;
	}

	electrum_endpoint endpoint;
	asio::io_context io;
	tcp::resolver resolver;
	beast::tcp_stream stream;
	std::array<char, 65536> read_chunk{};
	std::string incoming;
	uint32_t next_id{ 1 };
	bool connected{};
	std::mutex mutex;
};

using electrum_client_cache = std::map<std::string, std::unique_ptr<electrum_client>>;
thread_local electrum_client_cache * active_electrum_cache = nullptr;

// Destroy Asio contexts on the calling thread before it exits. Windows TLS
// destructors run under the loader lock, which Asio's worker threads need to exit.
class scoped_electrum_cache
{
public:
	scoped_electrum_cache () :
		previous{ active_electrum_cache }
	{
		if (!previous)
			active_electrum_cache = &clients;
	}
	~scoped_electrum_cache ()
	{
		active_electrum_cache = previous;
	}

private:
	electrum_client_cache clients;
	electrum_client_cache * previous;
};

json_tree electrum_call (std::string const & endpoint, std::string const & method, std::string const & params_json, uint32_t timeout_ms,
std::optional<std::chrono::steady_clock::time_point> deadline = std::nullopt)
{
	if (deadline)
	{
		auto const remaining = std::chrono::duration_cast<std::chrono::milliseconds> (*deadline - std::chrono::steady_clock::now ()).count ();
		if (remaining <= 0)
			throw std::runtime_error{ "Fastcoin deposit SPV lookup deadline exceeded" };
		timeout_ms = std::min<uint32_t> (timeout_ms, static_cast<uint32_t> (std::min<int64_t> (remaining, std::numeric_limits<uint32_t>::max ())));
	}
	electrum_client_cache local_clients;
	auto & clients = active_electrum_cache ? *active_electrum_cache : local_clients;
	auto & client = clients[endpoint];
	if (!client)
		client = std::make_unique<electrum_client> (parse_electrum_endpoint (endpoint));
	auto result = client->call (method, params_json, timeout_ms, deadline);
	if (deadline && std::chrono::steady_clock::now () >= *deadline)
		throw std::runtime_error{ "Fastcoin deposit SPV lookup deadline exceeded" };
	return result;
}

// Keep a separate persistent Electrum connection on each fetch worker.
class header_fetch_workers
{
public:
	explicit header_fetch_workers (std::size_t count)
	{
		try
		{
			for (std::size_t i = 0; i < count; ++i)
				workers.emplace_back ([this] {
					scoped_electrum_cache clients;
					while (true)
					{
						std::packaged_task<std::vector<uint8_t> ()> task;
						{
							std::unique_lock lock{ mutex };
							condition.wait (lock, [this] { return stopping || !tasks.empty (); });
							if (stopping && tasks.empty ())
								return;
							task = std::move (tasks.front ());
							tasks.pop_front ();
						}
						task ();
					}
				});
		}
		catch (...)
		{
			{
				std::lock_guard lock{ mutex };
				stopping = true;
			}
			condition.notify_all ();
			for (auto & worker : workers)
				worker.join ();
			throw;
		}
	}

	~header_fetch_workers ()
	{
		{
			std::lock_guard lock{ mutex };
			stopping = true;
		}
		condition.notify_all ();
		for (auto & worker : workers)
			worker.join ();
	}

	template <typename F>
	std::future<std::vector<uint8_t>> submit (F && function)
	{
		std::packaged_task<std::vector<uint8_t> ()> task{ std::forward<F> (function) };
		auto result = task.get_future ();
		{
			std::lock_guard lock{ mutex };
			tasks.push_back (std::move (task));
		}
		condition.notify_one ();
		return result;
	}

private:
	std::mutex mutex;
	std::condition_variable condition;
	bool stopping{};
	std::deque<std::packaged_task<std::vector<uint8_t> ()>> tasks;
	std::vector<std::thread> workers;
};

std::string electrum_string (json_tree const & result)
{
	return result.get_value<std::string> ();
}

uint32_t electrum_uint (json_tree const & result, char const * key)
{
	return result.get<uint32_t> (key);
}

std::optional<nano::bitcoin::hash_bytes> decode_display_hash (std::string const & hex)
{
	if (hex.size () != 64)
		return std::nullopt;
	nano::uint256_union decoded;
	if (decoded.decode_hex (hex))
		return std::nullopt;
	nano::bitcoin::hash_bytes result{};
	std::reverse_copy (decoded.bytes.begin (), decoded.bytes.end (), result.begin ());
	return result;
}

std::optional<std::vector<uint8_t>> decode_hex_bytes (std::string const & hex, size_t max_bytes)
{
	if (hex.empty () || hex.size () % 2 != 0 || hex.size () / 2 > max_bytes)
		return std::nullopt;
	std::vector<uint8_t> result;
	result.resize (hex.size () / 2);
	static constexpr auto digits = [] {
		std::array<uint8_t, 256> table{};
		table.fill (0xff);
		for (unsigned i = 0; i < 10; ++i)
			table['0' + i] = i;
		for (unsigned i = 0; i < 6; ++i)
		{
			table['a' + i] = 10 + i;
			table['A' + i] = 10 + i;
		}
		return table;
	}();
	for (size_t i = 0; i < result.size (); ++i)
	{
		auto const high = digits[static_cast<unsigned char> (hex[i * 2])];
		auto const low = digits[static_cast<unsigned char> (hex[i * 2 + 1])];
		if (high == 0xff || low == 0xff)
			return std::nullopt;
		result[i] = static_cast<uint8_t> ((high << 4) | low);
	}
	return result;
}

template <typename Range>
std::string encode_hex (Range const & bytes)
{
	static constexpr char digits[] = "0123456789abcdef";
	std::string result;
	result.reserve (bytes.size () * 2);
	for (auto byte : bytes)
	{
		result.push_back (digits[byte >> 4]);
		result.push_back (digits[byte & 0x0f]);
	}
	return result;
}

json_tree parse_json (std::string const & text)
{
	std::istringstream input{ text };
	json_tree result;
	boost::property_tree::read_json (input, result);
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
	if (!result)
		throw std::invalid_argument{ "unsupported Bitcoin network for Fastcoin SPV source" };
	return *result;
}

nano::fastcoin::bitcoin_service::bitcoin_service (nano::node_config const & config_a, nano::logger & logger_a, nano::store::ledger_store & store_a) :
	config{ config_a },
	logger{ logger_a },
	store{ store_a }
{
}

nano::fastcoin::bitcoin_service::~bitcoin_service ()
{
	stop ();
}

void nano::fastcoin::bitcoin_service::start ()
{
	if (worker.joinable ())
		return;
	stop_requested = false;
	claim_workers.reserve (max_parallel_claim_lookups);
	for (std::size_t i = 0; i < max_parallel_claim_lookups; ++i)
		claim_workers.emplace_back ([this] { claim_worker (); });
	worker = std::thread{ [this] { run (); } };
}

void nano::fastcoin::bitcoin_service::stop ()
{
	stop_requested = true;
	condition.notify_all ();
	if (worker.joinable ())
		worker.join ();
	for (auto & claim_worker : claim_workers)
	{
		if (claim_worker.joinable ())
			claim_worker.join ();
	}
	claim_workers.clear ();
}

void nano::fastcoin::bitcoin_service::run ()
{
	scoped_electrum_cache clients;
	auto next_sync = clock::time_point{};
	while (!stop_requested.load ())
	{
		if (clock::now () >= next_sync)
		{
			try
			{
				synchronize_once ();
			}
			catch (std::exception const & error)
			{
				set_view ({}, {});
				logger.warn (nano::log::type::node, "Fastcoin Electrum SPV source unavailable: {}", error.what ());
			}
			next_sync = clock::now () + std::chrono::seconds{ config.fastcoin_bitcoin_sync_interval_seconds };
		}
		std::unique_lock lock{ mutex };
		condition.wait_until (lock, next_sync, [this] { return stop_requested.load (); });
	}
}

void nano::fastcoin::bitcoin_service::claim_worker ()
{
	scoped_electrum_cache clients;
	while (!stop_requested.load ())
	{
		try
		{
			if (refresh_claim ())
				continue;
		}
		catch (std::exception const & error)
		{
			logger.warn (nano::log::type::node, "Fastcoin Bitcoin claim lookup failed: {}", error.what ());
		}

		std::unique_lock lock{ mutex };
		auto wake_at = clock::now () + std::chrono::seconds{ 1 };
		if (!view_revision.empty () && !scheduled_claims.empty ())
			wake_at = std::min (wake_at, scheduled_claims.begin ()->first);
		condition.wait_until (lock, wake_at);
	}
}

void nano::fastcoin::bitcoin_service::synchronize_once ()
{
	scoped_electrum_cache clients;
	std::lock_guard refresh_guard{ refresh_mutex };
	if (config.fastcoin_bitcoin_spv_servers.empty ())
	{
		set_view ({}, {});
		return;
	}
	bool available{};
	for (auto const & server : config.fastcoin_bitcoin_spv_servers)
	{
		try
		{
			auto const tip = electrum_call (server, "blockchain.headers.subscribe", "[]", config.fastcoin_bitcoin_spv_timeout_ms);
			auto const height = electrum_uint (tip, "height");
			auto const raw = decode_hex_bytes (electrum_string (tip.get_child ("hex")), 80);
			if (!raw || raw->size () != 80)
				throw std::runtime_error{ "Electrum returned a malformed tip header" };
			nano::store::ledger::fastcoin_bitcoin_raw_header header{};
			std::copy (raw->begin (), raw->end (), header.begin ());
			auto const hash = nano::store::ledger::fastcoin_bitcoin_header_hash (header);
			synchronize_headers (server, height, hash);
			set_view (std::to_string (height), encode_hex (hash));
			available = true;
		}
		catch (std::exception const & error)
		{
			logger.warn (nano::log::type::node, "Electrum SPV provider {} failed: {}", server, error.what ());
		}
	}
	if (!available)
		set_view ({}, {});
	else
		scan_signed_account_candidates ();
}

void nano::fastcoin::bitcoin_service::scan_signed_account_candidates ()
{
	if (config.fastcoin_bitcoin_spv_servers.empty () || stop_requested.load ())
		return;
	std::vector<nano::account> accounts;
	std::vector<nano::account> watched_accounts;
	{
		auto transaction = store.tx_begin_read ();
		auto iterator = account_scan_cursor_set ? store.account.begin (transaction, account_scan_cursor) : store.account.begin (transaction);
		auto const end = store.account.end (transaction);
		if (account_scan_cursor_set && iterator != end && iterator->first == account_scan_cursor)
			++iterator;
		for (; iterator != end && accounts.size () < max_signed_accounts_per_sync; ++iterator)
			accounts.push_back (iterator->first);
		if (accounts.empty () && account_scan_cursor_set)
		{
			for (iterator = store.account.begin (transaction); iterator != end && accounts.size () < max_signed_accounts_per_sync; ++iterator)
				accounts.push_back (iterator->first);
		}
		for (auto const & candidate : store.fastcoin_bitcoin_candidate.all (transaction))
		{
			if (!config.fastcoin_bitcoin_p2p_enabled || !config.fastcoin_bitcoin_account_discovery_enabled)
				break;
			if (candidate.account_announcement.empty () || std::find (watched_accounts.begin (), watched_accounts.end (), candidate.account) != watched_accounts.end ()
			|| store.account.get (transaction, candidate.account))
				continue;
			watched_accounts.push_back (candidate.account);
		}
		std::sort (watched_accounts.begin (), watched_accounts.end ());
	}
	if (!accounts.empty ())
	{
		account_scan_cursor = accounts.back ();
		account_scan_cursor_set = true;
	}
	if (!watched_accounts.empty ())
	{
		auto iterator = watch_scan_cursor ? std::upper_bound (watched_accounts.begin (), watched_accounts.end (), *watch_scan_cursor) : watched_accounts.begin ();
		if (iterator == watched_accounts.end ())
			iterator = watched_accounts.begin ();
		auto const count = std::min (max_signed_accounts_per_sync, watched_accounts.size ());
		for (std::size_t i = 0; i < count; ++i)
		{
			if (std::find (accounts.begin (), accounts.end (), *iterator) == accounts.end ())
				accounts.push_back (*iterator);
			watch_scan_cursor = *iterator;
			if (++iterator == watched_accounts.end ())
				iterator = watched_accounts.begin ();
		}
	}
	if (accounts.empty ())
		return;

	auto const genesis = bitcoin_genesis (config.fastcoin_bitcoin_network);
	auto current_announcement = [this, &genesis] (auto const & transaction, nano::account const & account) {
		if (!config.fastcoin_bitcoin_p2p_enabled || !config.fastcoin_bitcoin_account_discovery_enabled || store.account.get (transaction, account))
			return std::vector<uint8_t>{};
		for (auto const & candidate : store.fastcoin_bitcoin_candidate.all (transaction))
			if (candidate.bitcoin_genesis == genesis && candidate.account == account && !candidate.account_announcement.empty ())
				return candidate.account_announcement;
		return std::vector<uint8_t>{};
	};
	std::optional<uint32_t> bitcoin_tip_height;
	{
		auto transaction = store.tx_begin_read ();
		if (auto const tip = store.fastcoin_bitcoin_header.best_tip (transaction, genesis))
			bitcoin_tip_height = tip->height;
	}
	for (auto const & account : accounts)
	{
		if (stop_requested.load ())
			return;
		std::map<nano::link, int64_t> history_txids;
		std::array<bool, 2> script_history_complete{ true, true };
		for (auto const & server : config.fastcoin_bitcoin_spv_servers)
		{
			for (std::size_t script_index = 0; script_index < 2; ++script_index)
			{
				auto const opcode = script_index == 0 ? uint8_t{ 0x00 } : uint8_t{ 0x6a };
				try
				{
					std::vector<uint8_t> script{ opcode, 0x20 };
					script.insert (script.end (), account.bytes.begin (), account.bytes.end ());
					auto const script_hash = nano::fastcoin::electrum_script_hash (script);
					auto const history = electrum_call (server, "blockchain.scripthash.get_history", "[\"" + encode_hex (script_hash) + "\"]", config.fastcoin_bitcoin_spv_timeout_ms);
					for (auto const & [_, item] : history)
					{
						nano::link txid;
						auto const txid_text = item.get<std::string> ("tx_hash");
						if (txid_text.size () != 64 || txid.decode_hex (txid_text) || txid.is_zero ())
							continue;
						auto const height = item.get<int64_t> ("height");
						if (height > std::numeric_limits<uint32_t>::max ())
							continue;
						if (!history_txids.contains (txid) && history_txids.size () >= max_bitcoin_history_entries_per_account)
						{
							script_history_complete[script_index] = false;
							continue;
						}
						history_txids[txid] = std::max (history_txids[txid], height);
					}
				}
				catch (std::exception const & error)
				{
					script_history_complete[script_index] = false;
					logger.debug (nano::log::type::node, "Bitcoin account history lookup failed for {} at {}: {}", account.to_account (), server, error.what ());
				}
			}
		}
		std::vector<std::pair<nano::link, int64_t>> scan_batch;
		auto cursor = bitcoin_transaction_scan_cursors.find (account);
		auto iterator = cursor == bitcoin_transaction_scan_cursors.end () ? history_txids.begin () : history_txids.upper_bound (cursor->second);
		for (; iterator != history_txids.end () && scan_batch.size () < max_bitcoin_transactions_per_account_per_sync; ++iterator)
			scan_batch.push_back (*iterator);
		if (scan_batch.size () < max_bitcoin_transactions_per_account_per_sync)
		{
			for (iterator = history_txids.begin (); iterator != history_txids.end () && scan_batch.size () < max_bitcoin_transactions_per_account_per_sync; ++iterator)
			{
				if (cursor == bitcoin_transaction_scan_cursors.end () || iterator->first > cursor->second)
					continue;
				scan_batch.push_back (*iterator);
			}
		}
		if (!scan_batch.empty () && history_txids.size () > max_bitcoin_transactions_per_account_per_sync)
			bitcoin_transaction_scan_cursors[account] = scan_batch.back ().first;
		else
			bitcoin_transaction_scan_cursors.erase (account);
		for (auto const & [link, height_hint] : scan_batch)
		{
			nano::bitcoin::hash_bytes txid{};
			std::reverse_copy (link.bytes.begin (), link.bytes.end (), txid.begin ());
			std::optional<nano::store::ledger::fastcoin_bitcoin_candidate> existing_candidate;
			bool evidence_exists{};
			{
				auto transaction = store.tx_begin_read ();
				for (auto const & evidence : store.fastcoin_bitcoin_evidence.get_all (transaction, genesis, txid))
				{
					auto const validation = nano::fastcoin::validate_bitcoin_evidence (store, transaction, genesis, evidence, config.fastcoin_bitcoin_required_confirmations);
					if (validation == nano::fastcoin::bitcoin_evidence_result::valid || validation == nano::fastcoin::bitcoin_evidence_result::immature)
					{
						evidence_exists = true;
						break;
					}
				}
				existing_candidate = store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid);
			}
			if (existing_candidate)
			{
				nano::bitcoin::hash_bytes candidate_txid{};
				std::vector<nano::fastcoin::bitcoin_transaction_output> candidate_outputs;
				if (!nano::fastcoin::parse_bitcoin_transaction (existing_candidate->raw_transaction, candidate_txid, candidate_outputs)
				|| candidate_txid != txid || !nano::fastcoin::has_valid_claim_outputs (candidate_outputs, account))
				{
					auto transaction = store.tx_begin_write ();
					store.fastcoin_bitcoin_candidate.del (transaction, genesis, account, txid);
					existing_candidate.reset ();
				}
			}
			if (evidence_exists)
			{
				if (existing_candidate)
				{
					auto transaction = store.tx_begin_write ();
					bool const account_exists = store.account.get (transaction, account).has_value ();
					if (account_exists)
						store.fastcoin_bitcoin_candidate.clear_account_announcement (transaction, genesis, account);
					auto const current = store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid);
					if (!account_exists && (!current || current->account_announcement.empty ()))
						store.fastcoin_bitcoin_candidate.del (transaction, genesis, account, txid);
				}
				continue;
			}
			bool confirmed{};
			if (height_hint > 0 && bitcoin_tip_height && static_cast<uint64_t> (height_hint) <= std::numeric_limits<uint32_t>::max ())
				confirmed = *bitcoin_tip_height >= static_cast<uint64_t> (height_hint);
			if (existing_candidate)
			{
				existing_candidate->provider_height = height_hint > 0 && static_cast<uint64_t> (height_hint) <= std::numeric_limits<uint32_t>::max () ? static_cast<uint32_t> (height_hint) : 0;
				bool retain_candidate{};
				{
					auto transaction = store.tx_begin_write ();
					bool const account_exists = store.account.get (transaction, account).has_value ();
					existing_candidate->account_announcement = current_announcement (transaction, account);
					auto const watch_active = !existing_candidate->account_announcement.empty ();
					retain_candidate = account_exists || watch_active;
					if (retain_candidate)
						store.fastcoin_bitcoin_candidate.put (transaction, *existing_candidate, max_persisted_bitcoin_candidates);
					else
						store.fastcoin_bitcoin_candidate.del (transaction, genesis, account, txid);
					if (account_exists)
						store.fastcoin_bitcoin_candidate.clear_account_announcement (transaction, genesis, account);
				}
				if (!retain_candidate)
					continue;
				if (confirmed)
				{
					for (auto const & server : config.fastcoin_bitcoin_spv_servers)
					{
						try
						{
							persist_claim_evidence (account, link, static_cast<uint32_t> (height_hint), server, existing_candidate->raw_transaction, std::nullopt, true, true);
							auto transaction = store.tx_begin_write ();
							bool const account_exists = store.account.get (transaction, account).has_value ();
							if (account_exists)
								store.fastcoin_bitcoin_candidate.clear_account_announcement (transaction, genesis, account);
							auto const current = store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid);
							if (!account_exists && (!current || current->account_announcement.empty ()))
								store.fastcoin_bitcoin_candidate.del (transaction, genesis, account, txid);
							break;
						}
						catch (std::exception const & error)
						{
							logger.debug (nano::log::type::node, "Could not promote retained Bitcoin transaction {} to verified evidence yet: {}", link.to_string (), error.what ());
						}
					}
				}
				continue;
			}
			for (auto const & server : config.fastcoin_bitcoin_spv_servers)
			{
				try
				{
					auto const response = electrum_call (server, "blockchain.transaction.get", "[\"" + link.to_string () + "\"]", config.fastcoin_bitcoin_spv_timeout_ms);
					auto const raw = decode_hex_bytes (electrum_string (response), nano::store::ledger::fastcoin_bitcoin_candidate_view::max_raw_transaction_size);
					if (!raw)
						continue;
					nano::bitcoin::hash_bytes parsed_txid{};
					std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
					std::vector<nano::fastcoin::bitcoin_transaction_input> inputs;
					if (!nano::fastcoin::parse_bitcoin_transaction (*raw, parsed_txid, outputs, &inputs) || parsed_txid != txid)
						continue;
					std::vector<nano::fastcoin::bitcoin_op0_spend_match> spend_matches;
					bool first_spend_observation{};
					{
						auto transaction = store.tx_begin_read ();
						spend_matches = nano::fastcoin::detect_op0_witness_preimages (store, transaction, genesis, inputs);
					}
					if (!spend_matches.empty ())
					{
						auto transaction = store.tx_begin_write ();
						first_spend_observation = store.fastcoin_bitcoin_peer_replay.try_record (transaction, genesis, txid,
						nano::seconds_since_epoch (), nano::store::ledger::fastcoin_bitcoin_peer_replay_view::default_suppression_seconds, 10'000, 2);
					}
					if (first_spend_observation)
					{
						nano::link spender_link{};
						std::reverse_copy (txid.begin (), txid.end (), spender_link.bytes.begin ());
						for (auto const & match : spend_matches)
						{
							nano::link previous_link{};
							std::reverse_copy (match.previous_txid.begin (), match.previous_txid.end (), previous_link.bytes.begin ());
							logger.warn (nano::log::type::node, "Potential Fastcoin OP_0 spend: Bitcoin transaction {} reveals a P2WSH script preimage for account {} outpoint {}:{}; script execution and chain inclusion are not checked",
							spender_link.to_string (), match.account.to_account (), previous_link.to_string (), match.previous_output_index);
						}
						std::function<void (nano::bitcoin::hash_bytes const &, nano::bitcoin::hash_bytes const &, std::vector<uint8_t> const &)> broadcast;
						{
							std::lock_guard guard{ mutex };
							broadcast = spend_alert_broadcast_trigger;
						}
						if (broadcast)
							broadcast (genesis, txid, *raw);
					}
					if (!nano::fastcoin::has_valid_claim_outputs (outputs, account))
						continue;
					nano::store::ledger::fastcoin_bitcoin_candidate candidate;
					candidate.bitcoin_genesis = genesis;
					candidate.account = account;
					candidate.txid = txid;
					candidate.raw_transaction = *raw;
					candidate.provider_height = height_hint > 0 ? static_cast<uint32_t> (height_hint) : 0;
					bool retain_candidate{};
					{
						auto transaction = store.tx_begin_write ();
						bool const account_exists = store.account.get (transaction, account).has_value ();
						candidate.account_announcement = current_announcement (transaction, account);
						retain_candidate = account_exists || !candidate.account_announcement.empty ();
						if (retain_candidate)
							store.fastcoin_bitcoin_candidate.put (transaction, candidate, max_persisted_bitcoin_candidates);
						if (account_exists)
							store.fastcoin_bitcoin_candidate.clear_account_announcement (transaction, genesis, account);
					}
					if (!retain_candidate)
						continue;
					std::function<void (nano::store::ledger::fastcoin_bitcoin_candidate const &)> broadcast;
					{
						std::lock_guard guard{ mutex };
						broadcast = candidate_broadcast_trigger;
					}
					if (broadcast)
						broadcast (candidate);
					if (confirmed)
					{
						try
						{
							persist_claim_evidence (account, link, static_cast<uint32_t> (height_hint), server, *raw, std::nullopt, true, true);
							auto transaction = store.tx_begin_write ();
							bool const account_exists = store.account.get (transaction, account).has_value ();
							if (account_exists)
								store.fastcoin_bitcoin_candidate.clear_account_announcement (transaction, genesis, account);
							auto const current = store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, txid);
							if (!account_exists && (!current || current->account_announcement.empty ()))
								store.fastcoin_bitcoin_candidate.del (transaction, genesis, account, txid);
						}
						catch (std::exception const & error)
						{
							logger.debug (nano::log::type::node, "Could not promote retained Bitcoin transaction {} to verified evidence yet: {}", link.to_string (), error.what ());
							continue;
						}
					}
					break;
				}
				catch (std::exception const &)
				{
				}
			}
		}
		if (script_history_complete[0] || script_history_complete[1])
		{
			std::vector<nano::bitcoin::hash_bytes> stale;
			{
				auto transaction = store.tx_begin_read ();
				for (auto const & candidate : store.fastcoin_bitcoin_candidate.all (transaction))
				{
					if (candidate.bitcoin_genesis != genesis || candidate.account != account)
						continue;
					nano::bitcoin::hash_bytes parsed_txid{};
					std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
					if (!nano::fastcoin::parse_bitcoin_transaction (candidate.raw_transaction, parsed_txid, outputs)
					|| parsed_txid != candidate.txid || !nano::fastcoin::has_valid_claim_outputs (outputs, account))
					{
						stale.push_back (candidate.txid);
						continue;
					}
					nano::link link;
					std::reverse_copy (candidate.txid.begin (), candidate.txid.end (), link.bytes.begin ());
					if (history_txids.contains (link))
						continue;
					std::array<bool, 2> candidate_scripts{};
					for (auto const & output : outputs)
					{
						if (output.satoshis == 0 || !nano::fastcoin::matches_burn_script (output.script, account))
							continue;
						if (output.script[0] == 0x00)
							candidate_scripts[0] = true;
						else if (output.script[0] == 0x6a)
							candidate_scripts[1] = true;
					}
					bool complete_for_candidate = candidate_scripts[0] || candidate_scripts[1];
					for (std::size_t index = 0; index < candidate_scripts.size (); ++index)
						if (candidate_scripts[index] && !script_history_complete[index])
							complete_for_candidate = false;
					if (complete_for_candidate && !candidate.account_announcement.empty ())
					{
						for (auto const & evidence : store.fastcoin_bitcoin_evidence.get_all (transaction, genesis, candidate.txid))
						{
							auto const validation = nano::fastcoin::validate_bitcoin_evidence (store, transaction, genesis, evidence, config.fastcoin_bitcoin_required_confirmations);
							if (validation == nano::fastcoin::bitcoin_evidence_result::valid || validation == nano::fastcoin::bitcoin_evidence_result::immature)
							{
								complete_for_candidate = false;
								break;
							}
						}
					}
					if (complete_for_candidate)
						stale.push_back (candidate.txid);
				}
			}
			for (auto const & txid : stale)
			{
				auto write_transaction = store.tx_begin_write ();
				auto const current = store.fastcoin_bitcoin_candidate.get (write_transaction, genesis, account, txid);
				if (!current)
					continue;
				if (store.account.get (write_transaction, account))
					store.fastcoin_bitcoin_candidate.clear_account_announcement (write_transaction, genesis, account);
				bool active_evidence{};
				for (auto const & evidence : store.fastcoin_bitcoin_evidence.get_all (write_transaction, genesis, txid))
				{
					auto const validation = nano::fastcoin::validate_bitcoin_evidence (store, write_transaction, genesis, evidence, config.fastcoin_bitcoin_required_confirmations);
					if (validation == nano::fastcoin::bitcoin_evidence_result::valid || validation == nano::fastcoin::bitcoin_evidence_result::immature)
					{
						active_evidence = true;
						break;
					}
				}
				if (!active_evidence)
					store.fastcoin_bitcoin_candidate.del (write_transaction, genesis, account, txid);
			}
		}
	}
}

void nano::fastcoin::bitcoin_service::synchronize_headers (
std::string const & server, uint32_t source_tip_height, nano::bitcoin::hash_bytes const & source_tip_hash)
{
	auto const genesis = bitcoin_genesis (config.fastcoin_bitcoin_network);
	uint32_t start_height{};
	std::optional<nano::store::ledger::fastcoin_bitcoin_header_tip> previous_source_tip;
	{
		auto transaction = store.tx_begin_read ();
		previous_source_tip = store.fastcoin_bitcoin_header.best_tip (transaction, genesis);
	}
	// Find a common validated checkpoint even when switching from P2P or to
	// a lagging provider. Back off exponentially before narrowing the fork.
	if (previous_source_tip)
	{
		auto const local_tip = *previous_source_tip;
		auto matches = [&] (uint32_t height) -> std::optional<nano::bitcoin::hash_bytes> {
			std::optional<nano::bitcoin::hash_bytes> local;
			{
				auto transaction = store.tx_begin_read ();
				local = store.fastcoin_bitcoin_header.best_active_hash (transaction, genesis, height);
			}
			if (!local)
				return std::nullopt;
			auto const checkpoint = electrum_call (server, "blockchain.block.header", "[" + std::to_string (height) + "]", config.fastcoin_bitcoin_spv_timeout_ms);
			auto const bytes = decode_hex_bytes (electrum_string (checkpoint), 80);
			if (!bytes || bytes->size () != 80)
				throw std::runtime_error{ "Invalid Electrum checkpoint" };
			nano::store::ledger::fastcoin_bitcoin_raw_header raw{};
			std::copy (bytes->begin (), bytes->end (), raw.begin ());
			return nano::store::ledger::fastcoin_bitcoin_header_hash (raw) == *local ? local : std::nullopt;
		};
		uint32_t high = std::min (local_tip.height, source_tip_height);
		uint32_t low = high;
		uint64_t step = 1;
		auto hash = matches (low);
		while (!hash && low > 0)
		{
			high = low;
			low = static_cast<uint32_t> (low > step ? low - step : 0);
			step *= 2;
			hash = matches (low);
		}
		if (hash)
		{
			while (high > low + 1)
			{
				auto const middle = low + (high - low) / 2;
				if (auto match = matches (middle))
				{
					low = middle;
					hash = match;
				}
				else
					high = middle;
			}
			previous_source_tip = nano::store::ledger::fastcoin_bitcoin_header_tip{ *hash, low };
			start_height = low + 1;
		}
		else
			previous_source_tip.reset ();
	}

	if (start_height > source_tip_height)
	{
		if (!previous_source_tip || previous_source_tip->hash != source_tip_hash)
			throw std::runtime_error{ "Electrum tip did not match stored Bitcoin headers" };
		return;
	}
	// A short catch-up only needs the selected provider. Avoid probing other
	// servers and starting a worker pool for routine tip updates.
	auto const bulk_sync = uint64_t{ source_tip_height } - start_height + 1 > default_header_batch;

	// Fetch independent ranges concurrently. Each worker owns its Electrum
	// connection and the writer consumes results in height order.
	struct header_source
	{
		std::string server;
		uint32_t batch;
		std::size_t outstanding{};
	};
	std::vector<header_source> sources;
	std::vector<std::string> healthy_discovered;
	if (!bulk_sync)
		sources.push_back ({ server, default_header_batch });
	auto add_source = [&] (std::string const & endpoint) {
		try
		{
			auto const probe = electrum_call (endpoint, "blockchain.block.headers", "[0,1]", config.fastcoin_bitcoin_spv_timeout_ms);
			auto const limit = probe.get_optional<uint32_t> ("max");
			if (limit && *limit == 0)
				return;
			sources.push_back ({ endpoint, std::min (limit.value_or (default_header_batch), max_header_batch) });
		}
		catch (std::exception const &)
		{
			// A source without a usable limit can still serve the conservative batch.
			sources.push_back ({ endpoint, default_header_batch });
		}
	};
	if (sources.empty ())
		add_source (server);
	auto consider_source = [&] (std::string const & endpoint, bool discovered = false) {
		if (endpoint == server || std::any_of (sources.begin (), sources.end (), [&] (auto const & source) { return source.server == endpoint; }))
			return;
		try
		{
			auto const tip = electrum_call (endpoint, "blockchain.headers.subscribe", "[]", config.fastcoin_bitcoin_spv_timeout_ms);
			auto raw = decode_hex_bytes (electrum_string (tip.get_child ("hex")), 80);
			if (electrum_uint (tip, "height") != source_tip_height || !raw || raw->size () != 80)
				return;
			nano::store::ledger::fastcoin_bitcoin_raw_header header{};
			std::copy (raw->begin (), raw->end (), header.begin ());
			if (nano::store::ledger::fastcoin_bitcoin_header_hash (header) == source_tip_hash)
			{
				auto const before = sources.size ();
				add_source (endpoint);
				if (discovered && sources.size () > before)
					healthy_discovered.push_back (endpoint);
			}
		}
		catch (std::exception const &)
		{
		}
	};
	for (auto const & endpoint : config.fastcoin_bitcoin_spv_servers)
	{
		if (!bulk_sync)
			break;
		if (sources.size () >= max_header_sources)
			break;
		consider_source (endpoint);
	}
	for (auto const & endpoint : discovered_header_peers)
	{
		if (sources.size () >= max_header_sources)
			break;
		consider_source (endpoint, true);
	}
	// Peer advertisements are untrusted hints. Limit connection attempts and
	// accept only TCP endpoints on the same advertised tip.
	if (bulk_sync && sources.size () < max_header_sources)
	{
		try
		{
			auto const peers = electrum_call (server, "server.peers.subscribe", "[]", config.fastcoin_bitcoin_spv_timeout_ms);
			std::size_t attempts{};
			for (auto const & entry : peers)
			{
				if (attempts >= max_discovered_spv_attempts || sources.size () >= max_header_sources)
					break;
				auto const & fields = entry.second;
				if (fields.size () != 3)
					continue;
				auto const & ip = fields.begin ()->second.data ();
				boost::system::error_code ec;
				auto const address = asio::ip::make_address (ip, ec);
				if (ec || !address.is_v4 () || address.is_loopback () || address.is_unspecified () || address.is_multicast ())
					continue;
				auto const bytes = address.to_v4 ().to_bytes ();
				if (bytes[0] == 10 || (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) || (bytes[0] == 192 && bytes[1] == 168) || (bytes[0] == 169 && bytes[1] == 254) || bytes[0] == 0 || bytes[0] >= 224)
					continue;
				for (auto const & feature : std::next (fields.begin (), 2)->second)
				{
					auto const & value = feature.second.data ();
					if (value.empty () || value[0] != 't')
						continue;
					auto const port = value.size () == 1 ? std::string{ "50001" } : value.substr (1);
					unsigned port_number{};
					auto const parsed = std::from_chars (port.data (), port.data () + port.size (), port_number);
					if (parsed.ec != std::errc{} || parsed.ptr != port.data () + port.size () || port_number == 0 || port_number > 65535)
						continue;
					++attempts;
					consider_source (ip + ":" + port, true);
					break;
				}
			}
		}
		catch (std::exception const &)
		{
			// Discovery is optional; configured providers remain usable.
		}
	}
	if (sources.empty ())
		throw std::runtime_error{ "No usable Electrum header source" };
	discovered_header_peers = std::move (healthy_discovered);
	struct header_fetch
	{
		uint32_t start;
		uint32_t count;
		std::size_t source;
		std::future<std::vector<uint8_t>> result;
	};
	auto const worker_count = std::min (max_parallel_header_fetches, sources.size () * max_header_fetches_per_peer);
	std::vector<std::unique_ptr<header_fetch_workers>> workers;
	if (bulk_sync)
		for (std::size_t i = 0; i < sources.size (); ++i)
			workers.push_back (std::make_unique<header_fetch_workers> (max_header_fetches_per_peer));
	std::vector<header_fetch> fetches;
	std::map<uint32_t, std::vector<uint8_t>> completed;
	uint64_t next_fetch = start_height;
	std::size_t next_source{};
	while ((next_fetch <= source_tip_height || !fetches.empty () || !completed.empty ()) && !stop_requested.load ())
	{
		while (next_fetch <= source_tip_height
		&& fetches.size () < worker_count && fetches.size () + completed.size () < worker_count * 8)
		{
			auto index = next_source;
			std::size_t searched{};
			while (sources[index].outstanding >= max_header_fetches_per_peer && searched < sources.size ())
			{
				index = (index + 1) % sources.size ();
				++searched;
			}
			if (searched == sources.size ())
				break;
			next_source = (index + 1) % sources.size ();
			auto & source = sources[index];
			auto const start = static_cast<uint32_t> (next_fetch);
			auto const count = static_cast<uint32_t> (std::min<uint64_t> (source.batch, uint64_t{ source_tip_height } - start + 1));
			auto fetch = [this, endpoint = source.server, start, count] {
				auto const response = electrum_call (endpoint, "blockchain.block.headers", "[" + std::to_string (start) + "," + std::to_string (count) + "]", config.fastcoin_bitcoin_spv_timeout_ms);
				auto const returned_count = electrum_uint (response, "count");
				auto raw = decode_hex_bytes (electrum_string (response.get_child ("hex")), static_cast<size_t> (count) * 80);
				if (returned_count != count || !raw || raw->size () != static_cast<size_t> (count) * 80)
					throw std::runtime_error{ "Electrum returned an inconsistent Bitcoin header batch" };
				return std::move (*raw);
			};
			// A single small refresh can reuse the caller's connection.
			if (start == start_height && uint64_t{ start } + count > source_tip_height && fetches.empty ())
				fetches.push_back ({ start, count, index, std::async (std::launch::deferred, std::move (fetch)) });
			else
				fetches.push_back ({ start, count, index, workers[index]->submit (std::move (fetch)) });
			++source.outstanding;
			next_fetch += count;
		}
		// Collect any finished request so its worker can immediately take
		// another range. Validation and storage remain strictly height ordered.
		bool collected{};
		for (auto it = fetches.begin (); it != fetches.end ();)
		{
			auto const status = it->result.wait_for (std::chrono::milliseconds{ 0 });
			if (status == std::future_status::timeout)
			{
				++it;
				continue;
			}
			std::vector<uint8_t> raw;
			try
			{
				raw = it->result.get ();
			}
			catch (std::exception const &)
			{
				for (auto const & source : sources)
				{
					if (source.server == sources[it->source].server || source.batch < it->count)
						continue;
					try
					{
						auto const response = electrum_call (source.server, "blockchain.block.headers",
						"[" + std::to_string (it->start) + "," + std::to_string (it->count) + "]", config.fastcoin_bitcoin_spv_timeout_ms);
						auto decoded = decode_hex_bytes (electrum_string (response.get_child ("hex")), static_cast<size_t> (it->count) * 80);
						if (electrum_uint (response, "count") == it->count && decoded && decoded->size () == static_cast<size_t> (it->count) * 80)
						{
							raw = std::move (*decoded);
							break;
						}
					}
					catch (std::exception const &)
					{
					}
				}
				if (raw.empty ())
					throw;
			}
			completed.emplace (it->start, std::move (raw));
			--sources[it->source].outstanding;
			it = fetches.erase (it);
			collected = true;
		}
		auto ready = completed.find (start_height);
		if (ready == completed.end ())
		{
			if (!collected && !fetches.empty ())
				fetches.front ().result.wait_for (std::chrono::milliseconds{ 1 });
			if (fetches.empty () && completed.empty ())
				break;
			continue;
		}
		auto raw_headers = std::move (ready->second);
		completed.erase (ready);
		// Check the advertised final hash before publishing any part of this batch.
		if (uint64_t{ start_height } + raw_headers.size () / 80 == uint64_t{ source_tip_height } + 1)
		{
			nano::store::ledger::fastcoin_bitcoin_raw_header final_raw{};
			std::copy_n (raw_headers.end () - 80, 80, final_raw.begin ());
			if (nano::store::ledger::fastcoin_bitcoin_header_hash (final_raw) != source_tip_hash)
				throw std::runtime_error{ "Electrum tip did not match its downloaded Bitcoin headers" };
		}

		auto transaction = store.tx_begin_write ();
		uint32_t height = start_height;
		nano::bitcoin::hash_bytes previous_hash{};
		if (start_height > 0)
		{
			if (!previous_source_tip || previous_source_tip->height != start_height - 1)
				throw std::runtime_error{ "stored Bitcoin header source cursor is inconsistent" };
			previous_hash = previous_source_tip->hash;
			store.fastcoin_bitcoin_header.set_active (transaction, genesis, start_height - 1, previous_hash);
		}
		auto last_hash = previous_hash;
		nano::fastcoin::bitcoin_header_validation_cache validation_cache;
		try
		{
			for (size_t offset = 0; offset < raw_headers.size (); offset += 80)
			{
				nano::store::ledger::fastcoin_bitcoin_raw_header raw{};
				std::copy_n (raw_headers.begin () + offset, 80, raw.begin ());
				if (height == 0)
				{
					if (std::any_of (raw.begin () + 4, raw.begin () + 36, [] (uint8_t byte) { return byte != 0; }))
						throw std::runtime_error{ "Electrum returned an invalid Bitcoin genesis header" };
				}
				else if (!std::equal (previous_hash.begin (), previous_hash.end (), raw.begin () + 4))
				{
					throw std::runtime_error{ "Electrum returned a discontinuous Bitcoin header range" };
				}

				nano::store::ledger::fastcoin_bitcoin_header record{ genesis, {}, height, raw };
				// Validation persists the header with its chain work. Avoid writing
				// an unvalidated copy first and then rewriting it.
				if (nano::fastcoin::validate_raw_bitcoin_header (store, transaction, config.fastcoin_bitcoin_network, genesis, record, &validation_cache) != nano::fastcoin::bitcoin_header_result::valid)
					throw std::runtime_error{ "Electrum header failed independent Bitcoin consensus validation" };
				auto const & hash = record.hash;
				store.fastcoin_bitcoin_header.set_active (transaction, genesis, height, hash);
				previous_hash = hash;
				last_hash = hash;
				++height;
			}
		}
		catch (...)
		{
			// Write transactions commit on destruction. Publish the validated
			// prefix so the source cursor agrees with the committed indexes.
			if (height > start_height)
			{
				store.fastcoin_bitcoin_header.set_tip (transaction, genesis, { last_hash, height - 1 });
				store.fastcoin_bitcoin_header.set_source_tip (transaction, genesis, { last_hash, height - 1 });
			}
			throw;
		}
		if (height == 0)
			throw std::runtime_error{ "Electrum returned an empty Bitcoin header range" };
		store.fastcoin_bitcoin_header.set_tip (transaction, genesis, { last_hash, height - 1 });
		store.fastcoin_bitcoin_header.set_source_tip (transaction, genesis, { last_hash, height - 1 });
		previous_source_tip = nano::store::ledger::fastcoin_bitcoin_header_tip{ last_hash, height - 1 };
		start_height = height;
	}
	if (start_height > source_tip_height && previous_source_tip && previous_source_tip->hash != source_tip_hash)
		throw std::runtime_error{ "Electrum tip did not match its downloaded Bitcoin headers" };
}

nano::fastcoin::state_claim_verification_result nano::fastcoin::bitcoin_service::fetch_state_claim (
nano::account const & account, nano::link const & link, std::string const & revision,
std::optional<std::chrono::steady_clock::time_point> deadline, bool persist_evidence, bool require_stored_account)
{
	scoped_electrum_cache clients;
	state_claim_verification_result result{ claim_verification_status::not_yet_synced };
	(void)revision;
	if (config.fastcoin_bitcoin_spv_servers.empty ())
		return result;
	result.bitcoin_genesis = bitcoin_genesis (config.fastcoin_bitcoin_network);
	std::reverse_copy (link.bytes.begin (), link.bytes.end (), result.txid.begin ());
	{
		auto transaction = store.tx_begin_read ();
		for (auto const & evidence : store.fastcoin_bitcoin_evidence.get_all (transaction, result.bitcoin_genesis, result.txid))
		{
			nano::bitcoin::hash_bytes parsed_txid{};
			std::vector<bitcoin_transaction_output> outputs;
			if (!parse_bitcoin_transaction (evidence.raw_transaction, parsed_txid, outputs) || parsed_txid != result.txid)
				continue;
			if (!nano::fastcoin::has_valid_claim_outputs (outputs, account))
			{
				result.status = claim_verification_status::invalid;
				result.txid_commits_to_non_matching_outputs = true;
				return result;
			}
			auto const validation = nano::fastcoin::validate_bitcoin_evidence (store, transaction, result.bitcoin_genesis, evidence, config.fastcoin_bitcoin_required_confirmations);
			if (validation == nano::fastcoin::bitcoin_evidence_result::valid || validation == nano::fastcoin::bitcoin_evidence_result::immature)
			{
				result.status = validation == nano::fastcoin::bitcoin_evidence_result::valid ? claim_verification_status::valid : claim_verification_status::valid_immature;
				result.inclusion_height = evidence.inclusion_height;
				if (auto const tip = store.fastcoin_bitcoin_header.best_tip (transaction, result.bitcoin_genesis); tip && tip->height >= evidence.inclusion_height)
					result.confirmations = tip->height - evidence.inclusion_height + 1;
				return result;
			}
		}
	}
	for (auto const & server : config.fastcoin_bitcoin_spv_servers)
	{
		if (stop_requested.load () || (deadline && std::chrono::steady_clock::now () >= *deadline))
			return result;
		try
		{
			std::optional<std::vector<uint8_t>> raw_transaction;
			try
			{
				if (stop_requested.load ())
					return result;
				auto const verbose = electrum_call (server, "blockchain.transaction.get", "[" + json_quote (link.to_string ()) + ",true]", config.fastcoin_bitcoin_spv_timeout_ms, deadline);
				auto height = verbose.get_optional<uint32_t> ("height");
				if (!height)
				{
					if (auto const confirmations = verbose.get_optional<uint32_t> ("confirmations"); confirmations && *confirmations > 0)
					{
						// Verbose transaction replies include the containing block hash on
						// common Electrum implementations. Resolve it against our own
						// validated active chain and avoid a provider tip request per claim.
						if (auto const block_hash = verbose.get_optional<std::string> ("blockhash"))
						{
							if (auto decoded = decode_display_hash (*block_hash))
							{
								auto transaction = store.tx_begin_read ();
								auto const header = store.fastcoin_bitcoin_header.get (transaction, result.bitcoin_genesis, *decoded);
								if (header)
								{
									auto const active_hash = store.fastcoin_bitcoin_header.best_active_hash (transaction, result.bitcoin_genesis, header->height);
									if (active_hash && *active_hash == *decoded)
										height = header->height;
								}
							}
						}
						if (!height)
						{
							if (stop_requested.load ())
								return result;
							auto const tip = electrum_call (server, "blockchain.headers.subscribe", "[]", config.fastcoin_bitcoin_spv_timeout_ms, deadline);
							auto const tip_height = electrum_uint (tip, "height");
							if (*confirmations <= tip_height + 1)
								height = tip_height - *confirmations + 1;
						}
					}
				}
				if (height && *height > 0)
				{
					uint32_t confirmations{};
					auto const validation = persist_claim_evidence (account, link, *height, server, std::nullopt, deadline, persist_evidence, require_stored_account, &confirmations);
					if (validation == nano::fastcoin::bitcoin_evidence_result::invalid)
					{
						result.status = claim_verification_status::invalid;
						result.txid_commits_to_non_matching_outputs = true;
						return result;
					}
					result.status = validation == nano::fastcoin::bitcoin_evidence_result::valid ? claim_verification_status::valid : claim_verification_status::valid_immature;
					result.inclusion_height = *height;
					result.confirmations = confirmations;
					return result;
				}
			}
			catch (std::exception const &)
			{
				// Continue with the Electrum-compatible raw transaction and history lookups.
			}
			// Raw transaction bytes may prove that this txid cannot match the account
			// even when the provider does not support the optional verbose response.
			try
			{
				if (stop_requested.load ())
					return result;
				auto const raw_response = electrum_call (server, "blockchain.transaction.get", "[" + json_quote (link.to_string ()) + "]", config.fastcoin_bitcoin_spv_timeout_ms, deadline);
				auto const raw = decode_hex_bytes (electrum_string (raw_response), nano::store::ledger::fastcoin_bitcoin_evidence_view::max_raw_transaction_size);
				nano::bitcoin::hash_bytes parsed_txid{};
				std::vector<bitcoin_transaction_output> outputs;
				if (raw && parse_bitcoin_transaction (*raw, parsed_txid, outputs) && parsed_txid == result.txid)
				{
					raw_transaction = std::move (*raw);
					if (!nano::fastcoin::has_valid_claim_outputs (outputs, account))
					{
						result.status = claim_verification_status::invalid;
						result.txid_commits_to_non_matching_outputs = true;
						return result;
					}
				}
			}
			catch (std::exception const &)
			{
				// Continue with provider-supported transaction history and proof lookup.
			}
			for (auto const opcode : { uint8_t{ 0x00 }, uint8_t{ 0x6a } })
			{
				if (stop_requested.load () || (deadline && std::chrono::steady_clock::now () >= *deadline))
					return result;
				std::vector<uint8_t> script{ opcode, 0x20 };
				script.insert (script.end (), account.bytes.begin (), account.bytes.end ());
				auto const script_hash = nano::fastcoin::electrum_script_hash (script);
				auto const history = electrum_call (server, "blockchain.scripthash.get_history", "[" + json_quote (encode_hex (script_hash)) + "]", config.fastcoin_bitcoin_spv_timeout_ms, deadline);
				for (auto const & [_, item] : history)
				{
					if (stop_requested.load () || (deadline && std::chrono::steady_clock::now () >= *deadline))
						return result;
					if (item.get<std::string> ("tx_hash") != link.to_string ())
						continue;
					auto const height = item.get<int64_t> ("height");
					if (height <= 0 || static_cast<uint64_t> (height) > std::numeric_limits<uint32_t>::max ())
						continue;
					auto const inclusion_height = static_cast<uint32_t> (height);
					uint32_t confirmations{};
					auto const validation = persist_claim_evidence (account, link, inclusion_height, server, std::move (raw_transaction), deadline, persist_evidence, require_stored_account, &confirmations,
					&result.txid_commits_to_non_matching_outputs);
					if (validation == nano::fastcoin::bitcoin_evidence_result::invalid)
					{
						result.status = claim_verification_status::invalid;
						return result;
					}
					result.status = validation == nano::fastcoin::bitcoin_evidence_result::valid ? claim_verification_status::valid : claim_verification_status::valid_immature;
					result.inclusion_height = inclusion_height;
					result.confirmations = confirmations;
					return result;
				}
			}
		}
		catch (std::exception const & error)
		{
			logger.debug (nano::log::type::node, "Electrum provider {} could not fetch Bitcoin claim evidence for {}: {}; trying the next provider", server, link.to_string (), error.what ());
		}
	}
	return result;
}

nano::fastcoin::bitcoin_evidence_result nano::fastcoin::bitcoin_service::persist_claim_evidence (
nano::account const & account, nano::link const & link, uint32_t expected_height, std::string const & server, std::optional<std::vector<uint8_t>> raw_transaction,
std::optional<std::chrono::steady_clock::time_point> deadline, bool persist_evidence, bool require_stored_account, uint32_t * confirmations,
bool * txid_commits_to_non_matching_outputs)
{
	if (stop_requested.load ())
		throw std::runtime_error{ "Bitcoin claim lookup cancelled during node shutdown" };
	nano::bitcoin::hash_bytes txid{};
	std::reverse_copy (link.bytes.begin (), link.bytes.end (), txid.begin ());
	auto const genesis = bitcoin_genesis (config.fastcoin_bitcoin_network);
	{
		auto transaction = store.tx_begin_read ();
		for (auto const & evidence : store.fastcoin_bitcoin_evidence.get_all (transaction, genesis, txid))
		{
			nano::bitcoin::hash_bytes parsed_txid{};
			std::vector<bitcoin_transaction_output> outputs;
			if (!parse_bitcoin_transaction (evidence.raw_transaction, parsed_txid, outputs) || parsed_txid != txid)
				continue;
			if (!nano::fastcoin::has_valid_claim_outputs (outputs, account))
			{
				if (txid_commits_to_non_matching_outputs)
					*txid_commits_to_non_matching_outputs = true;
				continue;
			}
			auto const validation = nano::fastcoin::validate_bitcoin_evidence (store, transaction, genesis, evidence, config.fastcoin_bitcoin_required_confirmations);
			if (validation == nano::fastcoin::bitcoin_evidence_result::valid || validation == nano::fastcoin::bitcoin_evidence_result::immature)
			{
				if (confirmations)
					if (auto const tip = store.fastcoin_bitcoin_header.best_tip (transaction, genesis); tip && tip->height >= evidence.inclusion_height)
						*confirmations = tip->height - evidence.inclusion_height + 1;
				return validation;
			}
		}
	}
	if (txid_commits_to_non_matching_outputs && *txid_commits_to_non_matching_outputs)
		return nano::fastcoin::bitcoin_evidence_result::invalid;
	if (stop_requested.load ())
		throw std::runtime_error{ "Bitcoin claim lookup cancelled during node shutdown" };
	auto const proof = electrum_call (server, "blockchain.transaction.get_merkle", "[" + json_quote (link.to_string ()) + "," + std::to_string (expected_height) + "]", config.fastcoin_bitcoin_spv_timeout_ms, deadline);
	if (electrum_uint (proof, "block_height") != expected_height)
		throw std::runtime_error{ "Electrum returned a Merkle proof at a different height" };
	auto read_transaction = store.tx_begin_read ();
	auto const tip_hash = store.fastcoin_bitcoin_header.best_active_hash (read_transaction, genesis, expected_height);
	if (!tip_hash)
		throw std::runtime_error{ "Bitcoin proof header is not in the locally validated best chain" };
	if (!raw_transaction)
	{
		if (stop_requested.load ())
			throw std::runtime_error{ "Bitcoin claim lookup cancelled during node shutdown" };
		auto const raw_response = electrum_call (server, "blockchain.transaction.get", "[" + json_quote (link.to_string ()) + "]", config.fastcoin_bitcoin_spv_timeout_ms, deadline);
		raw_transaction = decode_hex_bytes (electrum_string (raw_response), nano::store::ledger::fastcoin_bitcoin_evidence_view::max_raw_transaction_size);
	}
	if (!raw_transaction)
		throw std::runtime_error{ "Electrum returned invalid raw Bitcoin transaction hex" };
	nano::bitcoin::hash_bytes parsed_txid{};
	std::vector<bitcoin_transaction_output> outputs;
	if (!parse_bitcoin_transaction (*raw_transaction, parsed_txid, outputs) || parsed_txid != txid)
		throw std::runtime_error{ "Electrum raw transaction does not match the requested Bitcoin txid" };
	if (!nano::fastcoin::has_valid_claim_outputs (outputs, account))
	{
		if (txid_commits_to_non_matching_outputs)
			*txid_commits_to_non_matching_outputs = true;
		return nano::fastcoin::bitcoin_evidence_result::invalid;
	}
	nano::store::ledger::fastcoin_bitcoin_evidence evidence;
	evidence.bitcoin_genesis = genesis;
	evidence.txid = txid;
	evidence.raw_transaction = std::move (*raw_transaction);
	evidence.inclusion_height = expected_height;
	evidence.inclusion_block_hash = *tip_hash;
	for (auto const & [_, item] : proof.get_child ("merkle"))
	{
		auto sibling = decode_display_hash (item.get_value<std::string> ());
		if (!sibling || evidence.merkle_branch.size () >= nano::store::ledger::fastcoin_bitcoin_evidence_view::max_merkle_branch_length)
			throw std::runtime_error{ "Electrum returned malformed or oversized Merkle branch data" };
		evidence.merkle_branch.push_back (*sibling);
	}
	evidence.transaction_position = electrum_uint (proof, "pos");
	auto validate_evidence = [this, &genesis, &evidence] (auto & transaction) {
		auto const validation = nano::fastcoin::validate_bitcoin_evidence (store, transaction, genesis, evidence, config.fastcoin_bitcoin_required_confirmations);
		if (validation == nano::fastcoin::bitcoin_evidence_result::invalid || validation == nano::fastcoin::bitcoin_evidence_result::missing_header
		|| validation == nano::fastcoin::bitcoin_evidence_result::inactive_chain)
			throw std::runtime_error{ "Electrum evidence failed independent transaction and Merkle validation" };
		return validation;
	};
	nano::fastcoin::bitcoin_evidence_result validation;
	if (persist_evidence)
	{
		auto transaction = store.tx_begin_write ();
		if (stop_requested.load () || (deadline && std::chrono::steady_clock::now () >= *deadline))
			throw std::runtime_error{ "Bitcoin claim persistence deadline expired" };
		validation = validate_evidence (transaction);
		if (confirmations)
			if (auto const tip = store.fastcoin_bitcoin_header.best_tip (transaction, genesis); tip && tip->height >= evidence.inclusion_height)
				*confirmations = tip->height - evidence.inclusion_height + 1;
		if (require_stored_account)
		{
			bool authorized = store.account.get (transaction, account).has_value ();
			if (!authorized)
				for (auto const & candidate : store.fastcoin_bitcoin_candidate.for_account_ids (transaction, genesis, account))
					if (candidate.has_account_announcement)
					{
						authorized = true;
						break;
					}
			if (!authorized)
				return validation;
		}
		store.fastcoin_bitcoin_evidence.put (transaction, evidence);
	}
	else
	{
		auto transaction = store.tx_begin_read ();
		validation = validate_evidence (transaction);
		if (confirmations)
			if (auto const tip = store.fastcoin_bitcoin_header.best_tip (transaction, genesis); tip && tip->height >= evidence.inclusion_height)
				*confirmations = tip->height - evidence.inclusion_height + 1;
	}
	if (!persist_evidence)
		return validation;
	std::function<void (nano::store::ledger::fastcoin_bitcoin_evidence const &)> broadcast;
	{
		std::lock_guard guard{ mutex };
		broadcast = evidence_broadcast_trigger;
	}
	if (broadcast)
		broadcast (evidence);
	return validation;
}

void nano::fastcoin::bitcoin_service::trim_claim_cache (std::size_t spare) const
{
	auto const capacity = std::max<std::size_t> (1, config.max_unchecked_blocks);
	while (claim_cache.size () + spare > capacity)
	{
		auto const & entry = claim_cache.at (claim_order.front ());
		if (entry.scheduled != scheduled_claims.end ())
			scheduled_claims.erase (entry.scheduled);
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
		condition.notify_all ();
	}
	else
	{
		claim_order.splice (claim_order.end (), claim_order, it->second.position);
	}
	auto & entry = it->second;
	if (is_verified_txid_mismatch (entry.result, key.second))
	{
		if (entry.scheduled != scheduled_claims.end ())
			scheduled_claims.erase (entry.scheduled);
		entry.scheduled = scheduled_claims.end ();
		return entry.result;
	}
	if (entry.view_epoch != view_epoch || view_revision.empty () || stop_requested.load ())
	{
		if (entry.scheduled == scheduled_claims.end () && !entry.in_flight)
		{
			entry.scheduled = scheduled_claims.emplace (clock::now (), key);
			condition.notify_all ();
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
		if (view_revision == revision && view_tip == tip)
			return;
		view_revision = std::move (revision);
		view_tip = std::move (tip);
		++view_epoch;
		revalidate = claim_revalidation_trigger;
	}
	condition.notify_all ();
	if (revalidate)
		revalidate ();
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
		scheduled_claims.erase (scheduled_claims.begin ());
		revision = view_revision;
		epoch = view_epoch;
		auto it = claim_cache.find (key);
		if (it == claim_cache.end ())
			return true;
		it->second.scheduled = scheduled_claims.end ();
		it->second.in_flight = true;
	}
	state_claim_verification_result result{ claim_verification_status::not_yet_synced };
	try
	{
		result = fetch_state_claim (key.first, key.second, revision);
	}
	catch (std::exception const & error)
	{
		logger.warn (nano::log::type::node, "Bitcoin evidence lookup for claim {} failed: {}", key.second.to_string (), error.what ());
	}
	std::function<void (nano::block_hash const &)> retry;
	auto const after = result.status;
	{
		std::lock_guard guard{ mutex };
		auto it = claim_cache.find (key);
		if (view_epoch != epoch || it == claim_cache.end ())
		{
			if (it != claim_cache.end ())
			{
				auto & entry = it->second;
				entry.in_flight = false;
				if (is_verified_txid_mismatch (result, key.second))
				{
					auto const already_rejected = is_verified_txid_mismatch (entry.result, key.second);
					entry.result = std::move (result);
					entry.view_epoch = view_epoch;
					if (entry.scheduled != scheduled_claims.end ())
						scheduled_claims.erase (entry.scheduled);
					entry.scheduled = scheduled_claims.end ();
					if (!already_rejected)
						retry = deferred_claim_trigger;
				}
				else if (is_verified_txid_mismatch (entry.result, key.second))
				{
					entry.view_epoch = view_epoch;
					if (entry.scheduled != scheduled_claims.end ())
						scheduled_claims.erase (entry.scheduled);
					entry.scheduled = scheduled_claims.end ();
				}
				else if (entry.scheduled == scheduled_claims.end ())
				{
					entry.scheduled = scheduled_claims.emplace (clock::now (), key);
				}
			}
			condition.notify_all ();
		}
		else
		{
			auto & entry = it->second;
			entry.in_flight = false;
			if (is_verified_txid_mismatch (entry.result, key.second) && !is_verified_txid_mismatch (result, key.second))
			{
				entry.view_epoch = view_epoch;
				if (entry.scheduled != scheduled_claims.end ())
					scheduled_claims.erase (entry.scheduled);
				entry.scheduled = scheduled_claims.end ();
				condition.notify_all ();
			}
			else
			{
				auto const before = entry.view_epoch == view_epoch ? entry.result.status : claim_verification_status::not_yet_synced;
				entry.result = std::move (result);
				entry.view_epoch = view_epoch;
				if (entry.scheduled != scheduled_claims.end ())
					scheduled_claims.erase (entry.scheduled);
				entry.scheduled = scheduled_claims.end ();
				if (after == claim_verification_status::not_yet_synced || after == claim_verification_status::valid_immature)
				{
					auto const delay = std::chrono::milliseconds{ 500 * std::min<std::uint32_t> (30, config.fastcoin_bitcoin_sync_interval_seconds) };
					entry.scheduled = scheduled_claims.emplace (clock::now () + delay, key);
				}
				condition.notify_all ();
				if (before != after)
					retry = deferred_claim_trigger;
			}
		}
	}
	if (retry)
		retry (key.second.as_block_hash ());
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

void nano::fastcoin::bitcoin_service::set_candidate_broadcast_trigger (std::function<void (nano::store::ledger::fastcoin_bitcoin_candidate const &)> trigger)
{
	std::lock_guard guard{ mutex };
	candidate_broadcast_trigger = std::move (trigger);
}

void nano::fastcoin::bitcoin_service::set_spend_alert_broadcast_trigger (
std::function<void (nano::bitcoin::hash_bytes const &, nano::bitcoin::hash_bytes const &, std::vector<uint8_t> const &)> trigger)
{
	std::lock_guard guard{ mutex };
	spend_alert_broadcast_trigger = std::move (trigger);
}

void nano::fastcoin::bitcoin_service::set_evidence_broadcast_trigger (std::function<void (nano::store::ledger::fastcoin_bitcoin_evidence const &)> trigger)
{
	std::lock_guard guard{ mutex };
	evidence_broadcast_trigger = std::move (trigger);
}

bool nano::fastcoin::bitcoin_service::is_synchronized () const
{
	std::lock_guard guard{ mutex };
	return !view_revision.empty ();
}

std::optional<uint32_t> nano::fastcoin::bitcoin_service::bitcoin_header_height () const
{
	auto transaction = store.tx_begin_read ();
	auto const tip = store.fastcoin_bitcoin_header.best_tip (transaction, bitcoin_genesis (config.fastcoin_bitcoin_network));
	return tip ? std::optional<uint32_t>{ tip->height } : std::nullopt;
}

nano::fastcoin::wallet_deposit_page nano::fastcoin::bitcoin_service::wallet_deposits (nano::account const & account, bool query_spv, std::size_t max_results,
bool include_raw_transactions, std::optional<std::chrono::steady_clock::time_point> deadline)
{
	scoped_electrum_cache clients;
	constexpr std::size_t max_history_entries{ 100'000 };
	if (query_spv && !deadline)
		deadline = std::chrono::steady_clock::now () + std::chrono::milliseconds{ config.fastcoin_bitcoin_spv_timeout_ms };
	wallet_deposit_page page;
	page.providers_available = !config.fastcoin_bitcoin_spv_servers.empty ();
	if (stop_requested.load ())
	{
		page.local_scan_complete = false;
		page.provider_scan_complete = false;
		return page;
	}
	auto deadline_expired = [&deadline] { return deadline && std::chrono::steady_clock::now () >= *deadline; };

	auto const genesis = bitcoin_genesis (config.fastcoin_bitcoin_network);
	struct candidate_order
	{
		int64_t height{};
		uint32_t evidence_height{};
		uint32_t evidence_position{};
		uint64_t history_order{};
		uint64_t first_seen{};
		bool account_claimed{};
	};
	std::map<nano::link, candidate_order> candidates;
	std::map<nano::link, nano::store::ledger::fastcoin_bitcoin_candidate> initial_peer_candidates;
	std::set<nano::link> provider_history_txids;
	bool provider_history_complete = query_spv && !config.fastcoin_bitcoin_spv_servers.empty ();
	bool account_persistence_authorized{};
	{
		auto transaction = store.tx_begin_read ();
		account_persistence_authorized = store.account.get (transaction, account).has_value ();
		if (!account_persistence_authorized)
		{
			for (auto const & candidate : store.fastcoin_bitcoin_candidate.for_account_ids (transaction, genesis, account))
				if (candidate.has_account_announcement)
				{
					account_persistence_authorized = true;
					break;
				}
		}
		if (auto const account_info = store.account.get (transaction, account))
		{
			auto hash = account_info->head;
			std::size_t traversed_account_blocks{};
			while (!hash.is_zero () && !stop_requested.load () && !deadline_expired () && traversed_account_blocks < max_history_entries)
			{
				++traversed_account_blocks;
				auto const block = store.block.get (transaction, hash);
				if (!block)
					break;
				if (auto const state = dynamic_cast<nano::state_block *> (block.get ()); state && store.fastcoin_outpoint.has_claim (transaction, hash) && !state->hashables.link.is_zero ())
				{
					nano::bitcoin::hash_bytes txid{};
					std::reverse_copy (state->hashables.link.bytes.begin (), state->hashables.link.bytes.end (), txid.begin ());
					auto const evidences = store.fastcoin_bitcoin_evidence.get_all (transaction, genesis, txid);
					auto const height = evidences.empty () ? int64_t{ 0 } : static_cast<int64_t> (std::max_element (evidences.begin (), evidences.end (), [] (auto const & lhs, auto const & rhs) {
						return lhs.inclusion_height < rhs.inclusion_height;
					})->inclusion_height);
					auto & candidate = candidates[state->hashables.link];
					candidate.height = std::max (candidate.height, height);
					candidate.account_claimed = true;
				}
				hash = block->previous ();
			}
			if (!hash.is_zero ())
				page.local_scan_complete = false;
		}
		for (auto const & candidate_id : store.fastcoin_bitcoin_candidate.for_account_ids (transaction, genesis, account))
		{
			if (stop_requested.load () || deadline_expired ())
				break;
			if (!account_persistence_authorized && !candidate_id.has_account_announcement)
				continue;
			auto const candidate = store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, candidate_id.txid);
			if (!candidate) continue;
			nano::link link;
			std::reverse_copy (candidate->txid.begin (), candidate->txid.end (), link.bytes.begin ());
			if (candidate->peer_received && candidate->account_announcement.empty ())
				initial_peer_candidates.emplace (link, *candidate);
			auto & known = candidates[link];
			known.height = std::max (known.height, static_cast<int64_t> (candidate->provider_height));
			known.first_seen = std::max (known.first_seen, candidate->first_seen);
		}
	}
	if (query_spv)
	{
		for (auto const & server : config.fastcoin_bitcoin_spv_servers)
		{
			for (auto const opcode : { uint8_t{ 0x00 }, uint8_t{ 0x6a } })
			{
				if (stop_requested.load () || (deadline && std::chrono::steady_clock::now () >= *deadline))
				{
					provider_history_complete = false;
					break;
				}
				try
				{
					std::vector<uint8_t> script{ opcode, 0x20 };
					script.insert (script.end (), account.bytes.begin (), account.bytes.end ());
					auto const script_hash = nano::fastcoin::electrum_script_hash (script);
					auto const history = electrum_call (server, "blockchain.scripthash.get_history", "[\"" + encode_hex (script_hash) + "\"]", config.fastcoin_bitcoin_spv_timeout_ms, deadline);
					page.providers_available = true;
					uint64_t history_order{};
					for (auto const & [_, item] : history)
					{
						if (stop_requested.load () || deadline_expired ())
						{
							provider_history_complete = false;
							break;
						}
						auto const txid_text = item.get<std::string> ("tx_hash");
						auto const height = item.get<int64_t> ("height"); // Electrum uses zero/negative heights for mempool transactions.
						nano::link txid;
						if (txid_text.size () != 64 || txid.decode_hex (txid_text) || txid.is_zero ())
						{
							provider_history_complete = false;
							continue;
						}
						if (!candidates.contains (txid) && candidates.size () >= max_history_entries)
						{
							provider_history_complete = false;
							break;
						}
						auto & known = candidates[txid];
						known.height = height; // Replace stale cached hints, including when a reorg moves a tx back to the mempool.
						known.history_order = std::max (known.history_order, ++history_order);
						provider_history_txids.insert (txid);
					}
				}
				catch (std::exception const & error)
				{
					provider_history_complete = false;
					logger.debug (nano::log::type::node, "Bitcoin deposit script history lookup failed for SPV provider {}: {}", server, error.what ());
				}
			}
			if (stop_requested.load () || deadline_expired ())
			{
				if (deadline_expired ())
					provider_history_complete = false;
				break;
			}
		}
	}
	if (deadline_expired ())
	{
		page.local_scan_complete = false;
		page.provider_scan_complete = false;
	}
	page.provider_scan_complete = provider_history_complete && !deadline_expired ();
	if (stop_requested.load ())
	{
		page.local_scan_complete = false;
		page.provider_scan_complete = false;
	}
	if (candidates.empty ())
		return page;
	std::set<nano::link> retained_evidence_txids;
	{
		auto transaction = store.tx_begin_read ();
		for (auto & [link, ordering] : candidates)
		{
			if (stop_requested.load () || deadline_expired ())
				break;
			nano::bitcoin::hash_bytes txid{};
			std::reverse_copy (link.bytes.begin (), link.bytes.end (), txid.begin ());
			for (auto const & evidence : store.fastcoin_bitcoin_evidence.get_all (transaction, genesis, txid))
			{
				auto const result = nano::fastcoin::validate_bitcoin_evidence (store, transaction, genesis, evidence, config.fastcoin_bitcoin_required_confirmations);
				if (result == nano::fastcoin::bitcoin_evidence_result::valid || result == nano::fastcoin::bitcoin_evidence_result::immature)
				{
					retained_evidence_txids.insert (link);
					if (evidence.inclusion_height > ordering.evidence_height
					|| (evidence.inclusion_height == ordering.evidence_height && evidence.transaction_position > ordering.evidence_position))
					{
						ordering.evidence_height = evidence.inclusion_height;
						ordering.evidence_position = evidence.transaction_position;
					}
				}
			}
		}
	}
	if (account_persistence_authorized && provider_history_complete && !stop_requested.load () && !deadline_expired ())
	{
		auto write_transaction = store.tx_begin_write ();
		if (deadline_expired () || stop_requested.load ())
		{
			page.local_scan_complete = false;
			page.provider_scan_complete = false;
		}
		else
		{
		bool authorized_now = store.account.get (write_transaction, account).has_value ();
		if (!authorized_now)
			for (auto const & candidate : store.fastcoin_bitcoin_candidate.for_account_ids (write_transaction, genesis, account))
				if (candidate.has_account_announcement)
				{
					authorized_now = true;
					break;
				}
		if (authorized_now)
		{
			for (auto const & candidate_id : store.fastcoin_bitcoin_candidate.for_account_ids (write_transaction, genesis, account))
			{
				if (stop_requested.load () || deadline_expired ())
					break;
				auto const candidate = store.fastcoin_bitcoin_candidate.get (write_transaction, genesis, account, candidate_id.txid);
				if (!candidate || !candidate->peer_received || !candidate->account_announcement.empty ())
					continue;
				nano::link txid;
				std::reverse_copy (candidate->txid.begin (), candidate->txid.end (), txid.bytes.begin ());
				auto const order = candidates.find (txid);
				if (provider_history_txids.contains (txid) || retained_evidence_txids.contains (txid) || (order != candidates.end () && order->second.account_claimed))
					continue;
				auto const snapshot = initial_peer_candidates.find (txid);
				if (snapshot == initial_peer_candidates.end ())
					continue;
				auto const current = store.fastcoin_bitcoin_candidate.get (write_transaction, genesis, account, candidate->txid);
				if (!current || !current->peer_received || !current->account_announcement.empty ()
				|| current->last_seen != snapshot->second.last_seen || current->first_seen != snapshot->second.first_seen
				|| current->provider_height != snapshot->second.provider_height || current->raw_transaction != snapshot->second.raw_transaction)
					continue;
				bool active_evidence = false;
				for (auto const & evidence : store.fastcoin_bitcoin_evidence.get_all (write_transaction, genesis, candidate->txid))
				{
					auto const result = nano::fastcoin::validate_bitcoin_evidence (store, write_transaction, genesis, evidence, config.fastcoin_bitcoin_required_confirmations);
					if (result == nano::fastcoin::bitcoin_evidence_result::valid || result == nano::fastcoin::bitcoin_evidence_result::immature)
					{
						active_evidence = true;
						break;
					}
				}
				if (!active_evidence)
				{
					store.fastcoin_bitcoin_candidate.del (write_transaction, genesis, account, candidate->txid);
					candidates.erase (txid);
				}
			}
		}
		}
		write_transaction.commit ();
	}

	std::vector<std::pair<nano::link, candidate_order>> ordered{ candidates.begin (), candidates.end () };
	if (ordered.size () > max_results)
		page.local_scan_complete = false;
	auto effective_height = [] (candidate_order const & value) {
		return value.evidence_height != 0 ? static_cast<int64_t> (value.evidence_height) : value.height;
	};
	std::sort (ordered.begin (), ordered.end (), [&effective_height] (auto const & lhs, auto const & rhs) {
		if (lhs.second.account_claimed != rhs.second.account_claimed)
			return !lhs.second.account_claimed;
		auto const lhs_height = effective_height (lhs.second);
		auto const rhs_height = effective_height (rhs.second);
		if ((lhs_height <= 0) != (rhs_height <= 0))
			return lhs_height <= 0;
		if (lhs_height != rhs_height)
			return lhs_height > rhs_height;
		if (lhs.second.evidence_position != rhs.second.evidence_position)
			return lhs.second.evidence_position > rhs.second.evidence_position;
		if (lhs.second.history_order != rhs.second.history_order)
			return lhs.second.history_order > rhs.second.history_order;
		if (lhs.second.first_seen != rhs.second.first_seen)
			return lhs.second.first_seen > rhs.second.first_seen;
		return lhs.first > rhs.first;
	});

	auto const tip = bitcoin_header_height ();
	nano::fastcoin::stored_bitcoin_claim_verifier local_verifier{ store, config.fastcoin_bitcoin_network, config.fastcoin_bitcoin_required_confirmations };
	if (query_spv && ordered.size () > max_results)
		page.provider_scan_complete = false;
	std::size_t attempts{};
	for (auto const & [txid, ordering] : ordered)
	{
		if (stop_requested.load () || attempts >= max_results)
			break;
		++attempts;
		auto const hinted_height = ordering.height;
		auto const hint = candidates.find (txid);
		nano::bitcoin::hash_bytes expected_txid{};
		std::reverse_copy (txid.bytes.begin (), txid.bytes.end (), expected_txid.begin ());
		std::optional<std::vector<uint8_t>> raw;
		{
			auto transaction = store.tx_begin_read ();
			auto const evidences = store.fastcoin_bitcoin_evidence.get_all (transaction, genesis, expected_txid);
			if (!evidences.empty ())
				raw = evidences.front ().raw_transaction;
			else if (auto const candidate = store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, expected_txid))
				raw = candidate->raw_transaction;
		}
		// Provider history shares the request deadline, but cached transaction
		// evidence is local data and remains useful after a provider times out.
		// Continue materializing those deposits while reporting both scans as
		// incomplete; only skip candidates that would need another remote fetch.
		if (deadline_expired ())
		{
			page.local_scan_complete = false;
			page.provider_scan_complete = false;
			if (!raw)
				continue;
		}
		if (query_spv && !deadline_expired ())
			for (auto const & server : config.fastcoin_bitcoin_spv_servers)
			{
				if (stop_requested.load () || (deadline && std::chrono::steady_clock::now () >= *deadline))
				{
					page.provider_scan_complete = false;
					break;
				}
				if (raw)
					break;
				try
				{
					auto const response = electrum_call (server, "blockchain.transaction.get", "[\"" + txid.to_string () + "\"]", config.fastcoin_bitcoin_spv_timeout_ms, deadline);
					auto candidate_raw = decode_hex_bytes (
					electrum_string (response), nano::store::ledger::fastcoin_bitcoin_evidence_view::max_raw_transaction_size);
					if (!candidate_raw)
						continue;
					nano::bitcoin::hash_bytes candidate_txid{};
					std::vector<nano::fastcoin::bitcoin_transaction_output> candidate_outputs;
					if (!nano::fastcoin::parse_bitcoin_transaction (*candidate_raw, candidate_txid, candidate_outputs)
					|| candidate_txid != expected_txid)
						continue;
					raw = std::move (candidate_raw);
					break;
				}
				catch (std::exception const &)
				{
				}
			}
		if (!raw)
		{
			if (query_spv && provider_history_txids.contains (txid))
				page.provider_scan_complete = false;
			continue;
		}
		nano::bitcoin::hash_bytes parsed_txid{};
		std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
		if (!nano::fastcoin::parse_bitcoin_transaction (*raw, parsed_txid, outputs))
		{
			if (query_spv && provider_history_txids.contains (txid))
				page.provider_scan_complete = false;
			continue;
		}
		if (parsed_txid != expected_txid)
		{
			if (query_spv && provider_history_txids.contains (txid))
				page.provider_scan_complete = false;
			continue;
		}
		if (!nano::fastcoin::has_valid_claim_outputs (outputs, account))
		{
			// Candidate rows are account-specific. Ignore stale rows here; startup
			// cleanup removes them when the store is writable.
			continue;
		}
		wallet_deposit deposit;
		deposit.txid = txid;
		auto const effective_inclusion_height = ordering.evidence_height > 0 ? ordering.evidence_height : hinted_height;
		deposit.provider_reports_confirmed = effective_inclusion_height > 0;
		deposit.provider_height = effective_inclusion_height > 0 && static_cast<uint64_t> (effective_inclusion_height) <= std::numeric_limits<uint32_t>::max () ? static_cast<uint32_t> (effective_inclusion_height) : 0;
		deposit.provider_transaction_position = ordering.evidence_position;
		deposit.provider_history_order = ordering.history_order;
		deposit.first_seen = ordering.first_seen;
		{
			auto transaction = store.tx_begin_read ();
			for (std::size_t output_index = 0; output_index < outputs.size (); ++output_index)
			{
				auto const & output = outputs[output_index];
				if (output.satoshis == 0 || !nano::fastcoin::matches_burn_script (output.script, account))
					continue;
				++deposit.output_count;
				auto const script_type = output.script.front () == 0x00 ? "OP_0" : "OP_RETURN";
				deposit.satoshis += output.satoshis;
				nano::store::ledger::fastcoin_outpoint_key outpoint{ genesis, {}, static_cast<uint32_t> (output_index) };
				std::reverse_copy (txid.bytes.begin (), txid.bytes.end (), outpoint.txid.begin ());
				bool const claimed = store.fastcoin_outpoint.exists (transaction, outpoint);
				if (claimed)
					++deposit.claimed_output_count;
				else
					deposit.unclaimed_satoshis += output.satoshis;
				deposit.outputs.push_back ({ static_cast<uint32_t> (output_index), output.satoshis, claimed, script_type });
			}
		}
		if (deposit.output_count == 0)
			continue;
		deposit.claim_eligible = true;
		if (deadline && std::chrono::steady_clock::now () >= *deadline)
			page.provider_scan_complete = false;

		auto verified = local_verifier.verify_state_claim (account, txid);
		if (verified.status == nano::fastcoin::claim_verification_status::not_yet_synced && query_spv && hinted_height > 0 && hint != candidates.end () && !config.fastcoin_bitcoin_spv_servers.empty ()
		&& (!deadline || std::chrono::steady_clock::now () < *deadline))
		{
			try
			{
				auto const provider_verified = fetch_state_claim (account, txid, {}, deadline, account_persistence_authorized, true);
				if (provider_verified.status == nano::fastcoin::claim_verification_status::valid
				|| provider_verified.status == nano::fastcoin::claim_verification_status::valid_immature)
					verified = provider_verified;
			}
			catch (std::exception const &)
			{
			}
		}
		deposit.proof_verified = verified.status == nano::fastcoin::claim_verification_status::valid
		|| verified.status == nano::fastcoin::claim_verification_status::valid_immature;
		deposit.mature = verified.status == nano::fastcoin::claim_verification_status::valid;
		if (deposit.proof_verified && verified.inclusion_height != 0)
		{
			deposit.provider_height = verified.inclusion_height;
			deposit.confirmations = verified.confirmations;
		}
		else if (deposit.proof_verified)
		{
			auto transaction = store.tx_begin_read ();
			for (auto const & evidence : store.fastcoin_bitcoin_evidence.get_all (transaction, genesis, expected_txid))
			{
				if (stop_requested.load ())
					break;
				auto const validation = nano::fastcoin::validate_bitcoin_evidence (store, transaction, genesis, evidence, config.fastcoin_bitcoin_required_confirmations);
				if ((validation == nano::fastcoin::bitcoin_evidence_result::valid || validation == nano::fastcoin::bitcoin_evidence_result::immature)
				&& tip && *tip >= evidence.inclusion_height)
				{
					deposit.provider_reports_confirmed = true;
					deposit.provider_height = evidence.inclusion_height;
					deposit.provider_transaction_position = evidence.transaction_position;
					deposit.confirmations = *tip - evidence.inclusion_height + 1;
					break;
				}
			}
		}
		else if (hinted_height <= 0)
		{
			deposit.confirmations = 0;
		}
		if (account_persistence_authorized && query_spv && provider_history_txids.contains (txid)
		&& !deadline_expired () && !stop_requested.load ())
		{
			auto transaction = store.tx_begin_write ();
			if (deadline_expired () || stop_requested.load ())
			{
				page.local_scan_complete = false;
				page.provider_scan_complete = false;
			}
			else
			{
			bool account_exists = store.account.get (transaction, account).has_value ();
			std::vector<uint8_t> account_announcement;
			if (!account_exists)
			{
				for (auto const & existing : store.fastcoin_bitcoin_candidate.for_account_ids (transaction, genesis, account))
					if (existing.has_account_announcement)
					{
						if (auto candidate = store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, existing.txid))
							account_announcement = candidate->account_announcement;
						break;
					}
			}
			if (account_exists || !account_announcement.empty ())
			{
				nano::store::ledger::fastcoin_bitcoin_candidate candidate;
				candidate.txid = expected_txid;
				if (auto const existing = store.fastcoin_bitcoin_candidate.get (transaction, genesis, account, candidate.txid))
					candidate = *existing;
				candidate.bitcoin_genesis = genesis;
				candidate.account = account;
				candidate.raw_transaction = *raw;
				candidate.provider_height = deposit.provider_height;
				candidate.account_announcement = account_exists ? std::vector<uint8_t>{} : account_announcement;
				if (candidate.first_seen == 0)
					candidate.first_seen = nano::seconds_since_epoch ();
				store.fastcoin_bitcoin_candidate.put (transaction, candidate, max_persisted_bitcoin_candidates);
				if (account_exists)
					store.fastcoin_bitcoin_candidate.clear_account_announcement (transaction, genesis, account);
			}
			transaction.commit ();
			}
		}
		if (include_raw_transactions)
			deposit.raw_transaction = *raw;
		page.deposits.push_back (std::move (deposit));
	}
	if (deadline_expired ())
	{
		page.local_scan_complete = false;
		page.provider_scan_complete = false;
	}
	if (stop_requested.load ())
	{
		page.local_scan_complete = false;
		page.provider_scan_complete = false;
	}
	if (deadline_expired ())
		page.provider_scan_complete = false;
	return page;
}
