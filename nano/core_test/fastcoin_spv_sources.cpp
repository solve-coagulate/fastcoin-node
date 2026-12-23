// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/lib/blocks.hpp>
#include <nano/lib/files.hpp>
#include <nano/lib/keypair.hpp>
#include <nano/lib/stats.hpp>
#include <nano/messages/asc_pull.hpp>
#include <nano/node/block_processor.hpp>
#include <nano/node/bootstrap/bootstrap_service.hpp>
#include <nano/node/fastcoin_bitcoin_service.hpp>
#include <nano/node/fastcoin_bitcoin_validation.hpp>
#include <nano/node/network.hpp>
#include <nano/node/node.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/node/transport/fake.hpp>
#include <nano/secure/account_info.hpp>
#include <nano/secure/fastcoin_amount.hpp>
#include <nano/secure/ledger.hpp>
#include <nano/secure/ledger_set_any.hpp>
#include <nano/store/ledger/account.hpp>
#include <nano/store/ledger/block.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_evidence.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_header.hpp>
#include <nano/store/ledger_store.hpp>
#include <nano/test_common/system.hpp>
#include <nano/test_common/testutil.hpp>

#include <gtest/gtest.h>

#include <boost/asio.hpp>
#include <boost/property_tree/json_parser.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <span>
#include <sstream>
#include <thread>

#include <cryptopp/sha.h>

using namespace std::chrono_literals;

namespace
{
std::array<uint8_t, 80> regtest_genesis_raw ()
{
	std::array<uint8_t, 80> raw{};
	raw[0] = 1;
	nano::uint256_union merkle_root;
	EXPECT_FALSE (merkle_root.decode_hex ("4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"));
	std::reverse_copy (merkle_root.bytes.begin (), merkle_root.bytes.end (), raw.begin () + 36);
	uint32_t const time{ 1'296'688'602 };
	uint32_t const bits{ 0x207fffff };
	uint32_t const nonce{ 2 };
	for (size_t i = 0; i < 4; ++i)
	{
		raw[68 + i] = static_cast<uint8_t> (time >> (i * 8));
		raw[72 + i] = static_cast<uint8_t> (bits >> (i * 8));
		raw[76 + i] = static_cast<uint8_t> (nonce >> (i * 8));
	}
	return raw;
}

std::string hex (std::span<uint8_t const> bytes)
{
	static constexpr char digits[] = "0123456789abcdef";
	std::string result;
	for (auto byte : bytes)
	{
		result.push_back (digits[byte >> 4]);
		result.push_back (digits[byte & 15]);
	}
	return result;
}

void write_le32 (uint8_t * destination, uint32_t value)
{
	for (size_t i = 0; i < 4; ++i)
		destination[i] = static_cast<uint8_t> (value >> (i * 8));
}

bool meets_regtest_pow (nano::bitcoin::hash_bytes const & hash)
{
	// Regtest's 0x207fffff target: 0x7fffff followed by 29 zero bytes.
	for (size_t i = hash.size (); i > 0; --i)
	{
		auto const index = i - 1;
		auto const target_byte = index == 31 ? uint8_t{ 0x7f } : index >= 29 ? uint8_t{ 0xff }
																			 : uint8_t{ 0 };
		if (hash[index] != target_byte)
			return hash[index] < target_byte;
	}
	return true;
}

std::array<uint8_t, 80> regtest_header_for_txid (nano::bitcoin::hash_bytes const & txid)
{
	auto raw = regtest_genesis_raw ();
	auto const parent = nano::store::ledger::fastcoin_bitcoin_header_hash (raw);
	raw[0] = 4;
	std::fill (raw.begin () + 1, raw.begin () + 4, 0);
	std::copy (parent.begin (), parent.end (), raw.begin () + 4);
	std::copy (txid.begin (), txid.end (), raw.begin () + 36);
	write_le32 (raw.data () + 68, 1'296'689'202);
	write_le32 (raw.data () + 72, 0x207fffff);
	for (uint32_t nonce = 0; nonce < 1'000'000; ++nonce)
	{
		write_le32 (raw.data () + 76, nonce);
		if (meets_regtest_pow (nano::store::ledger::fastcoin_bitcoin_header_hash (raw)))
			return raw;
	}
	throw std::runtime_error{ "failed to mine a regtest header for the SPV fixture" };
}

void write_le64 (std::vector<uint8_t> & destination, uint64_t value)
{
	for (size_t i = 0; i < 8; ++i)
		destination.push_back (static_cast<uint8_t> (value >> (i * 8)));
}

std::vector<uint8_t> make_burn_transaction (nano::account const & account, uint64_t satoshis)
{
	std::vector<uint8_t> raw{ 2, 0, 0, 0, 1 };
	raw.insert (raw.end (), 32, 0);
	raw.insert (raw.end (), { 0xff, 0xff, 0xff, 0xff, 0, 0xff, 0xff, 0xff, 0xff, 1 });
	write_le64 (raw, satoshis);
	raw.push_back (34);
	raw.push_back (0);
	raw.push_back (32);
	raw.insert (raw.end (), account.bytes.begin (), account.bytes.end ());
	raw.insert (raw.end (), { 0, 0, 0, 0 });
	return raw;
}

nano::messages::asc_pull_ack::blocks_random_evidence_payload candidate_gossip_chunk (
nano::bitcoin::hash_bytes const & genesis, nano::bitcoin::hash_bytes const & txid, std::vector<uint8_t> const & raw, uint32_t offset, uint32_t length, uint8_t kind = 1)
{
	std::vector<uint8_t> record;
	nano::vectorstream stream{ record };
	nano::write (stream, uint8_t{ 1 }); // Original gossip envelope remains in use for kinds 1-3.
	nano::write (stream, kind);
	nano::write (stream, genesis);
	nano::write (stream, txid);
	nano::write (stream, nano::bitcoin::hash_bytes{}); // No inclusion block for a raw candidate
	nano::write_big_endian (stream, static_cast<uint32_t> (raw.size ()));
	nano::write_big_endian (stream, offset);
	auto const written = stream.sputn (raw.data () + offset, length);
	release_assert (written == length);
	release_assert (stream.pubsync () == 0);
	nano::messages::asc_pull_ack::blocks_random_evidence_payload result;
	result.evidence_records.push_back (std::move (record));
	return result;
}

std::vector<uint8_t> make_witness_spend (nano::bitcoin::hash_bytes const & parent_txid, uint32_t output_index, std::vector<uint8_t> const & witness_script)
{
	std::vector<uint8_t> raw{ 2, 0, 0, 0, 0, 1, 1 };
	raw.insert (raw.end (), parent_txid.begin (), parent_txid.end ());
	for (size_t i = 0; i < 4; ++i)
		raw.push_back (static_cast<uint8_t> (output_index >> (i * 8)));
	raw.insert (raw.end (), { 0, 0xff, 0xff, 0xff, 0xff }); // empty scriptSig, final sequence
	raw.push_back (1); // one zero-value OP_RETURN output
	write_le64 (raw, 0);
	raw.insert (raw.end (), { 1, 0x6a });
	raw.insert (raw.end (), { 1, static_cast<uint8_t> (witness_script.size ()) });
	raw.insert (raw.end (), witness_script.begin (), witness_script.end ());
	raw.insert (raw.end (), { 0, 0, 0, 0 });
	return raw;
}

nano::messages::asc_pull_ack::blocks_random_evidence_payload evidence_gossip_message (nano::store::ledger::fastcoin_bitcoin_evidence const & evidence)
{
	std::vector<uint8_t> body;
	nano::vectorstream body_stream{ body };
	nano::write (body_stream, uint8_t{ 1 });
	nano::write (body_stream, evidence.bitcoin_genesis);
	nano::write (body_stream, evidence.txid);
	nano::write_big_endian (body_stream, static_cast<uint32_t> (evidence.raw_transaction.size ()));
	nano::write (body_stream, evidence.raw_transaction);
	nano::write_big_endian (body_stream, evidence.inclusion_height);
	nano::write (body_stream, evidence.inclusion_block_hash);
	nano::write (body_stream, static_cast<uint8_t> (evidence.merkle_branch.size ()));
	for (auto const & hash : evidence.merkle_branch)
		nano::write (body_stream, hash);
	nano::write_big_endian (body_stream, evidence.transaction_position);
	release_assert (body_stream.pubsync () == 0);

	nano::messages::asc_pull_ack::blocks_random_evidence_payload result;
	constexpr auto page_size = nano::messages::asc_pull_ack::blocks_random_evidence_payload::evidence_page_size;
	for (std::size_t offset = 0; offset < body.size (); offset += page_size)
	{
		std::vector<uint8_t> record;
		nano::vectorstream record_stream{ record };
		nano::write (record_stream, uint8_t{ 1 });
		nano::write (record_stream, uint8_t{ 2 });
		nano::write (record_stream, evidence.bitcoin_genesis);
		nano::write (record_stream, evidence.txid);
		nano::write (record_stream, evidence.inclusion_block_hash);
		nano::write_big_endian (record_stream, static_cast<uint32_t> (body.size ()));
		nano::write_big_endian (record_stream, static_cast<uint32_t> (offset));
		record_stream.sputn (body.data () + offset, std::min (page_size, body.size () - offset));
		release_assert (record_stream.pubsync () == 0);
		result.evidence_records.push_back (std::move (record));
	}
	return result;
}

class electrum_fixture
{
public:
	explicit electrum_fixture (bool expect_claim_lookup_a = false) :
		acceptor{ io, { boost::asio::ip::make_address ("127.0.0.1"), 0 } },
		expect_claim_lookup{ expect_claim_lookup_a }
	{
		acceptor.non_blocking (true);
		worker = std::thread{ [this] { serve (); } };
	}

	~electrum_fixture ()
	{
		stopping = true;
		boost::system::error_code ignored;
		acceptor.cancel (ignored);
		acceptor.close (ignored);
		if (worker.joinable ())
			worker.join ();
	}

	uint16_t port () const
	{
		return acceptor.local_endpoint ().port ();
	}

	uint32_t connection_count () const
	{
		return connections.load ();
	}

	uint32_t claim_lookup_count () const
	{
		return claim_lookups.load ();
	}

	void rethrow ()
	{
		if (worker.joinable ())
			worker.join ();
		if (error)
			std::rethrow_exception (error);
	}

private:
	static std::string read_line (boost::asio::ip::tcp::socket & socket, std::string & incoming)
	{
		auto const deadline = std::chrono::steady_clock::now () + 2s;
		std::array<char, 4096> chunk{};
		while (std::chrono::steady_clock::now () < deadline)
		{
			if (auto const newline = incoming.find ('\n'); newline != std::string::npos)
			{
				auto line = incoming.substr (0, newline);
				incoming.erase (0, newline + 1);
				return line;
			}
			boost::system::error_code ec;
			auto const available = socket.available (ec);
			if (ec)
				throw boost::system::system_error{ ec };
			if (available == 0)
			{
				std::this_thread::sleep_for (1ms);
				continue;
			}
			auto const size = socket.read_some (boost::asio::buffer (chunk), ec);
			if (ec)
				throw boost::system::system_error{ ec };
			incoming.append (chunk.data (), size);
		}
		throw std::runtime_error{ "timed out waiting for Electrum request on persistent connection" };
	}

	void serve ()
	{
		try
		{
			auto const raw = regtest_genesis_raw ();
			auto const raw_hex = hex (raw);
			boost::asio::ip::tcp::socket socket{ io };
			boost::system::error_code accept_error;
			// Node construction can take several seconds with debug RocksDB builds.
			auto const deadline = std::chrono::steady_clock::now () + 60s;
			while (!stopping && std::chrono::steady_clock::now () < deadline)
			{
				acceptor.accept (socket, accept_error);
				if (!accept_error)
					break;
				if (accept_error != boost::asio::error::would_block && accept_error != boost::asio::error::try_again)
					throw boost::system::system_error{ accept_error };
				std::this_thread::sleep_for (1ms);
			}
			if (stopping)
				return;
			if (accept_error)
				throw std::runtime_error{ "timed out waiting for Electrum provider connection" };
			++connections;
			std::string incoming;
			auto const version_request = read_line (socket, incoming);
			if (version_request.find ("\"method\":\"server.version\"") == std::string::npos
			|| version_request.find ("\"params\":[\"Fastcoin-Nano\",\"1.4\"]") == std::string::npos)
				throw std::runtime_error{ "Electrum client did not send the required version handshake" };
			std::istringstream version_stream{ version_request };
			boost::property_tree::ptree version;
			boost::property_tree::read_json (version_stream, version);
			std::string const version_response{ "{\"id\":" + version.get<std::string> ("id") + ",\"result\":[\"test\",\"1.4\"]}\n" };
			boost::asio::write (socket, boost::asio::buffer (version_response));
			for (unsigned request_index = 0; request_index < 2; ++request_index)
			{
				auto const request_line = read_line (socket, incoming);
				std::istringstream request_stream{ request_line };
				boost::property_tree::ptree request;
				boost::property_tree::read_json (request_stream, request);
				auto const method = request.get<std::string> ("method");
				auto const request_id = request.get<std::string> ("id");
				std::string response;
				if (method == "blockchain.headers.subscribe")
				{
					if (request_line.find ("\"params\":[]") == std::string::npos)
						throw std::runtime_error{ "Electrum header subscription parameters were not an empty array" };
					response = "{\"id\":" + request_id + ",\"result\":{\"height\":0,\"hex\":\"" + raw_hex + "\"}}\n";
				}
				else
				{
					if (method != "blockchain.block.headers" || request_line.find ("\"params\":[0,1]") == std::string::npos)
						throw std::runtime_error{ "Electrum header batch request parameters were malformed" };
					response = "{\"id\":" + request_id + ",\"result\":{\"count\":1,\"hex\":\"" + raw_hex + "\",\"max\":2016}}\n";
				}
				boost::asio::write (socket, boost::asio::buffer (response));
			}
			if (expect_claim_lookup)
			{
				boost::asio::ip::tcp::socket claim_socket{ io };
				boost::system::error_code claim_accept_error;
				auto const claim_deadline = std::chrono::steady_clock::now () + 60s;
				while (!stopping && std::chrono::steady_clock::now () < claim_deadline)
				{
					acceptor.accept (claim_socket, claim_accept_error);
					if (!claim_accept_error)
						break;
					if (claim_accept_error != boost::asio::error::would_block && claim_accept_error != boost::asio::error::try_again)
						throw boost::system::system_error{ claim_accept_error };
					std::this_thread::sleep_for (1ms);
				}
				if (claim_accept_error)
					throw std::runtime_error{ "timed out waiting for historical claim SPV lookup" };
				++connections;
				std::string claim_incoming;
				auto const claim_version_request = read_line (claim_socket, claim_incoming);
				std::istringstream claim_version_stream{ claim_version_request };
				boost::property_tree::ptree claim_version;
				boost::property_tree::read_json (claim_version_stream, claim_version);
				auto const claim_version_id = claim_version.get<std::string> ("id");
				boost::asio::write (claim_socket, boost::asio::buffer ("{\"id\":" + claim_version_id + ",\"result\":[\"test\",\"1.4\"]}\n"));
				auto const lookup_request = read_line (claim_socket, claim_incoming);
				std::istringstream lookup_stream{ lookup_request };
				boost::property_tree::ptree lookup;
				boost::property_tree::read_json (lookup_stream, lookup);
				if (lookup.get<std::string> ("method") != "blockchain.transaction.get")
					throw std::runtime_error{ "expected historical Bitcoin transaction lookup" };
				++claim_lookups;
				auto const lookup_id = lookup.get<std::string> ("id");
				boost::asio::write (claim_socket, boost::asio::buffer ("{\"id\":" + lookup_id + ",\"error\":{\"code\":-1,\"message\":\"test lookup\"}}\n"));
			}
		}
		catch (...)
		{
			error = std::current_exception ();
		}
	}

	boost::asio::io_context io;
	boost::asio::ip::tcp::acceptor acceptor;
	std::thread worker;
	std::exception_ptr error;
	std::atomic<bool> stopping{ false };
	std::atomic<uint32_t> connections{};
	std::atomic<uint32_t> claim_lookups{};
	bool expect_claim_lookup{};
};

class verbose_zero_output_electrum_fixture
{
public:
	verbose_zero_output_electrum_fixture (std::vector<uint8_t> raw_transaction_a, std::array<uint8_t, 80> header_a, std::string expected_txid_a) :
		acceptor{ io, { boost::asio::ip::make_address ("127.0.0.1"), 0 } },
		raw_transaction{ std::move (raw_transaction_a) },
		header{ header_a },
		genesis{ regtest_genesis_raw () },
		expected_txid{ std::move (expected_txid_a) }
	{
		bound_port = acceptor.local_endpoint ().port ();
		acceptor.non_blocking (true);
		worker = std::thread{ [this] { serve (); } };
	}

	~verbose_zero_output_electrum_fixture ()
	{
		stop ();
	}

	void stop ()
	{
		stopping = true;
		if (worker.joinable ())
			worker.join ();
		boost::system::error_code ignored;
		acceptor.cancel (ignored);
		acceptor.close (ignored);
		for (auto & client : clients)
			if (client.joinable ())
				client.join ();
	}

	uint16_t port () const
	{
		return bound_port;
	}
	bool claim_request_sequence_valid () const
	{
		return verbose_seen && merkle_seen && raw_seen;
	}

	void rethrow ()
	{
		std::lock_guard guard{ error_mutex };
		if (error)
			std::rethrow_exception (error);
	}

private:
	std::string read_line (boost::asio::ip::tcp::socket & socket, std::string & incoming)
	{
		auto const deadline = std::chrono::steady_clock::now () + 2s;
		std::array<char, 4096> chunk{};
		while (!stopping && std::chrono::steady_clock::now () < deadline)
		{
			if (auto const newline = incoming.find ('\n'); newline != std::string::npos)
			{
				auto line = incoming.substr (0, newline);
				incoming.erase (0, newline + 1);
				return line;
			}
			boost::system::error_code ec;
			auto const available = socket.available (ec);
			if (ec)
				throw boost::system::system_error{ ec };
			if (available == 0)
			{
				std::this_thread::sleep_for (1ms);
				continue;
			}
			auto const size = socket.read_some (boost::asio::buffer (chunk), ec);
			if (ec)
				throw boost::system::system_error{ ec };
			incoming.append (chunk.data (), size);
		}
		throw std::runtime_error{ stopping ? "Electrum fixture stopping" : "timed out waiting for Electrum request in verbose proof fixture" };
	}

	void set_error (std::exception_ptr value)
	{
		std::lock_guard guard{ error_mutex };
		if (!error)
			error = std::move (value);
	}

	void write_response (boost::asio::ip::tcp::socket & socket, std::string const & response)
	{
		auto const deadline = std::chrono::steady_clock::now () + 2s;
		std::size_t sent = 0;
		while (!stopping && sent < response.size () && std::chrono::steady_clock::now () < deadline)
		{
			boost::system::error_code ec;
			sent += socket.write_some (boost::asio::buffer (response.data () + sent, response.size () - sent), ec);
			if (ec == boost::asio::error::would_block || ec == boost::asio::error::try_again)
				std::this_thread::sleep_for (1ms);
			else if (ec)
				throw boost::system::system_error{ ec };
		}
		if (sent != response.size ())
			throw std::runtime_error{ "timed out writing Electrum fixture response" };
	}

	void serve ()
	{
		try
		{
			while (!stopping)
			{
				boost::asio::ip::tcp::socket socket{ io };
				boost::system::error_code ec;
				acceptor.accept (socket, ec);
				if (ec == boost::asio::error::would_block || ec == boost::asio::error::try_again)
				{
					std::this_thread::sleep_for (1ms);
					continue;
				}
				if (ec)
				{
					if (stopping)
						break;
					throw boost::system::system_error{ ec };
				}
				socket.non_blocking (true);
				clients.emplace_back ([this, socket = std::move (socket)] () mutable { serve_client (socket); });
			}
		}
		catch (...)
		{
			set_error (std::current_exception ());
		}
	}

	void serve_client (boost::asio::ip::tcp::socket & socket)
	{
		try
		{
			std::string incoming;
			bool version_seen{};
			while (!stopping)
			{
				std::string const request_line = read_line (socket, incoming);
				std::istringstream request_stream{ request_line };
				boost::property_tree::ptree request;
				boost::property_tree::read_json (request_stream, request);
				auto const method = request.get<std::string> ("method");
				auto const id = request.get<std::string> ("id");
				std::string result;
				if (method == "server.version")
				{
					version_seen = true;
					result = "[\"test\",\"1.4\"]";
				}
				else if (!version_seen)
					throw std::runtime_error{ "Electrum method request arrived before version handshake" };
				else if (method == "blockchain.headers.subscribe")
					result = "{\"height\":1,\"hex\":\"" + hex (header) + "\"}";
				else if (method == "blockchain.block.headers")
					result = "{\"count\":2,\"hex\":\"" + hex (genesis) + hex (header) + "\",\"max\":2016}";
				else if (method == "blockchain.block.header")
					result = "\"" + hex (genesis) + "\"";
				else if (method == "blockchain.transaction.get")
				{
					auto const & request_params = request.get_child ("params");
					if (request_params.empty () || request_params.begin ()->second.get_value<std::string> () != expected_txid)
						throw std::runtime_error{ "verbose claim request used an unexpected txid" };
					if (request_params.size () > 1)
					{
						if (std::next (request_params.begin ())->second.get_value<std::string> () != "true")
							throw std::runtime_error{ "expected a verbose transaction lookup" };
						verbose_seen = true;
						result = "{\"height\":1,\"confirmations\":1}";
					}
					else
					{
						if (!merkle_seen)
							throw std::runtime_error{ "raw transaction lookup arrived before the Merkle proof request" };
						raw_seen = true;
						result = "\"" + hex (raw_transaction) + "\"";
					}
				}
				else if (method == "blockchain.transaction.get_merkle")
				{
					auto const & request_params = request.get_child ("params");
					if (!verbose_seen || request_params.size () != 2
					|| request_params.begin ()->second.get_value<std::string> () != expected_txid
					|| std::next (request_params.begin ())->second.get_value<std::string> () != "1")
						throw std::runtime_error{ "expected a Merkle proof request for the verbose txid at height 1" };
					merkle_seen = true;
					result = "{\"block_height\":1,\"merkle\":[],\"pos\":0}";
				}
				else if (method == "blockchain.scripthash.get_history")
					result = "[]";
				else
					throw std::runtime_error{ "unexpected Electrum method in verbose proof test: " + method };
				auto const response = "{\"id\":" + id + ",\"result\":" + result + "}\n";
				write_response (socket, response);
			}
		}
		catch (std::exception const & exception)
		{
			if (!stopping)
				set_error (std::make_exception_ptr (std::runtime_error{ exception.what () }));
		}
	}

	boost::asio::io_context io;
	boost::asio::ip::tcp::acceptor acceptor;
	std::vector<uint8_t> raw_transaction;
	std::array<uint8_t, 80> header;
	std::array<uint8_t, 80> genesis;
	std::string expected_txid;
	uint16_t bound_port{};
	std::atomic<bool> verbose_seen{};
	std::atomic<bool> merkle_seen{};
	std::atomic<bool> raw_seen{};
	std::thread worker;
	std::vector<std::thread> clients;
	std::atomic<bool> stopping{};
	std::mutex error_mutex;
	std::exception_ptr error;
};
}

TEST (fastcoin_spv_sources, configured_provider_list_is_optional)
{
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_network = "regtest";
	EXPECT_TRUE (config.fastcoin_bitcoin_spv_servers.empty ());
	EXPECT_TRUE (config.fastcoin_profile_error ().empty ());
}

TEST (fastcoin_spv_sources, burn_script_matcher_accepts_op_zero_and_op_return_for_only_the_target_account)
{
	nano::keypair account;
	nano::keypair other_account;
	for (auto const opcode : { uint8_t{ 0x00 }, uint8_t{ 0x6a } })
	{
		std::vector<uint8_t> script{ opcode, 0x20 };
		script.insert (script.end (), account.pub.bytes.begin (), account.pub.bytes.end ());
		EXPECT_TRUE (nano::fastcoin::matches_burn_script (script, account.pub));
		EXPECT_FALSE (nano::fastcoin::matches_burn_script (script, other_account.pub));
		script.push_back (0);
		EXPECT_FALSE (nano::fastcoin::matches_burn_script (script, account.pub));
	}
}

TEST (fastcoin_spv_sources, electrum_header_data_is_validated_and_stored)
{
	electrum_fixture provider;
	nano::test::system system;
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_p2p_enabled = false;
	config.fastcoin_bitcoin_network = "regtest";
	config.fastcoin_bitcoin_spv_servers = { "127.0.0.1:" + std::to_string (provider.port ()) };
	config.fastcoin_bitcoin_required_confirmations = 6;
	config.fastcoin_bitcoin_spv_timeout_ms = 1'000;
	auto node = std::make_shared<nano::node> (nano::unique_path (), config, system.work, nano::node_flags{});
	node->fastcoin_bitcoin_service_impl->synchronize_once ();
	provider.rethrow ();
	auto const capabilities = node->get_capabilities ();
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_headers));
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_evidence_pages));
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_candidate_gossip));
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_account_discovery));
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_account_search));
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_account_inventory));
	EXPECT_EQ (1, provider.connection_count ());
	EXPECT_TRUE (node->fastcoin_bitcoin_service_impl->is_synchronized ());
	auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	auto transaction = node->store.tx_begin_read ();
	auto const tip = node->store.fastcoin_bitcoin_header.best_tip (transaction, genesis);
	ASSERT_TRUE (tip);
	EXPECT_EQ (0, tip->height);
	EXPECT_EQ (genesis, tip->hash);
}

TEST (fastcoin_spv_sources, rejects_zero_only_transaction_from_verbose_spv_proof)
{
	nano::test::system system;
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::keypair owner;
	auto const raw_transaction = make_burn_transaction (owner.pub, 0);
	nano::bitcoin::hash_bytes txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw_transaction, txid, outputs));
	auto const inclusion_header = regtest_header_for_txid (txid);
	nano::link link{};
	std::reverse_copy (txid.begin (), txid.end (), link.bytes.begin ());
	verbose_zero_output_electrum_fixture provider{ raw_transaction, inclusion_header, link.to_string () };
	nano::node_config config{ params };
	config.peering_port = system.get_available_port ();
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_network = "regtest";
	config.fastcoin_bitcoin_spv_servers = { "127.0.0.1:" + std::to_string (provider.port ()) };
	config.fastcoin_bitcoin_required_confirmations = 1;
	config.fastcoin_bitcoin_spv_timeout_ms = 1'000;
	auto node = std::make_shared<nano::node> (nano::unique_path (), config, system.work, nano::node_flags{});
	auto service = node->fastcoin_bitcoin_service_impl;
	service->start ();
	ASSERT_TIMELY (10s, service->is_synchronized ());
	nano::fastcoin::state_claim_verification_result result;
	ASSERT_TIMELY (10s, [&] {
		result = service->verify_state_claim (owner.pub, link);
		return result.status == nano::fastcoin::claim_verification_status::invalid;
	}());
	EXPECT_TRUE (result.txid_commits_to_non_matching_outputs);
	EXPECT_EQ (result.txid, txid);
	service->stop ();
	provider.stop ();
	provider.rethrow ();
	EXPECT_TRUE (provider.claim_request_sequence_valid ());
	auto transaction = node->store.tx_begin_read ();
	EXPECT_FALSE (node->store.fastcoin_bitcoin_evidence.get (transaction, nano::fastcoin::bitcoin_genesis ("regtest"), txid));
}

TEST (fastcoin_spv_sources, startup_backfills_persisted_claim_evidence)
{
	electrum_fixture provider{ true };
	nano::test::system system;
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.peering_port = system.get_available_port ();
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_network = "regtest";
	config.fastcoin_bitcoin_spv_servers = { "127.0.0.1:" + std::to_string (provider.port ()) };
	config.fastcoin_bitcoin_required_confirmations = 6;
	config.fastcoin_bitcoin_spv_timeout_ms = 1'000;
	auto node = std::make_shared<nano::node> (nano::unique_path (), config, system.work, nano::node_flags{});
	EXPECT_TRUE (node->get_capabilities ().test (nano::node_capabilities::bitcoin_account_discovery));
	EXPECT_TRUE (node->get_capabilities ().test (nano::node_capabilities::bitcoin_account_search));
	EXPECT_TRUE (node->get_capabilities ().test (nano::node_capabilities::bitcoin_account_inventory));

	nano::keypair owner;
	nano::link const link{ nano::block_hash{ 123 } };
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub, nano::amount{ 0 }, link,
	owner.prv, owner.pub, system.work.generate (owner.pub).value ());
	claim->sideband_set ({});
	{
		auto transaction = node->store.tx_begin_write ();
		node->store.block.put (transaction, claim->hash (), *claim);
		auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
		nano::bitcoin::hash_bytes txid{};
		std::reverse_copy (link.bytes.begin (), link.bytes.end (), txid.begin ());
		nano::store::ledger::fastcoin_outpoint_key outpoint{ genesis, txid, 0 };
		ASSERT_TRUE (node->store.fastcoin_outpoint.put (transaction, outpoint, { claim->hash (), owner.pub, nano::amount{ 1 } }));
	}

	node->fastcoin_bitcoin_service_impl->start ();
	ASSERT_TIMELY (5s, provider.claim_lookup_count () > 0);
	node->fastcoin_bitcoin_service_impl->stop ();
	provider.rethrow ();
}

TEST (fastcoin_spv_sources, no_provider_leaves_claim_verification_to_peer_evidence)
{
	nano::test::system system;
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_network = "regtest";
	config.fastcoin_bitcoin_required_confirmations = 6;
	auto node = system.add_node (config);
	EXPECT_FALSE (node->fastcoin_bitcoin_service_impl->is_synchronized ());
	auto const result = node->fastcoin_claim_verifier_impl->verify_state_claim (nano::account{ 1 }, nano::link{ nano::block_hash{ 123 } });
	EXPECT_EQ (nano::fastcoin::claim_verification_status::not_yet_synced, result.status);
}

TEST (fastcoin_bitcoin_gossip, stores_and_reassembles_candidates_only_for_signed_accounts)
{
	nano::test::system system;
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_network = "regtest";
	auto target = system.make_disconnected_node (config, nano::node_flags{});
	nano::keypair owner;
	auto const raw = make_burn_transaction (owner.pub, 42);
	nano::bitcoin::hash_bytes txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw, txid, outputs));
	{
		auto transaction = target->store.tx_begin_write ();
		target->store.account.put (transaction, owner.pub, nano::account_info{});
	}
	{
		auto transaction = target->store.tx_begin_read ();
		ASSERT_TRUE (target->store.account.get (transaction, owner.pub));
	}
	nano::transport::peer_info peer;
	peer.capabilities.set (nano::node_capabilities::bitcoin_candidate_gossip);
	auto channel = std::make_shared<nano::transport::fake::channel> (*target, peer);
	ASSERT_TRUE (channel->get_flags ().test (nano::node_capabilities::bitcoin_candidate_gossip));
	auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	constexpr uint32_t chunk_size = 17;
	std::vector<uint32_t> offsets;
	for (uint32_t offset = 0; offset < raw.size (); offset += chunk_size)
		offsets.push_back (offset);
	std::reverse (offsets.begin (), offsets.end ());
	for (auto const offset : offsets)
	{
		auto payload = candidate_gossip_chunk (genesis, txid, raw, offset,
		static_cast<uint32_t> (std::min<std::size_t> (chunk_size, raw.size () - offset)));
		nano::messages::asc_pull_ack message{ target->network_params.network };
		message.type = nano::messages::asc_pull_type::bitcoin_gossip;
		message.payload = std::move (payload);
		target->inbound (message, channel);
	}
	EXPECT_EQ (0, target->stats.count (nano::stat::type::message_drop, nano::stat::detail::asc_pull_ack, nano::stat::dir::in));
	{
		auto transaction = target->store.tx_begin_read ();
		auto const candidate = target->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, txid);
		ASSERT_TRUE (candidate);
		EXPECT_EQ (candidate->raw_transaction, raw);
	}
	std::vector<uint8_t> witness_script{ 0x51 };
	nano::account witness_account;
	CryptoPP::SHA256{}.CalculateDigest (witness_account.bytes.data (), witness_script.data (), witness_script.size ());
	{
		auto transaction = target->store.tx_begin_write ();
		target->store.account.put (transaction, witness_account, nano::account_info{});
	}
	auto const parent_raw = make_burn_transaction (witness_account, 42);
	nano::bitcoin::hash_bytes parent_txid{};
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (parent_raw, parent_txid, outputs));
	auto parent_payload = candidate_gossip_chunk (genesis, parent_txid, parent_raw, 0, static_cast<uint32_t> (parent_raw.size ()));
	nano::messages::asc_pull_ack parent_message{ target->network_params.network };
	parent_message.type = nano::messages::asc_pull_type::bitcoin_gossip;
	parent_message.payload = std::move (parent_payload);
	target->bootstrap.process (parent_message, channel);
	for (auto const & witness : { std::vector<uint8_t>{ 0x52 }, witness_script })
	{
		auto const spend_raw = make_witness_spend (parent_txid, 0, witness);
		nano::bitcoin::hash_bytes spend_txid{};
		ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (spend_raw, spend_txid, outputs));
		auto spend_payload = candidate_gossip_chunk (genesis, spend_txid, spend_raw, 0, static_cast<uint32_t> (spend_raw.size ()), 3);
		nano::messages::asc_pull_ack spend_message{ target->network_params.network };
		spend_message.type = nano::messages::asc_pull_type::bitcoin_gossip;
		spend_message.payload = std::move (spend_payload);
		target->bootstrap.process (spend_message, channel);
		auto transaction = target->store.tx_begin_write ();
		auto const first_observation = target->store.fastcoin_bitcoin_peer_replay.try_record (transaction, genesis, spend_txid,
		nano::seconds_since_epoch (), nano::store::ledger::fastcoin_bitcoin_peer_replay_view::default_suppression_seconds, 10'000, 2);
		EXPECT_EQ (first_observation, witness != witness_script);
	}
	auto gossip_candidate = [&] (std::vector<uint8_t> const & candidate_raw) {
		nano::bitcoin::hash_bytes candidate_txid{};
		EXPECT_TRUE (nano::fastcoin::parse_bitcoin_transaction (candidate_raw, candidate_txid, outputs));
		auto payload = candidate_gossip_chunk (genesis, candidate_txid, candidate_raw, 0, static_cast<uint32_t> (candidate_raw.size ()));
		nano::messages::asc_pull_ack candidate_message{ target->network_params.network };
		candidate_message.type = nano::messages::asc_pull_type::bitcoin_gossip;
		candidate_message.payload = std::move (payload);
		target->bootstrap.process (candidate_message, channel);
		return candidate_txid;
	};
	auto const zero_op0_txid = gossip_candidate (make_burn_transaction (owner.pub, 0));
	auto zero_op_return_raw = make_burn_transaction (owner.pub, 0);
	zero_op_return_raw[56] = 0x6a;
	auto const zero_op_return_txid = gossip_candidate (zero_op_return_raw);
	auto positive_op_return_raw = make_burn_transaction (owner.pub, 42);
	positive_op_return_raw[56] = 0x6a;
	auto const positive_op_return_txid = gossip_candidate (positive_op_return_raw);
	{
		auto transaction = target->store.tx_begin_read ();
		EXPECT_FALSE (target->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, zero_op0_txid));
		EXPECT_FALSE (target->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, zero_op_return_txid));
		auto const candidate = target->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, positive_op_return_txid);
		ASSERT_TRUE (candidate);
		EXPECT_EQ (candidate->raw_transaction, positive_op_return_raw);
	}
	nano::keypair unrelated;
	auto const other_raw = make_burn_transaction (unrelated.pub, 42);
	nano::bitcoin::hash_bytes other_txid{};
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (other_raw, other_txid, outputs));
	auto payload = candidate_gossip_chunk (genesis, other_txid, other_raw, 0, static_cast<uint32_t> (other_raw.size ()));
	nano::messages::asc_pull_ack message{ target->network_params.network };
	message.type = nano::messages::asc_pull_type::bitcoin_gossip;
	message.payload = std::move (payload);
	target->bootstrap.process (message, channel);
	{
		auto transaction = target->store.tx_begin_read ();
		EXPECT_FALSE (target->store.fastcoin_bitcoin_candidate.get (transaction, genesis, unrelated.pub, other_txid));
	}
}

TEST (fastcoin_bitcoin_gossip, inventory_candidate_rejects_unsolicited_signed_zero_height_account)
{
	nano::test::system system;
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_network = "regtest";
	auto target = system.make_disconnected_node (config, nano::node_flags{});
	nano::keypair owner;
	auto const raw = make_burn_transaction (owner.pub, 42);
	nano::bitcoin::hash_bytes txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw, txid, outputs));
	auto const announcement = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{}, nano::account{}, nano::amount{}, nano::link{},
	owner.prv, owner.pub, system.work.generate (owner.pub).value ());
	std::vector<uint8_t> announcement_bytes;
	nano::vectorstream announcement_stream{ announcement_bytes };
	nano::serialize_block (announcement_stream, *announcement);
	release_assert (announcement_stream.pubsync () == 0);

	std::vector<uint8_t> body;
	nano::vectorstream body_stream{ body };
	nano::write (body_stream, owner.pub);
	nano::write_big_endian (body_stream, static_cast<uint16_t> (announcement_bytes.size ()));
	nano::write (body_stream, announcement_bytes);
	nano::write (body_stream, raw);
	release_assert (body_stream.pubsync () == 0);
	std::vector<uint8_t> record;
	nano::vectorstream record_stream{ record };
	auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	nano::write (record_stream, uint8_t{ 2 });
	nano::write (record_stream, uint8_t{ 9 });
	nano::write (record_stream, genesis);
	nano::write (record_stream, txid);
	nano::write (record_stream, nano::bitcoin::hash_bytes{});
	nano::write (record_stream, owner.pub);
	nano::write (record_stream, nano::bitcoin::hash_bytes{});
	nano::write_big_endian (record_stream, static_cast<uint32_t> (body.size ()));
	nano::write_big_endian (record_stream, uint32_t{ 0 });
	nano::write (record_stream, body);
	release_assert (record_stream.pubsync () == 0);
	nano::messages::asc_pull_ack message{ target->network_params.network };
	message.type = nano::messages::asc_pull_type::bitcoin_gossip;
	nano::messages::asc_pull_ack::blocks_random_evidence_payload payload;
	payload.evidence_records.push_back (std::move (record));
	message.payload = std::move (payload);
	nano::transport::peer_info peer;
	peer.capabilities.set (nano::node_capabilities::bitcoin_account_inventory);
	auto channel = std::make_shared<nano::transport::fake::channel> (*target, peer);
	target->bootstrap.process (message, channel);

	auto transaction = target->store.tx_begin_read ();
	auto const candidate = target->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, txid);
	EXPECT_FALSE (candidate);
	EXPECT_FALSE (target->store.account.get (transaction, owner.pub));
}

TEST (fastcoin_bitcoin_gossip, p2p_can_be_disabled_without_disabling_local_claim_service)
{
	nano::test::system system;
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_p2p_enabled = false;
	config.fastcoin_bitcoin_network = "regtest";
	auto target = system.make_disconnected_node (config, nano::node_flags{});
	ASSERT_TRUE (target->fastcoin_bitcoin_service_impl);
	auto const capabilities = target->get_capabilities ();
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_headers));
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_evidence_pages));
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_candidate_gossip));
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_account_discovery));
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_account_search));

	nano::keypair owner;
	auto const raw = make_burn_transaction (owner.pub, 42);
	nano::bitcoin::hash_bytes txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw, txid, outputs));
	{
		auto transaction = target->store.tx_begin_write ();
		target->store.account.put (transaction, owner.pub, nano::account_info{});
	}

	nano::transport::peer_info peer;
	peer.capabilities.set (nano::node_capabilities::bitcoin_candidate_gossip);
	auto channel = std::make_shared<nano::transport::fake::channel> (*target, peer);
	ASSERT_TRUE (channel->get_flags ().test (nano::node_capabilities::bitcoin_candidate_gossip));
	auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	auto payload = candidate_gossip_chunk (genesis, txid, raw, 0, static_cast<uint32_t> (raw.size ()));
	nano::messages::asc_pull_ack message{ target->network_params.network };
	message.type = nano::messages::asc_pull_type::bitcoin_gossip;
	message.payload = std::move (payload);
	target->bootstrap.process (message, channel);

	auto transaction = target->store.tx_begin_read ();
	EXPECT_FALSE (target->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, txid));
}

TEST (fastcoin_bitcoin_gossip, can_be_disabled_while_headers_and_evidence_remain_enabled)
{
	nano::test::system system;
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_gossip_enabled = false;
	config.fastcoin_bitcoin_network = "regtest";
	auto target = system.make_disconnected_node (config, nano::node_flags{});
	ASSERT_TRUE (target->fastcoin_bitcoin_service_impl);
	auto const capabilities = target->get_capabilities ();
	EXPECT_TRUE (capabilities.test (nano::node_capabilities::bitcoin_headers));
	EXPECT_TRUE (capabilities.test (nano::node_capabilities::bitcoin_evidence_pages));
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_candidate_gossip));
	EXPECT_TRUE (capabilities.test (nano::node_capabilities::bitcoin_account_discovery));
	EXPECT_FALSE (capabilities.test (nano::node_capabilities::bitcoin_account_search));

	nano::keypair owner;
	auto const raw = make_burn_transaction (owner.pub, 42);
	nano::bitcoin::hash_bytes txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw, txid, outputs));
	{
		auto transaction = target->store.tx_begin_write ();
		target->store.account.put (transaction, owner.pub, nano::account_info{});
	}

	nano::transport::peer_info peer;
	peer.capabilities.set (nano::node_capabilities::bitcoin_candidate_gossip);
	auto channel = std::make_shared<nano::transport::fake::channel> (*target, peer);
	auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	auto payload = candidate_gossip_chunk (genesis, txid, raw, 0, static_cast<uint32_t> (raw.size ()));
	nano::messages::asc_pull_ack message{ target->network_params.network };
	message.type = nano::messages::asc_pull_type::bitcoin_gossip;
	message.payload = std::move (payload);
	target->bootstrap.process (message, channel);

	auto transaction = target->store.tx_begin_read ();
	EXPECT_FALSE (target->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, txid));
}

TEST (fastcoin_bitcoin_gossip, signed_account_discovery_returns_a_cached_transaction_from_a_peer)
{
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::test::system system;
	nano::node_config config{ params };
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_network = "regtest";
	auto provider = system.add_node (config);
	auto wallet_node = system.add_node (config);
	nano::keypair owner;
	auto const raw = make_burn_transaction (owner.pub, 42);
	nano::bitcoin::hash_bytes txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw, txid, outputs));
	auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	{
		auto transaction = provider->store.tx_begin_write ();
		nano::store::ledger::fastcoin_bitcoin_candidate candidate;
		candidate.bitcoin_genesis = genesis;
		candidate.account = owner.pub;
		candidate.txid = txid;
		candidate.raw_transaction = raw;
		provider->store.fastcoin_bitcoin_candidate.put (transaction, candidate, 1'000);
	}
	auto const work = system.work.generate (owner.pub).value ();
	auto announcement = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{}, nano::account{}, nano::amount{}, nano::link{}, owner.prv, owner.pub, work);
	std::vector<uint8_t> announcement_bytes;
	nano::vectorstream announcement_stream{ announcement_bytes };
	nano::serialize_block (announcement_stream, *announcement);
	release_assert (announcement_stream.pubsync () == 0);
	ASSERT_EQ (announcement_bytes.size (), nano::block::size (nano::block_type::state) + 1);
	EXPECT_FALSE (nano::validate_message (owner.pub, announcement->hash (), announcement->signature));
	EXPECT_GE (params.work.difficulty (*announcement), params.work.threshold_entry (announcement->work_version (), nano::block_type::state));
	ASSERT_TRUE (wallet_node->bootstrap.bitcoin_account_discovery_available ());
	auto const provider_channel = wallet_node->network.find_node_id (provider->get_node_id ());
	ASSERT_NE (provider_channel, nullptr);
	ASSERT_TRUE (provider_channel->get_flags ().test (nano::node_capabilities::bitcoin_account_inventory));
	ASSERT_TRUE (wallet_node->bootstrap.announce_bitcoin_account (*announcement));
	auto const sync_error = system.poll_until_true (5s, [&] {
		auto transaction = wallet_node->store.tx_begin_read ();
		auto const candidate = wallet_node->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, txid);
		return candidate && candidate->raw_transaction == raw && !candidate->account_announcement.empty ();
	});
	{
		auto transaction = provider->store.tx_begin_read ();
		auto const cached = provider->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, txid);
		EXPECT_TRUE (cached && !cached->account_announcement.empty ()) << "provider did not accept the signed announcement";
	}
	EXPECT_FALSE (sync_error);
}

TEST (fastcoin_bitcoin_gossip, inventory_backfills_preloaded_open_account_without_discovery_or_candidate_gossip)
{
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::test::system system;
	auto make_config = [&] {
		nano::node_config config{ params };
		config.peering_port = system.get_available_port ();
		config.fastcoin_bitcoin_enabled = true;
		config.fastcoin_bitcoin_network = "regtest";
		config.fastcoin_bitcoin_account_discovery_enabled = false;
		config.fastcoin_bitcoin_gossip_enabled = false;
		return config;
	};
	auto provider = system.add_node (make_config ());
	auto receiver = system.add_node (make_config ());

	nano::keypair owner;
	auto const raw = make_burn_transaction (owner.pub, 42);
	nano::bitcoin::hash_bytes txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw, txid, outputs));
	auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	for (auto const & node : { provider, receiver })
	{
		auto transaction = node->store.tx_begin_write ();
		node->store.account.put (transaction, owner.pub, nano::account_info{});
	}
	{
		auto transaction = provider->store.tx_begin_write ();
		nano::store::ledger::fastcoin_bitcoin_candidate candidate;
		candidate.bitcoin_genesis = genesis;
		candidate.account = owner.pub;
		candidate.txid = txid;
		candidate.raw_transaction = raw;
		provider->store.fastcoin_bitcoin_candidate.put (transaction, candidate, 1'000);
	}
	auto const provider_channel = receiver->network.find_node_id (provider->get_node_id ());
	ASSERT_NE (provider_channel, nullptr);
	ASSERT_TRUE (provider_channel->get_flags ().test (nano::node_capabilities::bitcoin_account_inventory));
	EXPECT_FALSE (provider_channel->get_flags ().test (nano::node_capabilities::bitcoin_account_discovery));
	EXPECT_FALSE (provider_channel->get_flags ().test (nano::node_capabilities::bitcoin_candidate_gossip));
	provider->bootstrap.reset ();
	receiver->bootstrap.reset ();

	auto const sync_error = system.poll_until_true (30s, [&] {
		auto transaction = receiver->store.tx_begin_read ();
		auto const candidate = receiver->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, txid);
		return candidate && candidate->raw_transaction == raw;
	});
	EXPECT_FALSE (sync_error);
	if (!sync_error)
	{
		// Remove the received record to simulate loss after a completed response.
		// The scoped follow-up should repair it before the 60s refresh.
		{
			auto transaction = receiver->store.tx_begin_write ();
			ASSERT_TRUE (receiver->store.fastcoin_bitcoin_candidate.del (transaction, genesis, owner.pub, txid));
		}
		receiver->bootstrap.reset ();
		auto const recovery_error = system.poll_until_true (25s, [&] {
			auto transaction = receiver->store.tx_begin_read ();
			return receiver->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, txid).has_value ();
		});
		EXPECT_FALSE (recovery_error) << "missing inventory record was not recovered";
	}
}

TEST (fastcoin_bitcoin_gossip, inventory_continues_candidates_and_proofs_after_the_response_record_limit)
{
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::test::system system;
	auto make_config = [&] {
		nano::node_config config{ params };
		config.peering_port = system.get_available_port ();
		config.fastcoin_bitcoin_enabled = true;
		config.fastcoin_bitcoin_network = "regtest";
		config.fastcoin_bitcoin_account_discovery_enabled = false;
		config.fastcoin_bitcoin_gossip_enabled = false;
		return config;
	};
	auto provider = system.add_node (make_config ());
	auto receiver = system.add_node (make_config ());
	nano::keypair owner;
	auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	std::vector<std::pair<nano::bitcoin::hash_bytes, std::vector<uint8_t>>> candidates;
	// Keep enough candidates to cross the per-response record limit while allowing sanitizer builds to finish
	// the remaining inventory pages within the test timeout.
	for (uint32_t i = 0; i < 256; ++i)
	{
		auto const raw = make_burn_transaction (owner.pub, 42 + i);
		nano::bitcoin::hash_bytes txid{};
		std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
		ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw, txid, outputs));
		candidates.emplace_back (txid, raw);
	}
	for (auto const & node : { provider, receiver })
	{
		auto transaction = node->store.tx_begin_write ();
		node->store.account.put (transaction, owner.pub, nano::account_info{});
	}
	{
		auto transaction = provider->store.tx_begin_write ();
		for (auto const & [txid, raw] : candidates)
		{
			nano::store::ledger::fastcoin_bitcoin_candidate candidate;
			candidate.bitcoin_genesis = genesis;
			candidate.account = owner.pub;
			candidate.txid = txid;
			candidate.raw_transaction = raw;
			provider->store.fastcoin_bitcoin_candidate.put (transaction, candidate, 1'000);
		}
		nano::store::ledger::fastcoin_bitcoin_evidence evidence;
		evidence.bitcoin_genesis = genesis;
		evidence.txid = candidates.front ().first;
		evidence.raw_transaction = candidates.front ().second;
		evidence.inclusion_height = 1;
		evidence.inclusion_block_hash = nano::bitcoin::hash_bytes{ 0x42 };
		provider->store.fastcoin_bitcoin_evidence.put (transaction, evidence);
	}
	provider->bootstrap.reset ();
	receiver->bootstrap.reset ();

	auto const proof_error = system.poll_until_true (12s, [&] {
		auto transaction = receiver->store.tx_begin_read ();
		return receiver->store.fastcoin_pending_bitcoin_evidence.get (transaction, genesis, candidates.front ().first).has_value ()
		&& receiver->store.fastcoin_bitcoin_candidate.for_account (transaction, genesis, owner.pub).size () < candidates.size ();
	});
	EXPECT_FALSE (proof_error) << "proof was starved by candidate records across the response limit";

	auto const sync_error = system.poll_until_true (30s, [&] {
		auto transaction = receiver->store.tx_begin_read ();
		return receiver->store.fastcoin_bitcoin_candidate.for_account (transaction, genesis, owner.pub).size () == candidates.size ();
	});
	if (sync_error)
	{
		auto transaction = receiver->store.tx_begin_read ();
		ADD_FAILURE () << "inventory transfer stopped at " << receiver->store.fastcoin_bitcoin_candidate.for_account (transaction, genesis, owner.pub).size () << " of " << candidates.size () << " candidates";
	}
}

TEST (fastcoin_bitcoin_gossip, inventory_exchanges_new_inclusion_for_same_txid_without_candidate)
{
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::test::system system;
	auto make_config = [&] {
		nano::node_config config{ params };
		config.peering_port = system.get_available_port ();
		config.fastcoin_bitcoin_enabled = true;
		config.fastcoin_bitcoin_network = "regtest";
		config.fastcoin_bitcoin_account_discovery_enabled = false;
		config.fastcoin_bitcoin_gossip_enabled = false;
		return config;
	};
	auto provider = system.make_disconnected_node (make_config (), nano::node_flags{});
	auto receiver = system.make_disconnected_node (make_config (), nano::node_flags{});
	nano::keypair owner;
	auto const raw = make_burn_transaction (owner.pub, 42);
	nano::bitcoin::hash_bytes txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw, txid, outputs));
	auto const genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	for (auto const & node : { provider, receiver })
	{
		auto transaction = node->store.tx_begin_write ();
		node->store.account.put (transaction, owner.pub, nano::account_info{});
	}
	auto const inclusion_hash = nano::bitcoin::hash_bytes{ 0x42 };
	auto const stale_inclusion_hash = nano::bitcoin::hash_bytes{ 0x24 };
	// Seed different inclusion identities for the same txid; the receiver has no
	// headers yet, so the exchanged replacement must wait in pending evidence.
	{
		auto transaction = provider->store.tx_begin_write ();
		nano::store::ledger::fastcoin_bitcoin_evidence evidence;
		evidence.bitcoin_genesis = genesis;
		evidence.txid = txid;
		evidence.raw_transaction = raw;
		evidence.inclusion_height = 1;
		evidence.inclusion_block_hash = inclusion_hash;
		provider->store.fastcoin_bitcoin_evidence.put (transaction, evidence);
	}
	{
		auto transaction = receiver->store.tx_begin_write ();
		nano::store::ledger::fastcoin_bitcoin_evidence stale_evidence;
		stale_evidence.bitcoin_genesis = genesis;
		stale_evidence.txid = txid;
		stale_evidence.raw_transaction = raw;
		stale_evidence.inclusion_height = 1;
		stale_evidence.inclusion_block_hash = stale_inclusion_hash;
		receiver->store.fastcoin_bitcoin_evidence.put (transaction, stale_evidence);
	}
	// Neither side needs a candidate row to exchange inclusion evidence.
	for (auto const & node : { provider, receiver })
	{
		auto transaction = node->store.tx_begin_read ();
		EXPECT_FALSE (node->store.fastcoin_bitcoin_candidate.get (transaction, genesis, owner.pub, txid));
	}
	provider->bootstrap.reset ();
	receiver->bootstrap.reset ();
	ASSERT_TRUE (provider->network.merge_peer (receiver->network.endpoint ()));

	auto const sync_error = system.poll_until_true (10s, [&] {
		auto receiver_transaction = receiver->store.tx_begin_read ();
		auto provider_transaction = provider->store.tx_begin_read ();
		return receiver->store.fastcoin_pending_bitcoin_evidence.get_for_inclusion (receiver_transaction, genesis, txid, inclusion_hash).has_value ()
		&& provider->store.fastcoin_pending_bitcoin_evidence.get_for_inclusion (provider_transaction, genesis, txid, stale_inclusion_hash).has_value ();
	});
	EXPECT_FALSE (sync_error);
	{
		auto transaction = receiver->store.tx_begin_read ();
		auto const pending = receiver->store.fastcoin_pending_bitcoin_evidence.get_for_inclusion (transaction, genesis, txid, inclusion_hash);
		ASSERT_TRUE (pending);
		EXPECT_EQ (pending->inclusion_block_hash, inclusion_hash);
	}
	{
		auto transaction = provider->store.tx_begin_read ();
		auto const pending = provider->store.fastcoin_pending_bitcoin_evidence.get_for_inclusion (transaction, genesis, txid, stale_inclusion_hash);
		ASSERT_TRUE (pending);
		EXPECT_EQ (pending->inclusion_block_hash, stale_inclusion_hash);
	}
}

TEST (fastcoin_spv_sources, peer_only_node_syncs_headers_without_an_spv_provider)
{
	// Network constants retain references to their work thresholds. The peer
	// shutdown path can still process queued TCP work after this test body ends.
	static nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::test::system system;
	auto make_config = [&] {
		nano::node_config config{ params };
		config.peering_port = system.get_available_port ();
		config.fastcoin_bitcoin_enabled = true;
		config.fastcoin_bitcoin_network = "regtest";
		config.fastcoin_bitcoin_required_confirmations = 1;
		return config;
	};
	const auto genesis = nano::fastcoin::bitcoin_genesis ("regtest");
	nano::keypair owner;
	auto raw_transaction = make_burn_transaction (owner.pub, 42);
	// Cross the evidence page boundary while preserving a parseable transaction.
	// The fixture's input script is opaque to the transaction parser.
	raw_transaction.erase (raw_transaction.begin () + 41);
	raw_transaction.insert (raw_transaction.begin () + 41, { 0xfd, 0x00, 0xf0 });
	raw_transaction.insert (raw_transaction.begin () + 44, 0xf000, 0x00);
	ASSERT_GT (raw_transaction.size (), nano::messages::asc_pull_ack::blocks_random_evidence_payload::evidence_page_size);
	nano::bitcoin::hash_bytes txid{};
	std::vector<nano::fastcoin::bitcoin_transaction_output> outputs;
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (raw_transaction, txid, outputs));
	nano::keypair zero_owner;
	auto const zero_raw_transaction = make_burn_transaction (zero_owner.pub, 0);
	nano::bitcoin::hash_bytes zero_txid{};
	ASSERT_TRUE (nano::fastcoin::parse_bitcoin_transaction (zero_raw_transaction, zero_txid, outputs));
	auto source = system.make_disconnected_node (make_config (), nano::node_flags{});
	ASSERT_TIMELY (6s, source->stats.count (nano::stat::type::bootstrap, nano::stat::detail::cleanup) > 0);
	nano::store::ledger::fastcoin_bitcoin_evidence peer_evidence;
	nano::store::ledger::fastcoin_bitcoin_evidence zero_peer_evidence;
	{
		auto transaction = source->store.tx_begin_write ();
		auto raw = regtest_genesis_raw ();
		auto hash = nano::store::ledger::fastcoin_bitcoin_header_hash (raw);
		nano::store::ledger::fastcoin_bitcoin_header header{ genesis, hash, 0, raw };
		ASSERT_EQ (nano::fastcoin::bitcoin_header_result::valid,
		nano::fastcoin::validate_bitcoin_header (source->store, transaction, "regtest", genesis, header));
		source->store.fastcoin_bitcoin_header.set_active (transaction, genesis, 0, hash);
		source->store.fastcoin_bitcoin_header.set_tip (transaction, genesis, { hash, 0 });
		// Cross the locator response and four-range window limits.
		for (uint32_t height = 1; height <= 3501; ++height)
		{
			raw[0] = 4; // regtest requires version 4 for non-genesis headers
			std::fill (raw.begin () + 1, raw.begin () + 4, 0);
			std::copy (hash.begin (), hash.end (), raw.begin () + 4);
			if (height == 1)
				std::copy (txid.begin (), txid.end (), raw.begin () + 36);
			else if (height == 2)
				std::copy (zero_txid.begin (), zero_txid.end (), raw.begin () + 36);
			uint32_t const timestamp = 1'296'688'602 + height * 600;
			for (size_t i = 0; i < 4; ++i)
				raw[68 + i] = static_cast<uint8_t> (timestamp >> (i * 8));
			bool added = false;
			for (uint32_t nonce = 0; nonce < 1'000'000; ++nonce)
			{
				for (size_t i = 0; i < 4; ++i)
					raw[76 + i] = static_cast<uint8_t> (nonce >> (i * 8));
				hash = nano::store::ledger::fastcoin_bitcoin_header_hash (raw);
				header = { genesis, hash, height, raw };
				if (nano::fastcoin::validate_bitcoin_header (source->store, transaction, "regtest", genesis, header) == nano::fastcoin::bitcoin_header_result::valid)
				{
					source->store.fastcoin_bitcoin_header.set_active (transaction, genesis, height, hash);
					source->store.fastcoin_bitcoin_header.set_tip (transaction, genesis, { hash, height });
					if (height == 1)
					{
						peer_evidence.bitcoin_genesis = genesis;
						peer_evidence.txid = txid;
						peer_evidence.raw_transaction = raw_transaction;
						peer_evidence.inclusion_height = 1;
						peer_evidence.inclusion_block_hash = hash;
						source->store.fastcoin_bitcoin_evidence.put (transaction, peer_evidence);
					}
					else if (height == 2)
					{
						zero_peer_evidence.bitcoin_genesis = genesis;
						zero_peer_evidence.txid = zero_txid;
						zero_peer_evidence.raw_transaction = zero_raw_transaction;
						zero_peer_evidence.inclusion_height = 2;
						zero_peer_evidence.inclusion_block_hash = hash;
					}
					added = true;
					break;
				}
			}
			ASSERT_TRUE (added) << "failed to mine regtest header at height " << height;
		}
	}
	{
		auto transaction = source->store.tx_begin_write ();
		source->store.fastcoin_bitcoin_evidence.put (transaction, zero_peer_evidence);
	}
	auto target = system.make_disconnected_node (make_config (), nano::node_flags{});
	ASSERT_TIMELY (6s, target->stats.count (nano::stat::type::bootstrap, nano::stat::detail::cleanup) > 0);
	nano::store::ledger::fastcoin_bitcoin_evidence stale_evidence;
	stale_evidence.bitcoin_genesis = genesis;
	stale_evidence.txid.fill (0x77);
	stale_evidence.raw_transaction = { 0x01 };
	stale_evidence.inclusion_height = 1;
	{
		auto transaction = target->store.tx_begin_write ();
		ASSERT_TRUE (target->store.fastcoin_pending_bitcoin_evidence.put_if_capacity (transaction, stale_evidence, 4));
		zero_peer_evidence.received_at = nano::seconds_since_epoch ();
		ASSERT_TRUE (target->store.fastcoin_pending_bitcoin_evidence.put_if_capacity (transaction, zero_peer_evidence, 4));
	}
	ASSERT_TRUE (target->network.merge_peer (source->network.endpoint ()));

	ASSERT_TIMELY (5s, source->network.size () == 1 && target->network.size () == 1);
	ASSERT_TIMELY (10s, [&] {
		auto transaction = target->store.tx_begin_read ();
		auto const tip = target->store.fastcoin_bitcoin_header.best_tip (transaction, genesis);
		return tip && tip->height == 3501
		&& !target->store.fastcoin_pending_bitcoin_evidence.get (transaction, genesis, stale_evidence.txid)
		&& !target->store.fastcoin_pending_bitcoin_evidence.get (transaction, genesis, zero_txid)
		&& !target->store.fastcoin_bitcoin_evidence.get (transaction, genesis, zero_txid);
	}());
	{
		auto transaction = target->store.tx_begin_read ();
		auto const tip = target->store.fastcoin_bitcoin_header.best_tip (transaction, genesis);
		ASSERT_TRUE (tip);
		EXPECT_EQ (3501, tip->height);
	}
	EXPECT_FALSE (target->fastcoin_bitcoin_service_impl->is_synchronized ());
	EXPECT_GE (target->stats.count (nano::stat::type::bootstrap_request, nano::stat::detail::bitcoin_headers), 3);
	// Submit a claim only after peer header sync. Its evidence request exercises the
	// reply path that persists and promotes a proof while the claim waits in unchecked.
	nano::block_hash link_hash{};
	std::reverse_copy (txid.begin (), txid.end (), link_hash.bytes.begin ());
	auto const amount = *nano::fastcoin::amount_from_satoshis (42);
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	amount, nano::link{ link_hash }, owner.prv, owner.pub, system.work.generate (owner.pub).value ());
	ASSERT_TRUE (target->block_processor.add (claim, nano::block_source::live));
	ASSERT_TIMELY (10s, [&] {
		auto store_transaction = target->store.tx_begin_read ();
		auto ledger_transaction = target->ledger.tx_begin_read ();
		return target->store.fastcoin_bitcoin_evidence.get (store_transaction, genesis, txid).has_value ()
		&& !target->store.fastcoin_pending_bitcoin_evidence.get (store_transaction, genesis, txid)
		&& target->ledger.any.block_exists (ledger_transaction, claim->hash ());
	}());
	{
		auto store_transaction = target->store.tx_begin_read ();
		auto ledger_transaction = target->ledger.tx_begin_read ();
		EXPECT_EQ (amount, target->ledger.any.account_balance (ledger_transaction, owner.pub));
		EXPECT_TRUE (target->store.fastcoin_bitcoin_evidence.get (store_transaction, genesis, txid));
		EXPECT_FALSE (target->store.fastcoin_pending_bitcoin_evidence.get (store_transaction, genesis, txid));
	}
	// A valid Bitcoin proof for a zero-only transaction must not be retained just
	// because a Fastcoin claim is waiting for its txid.
	nano::block_hash zero_link_hash{};
	std::reverse_copy (zero_txid.begin (), zero_txid.end (), zero_link_hash.bytes.begin ());
	auto zero_claim = std::make_shared<nano::state_block> (zero_owner.pub, nano::block_hash{ 0 }, zero_owner.pub,
	amount, nano::link{ zero_link_hash }, zero_owner.prv, zero_owner.pub, system.work.generate (zero_owner.pub).value ());
	auto const evidence_requests_before = target->stats.count (nano::stat::type::bootstrap_request, nano::stat::detail::bitcoin_evidence);
	auto const evidence_replies_before = target->stats.count (nano::stat::type::bootstrap_reply, nano::stat::detail::bitcoin_evidence);
	auto const staged_evidence_before = target->stats.count (nano::stat::type::bootstrap, nano::stat::detail::bitcoin_evidence, nano::stat::dir::in);
	ASSERT_TRUE (target->block_processor.add (zero_claim, nano::block_source::live));
	ASSERT_TIMELY (10s, target->stats.count (nano::stat::type::bootstrap_request, nano::stat::detail::bitcoin_evidence) > evidence_requests_before);
	ASSERT_TIMELY (10s, target->stats.count (nano::stat::type::bootstrap_reply, nano::stat::detail::bitcoin_evidence) > evidence_replies_before);
	ASSERT_TIMELY (10s, target->stats.count (nano::stat::type::bootstrap, nano::stat::detail::bitcoin_evidence, nano::stat::dir::in) > staged_evidence_before);
	ASSERT_TIMELY (10s, [&] {
		auto store_transaction = target->store.tx_begin_read ();
		return !target->store.fastcoin_bitcoin_evidence.get (store_transaction, genesis, zero_txid)
		&& !target->store.fastcoin_pending_bitcoin_evidence.get (store_transaction, genesis, zero_txid);
	}());
	nano::transport::peer_info gossip_peer;
	gossip_peer.capabilities.set (nano::node_capabilities::bitcoin_candidate_gossip);
	auto gossip_channel = std::make_shared<nano::transport::fake::channel> (*target, gossip_peer);
	nano::messages::asc_pull_ack proof_message{ target->network_params.network };
	proof_message.type = nano::messages::asc_pull_type::bitcoin_gossip;
	proof_message.payload = evidence_gossip_message (peer_evidence);
	target->bootstrap.process (proof_message, gossip_channel);
	{
		auto store_transaction = target->store.tx_begin_read ();
		EXPECT_TRUE (target->store.fastcoin_bitcoin_evidence.get (store_transaction, genesis, txid));
		EXPECT_FALSE (target->store.fastcoin_pending_bitcoin_evidence.get (store_transaction, genesis, txid));
	}
	// Stop the receiving node while its peer and the test's network parameters
	// are still alive. The system's destructor also stops nodes, idempotently.
	target->stop ();
	source->stop ();
}
