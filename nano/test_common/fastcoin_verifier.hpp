// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#pragma once

#include <nano/boost/beast/core.hpp>
#include <nano/boost/beast/http.hpp>
#include <nano/lib/numbers.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace nano::test
{
namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = asio::ip::tcp;

/** Local Bitcoin verdict fixture; Nano still uses its real HTTP adapter and ledger. */
class fastcoin_verifier
{
public:
	struct deposit
	{
		nano::block_hash txid;
		std::uint32_t vout;
		std::uint64_t satoshis;
	};

	enum class state
	{
		immature,
		mature,
		local
	};

	fastcoin_verifier (nano::account const & account, nano::block_hash const & txid) :
		fastcoin_verifier{ account, std::vector<deposit>{ { txid, 0, 1 } } }
	{
	}

	fastcoin_verifier (nano::account const & account, std::vector<deposit> deposits_a, std::string address_a = {}) :
		account_text{ account.to_string () },
		deposits{ std::move (deposits_a) },
		address{ std::move (address_a) },
		acceptor{ io, tcp::endpoint{ asio::ip::address_v4::loopback (), 0 } }
	{
		accept_next ();
		worker = std::thread{ [this] { io.run (); } };
	}

	~fastcoin_verifier ()
	{
		io.stop ();
		if (worker.joinable ())
			worker.join ();
	}

	std::uint16_t port () const
	{
		return acceptor.local_endpoint ().port ();
	}
	std::size_t requests () const
	{
		return deposit_requests.load ();
	}

	void set_state (state value)
	{
		std::lock_guard guard{ mutex };
		deposit_state = value;
		++revision;
	}

	void set_available (bool value)
	{
		std::lock_guard guard{ mutex };
		available = value;
		++revision;
	}

private:
	struct connection
	{
		explicit connection (asio::io_context & io) :
			socket{ io }
		{
		}
		tcp::socket socket;
		beast::flat_buffer buffer;
		http::request<http::string_body> request;
	};

	void accept_next ()
	{
		auto item = std::make_shared<connection> (io);
		acceptor.async_accept (item->socket, [this, item] (boost::system::error_code const & ec) {
			if (ec)
				return;
			http::async_read (item->socket, item->buffer, item->request, [this, item] (boost::system::error_code const & read_ec, std::size_t) {
				if (read_ec)
					return;
				respond (item);
			});
			accept_next ();
		});
	}

	void respond (std::shared_ptr<connection> const & item)
	{
		auto response = std::make_shared<http::response<http::string_body>> (http::status::ok, 11);
		std::string const target{ item->request.target () };
		if (target.rfind ("/v1/events", 0) == 0)
			std::this_thread::sleep_for (std::chrono::milliseconds{ 5 });
		{
			std::lock_guard guard{ mutex };
			auto const view = R"("view_revision":"abc:)" + std::to_string (revision) + '"';
			if (!available)
			{
				response->result (http::status::service_unavailable);
				response->body () = R"({"error":"fixture verifier unavailable"})";
			}
			else if (target == "/v1/status")
			{
				// The height is deliberately fixed: each revision replaces the tip at the same height.
				response->body () = R"({"bitcoin_network":"regtest","bitcoin_genesis":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","maturity_confirmations":6,"bitcoin_view_available":true,"verified_header_height":100,"verified_tip_hash":")"
				+ nano::uint256_union{ revision }.to_string () + R"(",)" + view + '}';
			}
			else if (target.rfind ("/v1/events", 0) == 0)
			{
				response->body () = R"({"event":"timeout",)" + view + '}';
			}
			else if (target.starts_with ("/v1/account/" + account_text + "/deposits?"))
			{
				bool const mature = deposit_state == state::mature;
				auto const status = mature ? "confirmed" : "mempool";
				auto const flag = mature ? "true" : "false";
				auto const confirmations = mature ? "6" : "0";
				auto & body = response->body ();
				body = R"({"status":"ready","bitcoin_network":"regtest","bitcoin_genesis":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","maturity_confirmations":6,"history_offset":0,"history_output_offset":0,"has_more":false,"address":")"
				+ address + R"(","deposits":[)";
				for (auto const & item : deposits)
				{
					if (&item != &deposits.front ())
						body += ',';
					body += R"({"txid":")" + item.txid.to_string () + R"(","vout":)" + std::to_string (item.vout)
					+ R"(,"output_value_satoshis":)" + std::to_string (item.satoshis)
					+ R"(,"status":")" + status + R"(","confirmations":)" + confirmations
					+ R"(,"verified_inclusion":)" + flag + R"(,"mature":)" + flag + '}';
				}
				body += "]}";
			}
			else if (target.rfind ("/v1/deposit/", 0) == 0 && target.size () == 141)
			{
				++deposit_requests;
				auto const txid = target.substr (12, 64);
				auto const account = target.substr (77);
				auto const output = std::find_if (deposits.begin (), deposits.end (), [&txid] (auto const & candidate) {
					return candidate.txid.to_string () == txid;
				});
				bool const matching = output != deposits.end () && account == account_text;
				bool const mature = matching && deposit_state == state::mature;
				bool const missing = matching && deposit_state == state::local;
				auto const status = !matching ? "unknown" : missing ? "local"
				: mature                                            ? "confirmed"
																	: "mempool";
				response->body () = '{' + view + R"(,"bitcoin_network":"regtest","bitcoin_genesis":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","maturity_confirmations":6,"txid":")"
				+ txid + R"(","account_public_key":")" + account + R"(","status":")" + status
				+ R"(","verified_inclusion":)" + (mature ? "true" : "false") + R"(,"mature":)" + (mature ? "true" : "false")
				+ R"(,"confirmations":)" + (mature ? "6" : "0") + R"(,"matching_outputs":)"
				+ (matching && !missing ? R"([{"vout":)" + std::to_string (output->vout) + R"(,"value_sats":)" + std::to_string (output->satoshis) + "}]" : "[]") + '}';
			}
			else
			{
				response->result (http::status::not_found);
				response->body () = "{}";
			}
		}
		response->set (http::field::content_type, "application/json");
		response->keep_alive (false);
		response->prepare_payload ();
		http::async_write (item->socket, *response, [item, response] (boost::system::error_code const &, std::size_t) {});
	}

	std::string const account_text;
	std::vector<deposit> const deposits;
	std::string const address;
	asio::io_context io;
	tcp::acceptor acceptor;
	std::thread worker;
	std::mutex mutex;
	state deposit_state{ state::immature };
	bool available{ true };
	std::uint64_t revision{ 1 };
	std::atomic_size_t deposit_requests{ 0 };
};
}
