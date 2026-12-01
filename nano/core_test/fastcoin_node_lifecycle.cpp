// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/boost/beast/core.hpp>
#include <nano/boost/beast/http.hpp>
#include <nano/lib/blocks.hpp>
#include <nano/lib/files.hpp>
#include <nano/node/backlog_scan.hpp>
#include <nano/node/election.hpp>
#include <nano/node/fastcoin_bitcoin_service.hpp>
#include <nano/node/cementing_set.hpp>
#include <nano/node/network.hpp>
#include <nano/node/node.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/node/scheduler/component.hpp>
#include <nano/node/scheduler/hinted.hpp>
#include <nano/node/scheduler/manual.hpp>
#include <nano/node/scheduler/optimistic.hpp>
#include <nano/node/scheduler/priority.hpp>
#include <nano/node/wallet.hpp>
#include <nano/secure/fastcoin_amount.hpp>
#include <nano/secure/ledger.hpp>
#include <nano/store/ledger/fastcoin_outpoint.hpp>
#include <nano/store/ledger_store.hpp>
#include <nano/test_common/system.hpp>
#include <nano/test_common/testutil.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <future>
#include <mutex>
#include <thread>

using namespace std::chrono_literals;

namespace
{
namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = asio::ip::tcp;

/** Local Bitcoin verdict fixture; Nano still uses its real HTTP adapter and ledger. */
class lifecycle_verifier
{
public:
	enum class state
	{
		immature,
		mature,
		local
	};

	lifecycle_verifier (nano::account const & account, nano::block_hash const & txid) :
		account_text{ account.to_string () },
		txid_text{ txid.to_string () },
		acceptor{ io, tcp::endpoint{ asio::ip::address_v4::loopback (), 0 } }
	{
		accept_next ();
		worker = std::thread{ [this] { io.run (); } };
	}

	~lifecycle_verifier ()
	{
		io.stop ();
		if (worker.joinable ()) worker.join ();
	}

	std::uint16_t port () const { return acceptor.local_endpoint ().port (); }
	std::size_t requests () const { return deposit_requests.load (); }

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
		explicit connection (asio::io_context & io) : socket{ io } {}
		tcp::socket socket;
		beast::flat_buffer buffer;
		http::request<http::string_body> request;
	};

	void accept_next ()
	{
		auto item = std::make_shared<connection> (io);
		acceptor.async_accept (item->socket, [this, item] (boost::system::error_code const & ec) {
			if (ec) return;
			http::async_read (item->socket, item->buffer, item->request, [this, item] (boost::system::error_code const & read_ec, std::size_t) {
				if (read_ec) return;
				respond (item);
			});
			accept_next ();
		});
	}

	void respond (std::shared_ptr<connection> const & item)
	{
		auto response = std::make_shared<http::response<http::string_body>> (http::status::ok, 11);
		std::string const target{ item->request.target () };
		if (target.rfind ("/v1/events", 0) == 0) std::this_thread::sleep_for (5ms);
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
			else if (target.rfind ("/v1/deposit/", 0) == 0 && target.size () == 141)
			{
				++deposit_requests;
				auto const txid = target.substr (12, 64);
				auto const account = target.substr (77);
				bool const matching = txid == txid_text && account == account_text;
				bool const mature = matching && deposit_state == state::mature;
				bool const missing = matching && deposit_state == state::local;
				auto const status = !matching ? "unknown" : missing ? "local" : mature ? "confirmed" : "mempool";
				response->body () = '{' + view + R"(,"bitcoin_network":"regtest","bitcoin_genesis":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","maturity_confirmations":6,"txid":")"
					+ txid + R"(","account_public_key":")" + account + R"(","status":")" + status
					+ R"(","verified_inclusion":)" + (mature ? "true" : "false") + R"(,"mature":)" + (mature ? "true" : "false")
					+ R"(,"confirmations":)" + (mature ? "6" : "0") + R"(,"matching_outputs":)"
					+ (matching && !missing ? R"([{"vout":0,"value_sats":1}])" : "[]") + '}';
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
	std::string const txid_text;
	asio::io_context io;
	tcp::acceptor acceptor;
	std::thread worker;
	std::mutex mutex;
	state deposit_state{ state::immature };
	bool available{ true };
	std::uint64_t revision{ 1 };
	std::atomic_size_t deposit_requests{ 0 };
};

nano::node_config lifecycle_config (nano::test::system & system, lifecycle_verifier const & verifier)
{
	static nano::network_params const params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.peering_port = system.get_available_port ();
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_network = "regtest";
	config.fastcoin_bitcoin_verifier_port = std::to_string (verifier.port ());
	config.fastcoin_bitcoin_required_confirmations = 6;
	config.fastcoin_bitcoin_sync_interval_seconds = 1;
	config.fastcoin_bitcoin_verifier_timeout_ms = 500;
	config.receive_minimum = 0;
	config.backlog_scan->enable = false;
	config.priority_scheduler->enable = false;
	config.hinted_scheduler->enable = false;
	config.optimistic_scheduler->enable = false;
	return config;
}
}

TEST (fastcoin_node_lifecycle, immature_claim_waits_and_bitcoin_is_irrelevant_after_admission)
{
	nano::keypair owner, recipient;
	nano::block_hash const txid{ 962 };
	lifecycle_verifier verifier{ owner.pub, txid };
	nano::test::system system;
	auto config = lifecycle_config (system, verifier);
	config.enable_voting = false;
	auto const path = nano::unique_path (nano::network_type::fastcoin_dev_network);
	auto const minted = nano::fastcoin::amount_from_satoshis (1).value ();
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub, minted,
		nano::link{ txid }, owner.prv, owner.pub, 0);
	auto send = std::make_shared<nano::state_block> (owner.pub, claim->hash (), owner.pub, nano::amount{ 0 },
		nano::link{ recipient.pub }, owner.prv, owner.pub, 0);
	auto receive = std::make_shared<nano::state_block> (recipient.pub, nano::block_hash{ 0 }, recipient.pub, minted,
		nano::link{ send->hash () }, recipient.prv, recipient.pub, 0);
	{
		auto node = std::make_shared<nano::node> (path, config, system.work, nano::node_flags{});
		node->start ();
		ASSERT_TIMELY (10s, node->fastcoin_bitcoin_service_impl->is_synchronized ());
		for (auto const & block : { claim, send, receive }) ASSERT_TRUE (node->work_generate_blocking (*block));
		ASSERT_EQ (nano::block_status::gap_source, node->process_local (claim));
		ASSERT_TIMELY (10s, node->fastcoin_bitcoin_service_impl->verify_state_claim (owner.pub, claim->hashables.link).status == nano::fastcoin::claim_verification_status::valid_immature);
		EXPECT_EQ (nano::block_status::gap_bitcoin, node->process_local (claim));
		EXPECT_EQ (nano::block_status::gap_previous, node->process_local (send));
		EXPECT_EQ (nano::block_status::gap_source, node->process_local (receive));
		EXPECT_FALSE (node->block_or_pruned_exists (claim->hash ()));
		EXPECT_EQ (0, node->ledger.weight (owner.pub));
		EXPECT_EQ (nano::amount{ 0 }, node->store.fastcoin_outpoint.total_issued (node->ledger.tx_begin_read ()));

		verifier.set_state (lifecycle_verifier::state::mature);
		ASSERT_TIMELY (10s, node->block_or_pruned_exists (receive->hash ()));
		EXPECT_EQ (minted, node->store.fastcoin_outpoint.total_issued (node->ledger.tx_begin_read ()));
		EXPECT_EQ (minted.number (), node->ledger.weight (recipient.pub));
		EXPECT_FALSE (node->block_confirmed (claim->hash ()));

		verifier.set_available (false);
		ASSERT_TIMELY (10s, !node->fastcoin_bitcoin_service_impl->is_synchronized ());
		EXPECT_TRUE (node->block_or_pruned_exists (receive->hash ()));
		EXPECT_EQ (minted.number (), node->ledger.weight (recipient.pub));
		node->stop ();
	}

	verifier.set_state (lifecycle_verifier::state::local);
	verifier.set_available (true);
	{
		auto node = std::make_shared<nano::node> (path, config, system.work, nano::node_flags{});
		node->start ();
		ASSERT_TIMELY (10s, node->fastcoin_bitcoin_service_impl->is_synchronized ());
		ASSERT_TRUE (node->block_or_pruned_exists (receive->hash ()));
		EXPECT_EQ (minted.number (), node->ledger.weight (recipient.pub));
		node->cementing_set.add (receive->hash ());
		ASSERT_TIMELY (10s, node->block_confirmed (receive->hash ()));
		EXPECT_TRUE (node->block_confirmed (claim->hash ()));
		EXPECT_EQ (minted, node->store.fastcoin_outpoint.total_issued (node->ledger.tx_begin_read ()));
		node->stop ();
	}
}
