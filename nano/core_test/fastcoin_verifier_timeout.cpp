// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/boost/beast/core.hpp>
#include <nano/boost/beast/http.hpp>
#include <nano/node/fastcoin_bitcoin_service.hpp>
#include <nano/node/node.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/secure/ledger.hpp>
#include <nano/secure/fastcoin_amount.hpp>
#include <nano/test_common/testutil.hpp>
#include <nano/test_common/system.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

namespace
{
namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using tcp = asio::ip::tcp;

/** Answers registration and health checks; optionally stalls deposit requests. */
class stalled_verifier
{
	struct connection
	{
		explicit connection (asio::io_context & io) : socket{ io } {}
		tcp::socket socket;
		beast::flat_buffer buffer;
		http::request<http::string_body> request;
	};

public:
	explicit stalled_verifier (std::string deposit_response_a = {}) :
		acceptor{ io, tcp::endpoint{ asio::ip::address_v4::loopback (), 0 } },
		deposit_response{ std::move (deposit_response_a) }
	{
		accept_next ();
		worker = std::thread{ [this] { io.run (); } };
	}

	~stalled_verifier ()
	{
		io.stop ();
		if (worker.joinable ()) worker.join ();
	}

	std::uint16_t port () const { return acceptor.local_endpoint ().port (); }
	bool deposit_pending () const { return stalled_deposit.load (); }
	std::size_t total_deposit_requests () const { return deposit_request_count.load (); }
	std::size_t unique_deposit_requests () const
	{
		std::lock_guard guard{ requests_mutex };
		return deposit_requests.size ();
	}

private:
	void accept_next ()
	{
		auto item = std::make_shared<connection> (io);
		acceptor.async_accept (item->socket, [this, item] (boost::system::error_code const & ec) {
			if (ec) return;
			// Keep stalled deposit connections open after their request is read so
			// the client must hit its read deadline.
			connections.push_back (item);
			http::async_read (item->socket, item->buffer, item->request,
				[this, item] (boost::system::error_code const & read_ec, std::size_t) {
					if (read_ec) return;
					std::string const target{ item->request.target () };
					auto const is_event = target.rfind ("/v1/events", 0) == 0;
					if (target.rfind ("/v1/deposit/", 0) == 0)
					{
						++deposit_request_count;
						std::lock_guard guard{ requests_mutex };
						deposit_requests.insert (target);
					}
					if (target.rfind ("/v1/deposit/", 0) == 0 && deposit_response.empty ()) stalled_deposit = true;
					if (item->request.target () == "/v1/status" || is_event || !deposit_response.empty ())
					{
						auto response = std::make_shared<http::response<http::string_body>> (http::status::ok, 11);
						if (item->request.target () == "/v1/status")
						{
							response->body () = R"({"bitcoin_network":"regtest","bitcoin_genesis":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","maturity_confirmations":1008,"bitcoin_view_available":true,"verified_header_height":2000,"server_header_height":2000,"view_revision":"abc:1","verified_tip_hash":"0000000000000000000000000000000000000000000000000000000000000001"})";
						}
						else if (is_event)
						{
							std::this_thread::sleep_for (std::chrono::milliseconds{ 5 });
							response->body () = R"({"event":"timeout","view_revision":"abc:1"})";
						}
						else
						{
							response->body () = std::string{ R"({"view_revision":"abc:1","txid":")" }
								+ target.substr (12, 64) + R"(","account_public_key":")" + target.substr (77)
								+ R"(",)"
								+ (deposit_response.find (R"("bitcoin_network":)") == std::string::npos ? R"("bitcoin_network":"regtest",)" : "")
								+ deposit_response.substr (1);
						}
						response->prepare_payload ();
						http::async_write (item->socket, *response,
							[item, response] (boost::system::error_code const &, std::size_t) {});
					}
				});
			accept_next ();
		});
	}

	asio::io_context io;
	tcp::acceptor acceptor;
	std::vector<std::shared_ptr<connection>> connections;
	std::string const deposit_response;
	std::atomic_bool stalled_deposit{ false };
	std::atomic_size_t deposit_request_count{ 0 };
	mutable std::mutex requests_mutex;
	std::set<std::string> deposit_requests;
	std::thread worker;
};
}

TEST (fastcoin_verifier_timeout, stalled_response_returns_deferred_within_request_deadline)
{
	stalled_verifier verifier;
	nano::network_params network_params{ nano::network_type::fastcoin_dev_network };
	nano::test::system system;
	nano::node_config config{ network_params };
	config.peering_port = system.get_available_port ();
	config.fastcoin_bitcoin_enabled = false;
	config.fastcoin_bitcoin_network = "regtest";
	config.fastcoin_bitcoin_verifier_port = std::to_string (verifier.port ());
	config.fastcoin_bitcoin_verifier_timeout_ms = 150;
	config.fastcoin_bitcoin_sync_interval_seconds = 3600;
	auto node = system.add_node (config);
	nano::fastcoin::bitcoin_service service{ config, node->logger };

	nano::account account;
	nano::link link{ nano::block_hash{ 123 } };
	auto const started = std::chrono::steady_clock::now ();
	auto const result = service.verify_state_claim (account, link);
	EXPECT_EQ (nano::fastcoin::claim_verification_status::not_yet_synced, result.status);
	EXPECT_LT (std::chrono::steady_clock::now () - started, std::chrono::milliseconds{ 50 });

	auto const refresh_started = std::chrono::steady_clock::now ();
	service.synchronize_once ();
	auto const elapsed = std::chrono::steady_clock::now () - refresh_started;
	EXPECT_GE (elapsed, std::chrono::milliseconds{ 100 });
	EXPECT_LT (elapsed, std::chrono::seconds{ 1 });
	EXPECT_EQ (nano::fastcoin::claim_verification_status::not_yet_synced, service.verify_state_claim (account, link).status);
}

TEST (fastcoin_verifier_timeout, claim_verdict_is_bound_to_configured_maturity)
{
	nano::network_params network_params{ nano::network_type::fastcoin_dev_network };
	nano::test::system system;
	nano::node_config config{ network_params };
	config.peering_port = system.get_available_port ();
	config.fastcoin_bitcoin_network = "regtest";
	config.fastcoin_bitcoin_required_confirmations = 1008;
	auto node = system.add_node (config);

	using status = nano::fastcoin::claim_verification_status;
	auto check = [&] (std::string const & fields, status expected, bool wrong_genesis = false,
						 std::string const & outputs = R"([{"vout":0,"value_sats":1}])") {
		SCOPED_TRACE (fields);
		auto const genesis = wrong_genesis ? std::string (64, '0') : "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
		stalled_verifier verifier{ "{\"bitcoin_genesis\":\"" + genesis + R"(","matching_outputs":)" + outputs + "," + fields + "}" };
		config.fastcoin_bitcoin_verifier_port = std::to_string (verifier.port ());
		nano::fastcoin::bitcoin_service service{ config, node->logger };
		nano::account account{ 1 };
		nano::link link{ nano::block_hash{ 123 } };
		service.verify_state_claim (account, link);
		service.synchronize_once ();
		auto const result = service.verify_state_claim (account, link);
		EXPECT_EQ (expected, result.status);
		EXPECT_EQ (expected == status::not_yet_synced ? 0 : 1, result.outputs.size ());
	};

	check (R"("status":"confirmed","verified_inclusion":true,"mature":true,"maturity_confirmations":6,"confirmations":6)", status::not_yet_synced);
	check (R"("status":"confirmed","verified_inclusion":true,"mature":false,"maturity_confirmations":1008,"confirmations":1007)", status::valid_immature);
	check (R"("status":"confirmed","verified_inclusion":true,"mature":true,"maturity_confirmations":1008,"confirmations":1008)", status::valid);
	check (R"("status":"mempool","verified_inclusion":false,"mature":false,"maturity_confirmations":1008,"confirmations":0)", status::valid_immature);
	check (R"("status":"confirmed","verified_inclusion":true,"mature":true,"confirmations":1008)", status::not_yet_synced);
	check (R"("status":"confirmed","verified_inclusion":true,"mature":true,"maturity_confirmations":1008,"confirmations":-1)", status::not_yet_synced);
	check (R"("status":"confirmed","verified_inclusion":true,"mature":true,"maturity_confirmations":1008,"confirmations":4294967296)", status::not_yet_synced);
	check (R"("status":"confirmed","bitcoin_network":"testnet4","verified_inclusion":true,"mature":true,"maturity_confirmations":1008,"confirmations":1008)", status::not_yet_synced);
	check (R"("status":"confirmed","verified_inclusion":true,"mature":true,"maturity_confirmations":1008,"confirmations":1008)", status::not_yet_synced, true);
	check (R"("status":"mempool","verified_inclusion":false,"mature":false,"maturity_confirmations":1008,"confirmations":0)", status::not_yet_synced, false, R"([{"value_sats":1}])");
	check (R"("status":"mempool","verified_inclusion":false,"mature":false,"maturity_confirmations":1008,"confirmations":0)", status::not_yet_synced, false, R"([{"vout":0,"value_sats":1},{"vout":0,"value_sats":1}])");
}

TEST (fastcoin_verifier_timeout, stalled_claim_refresh_does_not_hold_ledger_writer)
{
	stalled_verifier verifier;
	nano::network_params network_params{ nano::network_type::fastcoin_dev_network };
	nano::test::system system;
	nano::node_config config{ network_params };
	config.peering_port = system.get_available_port ();
	config.enable_voting = false;
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_network = "regtest";
	config.fastcoin_bitcoin_verifier_port = std::to_string (verifier.port ());
	config.fastcoin_bitcoin_verifier_timeout_ms = 1000;
	auto node = system.add_node (config);

	nano::keypair owner;
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
		nano::fastcoin::amount_from_satoshis (1).value (), nano::link{ nano::block_hash{ 123 } }, owner.prv, owner.pub, 0);
	ASSERT_TRUE (node->work_generate_blocking (*claim));
	auto const process_started = std::chrono::steady_clock::now ();
	ASSERT_EQ (nano::block_status::gap_source, node->process_local (claim));
	EXPECT_LT (std::chrono::steady_clock::now () - process_started, std::chrono::milliseconds{ 100 });
	ASSERT_TIMELY (std::chrono::seconds{ 5 }, verifier.deposit_pending ());

	// The HTTP request remains pending for a full second. An unrelated writer
	// must acquire the ledger transaction without waiting for that request.
	auto const write_started = std::chrono::steady_clock::now ();
	{
		auto transaction = node->ledger.tx_begin_write ();
	}
	EXPECT_LT (std::chrono::steady_clock::now () - write_started, std::chrono::milliseconds{ 100 });
	EXPECT_FALSE (node->block_or_pruned_exists (claim->hash ()));
}

TEST (fastcoin_verifier_timeout, repeated_status_refreshes_visit_every_queued_claim)
{
	stalled_verifier verifier{ R"({"bitcoin_genesis":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","status":"confirmed","verified_inclusion":true,"mature":true,"maturity_confirmations":1008,"confirmations":1008,"matching_outputs":[{"vout":0,"value_sats":1}]})" };
	nano::network_params network_params{ nano::network_type::fastcoin_dev_network };
	nano::test::system system;
	nano::node_config config{ network_params };
	config.peering_port = system.get_available_port ();
	config.fastcoin_bitcoin_verifier_port = std::to_string (verifier.port ());
	config.max_unchecked_blocks = 40;
	auto node = system.add_node (config);
	nano::fastcoin::bitcoin_service service{ config, node->logger };
	for (unsigned i = 1; i <= 40; ++i)
	{
		service.verify_state_claim (nano::account{ 1 }, nano::link{ nano::block_hash{ i } });
	}
	for (unsigned refreshed = 1; refreshed <= 40; ++refreshed)
	{
		service.synchronize_once ();
		EXPECT_EQ (refreshed, verifier.unique_deposit_requests ());
	}
}

TEST (fastcoin_verifier_timeout, cache_capacity_evicts_old_verdicts)
{
	stalled_verifier verifier{ R"({"bitcoin_genesis":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","status":"confirmed","verified_inclusion":true,"mature":true,"maturity_confirmations":1008,"confirmations":1008,"matching_outputs":[{"vout":0,"value_sats":1}]})" };
	nano::network_params network_params{ nano::network_type::fastcoin_dev_network };
	nano::test::system system;
	nano::node_config config{ network_params };
	config.peering_port = system.get_available_port ();
	config.fastcoin_bitcoin_verifier_port = std::to_string (verifier.port ());
	config.max_unchecked_blocks = 1;
	auto node = system.add_node (config);
	nano::fastcoin::bitcoin_service service{ config, node->logger };
	nano::account account{ 1 };
	nano::link first{ nano::block_hash{ 1 } };
	nano::link second{ nano::block_hash{ 2 } };
	service.verify_state_claim (account, first);
	service.synchronize_once ();
	EXPECT_EQ (nano::fastcoin::claim_verification_status::valid, service.verify_state_claim (account, first).status);
	EXPECT_EQ (nano::fastcoin::claim_verification_status::not_yet_synced, service.verify_state_claim (account, second).status);
	EXPECT_EQ (nano::fastcoin::claim_verification_status::not_yet_synced, service.verify_state_claim (account, first).status);
	service.synchronize_once ();
	EXPECT_EQ (nano::fastcoin::claim_verification_status::valid, service.verify_state_claim (account, first).status);
	EXPECT_EQ (1, verifier.unique_deposit_requests ());

	// Pending ledger claims reserve room beyond unchecked capacity. Releasing
	// them must shrink the cache immediately, rather than retain its peak size.
	nano::link third{ nano::block_hash{ 3 } };
	service.track_immature_claim (account, first, nano::block_hash{ 101 });
	service.track_immature_claim (account, second, nano::block_hash{ 102 });
	service.verify_state_claim (account, second);
	service.verify_state_claim (account, third);
	service.synchronize_once ();
	EXPECT_EQ (nano::fastcoin::claim_verification_status::valid, service.verify_state_claim (account, first).status);
	service.forget_immature_claim (nano::block_hash{ 101 });
	service.forget_immature_claim (nano::block_hash{ 102 });
	EXPECT_EQ (nano::fastcoin::claim_verification_status::not_yet_synced, service.verify_state_claim (account, first).status);
	EXPECT_EQ (nano::fastcoin::claim_verification_status::not_yet_synced, service.verify_state_claim (account, second).status);
}

TEST (fastcoin_verifier_timeout, completed_claims_stop_refreshing_but_shared_pending_claims_remain)
{
	stalled_verifier verifier{ R"({"bitcoin_genesis":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","status":"confirmed","verified_inclusion":true,"mature":true,"maturity_confirmations":1008,"confirmations":1008,"matching_outputs":[{"vout":0,"value_sats":1}]})" };
	nano::test::system system;
	static nano::network_params const params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_verifier_port = std::to_string (verifier.port ());
	config.fastcoin_bitcoin_sync_interval_seconds = 1;
	auto node = system.add_node (config);
	nano::fastcoin::bitcoin_service service{ config, node->logger };
	nano::account const account{ 1 };
	nano::link const link{ nano::block_hash{ 1 } };
	service.track_immature_claim (account, link, nano::block_hash{ 101 });
	service.track_immature_claim (account, link, nano::block_hash{ 102 });
	service.verify_state_claim (account, link);
	service.synchronize_once ();
	ASSERT_EQ (1, verifier.total_deposit_requests ());
	service.forget_immature_claim (nano::block_hash{ 101 });
	EXPECT_EQ (nano::fastcoin::claim_verification_status::valid, service.verify_state_claim (account, link).status);
	service.forget_immature_claim (nano::block_hash{ 102 });
	// Even after the refresh deadline, health polling must not fetch completed history.
	std::this_thread::sleep_for (std::chrono::milliseconds{ 550 });
	service.synchronize_once ();
	EXPECT_EQ (1, verifier.total_deposit_requests ());
	// New unresolved work for the same deposit can still enqueue a fresh lookup.
	EXPECT_EQ (nano::fastcoin::claim_verification_status::not_yet_synced, service.verify_state_claim (account, link).status);
	service.synchronize_once ();
	EXPECT_EQ (2, verifier.total_deposit_requests ());
	EXPECT_EQ (nano::fastcoin::claim_verification_status::valid, service.verify_state_claim (account, link).status);
}

TEST (fastcoin_verifier_timeout, unchecked_cache_churn_keeps_tracked_claims_scheduled)
{
	stalled_verifier verifier{ R"({"bitcoin_genesis":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","status":"confirmed","verified_inclusion":true,"mature":true,"maturity_confirmations":1008,"confirmations":1008,"matching_outputs":[{"vout":0,"value_sats":1}]})" };
	nano::test::system system;
	static nano::network_params const params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_verifier_port = std::to_string (verifier.port ());
	config.max_unchecked_blocks = 1;
	auto node = system.add_node (config);
	nano::fastcoin::bitcoin_service service{ config, node->logger };
	nano::account const account{ 1 };
	nano::link const tracked{ nano::block_hash{ 1 } };
	service.verify_state_claim (account, tracked);
	service.synchronize_once ();
	service.track_immature_claim (account, tracked, nano::block_hash{ 101 });
	for (unsigned index = 2; index != 34; ++index)
	{
		EXPECT_EQ (nano::fastcoin::claim_verification_status::not_yet_synced,
		service.verify_state_claim (account, nano::link{ nano::block_hash{ index } }).status);
		EXPECT_EQ (nano::fastcoin::claim_verification_status::valid, service.verify_state_claim (account, tracked).status);
	}
	service.forget_immature_claim (nano::block_hash{ 101 });
	EXPECT_EQ (nano::fastcoin::claim_verification_status::not_yet_synced, service.verify_state_claim (account, tracked).status);
	service.synchronize_once ();
	EXPECT_EQ (nano::fastcoin::claim_verification_status::valid, service.verify_state_claim (account, tracked).status);
}

TEST (fastcoin_verifier_timeout, overdue_tracked_refresh_precedes_new_lookup)
{
	stalled_verifier verifier{ R"({"bitcoin_genesis":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","status":"confirmed","verified_inclusion":true,"mature":true,"maturity_confirmations":1008,"confirmations":1008,"matching_outputs":[{"vout":0,"value_sats":1}]})" };
	nano::test::system system;
	static nano::network_params const params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_verifier_port = std::to_string (verifier.port ());
	config.fastcoin_bitcoin_sync_interval_seconds = 1;
	auto node = system.add_node (config);
	nano::fastcoin::bitcoin_service service{ config, node->logger };
	nano::account const account{ 1 };
	nano::link const tracked{ nano::block_hash{ 1 } };
	service.track_immature_claim (account, tracked, nano::block_hash{ 101 });
	service.verify_state_claim (account, tracked);
	service.synchronize_once ();
	ASSERT_EQ (1, verifier.unique_deposit_requests ());
	std::this_thread::sleep_for (std::chrono::milliseconds{ 550 });
	service.verify_state_claim (account, nano::link{ nano::block_hash{ 2 } });
	service.synchronize_once ();
	EXPECT_EQ (2, verifier.total_deposit_requests ());
	EXPECT_EQ (1, verifier.unique_deposit_requests ()) << "fresh misses must not starve overdue active claims";
}
