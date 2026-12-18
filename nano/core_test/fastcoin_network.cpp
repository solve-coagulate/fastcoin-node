#include <nano/lib/blocks.hpp>
#include <nano/lib/files.hpp>
#include <nano/lib/networks.hpp>
#include <nano/lib/tomlconfig.hpp>
#include <nano/lib/work.hpp>
#include <nano/node/cli.hpp>
#include <nano/node/json_handler.hpp>
#include <nano/node/node.hpp>
#include <nano/node/node_rpc_config.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/secure/account_info.hpp>
#include <nano/secure/fastcoin_claim_verifier.hpp>
#include <nano/secure/ledger.hpp>
#include <nano/secure/ledger_set_cemented.hpp>
#include <nano/secure/network_params.hpp>
#include <nano/store/ledger/account.hpp>
#include <nano/store/ledger_store.hpp>
#include <nano/test_common/make_store.hpp>
#include <nano/test_common/system.hpp>
#include <nano/test_common/testutil.hpp>
#include <nano/weights/bootstrap_weights.hpp>

#include <gtest/gtest.h>

#include <boost/property_tree/json_parser.hpp>

#include <atomic>
#include <chrono>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>

TEST (fastcoin_network, protocol_versions)
{
	for (auto network : { nano::network_type::fastcoin_dev_network, nano::network_type::fastcoin_main_network, nano::network_type::fastcoin_test_network })
	{
		nano::network_params params{ network };
		EXPECT_EQ (params.network.protocol_version, 0x17);
		EXPECT_EQ (params.network.protocol_version_min, 0x17);
		EXPECT_EQ (params.network.bootstrap_protocol_version_min, 0x17);
		EXPECT_EQ (params.network.topo_bootstrap_protocol_version_min, 0x17);
	}
	for (auto network : { nano::network_type::nano_dev_network, nano::network_type::nano_live_network, nano::network_type::nano_beta_network, nano::network_type::nano_test_network })
	{
		nano::network_params params{ network };
		EXPECT_EQ (params.network.protocol_version, 0x16);
		EXPECT_EQ (params.network.protocol_version_min, 0x14);
		EXPECT_EQ (params.network.bootstrap_protocol_version_min, 0x14);
		EXPECT_EQ (params.network.topo_bootstrap_protocol_version_min, 0x16);
	}
}

TEST (fastcoin_network, name_and_runtime_selection)
{
	auto parsed = nano::parse_network ("FASTCOIN-DEV");
	ASSERT_TRUE (parsed);
	EXPECT_EQ (*parsed, nano::network_type::fastcoin_dev_network);
	EXPECT_EQ (nano::to_string (*parsed), "fastcoin-dev");
	EXPECT_FALSE (nano::parse_network ("fastcoin-unknown"));
	EXPECT_NE (static_cast<uint16_t> (nano::network_type::fastcoin_dev_network), static_cast<uint16_t> (nano::network_type::nano_dev_network));
}

TEST (fastcoin_network, isolated_zero_supply_parameters)
{
	nano::network_params nano_dev_params{ nano::network_type::nano_dev_network };
	EXPECT_EQ (nano_dev_params.ledger.genesis_amount, std::numeric_limits<nano::uint128_t>::max ());
	EXPECT_EQ (nano::dev::constants.genesis_amount, std::numeric_limits<nano::uint128_t>::max ());
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	EXPECT_EQ (params.ledger.genesis_amount, nano::uint128_t{ 0 });
	ASSERT_TRUE (params.ledger.genesis);
	ASSERT_TRUE (params.ledger.genesis->has_sideband ());
	EXPECT_EQ (params.ledger.genesis->sideband ().balance.number (), nano::uint128_t{ 0 });
	EXPECT_TRUE (params.ledger.genesis->account ().is_zero ());
	EXPECT_TRUE (params.ledger.genesis->block_signature ().is_zero ());
	EXPECT_EQ (params.ledger.genesis->block_work (), 0);
	EXPECT_EQ (params.network.network (), nano::network_type::fastcoin_dev_network);
	EXPECT_TRUE (params.network.is_dev_network ());
	EXPECT_EQ (params.network.get_current_network_as_string (), "fastcoin-dev");
	EXPECT_EQ (params.network.default_node_port, 44100);
	EXPECT_EQ (params.network.default_rpc_port, 45100);
	EXPECT_EQ (params.network.default_ipc_port, 46100);
	EXPECT_EQ (params.network.default_websocket_port, 47100);
	EXPECT_EQ (nano::get_bootstrap_weights (nano::network_type::fastcoin_dev_network).max_blocks, 0);
	EXPECT_EQ (params.node.weight_interval, std::chrono::minutes (5));
	EXPECT_EQ (params.node.weight_cutoff, std::chrono::weeks (2));
	nano::network_params nano_dev{ nano::network_type::nano_dev_network };
	EXPECT_EQ (nano_dev.node.weight_interval, std::chrono::seconds (1));
	EXPECT_EQ (nano_dev.node.weight_cutoff, std::chrono::days (1));

	nano::node_config config{ params };
	EXPECT_TRUE (config.enable_voting);
	EXPECT_TRUE (config.preconfigured_representatives.empty ());
	EXPECT_TRUE (config.preconfigured_peers.empty ());
	EXPECT_EQ (config.online_weight_minimum, nano::amount{ 10 });
	EXPECT_EQ (config.vote_minimum, nano::amount{ 10 });
	EXPECT_EQ (config.representative_vote_weight_minimum, nano::amount{ 1 });
	EXPECT_EQ (config.rep_crawler_weight_minimum, nano::amount{ 1 });
	EXPECT_EQ (config.random_representative (), nano::account{});

	// An empty starter representative list is an intentional Fastcoin-dev state
	// and must survive a regular node config round-trip.
	nano::tomlconfig serialized;
	ASSERT_FALSE (config.serialize_toml (serialized));
	nano::node_config reloaded{ params };
	std::ostringstream serialized_text;
	serialized.write (serialized_text);
	std::istringstream serialized_input{ serialized_text.str () };
	nano::tomlconfig parsed;
	ASSERT_FALSE (parsed.read (serialized_input)) << parsed.get_error ().get_message ();
	auto deserialize_error = reloaded.deserialize_toml (parsed);
	ASSERT_FALSE (deserialize_error) << deserialize_error.get_message ();
	EXPECT_TRUE (reloaded.preconfigured_representatives.empty ());
	EXPECT_EQ (reloaded.online_weight_minimum, nano::amount{ 10 });
	EXPECT_EQ (reloaded.vote_minimum, nano::amount{ 10 });
	EXPECT_EQ (reloaded.representative_vote_weight_minimum, nano::amount{ 1 });
	EXPECT_EQ (reloaded.rep_crawler_weight_minimum, nano::amount{ 1 });
}

TEST (fastcoin_network, ledger_identity_is_bound_and_immutable)
{
	nano::test::system system;
	auto const path = nano::unique_path (nano::network_type::fastcoin_dev_network);
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_network_id = std::string (64, '1');
	config.fastcoin_bitcoin_network = "regtest";
	config.fastcoin_bitcoin_required_confirmations = 6;

	{
		nano::node node{ path, config, system.work, nano::node_flags{} };
		auto transaction = node.store.tx_begin_read ();
		auto network_id = node.store.meta.get_value (transaction, nano::store::meta_key::fastcoin_network_id);
		auto bitcoin_network = node.store.meta.get_value (transaction, nano::store::meta_key::fastcoin_bitcoin_network);
		ASSERT_TRUE (network_id);
		ASSERT_TRUE (bitcoin_network);
		EXPECT_EQ (*network_id, nano::uint256_union{ config.network_identifier () });
		EXPECT_EQ (*bitcoin_network, nano::uint256_union{ 1 });
		EXPECT_FALSE (node.store.meta.get_value (transaction, nano::store::meta_key::fastcoin_required_confirmations));
	}

	// The same immutable parameters reopen the newly bound empty ledger.
	{
		nano::node node{ path, config, system.work, nano::node_flags{} };
	}

	auto expect_identity_mismatch = [&] (nano::node_config const & mismatched) {
		try
		{
			nano::node node{ path, mismatched, system.work, nano::node_flags{} };
			FAIL () << "Expected Fastcoin ledger identity mismatch";
		}
		catch (std::runtime_error const & error)
		{
			EXPECT_NE (std::string{ error.what () }.find ("Fastcoin ledger identity mismatch"), std::string::npos);
		}
	};

	auto different_network_id = config;
	different_network_id.fastcoin_bitcoin_network_id = std::string (63, '1') + "2";
	expect_identity_mismatch (different_network_id);
	auto different_bitcoin_network = config;
	different_bitcoin_network.fastcoin_bitcoin_network = "testnet4";
	expect_identity_mismatch (different_bitcoin_network);
	auto different_maturity = config;
	different_maturity.fastcoin_bitcoin_required_confirmations = 7;
	{
		nano::node node{ path, different_maturity, system.work, nano::node_flags{} };
	}
}

TEST (fastcoin_network, populated_unbound_ledger_is_rejected)
{
	nano::test::system system;
	auto const path = nano::unique_path (nano::network_type::fastcoin_dev_network);
	{
		auto store = nano::test::make_store (path);
		auto transaction = store->tx_begin_write ();
		store->account.put (transaction, nano::account{ 1 }, nano::account_info{});
	}

	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_network_id = std::string (64, '1');
	config.fastcoin_bitcoin_network = "regtest";
	try
	{
		nano::node node{ path, config, system.work, nano::node_flags{} };
		FAIL () << "Expected populated unbound Fastcoin ledger to be rejected";
	}
	catch (std::runtime_error const & error)
	{
		EXPECT_NE (std::string{ error.what () }.find ("has no bound network identity"), std::string::npos);
	}
}

TEST (fastcoin_network, legacy_ledger_requires_all_bitcoin_claims_to_be_cemented)
{
	class fixture_verifier final : public nano::fastcoin::claim_verifier
	{
	public:
		nano::fastcoin::state_claim_verification_result verify_state_claim (nano::account const &, nano::link const &) const override
		{
			nano::fastcoin::state_claim_verification_result result{ nano::fastcoin::claim_verification_status::valid };
			result.outputs.push_back ({ 0, nano::amount{ 1 } });
			return result;
		}
	};

	nano::test::system system;
	auto const path = nano::unique_path (nano::network_type::fastcoin_dev_network);
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.fastcoin_bitcoin_required_confirmations = 6;
	nano::ledger_options options;
	options.fastcoin_claim_verifier = std::make_shared<fixture_verifier> ();
	nano::logger logger;
	nano::stats stats{ logger };
	nano::keypair owner;
	nano::work_pool work{ params.network, 1 };
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{}, owner.pub, nano::amount{ 1 },
	nano::link{ nano::block_hash{ 7 } }, owner.prv, owner.pub, work.generate (owner.pub).value ());
	{
		auto store = nano::test::make_store (path);
		nano::ledger ledger{ *store, params, stats, logger, options };
		auto transaction = ledger.tx_begin_write ();
		store->meta.put_value (transaction, nano::store::meta_key::fastcoin_network_id, nano::uint256_union{ config.network_identifier () });
		store->meta.put_value (transaction, nano::store::meta_key::fastcoin_bitcoin_network, nano::uint256_union{ 1 });
		store->meta.put_value (transaction, nano::store::meta_key::fastcoin_required_confirmations, nano::uint256_union{ 6 });
		ASSERT_EQ (nano::block_status::progress, ledger.process (transaction, claim));
	}
	try
	{
		nano::node node{ path, config, system.work, nano::node_flags{} };
		FAIL () << "Expected an uncemented legacy claim to block startup";
	}
	catch (std::runtime_error const & error)
	{
		EXPECT_NE (std::string_view{ error.what () }.find ("uncemented Bitcoin claims"), std::string_view::npos);
	}
	{
		auto store = nano::test::make_store (path);
		nano::ledger ledger{ *store, params, stats, logger, options };
		auto transaction = ledger.tx_begin_write ();
		EXPECT_FALSE (store->meta.get_value (transaction, nano::store::meta_key::fastcoin_admission_policy));
		ASSERT_EQ (1, ledger.cement (transaction, claim->hash ()).size ());
	}
	{
		nano::node node{ path, config, system.work, nano::node_flags{} };
		auto transaction = node.ledger.tx_begin_read ();
		EXPECT_EQ (nano::uint256_union{ 1 }, node.store.meta.get_value (transaction, nano::store::meta_key::fastcoin_admission_policy));
		EXPECT_TRUE (node.ledger.cemented.block_exists_or_pruned (transaction, claim->hash ()));
	}
}

TEST (fastcoin_network, epoch_upgrade_rpc_is_unsupported)
{
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::test::system system;
	nano::node_config config{ params };
	config.peering_port = system.get_available_port ();
	auto node = system.add_node (config);
	nano::node_rpc_config rpc_config;
	for (auto const epoch : { 1, 2 })
	{
		std::atomic<bool> replied{ false };
		auto body = std::string{ R"({"action":"epoch_upgrade","epoch":)" } + std::to_string (epoch) + "}";
		auto handler = std::make_shared<nano::json_handler> (*node, rpc_config, body, [&] (std::string const & response) {
			std::istringstream input{ response };
			boost::property_tree::ptree json;
			boost::property_tree::read_json (input, json);
			EXPECT_EQ ("Invalid epoch number", json.get<std::string> ("error"));
			replied = true;
		});
		handler->process_request ();
		ASSERT_TIMELY (std::chrono::seconds{ 5 }, replied.load ());
	}
	EXPECT_EQ (node->ledger.block_count (), 0);
}
