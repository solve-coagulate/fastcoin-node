// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/lib/block_sideband.hpp>
#include <nano/lib/block_type.hpp>
#include <nano/lib/blocks.hpp>
#include <nano/lib/files.hpp>
#include <nano/lib/logging.hpp>
#include <nano/lib/stats.hpp>
#include <nano/lib/tomlconfig.hpp>
#include <nano/lib/work_version.hpp>
#include <nano/node/fastcoin_bitcoin_service.hpp>
#include <nano/node/ipc/ipc_config.hpp>
#include <nano/node/json_handler.hpp>
#include <nano/node/node.hpp>
#include <nano/node/node_rpc_config.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/node/websocketconfig.hpp>
#include <nano/secure/fastcoin_claim_verifier.hpp>
#include <nano/secure/ledger.hpp>
#include <nano/secure/network_params.hpp>
#include <nano/test_common/make_store.hpp>
#include <nano/test_common/system.hpp>
#include <nano/weights/bootstrap_weights.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <filesystem>
#include <limits>
#include <memory>
#include <sstream>

TEST (fastcoin_profiles, separate_networks_and_service_defaults)
{
	auto const profiles = std::array{
		std::pair{ nano::network_type::fastcoin_main_network, "fastcoin" },
		std::pair{ nano::network_type::fastcoin_test_network, "fastcoin-test" }
	};
	for (auto const & [profile, name] : profiles)
	{
		SCOPED_TRACE (name);
		ASSERT_EQ (nano::parse_network (name), profile);
		EXPECT_EQ (nano::to_string (profile), name);
		nano::network_params params{ profile };
		nano::node_config config{ params };
		auto const port = profile == nano::network_type::fastcoin_main_network ? 18075 : 28075;
		EXPECT_EQ (params.network.get_current_network_as_string (), name);
		EXPECT_TRUE (params.network.is_fastcoin_network ());
		EXPECT_FALSE (params.network.is_dev_network ());
		EXPECT_FALSE (params.ledger.has_ledger_genesis);
		EXPECT_EQ (params.ledger.genesis_amount, 0);
		EXPECT_TRUE (params.ledger.genesis->account ().is_zero ());
		EXPECT_TRUE (params.ledger.genesis->block_signature ().is_zero ());
		EXPECT_FALSE (params.ledger.epochs.is_epoch_link (nano::link{}));
		EXPECT_EQ (nano::get_bootstrap_weights (profile).max_blocks, 0);
		EXPECT_TRUE (config.preconfigured_peers.empty ());
		EXPECT_TRUE (config.preconfigured_representatives.empty ());
		EXPECT_EQ (config.online_weight_minimum, nano::amount{ 10 });
		EXPECT_EQ (config.vote_minimum, nano::amount{ 10 });
		EXPECT_EQ (config.representative_vote_weight_minimum, nano::amount{ 1 });
		EXPECT_EQ (config.rep_crawler_weight_minimum, nano::amount{ 1 });
		EXPECT_EQ (params.kdf_work, 64 * 1024);
		EXPECT_EQ (params.node.weight_interval, std::chrono::minutes (5));
		EXPECT_EQ (params.node.weight_cutoff, std::chrono::weeks (2));
		EXPECT_EQ (params.network.default_node_port, port);
		EXPECT_EQ (params.network.default_rpc_port, port + 1);
		EXPECT_EQ (params.network.default_ipc_port, port + 2);
		EXPECT_EQ (params.network.default_websocket_port, port + 3);
		EXPECT_EQ (config.websocket_config->address, "::1");
		EXPECT_FALSE (config.websocket_config->enabled);
		EXPECT_FALSE (config.ipc_config->transport_tcp.enabled);
		EXPECT_FALSE (config.ipc_config->transport_domain.enabled);
		EXPECT_TRUE (config.fastcoin_profile_error ().empty ());
		EXPECT_NE (nano::working_path (profile), nano::working_path (nano::network_type::fastcoin_dev_network));
	}
	nano::network_params main_params{ nano::network_type::fastcoin_main_network };
	nano::node_config main{ main_params };
	nano::network_params test_params{ nano::network_type::fastcoin_test_network };
	nano::node_config test{ test_params };
	EXPECT_TRUE (main.fastcoin_bitcoin_spv_servers.empty ());
	EXPECT_TRUE (test.fastcoin_bitcoin_spv_servers.empty ());
	EXPECT_NE (main.ipc_config->transport_domain.path, test.ipc_config->transport_domain.path);
	EXPECT_NE (nano::working_path (nano::network_type::fastcoin_main_network), nano::working_path (nano::network_type::fastcoin_test_network));
	EXPECT_NE (main.network_identifier (), test.network_identifier ());
	EXPECT_NE (nano::network_type::fastcoin_main_network, nano::network_type::fastcoin_test_network);
}

TEST (fastcoin_profiles, canonical_mainnet_and_testnet_parameters)
{
	nano::network_params main_params{ nano::network_type::fastcoin_main_network };
	nano::node_config main{ main_params };
	EXPECT_TRUE (main.network_identifier ().is_zero ());
	EXPECT_EQ (main.fastcoin_bitcoin_network, "mainnet");
	EXPECT_EQ (main.fastcoin_bitcoin_required_confirmations, 1008);
	{
		auto invalid = main;
		invalid.fastcoin_bitcoin_network_id = std::string (64, '1');
		EXPECT_FALSE (invalid.fastcoin_profile_error ().empty ());
	}
	{
		auto invalid = main;
		invalid.fastcoin_bitcoin_network = "testnet4";
		EXPECT_FALSE (invalid.fastcoin_profile_error ().empty ());
	}
	{
		auto invalid = main;
		invalid.fastcoin_bitcoin_required_confirmations = 72;
		EXPECT_TRUE (invalid.fastcoin_profile_error ().empty ());
	}

	nano::network_params test_params{ nano::network_type::fastcoin_test_network };
	nano::node_config test{ test_params };
	EXPECT_FALSE (test.network_identifier ().is_zero ());
	EXPECT_EQ (test.network_identifier ().to_string (), "0000000000000000000000000000000000000000000000000000000000000001");
	EXPECT_EQ (test.fastcoin_bitcoin_network, "testnet4");
	EXPECT_EQ (test.fastcoin_bitcoin_required_confirmations, 6);
	{
		auto invalid = test;
		invalid.fastcoin_bitcoin_network_id = std::string (64, '0');
		EXPECT_FALSE (invalid.fastcoin_profile_error ().empty ());
	}
	{
		auto invalid = test;
		invalid.fastcoin_bitcoin_network = "mainnet";
		EXPECT_FALSE (invalid.fastcoin_profile_error ().empty ());
	}
	{
		auto invalid = test;
		invalid.fastcoin_bitcoin_required_confirmations = 72;
		EXPECT_TRUE (invalid.fastcoin_profile_error ().empty ());
	}

	for (auto const profile : { nano::network_type::fastcoin_main_network, nano::network_type::fastcoin_test_network })
	{
		nano::network_params params{ profile };
		nano::node_config config{ params };
		EXPECT_TRUE (config.fastcoin_bitcoin_p2p_enabled);
		EXPECT_TRUE (config.fastcoin_bitcoin_headers_enabled);
		EXPECT_TRUE (config.fastcoin_bitcoin_evidence_enabled);
		EXPECT_TRUE (config.fastcoin_bitcoin_gossip_enabled);
		EXPECT_TRUE (config.fastcoin_bitcoin_account_inventory_enabled);
		config.fastcoin_bitcoin_p2p_enabled = false;
		config.fastcoin_bitcoin_headers_enabled = false;
		config.fastcoin_bitcoin_evidence_enabled = false;
		config.fastcoin_bitcoin_gossip_enabled = false;
		config.fastcoin_bitcoin_account_inventory_enabled = false;
		nano::tomlconfig serialized;
		ASSERT_FALSE (config.serialize_toml (serialized));
		std::ostringstream output;
		serialized.write (output);
		std::istringstream input{ output.str () };
		nano::tomlconfig parsed;
		ASSERT_FALSE (parsed.read (input));
		nano::node_config roundtrip{ params };
		auto error = roundtrip.deserialize_toml (parsed);
		ASSERT_FALSE (error) << error.get_message ();
		EXPECT_EQ (roundtrip.network_identifier (), config.network_identifier ());
		EXPECT_EQ (roundtrip.fastcoin_bitcoin_network, config.fastcoin_bitcoin_network);
		EXPECT_FALSE (roundtrip.fastcoin_bitcoin_p2p_enabled);
		EXPECT_FALSE (roundtrip.fastcoin_bitcoin_headers_enabled);
		EXPECT_FALSE (roundtrip.fastcoin_bitcoin_evidence_enabled);
		EXPECT_FALSE (roundtrip.fastcoin_bitcoin_gossip_enabled);
		EXPECT_FALSE (roundtrip.fastcoin_bitcoin_account_inventory_enabled);
	}
}

TEST (fastcoin_profiles, modern_subtype_work_starts_at_epoch_zero)
{
	nano::network_params params{ nano::network_type::fastcoin_main_network };
	auto const version = nano::work_version::work_1;
	for (auto epoch : { nano::epoch::epoch_0, nano::epoch::epoch_1, nano::epoch::epoch_2 })
	{
		EXPECT_EQ (params.work.threshold (version, nano::block_details{ epoch, true, false, false }), 0xfffffff800000000ULL);
		EXPECT_EQ (params.work.threshold (version, nano::block_details{ epoch, false, false, false }), 0xfffffff800000000ULL);
		EXPECT_EQ (params.work.threshold (version, nano::block_details{ epoch, false, true, false }), 0xfffffe0000000000ULL);
	}
	EXPECT_EQ (params.work.threshold_entry (version, nano::block_type::state), 0xfffffe0000000000ULL);
	EXPECT_EQ (params.work.threshold_entry (version, nano::block_type::receive), 0xfffffe0000000000ULL);
	EXPECT_EQ (params.work.threshold_entry (version, nano::block_type::open), 0xfffffe0000000000ULL);
	EXPECT_EQ (params.work.threshold_entry (version, nano::block_type::send), 0xfffffff800000000ULL);
	EXPECT_EQ (params.work.threshold_entry (version, nano::block_type::change), 0xfffffff800000000ULL);
	EXPECT_EQ (params.work.base, 0xfffffff800000000ULL);
	EXPECT_EQ (params.work.entry, 0xfffffe0000000000ULL);

	nano::network_params test{ nano::network_type::fastcoin_test_network };
	nano::network_params dev{ nano::network_type::fastcoin_dev_network };
	EXPECT_EQ (dev.kdf_work, 8);
	EXPECT_EQ (dev.network.default_node_port, 44100);
	EXPECT_FALSE (test.work.subtype_thresholds);
	EXPECT_EQ (test.work.threshold (nano::block_details{ nano::epoch::epoch_0, false, true, false }), dev.work.epoch_1);
	EXPECT_EQ (dev.work.epoch_1, nano::work_thresholds::publish_dev.epoch_1);
	EXPECT_EQ (nano::work_thresholds::publish_full.threshold (nano::block_details{ nano::epoch::epoch_0, false, true, false }), nano::work_thresholds::publish_full.epoch_1);
}

TEST (fastcoin_profiles, bitcoin_mainnet_identifier_uses_internal_byte_order)
{
	nano::uint256_union displayed;
	ASSERT_FALSE (displayed.decode_hex ("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"));
	auto const internal = nano::fastcoin::bitcoin_genesis ("mainnet");
	EXPECT_TRUE (std::equal (internal.begin (), internal.end (), displayed.bytes.rbegin ()));
	EXPECT_NE (internal, nano::fastcoin::bitcoin_genesis ("testnet4"));
}

TEST (fastcoin_profiles, testnet_receives_from_one_raw)
{
	nano::network_params test_params{ nano::network_type::fastcoin_test_network };
	nano::network_params main_params{ nano::network_type::fastcoin_main_network };
	nano::node_config test{ test_params };
	nano::node_config main{ main_params };
	EXPECT_EQ (test.receive_minimum, nano::amount{ 1 });
	EXPECT_GT (main.receive_minimum.number (), test.receive_minimum.number ());
}

namespace
{
class profile_claim_verifier final : public nano::fastcoin::claim_verifier
{
public:
	nano::fastcoin::state_claim_verification_result verify_state_claim (nano::account const &, nano::link const & link) const override
	{
		nano::fastcoin::state_claim_verification_result result;
		result.status = nano::fastcoin::claim_verification_status::valid;
		result.bitcoin_genesis = nano::fastcoin::bitcoin_genesis ("mainnet");
		std::reverse_copy (link.bytes.begin (), link.bytes.end (), result.txid.begin ());
		result.outputs.push_back ({ 0, nano::amount{ 100 } });
		return result;
	}
};
}

TEST (fastcoin_profiles, epoch_zero_claim_receive_and_send_enforce_distinct_work)
{
	// Exercise the production dispatch with cheap thresholds; do not mine mainnet work in a unit test.
	nano::network_params params{ nano::network_type::fastcoin_main_network };
	params.work = nano::work_thresholds{ 0x8000000000000000ULL, 0x8000000000000000ULL, 0, true };
	nano::keypair owner, receiver;
	nano::logger logger;
	nano::stats stats{ logger };
	auto store = nano::test::make_store (std::filesystem::path{ "build/fastcoin-profile-work-" + owner.pub.to_string () });
	nano::ledger_options options;
	options.fastcoin_claim_verifier = std::make_shared<profile_claim_verifier> ();
	nano::ledger ledger{ *store, params, stats, logger, options };
	auto transaction = ledger.tx_begin_write ();
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{}, owner.pub, nano::amount{ 100 }, nano::link{ 123 }, owner.prv, owner.pub, 0);
	ASSERT_EQ (ledger.process (transaction, claim), nano::block_status::progress);
	auto send = std::make_shared<nano::state_block> (owner.pub, claim->hash (), owner.pub, nano::amount{ 90 }, receiver.pub, owner.prv, owner.pub, 0);
	auto choose_work = [&params] (nano::block & block, bool sufficient) {
		for (uint64_t nonce = 0; nonce < 1024; ++nonce)
		{
			block.block_work_set (nonce);
			if ((params.work.difficulty (block) >= params.work.epoch_2) == sufficient)
				return true;
		}
		return false;
	};
	ASSERT_TRUE (choose_work (*send, false));
	EXPECT_EQ (ledger.process (transaction, send), nano::block_status::insufficient_work);
	ASSERT_TRUE (choose_work (*send, true));
	ASSERT_EQ (ledger.process (transaction, send), nano::block_status::progress);
	// A legacy open receiving an epoch-0 state send uses the same low receive threshold.
	auto open = std::make_shared<nano::open_block> (send->hash (), receiver.pub, receiver.pub, receiver.prv, receiver.pub, 0);
	ASSERT_TRUE (choose_work (*open, false));
	EXPECT_EQ (ledger.process (transaction, open), nano::block_status::progress);
	ledger.verify_consistency (transaction);
}

TEST (fastcoin_profiles, legacy_rpc_work_uses_subtype_thresholds)
{
	nano::test::system system;
	nano::keypair owner;
	nano::open_block open{ nano::block_hash{ 123 }, owner.pub, owner.pub, owner.prv, owner.pub, 0 };
	nano::receive_block receive{ nano::block_hash{ 124 }, nano::block_hash{ 123 }, owner.prv, owner.pub, 0 };
	nano::send_block send{ nano::block_hash{ 124 }, owner.pub, nano::amount{ 1 }, owner.prv, owner.pub, 0 };
	nano::change_block change{ nano::block_hash{ 124 }, owner.pub, owner.prv, owner.pub, 0 };
	for (auto const profile : { nano::network_type::fastcoin_main_network, nano::network_type::nano_dev_network })
	{
		nano::network_params params{ profile };
		nano::node_config config{ params };
		auto const path = std::filesystem::path{ "build/fastcoin-profile-rpc-work-" + owner.pub.to_string () + "-" + std::string{ nano::to_string (profile) } };
		std::filesystem::create_directories (path);
		nano::node node{ path, config, system.work, nano::node_flags{} };
		nano::node_rpc_config rpc_config;
		nano::json_handler handler{ node, rpc_config, "{}", [] (auto const &) {} };
		if (profile == nano::network_type::fastcoin_main_network)
		{
			// The RPC helper must recognize legacy receive/open without a state link or local previous block.
			EXPECT_EQ (handler.difficulty_ledger (open), 0xfffffe0000000000ULL);
			EXPECT_EQ (handler.difficulty_ledger (receive), 0xfffffe0000000000ULL);
			EXPECT_EQ (handler.difficulty_ledger (send), 0xfffffff800000000ULL);
			EXPECT_EQ (handler.difficulty_ledger (change), 0xfffffff800000000ULL);
		}
		else
		{
			// Preserve inherited Nano's fallback for legacy blocks whose ledger context is unavailable.
			EXPECT_EQ (handler.difficulty_ledger (open), node.default_difficulty (open.work_version ()));
			EXPECT_EQ (handler.difficulty_ledger (receive), node.default_difficulty (receive.work_version ()));
			EXPECT_EQ (handler.difficulty_ledger (send), node.default_difficulty (send.work_version ()));
			EXPECT_EQ (handler.difficulty_ledger (change), node.default_difficulty (change.work_version ()));
		}
	}
}
