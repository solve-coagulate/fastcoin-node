// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/lib/blocks.hpp>
#include <nano/lib/files.hpp>
#include <nano/node/backlog_scan.hpp>
#include <nano/node/cementing_set.hpp>
#include <nano/node/election.hpp>
#include <nano/node/fastcoin_bitcoin_service.hpp>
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
#include <nano/test_common/fastcoin_verifier.hpp>
#include <nano/test_common/system.hpp>
#include <nano/test_common/testutil.hpp>

#include <gtest/gtest.h>

using namespace std::chrono_literals;

namespace
{
nano::node_config lifecycle_config (nano::test::system & system, nano::test::fastcoin_verifier const & verifier)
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
	nano::test::fastcoin_verifier verifier{ owner.pub, txid };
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
		for (auto const & block : { claim, send, receive })
			ASSERT_TRUE (node->work_generate_blocking (*block));
		ASSERT_EQ (nano::block_status::gap_source, node->process_local (claim));
		ASSERT_TIMELY (10s, node->fastcoin_bitcoin_service_impl->verify_state_claim (owner.pub, claim->hashables.link).status == nano::fastcoin::claim_verification_status::valid_immature);
		EXPECT_EQ (nano::block_status::gap_bitcoin, node->process_local (claim));
		EXPECT_EQ (nano::block_status::gap_previous, node->process_local (send));
		EXPECT_EQ (nano::block_status::gap_source, node->process_local (receive));
		EXPECT_FALSE (node->block_or_pruned_exists (claim->hash ()));
		EXPECT_EQ (0, node->ledger.weight (owner.pub));
		EXPECT_EQ (nano::amount{ 0 }, node->store.fastcoin_outpoint.total_issued (node->ledger.tx_begin_read ()));

		verifier.set_state (nano::test::fastcoin_verifier::state::mature);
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

	verifier.set_state (nano::test::fastcoin_verifier::state::local);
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
