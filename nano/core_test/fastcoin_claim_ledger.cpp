// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/lib/block_sideband.hpp>
#include <nano/lib/block_type.hpp>
#include <nano/lib/blocks.hpp>
#include <nano/lib/logging.hpp>
#include <nano/lib/stats.hpp>
#include <nano/lib/work.hpp>
#include <nano/secure/fastcoin_amount.hpp>
#include <nano/secure/fastcoin_claim_verifier.hpp>
#include <nano/secure/ledger.hpp>
#include <nano/secure/ledger_set_any.hpp>
#include <nano/secure/ledger_set_cemented.hpp>
#include <nano/secure/network_params.hpp>
#include <nano/secure/voting_policy.hpp>
#include <nano/store/ledger/block.hpp>
#include <nano/store/ledger/fastcoin_outpoint.hpp>
#include <nano/store/ledger/final_vote.hpp>
#include <nano/store/ledger/pruned.hpp>
#include <nano/store/ledger/topology.hpp>
#include <nano/test_common/make_store.hpp>

#include <gtest/gtest.h>

#include <filesystem>
#include <limits>
#include <memory>
#include <unordered_map>
#include <vector>

namespace
{
std::filesystem::path deferred_test_store_path ();

class fixture_claim_verifier final : public nano::fastcoin::claim_verifier
{
public:
	explicit fixture_claim_verifier (nano::amount amount,
	nano::fastcoin::claim_verification_status status = nano::fastcoin::claim_verification_status::valid) :
		amount{ amount },
		status{ status }
	{
	}
	void set_status (nano::fastcoin::claim_verification_status next)
	{
		status = next;
	}
	void set_status (nano::link const & link, nano::fastcoin::claim_verification_status next)
	{
		statuses[link] = next;
	}
	bool repeat_output_index{ false };
	mutable unsigned verification_calls{ 0 };

	nano::fastcoin::state_claim_verification_result verify_state_claim (nano::account const &, nano::link const & link) const override
	{
		++verification_calls;
		nano::fastcoin::state_claim_verification_result result;
		auto const current_status = statuses.contains (link) ? statuses.at (link) : status;
		result.status = current_status;
		result.bitcoin_genesis[0] = 1;
		std::copy (link.bytes.begin (), link.bytes.end (), result.txid.begin ());
		if (current_status == nano::fastcoin::claim_verification_status::valid || current_status == nano::fastcoin::claim_verification_status::valid_immature)
		{
			auto const first = nano::amount{ amount.number () / 2 };
			result.outputs.push_back ({ 0, first });
			result.outputs.push_back ({ repeat_output_index ? 0u : 1u, nano::amount{ amount.number () - first.number () } });
		}
		return result;
	}

private:
	nano::amount amount;
	nano::fastcoin::claim_verification_status status;
	std::unordered_map<nano::link, nano::fastcoin::claim_verification_status> statuses;
};

struct claim_ledger_fixture
{
	explicit claim_ledger_fixture (std::filesystem::path store_path = {}) :
		params{ nano::network_type::fastcoin_dev_network },
		logger{},
		stats{ logger },
		store{ nano::test::make_store (store_path.empty () ? deferred_test_store_path () : std::move (store_path)) },
		work_pool{ params.network, 1 }
	{
		verifier = std::make_shared<fixture_claim_verifier> (minted);
		options.fastcoin_claim_verifier = verifier;
	}

	nano::network_params params;
	nano::logger logger;
	nano::stats stats;
	std::unique_ptr<nano::store::ledger_store> store;
	nano::work_pool work_pool;
	nano::ledger_options options;
	std::shared_ptr<fixture_claim_verifier> verifier;
	nano::amount minted{ *nano::fastcoin::amount_from_satoshis (1) };
};

std::filesystem::path deferred_test_store_path ()
{
	static uint64_t sequence{};
	return std::filesystem::path{ "build/fastcoin-claim-deferred-test-" + std::to_string (nano::seconds_since_epoch ()) + "-" + std::to_string (sequence++) };
}

}

TEST (fastcoin_state_claim, ordinary_state_shape_issues_once_and_rollback_restores_outpoint)
{
	claim_ledger_fixture fixture;
	nano::keypair owner;
	nano::block_hash txid{ 932 };
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	fixture.minted, nano::link{ txid }, owner.prv, owner.pub, fixture.work_pool.generate (owner.pub).value ());
	nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
	auto transaction = ledger.tx_begin_write ();
	EXPECT_FALSE (ledger.store.block.exists (transaction, fixture.params.ledger.genesis->hash ())) << "Fastcoin must not seed a network-genesis block";
	ASSERT_EQ (claim->type (), nano::block_type::state);
	ASSERT_EQ (ledger.process (transaction, claim), nano::block_status::progress);
	EXPECT_EQ (ledger.any.account_balance (transaction, owner.pub), fixture.minted);
	ASSERT_TRUE (ledger.flags.topo_index);
	auto indexed_claim = ledger.any.block_get (transaction, claim->hash ());
	ASSERT_TRUE (indexed_claim);
	EXPECT_EQ (1, indexed_claim->sideband ().topo_height);
	EXPECT_TRUE (ledger.store.topology.exists (transaction, { 1, claim->hash () }));
	nano::store::ledger::fastcoin_outpoint_key outpoint{ nano::bitcoin::hash_bytes{}, {}, 0 };
	outpoint.bitcoin_genesis[0] = 1;
	std::copy (txid.bytes.begin (), txid.bytes.end (), outpoint.txid.begin ());
	ASSERT_TRUE (ledger.store.fastcoin_outpoint.exists (transaction, outpoint));
	auto second_outpoint = outpoint;
	second_outpoint.vout = 1;
	ASSERT_TRUE (ledger.store.fastcoin_outpoint.exists (transaction, second_outpoint));
	EXPECT_EQ (ledger.store.fastcoin_outpoint.total_issued (transaction), fixture.minted);
	nano::keypair replay_owner;
	auto replay = std::make_shared<nano::state_block> (replay_owner.pub, nano::block_hash{ 0 }, replay_owner.pub,
	fixture.minted, nano::link{ txid }, replay_owner.prv, replay_owner.pub, fixture.work_pool.generate (replay_owner.pub).value ());
	EXPECT_EQ (ledger.process (transaction, replay), nano::block_status::unreceivable);
	EXPECT_FALSE (ledger.rollback (transaction, claim->hash ()));
	EXPECT_FALSE (ledger.store.fastcoin_outpoint.exists (transaction, outpoint));
	EXPECT_FALSE (ledger.store.fastcoin_outpoint.exists (transaction, second_outpoint));
	EXPECT_EQ (ledger.store.fastcoin_outpoint.total_issued (transaction), nano::amount{ 0 });
}

TEST (fastcoin_state_claim, bitcoin_evidence_is_rechecked_before_cementing_and_can_retry)
{
	claim_ledger_fixture fixture;
	nano::keypair owner;
	nano::block_hash txid{ 1234 };
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	fixture.minted, nano::link{ txid }, owner.prv, owner.pub, fixture.work_pool.generate (owner.pub).value ());
	nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
	auto transaction = ledger.tx_begin_write ();
	ASSERT_EQ (nano::block_status::progress, ledger.process (transaction, claim));
	ASSERT_TRUE (ledger.store.fastcoin_outpoint.has_claim (transaction, claim->hash ()));
	fixture.verifier->set_status (nano::fastcoin::claim_verification_status::valid_immature);
	bool bitcoin_deferred{};
	EXPECT_TRUE (ledger.cement (transaction, claim->hash (), 10, &bitcoin_deferred).empty ());
	EXPECT_TRUE (bitcoin_deferred);
	EXPECT_FALSE (ledger.cemented.block_exists (transaction, claim->hash ()));
	fixture.verifier->set_status (nano::fastcoin::claim_verification_status::valid);
	bitcoin_deferred = false;
	EXPECT_FALSE (ledger.cement (transaction, claim->hash (), 10, &bitcoin_deferred).empty ());
	EXPECT_FALSE (bitcoin_deferred);
	EXPECT_TRUE (ledger.cemented.block_exists (transaction, claim->hash ()));
}

TEST (fastcoin_state_claim, claim_on_existing_account_adds_issued_weight_without_pending_underflow)
{
	claim_ledger_fixture fixture;
	nano::keypair owner;
	nano::block_hash first_txid{ 930 };
	nano::block_hash second_txid{ 931 };
	auto first_claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	fixture.minted, nano::link{ first_txid }, owner.prv, owner.pub, fixture.work_pool.generate (owner.pub).value ());
	nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
	auto transaction = ledger.tx_begin_write ();
	ASSERT_EQ (nano::block_status::progress, ledger.process (transaction, first_claim));
	ledger.verify_consistency (transaction);

	auto const doubled = nano::amount{ fixture.minted.number () * 2 };
	auto second_claim = std::make_shared<nano::state_block> (owner.pub, first_claim->hash (), owner.pub,
	doubled, nano::link{ second_txid }, owner.prv, owner.pub, fixture.work_pool.generate (first_claim->hash ()).value ());
	ASSERT_EQ (nano::block_status::progress, ledger.process (transaction, second_claim));
	ledger.verify_consistency (transaction);

	EXPECT_EQ (doubled, ledger.any.account_balance (transaction, owner.pub));
	EXPECT_EQ (doubled, ledger.weight (owner.pub));
	EXPECT_EQ (nano::amount{ 0 }, ledger.rep_weights.get_weight_unused ());
	EXPECT_EQ (doubled, ledger.store.fastcoin_outpoint.total_issued (transaction));
}

TEST (fastcoin_state_claim, duplicate_verifier_output_indices_leave_claim_retryable)
{
	claim_ledger_fixture fixture;
	nano::keypair owner;
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	fixture.minted, nano::link{ nano::block_hash{ 955 } }, owner.prv, owner.pub, fixture.work_pool.generate (owner.pub).value ());
	nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
	auto transaction = ledger.tx_begin_write ();
	fixture.verifier->repeat_output_index = true;
	EXPECT_EQ (ledger.process (transaction, claim), nano::block_status::gap_source);
	EXPECT_FALSE (ledger.any.account_exists (transaction, owner.pub));
	EXPECT_FALSE (ledger.store.fastcoin_outpoint.has_claim (transaction, claim->hash ()));
	EXPECT_EQ (ledger.store.fastcoin_outpoint.total_issued (transaction), nano::amount{ 0 });

	fixture.verifier->repeat_output_index = false;
	ASSERT_EQ (ledger.process (transaction, claim), nano::block_status::progress);
	EXPECT_EQ (ledger.store.fastcoin_outpoint.total_issued (transaction), fixture.minted);
}

TEST (fastcoin_state_claim, rebuilding_topology_keeps_only_ledger_dependencies)
{
	claim_ledger_fixture fixture;
	fixture.options.enable_topo_index = false;
	nano::keypair owner;
	auto first = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	fixture.minted, nano::link{ nano::block_hash{ 956 } }, owner.prv, owner.pub, fixture.work_pool.generate (owner.pub).value ());
	auto second = std::make_shared<nano::state_block> (owner.pub, first->hash (), owner.pub,
	nano::amount{ fixture.minted.number () * 2 }, nano::link{ nano::block_hash{ 957 } }, owner.prv, owner.pub, fixture.work_pool.generate (first->hash ()).value ());
	nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
	{
		auto transaction = ledger.tx_begin_write ();
		ASSERT_EQ (ledger.process (transaction, first), nano::block_status::progress);
		ASSERT_EQ (ledger.process (transaction, second), nano::block_status::progress);
	}
	ledger.populate_topo_index ();
	auto transaction = ledger.tx_begin_read ();
	EXPECT_TRUE (ledger.store.topology.exists (transaction, { 1, first->hash () }));
	EXPECT_TRUE (ledger.store.topology.exists (transaction, { 2, second->hash () }));
}

TEST (fastcoin_state_claim, known_nano_source_link_takes_precedence_over_bitcoin_lookup)
{
	claim_ledger_fixture fixture;
	nano::keypair owner;
	nano::keypair recipient;
	nano::block_hash txid{ 942 };
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	fixture.minted, nano::link{ txid }, owner.prv, owner.pub, fixture.work_pool.generate (owner.pub).value ());
	nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
	auto transaction = ledger.tx_begin_write ();
	ASSERT_EQ (nano::block_status::progress, ledger.process (transaction, claim));

	auto const transfer = nano::amount{ fixture.minted.number () / 2 };
	auto send = std::make_shared<nano::state_block> (owner.pub, claim->hash (), owner.pub,
	nano::amount{ fixture.minted.number () - transfer.number () }, recipient.pub,
	owner.prv, owner.pub, fixture.work_pool.generate (claim->hash ()).value ());
	ASSERT_EQ (nano::block_status::progress, ledger.process (transaction, send));

	// The receive link is now a known Nano send hash. A failed Bitcoin lookup
	// must not reinterpret it as an invalid deposit txid.
	fixture.verifier->set_status (nano::fastcoin::claim_verification_status::invalid);
	auto receive = std::make_shared<nano::state_block> (recipient.pub, nano::block_hash{ 0 }, recipient.pub,
	transfer, nano::link{ send->hash () }, recipient.prv, recipient.pub, fixture.work_pool.generate (recipient.pub).value ());
	EXPECT_EQ (nano::block_status::progress, ledger.process (transaction, receive));
	EXPECT_EQ (ledger.any.account_balance (transaction, recipient.pub), transfer);
	EXPECT_EQ (ledger.store.fastcoin_outpoint.total_issued (transaction), fixture.minted);
}

TEST (fastcoin_state_claim, only_admission_depends_on_the_bitcoin_view)
{
	claim_ledger_fixture fixture;
	nano::keypair owner;
	nano::block_hash txid{ 943 };
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	fixture.minted, nano::link{ txid }, owner.prv, owner.pub, fixture.work_pool.generate (owner.pub).value ());
	nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
	nano::voting_policy policy{ ledger };
	auto transaction = ledger.tx_begin_write ();
	using status = nano::fastcoin::claim_verification_status;
	fixture.verifier->set_status (status::valid_immature);
	ASSERT_EQ (ledger.process (transaction, claim), nano::block_status::gap_bitcoin);
	EXPECT_FALSE (ledger.any.block_exists_or_pruned (transaction, claim->hash ()));
	EXPECT_FALSE (ledger.store.fastcoin_outpoint.has_claim (transaction, claim->hash ()));
	EXPECT_EQ (0, ledger.weight (owner.pub));
	fixture.verifier->set_status (status::valid);
	ASSERT_EQ (ledger.process (transaction, claim), nano::block_status::progress);
	EXPECT_EQ (fixture.minted.number (), ledger.weight (owner.pub));
	fixture.verifier->set_status (status::invalid);
	ASSERT_FALSE (ledger.rollback (transaction, claim->hash ()));
	EXPECT_EQ (ledger.process (transaction, claim), nano::block_status::unreceivable);
	fixture.verifier->set_status (status::valid);
	ASSERT_EQ (ledger.process (transaction, claim), nano::block_status::progress);
	fixture.verifier->set_status (status::invalid);
	EXPECT_EQ (fixture.minted.number (), ledger.weight (owner.pub));
	ASSERT_TRUE (policy.vote (transaction, *claim));
	auto final_vote = policy.vote_final (transaction, *claim);
	ASSERT_TRUE (final_vote);
	EXPECT_EQ (claim->hash (), final_vote->hash ());
	EXPECT_EQ (claim->hash (), ledger.store.final_vote.get (transaction, claim->qualified_root ()).value ());
	fixture.verifier->set_status (nano::fastcoin::claim_verification_status::invalid);
	auto replay = policy.vote (transaction, *claim);
	ASSERT_TRUE (replay);
	EXPECT_EQ (nano::vote_type::final, replay->type ());
	EXPECT_EQ (claim->hash (), replay->hash ());
	EXPECT_TRUE (policy.vote_final (transaction, *claim));
	EXPECT_TRUE (policy.reply_final (transaction, *claim));
}

TEST (fastcoin_state_claim, bitcoin_txid_is_not_a_nano_cementing_dependency)
{
	claim_ledger_fixture fixture;
	nano::keypair owner;
	nano::block_hash txid{ 944 };
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	fixture.minted, nano::link{ txid }, owner.prv, owner.pub, fixture.work_pool.generate (owner.pub).value ());
	nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
	auto transaction = ledger.tx_begin_write ();
	ASSERT_EQ (ledger.process (transaction, claim), nano::block_status::progress);
	EXPECT_TRUE (ledger.dependencies_cemented (transaction, *claim));
	EXPECT_TRUE (ledger.dependencies (transaction, *claim)[1].is_zero ());

	auto second = std::make_shared<nano::state_block> (owner.pub, claim->hash (), owner.pub,
	nano::amount{ fixture.minted.number () * 2 }, nano::link{ nano::block_hash{ 945 } }, owner.prv, owner.pub, fixture.work_pool.generate (claim->hash ()).value ());
	ASSERT_EQ (ledger.process (transaction, second), nano::block_status::progress);
	EXPECT_EQ (ledger.dependencies (transaction, *second)[0], claim->hash ());
	EXPECT_TRUE (ledger.dependencies (transaction, *second)[1].is_zero ());
	EXPECT_FALSE (ledger.dependencies_cemented (transaction, *second));

	nano::keypair recipient;
	auto send = std::make_shared<nano::state_block> (owner.pub, second->hash (), owner.pub,
	fixture.minted, recipient.pub, owner.prv, owner.pub, fixture.work_pool.generate (second->hash ()).value ());
	ASSERT_EQ (ledger.process (transaction, send), nano::block_status::progress);
	auto receive = std::make_shared<nano::state_block> (recipient.pub, nano::block_hash{ 0 }, recipient.pub,
	fixture.minted, nano::link{ send->hash () }, recipient.prv, recipient.pub, fixture.work_pool.generate (recipient.pub).value ());
	ASSERT_EQ (ledger.process (transaction, receive), nano::block_status::progress);
	EXPECT_EQ (ledger.dependencies (transaction, *receive)[1], send->hash ());

	// Walking ordinary dependencies must cross both claim sources without treating their txids as pruned blocks.
	EXPECT_EQ (ledger.cement (transaction, receive->hash ()).size (), 4);
	EXPECT_TRUE (ledger.cemented.block_exists (transaction, claim->hash ()));
	EXPECT_TRUE (ledger.cemented.block_exists (transaction, second->hash ()));
	EXPECT_TRUE (ledger.cemented.block_exists (transaction, receive->hash ()));
}

TEST (fastcoin_state_claim, issuance_representative_change_and_rollback_preserve_weight_totals)
{
	claim_ledger_fixture fixture;
	nano::keypair owner;
	nano::keypair representative;
	nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
	auto transaction = ledger.tx_begin_write ();
	auto first = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	fixture.minted, nano::link{ nano::block_hash{ 946 } }, owner.prv, owner.pub, fixture.work_pool.generate (owner.pub).value ());
	ASSERT_EQ (ledger.process (transaction, first), nano::block_status::progress);
	auto second = std::make_shared<nano::state_block> (owner.pub, first->hash (), representative.pub,
	nano::amount{ fixture.minted.number () * 2 }, nano::link{ nano::block_hash{ 947 } }, owner.prv, owner.pub, fixture.work_pool.generate (first->hash ()).value ());
	ASSERT_EQ (ledger.process (transaction, second), nano::block_status::progress);
	EXPECT_EQ (ledger.weight (owner.pub), 0);
	EXPECT_EQ (ledger.weight (representative.pub), fixture.minted.number () * 2);
	EXPECT_EQ (ledger.rep_weights.get_weight_unused (), 0);
	ledger.verify_consistency (transaction);

	ASSERT_FALSE (ledger.rollback (transaction, second->hash ()));
	EXPECT_EQ (ledger.weight (owner.pub), fixture.minted.number ());
	EXPECT_EQ (ledger.weight (representative.pub), 0);
	EXPECT_EQ (ledger.rep_weights.get_weight_unused (), 0);
	ledger.verify_consistency (transaction);
	ASSERT_FALSE (ledger.rollback (transaction, first->hash ()));
	EXPECT_EQ (ledger.rep_weights.get_weight_committed (), 0);
	EXPECT_EQ (ledger.rep_weights.get_weight_unused (), 0);
	ledger.verify_consistency (transaction);
}

TEST (fastcoin_state_claim, pruning_preserves_issuance_pending_receive_and_replay_protection_after_restart)
{
	auto path = deferred_test_store_path ();
	claim_ledger_fixture fixture{ path };
	fixture.options.enable_pruning = true;
	fixture.options.enable_topo_index = false;
	nano::keypair owner;
	nano::keypair recipient;
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	fixture.minted, nano::link{ nano::block_hash{ 954 } }, owner.prv, owner.pub, fixture.work_pool.generate (owner.pub).value ());
	auto send = std::make_shared<nano::state_block> (owner.pub, claim->hash (), owner.pub,
	nano::amount{ 0 }, nano::link{ recipient.pub }, owner.prv, owner.pub, fixture.work_pool.generate (claim->hash ()).value ());
	auto change = std::make_shared<nano::state_block> (owner.pub, send->hash (), recipient.pub,
	nano::amount{ 0 }, nano::link{ 0 }, owner.prv, owner.pub, fixture.work_pool.generate (send->hash ()).value ());
	{
		nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
		ASSERT_TRUE (ledger.flags.pruning);
		ASSERT_FALSE (ledger.flags.topo_index);
		auto transaction = ledger.tx_begin_write ();
		ASSERT_EQ (ledger.process (transaction, claim), nano::block_status::progress);
		ASSERT_EQ (ledger.process (transaction, send), nano::block_status::progress);
		ASSERT_EQ (ledger.process (transaction, change), nano::block_status::progress);
		ASSERT_EQ (ledger.cement (transaction, change->hash ()).size (), 3);
		// Keep the account head; prune its older send and claim back to previous=0.
		ASSERT_EQ (ledger.pruning_action (transaction, send->hash (), 128), 2);
		EXPECT_TRUE (fixture.store->pruned.exists (transaction, claim->hash ()));
		EXPECT_TRUE (fixture.store->pruned.exists (transaction, send->hash ()));
		EXPECT_FALSE (ledger.any.block_exists (transaction, claim->hash ()));
		EXPECT_TRUE (ledger.any.block_exists (transaction, change->hash ()));
		EXPECT_EQ (fixture.store->fastcoin_outpoint.for_claim_block (transaction, claim->hash ()).size (), 2);
		EXPECT_EQ (fixture.store->fastcoin_outpoint.total_issued (transaction), fixture.minted);
	}
	fixture.store.reset ();
	fixture.store = nano::test::make_store (path);
	{
		nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
		EXPECT_TRUE (ledger.flags.pruning);
		EXPECT_EQ (ledger.pruned_count (), 2);
		auto transaction = ledger.tx_begin_write ();
		// The persisted pending entry still permits receipt of a pruned Nano send.
		auto receive = std::make_shared<nano::state_block> (recipient.pub, nano::block_hash{ 0 }, recipient.pub,
		fixture.minted, nano::link{ send->hash () }, recipient.prv, recipient.pub, fixture.work_pool.generate (recipient.pub).value ());
		ASSERT_EQ (ledger.process (transaction, receive), nano::block_status::progress);
		ASSERT_EQ (ledger.cement (transaction, receive->hash ()).size (), 1);
		EXPECT_EQ (ledger.any.account_balance (transaction, recipient.pub), fixture.minted);
		EXPECT_EQ (ledger.weight (recipient.pub), fixture.minted.number ());
		EXPECT_EQ (fixture.store->fastcoin_outpoint.total_issued (transaction), fixture.minted);
		// A new signed block cannot issue the pruned claim's Bitcoin outputs again.
		auto replay = std::make_shared<nano::state_block> (owner.pub, change->hash (), recipient.pub,
		fixture.minted, claim->hashables.link, owner.prv, owner.pub, fixture.work_pool.generate (change->hash ()).value ());
		EXPECT_EQ (ledger.process (transaction, replay), nano::block_status::unreceivable);
		EXPECT_EQ (ledger.process (transaction, claim), nano::block_status::old);
		EXPECT_EQ (fixture.store->fastcoin_outpoint.for_claim_block (transaction, claim->hash ()).size (), 2);
	}
	fixture.store.reset ();
	fixture.store = nano::test::make_store (path);
	{
		nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
		auto transaction = ledger.tx_begin_read ();
		EXPECT_EQ (ledger.any.account_balance (transaction, recipient.pub), fixture.minted);
		EXPECT_EQ (ledger.weight (recipient.pub), fixture.minted.number ());
		EXPECT_EQ (fixture.store->fastcoin_outpoint.total_issued (transaction), fixture.minted);
		EXPECT_EQ (fixture.store->fastcoin_outpoint.for_claim_block (transaction, claim->hash ()).size (), 2);
	}
}

TEST (fastcoin_state_claim, admitted_claim_cements_without_bitcoin_when_previous_balance_is_pruned)
{
	claim_ledger_fixture fixture;
	fixture.options.enable_pruning = true;
	fixture.options.enable_topo_index = false;
	nano::keypair owner;
	auto first = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{ 0 }, owner.pub,
	fixture.minted, nano::link{ nano::block_hash{ 955 } }, owner.prv, owner.pub, fixture.work_pool.generate (owner.pub).value ());
	auto const total = nano::amount{ fixture.minted.number () * 2 };
	auto second = std::make_shared<nano::state_block> (owner.pub, first->hash (), owner.pub,
	total, nano::link{ nano::block_hash{ 956 } }, owner.prv, owner.pub, fixture.work_pool.generate (first->hash ()).value ());
	nano::ledger ledger{ *fixture.store, fixture.params, fixture.stats, fixture.logger, fixture.options };
	nano::voting_policy policy{ ledger };
	auto transaction = ledger.tx_begin_write ();
	ASSERT_EQ (ledger.process (transaction, first), nano::block_status::progress);
	ASSERT_EQ (ledger.cement (transaction, first->hash ()).size (), 1);
	ASSERT_EQ (ledger.process (transaction, second), nano::block_status::progress);
	ASSERT_EQ (ledger.pruning_action (transaction, first->hash (), 128), 1);
	ASSERT_FALSE (ledger.any.block_balance (transaction, first->hash ()));
	fixture.verifier->set_status (nano::fastcoin::claim_verification_status::valid_immature);
	EXPECT_TRUE (policy.vote_final (transaction, *second));
	ASSERT_EQ (ledger.cement (transaction, second->hash ()).size (), 1);
	EXPECT_EQ (ledger.any.account_balance (transaction, owner.pub), total);
	EXPECT_EQ (fixture.store->fastcoin_outpoint.total_issued (transaction), total);
}
