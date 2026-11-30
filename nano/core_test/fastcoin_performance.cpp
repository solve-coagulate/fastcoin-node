// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/lib/blocks.hpp>
#include <nano/lib/logging.hpp>
#include <nano/lib/stats.hpp>
#include <nano/lib/work.hpp>
#include <nano/secure/fastcoin_amount.hpp>
#include <nano/secure/fastcoin_claim_verifier.hpp>
#include <nano/secure/ledger.hpp>
#include <nano/secure/network_params.hpp>
#include <nano/store/ledger/fastcoin_outpoint.hpp>
#include <nano/test_common/make_store.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
using benchmark_clock = std::chrono::steady_clock;

std::size_t benchmark_size ()
{
	if (auto value = std::getenv ("NANO_FASTCOIN_BENCHMARK_SIZE"))
	{
		auto const text = std::string{ value };
		std::size_t count{};
		auto const [end, error] = std::from_chars (text.data (), text.data () + text.size (), count);
		if (error != std::errc{} || end != text.data () + text.size () || count == 0 || count > 1'000'000)
		{
			throw std::invalid_argument{ "NANO_FASTCOIN_BENCHMARK_SIZE must be in [1..1000000]" };
		}
		return count;
	}
	return 1'000;
}

double milliseconds_since (benchmark_clock::time_point start)
{
	return std::chrono::duration<double, std::milli> (benchmark_clock::now () - start).count ();
}

class benchmark_claim_verifier final : public nano::fastcoin::claim_verifier
{
public:
	void status (nano::fastcoin::claim_verification_status next)
	{
		status_m = next;
		mature_through = 0;
		calls = 0;
	}

	void restore_through (std::size_t claim_id)
	{
		mature_through = claim_id;
	}

	nano::fastcoin::state_claim_verification_result verify_state_claim (nano::account const &, nano::link const & link) const override
	{
		++calls;
		nano::fastcoin::state_claim_verification_result result;
		result.status = link.as_block_hash ().number () <= mature_through ? nano::fastcoin::claim_verification_status::valid : status_m;
		result.bitcoin_genesis[0] = 1;
		std::reverse_copy (link.bytes.begin (), link.bytes.end (), result.txid.begin ());
		result.outputs.push_back ({ 0, *nano::fastcoin::amount_from_satoshis (1) });
		return result;
	}

	mutable std::size_t calls{};

private:
	nano::fastcoin::claim_verification_status status_m{ nano::fastcoin::claim_verification_status::valid };
	std::size_t mature_through{};
};
}

// Run explicitly with --gtest_also_run_disabled_tests and this exact filter.
// This measures ledger admission and writer-held eligibility work, not HTTP,
// production proof-of-work generation, peer consensus or durable disk throughput.
TEST (fastcoin_performance, DISABLED_backlog_and_view_refresh)
{
	auto const count = benchmark_size ();
	auto const data_path = std::filesystem::path{ "build" } / ("fastcoin-performance-" +
		std::to_string (nano::seconds_since_epoch ()) + "-" + std::to_string (count));
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::logger logger;
	nano::stats stats{ logger };
	auto store = nano::test::make_store (data_path);
	nano::work_pool pool{ params.network, 1 };
	auto verifier = std::make_shared<benchmark_claim_verifier> ();
	nano::ledger_options options;
	options.fastcoin_claim_verifier = verifier;
	nano::ledger ledger{ *store, params, stats, logger, options };
	auto const minted = *nano::fastcoin::amount_from_satoshis (1);
	nano::keypair owner, representative_a, representative_b;

	// Prepare signed blocks and development work outside the admission timers.
	auto started = benchmark_clock::now ();
	std::vector<std::shared_ptr<nano::block>> deep;
	std::vector<std::shared_ptr<nano::block>> wide;
	deep.reserve (count + 1);
	wide.reserve (count);
	auto claim = std::make_shared<nano::state_block> (owner.pub, nano::block_hash{}, representative_a.pub,
		minted, nano::link{ nano::block_hash{ 1 } }, owner.prv, owner.pub, pool.generate (owner.pub).value ());
	deep.push_back (claim);
	auto previous = claim->hash ();
	for (std::size_t index = 0; index < count; ++index)
	{
		auto const & representative = index % 2 == 0 ? representative_b.pub : representative_a.pub;
		auto change = std::make_shared<nano::state_block> (owner.pub, previous, representative,
			minted, nano::link{}, owner.prv, owner.pub, pool.generate (previous).value ());
		previous = change->hash ();
		deep.push_back (change);
		nano::keypair account;
		wide.push_back (std::make_shared<nano::state_block> (account.pub, nano::block_hash{}, representative_a.pub,
			minted, nano::link{ nano::block_hash{ index + 2 } }, account.prv, account.pub, pool.generate (account.pub).value ()));
	}
	auto const preparation_ms = milliseconds_since (started);

	// Commits are batched to reflect block processing, not one fsync per block.
	auto admit = [&] (auto const & blocks) {
		for (std::size_t begin = 0; begin < blocks.size (); begin += 256)
		{
			auto transaction = ledger.tx_begin_write ();
			for (auto index = begin; index < std::min (blocks.size (), begin + 256); ++index)
			{
				ASSERT_EQ (ledger.process (transaction, blocks[index]), nano::block_status::progress) << index;
			}
		}
	};
	started = benchmark_clock::now ();
	admit (deep);
	ASSERT_FALSE (HasFatalFailure ());
	auto const deep_process_ms = milliseconds_since (started);
	started = benchmark_clock::now ();
	admit (wide);
	ASSERT_FALSE (HasFatalFailure ());
	auto const wide_process_ms = milliseconds_since (started);
	ASSERT_EQ (ledger.block_count (), 2 * count + 1);
	auto const expected_supply = nano::amount{ minted.number () * (count + 1) };
	{
		auto transaction = ledger.tx_begin_read ();
		ASSERT_EQ (store->fastcoin_outpoint.total_issued (transaction), expected_supply);
	}
	auto eligible_total = [&] { return ledger.weight (representative_a.pub) + ledger.weight (representative_b.pub); };
	ASSERT_EQ (eligible_total (), expected_supply.number ());

	auto refresh = [&] (nano::fastcoin::claim_verification_status status) {
		verifier->status (status);
		auto const start = benchmark_clock::now ();
		{
			auto transaction = ledger.tx_begin_write ();
			ledger.refresh_voting_weights (transaction);
		}
		return milliseconds_since (start);
	};
	auto const mature_refresh_ms = refresh (nano::fastcoin::claim_verification_status::valid);
	auto const mature_calls = verifier->calls;
	ASSERT_EQ (eligible_total (), expected_supply.number ());
	auto const immature_refresh_ms = refresh (nano::fastcoin::claim_verification_status::valid_immature);
	auto const immature_calls = verifier->calls;
	ASSERT_EQ (eligible_total (), 0);
	auto const recovery_refresh_ms = refresh (nano::fastcoin::claim_verification_status::valid);
	auto const recovery_calls = verifier->calls;
	ASSERT_EQ (eligible_total (), expected_supply.number ());

	// Restore each cached verdict after one view reset, as the verifier worker does.
	refresh (nano::fastcoin::claim_verification_status::valid_immature);
	ASSERT_EQ (eligible_total (), 0);
	auto restore_verdict = [&] (std::size_t claim_id, nano::block_hash const & hash) {
		verifier->restore_through (claim_id);
		std::array const changed{ hash };
		auto transaction = ledger.tx_begin_write ();
		ledger.refresh_claim_voting_weights (transaction, changed);
	};
	verifier->calls = 0;
	started = benchmark_clock::now ();
	restore_verdict (1, claim->hash ());
	auto const deep_verdict_refresh_ms = milliseconds_since (started);
	auto const deep_verdict_calls = verifier->calls;
	ASSERT_EQ (deep_verdict_calls, 1);
	ASSERT_EQ (eligible_total (), minted.number ());
	verifier->calls = 0;
	started = benchmark_clock::now ();
	for (std::size_t index = 0; index < wide.size (); ++index)
	{
		restore_verdict (index + 2, wide[index]->hash ());
	}
	auto const independent_verdict_refresh_ms = milliseconds_since (started);
	auto const independent_verdict_calls = verifier->calls;
	ASSERT_EQ (independent_verdict_calls, count);
	ASSERT_EQ (eligible_total (), expected_supply.number ());
	{
		auto transaction = ledger.tx_begin_read ();
		ASSERT_EQ (store->fastcoin_outpoint.total_issued (transaction), expected_supply);
	}

	std::cout << std::fixed << std::setprecision (3)
		<< "FASTCOIN_BENCHMARK {\"size\":" << count
		<< ",\"blocks\":" << ledger.block_count ()
		<< ",\"prepare_ms\":" << preparation_ms
		<< ",\"deep_process_ms\":" << deep_process_ms
		<< ",\"wide_process_ms\":" << wide_process_ms
		<< ",\"mature_refresh_ms\":" << mature_refresh_ms
		<< ",\"immature_refresh_ms\":" << immature_refresh_ms
		<< ",\"recovery_refresh_ms\":" << recovery_refresh_ms
		<< ",\"mature_calls\":" << mature_calls
		<< ",\"immature_calls\":" << immature_calls
		<< ",\"recovery_calls\":" << recovery_calls
		<< ",\"deep_verdict_refresh_ms\":" << deep_verdict_refresh_ms
		<< ",\"deep_verdict_calls\":" << deep_verdict_calls
		<< ",\"independent_verdict_refresh_ms\":" << independent_verdict_refresh_ms
		<< ",\"independent_verdict_calls\":" << independent_verdict_calls
		<< ",\"data_path\":\"" << data_path.string () << "\"}" << std::endl;
}
