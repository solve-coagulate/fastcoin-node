// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/lib/blocks.hpp>
#include <nano/lib/files.hpp>
#include <nano/node/fastcoin_bitcoin_service.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/node/wallet.hpp>
#include <nano/qt/bitcoin_address.hpp>
#include <nano/qt/qt.hpp>
#include <nano/secure/fastcoin_amount.hpp>
#include <nano/secure/ledger.hpp>
#include <nano/secure/ledger_set_any.hpp>
#include <nano/store/ledger/fastcoin_outpoint.hpp>
#include <nano/store/ledger_store.hpp>
#include <nano/test_common/fastcoin_verifier.hpp>
#include <nano/test_common/system.hpp>
#include <nano/test_common/testutil.hpp>

#include <gtest/gtest.h>

#include <QDialog>
#include <QListWidget>
#include <QScopeGuard>
#include <QTimer>
#include <nano/qt_test/QTest>

using namespace std::chrono_literals;

extern QApplication * test_application;

TEST (qt_wallet, fastcoin_deposits_and_claims)
{
	nano::keypair owner, other, representative;
	using verifier_fixture = nano::test::fastcoin_verifier;
	verifier_fixture::deposit const first{ nano::block_hash{ 101 }, 1, 7 };
	verifier_fixture::deposit const second{ nano::block_hash{ 202 }, 2, 13 };
	verifier_fixture verifier{ owner.pub, { first, second }, nano_qt::bitcoin_burn_address ("regtest", owner.pub.bytes) };
	nano_qt::eventloop_processor processor;
	nano::test::system system;
	nano::network_params const params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.enable_voting = true;
	config.enable_upnp = false;
	config.preconfigured_peers.clear ();
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_network = "regtest";
	config.fastcoin_bitcoin_verifier_host = "127.0.0.1";
	config.fastcoin_bitcoin_verifier_port = std::to_string (verifier.port ());
	config.fastcoin_bitcoin_required_confirmations = 6;
	config.fastcoin_bitcoin_sync_interval_seconds = 1;
	config.fastcoin_bitcoin_verifier_timeout_ms = 1'000;
	nano::node_flags flags;
	flags.disable_bootstrap_listener = true;
	flags.disable_ongoing_bootstrap = true;
	flags.disable_tcp_realtime = true;
	auto node = std::make_shared<nano::node> (nano::unique_path (nano::network_type::fastcoin_dev_network), config, system.work, flags);
	node->start ();
	ASSERT_TIMELY (10s, node->fastcoin_bitcoin_service_impl->is_synchronized ());
	auto voting_wallet = node->wallets.create (nano::random_wallet_id ());
	ASSERT_TRUE (voting_wallet->insert_adhoc (representative.prv, false));
	auto store = node->wallets.create (nano::random_wallet_id ());
	ASSERT_TRUE (store->insert_adhoc (other.prv, false));
	ASSERT_TRUE (store->insert_adhoc (owner.prv, false));
	store->set_representative (representative.pub);
	auto wallet = std::make_shared<nano_qt::wallet> (*test_application, processor, *node, store, owner.pub);
	wallet->start ();
	wallet->client_window->show ();
	auto stop_wallet = qScopeGuard ([&] {
		wallet->client_window->hide ();
		node->stop ();
		QCoreApplication::sendPostedEvents (&processor);
	});

	auto const find_button = [] (QWidget & widget, QString const & text) -> QPushButton * {
		for (auto * button : widget.findChildren<QPushButton *> ())
		{
			if (button->text () == text)
				return button;
		}
		return nullptr;
	};
	auto * deposits = find_button (*wallet->self.window, "Bitcoin deposits…");
	ASSERT_NE (nullptr, deposits);
	auto const wait_for_ui = [&system] (auto const & predicate) {
		return system.poll_until_true (10s, [&predicate] {
			test_application->processEvents ();
			return predicate ();
		});
	};
	bool dialog_opened = false;
	QTimer drive_dialog;
	drive_dialog.setSingleShot (true);
	QObject::connect (&drive_dialog, &QTimer::timeout, [&] {
		auto * dialog = wallet->self.window->findChild<QDialog *> ();
		ASSERT_NE (nullptr, dialog);
		auto close_dialog = qScopeGuard ([dialog] { dialog->reject (); });
		dialog_opened = true;
		auto * list = dialog->findChild<QListWidget *> ();
		ASSERT_NE (nullptr, list);
		EXPECT_EQ (QStringLiteral ("Bitcoin deposits"), list->accessibleName ());
		auto * refresh = find_button (*dialog, "Refresh");
		auto * claim = find_button (*dialog, "Claim transaction");
		ASSERT_NE (nullptr, refresh);
		ASSERT_NE (nullptr, claim);

		ASSERT_NO_ERROR (wait_for_ui ([&] { return list->count () == 2 && refresh->isEnabled (); }));
		list->setCurrentRow (0);
		EXPECT_TRUE (list->item (0)->text ().contains ("0 confirmations"));
		EXPECT_FALSE (claim->isEnabled ());
		EXPECT_EQ (0, node->ledger.block_count ());

		verifier.set_state (verifier_fixture::state::mature);
		QTest::mouseClick (refresh, Qt::LeftButton);
		ASSERT_NO_ERROR (wait_for_ui ([&] { return claim->isEnabled (); }));
		EXPECT_TRUE (list->item (0)->text ().contains ("Ready to claim"));
		EXPECT_EQ (0, node->ledger.block_count ());

		auto const verify_claim = [&] (verifier_fixture::deposit const & deposit, nano::block_hash const & previous, nano::amount const & balance, unsigned height) {
			auto const ledger_tx = node->ledger.tx_begin_read ();
			auto const info = node->ledger.any.account_get (ledger_tx, owner.pub);
			ASSERT_TRUE (info);
			EXPECT_EQ (balance, info->balance);
			EXPECT_EQ (representative.pub, info->representative);
			EXPECT_EQ (height, info->block_count);
			EXPECT_FALSE (node->ledger.any.account_get (ledger_tx, other.pub));
			auto const block = node->ledger.any.block_get (ledger_tx, info->head);
			ASSERT_TRUE (block);
			EXPECT_EQ (previous, block->previous ());
			auto const outpoints = node->store.fastcoin_outpoint.for_claim_block (ledger_tx, info->head);
			ASSERT_EQ (1, outpoints.size ());
			nano::store::ledger::fastcoin_outpoint_key expected_key{ nano::fastcoin::bitcoin_genesis ("regtest"), {}, deposit.vout };
			std::reverse_copy (deposit.txid.bytes.begin (), deposit.txid.bytes.end (), expected_key.txid.begin ());
			auto const amount = nano::fastcoin::amount_from_satoshis (deposit.satoshis).value ();
			auto const expected_claim = nano::store::ledger::fastcoin_outpoint_info{ info->head, owner.pub, amount };
			EXPECT_EQ (expected_key, outpoints.front ().first);
			EXPECT_EQ (expected_claim, outpoints.front ().second);
		};
		auto const claim_row = [&] (int row, verifier_fixture::deposit const & deposit) {
			list->setCurrentRow (row);
			ASSERT_EQ (QStringLiteral ("%1:%2").arg (QString::fromStdString (deposit.txid.to_string ())).arg (deposit.vout), list->item (row)->toolTip ());
			ASSERT_NO_ERROR (wait_for_ui ([&] { return claim->isEnabled (); }));
			QTest::mouseClick (claim, Qt::LeftButton);
			ASSERT_NO_ERROR (wait_for_ui ([&] {
				return refresh->isEnabled () && list->count () == 2 && list->item (row)->text ().contains ("Claimed");
			}));
			EXPECT_FALSE (claim->isEnabled ());
		};
		ASSERT_NO_FATAL_FAILURE (claim_row (0, first));
		ASSERT_NO_FATAL_FAILURE (verify_claim (first, {}, nano::fastcoin::amount_from_satoshis (first.satoshis).value (), 1));
		auto const opened = node->ledger.any.account_get (node->ledger.tx_begin_read (), owner.pub)->head;
		ASSERT_NO_ERROR (wait_for_ui ([&] { return node->block_confirmed (opened); }));
		ASSERT_NO_FATAL_FAILURE (claim_row (1, second));
		auto const total = nano::fastcoin::amount_from_satoshis (first.satoshis + second.satoshis).value ();
		ASSERT_NO_FATAL_FAILURE (verify_claim (second, opened, total, 2));
		auto const frontier = node->ledger.any.account_get (node->ledger.tx_begin_read (), owner.pub)->head;
		ASSERT_NO_ERROR (wait_for_ui ([&] { return node->block_confirmed (frontier); }));
		wallet->history.refresh ();
		ASSERT_EQ (2, wallet->history.model->rowCount ());
		for (auto row = 0; row < 2; ++row)
		{
			auto const & deposit = row == 0 ? second : first;
			EXPECT_EQ (QStringLiteral ("Bitcoin claim"), wallet->history.model->item (row, 0)->text ());
			EXPECT_EQ (QString::fromStdString (deposit.txid.to_string ()), wallet->history.model->item (row, 1)->text ());
			auto const amount = nano::fastcoin::amount_from_satoshis (deposit.satoshis).value ();
			EXPECT_EQ (QString::fromStdString (wallet->format_balance (amount.number ())), wallet->history.model->item (row, 2)->text ());
		}

		QTest::mouseClick (refresh, Qt::LeftButton);
		ASSERT_NO_ERROR (wait_for_ui ([&] { return refresh->isEnabled (); }));
		ASSERT_EQ (2, list->count ());
		for (int row = 0; row < list->count (); ++row)
		{
			list->setCurrentRow (row);
			EXPECT_TRUE (list->item (row)->text ().contains ("Claimed"));
			EXPECT_FALSE (claim->isEnabled ());
		}
		EXPECT_EQ (2, node->ledger.block_count ());
		EXPECT_EQ (total, node->store.fastcoin_outpoint.total_issued (node->ledger.tx_begin_read ()));
	});
	drive_dialog.start (0);
	deposits->click ();
	EXPECT_TRUE (dialog_opened);
}
