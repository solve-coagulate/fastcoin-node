#pragma once

#include <nano/messages/fwd.hpp>
#include <nano/node/fwd.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_candidate.hpp>
#include <nano/store/ledger/fastcoin_bitcoin_evidence.hpp>

#include <boost/property_tree/ptree_fwd.hpp>

#include <memory>

namespace nano
{
class bootstrap_service
{
public:
	bootstrap_service (nano::node_config const &, nano::node &, nano::ledger &, nano::ledger_notifications &, nano::block_processor &, nano::network &, nano::stats &, nano::logger &);
	~bootstrap_service ();

	void start ();
	void stop ();

	/**
	 * Process bootstrap messages coming from the network
	 */
	void process (nano::messages::asc_pull_ack const & message, std::shared_ptr<nano::transport::channel> const &);
	void gossip_bitcoin_candidate (nano::store::ledger::fastcoin_bitcoin_candidate const &);
	void gossip_bitcoin_evidence (nano::store::ledger::fastcoin_bitcoin_evidence const &);
	void gossip_bitcoin_spend_alert (nano::bitcoin::hash_bytes const &, nano::bitcoin::hash_bytes const &, std::vector<uint8_t> const &);
	bool announce_bitcoin_account (nano::state_block const &);
	bool bitcoin_account_discovery_available () const;
	bool has_bitcoin_account_discovery_route (nano::account const &);

	/**
	 * Clears priority and blocking accounts state
	 */
	void reset ();

	/**
	 * Adds an account to the priority set
	 */
	void prioritize (nano::account const & account);

	std::size_t blocked_size () const;
	std::size_t priority_size () const;

	bool prioritized (nano::account const &) const;
	bool blocked (nano::account const &) const;

	boost::property_tree::ptree info () const;

	struct status_result
	{
		size_t priorities;
		size_t blocking;
	};
	status_result status () const;

	nano::container_info container_info () const;

private: // Dependencies
	nano::node_config const & config;
	nano::ledger & ledger;
	nano::ledger_notifications & ledger_notifications;
	nano::block_processor & block_processor;
	nano::network & network;
	nano::stats & stats;
	nano::logger & logger;

private:
	std::unique_ptr<nano::bootstrap::bootstrap_context> ctx_impl;
	nano::bootstrap::bootstrap_context & ctx;
};
}
