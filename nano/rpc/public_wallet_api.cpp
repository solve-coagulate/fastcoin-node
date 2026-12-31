#include <nano/lib/json_error_response.hpp>
#include <nano/lib/rpc_handler_interface.hpp>
#include <nano/lib/rpcconfig.hpp>
#include <nano/node/json_handler.hpp>
#include <nano/rpc/public_wallet_api.hpp>

#include <boost/property_tree/json_parser.hpp>
#include <boost/asio/ip/address.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace
{
class public_wallet_api_handler final : public nano::rpc_handler_interface
{
public:
	public_wallet_api_handler (nano::node & node, nano::ipc::ipc_server & ipc, nano::node_rpc_config const & node_rpc_config, nano::public_wallet_api_config const & config) :
		backend{ std::make_unique<nano::inprocess_rpc_handler> (node, ipc, node_rpc_config) },
		requests_per_minute{ config.requests_per_minute },
		work_requests_per_minute{ config.work_requests_per_minute },
		max_concurrent_work{ config.max_concurrent_work },
		trust_forwarded_for{ config.trust_forwarded_for },
		active_work{ std::make_shared<std::atomic<uint32_t>> (0) }
	{
	}

	void process_request (std::string const & action, std::string const & body, std::function<void (std::string const &)> response) override
	{
		nano::rpc_handler_request_params params;
		process_request_with_params (params, action, body, std::move (response));
	}

	void process_request_with_params (nano::rpc_handler_request_params const & params, std::string const & action, std::string const & body, std::function<void (std::string const &)> response) override
	{
		if (!allowed_actions ().contains (action))
		{
			nano::json_error_response (std::move (response), "RPC action is unavailable on the public wallet API");
			return;
		}

		if (action == "process" && process_is_forced (body))
		{
			nano::json_error_response (std::move (response), "Forced block processing is unavailable on the public wallet API");
			return;
		}
		std::string public_body;
		try
		{
			public_body = bounded_request_body (action, body);
		}
		catch (...)
		{
			nano::json_error_response (std::move (response), "Request exceeds public wallet API limits");
			return;
		}

		bool const is_work = action == "work_generate";
		if (!allow_request (params.remote_address, params.forwarded_for, is_work))
		{
			nano::json_error_response (std::move (response), "Public wallet API request limit exceeded");
			return;
		}

		std::shared_ptr<work_slot> slot;
		if (is_work)
		{
			auto active = active_work->fetch_add (1);
			if (active >= max_concurrent_work)
			{
				active_work->fetch_sub (1);
				nano::json_error_response (std::move (response), "Public work-generation capacity is full");
				return;
			}
			slot = std::make_shared<work_slot> (active_work);
		}

		backend->process_request (action, public_body, [response = std::move (response), slot = std::move (slot), action] (std::string const & result) {
			static_cast<void> (slot);
			if (action != "version")
			{
				response (result);
				return;
			}
			try
			{
				boost::property_tree::ptree version;
				std::istringstream input{ result };
				boost::property_tree::read_json (input, version);
				version.erase ("node_representative");
				std::ostringstream output;
				boost::property_tree::write_json (output, version, false);
				response (output.str ());
			}
			catch (...)
			{
				nano::json_error_response (std::move (response), "Node returned an invalid version response");
			}
		});
	}

	void process_request_v2 (nano::rpc_handler_request_params const &, std::string const &, std::function<void (std::shared_ptr<std::string> const &)> response) override
	{
		auto result = std::make_shared<std::string> ("{\"error\":\"RPC v2 is unavailable on the public wallet API\"}");
		response (result);
	}

	void stop () override
	{
	}

	void rpc_instance (nano::rpc_server &) override
	{
	}

private:
	struct request_window
	{
		std::chrono::steady_clock::time_point started{ std::chrono::steady_clock::now () };
		std::chrono::steady_clock::time_point last_request{ started };
		uint32_t requests{ 0 };
		uint32_t work_requests{ 0 };
	};

	struct work_slot
	{
		explicit work_slot (std::shared_ptr<std::atomic<uint32_t>> active_a) :
			active{ std::move (active_a) }
		{
		}
		~work_slot ()
		{
			active->fetch_sub (1);
		}
		std::shared_ptr<std::atomic<uint32_t>> active;
	};

	static std::unordered_set<std::string> const & allowed_actions ()
	{
		static std::unordered_set<std::string> const actions{
			"account_history",
			"account_info",
			"accounts_balances",
			"accounts_frontiers",
			"accounts_receivable",
			"active_difficulty",
			"block_count",
			"block_info",
			"blocks_info",
			"confirmation_quorum",
			"delegators_count",
			"fastcoin_deposits",
			"process",
			"receivable",
			"representatives_online",
			"version",
			"work_generate" };
		return actions;
	}

	static bool process_is_forced (std::string const & body)
	{
		try
		{
			boost::property_tree::ptree request;
			std::istringstream input{ body };
			boost::property_tree::read_json (input, request);
			return request.get<bool> ("force", false);
		}
		catch (...)
		{
			return true;
		}
	}

	static std::string bounded_request_body (std::string const & action, std::string const & body)
	{
		boost::property_tree::ptree request;
		std::istringstream input{ body };
		boost::property_tree::read_json (input, request);
		for (auto const * field : { "accounts", "hashes", "account_filter" })
		{
			if (auto values = request.get_child_optional (field); values && values->size () > max_items_per_request)
			{
				throw std::invalid_argument ("too many request items");
			}
		}
		if (action == "account_history" || action == "account_info" || action == "accounts_balances"
			|| action == "receivable" || action == "accounts_receivable" || action == "delegators_count")
		{
			if (action == "account_history" || action == "receivable" || action == "accounts_receivable")
			{
				if (auto count = request.get_optional<uint64_t> ("count"); count && (*count == 0 || *count > max_history_count))
				{
					throw std::invalid_argument ("invalid request count");
				}
				request.put ("count", request.get<uint64_t> ("count", max_history_count));
			}
			request.put ("scan_limit", max_ledger_scan_count);
		}
		if (action == "version")
		{
			request.put ("public_wallet_api", true);
		}
		// Public clients need the quorum count, not representative-to-peer mappings.
		if (action == "confirmation_quorum")
		{
			request.put ("peer_details", false);
		}
		// blocks_info.receive_hash can walk an account's entire cemented chain
		// when the receive index is unavailable. Public reads do not need this
		// optional convenience field, so keep that traversal off the public API.
		if (action == "blocks_info")
		{
			request.put ("receive_hash", false);
		}
		std::ostringstream output;
		boost::property_tree::write_json (output, request, false);
		return output.str ();
	}

	static constexpr uint64_t max_ledger_scan_count{ 1'000 };

	bool allow_request (std::string const & remote_address, std::string const & forwarded_for, bool is_work)
	{
		using namespace std::chrono_literals;
		auto const now = std::chrono::steady_clock::now ();
		auto client = remote_address.empty () ? std::string{ "unknown" } : remote_address;
		if (trust_forwarded_for && !forwarded_for.empty ())
		{
			auto forwarded_address = forwarded_for.substr (0, forwarded_for.find (','));
			boost::system::error_code address_error;
			auto address = boost::asio::ip::make_address (forwarded_address, address_error);
			if (!address_error)
			{
				client = address.to_string ();
			}
		}
		std::lock_guard guard{ rate_mutex };
		auto it = rate_limits.find (client);
		if (it == rate_limits.end ())
		{
			if (rate_limits.size () >= max_rate_limit_clients)
			{
				std::erase_if (rate_limits, [now] (auto const & entry) {
					return now - entry.second.last_request > 2min;
				});
			}
			if (rate_limits.size () >= max_rate_limit_clients)
			{
				return false;
			}
			it = rate_limits.emplace (client, request_window{}).first;
			it->second.started = now;
			it->second.last_request = now;
		}

		auto & window = it->second;
		window.last_request = now;
		if (now - window.started >= 1min)
		{
			window.started = now;
			window.requests = 0;
			window.work_requests = 0;
		}
		if (window.requests >= requests_per_minute || (is_work && window.work_requests >= work_requests_per_minute))
		{
			return false;
		}
		++window.requests;
		if (is_work)
		{
			++window.work_requests;
		}
		return true;
	}

	static constexpr std::size_t max_rate_limit_clients{ 4'096 };
	static constexpr std::size_t max_items_per_request{ 128 };
	static constexpr uint64_t max_history_count{ 1'000 };
	std::unique_ptr<nano::rpc_handler_interface> backend;
	uint32_t requests_per_minute;
	uint32_t work_requests_per_minute;
	uint32_t max_concurrent_work;
	bool trust_forwarded_for;
	std::shared_ptr<std::atomic<uint32_t>> active_work;
	std::mutex rate_mutex;
	std::unordered_map<std::string, request_window> rate_limits;
};
}

std::unique_ptr<nano::rpc_handler_interface> nano::make_public_wallet_api_handler (
	nano::node & node,
	nano::ipc::ipc_server & ipc,
	nano::node_rpc_config const & node_rpc_config,
	nano::public_wallet_api_config const & config)
{
	return std::make_unique<public_wallet_api_handler> (node, ipc, node_rpc_config, config);
}
