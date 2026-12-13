#pragma once

#include <nano/lib/enum_flags.hpp>

#include <cstdint>
#include <string_view>

namespace nano
{
enum class node_capabilities : uint64_t
{
	none = 0,
	topo_index = 1ULL << 0,
	vote_storage = 1ULL << 1,
	no_ledger = 1ULL << 2, // Set when this node does not maintain a ledger
	bitcoin_evidence = 1ULL << 3, // Supports typed Bitcoin proof items in blocks_random replies
	bitcoin_headers = 1ULL << 4, // Supports bounded Bitcoin header synchronization messages
	bitcoin_candidate_gossip = 1ULL << 5, // Supports unsolicited Bitcoin candidate and proof gossip
	bitcoin_account_discovery = 1ULL << 6, // Understands and relays signed Bitcoin account discovery
	bitcoin_account_search = 1ULL << 7, // Has a configured SPV-backed Bitcoin address search
};

std::string_view to_string (node_capabilities);

using node_capabilities_flags = nano::enum_flags<node_capabilities>;
}
