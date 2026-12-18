#pragma once

#include <nano/lib/enum_flags.hpp>

#include <cstdint>
#include <string_view>

#include <magic_enum.hpp>

namespace nano
{
enum class node_capabilities : uint64_t
{
	none = 0,
	// Bit 0 is reserved by upstream Nano.
	no_ledger = 1ULL << 1, // Set when this node does not maintain a ledger
	topo_index = 1ULL << 2,
	vote_relay = 1ULL << 3,
	// Bits 16 onward are reserved for Fastcoin Bitcoin capabilities.
	bitcoin_evidence = 1ULL << 16, // Supports typed Bitcoin proof items in blocks_random replies
	bitcoin_headers = 1ULL << 17, // Supports bounded Bitcoin header synchronization messages
	bitcoin_candidate_gossip = 1ULL << 18, // Supports unsolicited Bitcoin candidate and proof gossip
	bitcoin_account_discovery = 1ULL << 19, // Understands and relays signed Bitcoin account discovery
	bitcoin_account_search = 1ULL << 20, // Has a configured SPV-backed Bitcoin address search
	bitcoin_evidence_pages = 1ULL << 22, // Supports correlated, bounded Bitcoin evidence pages
	bitcoin_account_inventory = 1ULL << 21, // Supports Bitcoin account inventory anti-entropy
};

std::string_view to_string (node_capabilities);

using node_capabilities_flags = nano::enum_flags<node_capabilities>;
}

// Reflect individual flag bits across the full 64-bit wire field.
template <>
struct magic_enum::customize::enum_range<nano::node_capabilities>
{
	static constexpr bool is_flags = true;
};
