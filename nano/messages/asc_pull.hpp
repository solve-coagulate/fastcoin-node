#pragma once

#include <nano/lib/numbers.hpp>
#include <nano/messages/message.hpp>
#include <nano/secure/common.hpp>
#include <nano/secure/fastcoin_bitcoin_types.hpp>

#include <array>
#include <cstdint>
#include <deque>
#include <memory>
#include <utility>
#include <variant>
#include <vector>

namespace nano::messages
{
/**
 * Type of requested asc pull data
 */
enum class asc_pull_type : uint8_t
{
	invalid = 0x0,
	blocks = 0x1,
	account_info = 0x2,
	frontiers = 0x3,
	blocks_random = 0x4,
	topo_index = 0x5,
	blocks_random_evidence = 0x6, // Response only; requires the bitcoin_evidence node capability
	bitcoin_headers = 0x7, // Requires the bitcoin_headers node capability
	bitcoin_evidence_page = 0x9,
	bitcoin_evidence_page_ack = 0xA, // Correlated evidence page request
	bitcoin_gossip = 0x8, // Generic Bitcoin record envelope; each inner record kind has its own capability gate
	bitcoin_header_range = 0xB,
	bitcoin_header_range_ack = 0xC,
};

/**
 * Ascending bootstrap pull request
 */
class asc_pull_req final : public message
{
public:
	using id_t = uint64_t;

	explicit asc_pull_req (nano::network_constants const &);
	asc_pull_req (bool & error, nano::stream &, message_header const &);

	void serialize (nano::stream &) const override;
	bool deserialize (nano::stream &);
	void visit (message_visitor &) const override;

	static std::size_t size (message_header const &);

	/**
	 * Update payload size stored in header
	 * IMPORTANT: Must be called after any update to the payload
	 */
	void update_header ();

	void serialize_payload (nano::stream &) const;
	void deserialize_payload (nano::stream &);

private: // Debug
	/**
	 * Asserts that payload type is consistent with actual payload
	 */
	bool verify_consistency () const;

public: // Payload definitions
	enum class hash_type : uint8_t
	{
		account = 0,
		block = 1,
	};

	struct blocks_payload
	{
		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);

	public: // Payload
		nano::hash_or_account start{ 0 };
		uint8_t count{ 0 };
		hash_type start_type{};

	public: // Logging
		void operator() (nano::object_stream &) const;
	};

	struct account_info_payload
	{
		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);

	public: // Payload
		nano::hash_or_account target{ 0 };
		hash_type target_type{};

	public: // Logging
		void operator() (nano::object_stream &) const;
	};

	struct frontiers_payload
	{
		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);

	public: // Payload
		nano::account start{ 0 };
		uint16_t count{ 0 };

	public: // Logging
		void operator() (nano::object_stream &) const;
	};

	struct blocks_random_payload
	{
		constexpr static std::size_t max_hashes = 128;

		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);

	public: // Payload
		std::deque<nano::block_hash> hashes;

	public: // Logging
		void operator() (nano::object_stream &) const;
	};

	struct topo_index_payload
	{
		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);

	public: // Payload
		nano::topo_key start{};
		uint16_t count{ 0 };

	public: // Logging
		void operator() (nano::object_stream &) const;
	};

	struct bitcoin_header_locator
	{
		uint32_t height{};
		nano::bitcoin::hash_bytes hash{};
	};

	struct bitcoin_headers_payload
	{
		constexpr static std::size_t max_locators = 32;
		constexpr static uint16_t max_headers = 700;

		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);
		void operator() (nano::object_stream &) const;

		nano::bitcoin::hash_bytes bitcoin_genesis{};
		std::deque<bitcoin_header_locator> locator;
		uint16_t count{ max_headers };
	};

	struct bitcoin_header_range_payload
	{
		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);
		void operator() (nano::object_stream &) const;
		bool valid () const;

		nano::bitcoin::hash_bytes genesis{};
		uint32_t anchor_height{};
		nano::bitcoin::hash_bytes anchor_hash{};
		uint32_t start_height{};
		uint16_t count{};
	};

	struct bitcoin_evidence_page_payload
	{
		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);
		void operator() (nano::object_stream &) const;
		nano::bitcoin::hash_bytes genesis{};
		nano::bitcoin::hash_bytes txid{};
		nano::bitcoin::hash_bytes inclusion{};
		uint32_t offset{};
	};

	using payload_variant = std::variant<empty_payload, blocks_payload, account_info_payload, frontiers_payload, blocks_random_payload, topo_index_payload, bitcoin_headers_payload, bitcoin_evidence_page_payload, bitcoin_header_range_payload>;

public: // Payload
	asc_pull_type type{ asc_pull_type::invalid };
	id_t id{ 0 };

	/** Payload depends on `asc_pull_type` */
	payload_variant payload;

public:
	/** Size of message without payload */
	constexpr static std::size_t partial_size = sizeof (type) + sizeof (id);

public: // Logging
	void operator() (nano::object_stream &) const override;
};

/**
 * Ascending bootstrap pull response
 */
class asc_pull_ack final : public message
{
public:
	using id_t = asc_pull_req::id_t;

	explicit asc_pull_ack (nano::network_constants const &);
	asc_pull_ack (bool & error, nano::stream &, message_header const &);

	void serialize (nano::stream &) const override;
	bool deserialize (nano::stream &);
	void visit (message_visitor &) const override;

	static std::size_t size (message_header const &);

	/**
	 * Update payload size stored in header
	 * IMPORTANT: Must be called after any update to the payload
	 */
	void update_header ();

	void serialize_payload (nano::stream &) const;
	void deserialize_payload (nano::stream &);

private: // Debug
	/**
	 * Asserts that payload type is consistent with actual payload
	 */
	bool verify_consistency () const;

public: // Payload definitions
	struct blocks_payload
	{
		/* Header allows for 16 bit extensions; 65536 bytes / 500 bytes (block size with some future margin) ~ 131 */
		constexpr static std::size_t max_blocks = 128;

		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);

	public: // Payload
		std::deque<std::shared_ptr<nano::block>> blocks;

	public: // Logging
		void operator() (nano::object_stream &) const;
	};

	struct blocks_random_evidence_payload
	{
		constexpr static uint8_t evidence_tag = 0x08;
		constexpr static std::size_t max_evidence_records = 128;
		constexpr static std::size_t max_evidence_record_size = 60 * 1024;
		// Version-one proof envelope used by correlated evidence pages.
		constexpr static std::size_t evidence_page_size = max_evidence_record_size - (1 + 1 + 32 + 32 + 32 + 4 + 4);

		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);
		void operator() (nano::object_stream &) const;

		std::deque<std::shared_ptr<nano::block>> blocks;
		std::deque<std::vector<uint8_t>> evidence_records;
	};

	struct account_info_payload
	{
		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);

	public: // Payload
		nano::account account{ 0 };
		nano::block_hash account_open{ 0 };
		nano::block_hash account_head{ 0 };
		uint64_t account_block_count{ 0 };
		nano::block_hash account_conf_frontier{ 0 };
		uint64_t account_conf_height{ 0 };

	public: // Logging
		void operator() (nano::object_stream &) const;
	};

	struct frontiers_payload
	{
		/* Header allows for 16 bit extensions; 65536 bytes / 64 bytes (account + frontier) ~ 1024, but we need some space for null frontier terminator */
		constexpr static std::size_t max_frontiers = 1000;

		using frontier = std::pair<nano::account, nano::block_hash>;

		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);

		static void serialize_frontier (nano::stream &, frontier const &);
		static frontier deserialize_frontier (nano::stream &);

	public: // Payload
		std::deque<frontier> frontiers;

	public: // Logging
		void operator() (nano::object_stream &) const;
	};

	struct topo_index_payload
	{
		/* Payload length is a 16-bit header field (<= 65535 bytes). At 40 bytes/entry (topo_height + hash) plus a 40-byte terminator: (65535 - 40) / 40 = 1637 max */
		constexpr static std::size_t max_entries = 1637;

		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);

	public: // Payload
		std::deque<nano::topo_key> entries;

	public: // Logging
		void operator() (nano::object_stream &) const;
	};

	struct bitcoin_headers_payload
	{
		constexpr static std::size_t max_headers = asc_pull_req::bitcoin_headers_payload::max_headers;

		void serialize (nano::stream &) const;
		void deserialize (nano::stream &);
		void operator() (nano::object_stream &) const;

		nano::bitcoin::hash_bytes bitcoin_genesis{};
		uint32_t start_height{};
		nano::bitcoin::hash_bytes base_hash{};
		uint32_t tip_height{};
		nano::bitcoin::hash_bytes tip_hash{};
		std::deque<std::array<uint8_t, 80>> headers;
	};

	// Note: blocks_random response reuses blocks_payload

	using payload_variant = std::variant<empty_payload, blocks_payload, blocks_random_evidence_payload, bitcoin_headers_payload, account_info_payload, frontiers_payload, topo_index_payload>;

public: // Payload
	asc_pull_type type{ asc_pull_type::invalid };
	id_t id{ 0 };

	/** Payload depends on `asc_pull_type` */
	payload_variant payload;

public:
	/** Size of message without payload */
	constexpr static std::size_t partial_size = sizeof (type) + sizeof (id);

public: // Logging
	void operator() (nano::object_stream &) const override;
};
}
