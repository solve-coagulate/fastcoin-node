#include <nano/lib/blocks.hpp>
#include <nano/lib/object_stream.hpp>
#include <nano/lib/stream.hpp>
#include <nano/lib/utility.hpp>
#include <nano/messages/asc_pull.hpp>
#include <nano/messages/message_visitor.hpp>

#include <limits>
#include <stdexcept>

namespace nano::messages
{
/*
 * asc_pull_req
 */

asc_pull_req::asc_pull_req (const nano::network_constants & constants) :
	message (constants, message_type::asc_pull_req)
{
}

asc_pull_req::asc_pull_req (bool & error, nano::stream & stream, const message_header & header) :
	message (header)
{
	error = deserialize (stream);
}

void asc_pull_req::visit (message_visitor & visitor) const
{
	visitor.asc_pull_req (*this);
}

void asc_pull_req::serialize (nano::stream & stream) const
{
	header.serialize (stream);
	nano::write (stream, type);
	nano::write_big_endian (stream, id);

	serialize_payload (stream);
}

bool asc_pull_req::deserialize (nano::stream & stream)
{
	debug_assert (header.type == message_type::asc_pull_req);
	bool error = false;
	try
	{
		nano::read (stream, type);
		nano::read_big_endian (stream, id);

		deserialize_payload (stream);
	}
	catch (std::runtime_error const &)
	{
		error = true;
	}
	return error;
}

void asc_pull_req::serialize_payload (nano::stream & stream) const
{
	debug_assert (verify_consistency ());

	std::visit ([&stream] (auto && pld) { pld.serialize (stream); }, payload);
}

void asc_pull_req::deserialize_payload (nano::stream & stream)
{
	switch (type)
	{
		case asc_pull_type::blocks:
		{
			blocks_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		case asc_pull_type::account_info:
		{
			account_info_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		case asc_pull_type::frontiers:
		{
			frontiers_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		case asc_pull_type::blocks_random:
		{
			blocks_random_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		case asc_pull_type::topo_index:
		{
			topo_index_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		case asc_pull_type::bitcoin_evidence_page:
		{
			bitcoin_evidence_page_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		case asc_pull_type::bitcoin_header_range:
		{
			bitcoin_header_range_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		case asc_pull_type::bitcoin_headers:
		{
			bitcoin_headers_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		default:
			throw std::runtime_error ("Unknown asc_pull_type");
	}
}

void asc_pull_req::update_header ()
{
	// TODO: Avoid serializing the payload twice
	std::vector<uint8_t> bytes;
	{
		nano::vectorstream payload_stream (bytes);
		serialize_payload (payload_stream);
	}
	debug_assert (bytes.size () <= std::numeric_limits<uint16_t>::max ()); // Max uint16 for storing size
	debug_assert (bytes.size () >= 1);
	header.extensions = std::bitset<16> (bytes.size ());
}

std::size_t asc_pull_req::size (const message_header & header)
{
	uint16_t payload_length = nano::narrow_cast<uint16_t> (header.extensions.to_ulong ());
	return partial_size + payload_length;
}

bool asc_pull_req::verify_consistency () const
{
	struct consistency_visitor
	{
		asc_pull_type type;

		void operator() (empty_payload) const
		{
			debug_assert (false, "missing payload");
		}
		void operator() (blocks_payload) const
		{
			debug_assert (type == asc_pull_type::blocks);
		}
		void operator() (account_info_payload) const
		{
			debug_assert (type == asc_pull_type::account_info);
		}
		void operator() (frontiers_payload) const
		{
			debug_assert (type == asc_pull_type::frontiers);
		}
		void operator() (blocks_random_payload) const
		{
			debug_assert (type == asc_pull_type::blocks_random);
		}
		void operator() (topo_index_payload) const
		{
			debug_assert (type == asc_pull_type::topo_index);
		}
		void operator() (bitcoin_evidence_page_payload) const
		{
			debug_assert (type == asc_pull_type::bitcoin_evidence_page);
		}
		void operator() (bitcoin_header_range_payload) const
		{
			debug_assert (type == asc_pull_type::bitcoin_header_range);
		}
		void operator() (bitcoin_headers_payload) const
		{
			debug_assert (type == asc_pull_type::bitcoin_headers);
		}
	};
	std::visit (consistency_visitor{ type }, payload);
	return true; // Just for convenience of calling from asserts
}

void asc_pull_req::operator() (nano::object_stream & obs) const
{
	message::operator() (obs); // Write common data

	obs.write ("type", type);
	obs.write ("id", id);

	std::visit ([&obs] (auto && pld) { pld (obs); }, payload); // Log payload
}

/*
 * asc_pull_req::blocks_payload
 */

void asc_pull_req::blocks_payload::serialize (nano::stream & stream) const
{
	nano::write (stream, start);
	nano::write (stream, count);
	nano::write (stream, start_type);
}

void asc_pull_req::blocks_payload::deserialize (nano::stream & stream)
{
	nano::read (stream, start);
	nano::read (stream, count);
	nano::read (stream, start_type);
}

void asc_pull_req::blocks_payload::operator() (nano::object_stream & obs) const
{
	obs.write ("start", start);
	obs.write ("start_type", start_type);
	obs.write ("count", count);
}

/*
 * asc_pull_req::account_info_payload
 */

void asc_pull_req::account_info_payload::serialize (stream & stream) const
{
	nano::write (stream, target);
	nano::write (stream, target_type);
}

void asc_pull_req::account_info_payload::deserialize (stream & stream)
{
	nano::read (stream, target);
	nano::read (stream, target_type);
}

void asc_pull_req::account_info_payload::operator() (nano::object_stream & obs) const
{
	obs.write ("target", target);
	obs.write ("target_type", target_type);
}

/*
 * asc_pull_req::frontiers_payload
 */

void asc_pull_req::frontiers_payload::serialize (nano::stream & stream) const
{
	nano::write (stream, start);
	nano::write_big_endian (stream, count);
}

void asc_pull_req::frontiers_payload::deserialize (nano::stream & stream)
{
	nano::read (stream, start);
	nano::read_big_endian (stream, count);
}

void asc_pull_req::frontiers_payload::operator() (nano::object_stream & obs) const
{
	obs.write ("start", start);
	obs.write ("count", count);
}

/*
 * asc_pull_req::blocks_random_payload
 */

void asc_pull_req::blocks_random_payload::serialize (nano::stream & stream) const
{
	debug_assert (hashes.size () <= max_hashes);

	for (auto const & hash : hashes)
	{
		nano::write (stream, hash);
	}
	// Terminator: zero hash
	nano::write (stream, nano::block_hash{ 0 });
}

void asc_pull_req::blocks_random_payload::deserialize (nano::stream & stream)
{
	nano::block_hash hash;
	nano::read (stream, hash);
	while (!hash.is_zero () && hashes.size () < max_hashes)
	{
		hashes.push_back (hash);
		nano::read (stream, hash);
	}
}

void asc_pull_req::blocks_random_payload::operator() (nano::object_stream & obs) const
{
	obs.write_range ("hashes", hashes);
}

/*
 * asc_pull_req::topo_index_payload
 */

void asc_pull_req::topo_index_payload::serialize (nano::stream & stream) const
{
	start.serialize (stream);
	nano::write_big_endian (stream, count);
}

void asc_pull_req::topo_index_payload::deserialize (nano::stream & stream)
{
	if (start.deserialize (stream))
	{
		throw std::runtime_error ("Failed to deserialize topo_key");
	}
	nano::read_big_endian (stream, count);
}

void asc_pull_req::topo_index_payload::operator() (nano::object_stream & obs) const
{
	obs.write ("start_height", start.topo_height);
	obs.write ("start_hash", start.hash);
	obs.write ("count", count);
}

void asc_pull_req::bitcoin_evidence_page_payload::serialize (nano::stream & stream) const
{
	nano::write (stream, genesis);
	nano::write (stream, txid);
	nano::write (stream, inclusion);
	nano::write_big_endian (stream, offset);
}

void asc_pull_req::bitcoin_evidence_page_payload::deserialize (nano::stream & stream)
{
	nano::read (stream, genesis);
	nano::read (stream, txid);
	nano::read (stream, inclusion);
	nano::read_big_endian (stream, offset);
}

void asc_pull_req::bitcoin_evidence_page_payload::operator() (nano::object_stream & obs) const
{
	obs.write ("offset", offset);
}

bool asc_pull_req::bitcoin_header_range_payload::valid () const
{
	return genesis != nano::bitcoin::hash_bytes{} && anchor_hash != nano::bitcoin::hash_bytes{}
	&& count > 0 && count <= bitcoin_headers_payload::max_headers && start_height > 0
	&& uint64_t{ start_height } + count <= uint64_t{ anchor_height } + 1;
}

void asc_pull_req::bitcoin_header_range_payload::serialize (nano::stream & stream) const
{
	if (!valid ())
		throw std::runtime_error{ "invalid Bitcoin header range" };
	nano::write (stream, genesis);
	nano::write_big_endian (stream, anchor_height);
	nano::write (stream, anchor_hash);
	nano::write_big_endian (stream, start_height);
	nano::write_big_endian (stream, count);
}

void asc_pull_req::bitcoin_header_range_payload::deserialize (nano::stream & stream)
{
	nano::read (stream, genesis);
	nano::read_big_endian (stream, anchor_height);
	nano::read (stream, anchor_hash);
	nano::read_big_endian (stream, start_height);
	nano::read_big_endian (stream, count);
	if (!valid ())
		throw std::runtime_error{ "invalid Bitcoin header range" };
}

void asc_pull_req::bitcoin_header_range_payload::operator() (nano::object_stream & obs) const
{
	obs.write ("start_height", start_height);
	obs.write ("anchor_height", anchor_height);
	obs.write ("count", count);
}

void asc_pull_req::bitcoin_headers_payload::serialize (nano::stream & stream) const
{
	if (locator.size () > max_locators || count == 0 || count > max_headers)
		throw std::runtime_error{ "invalid Bitcoin header sync request bounds" };
	nano::write (stream, bitcoin_genesis);
	nano::write (stream, static_cast<uint8_t> (locator.size ()));
	uint32_t previous_height = std::numeric_limits<uint32_t>::max ();
	for (auto const & point : locator)
	{
		if (point.height >= previous_height)
			throw std::runtime_error{ "Bitcoin header locator heights must be descending" };
		nano::write_big_endian (stream, point.height);
		nano::write (stream, point.hash);
		previous_height = point.height;
	}
	nano::write_big_endian (stream, count);
}

void asc_pull_req::bitcoin_headers_payload::deserialize (nano::stream & stream)
{
	nano::read (stream, bitcoin_genesis);
	uint8_t locator_count{};
	nano::read (stream, locator_count);
	if (locator_count > max_locators)
		throw std::runtime_error{ "too many Bitcoin header locators" };
	locator.clear ();
	uint32_t previous_height = std::numeric_limits<uint32_t>::max ();
	for (uint8_t i = 0; i < locator_count; ++i)
	{
		bitcoin_header_locator point;
		nano::read_big_endian (stream, point.height);
		nano::read (stream, point.hash);
		if (point.height >= previous_height)
			throw std::runtime_error{ "Bitcoin header locator heights must be descending" };
		previous_height = point.height;
		locator.push_back (point);
	}
	nano::read_big_endian (stream, count);
	if (count == 0 || count > max_headers)
		throw std::runtime_error{ "invalid Bitcoin header request count" };
}

void asc_pull_req::bitcoin_headers_payload::operator() (nano::object_stream & obs) const
{
	obs.write ("locator_count", locator.size ());
	obs.write ("count", count);
}

/*
 * asc_pull_ack
 */

asc_pull_ack::asc_pull_ack (const nano::network_constants & constants) :
	message (constants, message_type::asc_pull_ack)
{
}

asc_pull_ack::asc_pull_ack (bool & error, nano::stream & stream, const message_header & header) :
	message (header)
{
	error = deserialize (stream);
}

void asc_pull_ack::visit (message_visitor & visitor) const
{
	visitor.asc_pull_ack (*this);
}

void asc_pull_ack::serialize (nano::stream & stream) const
{
	debug_assert (header.extensions.to_ulong () > 0); // Block payload must have at least `not_a_block` terminator
	header.serialize (stream);
	nano::write (stream, type);
	nano::write_big_endian (stream, id);

	serialize_payload (stream);
}

bool asc_pull_ack::deserialize (nano::stream & stream)
{
	debug_assert (header.type == message_type::asc_pull_ack);
	bool error = false;
	try
	{
		nano::read (stream, type);
		nano::read_big_endian (stream, id);

		deserialize_payload (stream);
	}
	catch (std::runtime_error const &)
	{
		error = true;
	}
	return error;
}

void asc_pull_ack::serialize_payload (nano::stream & stream) const
{
	debug_assert (verify_consistency ());

	std::visit ([&stream] (auto && pld) { pld.serialize (stream); }, payload);
}

void asc_pull_ack::deserialize_payload (nano::stream & stream)
{
	switch (type)
	{
		case asc_pull_type::blocks:
		{
			blocks_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		case asc_pull_type::account_info:
		{
			account_info_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		case asc_pull_type::frontiers:
		{
			frontiers_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		case asc_pull_type::blocks_random:
		{
			// Response reuses blocks_payload format
			blocks_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		case asc_pull_type::bitcoin_evidence_page_ack:
		case asc_pull_type::blocks_random_evidence:
		{
			blocks_random_evidence_payload pld{};
			pld.deserialize (stream);
			payload = std::move (pld);
			break;
		}
		case asc_pull_type::bitcoin_gossip:
		{
			blocks_random_evidence_payload pld{};
			pld.deserialize (stream);
			payload = std::move (pld);
			break;
		}
		case asc_pull_type::bitcoin_header_range_ack:
		case asc_pull_type::bitcoin_headers:
		{
			bitcoin_headers_payload pld{};
			pld.deserialize (stream);
			payload = std::move (pld);
			break;
		}
		case asc_pull_type::topo_index:
		{
			topo_index_payload pld{};
			pld.deserialize (stream);
			payload = pld;
			break;
		}
		default:
			throw std::runtime_error ("Unknown asc_pull_type");
	}
}

void asc_pull_ack::update_header ()
{
	// TODO: Avoid serializing the payload twice
	std::vector<uint8_t> bytes;
	{
		nano::vectorstream payload_stream (bytes);
		serialize_payload (payload_stream);
	}
	debug_assert (bytes.size () <= std::numeric_limits<uint16_t>::max ()); // Max uint16 for storing size
	debug_assert (bytes.size () >= 1);
	header.extensions = std::bitset<16> (bytes.size ());
}

std::size_t asc_pull_ack::size (const message_header & header)
{
	uint16_t payload_length = nano::narrow_cast<uint16_t> (header.extensions.to_ulong ());
	return partial_size + payload_length;
}

bool asc_pull_ack::verify_consistency () const
{
	struct consistency_visitor
	{
		asc_pull_type type;

		void operator() (empty_payload) const
		{
			debug_assert (false, "missing payload");
		}
		void operator() (blocks_payload) const
		{
			debug_assert (type == asc_pull_type::blocks || type == asc_pull_type::blocks_random);
		}
		void operator() (blocks_random_evidence_payload) const
		{
			debug_assert (type == asc_pull_type::blocks_random_evidence || type == asc_pull_type::bitcoin_gossip || type == asc_pull_type::bitcoin_evidence_page_ack);
		}
		void operator() (account_info_payload) const
		{
			debug_assert (type == asc_pull_type::account_info);
		}
		void operator() (frontiers_payload) const
		{
			debug_assert (type == asc_pull_type::frontiers);
		}
		void operator() (topo_index_payload) const
		{
			debug_assert (type == asc_pull_type::topo_index);
		}
		void operator() (bitcoin_headers_payload) const
		{
			debug_assert (type == asc_pull_type::bitcoin_headers || type == asc_pull_type::bitcoin_header_range_ack);
		}
	};
	std::visit (consistency_visitor{ type }, payload);
	return true; // Just for convenience of calling from asserts
}

void nano::messages::asc_pull_ack::blocks_random_evidence_payload::serialize (nano::stream & stream) const
{
	if (blocks.size () > blocks_payload::max_blocks || evidence_records.size () > max_evidence_records)
	{
		throw std::runtime_error{ "too many items in blocks_random evidence response" };
	}
	std::size_t payload_size = 1; // Terminator
	for (auto const & block : blocks)
	{
		if (!block)
			throw std::runtime_error{ "null block in blocks_random evidence response" };
		payload_size += nano::block::size (block->type ()) + sizeof (nano::block_type);
		if (payload_size > std::numeric_limits<uint16_t>::max ())
			throw std::runtime_error{ "blocks_random evidence response exceeds message size limit" };
		nano::serialize_block (stream, *block);
	}
	for (auto const & record : evidence_records)
	{
		if (record.empty () || record.size () > max_evidence_record_size)
			throw std::runtime_error{ "invalid evidence record size in blocks_random response" };
		payload_size += 1 + sizeof (uint32_t) + record.size ();
		if (payload_size > std::numeric_limits<uint16_t>::max ())
			throw std::runtime_error{ "blocks_random evidence response exceeds message size limit" };
		nano::write (stream, evidence_tag);
		nano::write_big_endian (stream, static_cast<uint32_t> (record.size ()));
		nano::write (stream, record);
	}
	nano::write (stream, nano::block_type::not_a_block);
}

void nano::messages::asc_pull_ack::blocks_random_evidence_payload::deserialize (nano::stream & stream)
{
	while (true)
	{
		uint8_t item_tag{};
		nano::read (stream, item_tag);
		if (item_tag == static_cast<uint8_t> (nano::block_type::not_a_block))
			break;
		if (item_tag == evidence_tag)
		{
			uint32_t size{};
			nano::read_big_endian (stream, size);
			if (size == 0 || size > max_evidence_record_size || evidence_records.size () >= max_evidence_records)
				throw std::runtime_error{ "invalid evidence record size in blocks_random response" };
			std::vector<uint8_t> record;
			nano::read (stream, record, size);
			evidence_records.push_back (std::move (record));
			continue;
		}

		auto const block_type = static_cast<nano::block_type> (item_tag);
		auto block = nano::deserialize_block (stream, block_type);
		if (!block || blocks.size () >= blocks_payload::max_blocks)
			throw std::runtime_error{ "invalid block item in blocks_random evidence response" };
		blocks.push_back (std::move (block));
	}
}

void nano::messages::asc_pull_ack::blocks_random_evidence_payload::operator() (nano::object_stream & obs) const
{
	obs.write_range ("blocks", blocks);
	obs.write ("bitcoin_evidence_records", evidence_records.size ());
}

void asc_pull_ack::operator() (nano::object_stream & obs) const
{
	message::operator() (obs); // Write common data

	obs.write ("type", type);
	obs.write ("id", id);

	std::visit ([&obs] (auto && pld) { pld (obs); }, payload); // Log payload
}

/*
 * asc_pull_ack::blocks_payload
 */

// A payload travels with its length in the 16-bit header field, so each cap is checked against the largest serialization it allows, terminator included
static_assert (asc_pull_ack::blocks_payload::max_blocks * (sizeof (nano::block_type) + nano::state_block::size) + sizeof (nano::block_type) <= std::numeric_limits<uint16_t>::max ());
static_assert ((asc_pull_ack::frontiers_payload::max_frontiers + 1) * (sizeof (nano::account) + sizeof (nano::block_hash)) <= std::numeric_limits<uint16_t>::max ());
static_assert ((asc_pull_ack::topo_index_payload::max_entries + 1) * (sizeof (uint64_t) + sizeof (nano::block_hash)) <= std::numeric_limits<uint16_t>::max ());

void asc_pull_ack::blocks_payload::serialize (nano::stream & stream) const
{
	debug_assert (blocks.size () <= max_blocks);

	for (auto & block : blocks)
	{
		debug_assert (block != nullptr);
		nano::serialize_block (stream, *block);
	}
	// For convenience, end with null block terminator
	nano::write (stream, nano::block_type::not_a_block);
}

void asc_pull_ack::blocks_payload::deserialize (nano::stream & stream)
{
	auto current = nano::deserialize_block (stream);
	while (current && blocks.size () < max_blocks)
	{
		blocks.push_back (current);
		current = nano::deserialize_block (stream);
	}
}

void asc_pull_ack::blocks_payload::operator() (nano::object_stream & obs) const
{
	obs.write_range ("blocks", blocks);
}

/*
 * asc_pull_ack::account_info_payload
 */

void asc_pull_ack::account_info_payload::serialize (nano::stream & stream) const
{
	nano::write (stream, account);
	nano::write (stream, account_open);
	nano::write (stream, account_head);
	nano::write_big_endian (stream, account_block_count);
	nano::write (stream, account_conf_frontier);
	nano::write_big_endian (stream, account_conf_height);
}

void asc_pull_ack::account_info_payload::deserialize (nano::stream & stream)
{
	nano::read (stream, account);
	nano::read (stream, account_open);
	nano::read (stream, account_head);
	nano::read_big_endian (stream, account_block_count);
	nano::read (stream, account_conf_frontier);
	nano::read_big_endian (stream, account_conf_height);
}

void asc_pull_ack::account_info_payload::operator() (nano::object_stream & obs) const
{
	obs.write ("account", account);
	obs.write ("open", account_open);
	obs.write ("head", account_head);
	obs.write ("block_count", account_block_count);
	obs.write ("conf_frontier", account_conf_frontier);
	obs.write ("conf_height", account_conf_height);
}

/*
 * asc_pull_ack::frontiers_payload
 */

void asc_pull_ack::frontiers_payload::serialize_frontier (nano::stream & stream, asc_pull_ack::frontiers_payload::frontier const & frontier)
{
	auto const & [account, hash] = frontier;
	nano::write (stream, account);
	nano::write (stream, hash);
}

asc_pull_ack::frontiers_payload::frontier asc_pull_ack::frontiers_payload::deserialize_frontier (nano::stream & stream)
{
	nano::account account;
	nano::block_hash hash;
	nano::read (stream, account);
	nano::read (stream, hash);
	return { account, hash };
}

void asc_pull_ack::frontiers_payload::serialize (nano::stream & stream) const
{
	debug_assert (frontiers.size () <= max_frontiers);

	for (auto const & frontier : frontiers)
	{
		serialize_frontier (stream, frontier);
	}
	serialize_frontier (stream, { nano::account{ 0 }, nano::block_hash{ 0 } });
}

void asc_pull_ack::frontiers_payload::deserialize (nano::stream & stream)
{
	auto current = deserialize_frontier (stream);
	while ((!current.first.is_zero () && !current.second.is_zero ()) && frontiers.size () < max_frontiers)
	{
		frontiers.push_back (current);
		current = deserialize_frontier (stream);
	}
}

void asc_pull_ack::frontiers_payload::operator() (nano::object_stream & obs) const
{
	obs.write_range ("frontiers", frontiers, [] (auto const & entry, nano::object_stream & obs) {
		auto & [account, hash] = entry;
		obs.write ("account", account);
		obs.write ("hash", hash);
	});
}

/*
 * asc_pull_ack::topo_index_payload
 */

void asc_pull_ack::topo_index_payload::serialize (nano::stream & stream) const
{
	debug_assert (entries.size () <= max_entries);

	for (auto const & entry : entries)
	{
		entry.serialize (stream);
	}
	// Terminator: zero topo_key (topo_height=0, hash=0)
	nano::topo_key{}.serialize (stream);
}

void asc_pull_ack::topo_index_payload::deserialize (nano::stream & stream)
{
	nano::topo_key current;
	if (current.deserialize (stream))
	{
		throw std::runtime_error ("Failed to deserialize topo_key");
	}
	while ((current.topo_height != 0 || !current.hash.is_zero ()) && entries.size () < max_entries)
	{
		entries.push_back (current);
		if (current.deserialize (stream))
		{
			throw std::runtime_error ("Failed to deserialize topo_key");
		}
	}
}

void asc_pull_ack::topo_index_payload::operator() (nano::object_stream & obs) const
{
	obs.write_range ("entries", entries, [] (auto const & entry, nano::object_stream & obs) {
		obs.write ("topo_height", entry.topo_height);
		obs.write ("hash", entry.hash);
	});
}

void asc_pull_ack::bitcoin_headers_payload::serialize (nano::stream & stream) const
{
	if (headers.size () > max_headers || (headers.empty () ? start_height > tip_height + uint64_t{ 1 } : start_height + headers.size () - 1 > tip_height))
		throw std::runtime_error{ "invalid Bitcoin header response bounds" };
	nano::write (stream, bitcoin_genesis);
	nano::write_big_endian (stream, start_height);
	nano::write (stream, base_hash);
	nano::write_big_endian (stream, tip_height);
	nano::write (stream, tip_hash);
	nano::write_big_endian (stream, static_cast<uint16_t> (headers.size ()));
	for (auto const & header : headers)
		nano::write (stream, header);
}

void asc_pull_ack::bitcoin_headers_payload::deserialize (nano::stream & stream)
{
	nano::read (stream, bitcoin_genesis);
	nano::read_big_endian (stream, start_height);
	nano::read (stream, base_hash);
	nano::read_big_endian (stream, tip_height);
	nano::read (stream, tip_hash);
	uint16_t count{};
	nano::read_big_endian (stream, count);
	if (count > max_headers || (count == 0 ? start_height > tip_height + uint64_t{ 1 } : start_height + count - 1 > tip_height))
		throw std::runtime_error{ "invalid Bitcoin header response count" };
	headers.clear ();
	for (uint16_t i = 0; i < count; ++i)
	{
		std::array<uint8_t, 80> header{};
		nano::read (stream, header);
		headers.push_back (header);
	}
}

void asc_pull_ack::bitcoin_headers_payload::operator() (nano::object_stream & obs) const
{
	obs.write ("start_height", start_height);
	obs.write ("tip_height", tip_height);
	obs.write ("header_count", headers.size ());
}
}
