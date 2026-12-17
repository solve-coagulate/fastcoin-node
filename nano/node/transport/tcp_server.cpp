#include <nano/lib/logging.hpp>
#include <nano/lib/network_formatting.hpp>
#include <nano/lib/stats.hpp>
#include <nano/messages/messages.hpp>
#include <nano/node/message_processor.hpp>
#include <nano/node/network.hpp>
#include <nano/node/node.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/node/transport/tcp_channels.hpp>
#include <nano/node/transport/tcp_listener.hpp>
#include <nano/node/transport/tcp_server.hpp>

#include <limits>
#include <memory>
#include <utility>

namespace
{
// Status a repeat of a deduplicated message is reported with
nano::deserialize_message_status duplicate_status (nano::messages::message_type type)
{
	switch (type)
	{
		case nano::messages::message_type::publish:
			return nano::deserialize_message_status::duplicate_publish_message;
		case nano::messages::message_type::confirm_ack:
			return nano::deserialize_message_status::duplicate_confirm_ack_message;
		default:
			break;
	}

	debug_assert (false); // A deduplicated message type has a duplicate status of its own
	return nano::deserialize_message_status::invalid_message_type;
}
}

nano::transport::tcp_server::tcp_server (nano::node & node_a, std::shared_ptr<nano::transport::tcp_socket> socket_a) :
	node{ node_a },
	socket{ socket_a },
	strand{ socket_a->get_strand () },
	buffer{ std::make_shared<nano::shared_buffer::element_type> (max_buffer_size) }
{
	static_assert (max_buffer_size >= nano::messages::asc_pull_req::partial_size + std::numeric_limits<uint16_t>::max (), "buffer must hold the largest payload a header length field can request");
}

nano::transport::tcp_server::~tcp_server () = default;

void nano::transport::tcp_server::close ()
{
	socket->close ();
}

void nano::transport::tcp_server::close_async ()
{
	socket->close_async ();
}

void nano::transport::tcp_server::start ()
{
	asio::dispatch (strand, [self = shared_from_this ()] {
		try
		{
			if (self->socket->get_endpoint_type () == socket_endpoint::client)
			{
				self->send_handshake_request ();
			}
			else
			{
				self->receive_message ();
			}
		}
		catch (...)
		{
			self->node.logger.error (nano::log::type::tcp_server, "Starting server failed ({})", self->get_remote_endpoint ());
			self->close_async ();
		}
	});
}

bool nano::transport::tcp_server::alive () const
{
	return socket->alive ();
}

void nano::transport::tcp_server::receive_message ()
{
	debug_assert (strand.running_in_this_thread ());
	if (!alive ())
	{
		return;
	}
	node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::read_header, nano::stat::dir::in);
	node.stats.inc (nano::stat::type::tcp_server_read, nano::stat::detail::header, nano::stat::dir::in);
	socket->async_read (buffer, nano::messages::message_header::size, [self = shared_from_this ()] (boost::system::error_code const & ec) {
		if (ec)
		{
			self->node.stats.inc (nano::stat::type::tcp_server_error, nano::to_stat_detail (ec), nano::stat::dir::in);
			self->close_async ();
			return;
		}
		auto [header, status] = nano::deserialize_message_header (
		nano::buffer_view{ self->buffer->data (), nano::messages::message_header::size }, self->node.config.network_params.network);
		if (!self->alive ())
		{
			return;
		}
		if (!header)
		{
			if (self->get_type () == socket_type::undefined)
			{
				self->node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_abort);
			}
			self->node.stats.inc (nano::stat::type::tcp_server_message_error, to_stat_detail (status), nano::stat::dir::in);
			self->close_async ();
			return;
		}
		if (self->get_type () == socket_type::undefined && header->type != nano::messages::message_type::node_id_handshake)
		{
			self->node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_abort);
			self->node.stats.inc (nano::stat::type::tcp_server_message_error, to_stat_detail (nano::deserialize_message_status::invalid_message_type), nano::stat::dir::in);
			self->close_async ();
			return;
		}
		if (header->payload_length_bytes () > max_buffer_size)
		{
			self->node.stats.inc (nano::stat::type::tcp_server_message_error, to_stat_detail (nano::deserialize_message_status::invalid_header), nano::stat::dir::in);
			self->close_async ();
			return;
		}
		self->receive_payload (*header);
	});
}

void nano::transport::tcp_server::receive_payload (nano::messages::message_header header)
{
	auto const size = header.payload_length_bytes ();
	node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::read_payload, nano::stat::dir::in);
	node.stats.inc (nano::stat::type::tcp_server_read, to_stat_detail (header.type), nano::stat::dir::in);
	auto complete = [self = shared_from_this (), header, size] (boost::system::error_code const & ec) {
		if (ec)
		{
			self->node.stats.inc (nano::stat::type::tcp_server_error, nano::to_stat_detail (ec), nano::stat::dir::in);
			self->close_async ();
			return;
		}
		if (!self->alive ())
		{
			return;
		}
		nano::buffer_view payload{ self->buffer->data (), size };
		nano::filter_digest digest{ 0 };
		if (self->node.network.filter.deduplicates (header.type))
		{
			digest = self->node.network.filter.hash (header, payload);
			if (!self->node.network.filter.insert (digest))
			{
				self->process_message ({ nullptr, duplicate_status (header.type) });
				return;
			}
		}
		self->process_message (nano::deserialize_message_payload (payload, header, self->node.network_params.network,
		digest, &self->node.block_uniquer, &self->node.vote_uniquer));
	};
	if (size == 0)
	{
		complete ({});
	}
	else
	{
		socket->async_read (buffer, size, std::move (complete));
	}
}

void nano::transport::tcp_server::process_message (nano::deserialize_message_result result)
{
	auto & [message, status] = result;
	if (message)
	{
		node.stats.inc (nano::stat::type::tcp_server_message, to_stat_detail (message->type ()), nano::stat::dir::in);
	}
	else
	{
		node.stats.inc (nano::stat::type::tcp_server_message_error, to_stat_detail (status), nano::stat::dir::in);
	}
	if (get_type () == socket_type::undefined)
	{
		if (!message || message->type () != nano::messages::message_type::node_id_handshake || ++handshake_messages > 2)
		{
			node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_abort);
			close_async ();
			return;
		}
		process_handshake (static_cast<nano::messages::node_id_handshake const &> (*message));
		return;
	}
	if (message)
	{
		realtime_message_visitor visitor;
		message->visit (visitor);
		if (visitor.process)
		{
			release_assert (channel != nullptr);
			channel->set_last_packet_received (std::chrono::steady_clock::now ());
			bool const added = node.message_processor.enqueue (std::move (message), channel);
			if (!added && visitor.digest != 0)
			{
				node.network.filter.erase (visitor.digest);
			}
			node.stats.inc (nano::stat::type::tcp_server, added ? nano::stat::detail::message_queued : nano::stat::detail::message_dropped);
		}
		else
		{
			node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::message_ignored);
		}
	}
	else if (status == nano::deserialize_message_status::duplicate_publish_message)
	{
		node.stats.inc (nano::stat::type::filter, nano::stat::detail::duplicate_publish_message);
	}
	else if (status == nano::deserialize_message_status::duplicate_confirm_ack_message)
	{
		node.stats.inc (nano::stat::type::filter, nano::stat::detail::duplicate_confirm_ack_message);
	}
	else
	{
		close_async ();
		return;
	}
	receive_message ();
}

void nano::transport::tcp_server::process_handshake (nano::messages::node_id_handshake const & message)
{
	if (node.flags.disable_tcp_realtime || (!message.query && !message.response) || (message.query && handshake_received))
	{
		node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_error);
		node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_abort);
		close_async ();
		return;
	}
	handshake_received = true;
	node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::node_id_handshake, nano::stat::dir::in);
	if (message.query)
	{
		auto response = node.network.prepare_handshake_response (*message.query, message.version ());
		if (!response)
		{
			node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_query_refused);
			node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_abort);
			close_async ();
			return;
		}
		send_handshake_response (*response, [self = shared_from_this (), response = message.response, version = message.header.version_using] (boost::system::error_code const & ec) {
			if (ec)
			{
				self->close_async ();
			}
			else
			{
				self->finish_handshake (response, version);
			}
		});
	}
	else
	{
		finish_handshake (message.response, message.header.version_using);
	}
}

void nano::transport::tcp_server::finish_handshake (std::optional<nano::messages::node_id_handshake::response_payload> response, uint8_t version)
{
	if (response)
	{
		auto cookie = std::exchange (handshake_cookie, std::nullopt);
		if (!node.network.verify_handshake_response (*response, cookie))
		{
			node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_response_invalid);
			node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_abort);
			close_async ();
			return;
		}
		if (!to_realtime_connection ({ .node_id = response->node_id, .protocol_version = version, .capabilities = response->flags () }))
		{
			node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_error);
			node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_abort);
			close_async ();
			return;
		}
	}
	else if (handshake_messages >= 2)
	{
		node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_abort);
		close_async ();
		return;
	}
	receive_message ();
}

void nano::transport::tcp_server::send_handshake_request ()
{
	auto query = node.network.prepare_handshake_query ();
	handshake_cookie = query.cookie;
	nano::messages::node_id_handshake message{ node.network_params.network, query };
	node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_initiate, nano::stat::dir::out);
	socket->async_write (message.to_shared_const_buffer (), [self = shared_from_this ()] (boost::system::error_code const & ec, size_t) {
		if (ec)
		{
			self->node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_network_error);
			self->node.stats.inc (nano::stat::type::tcp_server_error, nano::to_stat_detail (ec), nano::stat::dir::in);
			self->close_async ();
		}
		else if (self->alive ())
		{
			self->node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake, nano::stat::dir::out);
			self->receive_message ();
		}
	});
}

void nano::transport::tcp_server::send_handshake_response (nano::messages::node_id_handshake::response_payload const & response, std::function<void (boost::system::error_code const &)> callback)
{
	std::optional<nano::messages::node_id_handshake::query_payload> query;
	if (!handshake_cookie)
	{
		query = node.network.prepare_handshake_query ();
		handshake_cookie = query->cookie;
	}
	nano::messages::node_id_handshake message{ node.network_params.network, query, response };
	socket->async_write (message.to_shared_const_buffer (), [self = shared_from_this (), callback = std::move (callback)] (boost::system::error_code const & ec, size_t) {
		if (ec)
		{
			self->node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_network_error);
			self->node.stats.inc (nano::stat::type::tcp_server_error, nano::to_stat_detail (ec), nano::stat::dir::in);
		}
		else
		{
			self->node.stats.inc (nano::stat::type::tcp_server, nano::stat::detail::handshake_response, nano::stat::dir::out);
		}
		callback (ec);
	});
}

/*
 * realtime_message_visitor
 */

void nano::transport::tcp_server::realtime_message_visitor::keepalive (const nano::messages::keepalive & message)
{
	process = true;
}

void nano::transport::tcp_server::realtime_message_visitor::publish (const nano::messages::publish & message)
{
	process = true;
	digest = message.digest;
}

void nano::transport::tcp_server::realtime_message_visitor::confirm_req (const nano::messages::confirm_req & message)
{
	process = true;
}

void nano::transport::tcp_server::realtime_message_visitor::confirm_ack (const nano::messages::confirm_ack & message)
{
	process = true;
	digest = message.digest;
}

void nano::transport::tcp_server::realtime_message_visitor::telemetry_req (const nano::messages::telemetry_req & message)
{
	process = true;
}

void nano::transport::tcp_server::realtime_message_visitor::telemetry_ack (const nano::messages::telemetry_ack & message)
{
	process = true;
}

void nano::transport::tcp_server::realtime_message_visitor::asc_pull_req (const nano::messages::asc_pull_req & message)
{
	process = true;
}

void nano::transport::tcp_server::realtime_message_visitor::asc_pull_ack (const nano::messages::asc_pull_ack & message)
{
	process = true;
}

void nano::transport::tcp_server::realtime_message_visitor::vote_relay_req (const nano::messages::vote_relay_req & message)
{
	process = true;
}

void nano::transport::tcp_server::realtime_message_visitor::vote_relay_ack (const nano::messages::vote_relay_ack & message)
{
	process = true;
}

/*
 *
 */

bool nano::transport::tcp_server::to_realtime_connection (nano::transport::peer_info const & peer)
{
	if (node.flags.disable_tcp_realtime)
	{
		return false;
	}
	if (socket->type () != nano::transport::socket_type::undefined)
	{
		return false;
	}

	auto create_result = node.network.tcp_channels.create (socket, shared_from_this (), peer);
	if (!create_result.channel)
	{
		return false;
	}
	channel = create_result.channel;

	socket->type_set (nano::transport::socket_type::realtime);

	node.logger.debug (nano::log::type::tcp_server, "Switched to realtime mode ({})", get_remote_endpoint ());

	return true;
}
