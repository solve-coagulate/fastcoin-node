#include <nano/boost/asio/bind_executor.hpp>
#include <nano/boost/asio/read.hpp>
#include <nano/lib/enum_util.hpp>
#include <nano/node/node.hpp>
#include <nano/node/transport/tcp_socket.hpp>
#include <nano/node/transport/transport.hpp>

#include <cstdint>
#include <cstdlib>
#include <iterator>
#include <limits>
#include <memory>
#include <utility>

/*
 * socket
 */

nano::transport::tcp_socket::tcp_socket (nano::node & node_a, nano::transport::socket_endpoint endpoint_type_a, size_t queue_size_a) :
	tcp_socket{ node_a, boost::asio::ip::tcp::socket{ node_a.io_ctx }, {}, {}, endpoint_type_a, queue_size_a }
{
}

nano::transport::tcp_socket::tcp_socket (nano::node & node_a, boost::asio::ip::tcp::socket raw_socket_a, boost::asio::ip::tcp::endpoint remote_endpoint_a, boost::asio::ip::tcp::endpoint local_endpoint_a, nano::transport::socket_endpoint endpoint_type_a, size_t queue_size_a) :
	queue_size{ queue_size_a },
	send_queue{ queue_size },
	node_w{ node_a.shared () },
	strand{ node_a.io_ctx.get_executor () },
	raw_socket{ std::move (raw_socket_a) },
	remote{ remote_endpoint_a },
	local{ local_endpoint_a },
	endpoint_type_m{ endpoint_type_a },
	timeout{ std::numeric_limits<uint64_t>::max () },
	last_completion_time_or_init{ std::chrono::steady_clock::now () },
	last_receive_time_or_init{ last_completion_time_or_init },
	last_send_time_or_init{ last_completion_time_or_init },
	default_timeout{ node_a.config.tcp_io_timeout },
	silent_connection_tolerance_time{ node_a.network_params.network.silent_connection_tolerance_time }
{
}

nano::transport::tcp_socket::~tcp_socket () = default;

void nano::transport::tcp_socket::start ()
{
	ongoing_checkup ();
}

void nano::transport::tcp_socket::async_connect (nano::tcp_endpoint const & endpoint_a, std::function<void (boost::system::error_code const &)> callback_a)
{
	debug_assert (callback_a);
	debug_assert (endpoint_type () == socket_endpoint::client);

	boost::asio::post (strand, [this_l = shared_from_this (), endpoint_a, callback = std::move (callback_a)] () {
		if (this_l->closed)
		{
			callback (boost::asio::error::operation_aborted);
			return;
		}
		this_l->start ();
		this_l->set_default_timeout ();
		this_l->raw_socket.async_connect (endpoint_a,
		boost::asio::bind_executor (this_l->strand, [this_l, callback = std::move (callback), endpoint_a] (boost::system::error_code const & ec) {
			debug_assert (this_l->strand.running_in_this_thread ());

			auto node_l = this_l->node_w.lock ();
			if (!node_l)
			{
				callback (boost::asio::error::operation_aborted);
				return;
			}

			if (this_l->closed)
			{
				callback (boost::asio::error::operation_aborted);
				return;
			}
			this_l->remote = endpoint_a;

			if (ec)
			{
				node_l->stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_connect_error, nano::stat::dir::in);
				this_l->close_internal ();
			}
			else
			{
				this_l->set_last_completion ();
				this_l->set_last_receive_time ();
				this_l->set_last_send_time ();
				{
					// Best effort attempt to get endpoint address
					boost::system::error_code ec;
					this_l->local = this_l->raw_socket.local_endpoint (ec);
				}
				node_l->logger.debug (nano::log::type::tcp_socket, "Successfully connected to: {}, local: {}", this_l->remote, this_l->local);
			}
			callback (ec);
		}));
	});
}

void nano::transport::tcp_socket::async_read (std::shared_ptr<std::vector<uint8_t>> const & buffer_a, std::size_t size_a, std::function<void (boost::system::error_code const &, std::size_t)> callback_a)
{
	debug_assert (callback_a);

	if (size_a > buffer_a->size ())
	{
		debug_assert (false && "nano::transport::tcp_socket::async_read called with incorrect buffer size");
		callback_a (boost::system::errc::make_error_code (boost::system::errc::no_buffer_space), 0);
		return;
	}

	boost::asio::post (strand, [this_l = shared_from_this (), buffer_a, callback = std::move (callback_a), size_a] () mutable {
		if (this_l->closed)
		{
			callback (boost::asio::error::operation_aborted, 0);
			return;
		}
		if (this_l->read_in_progress)
		{
			callback (boost::system::errc::make_error_code (boost::system::errc::operation_in_progress), 0);
			return;
		}
		this_l->read_in_progress = true;
		this_l->set_default_timeout ();
		boost::asio::async_read (this_l->raw_socket, boost::asio::buffer (buffer_a->data (), size_a),
		boost::asio::bind_executor (this_l->strand,
		[this_l, buffer_a, cbk = std::move (callback)] (boost::system::error_code const & ec, std::size_t size_a) {
			debug_assert (this_l->strand.running_in_this_thread ());
			this_l->read_in_progress = false;
			auto node_l = this_l->node_w.lock ();
			if (!node_l)
			{
				this_l->close_internal ();
				return;
			}
			{
				if (ec)
				{
					node_l->stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_read_error, nano::stat::dir::in);
					this_l->close_internal ();
				}
				else
				{
					node_l->stats.add (nano::stat::type::traffic_tcp, nano::stat::detail::all, nano::stat::dir::in, size_a);
					this_l->set_last_completion ();
					this_l->set_last_receive_time ();
				}
			}
			cbk (ec, size_a);
		}));
	});
}

void nano::transport::tcp_socket::async_write (nano::shared_const_buffer const & buffer_a, std::function<void (boost::system::error_code const &, std::size_t)> callback_a)
{
	// Keep the queue bounded at submission time and serialize admission with close.
	boost::system::error_code ec;
	{
		nano::lock_guard<nano::mutex> guard{ write_admission_mutex };
		if (closed)
		{
			ec = boost::asio::error::operation_aborted;
		}
		else if (!send_queue.insert (buffer_a, callback_a, traffic_type::generic))
		{
			ec = boost::system::errc::make_error_code (boost::system::errc::not_supported);
		}
	}
	if (ec)
	{
		if (callback_a)
		{
			boost::asio::post (strand, [callback = std::move (callback_a), ec] () {
				callback (ec, 0);
			});
		}
		return;
	}

	boost::asio::post (strand, [self = shared_from_this ()] () {
		if (!self->write_in_progress)
		{
			self->write_queued_messages ();
		}
	});
}

// Must be called from strand
void nano::transport::tcp_socket::write_queued_messages ()
{
	debug_assert (strand.running_in_this_thread ());

	if (closed)
	{
		return;
	}

	auto maybe_next = send_queue.pop ();
	if (!maybe_next)
	{
		return;
	}
	auto const & [next, type] = *maybe_next;

	set_default_timeout ();

	write_in_progress = true;
	nano::async_write (raw_socket, next.buffer,
	boost::asio::bind_executor (strand, [this_l = shared_from_this (), next /* `next` object keeps buffer in scope */, type] (boost::system::error_code ec, std::size_t size) {
		debug_assert (this_l->strand.running_in_this_thread ());

		auto node_l = this_l->node_w.lock ();
		this_l->write_in_progress = false;
		if (!node_l)
		{
			this_l->close_internal ();
			return;
		}
		if (ec)
		{
			node_l->stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_write_error, nano::stat::dir::in);
			this_l->close_internal ();
		}
		else
		{
			node_l->stats.add (nano::stat::type::traffic_tcp, nano::stat::detail::all, nano::stat::dir::out, size, /* aggregate all */ true);
			this_l->set_last_completion ();
			this_l->set_last_send_time ();
		}

		if (next.callback)
		{
			next.callback (ec, size);
		}

		if (!ec)
		{
			this_l->write_queued_messages ();
		}
	}));
}

bool nano::transport::tcp_socket::max () const
{
	return send_queue.size (traffic_type::generic) >= queue_size;
}

bool nano::transport::tcp_socket::full () const
{
	return send_queue.size (traffic_type::generic) >= 2 * queue_size;
}

/** Call set_timeout with default_timeout as parameter */
void nano::transport::tcp_socket::set_default_timeout ()
{
	set_timeout (default_timeout);
}

/** Set the current timeout of the socket in seconds
 *  timeout occurs when the last socket completion is more than timeout seconds in the past
 *  timeout always applies, the socket always has a timeout
 *  to set infinite timeout, use std::numeric_limits<uint64_t>::max ()
 *  the function checkup() checks for timeout on a regular interval
 */
void nano::transport::tcp_socket::set_timeout (std::chrono::seconds timeout_a)
{
	timeout = timeout_a.count ();
}

void nano::transport::tcp_socket::set_last_completion ()
{
	last_completion_time_or_init = std::chrono::steady_clock::now ();
}

void nano::transport::tcp_socket::set_last_receive_time ()
{
	last_receive_time_or_init = std::chrono::steady_clock::now ();
}

void nano::transport::tcp_socket::set_last_send_time ()
{
	last_send_time_or_init = std::chrono::steady_clock::now ();
}

void nano::transport::tcp_socket::ongoing_checkup ()
{
	auto node_l = node_w.lock ();
	if (!node_l)
	{
		return;
	}

	node_l->workers.post_delayed (std::chrono::seconds (node_l->network_params.network.is_dev_network () ? 1 : 5), [this_w = weak_from_this ()] () {
		if (auto self = this_w.lock ())
		{
			boost::asio::post (self->strand, [self] () {
				auto node_l = self->node_w.lock ();
				if (!node_l || self->closed)
				{
					return;
				}
				if (!self->raw_socket.is_open ())
				{
					self->close_internal ();
					return;
				}

				// Decide and close on the strand, together with I/O completions.
				auto const now = std::chrono::steady_clock::now ();
				bool timed_out = false;
				auto const silence_threshold = self->silent_connection_tolerance_time;
				auto const receive_age = std::chrono::duration_cast<std::chrono::seconds> (now - self->last_receive_time_or_init);
				auto const send_age = std::chrono::duration_cast<std::chrono::seconds> (now - self->last_send_time_or_init);
				if (silence_threshold.count () > 0 && (receive_age > silence_threshold || send_age > silence_threshold))
				{
					node_l->stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_silent_connection_drop, nano::stat::dir::in);
					timed_out = true;
				}
				auto const elapsed = std::chrono::duration_cast<std::chrono::seconds> (now - self->last_completion_time_or_init).count ();
				if (elapsed >= 0 && static_cast<uint64_t> (elapsed) > self->timeout.load ())
				{
					node_l->stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_io_timeout_drop, self->endpoint_type () == socket_endpoint::server ? nano::stat::dir::in : nano::stat::dir::out);
					timed_out = true;
				}
				if (timed_out)
				{
					node_l->logger.debug (nano::log::type::tcp_socket, "Socket timeout, closing: {}", self->remote);
					self->timed_out = true;
					self->close_internal ();
				}
				else
				{
					self->ongoing_checkup ();
				}
			});
		}
	});
}

void nano::transport::tcp_socket::read_impl (std::shared_ptr<std::vector<uint8_t>> const & data_a, std::size_t size_a, std::function<void (boost::system::error_code const &, std::size_t)> callback_a)
{
	auto node_l = node_w.lock ();
	if (!node_l)
	{
		return;
	}

	// Increase timeout to receive TCP header (idle server socket)
	auto const prev_timeout = get_default_timeout_value ();
	set_default_timeout_value (node_l->network_params.network.idle_timeout);
	async_read (data_a, size_a, [callback_l = std::move (callback_a), prev_timeout, this_l = shared_from_this ()] (boost::system::error_code const & ec_a, std::size_t size_a) {
		this_l->set_default_timeout_value (prev_timeout);
		callback_l (ec_a, size_a);
	});
}

bool nano::transport::tcp_socket::has_timed_out () const
{
	return timed_out;
}

void nano::transport::tcp_socket::set_default_timeout_value (std::chrono::seconds timeout_a)
{
	default_timeout = timeout_a;
}

std::chrono::seconds nano::transport::tcp_socket::get_default_timeout_value () const
{
	return default_timeout;
}

void nano::transport::tcp_socket::close ()
{
	// Closing may complete user callbacks, so never run it inline under
	// a caller's locks.
	boost::asio::post (strand, [this_l = shared_from_this ()] {
		this_l->close_internal ();
	});
}

// Must be called on the strand.
void nano::transport::tcp_socket::close_internal ()
{
	auto node_l = node_w.lock ();

	{
		nano::lock_guard<nano::mutex> guard{ write_admission_mutex };
		if (closed.exchange (true))
		{
			return;
		}
	}

	default_timeout = std::chrono::seconds (0);

	// Ignore error code for shutdown as it is best-effort
	boost::system::error_code ec;
	raw_socket.shutdown (boost::asio::ip::tcp::socket::shutdown_both, ec);
	raw_socket.close (ec);

	if (node_l && ec)
	{
		node_l->stats.inc (nano::stat::type::socket, nano::stat::detail::error_socket_close);
		node_l->logger.error (nano::log::type::tcp_socket, "Failed to close socket gracefully: {} ({})",
		remote,
		ec.message ());
	}
	else if (node_l)
	{
		node_l->logger.debug (nano::log::type::tcp_socket, "Closed socket: {}", remote);
	}

	// The in-flight write completes through its Asio handler.
	while (auto next = send_queue.pop ())
	{
		// Callbacks may refer to node-owned services. Release them without
		// invoking them after node teardown.
		if (node_l && next->first.callback)
		{
			next->first.callback (boost::asio::error::operation_aborted, 0);
		}
	}
}

nano::tcp_endpoint nano::transport::tcp_socket::remote_endpoint () const
{
	// Using cached value to avoid calling tcp_socket.remote_endpoint() which may be invalid (throw) after closing the socket
	return remote;
}

nano::tcp_endpoint nano::transport::tcp_socket::local_endpoint () const
{
	// Using cached value to avoid calling tcp_socket.local_endpoint() which may be invalid (throw) after closing the socket
	return local;
}

void nano::transport::tcp_socket::operator() (nano::object_stream & obs) const
{
	obs.write ("remote_endpoint", remote_endpoint ());
	obs.write ("local_endpoint", local_endpoint ());
	obs.write ("type", type_m.load ());
	obs.write ("endpoint_type", endpoint_type_m);
}

/*
 * socket_queue
 */

nano::transport::socket_queue::socket_queue (std::size_t max_size_a) :
	max_size{ max_size_a }
{
}

bool nano::transport::socket_queue::insert (const buffer_t & buffer, callback_t callback, nano::transport::traffic_type traffic_type)
{
	nano::lock_guard<nano::mutex> guard{ mutex };
	if (queues[traffic_type].size () < 2 * max_size)
	{
		queues[traffic_type].push (entry{ buffer, callback });
		return true; // Queued
	}
	return false; // Not queued
}

auto nano::transport::socket_queue::pop () -> std::optional<result_t>
{
	nano::lock_guard<nano::mutex> guard{ mutex };

	auto try_pop = [this] (nano::transport::traffic_type type) -> std::optional<result_t> {
		auto & que = queues[type];
		if (!que.empty ())
		{
			auto item = que.front ();
			que.pop ();
			return std::make_pair (item, type);
		}
		return std::nullopt;
	};

	// TODO: This is a very basic prioritization, implement something more advanced and configurable
	if (auto item = try_pop (nano::transport::traffic_type::generic))
	{
		return item;
	}

	return std::nullopt;
}

std::size_t nano::transport::socket_queue::size (nano::transport::traffic_type traffic_type) const
{
	nano::lock_guard<nano::mutex> guard{ mutex };
	if (auto it = queues.find (traffic_type); it != queues.end ())
	{
		return it->second.size ();
	}
	return 0;
}

bool nano::transport::socket_queue::empty () const
{
	nano::lock_guard<nano::mutex> guard{ mutex };
	return std::all_of (queues.begin (), queues.end (), [] (auto const & que) {
		return que.second.empty ();
	});
}

/*
 *
 */

std::string_view nano::transport::to_string (socket_type type)
{
	return nano::enum_util::name (type);
}

std::string_view nano::transport::to_string (socket_endpoint type)
{
	return nano::enum_util::name (type);
}
