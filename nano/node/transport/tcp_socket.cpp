#include <nano/boost/asio/bind_executor.hpp>
#include <nano/boost/asio/read.hpp>
#include <nano/lib/enum_util.hpp>
#include <nano/lib/logging.hpp>
#include <nano/lib/network_formatting.hpp>
#include <nano/node/node.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/node/transport/tcp_config.hpp>
#include <nano/node/transport/tcp_socket.hpp>
#include <nano/node/transport/transport.hpp>

#include <cstdint>
#include <cstdlib>
#include <iterator>
#include <limits>
#include <memory>
#include <utility>

namespace
{
template <typename Callback, typename... Args>
bool complete_safely (Callback const & callback, Args const &... args)
{
	try
	{
		if (callback)
		{
			callback (args...);
		}
		return true;
	}
	catch (...)
	{
		return false;
	}
}
}

nano::transport::tcp_socket::tcp_socket (nano::node & node_a, nano::transport::socket_endpoint endpoint_type_a) :
	node{ node_a },
	strand{ node_a.io_ctx.get_executor () },
	raw_socket{ node_a.io_ctx },
	endpoint_type{ endpoint_type_a }
{
}

nano::transport::tcp_socket::tcp_socket (nano::node & node_a, asio::ip::tcp::socket raw_socket_a, nano::endpoint const & remote_endpoint_a, nano::transport::socket_endpoint endpoint_type_a) :
	node{ node_a },
	strand{ node_a.io_ctx.get_executor () },
	raw_socket{ std::move (raw_socket_a) },
	remote_endpoint{ remote_endpoint_a },
	endpoint_type{ endpoint_type_a },
	connected{ true },
	time_connected{ std::chrono::steady_clock::now () }
{
	// Best effort, this side's endpoint does not depend on the peer still being there
	boost::system::error_code ec_ignored;
	local_endpoint = raw_socket.local_endpoint (ec_ignored);

}

nano::transport::tcp_socket::~tcp_socket () = default;

void nano::transport::tcp_socket::close ()
{
	if (node.io_ctx.get_executor ().running_in_this_thread () || node.io_ctx.stopped ())
	{
		close_async ();
		return;
	}
	if (auto self = weak_from_this ().lock ())
	{
		auto done = std::make_shared<std::promise<void>> ();
		auto future = done->get_future ();
		asio::dispatch (strand, [self, done] {
			self->close_waiters.push_back (done);
			self->close_impl ();
			self->finish_close ();
		});
		future.wait ();
	}
}

void nano::transport::tcp_socket::finish_close ()
{
	debug_assert (strand.running_in_this_thread ());
	if (closed && !connect_in_progress && !read_in_progress && !write_in_progress)
	{
		auto waiters = std::move (close_waiters);
		close_waiters.clear ();
		for (auto const & waiter : waiters)
		{
			waiter->set_value ();
		}
	}
}

void nano::transport::tcp_socket::close_async ()
{
	if (!node.io_ctx.stopped ())
	{
		if (auto self = weak_from_this ().lock ())
		{
			asio::dispatch (strand, [self] { self->close_impl (); });
		}
	}
}

void nano::transport::tcp_socket::close_impl ()
{
	debug_assert (strand.running_in_this_thread ());

	if (closed.exchange (true)) // Avoid closing the socket multiple times
	{
		return;
	}

	checkup_timer.cancel ();
	boost::system::error_code ec;
	raw_socket.shutdown (asio::ip::tcp::socket::shutdown_both, ec); // Best effort, ignore errors
	raw_socket.close (ec); // Best effort, ignore errors
	if (!ec)
	{
		node.stats.inc (nano::stat::type::tcp_socket, nano::stat::detail::close);
		node.logger.debug (nano::log::type::tcp_socket, "Closed socket: {}", remote_endpoint);
	}
	else
	{
		node.stats.inc (nano::stat::type::tcp_socket, nano::stat::detail::close_error);
		node.logger.debug (nano::log::type::tcp_socket, "Closed socket, ungracefully: {} ({})", remote_endpoint, ec.message ());
	}
}

void nano::transport::tcp_socket::start ()
{
	asio::dispatch (strand, [self = shared_from_this ()] { self->schedule_checkup (); });
}

void nano::transport::tcp_socket::schedule_checkup ()
{
	debug_assert (strand.running_in_this_thread ());
	if (closed)
	{
		return;
	}
	if (!checkup ())
	{
		node.stats.inc (nano::stat::type::tcp_socket, nano::stat::detail::unhealthy);
		close_impl ();
		return;
	}
	checkup_timer.expires_after (node.config.tcp->checkup_interval);
	checkup_timer.async_wait ([weak = weak_from_this ()] (boost::system::error_code const & ec) {
		if (!ec)
		{
			if (auto self = weak.lock ())
			{
				self->schedule_checkup ();
			}
		}
	});
}

bool nano::transport::tcp_socket::checkup ()
{
	debug_assert (strand.running_in_this_thread ());

	if (connected)
	{
		if (!raw_socket.is_open ())
		{
			node.stats.inc (nano::stat::type::tcp_socket, nano::stat::detail::already_closed);
			return false; // Bad
		}

		auto const now = clock::now ();
		auto const io_threshold = node.config.tcp->io_timeout;
		auto const silence_threshold = node.config.tcp->silent_timeout;
		auto age = [now] (clock::time_point since) {
			return std::chrono::ceil<std::chrono::seconds> (now - since);
		};

		if (io_threshold.count () > 0)
		{
			if (read_started != clock::time_point{} && age (read_started) > io_threshold)
			{
				node.stats.inc (nano::stat::type::tcp_socket, nano::stat::detail::timeout);
				node.stats.inc (nano::stat::type::tcp_socket_timeout, nano::stat::detail::timeout_receive);
				node.stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_io_timeout_drop, nano::stat::dir::in);
				timed_out = true;
				return false;
			}
			if (write_started != clock::time_point{} && age (write_started) > io_threshold)
			{
				node.stats.inc (nano::stat::type::tcp_socket, nano::stat::detail::timeout);
				node.stats.inc (nano::stat::type::tcp_socket_timeout, nano::stat::detail::timeout_send);
				node.stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_io_timeout_drop, nano::stat::dir::out);
				timed_out = true;
				return false;
			}
		}
		if (silence_threshold.count () > 0 && (age (last_receive) > silence_threshold || age (last_send) > silence_threshold))
		{
			node.stats.inc (nano::stat::type::tcp_socket, nano::stat::detail::timeout);
			node.stats.inc (nano::stat::type::tcp_socket_timeout, nano::stat::detail::timeout_silence);
			node.stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_silent_connection_drop, nano::stat::dir::in);
			timed_out = true;
			return false;
		}
	}
	else // Not connected yet
	{
		auto const now = std::chrono::steady_clock::now ();
		auto const elapsed = std::chrono::ceil<std::chrono::seconds> (now - time_created);

		if (elapsed > node.config.tcp->connect_timeout)
		{
			node.stats.inc (nano::stat::type::tcp_socket, nano::stat::detail::timeout);
			node.stats.inc (nano::stat::type::tcp_socket_timeout, nano::stat::detail::timeout_connect);

			timed_out = true;
			return false; // Bad
		}
	}

	return true; // Healthy
}

// TODO: This is only used in tests, remove it, this creates untracked socket
void nano::transport::tcp_socket::async_connect (nano::endpoint endpoint, std::function<void (boost::system::error_code const &)> callback)
{
	asio::dispatch (strand, [self = shared_from_this (), endpoint, callback = std::move (callback)] () mutable {
		if (self->closed || self->connect_in_progress.exchange (true))
		{
			auto const ec = self->closed ? boost::system::error_code{ asio::error::operation_aborted } : boost::system::errc::make_error_code (boost::system::errc::operation_in_progress);
			if (!complete_safely (callback, ec))
			{
				self->close_impl ();
			}
			return;
		}
		if (self->raw_socket.is_open ())
		{
			self->connect_in_progress = false;
			if (!complete_safely (callback, boost::system::error_code{ asio::error::already_connected }))
			{
				self->close_impl ();
			}
			self->finish_close ();
			return;
		}
		self->raw_socket.async_connect (endpoint, asio::bind_executor (self->strand, [self, endpoint, callback = std::move (callback)] (boost::system::error_code ec) {
			self->connect_in_progress = false;
			if (self->closed && !ec)
			{
				ec = asio::error::operation_aborted;
			}
			if (ec)
			{
				self->node.stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_connect_error);
				self->node.stats.inc (nano::stat::type::tcp_socket, nano::stat::detail::connect_error);
				self->node.stats.inc (nano::stat::type::tcp_socket_connect_ec, nano::to_stat_detail (ec));
				self->error = true;
				self->close_impl ();
			}
			else
			{
				boost::system::error_code ignored;
				self->local_endpoint = self->raw_socket.local_endpoint (ignored);
				self->remote_endpoint = self->raw_socket.remote_endpoint (ignored);
				self->connected = true;
				self->time_connected = clock::now ();
				self->last_send = self->last_receive = self->time_connected.load ();
				self->node.stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_connect_success);
				self->node.stats.inc (nano::stat::type::tcp_socket, nano::stat::detail::connect_success);
			}
			if (!complete_safely (callback, ec))
			{
				self->node.logger.error (nano::log::type::tcp_socket, "Connect completion threw ({})", endpoint);
				self->close_impl ();
			}
			self->finish_close ();
		}));
	});
}

boost::system::error_code nano::transport::tcp_socket::blocking_connect (nano::endpoint endpoint)
{
	auto done = std::make_shared<std::promise<boost::system::error_code>> ();
	auto future = done->get_future ();
	async_connect (endpoint, [done] (auto const & ec) { done->set_value (ec); });
	return future.get ();
}

void nano::transport::tcp_socket::async_read (nano::shared_buffer buffer, size_t size, std::function<void (boost::system::error_code const &)> callback)
{
	asio::dispatch (strand, [self = shared_from_this (), buffer = std::move (buffer), size, callback = std::move (callback)] () mutable {
		if (self->closed || self->read_in_progress.exchange (true))
		{
			auto const ec = self->closed ? boost::system::error_code{ asio::error::operation_aborted } : boost::system::errc::make_error_code (boost::system::errc::operation_in_progress);
			if (!complete_safely (callback, ec))
			{
				self->node.logger.error (nano::log::type::tcp_socket, "Read completion threw ({})", self->remote_endpoint);
				self->close_impl ();
			}
			return;
		}
		release_assert (size <= buffer->size (), "read buffer size mismatch");
		self->read_started = clock::now ();
		asio::async_read (self->raw_socket, asio::buffer (buffer->data (), size), asio::bind_executor (self->strand,
		[self, buffer, size, callback = std::move (callback)] (boost::system::error_code ec, size_t transferred) mutable {
			self->read_started = {};
			self->read_in_progress = false;
			if (self->closed && !ec)
			{
				ec = asio::error::operation_aborted;
			}
			if (ec)
			{
				self->node.stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_read_error);
				self->node.stats.inc (nano::stat::type::tcp_socket_read_ec, nano::to_stat_detail (ec));
				self->error = true;
				self->close_impl ();
			}
			else
			{
				debug_assert (transferred == size);
				self->last_receive = clock::now ();
				self->node.stats.add (nano::stat::type::traffic_tcp, nano::stat::detail::all, nano::stat::dir::in, transferred);
			}
			if (callback)
			{
				try
				{
					callback (ec);
				}
				catch (...)
				{
					self->node.logger.error (nano::log::type::tcp_socket, "Read completion threw ({})", self->remote_endpoint);
					self->close_impl ();
				}
			}
			self->finish_close ();
		}));
	});
}

boost::system::error_code nano::transport::tcp_socket::blocking_read (nano::shared_buffer buffer, size_t size)
{
	auto done = std::make_shared<std::promise<boost::system::error_code>> ();
	auto future = done->get_future ();
	async_read (std::move (buffer), size, [done] (auto const & ec) { done->set_value (ec); });
	return future.get ();
}

void nano::transport::tcp_socket::async_write (nano::shared_const_buffer buffer, std::function<void (boost::system::error_code const &, size_t)> callback)
{
	asio::dispatch (strand, [self = shared_from_this (), buffer = std::move (buffer), callback = std::move (callback)] () mutable {
		if (self->closed || self->write_in_progress.exchange (true))
		{
			auto const ec = self->closed ? boost::system::error_code{ asio::error::operation_aborted } :
				boost::system::errc::make_error_code (boost::system::errc::operation_in_progress);
			if (!complete_safely (callback, ec, size_t{ 0 }))
			{
				self->node.logger.error (nano::log::type::tcp_socket, "Write completion threw ({})", self->remote_endpoint);
				self->close_impl ();
			}
			return;
		}
		self->write_started = clock::now ();
		// The handler owns the buffer until the composed write completes.
		nano::async_write (self->raw_socket, buffer, asio::bind_executor (self->strand,
		[self, buffer, callback = std::move (callback)] (boost::system::error_code ec, size_t size) mutable {
			self->write_started = {};
			self->write_in_progress = false;
			if (self->closed && !ec)
			{
				ec = asio::error::operation_aborted;
			}
			if (ec)
			{
				self->node.stats.inc (nano::stat::type::tcp, nano::stat::detail::tcp_write_error);
				self->node.stats.inc (nano::stat::type::tcp_socket_write_ec, nano::to_stat_detail (ec));
				self->error = true;
				self->close_impl ();
			}
			else
			{
				self->last_send = clock::now ();
				self->node.stats.add (nano::stat::type::traffic_tcp, nano::stat::detail::all, nano::stat::dir::out, size);
			}
			if (callback)
			{
				try
				{
					callback (ec, size);
				}
				catch (...)
				{
					self->node.logger.error (nano::log::type::tcp_socket, "Write completion threw ({})", self->remote_endpoint);
					self->close_impl ();
				}
			}
			self->finish_close ();
		}));
	});
}

void nano::transport::tcp_socket::async_write (nano::shared_buffer buffer, std::function<void (boost::system::error_code const &)> callback)
{
	async_write (nano::shared_const_buffer{ buffer }, [callback = std::move (callback)] (auto const & ec, size_t) {
		if (callback)
		{
			callback (ec);
		}
	});
}

boost::system::error_code nano::transport::tcp_socket::blocking_write (nano::shared_buffer buffer, size_t size)
{
	release_assert (size <= buffer->size (), "write buffer size mismatch");
	if (size != buffer->size ())
	{
		buffer = std::make_shared<std::vector<uint8_t>> (buffer->begin (), buffer->begin () + size);
	}
	auto done = std::make_shared<std::promise<boost::system::error_code>> ();
	auto future = done->get_future ();
	async_write (std::move (buffer), [done] (auto const & ec) { done->set_value (ec); });
	return future.get ();
}

nano::endpoint nano::transport::tcp_socket::get_remote_endpoint () const
{
	// Using cached value to avoid calling tcp_socket.remote_endpoint() which may be invalid (throw) after closing the socket
	return remote_endpoint;
}

nano::endpoint nano::transport::tcp_socket::get_local_endpoint () const
{
	// Using cached value to avoid calling tcp_socket.local_endpoint() which may be invalid (throw) after closing the socket
	return local_endpoint;
}

nano::transport::socket_endpoint nano::transport::tcp_socket::get_endpoint_type () const
{
	return endpoint_type;
}

nano::async::strand & nano::transport::tcp_socket::get_strand ()
{
	return strand;
}

bool nano::transport::tcp_socket::alive () const
{
	return !closed;
}

bool nano::transport::tcp_socket::has_connected () const
{
	return connected;
}

bool nano::transport::tcp_socket::has_timed_out () const
{
	return timed_out;
}

std::chrono::steady_clock::time_point nano::transport::tcp_socket::get_time_created () const
{
	return time_created;
}

std::chrono::steady_clock::time_point nano::transport::tcp_socket::get_time_connected () const
{
	return time_connected;
}

void nano::transport::tcp_socket::operator() (nano::object_stream & obs) const
{
	obs.write ("remote_endpoint", remote_endpoint);
	obs.write ("local_endpoint", local_endpoint);
	obs.write ("type", type_m.load ());
	obs.write ("endpoint_type", endpoint_type);
}
