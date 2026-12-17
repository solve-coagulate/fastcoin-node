#include <nano/lib/logging.hpp>
#include <nano/lib/network_formatting.hpp>
#include <nano/lib/object_stream.hpp>
#include <nano/lib/stacktrace.hpp>
#include <nano/lib/stats.hpp>
#include <nano/lib/utility.hpp>
#include <nano/node/node.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/node/transport/tcp_channel.hpp>
#include <nano/node/transport/tcp_config.hpp>
#include <nano/node/transport/transport.hpp>
#include <nano/secure/network_params.hpp>

/*
 * tcp_channel
 */

nano::transport::tcp_channel::tcp_channel (nano::node & node_a, std::shared_ptr<nano::transport::tcp_socket> socket_a, nano::transport::peer_info const & peer) :
	channel{ node_a, peer },
	socket{ socket_a },
	strand{ socket_a->get_strand () },
	queue{ [] (nano::transport::traffic_type) { return full_queue_size; }, nano::transport::traffic_priority }
{
	remote_endpoint = socket_a->get_remote_endpoint ();
	local_endpoint = socket_a->get_local_endpoint ();
}

nano::transport::tcp_channel::~tcp_channel ()
{
	// No handler can acquire the channel after destruction begins.
	if (!strand.get_inner_executor ().context ().stopped ())
	{
		finish_pending ();
		socket->close_async ();
	}
}

void nano::transport::tcp_channel::close ()
{
	if (node.io_ctx.get_executor ().running_in_this_thread () || node.io_ctx.stopped ())
	{
		close_async ();
		return;
	}
	{
		nano::lock_guard<nano::mutex> lock{ mutex };
		closing = true;
	}
	auto done = asio::dispatch (strand, asio::use_future ([this] { finish_pending (); }));
	done.wait ();
	// Drain callbacks posted by finish_pending before returning.
	auto drained = asio::dispatch (strand, asio::use_future ([] {}));
	drained.wait ();
	socket->close ();
}

void nano::transport::tcp_channel::close_async ()
{
	{
		nano::lock_guard<nano::mutex> lock{ mutex };
		closing = true;
	}
	asio::post (strand, [weak = weak_from_this ()] {
		if (auto self = weak.lock ())
		{
			self->finish_pending ();
		}
	});
	socket->close_async ();
}

bool nano::transport::tcp_channel::max_impl (nano::transport::traffic_type traffic_type)
{
	nano::lock_guard<nano::mutex> guard{ mutex };
	return queue.size (traffic_type) >= max_queue_size;
}

bool nano::transport::tcp_channel::send_buffer_impl (nano::shared_const_buffer const & buffer, nano::transport::traffic_type type, nano::transport::send_callback callback)
{
	nano::unique_lock<nano::mutex> lock{ mutex };
	// A full queue is checked first, so a dropped send builds no entry
	if (!closing && socket->alive () && !queue.full (type) && queue.push ({ buffer, std::move (callback) }, type))
	{
		schedule_pump (); // Called with the admission lock held.
		lock.unlock ();

		node.stats.inc (nano::stat::type::tcp_channel, nano::stat::detail::queued, nano::stat::dir::out);
		node.stats.inc (nano::stat::type::tcp_channel_queued, to_stat_detail (type), nano::stat::dir::out);

		return true;
	}
	else
	{
		lock.unlock ();

		node.stats.inc (nano::stat::type::tcp_channel, nano::stat::detail::drop, nano::stat::dir::out);
		node.stats.inc (nano::stat::type::tcp_channel_drop, to_stat_detail (type), nano::stat::dir::out);
	}
	return false;
}

void nano::transport::tcp_channel::schedule_pump ()
{
	if (closing || pump_scheduled)
	{
		return;
	}
	pump_scheduled = true;
	asio::post (strand, [weak = weak_from_this ()] {
		if (auto self = weak.lock ())
		{
			{
				nano::lock_guard<nano::mutex> lock{ self->mutex };
				self->pump_scheduled = false;
			}
			self->pump_sending ();
		}
	});
}

void nano::transport::tcp_channel::retry_sending ()
{
	debug_assert (strand.running_in_this_thread ());
	if (closing)
	{
		return;
	}
	auto const now = std::chrono::steady_clock::now ();
	auto deadline = now + std::chrono::milliseconds{ 100 };
	for (auto const & item : pending)
	{
		if (item && item->retry_at > now)
		{
			deadline = std::min (deadline, item->retry_at);
		}
	}
	if (retry_pending && send_timer.expiry () <= deadline)
	{
		return;
	}
	retry_pending = true;
	send_timer.expires_at (deadline);
	send_timer.async_wait ([weak = weak_from_this ()] (boost::system::error_code const & ec) {
		if (!ec)
		{
			if (auto self = weak.lock ())
			{
				self->retry_pending = false;
				self->pump_sending ();
			}
		}
	});
}

void nano::transport::tcp_channel::pump_sending ()
{
	debug_assert (strand.running_in_this_thread ());
	if (closing || writing)
	{
		return;
	}
	if (!socket->alive ())
	{
		close_async ();
		return;
	}

	std::array<bool, 2> blocked{};
	for (;;)
	{
		auto const now = std::chrono::steady_clock::now ();
		std::optional<size_t> selected;
		for (size_t index = 0; index < pending.size (); ++index)
		{
			if (!blocked[index] && pending[index] && pending[index]->retry_at <= now)
			{
				selected = index;
				break;
			}
		}
		if (!selected)
		{
			nano::lock_guard<nano::mutex> lock{ mutex };
			if (closing)
			{
				return;
			}
			auto next = queue.next_ready ([&] (traffic_type type) {
				auto const index = static_cast<size_t> (nano::to_bandwidth_limit_type (type));
				return !blocked[index] && !pending[index];
			});
			if (next)
			{
				auto const index = static_cast<size_t> (nano::to_bandwidth_limit_type (next->second));
				pending[index] = pending_send{ std::move (*next) };
				selected = index;
			}
		}
		if (!selected)
		{
			if (pending[0] || pending[1])
			{
				retry_sending ();
			}
			return;
		}

		auto const index = *selected;
		auto & item = *pending[index];
		auto const & [entry, type] = item.value;
		auto const & buffer = entry.first;
		auto & credit = allocated[index];
		while (item.reserved < buffer.size ())
		{
			if (credit == 0)
			{
				auto const amount = std::max (node.config.tcp->bandwidth_allocation, buffer.size () - item.reserved);
				credit = node.outbound_limiter.consume_up_to (amount, type);
				if (credit == 0)
				{
					node.stats.inc (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out);
					item.retry_at = now + std::chrono::milliseconds{ 100 };
					blocked[index] = true;
					retry_sending ();
					break;
				}
			}
			auto const used = std::min (credit, buffer.size () - item.reserved);
			credit -= used;
			item.reserved += used;
		}
		if (!blocked[index])
		{
			auto value = std::move (item.value);
			pending[index].reset ();
			writing = true;
			send_one (value.second, value.first.first, std::move (value.first.second));
			return;
		}
	}
}

void nano::transport::tcp_channel::send_one (traffic_type type, nano::shared_const_buffer const & buffer, send_callback callback)
{
	node.stats.inc (nano::stat::type::tcp_channel, nano::stat::detail::send, nano::stat::dir::out);
	node.stats.inc (nano::stat::type::tcp_channel_send, to_stat_detail (type), nano::stat::dir::out);
	socket->async_write (buffer, [weak = weak_from_this (), callback = std::move (callback), type] (boost::system::error_code const & ec, size_t size) {
		if (auto self = weak.lock ())
		{
			self->writing = false;
			if (ec)
			{
				self->node.stats.inc (nano::stat::type::tcp_channel_ec, nano::to_stat_detail (ec), nano::stat::dir::out);
				self->close_async ();
			}
			else
			{
				self->node.stats.add (nano::stat::type::traffic_tcp_type, to_stat_detail (type), nano::stat::dir::out, size);
				self->set_last_packet_sent (std::chrono::steady_clock::now ());
			}
		}
		if (callback)
		{
			try
			{
				callback (ec);
			}
			catch (...)
			{
				if (auto self = weak.lock ())
				{
					self->node.logger.error (nano::log::type::channel, "Send callback threw ({})", self->get_remote_endpoint ());
				}
			}
		}
		if (auto self = weak.lock ())
		{
			self->pump_sending ();
		}
	});
}

void nano::transport::tcp_channel::finish_pending ()
{
	send_timer.cancel ();
	std::vector<send_callback> callbacks;
	for (auto & item : pending)
	{
		if (item)
		{
			callbacks.push_back (std::move (item->value.first.second));
			item.reset ();
		}
	}
	{
		nano::lock_guard<nano::mutex> lock{ mutex };
		while (!queue.empty ())
		{
			callbacks.push_back (std::move (queue.next ().first.second));
		}
	}
	if (!callbacks.empty ())
	{
		asio::post (strand, [callbacks = std::move (callbacks)] () mutable {
			for (auto & callback : callbacks)
			{
				if (callback)
				{
					try
					{
						callback (asio::error::operation_aborted);
					}
					catch (...)
					{
						// A client callback must not prevent the remaining sends from completing.
					}
				}
			}
		});
	}
}

bool nano::transport::tcp_channel::alive () const
{
	return !closing && socket->alive ();
}

nano::endpoint nano::transport::tcp_channel::get_remote_endpoint () const
{
	nano::lock_guard<nano::mutex> lock{ mutex };
	return remote_endpoint;
}

nano::endpoint nano::transport::tcp_channel::get_local_endpoint () const
{
	nano::lock_guard<nano::mutex> lock{ mutex };
	return local_endpoint;
}

std::string nano::transport::tcp_channel::to_string () const
{
	return nano::util::to_str (get_remote_endpoint ());
}

void nano::transport::tcp_channel::operator() (nano::object_stream & obs) const
{
	nano::transport::channel::operator() (obs); // Write common data
	obs.write ("socket", socket);
}
