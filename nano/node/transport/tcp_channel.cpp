#include <nano/lib/stacktrace.hpp>
#include <nano/lib/stats.hpp>
#include <nano/lib/utility.hpp>
#include <nano/node/node.hpp>
#include <nano/node/transport/message_deserializer.hpp>
#include <nano/node/transport/tcp_channel.hpp>
#include <nano/node/transport/transport.hpp>

/*
 * tcp_channel
 */

nano::transport::tcp_channel::tcp_channel (nano::node & node_a, std::shared_ptr<nano::transport::tcp_socket> socket_a) :
	channel (node_a),
	socket{ socket_a },
	strand{ node_a.io_ctx.get_executor () },
	send_timer{ strand }
{
	remote_endpoint = socket_a->remote_endpoint ();
	local_endpoint = socket_a->local_endpoint ();
}

nano::transport::tcp_channel::~tcp_channel ()
{
	close ();
}

void nano::transport::tcp_channel::close ()
{
	std::vector<tcp_channel_queue::callback_t> callbacks;
	{
		nano::lock_guard<nano::mutex> lock{ mutex };
		if (closed.exchange (true))
		{
			return;
		}
		for (auto & pending : pending_sends)
		{
			if (pending)
			{
				callbacks.push_back (std::move (pending->value.second.second));
				pending.reset ();
			}
		}
		while (!queue.empty ())
		{
			auto entry = queue.next ();
			callbacks.push_back (std::move (entry.second.second));
		}
	}

	socket->close ();
	// Closing can be called while the channel registry is locked. Deliver
	// callbacks later so they can safely acquire locks owned by their callers.
	if (!callbacks.empty ())
	{
		asio::post (strand, [callbacks = std::move (callbacks)] () mutable {
			for (auto & callback : callbacks)
			{
				if (callback)
				{
					callback (asio::error::operation_aborted, 0);
				}
			}
		});
	}
}

bool nano::transport::tcp_channel::max (nano::transport::traffic_type traffic_type)
{
	nano::lock_guard<nano::mutex> guard{ mutex };
	return queue.max (traffic_type);
}

bool nano::transport::tcp_channel::send_impl (nano::message const & message, nano::transport::traffic_type type, nano::transport::channel::callback_t callback)
{
	auto buffer = message.to_shared_const_buffer ();

	nano::unique_lock<nano::mutex> lock{ mutex };
	if (alive () && !queue.full (type))
	{
		queue.push (type, { buffer, std::move (callback) });
		schedule_pump_locked ();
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

// Called with mutex held.
void nano::transport::tcp_channel::schedule_pump_locked ()
{
	if (closed || pump_scheduled)
	{
		return;
	}
	pump_scheduled = true;
	asio::post (strand, [weak = weak_from_this ()] () {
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
	if (retry_pending || closed)
	{
		return;
	}
	retry_pending = true;
	send_timer.expires_after (std::chrono::milliseconds{ 100 });
	send_timer.async_wait ([weak = weak_from_this ()] (boost::system::error_code const & ec) {
		if (auto self = weak.lock ())
		{
			self->retry_pending = false;
			if (!ec)
			{
				self->pump_sending ();
			}
		}
	});
}

void nano::transport::tcp_channel::pump_sending ()
{
	debug_assert (strand.running_in_this_thread ());
	if (closed)
	{
		return;
	}

	// A throttled message must not block the other bandwidth bucket.
	std::array<bool, 2> blocked{ false, false };
	for (size_t sent = 0; sent < 8;)
	{
		nano::unique_lock<nano::mutex> lock{ mutex };
		if (closed)
		{
			return;
		}
		if (!socket->alive ())
		{
			lock.unlock ();
			close ();
			return;
		}

		size_t index = 0;
		while (index < pending_sends.size () && (blocked[index] || !pending_sends[index]))
		{
			++index;
		}
		if (index == pending_sends.size ())
		{
			auto next = queue.next_available (!blocked[0], !blocked[1]);
			if (!next)
			{
				return;
			}
			index = next->first == traffic_type::bootstrap_server ? 1 : 0;
			pending_sends[index] = pending_entry{ std::move (*next) };
		}

		auto & pending = *pending_sends[index];
		if (pending.retry_at != std::chrono::steady_clock::time_point{} &&
		    std::chrono::steady_clock::now () < pending.retry_at)
		{
			blocked[index] = true;
			retry_sending ();
			continue;
		}
		auto const & [type, item] = pending.value;
		if (socket->full ())
		{
			node.stats.inc (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_socket, nano::stat::dir::out);
			retry_sending ();
			return;
		}

		auto const size = item.first.size ();
		while (pending.reserved < size)
		{
			constexpr size_t bandwidth_chunk = 128 * 1024;
			auto const granted = node.outbound_limiter.consume_up_to (std::min (bandwidth_chunk, size - pending.reserved), type);
			if (granted == 0)
			{
				node.stats.inc (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out);
				blocked[index] = true;
				pending.retry_at = std::chrono::steady_clock::now () + std::chrono::milliseconds{ 100 };
				retry_sending ();
				break;
			}
			pending.reserved += granted;
		}
		if (!blocked[index])
		{
			send_one (type, item);
			pending_sends[index].reset ();
			++sent;
		}
	}

	nano::lock_guard<nano::mutex> lock{ mutex };
	schedule_pump_locked ();
}

void nano::transport::tcp_channel::send_one (traffic_type type, tcp_channel_queue::entry_t const & item)
{
	debug_assert (strand.running_in_this_thread ());
	auto const & [buffer, callback] = item;

	node.stats.inc (nano::stat::type::tcp_channel, nano::stat::detail::send, nano::stat::dir::out);
	node.stats.inc (nano::stat::type::tcp_channel_send, to_stat_detail (type), nano::stat::dir::out);

	socket->async_write (buffer, [this_w = weak_from_this (), callback, type] (boost::system::error_code const & ec, std::size_t size) {
		if (auto this_l = this_w.lock ())
		{
			this_l->node.stats.inc (nano::stat::type::tcp_channel_ec, nano::to_stat_detail (ec), nano::stat::dir::out);
			if (!ec)
			{
				this_l->node.stats.add (nano::stat::type::traffic_tcp_type, to_stat_detail (type), nano::stat::dir::out, size);
				this_l->set_last_packet_sent (std::chrono::steady_clock::now ());
			}
		}
		if (callback)
		{
			callback (ec, size);
		}
	});
}

bool nano::transport::tcp_channel::alive () const
{
	return !closed && socket->alive ();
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

/*
 * tcp_channel_queue
 */

nano::transport::tcp_channel_queue::tcp_channel_queue ()
{
	for (auto type : all_traffic_types ())
	{
		queues.at (type) = { type, {} };
	}
}

bool nano::transport::tcp_channel_queue::empty () const
{
	return std::all_of (queues.begin (), queues.end (), [] (auto const & queue) {
		return queue.second.empty ();
	});
}

size_t nano::transport::tcp_channel_queue::size () const
{
	return std::accumulate (queues.begin (), queues.end (), size_t{ 0 }, [] (size_t acc, auto const & queue) {
		return acc + queue.second.size ();
	});
}

size_t nano::transport::tcp_channel_queue::size (traffic_type type) const
{
	return queues.at (type).second.size ();
}

bool nano::transport::tcp_channel_queue::max (traffic_type type) const
{
	return size (type) >= max_size;
}

bool nano::transport::tcp_channel_queue::full (traffic_type type) const
{
	return size (type) >= full_size;
}

void nano::transport::tcp_channel_queue::push (traffic_type type, entry_t entry)
{
	debug_assert (!full (type)); // Should be checked before calling this function
	queues.at (type).second.push_back (entry);
}

auto nano::transport::tcp_channel_queue::next () -> value_t
{
	auto result = next_available (true, true);
	release_assert (result);
	return std::move (*result);
}

auto nano::transport::tcp_channel_queue::next_available (bool generic, bool bootstrap) -> std::optional<value_t>
{
	if (current == queues.end ())
	{
		current = queues.begin ();
		counter = 0;
	}
	else if (counter >= priority (current->first))
	{
		++current;
		if (current == queues.end ())
		{
			current = queues.begin ();
		}
		counter = 0;
	}

	for (size_t checked = 0; checked < queues.size (); ++checked)
	{
		bool const allowed = current->first == traffic_type::bootstrap_server ? bootstrap : generic;
		if (allowed && !current->second.empty () && counter < priority (current->first))
		{
			++counter;
			auto entry = std::move (current->second.front ());
			current->second.pop_front ();
			return value_t{ current->first, std::move (entry) };
		}
		++current;
		if (current == queues.end ())
		{
			current = queues.begin ();
		}
		counter = 0;
	}
	return std::nullopt;
}

size_t nano::transport::tcp_channel_queue::priority (traffic_type type) const
{
	switch (type)
	{
		case traffic_type::block_broadcast:
		case traffic_type::vote_rebroadcast:
			return 1;
		default:
			return 4;
	}
}
