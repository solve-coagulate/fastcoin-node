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
	if (!closed.exchange (true))
	{
		socket->close ();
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
	if (!queue.full (type))
	{
		queue.push (type, { buffer, callback });
		lock.unlock ();

		node.stats.inc (nano::stat::type::tcp_channel, nano::stat::detail::queued, nano::stat::dir::out);
		node.stats.inc (nano::stat::type::tcp_channel_queued, to_stat_detail (type), nano::stat::dir::out);

		// Only access sender state on the strand. The weak pointer lets a
		// disconnected channel be destroyed while a retry is pending.
		asio::post (strand, [weak = weak_from_this ()] () {
			if (auto self = weak.lock ())
			{
				self->pump_sending ();
			}
		});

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
	if (closed || retry_pending)
	{
		return;
	}

	for (size_t count = 0; count < 8 && !closed; ++count)
	{
		if (!pending_send)
		{
			nano::lock_guard<nano::mutex> lock{ mutex };
			if (queue.empty ())
			{
				return;
			}
			pending_send = queue.next ();
		}

		auto const & [type, item] = *pending_send;
		if (socket->full ())
		{
			node.stats.inc (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_socket, nano::stat::dir::out);
			retry_sending ();
			return;
		}

		constexpr size_t bandwidth_chunk = 128 * 1024;
		auto const size = item.first.size ();
		while (allocated_bandwidth < size)
		{
			if (!node.outbound_limiter.should_pass (bandwidth_chunk, type))
			{
				node.stats.inc (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out);
				retry_sending ();
				return;
			}
			allocated_bandwidth += bandwidth_chunk;
		}
		allocated_bandwidth -= size;
		send_one (type, item);
		pending_send.reset ();
	}

	if (!closed)
	{
		asio::post (strand, [weak = weak_from_this ()] () {
			if (auto self = weak.lock ())
			{
				self->pump_sending ();
			}
		});
	}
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
	return socket->alive ();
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
	debug_assert (!empty ()); // Should be checked before calling next

	auto should_seek = [&, this] () {
		if (current == queues.end ())
		{
			return true;
		}
		auto & queue = current->second;
		if (queue.empty ())
		{
			return true;
		}
		// Allow up to `priority` requests to be processed before moving to the next queue
		if (counter >= priority (current->first))
		{
			return true;
		}
		return false;
	};

	if (should_seek ())
	{
		seek_next ();
	}

	release_assert (current != queues.end ());

	auto & source = current->first;
	auto & queue = current->second;

	++counter;

	release_assert (!queue.empty ());
	auto entry = queue.front ();
	queue.pop_front ();
	return { source, entry };
}

auto nano::transport::tcp_channel_queue::next_batch (size_t max_count) -> batch_t
{
	// TODO: Naive implementation, could be optimized
	std::deque<value_t> result;
	while (!empty () && result.size () < max_count)
	{
		result.emplace_back (next ());
	}
	return result;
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

void nano::transport::tcp_channel_queue::seek_next ()
{
	counter = 0;
	do
	{
		if (current != queues.end ())
		{
			++current;
		}
		if (current == queues.end ())
		{
			current = queues.begin ();
		}
		release_assert (current != queues.end ());
	} while (current->second.empty ());
}
