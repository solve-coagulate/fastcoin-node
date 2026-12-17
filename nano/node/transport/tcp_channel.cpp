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
	sending_task{ strand },
	generic_queue{ [] (nano::transport::traffic_type) { return full_queue_size; }, nano::transport::traffic_priority },
	bootstrap_queue{ [] (nano::transport::traffic_type) { return full_queue_size; }, nano::transport::traffic_priority }
{
	remote_endpoint = socket_a->get_remote_endpoint ();
	local_endpoint = socket_a->get_local_endpoint ();
	start ();
}

nano::transport::tcp_channel::~tcp_channel ()
{
	close ();
}

void nano::transport::tcp_channel::close ()
{
	{
		nano::lock_guard<nano::mutex> lock{ mutex };
		closing = true;
	}
	stop ();
	socket->close ();
}

void nano::transport::tcp_channel::close_async ()
{
	{
		nano::lock_guard<nano::mutex> lock{ mutex };
		closing = true;
	}
	socket->close_async ();
}

void nano::transport::tcp_channel::start ()
{
	sending_task = nano::async::task (strand, [this] (nano::async::condition & condition) {
		return start_sending (condition); // This is not a coroutine, but a corotuine factory
	});
}

asio::awaitable<void> nano::transport::tcp_channel::start_sending (nano::async::condition & condition)
{
	debug_assert (strand.running_in_this_thread ());

	auto const ended = co_await nano::async::settle (run_sending (condition));
	debug_assert (strand.running_in_this_thread ());

	if (ended.ec)
	{
		node.logger.debug (nano::log::type::channel, "Sending stopped: {} ({})", ended.ec, get_remote_endpoint ());
	}

	// A bug in one connection must not take the node down, so it only closes that connection
	if (ended.unexpected)
	{
		node.logger.error (nano::log::type::channel, "Sending stopped by an unexpected exception: {} ({})", *ended.unexpected, get_remote_endpoint ());
		debug_assert (false, "unexpected exception");
	}

	// Reject new sends before releasing pending callbacks.
	close_async ();
	finish_pending ();
}

void nano::transport::tcp_channel::stop ()
{
	if (sending_task.running ())
	{
		sending_task.cancel ();
		sending_task.join ();
	}
}

bool nano::transport::tcp_channel::max_impl (nano::transport::traffic_type traffic_type)
{
	nano::lock_guard<nano::mutex> guard{ mutex };
	return queue_for (traffic_type).size (traffic_type) >= max_queue_size;
}

bool nano::transport::tcp_channel::send_buffer_impl (nano::shared_const_buffer const & buffer, nano::transport::traffic_type type, nano::transport::send_callback callback)
{
	nano::unique_lock<nano::mutex> lock{ mutex };
	// A full queue is checked first, so a dropped send builds no entry
	auto & queue = queue_for (type);
	if (!closing && socket->alive () && !queue.full (type) && queue.push ({ buffer, std::move (callback) }, type))
	{
		lock.unlock ();

		node.stats.inc (nano::stat::type::tcp_channel, nano::stat::detail::queued, nano::stat::dir::out);
		node.stats.inc (nano::stat::type::tcp_channel_queued, to_stat_detail (type), nano::stat::dir::out);

		sending_task.notify (); // Wake up the sending task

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

auto nano::transport::tcp_channel::queue_for (nano::transport::traffic_type type) -> traffic_queue &
{
	return type == traffic_type::bootstrap_server ? bootstrap_queue : generic_queue;
}

auto nano::transport::tcp_channel::run_sending (nano::async::condition & condition) -> asio::awaitable<nano::io_result<void>>
{
	while (!closing && socket->alive () && !co_await nano::async::cancelled ())
	{
		debug_assert (strand.running_in_this_thread ());
		bool sent = false;
		for (size_t offset = 0; offset < pending.size (); ++offset)
		{
			auto const index = (next_bucket + offset) % pending.size ();
			auto & item = pending[index];
			if (!item)
			{
				nano::lock_guard<nano::mutex> lock{ mutex };
				auto & queue = index == 1 ? bootstrap_queue : generic_queue;
				if (!queue.empty ())
				{
					item = pending_send{ queue.next () };
				}
			}
			if (!item)
			{
				continue;
			}

			auto const & [entry, type] = item->value;
			auto const & [buffer, callback] = entry;
			while (item->reserved < buffer.size ())
			{
				auto const amount = std::min<size_t> (128 * 1024, buffer.size () - item->reserved);
				auto const granted = node.outbound_limiter.consume_up_to (amount, type);
				if (granted == 0)
				{
					node.stats.inc (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out);
					break;
				}
				item->reserved += granted;
			}
			if (item->reserved < buffer.size ())
			{
				continue;
			}

			auto const result = co_await send_one (type, buffer);
			auto completed = std::move (item->value.first.second);
			item.reset ();
			if (!result)
			{
				node.stats.inc (nano::stat::type::tcp_channel_ec, nano::to_stat_detail (result.error ()), nano::stat::dir::out);
			}
			if (completed)
			{
				completed (result.error ());
			}
			if (!result)
			{
				co_return result.error ();
			}
			next_bucket = (index + 1) % pending.size ();
			sent = true;
			break;
		}
		if (!sent)
		{
			if (pending[0] || pending[1])
			{
				co_await condition.wait_for (std::chrono::milliseconds{ 100 });
			}
			else
			{
				co_await condition.wait ();
			}
		}
	}
	co_return nano::io_success ();
}

void nano::transport::tcp_channel::finish_pending ()
{
	debug_assert (strand.running_in_this_thread ());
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
		for (auto * queue : { &generic_queue, &bootstrap_queue })
		{
			while (!queue->empty ())
			{
				callbacks.push_back (std::move (queue->next ().first.second));
			}
		}
	}
	for (auto & callback : callbacks)
	{
		if (callback)
		{
			callback (asio::error::operation_aborted);
		}
	}
}

auto nano::transport::tcp_channel::send_one (nano::transport::traffic_type type, nano::shared_const_buffer const & buffer) -> asio::awaitable<nano::io_result<void>>
{
	debug_assert (strand.running_in_this_thread ());
	node.stats.inc (nano::stat::type::tcp_channel, nano::stat::detail::send, nano::stat::dir::out);
	node.stats.inc (nano::stat::type::tcp_channel_send, to_stat_detail (type), nano::stat::dir::out);
	auto const written = co_await socket->co_write (buffer, buffer.size ());
	debug_assert (strand.running_in_this_thread ());
	if (!written)
	{
		co_return written.error ();
	}
	node.stats.add (nano::stat::type::traffic_tcp_type, to_stat_detail (type), nano::stat::dir::out, buffer.size ());
	set_last_packet_sent (std::chrono::steady_clock::now ());
	co_return nano::io_success ();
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
