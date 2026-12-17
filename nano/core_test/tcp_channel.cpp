#include <nano/boost/asio/ip/address_v6.hpp>
#include <nano/lib/keypair.hpp>
#include <nano/lib/rate_limiting.hpp>
#include <nano/messages/keepalive.hpp>
#include <nano/node/bandwidth_limiter.hpp>
#include <nano/node/node.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/node/transport/tcp_channel.hpp>
#include <nano/node/transport/tcp_config.hpp>
#include <nano/node/transport/tcp_socket.hpp>
#include <nano/test_common/system.hpp>
#include <nano/test_common/testutil.hpp>

#include <gtest/gtest.h>

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>

#include <memory>
#include <stdexcept>
#include <thread>

using namespace std::chrono_literals;

namespace
{
// A tcp channel over a loopback connection that the node has not registered, so the test's sends are the only traffic on it
class unregistered_channel final
{
public:
	explicit unregistered_channel (nano::node &);

	boost::asio::ip::tcp::acceptor acceptor;
	boost::asio::ip::tcp::socket client; // The far end of the connection, which never reads
	std::shared_ptr<nano::transport::tcp_socket> socket; // The node's end
	std::shared_ptr<nano::transport::tcp_channel> channel;
};

unregistered_channel::unregistered_channel (nano::node & node) :
	acceptor{ node.io_ctx, nano::endpoint{ boost::asio::ip::address_v6::loopback (), 0 } },
	client{ node.io_ctx }
{
	client.connect (acceptor.local_endpoint ());
	auto accepted = acceptor.accept ();
	auto const remote_endpoint = accepted.remote_endpoint ();
	socket = std::make_shared<nano::transport::tcp_socket> (node, std::move (accepted), remote_endpoint);
	socket->start ();

	nano::transport::peer_info const peer{ .node_id = nano::keypair{}.pub, .protocol_version = node.network_params.network.protocol_version };
	channel = std::make_shared<nano::transport::tcp_channel> (node, socket, peer);
}

// Leaves the outbound limiter that the traffic type is charged to with nothing to grant for longer than a test runs
void starve_bandwidth (nano::node & node, nano::transport::traffic_type type)
{
	// A full bucket grants one request larger than its capacity and stays overdrawn by it
	node.outbound_limiter.reset (nano::rate_limit{ /* rate */ 1, /* burst ratio */ 1.0 }, type);
	EXPECT_TRUE (node.outbound_limiter.try_consume (/* size */ 1024 * 1024, type));
}
}

/*
 * A send waiting for outbound bandwidth when its socket closes is failed with operation_aborted, instead of waiting for bandwidth that may not return.
 * The limiter has nothing to grant and the channel is not registered, so the send is the only one and only the channel itself can end its wait
 */
TEST (tcp_channel, socket_close_ends_bandwidth_wait)
{
	nano::test::system system;
	auto & node = *system.add_node ();
	unregistered_channel connection{ node };

	// With no bandwidth to take, the channel's first send waits for the limiter
	starve_bandwidth (node, nano::transport::traffic_type::test);
	nano::messages::keepalive const keepalive{ nano::dev::network_params.network };
	nano::test::shared_result<boost::system::error_code> result;
	nano::test::shared_counter calls;
	ASSERT_TRUE (connection.channel->send (keepalive, nano::transport::traffic_type::test, [result, calls] (boost::system::error_code const & ec) {
		result.set (ec);
		calls.inc ();
	}));
	ASSERT_TIMELY (5s, node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out) >= 1);
	ASSERT_FALSE (result.is_set ());

	// The socket goes away while the send still waits
	connection.socket->close ();

	// The send is reported once, as aborted, and was never written
	ASSERT_TIMELY (5s, result.is_set ());
	auto const [ec] = result.get ();
	ASSERT_EQ (boost::asio::error::operation_aborted, ec);
	ASSERT_EQ (1, calls.value ());
	ASSERT_EQ (0, node.stats.count (nano::stat::type::tcp_channel, nano::stat::detail::send, nano::stat::dir::out));
}

/*
 * A send waiting for outbound bandwidth when its channel is closed is failed with operation_aborted by the time the close returns.
 * Closing cancels the sending coroutine, whose wait has to hand the cancellation back as an error for the send to be reported at all
 */
TEST (tcp_channel, close_ends_bandwidth_wait)
{
	nano::test::system system;
	auto & node = *system.add_node ();
	unregistered_channel connection{ node };

	// With no bandwidth to take, the channel's first send waits for the limiter
	starve_bandwidth (node, nano::transport::traffic_type::test);
	nano::messages::keepalive const keepalive{ nano::dev::network_params.network };
	nano::test::shared_result<boost::system::error_code> result;
	nano::test::shared_counter calls;
	ASSERT_TRUE (connection.channel->send (keepalive, nano::transport::traffic_type::test, [result, calls] (boost::system::error_code const & ec) {
		result.set (ec);
		calls.inc ();
	}));
	ASSERT_TIMELY (5s, node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out) >= 1);
	ASSERT_FALSE (result.is_set ());

	// Closing the channel cancels the sending coroutine and waits for it to end
	connection.channel->close ();

	// The send was reported once, as aborted, before the close returned, and was never written
	ASSERT_TRUE (result.is_set ());
	auto const [ec] = result.get ();
	ASSERT_EQ (boost::asio::error::operation_aborted, ec);
	ASSERT_EQ (1, calls.value ());
	ASSERT_EQ (0, node.stats.count (nano::stat::type::tcp_channel, nano::stat::detail::send, nano::stat::dir::out));
}

/*
 * A send whose bandwidth wait wakes up just before its channel is closed is still failed with operation_aborted.
 * A timer that has already expired cannot be cancelled, so the wait resumes with success and it is the next wait that finds the cancellation
 */
TEST (tcp_channel, close_after_bandwidth_timer_expires)
{
	nano::test::system system;
	auto & node = *system.add_node ();
	unregistered_channel connection{ node };

	// With no bandwidth to take, the channel's first send waits for the limiter
	starve_bandwidth (node, nano::transport::traffic_type::test);
	nano::messages::keepalive const keepalive{ nano::dev::network_params.network };
	nano::test::shared_result<boost::system::error_code> result;
	nano::test::shared_counter calls;
	ASSERT_TRUE (connection.channel->send (keepalive, nano::transport::traffic_type::test, [result, calls] (boost::system::error_code const & ec) {
		result.set (ec);
		calls.inc ();
	}));
	ASSERT_TIMELY (5s, node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out) >= 1);
	ASSERT_FALSE (result.is_set ());

	// The channel's strand is held until after the wait's timer has expired, so the timer's completion is still to run
	boost::asio::post (connection.socket->get_strand (), [] () {
		std::this_thread::sleep_for (300ms);
	});

	// The close's cancellation runs on the strand once it is free, after the expiry and before the completion, too late to cancel the timer
	connection.channel->close ();

	// The send was reported once, as aborted, before the close returned, and was never written
	ASSERT_TRUE (result.is_set ());
	auto const [ec] = result.get ();
	ASSERT_EQ (boost::asio::error::operation_aborted, ec);
	ASSERT_EQ (1, calls.value ());
	ASSERT_EQ (0, node.stats.count (nano::stat::type::tcp_channel, nano::stat::detail::send, nano::stat::dir::out));
}

/*
 * With a bandwidth allocation of 0 a channel takes only what each message needs from the limiter, and its sends still go out.
 * An allocation of 0 taken as is would add nothing and leave the sending loop asking the limiter forever
 */
TEST (tcp_channel, zero_bandwidth_allocation)
{
	nano::test::system system;
	nano::node_config config = system.default_config ();
	config.tcp->bandwidth_allocation = 0;
	auto & node = *system.add_node (config);
	unregistered_channel connection{ node };

	// A send is written, its bandwidth taken from the limiter in one piece of exactly its size
	nano::messages::keepalive const keepalive{ nano::dev::network_params.network };
	nano::test::shared_result<boost::system::error_code> result;
	ASSERT_TRUE (connection.channel->send (keepalive, nano::transport::traffic_type::test, [result] (boost::system::error_code const & ec) {
		result.set (ec);
	}));
	ASSERT_TIMELY (5s, result.is_set ());
	auto const [ec] = result.get ();
	ASSERT_FALSE (ec);
}

/*
 * Bandwidth a channel took from one limiter is not spent on traffic charged to the other.
 * A generic send leaves the channel with most of an allocation from the generic limiter. A bootstrap response then has to wait
 * for the bootstrap limiter, which has nothing to grant, instead of going out on that leftover
 */
TEST (tcp_channel, bandwidth_kept_per_limiter)
{
	nano::test::system system;
	auto & node = *system.add_node ();
	unregistered_channel connection{ node };

	// The bootstrap limiter has nothing to grant, the generic one is untouched
	starve_bandwidth (node, nano::transport::traffic_type::bootstrap_server);

	// A generic send is written without a wait, and the allocation taken for it would cover many more messages of its size
	nano::messages::keepalive const keepalive{ nano::dev::network_params.network };
	nano::test::shared_result<boost::system::error_code> generic;
	ASSERT_TRUE (connection.channel->send (keepalive, nano::transport::traffic_type::test, [generic] (boost::system::error_code const & ec) {
		generic.set (ec);
	}));
	ASSERT_TIMELY (5s, generic.is_set ());
	auto const [generic_ec] = generic.get ();
	ASSERT_FALSE (generic_ec);
	ASSERT_EQ (0, node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out));

	// A bootstrap response of the same size waits for its own limiter, and only the generic send has been written
	nano::test::shared_result<boost::system::error_code> bootstrap;
	ASSERT_TRUE (connection.channel->send (keepalive, nano::transport::traffic_type::bootstrap_server, [bootstrap] (boost::system::error_code const & ec) {
		bootstrap.set (ec);
	}));
	ASSERT_TIMELY (5s, node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out) >= 1);
	ASSERT_FALSE (bootstrap.is_set ());
	ASSERT_EQ (1, node.stats.count (nano::stat::type::tcp_channel, nano::stat::detail::send, nano::stat::dir::out));
}


TEST (tcp_channel, throttled_bucket_has_bounded_retries_and_drains)
{
	nano::test::system system;
	auto & node = *system.add_node ();
	unregistered_channel connection{ node };
	auto const bootstrap = nano::transport::traffic_type::bootstrap_server;
	starve_bandwidth (node, bootstrap);
	nano::messages::keepalive const keepalive{ nano::dev::network_params.network };
	std::array<nano::test::shared_result<boost::system::error_code>, 3> results;
	std::array<nano::test::shared_counter, 3> calls;
	for (size_t i = 0; i < results.size (); ++i)
	{
		ASSERT_TRUE (connection.channel->send (keepalive, bootstrap, [result = results[i], count = calls[i]] (auto const & ec) {
			result.set (ec);
			count.inc ();
		}));
	}
	ASSERT_TIMELY (5s, node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out) >= 1);
	auto const waits = node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out);
	auto const start = std::chrono::steady_clock::now ();

	// Generic sends wake the sender repeatedly while bootstrap remains starved.
	nano::test::shared_counter generic_calls;
	for (size_t i = 0; i < 40; ++i)
	{
		ASSERT_TRUE (connection.channel->send (keepalive, nano::transport::traffic_type::test, [generic_calls] (auto const & ec) {
			if (!ec)
			{
				generic_calls.inc ();
			}
		}));
	}
	ASSERT_TIMELY (5s, generic_calls.value () == 40);
	for (auto const & result : results)
	{
		ASSERT_FALSE (result.is_set ());
	}
	auto const elapsed = std::chrono::duration_cast<std::chrono::milliseconds> (std::chrono::steady_clock::now () - start).count ();
	auto const after = node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out);
	EXPECT_LE (after - waits, elapsed / 100 + 2);

	connection.channel->close ();
	for (size_t i = 0; i < results.size (); ++i)
	{
		ASSERT_TRUE (results[i].is_set ());
		auto const [ec] = results[i].get ();
		EXPECT_EQ (ec, boost::asio::error::operation_aborted);
		EXPECT_EQ (calls[i].value (), 1);
	}
}

TEST (tcp_channel, configured_bandwidth_allocation)
{
	nano::test::system system;
	nano::messages::keepalive const keepalive{ nano::dev::network_params.network };
	auto config = system.default_config ();
	config.tcp->bandwidth_allocation = 2 * keepalive.to_shared_const_buffer ().size ();
	auto & node = *system.add_node (config);
	unregistered_channel connection{ node };
	auto const type = nano::transport::traffic_type::test;
	nano::test::shared_result<boost::system::error_code> first;
	ASSERT_TRUE (connection.channel->send (keepalive, type, [first] (auto const & ec) { first.set (ec); }));
	ASSERT_TIMELY (5s, first.is_set ());
	ASSERT_FALSE (std::get<0> (first.get ()));

	// Exactly one more message fits in the cached allocation.
	starve_bandwidth (node, type);
	nano::test::shared_result<boost::system::error_code> second;
	ASSERT_TRUE (connection.channel->send (keepalive, type, [second] (auto const & ec) { second.set (ec); }));
	ASSERT_TIMELY (5s, second.is_set ());
	ASSERT_FALSE (std::get<0> (second.get ()));

	auto const waits = node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out);
	nano::test::shared_result<boost::system::error_code> third;
	ASSERT_TRUE (connection.channel->send (keepalive, type, [third] (auto const & ec) { third.set (ec); }));
	ASSERT_TIMELY (5s, node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out) > waits);
	ASSERT_FALSE (third.is_set ());
	connection.channel->close ();
	ASSERT_TRUE (third.is_set ());
	EXPECT_EQ (std::get<0> (third.get ()), boost::asio::error::operation_aborted);
}

TEST (tcp_channel, throwing_abort_callback_does_not_interrupt_drain)
{
	nano::test::system system;
	auto & node = *system.add_node ();
	unregistered_channel connection{ node };
	auto const type = nano::transport::traffic_type::bootstrap_server;
	starve_bandwidth (node, type);
	nano::messages::keepalive const keepalive{ nano::dev::network_params.network };
	nano::test::shared_counter throws;
	ASSERT_TRUE (connection.channel->send (keepalive, type, [throws] (auto const &) {
		throws.inc ();
		throw std::runtime_error{ "test callback" };
	}));
	ASSERT_TIMELY (5s, node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out) > 0);
	nano::test::shared_result<boost::system::error_code> result;
	nano::test::shared_counter calls;
	ASSERT_TRUE (connection.channel->send (keepalive, type, [result, calls] (auto const & ec) {
		result.set (ec);
		calls.inc ();
	}));
	connection.channel->close ();
	EXPECT_EQ (throws.value (), 1);
	ASSERT_TRUE (result.is_set ());
	EXPECT_EQ (std::get<0> (result.get ()), boost::asio::error::operation_aborted);
	EXPECT_EQ (calls.value (), 1);
}

TEST (tcp_channel, message_larger_than_bucket)
{
	nano::test::system system;
	auto config = system.default_config ();
	config.tcp->bandwidth_allocation = 0;
	auto & node = *system.add_node (config);
	unregistered_channel connection{ node };
	auto const type = nano::transport::traffic_type::bootstrap_server;
	node.outbound_limiter.reset (nano::rate_limit{ 64, 1.0 }, type);
	node.outbound_limiter.consume_up_to (64, type);
	nano::messages::keepalive const keepalive{ nano::dev::network_params.network };
	ASSERT_GT (keepalive.to_shared_const_buffer ().size (), 64);
	nano::test::shared_result<boost::system::error_code> result;
	ASSERT_TRUE (connection.channel->send (keepalive, type, [result] (auto const & ec) { result.set (ec); }));
	ASSERT_TIMELY (5s, node.stats.count (nano::stat::type::tcp_channel_wait, nano::stat::detail::wait_bandwidth, nano::stat::dir::out) > 0);
	ASSERT_TIMELY (10s, result.is_set ());
	EXPECT_FALSE (std::get<0> (result.get ()));
}

TEST (tcp_channel, last_owner_released_on_strand)
{
	nano::test::system system;
	auto & node = *system.add_node ();
	unregistered_channel connection{ node };
	auto released = std::make_shared<std::promise<void>> ();
	auto done = released->get_future ();
	boost::asio::post (connection.socket->get_strand (), [channel = std::move (connection.channel), released] () mutable {
		channel.reset ();
		released->set_value ();
	});
	ASSERT_EQ (done.wait_for (5s), std::future_status::ready);
	ASSERT_TIMELY (5s, !connection.socket->alive ());
}

TEST (tcp_channel, throwing_completion_does_not_stop_sending)
{
	nano::test::system system;
	auto & node = *system.add_node ();
	unregistered_channel connection{ node };
	nano::messages::keepalive const keepalive{ nano::dev::network_params.network };
	nano::test::shared_result<boost::system::error_code> result;
	ASSERT_TRUE (connection.channel->send (keepalive, nano::transport::traffic_type::test, [] (auto const &) {
		throw std::runtime_error{ "test callback" };
	}));
	ASSERT_TRUE (connection.channel->send (keepalive, nano::transport::traffic_type::test, [result] (auto const & ec) {
		result.set (ec);
	}));
	ASSERT_TIMELY (5s, result.is_set ());
	auto const [ec] = result.get ();
	EXPECT_FALSE (ec);
}

TEST (tcp_channel, close_completes_active_and_queued_sends_once)
{
	nano::test::system system;
	auto & node = *system.add_node ();
	unregistered_channel connection{ node };
	node.outbound_limiter.reset (nano::rate_limit{ 0, 1.0 }, nano::transport::traffic_type::test);

	// The peer never reads, so this write remains in flight.
	nano::shared_const_buffer large{ std::vector<uint8_t> (16 * 1024 * 1024) };
	nano::shared_const_buffer small{ std::vector<uint8_t> (1) };
	std::array<nano::test::shared_counter, 5> calls;
	std::array<nano::test::shared_counter, 5> failures;
	std::array<nano::test::shared_counter, 5> aborted;
	auto callback = [&] (size_t index) {
		return [count = calls[index], failed = failures[index], cancelled = aborted[index]] (boost::system::error_code const & ec) {
			count.inc ();
			if (ec)
			{
				failed.inc ();
			}
			if (ec == boost::asio::error::operation_aborted)
			{
				cancelled.inc ();
			}
		};
	};
	ASSERT_TRUE (connection.channel->send_buffer (large, nano::messages::message_type::keepalive, nano::transport::traffic_type::test, callback (0)));
	ASSERT_TIMELY (5s, node.stats.count (nano::stat::type::tcp_channel, nano::stat::detail::send, nano::stat::dir::out) == 1);
	for (size_t i = 1; i < calls.size (); ++i)
	{
		ASSERT_TRUE (connection.channel->send_buffer (small, nano::messages::message_type::keepalive, nano::transport::traffic_type::test, callback (i)));
	}
	connection.channel->close ();
	for (size_t i = 0; i < calls.size (); ++i)
	{
		EXPECT_EQ (calls[i].value (), 1);
		EXPECT_EQ (failures[i].value (), 1);
		if (i != 0)
		{
			EXPECT_EQ (aborted[i].value (), 1);
		}
	}
}
