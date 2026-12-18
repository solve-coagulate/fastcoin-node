#pragma once

#include <nano/lib/asio.hpp>
#include <nano/lib/async.hpp>
#include <nano/lib/network_types.hpp>
#include <nano/node/fwd.hpp>
#include <nano/node/transport/common.hpp>
#include <nano/node/transport/fwd.hpp>

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <vector>

namespace nano::transport
{
class tcp_socket final : public std::enable_shared_from_this<tcp_socket>
{
public:
	/** Construct a new (unconnected) socket */
	explicit tcp_socket (nano::node &, nano::transport::socket_endpoint = socket_endpoint::client);

	/** Construct from an existing (connected) socket and its remote endpoint, which cannot be read from the socket once the peer is gone */
	tcp_socket (nano::node &, asio::ip::tcp::socket, nano::endpoint const & remote_endpoint, nano::transport::socket_endpoint = socket_endpoint::server);

	~tcp_socket ();

	// Call after constructing the socket in a shared_ptr.
	void start ();
	void close ();
	void close_async (); // Safe to call from io context

	nano::endpoint get_remote_endpoint () const;
	nano::endpoint get_local_endpoint () const;
	nano::transport::socket_endpoint get_endpoint_type () const;

	// The strand the socket's operations run on, which its server and channel run on as well
	nano::async::strand & get_strand ();

	bool alive () const;

	bool has_connected () const;
	bool has_timed_out () const;

	std::chrono::steady_clock::time_point get_time_created () const;
	std::chrono::steady_clock::time_point get_time_connected () const;

public:
	// Strand-bound callback write; the buffer is retained until completion.
	void async_write (nano::shared_const_buffer, std::function<void (boost::system::error_code const &, size_t)>);

	// Adapters for callback style code, an empty error code reports success
	void async_connect (nano::endpoint endpoint, std::function<void (boost::system::error_code const &)> callback);
	void async_read (nano::shared_buffer, size_t size, std::function<void (boost::system::error_code const &)> callback = nullptr);
	void async_write (nano::shared_buffer, std::function<void (boost::system::error_code const &)> callback = nullptr);

	// Adapters for sync style code, an empty error code reports success
	boost::system::error_code blocking_connect (nano::endpoint endpoint);
	boost::system::error_code blocking_read (nano::shared_buffer, size_t size);
	boost::system::error_code blocking_write (nano::shared_buffer, size_t size);

public: // TODO: Remove these
	nano::transport::socket_type type () const
	{
		return type_m;
	};
	void type_set (nano::transport::socket_type type)
	{
		type_m = type;
	}

private:
	void schedule_checkup ();

	void close_impl ();
	void finish_close ();

	bool checkup ();

private:
	nano::node & node;

	nano::async::strand strand;
	asio::steady_timer checkup_timer{ strand };
	std::vector<std::shared_ptr<std::promise<void>>> close_waiters; // Strand only
	asio::ip::tcp::socket raw_socket;

	nano::endpoint remote_endpoint;
	nano::endpoint local_endpoint;
	nano::transport::socket_endpoint const endpoint_type;

	std::atomic<bool> connected{ false };
	std::atomic<bool> closed{ false };
	std::atomic<bool> error{ false };
	std::atomic<bool> timed_out{ false };

	std::chrono::steady_clock::time_point const time_created{ std::chrono::steady_clock::now () };
	std::atomic<std::chrono::steady_clock::time_point> time_connected{};

	// Guard against conflicting concurrent async operations
	std::atomic<bool> connect_in_progress{ false };
	std::atomic<bool> read_in_progress{ false };
	std::atomic<bool> write_in_progress{ false };

	std::atomic<nano::transport::socket_type> type_m{ nano::transport::socket_type::undefined };

private: // Accessed only from strand
	// Accessed only on the strand. An empty timestamp means no operation is pending.
	using clock = std::chrono::steady_clock;
	clock::time_point read_started{};
	clock::time_point write_started{};
	clock::time_point last_send{ time_created };
	clock::time_point last_receive{ time_created };

public: // Logging
	void operator() (nano::object_stream &) const;
};
}
