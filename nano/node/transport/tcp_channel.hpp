#pragma once

#include <nano/lib/async.hpp>
#include <nano/lib/enum_util.hpp>
#include <nano/node/bandwidth_limiter.hpp>
#include <nano/node/enum_fair_queue.hpp>
#include <nano/node/transport/channel.hpp>
#include <nano/node/transport/fwd.hpp>
#include <nano/node/transport/transport.hpp>

#include <array>
#include <optional>

namespace nano::transport
{
// A message waiting in a channel to be sent, with the callback to run once it is written or has failed
using traffic_entry = std::pair<nano::shared_const_buffer, nano::transport::send_callback>;
// Messages are served round robin by traffic type.
using traffic_queue = nano::enum_fair_queue<nano::transport::traffic_entry, nano::transport::traffic_type, /* batch capacity */ 8>;

class tcp_channel final : public nano::transport::channel, public std::enable_shared_from_this<tcp_channel>
{
public:
	// Messages of one traffic type queued before max () tells senders to hold that type back
	static constexpr size_t max_queue_size = 32;
	// Messages of one traffic type queued before more are dropped
	static constexpr size_t full_queue_size = 4 * max_queue_size;

public:
	tcp_channel (nano::node &, std::shared_ptr<nano::transport::tcp_socket>, nano::transport::peer_info const &);
	~tcp_channel () override;

	void close () override;
	void close_async (); // Safe to call from io context

	bool alive () const override;

	nano::endpoint get_remote_endpoint () const override;
	nano::endpoint get_local_endpoint () const override;

	nano::transport::transport_type get_type () const override
	{
		return nano::transport::transport_type::tcp;
	}

	std::string to_string () const override;

protected:
	bool send_buffer_impl (nano::shared_const_buffer const &, nano::transport::traffic_type, nano::transport::send_callback) override;
	bool max_impl (nano::transport::traffic_type) override;

private:
	void schedule_pump ();
	void pump_sending ();
	void retry_sending ();
	void finish_pending ();
	void send_one (nano::transport::traffic_type, nano::shared_const_buffer const &, send_callback);

public:
	std::shared_ptr<nano::transport::tcp_socket> socket;

private:
	nano::endpoint remote_endpoint;
	nano::endpoint local_endpoint;

	nano::async::strand & strand; // The socket's, whose operations run only on it
	asio::steady_timer send_timer{ strand };
	bool retry_pending{ false }; // Strand only
	bool writing{ false }; // Strand only
	bool pump_scheduled{ false }; // Protected by mutex

	mutable nano::mutex mutex;
	traffic_queue queue;
	std::atomic<bool> closing{ false };

	struct pending_send
	{
		traffic_queue::value_type value;
		size_t reserved{ 0 };
		std::chrono::steady_clock::time_point retry_at{};
	};
	// Accessed only on the strand.
	std::array<std::optional<pending_send>, 2> pending;
	std::array<size_t, 2> allocated{};

public: // Logging
	void operator() (nano::object_stream &) const override;
};
}
