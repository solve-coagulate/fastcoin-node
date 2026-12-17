#include <nano/lib/locks.hpp>
#include <nano/lib/rate_limiting.hpp>
#include <nano/lib/utility.hpp>

#include <limits>

/*
 * token_bucket
 */

nano::rate::token_bucket::token_bucket (std::size_t max_token_count_a, std::size_t refill_rate_a)
{
	reset (max_token_count_a, refill_rate_a);
}

bool nano::rate::token_bucket::try_consume (unsigned tokens_required_a)
{
	debug_assert (tokens_required_a <= 1e9);
	refill ();
	bool possible = current_size >= tokens_required_a;
	if (possible)
	{
		current_size -= tokens_required_a;
	}
	else if (unlimited && tokens_required_a == unlimited_rate_sentinel)
	{
		current_size = 0;
	}

	// Keep track of smallest observed bucket size so burst size can be computed (for tests and stats)
	smallest_size = std::min (smallest_size, current_size);

	return possible || unlimited;
}

std::size_t nano::rate::token_bucket::consume_up_to (std::size_t requested)
{
	refill ();
	if (unlimited)
	{
		return requested;
	}
	auto const consumed = std::min (requested, current_size);
	current_size -= consumed;
	smallest_size = std::min (smallest_size, current_size);
	return consumed;
}

void nano::rate::token_bucket::refill ()
{
	auto now (std::chrono::steady_clock::now ());
	std::size_t tokens_to_add = static_cast<std::size_t> (std::chrono::duration_cast<std::chrono::nanoseconds> (now - last_refill).count () / 1e9 * refill_rate);
	// Only update if there are any tokens to add
	if (tokens_to_add > 0)
	{
		current_size = std::min (current_size + tokens_to_add, max_token_count);
		last_refill = std::chrono::steady_clock::now ();
	}
}

void nano::rate::token_bucket::reset (std::size_t max_token_count_a, std::size_t refill_rate_a)
{
	// A token count of 0 indicates unlimited capacity. We use 1e9 as
	// a sentinel, allowing largest burst to still be computed.
	unlimited = max_token_count_a == 0 || refill_rate_a == 0;
	if (unlimited)
	{
		refill_rate_a = max_token_count_a = unlimited_rate_sentinel;
	}
	max_token_count = smallest_size = current_size = max_token_count_a;
	refill_rate = refill_rate_a;
	last_refill = std::chrono::steady_clock::now ();
}

std::size_t nano::rate::token_bucket::largest_burst () const
{
	return max_token_count - smallest_size;
}

std::size_t nano::rate::token_bucket::size () const
{
	return current_size;
}

/*
 * rate_limiter
 */

nano::rate_limiter::rate_limiter (std::size_t limit_a, double burst_ratio_a) :
	bucket (static_cast<std::size_t> (limit_a * burst_ratio_a), limit_a)
{
}

bool nano::rate_limiter::should_pass (std::size_t message_size_a)
{
	nano::lock_guard<nano::mutex> guard{ mutex };
	return bucket.try_consume (nano::narrow_cast<unsigned int> (message_size_a));
}

std::size_t nano::rate_limiter::consume_up_to (std::size_t requested)
{
	nano::lock_guard<nano::mutex> guard{ mutex };
	return bucket.consume_up_to (requested);
}

void nano::rate_limiter::reset (std::size_t limit_a, double burst_ratio_a)
{
	nano::lock_guard<nano::mutex> guard{ mutex };
	bucket.reset (static_cast<std::size_t> (limit_a * burst_ratio_a), limit_a);
}

std::size_t nano::rate_limiter::size () const
{
	nano::lock_guard<nano::mutex> guard{ mutex };
	return bucket.size ();
}
