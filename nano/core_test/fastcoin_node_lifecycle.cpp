// Copyright (c) 2026 Fastcoin contributors
// Distributed under the BSD 3-Clause License. See the LICENSE file.
#include <nano/node/fastcoin_bitcoin_service.hpp>
#include <nano/node/node.hpp>
#include <nano/node/nodeconfig.hpp>
#include <nano/test_common/system.hpp>

#include <gtest/gtest.h>

TEST (fastcoin_node_lifecycle, peer_only_bitcoin_mode_does_not_require_a_provider)
{
	nano::test::system system;
	nano::network_params params{ nano::network_type::fastcoin_dev_network };
	nano::node_config config{ params };
	config.peering_port = system.get_available_port ();
	config.fastcoin_bitcoin_enabled = true;
	config.fastcoin_bitcoin_network = "regtest";
	config.fastcoin_bitcoin_required_confirmations = 6;
	auto node = system.add_node (config);
	node->start ();
	EXPECT_FALSE (node->fastcoin_bitcoin_service_impl->is_synchronized ());
	node->stop ();
}
