#pragma once

#include <memory>

namespace nano
{
class node;
class node_rpc_config;
class public_wallet_api_config;
class rpc_handler_interface;
namespace ipc
{
class ipc_server;
}

/** Create the restricted handler used by the separate public wallet API listener. */
std::unique_ptr<nano::rpc_handler_interface> make_public_wallet_api_handler (
	nano::node &,
	nano::ipc::ipc_server &,
	nano::node_rpc_config const &,
	nano::public_wallet_api_config const &);
}
