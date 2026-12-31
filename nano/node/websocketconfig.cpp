#include <nano/boost/asio/ip/address_v6.hpp>
#include <nano/lib/tomlconfig.hpp>
#include <nano/node/websocketconfig.hpp>

nano::websocket::config::config (nano::network_constants const & network_constants) :
	network_constants{ network_constants },
	port{ network_constants.default_websocket_port },
	address{ boost::asio::ip::address_v6::loopback ().to_string () }
{
}

nano::error nano::websocket::config::serialize_toml (nano::tomlconfig & toml) const
{
	toml.put ("enable", enabled, "Enable or disable WebSocket server.\ntype:bool");
	toml.put ("allow_all_local_accounts", allow_all_local_accounts, "Allow WebSocket subscribers to include blocks involving accounts in this node's local wallets. Disable when this listener is exposed to public clients.\ntype:bool");
	toml.put ("allow_work_topic", allow_work_topic, "Allow subscribers to receive work-generation events. Disable when this listener is exposed to public clients.\ntype:bool");
	toml.put ("allow_confirmation_only", allow_confirmation_only, "Allow only confirmation topic subscriptions. Enable when this listener is exposed to public wallet clients.\ntype:bool");
	toml.put ("address", address, "WebSocket server bind address.\ntype:string,ip");
	toml.put ("port", port, "WebSocket server listening port.\ntype:uint16");
	return toml.get_error ();
}

nano::error nano::websocket::config::deserialize_toml (nano::tomlconfig & toml)
{
	toml.get<bool> ("enable", enabled);
	toml.get<bool> ("allow_all_local_accounts", allow_all_local_accounts);
	toml.get<bool> ("allow_work_topic", allow_work_topic);
	toml.get<bool> ("allow_confirmation_only", allow_confirmation_only);
	boost::asio::ip::address_v6 address_l;
	toml.get_optional<boost::asio::ip::address_v6> ("address", address_l, boost::asio::ip::address_v6::loopback ());
	address = address_l.to_string ();
	toml.get<uint16_t> ("port", port);
	return toml.get_error ();
}
