add_library(
  rpc
  rpc_server.hpp
  rpc_server.cpp
  rpc_connection.hpp
  rpc_connection.cpp
  rpc_dispatcher.hpp
  rpc_dispatcher.cpp
  rpc_host.hpp
  rpc_host.cpp
  public_wallet_api.hpp
  public_wallet_api.cpp
  rpc_request_processor.hpp
  rpc_request_processor.cpp)

target_link_libraries(rpc nano_lib Boost::beast)
