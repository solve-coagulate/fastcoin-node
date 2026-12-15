use rsnano_node::config::{NetworkParams, NodeConfig};
use rsnano_rpc_messages::FastcoinDepositsArgs;
use rsnano_types::{NetworkType, PrivateKey};
use test_helpers::{System, setup_rpc_client_and_server};

#[test]
fn fastcoin_deposits_without_configured_providers_is_explicitly_incomplete() {
    let network_params = NetworkParams::new(NetworkType::FastcoinTestNetwork);
    let mut system = System::new();
    system.network_params = network_params.clone();

    let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut config = NodeConfig::new(Some(port), &network_params, 1);
    config.preconfigured_peers.clear();
    let node = system.build_node().config(config).disconnected().finish();
    let server = setup_rpc_client_and_server(node.clone(), true);

    let args = FastcoinDepositsArgs {
        account: PrivateKey::from(505).account(),
    };
    let response = node
        .runtime
        .block_on(async { server.client.fastcoin_deposits(args).await.unwrap() });

    assert!(!response.providers_configured);
    assert!(!response.history_complete);
    assert!(!response.p2wsh_history_complete);
    assert!(!response.op_return_history_complete);
    assert!(!response.transaction_data_complete);
    assert!(response.deposits.is_empty());
    assert_eq!(response.required_confirmations, Some(6.into()));
}
