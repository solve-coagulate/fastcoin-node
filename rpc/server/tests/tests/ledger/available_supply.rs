use rsnano_node::config::NetworkParams;
use rsnano_types::Amount;
use rsnano_types::NetworkType;
use test_helpers::{System, setup_rpc_client_and_server};

#[test]
fn available_supply() {
    let mut system = System::new();
    let node = system.make_node();

    let server = setup_rpc_client_and_server(node.clone(), true);

    let result = node
        .runtime
        .block_on(async { server.client.available_supply().await.unwrap() });

    assert_eq!(result.available, Amount::ZERO);
}

#[test]
fn fastcoin_available_supply_starts_at_zero() {
    let network_params = NetworkParams::new(NetworkType::FastcoinTestNetwork);
    let mut system = System::new();
    system.network_params = network_params.clone();

    let mut config = System::default_config();
    config.preconfigured_peers.clear();
    let node = system.build_node().config(config).disconnected().finish();
    let server = setup_rpc_client_and_server(node.clone(), true);

    let response = node
        .runtime
        .block_on(async { server.client.available_supply().await.unwrap() });
    assert_eq!(response.available, Amount::ZERO);
}
