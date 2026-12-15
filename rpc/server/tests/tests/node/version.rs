use rsnano_node::config::NetworkParams;
use rsnano_types::NetworkType;
use test_helpers::{System, setup_rpc_client_and_server};

#[test]
fn fastcoin_version_reports_local_bitcoin_status() {
    let network_params = NetworkParams::new(NetworkType::FastcoinTestNetwork);
    let mut system = System::new();
    system.network_params = network_params.clone();

    let mut config = System::default_config();
    config.preconfigured_peers.clear();
    let node = system.build_node().config(config).disconnected().finish();
    let server = setup_rpc_client_and_server(node.clone(), true);

    let response = node
        .runtime
        .block_on(async { server.client.version().await.unwrap() });
    assert_eq!(response.bitcoin_network.as_deref(), Some("testnet4"));
    assert_eq!(response.maturity_confirmations.as_deref(), Some("6"));
    assert_eq!(response.bitcoin_spv_source_ready.as_deref(), Some("0"));
    assert_eq!(response.bitcoin_header_height.as_deref(), Some("0"));
}

#[test]
fn nano_version_omits_fastcoin_fields() {
    let mut system = System::new();
    let node = system.build_node().disconnected().finish();
    let server = setup_rpc_client_and_server(node.clone(), true);

    let response = node
        .runtime
        .block_on(async { server.client.version().await.unwrap() });
    let json = serde_json::to_value(response).unwrap();
    for field in [
        "bitcoin_network",
        "maturity_confirmations",
        "bitcoin_spv_source_ready",
        "bitcoin_header_height",
    ] {
        assert!(json.get(field).is_none(), "unexpected {field} field");
    }
}
