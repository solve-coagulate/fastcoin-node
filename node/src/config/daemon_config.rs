use super::{DaemonToml, NetworkParams, NodeConfig, get_node_toml_config_path, read_toml_file};
use fastcoin_bitcoin_spv::{BitcoinNetwork, BitcoinSpvConfig, FastcoinProfile};
use rsnano_types::NetworkType;
use std::path::Path;

#[derive(Debug, PartialEq)]
pub struct DaemonConfig {
    pub rpc_enable: bool,
    pub node: NodeConfig,
    pub bitcoin_spv: Option<BitcoinSpvConfig>,
}

impl DaemonConfig {
    pub fn new(network_params: &NetworkParams, parallelism: usize) -> Self {
        Self {
            rpc_enable: false,
            node: NodeConfig::new(
                Some(network_params.network.default_node_port),
                network_params,
                parallelism,
            ),
            bitcoin_spv: bitcoin_spv_config(network_params.network.current_network),
        }
    }

    pub fn new2(network: NetworkType, parallelism: usize) -> Self {
        Self {
            rpc_enable: false,
            node: NodeConfig::default_for(network, parallelism),
            bitcoin_spv: bitcoin_spv_config(network),
        }
    }

    pub fn load_from_data_path(
        network: NetworkType,
        parallelism: usize,
        data_path: impl AsRef<Path>,
    ) -> anyhow::Result<Self> {
        let file_path = get_node_toml_config_path(data_path.as_ref());
        let mut result = Self::new2(network, parallelism);
        if file_path.exists() {
            let toml: DaemonToml = read_toml_file(file_path)?;
            result.merge_toml(&toml);
        }
        validate_bitcoin_network(network, &result)?;
        Ok(result)
    }
}

fn validate_bitcoin_network(network: NetworkType, config: &DaemonConfig) -> anyhow::Result<()> {
    if network == NetworkType::FastcoinLiveNetwork {
        anyhow::ensure!(
            config
                .bitcoin_spv
                .as_ref()
                .is_some_and(|bitcoin| bitcoin.network == BitcoinNetwork::Mainnet),
            "Fastcoin live profile requires Bitcoin mainnet"
        );
    }
    Ok(())
}

fn bitcoin_spv_config(network: NetworkType) -> Option<BitcoinSpvConfig> {
    let profile = match network {
        NetworkType::FastcoinDevNetwork => FastcoinProfile::Dev,
        NetworkType::FastcoinTestNetwork => FastcoinProfile::Test,
        NetworkType::FastcoinLiveNetwork => FastcoinProfile::Live,
        _ => return None,
    };
    Some(BitcoinSpvConfig::for_fastcoin_profile(profile))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fastcoin_live_requires_bitcoin_mainnet() {
        let mut config = DaemonConfig::new2(NetworkType::FastcoinLiveNetwork, 4);
        assert!(validate_bitcoin_network(NetworkType::FastcoinLiveNetwork, &config).is_ok());

        config.bitcoin_spv.as_mut().unwrap().network = BitcoinNetwork::Testnet4;
        assert!(validate_bitcoin_network(NetworkType::FastcoinLiveNetwork, &config).is_err());
    }

    #[test]
    fn bitcoin_testnet_override_remains_available_for_fastcoin_test_profile() {
        let mut config = DaemonConfig::new2(NetworkType::FastcoinTestNetwork, 4);
        config.bitcoin_spv.as_mut().unwrap().network = BitcoinNetwork::Mainnet;
        assert!(validate_bitcoin_network(NetworkType::FastcoinTestNetwork, &config).is_ok());
    }
}
