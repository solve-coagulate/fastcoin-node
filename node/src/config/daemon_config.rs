use super::{DaemonToml, NetworkParams, NodeConfig, get_node_toml_config_path, read_toml_file};
use fastcoin_bitcoin_spv::{BitcoinSpvConfig, FastcoinProfile};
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
        Ok(result)
    }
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
