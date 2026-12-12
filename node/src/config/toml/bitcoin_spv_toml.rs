use fastcoin_bitcoin_spv::{BitcoinNetwork, BitcoinSpvConfig};
use serde::{Deserialize, Serialize};

/// Partial TOML overrides for profile-specific Bitcoin SPV defaults.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct BitcoinSpvToml {
    pub network: Option<BitcoinNetwork>,
    pub minimum_confirmations: Option<u32>,
    pub provider_endpoints: Option<Vec<String>>,
}

impl BitcoinSpvToml {
    pub fn merge_into(&self, config: &mut BitcoinSpvConfig) {
        if let Some(network) = self.network {
            config.network = network;
        }
        if let Some(minimum_confirmations) = self.minimum_confirmations {
            config.minimum_confirmations = minimum_confirmations;
        }
        if let Some(provider_endpoints) = &self.provider_endpoints {
            config.provider_endpoints = provider_endpoints.clone();
        }
    }
}

impl From<&BitcoinSpvConfig> for BitcoinSpvToml {
    fn from(config: &BitcoinSpvConfig) -> Self {
        Self {
            network: Some(config.network),
            minimum_confirmations: Some(config.minimum_confirmations),
            provider_endpoints: Some(config.provider_endpoints.clone()),
        }
    }
}
