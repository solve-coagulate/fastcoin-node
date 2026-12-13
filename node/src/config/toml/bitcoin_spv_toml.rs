use fastcoin_bitcoin_spv::{BitcoinNetwork, BitcoinSpvConfig};
use serde::{Deserialize, Serialize};

/// Partial TOML overrides for profile-specific Bitcoin SPV defaults.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct BitcoinSpvToml {
    pub network: Option<BitcoinNetwork>,
    pub minimum_confirmations: Option<u32>,
    pub provider_endpoints: Option<Vec<String>>,
    pub discover_providers: Option<bool>,
    pub use_discovered_providers_for_evidence: Option<bool>,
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
        if let Some(discover_providers) = self.discover_providers {
            config.discover_providers = discover_providers;
        }
        if let Some(use_discovered_providers_for_evidence) =
            self.use_discovered_providers_for_evidence
        {
            config.use_discovered_providers_for_evidence = use_discovered_providers_for_evidence;
        }
    }
}

impl From<&BitcoinSpvConfig> for BitcoinSpvToml {
    fn from(config: &BitcoinSpvConfig) -> Self {
        Self {
            network: Some(config.network),
            minimum_confirmations: Some(config.minimum_confirmations),
            provider_endpoints: Some(config.provider_endpoints.clone()),
            discover_providers: Some(config.discover_providers),
            use_discovered_providers_for_evidence: Some(
                config.use_discovered_providers_for_evidence,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use fastcoin_bitcoin_spv::{BitcoinSpvConfig, FastcoinProfile};

    use super::BitcoinSpvToml;

    #[test]
    fn profile_defaults_discover_headers_without_sending_claim_lookups_to_discovered_peers() {
        let config = BitcoinSpvConfig::for_fastcoin_profile(FastcoinProfile::Test);

        assert!(config.discover_providers);
        assert!(!config.use_discovered_providers_for_evidence);
    }

    #[test]
    fn partial_toml_override_preserves_other_profile_provider_settings() {
        let mut config = BitcoinSpvConfig::for_fastcoin_profile(FastcoinProfile::Test);
        BitcoinSpvToml {
            use_discovered_providers_for_evidence: Some(true),
            ..Default::default()
        }
        .merge_into(&mut config);

        assert!(config.discover_providers);
        assert!(config.use_discovered_providers_for_evidence);
        assert_eq!(config.minimum_confirmations, 6);
    }
}
