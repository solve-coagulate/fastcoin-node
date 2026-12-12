use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::BitcoinNetwork;

/// Fastcoin's operator-local Bitcoin verification and data-source settings.
///
/// An empty `provider_endpoints` list is valid: evidence can arrive from
/// Fastcoin peers, but the local header chain and claim verifier remain
/// mandatory. Providers supply candidate data only; they do not decide whether
/// a claim is valid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BitcoinSpvConfig {
    pub network: BitcoinNetwork,
    pub minimum_confirmations: u32,
    pub provider_endpoints: Vec<String>,
}

impl BitcoinSpvConfig {
    /// Defaults are local operator policy, not a consensus-wide threshold.
    pub fn for_fastcoin_profile(profile: FastcoinProfile) -> Self {
        let (network, minimum_confirmations) = match profile {
            FastcoinProfile::Dev => (BitcoinNetwork::Regtest, 1),
            FastcoinProfile::Test => (BitcoinNetwork::Testnet4, 6),
            FastcoinProfile::Live => (BitcoinNetwork::Mainnet, 1008),
        };

        Self {
            network,
            minimum_confirmations,
            provider_endpoints: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), BitcoinSpvConfigError> {
        if !(1..=1_000_000).contains(&self.minimum_confirmations) {
            return Err(BitcoinSpvConfigError::InvalidConfirmationThreshold);
        }
        if self.provider_endpoints.len() > 16 {
            return Err(BitcoinSpvConfigError::TooManyProviders);
        }
        for endpoint in &self.provider_endpoints {
            if endpoint.len() > 512
                || !["ssl://", "tcp://", "socks5://"]
                    .iter()
                    .any(|scheme| endpoint.starts_with(scheme))
            {
                return Err(BitcoinSpvConfigError::InvalidProviderEndpoint);
            }
        }
        Ok(())
    }
}

impl Default for BitcoinSpvConfig {
    fn default() -> Self {
        Self::for_fastcoin_profile(FastcoinProfile::Dev)
    }
}

/// The Fastcoin network profile determines an initial local Bitcoin policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FastcoinProfile {
    Dev,
    Test,
    Live,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BitcoinSpvConfigError {
    #[error("Bitcoin confirmation threshold must be between 1 and 1,000,000")]
    InvalidConfirmationThreshold,
    #[error("at most 16 Bitcoin data providers may be configured")]
    TooManyProviders,
    #[error("provider endpoints must be at most 512 bytes and use ssl://, tcp://, or socks5://")]
    InvalidProviderEndpoint,
}
