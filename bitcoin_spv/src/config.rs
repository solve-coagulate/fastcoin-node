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
    /// Discover additional header providers from configured Electrum servers.
    pub discover_providers: bool,
    /// Allow peer-discovered servers to receive claim transaction lookups.
    /// This can reveal which transaction IDs the node is checking.
    pub use_discovered_providers_for_evidence: bool,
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
            discover_providers: true,
            use_discovered_providers_for_evidence: false,
        }
    }

    pub fn validate(&self) -> Result<(), BitcoinSpvConfigError> {
        if !(1..=1_000_000).contains(&self.minimum_confirmations) {
            return Err(BitcoinSpvConfigError::InvalidConfirmationThreshold);
        }
        if self.provider_endpoints.len() > 16 {
            return Err(BitcoinSpvConfigError::TooManyProviders);
        }
        for (index, endpoint) in self.provider_endpoints.iter().enumerate() {
            if endpoint.len() > 512
                || !["ssl://", "tcp://"]
                    .iter()
                    .any(|scheme| endpoint.starts_with(scheme))
                || !valid_provider_authority(endpoint)
            {
                return Err(BitcoinSpvConfigError::InvalidProviderEndpoint(index + 1));
            }
        }
        Ok(())
    }
}

fn valid_provider_authority(endpoint: &str) -> bool {
    let Some((_, authority)) = endpoint.split_once("://") else {
        return false;
    };
    if authority.is_empty() || authority.bytes().any(|byte| byte.is_ascii_whitespace())
        || authority.bytes().any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@'))
    {
        return false;
    }

    let (host, port_text) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, suffix)) = bracketed.split_once(']') else {
            return false;
        };
        let Some(port) = suffix.strip_prefix(':') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        (host, port)
    } else {
        let Some((host, port)) = authority.rsplit_once(':') else {
            return false;
        };
        let valid_ipv6 = host.parse::<std::net::Ipv6Addr>().is_ok();
        if !valid_ipv6 && !valid_provider_hostname(host) {
            return false;
        }
        (host, port)
    };

    !host.is_empty() && matches!(port_text.parse::<u16>(), Ok(port) if port > 0)
}

fn valid_provider_hostname(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

impl Default for BitcoinSpvConfig {
    fn default() -> Self {
        Self::for_fastcoin_profile(FastcoinProfile::Dev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_profile_defaults_to_mainnet_with_1008_confirmations() {
        let config = BitcoinSpvConfig::for_fastcoin_profile(FastcoinProfile::Live);

        assert_eq!(config.network, BitcoinNetwork::Mainnet);
        assert_eq!(config.minimum_confirmations, 1008);
        assert!(config.provider_endpoints.is_empty());
    }

    #[test]
    fn test_profile_defaults_to_testnet4_with_six_confirmations() {
        let config = BitcoinSpvConfig::for_fastcoin_profile(FastcoinProfile::Test);

        assert_eq!(config.network, BitcoinNetwork::Testnet4);
        assert_eq!(config.minimum_confirmations, 6);
    }

    #[test]
    fn validates_provider_host_and_port_at_startup() {
        let mut config = BitcoinSpvConfig::default();
        config.provider_endpoints = vec!["tcp://electrum.example:50001".to_owned()];
        assert!(config.validate().is_ok());
        config.provider_endpoints = vec!["ssl://[2001:db8::1]:50002".to_owned()];
        assert!(config.validate().is_ok());
        config.provider_endpoints = vec!["tcp://2001:db8::1:50001".to_owned()];
        assert!(config.validate().is_ok());
        config.provider_endpoints = vec!["ssl://electrum.example.:50002".to_owned()];
        assert!(config.validate().is_ok());

        for invalid in [
            "tcp://electrum.example",
            "tcp://electrum.example:nope",
            "tcp://electrum.example:0",
            "tcp://bad_host:50001",
            "tcp://electrum..example:50001",
            "tcp://electrum.example:50001/path",
            "tcp://[not-ipv6]:50001",
            "socks5://electrum.example:50001",
        ] {
            config.provider_endpoints = vec![invalid.to_owned()];
            assert!(config.validate().is_err(), "accepted invalid endpoint {invalid}");
        }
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
    #[error("Bitcoin provider endpoint #{0} must use ssl:// or tcp:// and contain a valid host and nonzero port (maximum 512 bytes)")]
    InvalidProviderEndpoint(usize),
}
