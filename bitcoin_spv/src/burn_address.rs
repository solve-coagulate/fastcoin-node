use bitcoin::{Address, Network, ScriptBuf};

use crate::evidence::BitcoinNetwork;

/// Encode the account's Fastcoin P2WSH burn script as a Bitcoin address.
pub fn account_burn_address(account_public_key: &[u8; 32], network: BitcoinNetwork) -> String {
    let mut script = Vec::with_capacity(34);
    script.extend_from_slice(&[0x00, 0x20]);
    script.extend_from_slice(account_public_key);
    let script = ScriptBuf::from_bytes(script);

    let bitcoin_network = match network {
        BitcoinNetwork::Mainnet => Network::Bitcoin,
        BitcoinNetwork::Testnet4 => Network::Testnet4,
        BitcoinNetwork::Regtest => Network::Regtest,
    };

    Address::from_script(&script, bitcoin_network)
        .expect("Fastcoin account burn script is a valid P2WSH witness program")
        .to_string()
}
