use crate::config::NetworkConstants;
use once_cell::sync::Lazy;
use rsnano_ledger::LedgerConstants;
use rsnano_types::{BlockHash, NetworkType};
use rsnano_work::WorkThresholds;

const FASTCOIN_NETWORK_IDENTITY_DEV: &str =
    "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";
const FASTCOIN_NETWORK_IDENTITY_TEST: &str =
    "0000000000000000000000000000000000000000000000000000000000000001";
const FASTCOIN_NETWORK_IDENTITY_LIVE: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub static DEV_NETWORK_PARAMS: Lazy<NetworkParams> =
    Lazy::new(|| NetworkParams::new(NetworkType::NanoDevNetwork));

#[derive(Clone)]
pub struct NetworkParams {
    pub work: WorkThresholds,
    pub network: NetworkConstants,
    pub ledger: LedgerConstants,
}

impl NetworkParams {
    pub fn new(network: NetworkType) -> Self {
        let work = WorkThresholds::default_for(network);
        let network_constants = NetworkConstants::new(work.clone(), network);
        Self {
            work: work.clone(),
            ledger: LedgerConstants::new(work.clone(), network),
            network: network_constants,
        }
    }

    /// Identity advertised in the existing peer handshake and RPC version.
    /// Fastcoin uses a configured chain identity rather than the Nano-style
    /// ledger genesis hash; these defaults match the reference C++ profiles.
    pub fn network_identifier(&self) -> BlockHash {
        match self.network.current_network {
            NetworkType::FastcoinDevNetwork => BlockHash::decode_hex(FASTCOIN_NETWORK_IDENTITY_DEV)
                .expect("valid Fastcoin dev network identity"),
            NetworkType::FastcoinTestNetwork => {
                BlockHash::decode_hex(FASTCOIN_NETWORK_IDENTITY_TEST)
                    .expect("valid Fastcoin test network identity")
            }
            NetworkType::FastcoinLiveNetwork => {
                BlockHash::decode_hex(FASTCOIN_NETWORK_IDENTITY_LIVE)
                    .expect("valid Fastcoin live network identity")
            }
            _ => self.ledger.genesis_block.hash(),
        }
    }
}
