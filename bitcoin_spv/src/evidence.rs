use bitcoin::{BlockHash, Txid};
use serde::{Deserialize, Serialize};

/// A Bitcoin chain supported by the Fastcoin SPV verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BitcoinNetwork {
    Mainnet,
    Testnet4,
    Regtest,
}

impl BitcoinNetwork {
    pub fn name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet4 => "testnet4",
            Self::Regtest => "regtest",
        }
    }
}

/// Raw Bitcoin transaction bytes returned by an untrusted evidence source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinTransaction {
    pub claimed_txid: Txid,
    pub raw_transaction: Vec<u8>,
}

/// An Electrum-style transaction inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub block_height: u32,
    pub block_hash: BlockHash,
    /// Zero-based transaction index in the block.
    pub position: u32,
    /// Merkle siblings in leaf-to-root order.
    pub branch: Vec<[u8; 32]>,
}

/// A header that has already been accepted into the node's local best-work chain.
///
/// Fields are private so callers cannot manufacture a trusted header from a
/// provider response. Construction is reserved for the local header-chain
/// validator in this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBitcoinHeader {
    network: BitcoinNetwork,
    height: u32,
    hash: BlockHash,
    merkle_root: [u8; 32],
}

impl VerifiedBitcoinHeader {
    pub(crate) fn new(
        network: BitcoinNetwork,
        height: u32,
        hash: BlockHash,
        merkle_root: [u8; 32],
    ) -> Self {
        Self {
            network,
            height,
            hash,
            merkle_root,
        }
    }

    pub fn network(&self) -> BitcoinNetwork {
        self.network
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn hash(&self) -> BlockHash {
        self.hash
    }

    pub(crate) fn merkle_root(&self) -> &[u8; 32] {
        &self.merkle_root
    }
}

/// An outpoint is scoped to a Bitcoin genesis hash to prevent cross-network replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BitcoinOutpoint {
    pub bitcoin_genesis: BlockHash,
    pub txid: Txid,
    pub vout: u32,
}

/// The provider-independent evidence needed to check a single Bitcoin claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinEvidence {
    pub network: BitcoinNetwork,
    pub transaction: BitcoinTransaction,
    pub merkle_proof: MerkleProof,
}
