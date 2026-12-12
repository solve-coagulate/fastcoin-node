use std::collections::HashMap;

use bitcoin::{BlockHash, Transaction, Txid, consensus::deserialize, hashes::Hash};
use rsnano_messages::{BitcoinEvidenceAck, MAX_BITCOIN_EVIDENCE_TX_BYTES};
use thiserror::Error;

use crate::{BitcoinEvidence, BitcoinNetwork, BitcoinTransaction, MerkleProof, genesis_hash};

pub const MAX_PENDING_EVIDENCE_REQUESTS: usize = 8;
pub const MAX_RESERVED_EVIDENCE_BYTES: usize = 8 * 1024 * 1024;

/// Reassembles ordered Fastcoin P2P transaction-evidence chunks.
///
/// This validates chunk metadata and the transaction ID, but does not validate
/// the proof against a local header chain or inspect the Fastcoin burn output.
/// Completed evidence must still pass the node's normal SPV claim verifier.
pub struct BitcoinEvidenceReassembler {
    pending: HashMap<u64, PendingEvidence>,
    reserved_bytes: usize,
}

impl Default for BitcoinEvidenceReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl BitcoinEvidenceReassembler {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
            reserved_bytes: 0,
        }
    }

    /// Add one response chunk. Returns completed evidence once every byte has
    /// arrived in order. Any malformed chunk for a pending request removes that
    /// request and releases its reserved transaction bytes.
    pub fn push(
        &mut self,
        chunk: BitcoinEvidenceAck,
    ) -> Result<Option<BitcoinEvidence>, EvidenceReassemblyError> {
        let request_id = chunk.request_id();

        if !self.pending.contains_key(&request_id) {
            if chunk.offset() != 0 {
                return Err(EvidenceReassemblyError::FirstChunkMustStartAtZero);
            }
            if self.pending.len() >= MAX_PENDING_EVIDENCE_REQUESTS {
                return Err(EvidenceReassemblyError::TooManyRequests);
            }
            let total_length = usize::try_from(chunk.total_tx_length())
                .map_err(|_| EvidenceReassemblyError::InvalidTransactionLength)?;
            if total_length == 0 || total_length > MAX_BITCOIN_EVIDENCE_TX_BYTES {
                return Err(EvidenceReassemblyError::InvalidTransactionLength);
            }
            let reserved = self
                .reserved_bytes
                .checked_add(total_length)
                .ok_or(EvidenceReassemblyError::ReservationLimitExceeded)?;
            if reserved > MAX_RESERVED_EVIDENCE_BYTES {
                return Err(EvidenceReassemblyError::ReservationLimitExceeded);
            }

            let bitcoin_genesis = decode_hash(*chunk.bitcoin_genesis());
            let bitcoin_network = supported_network(bitcoin_genesis)
                .ok_or(EvidenceReassemblyError::UnsupportedBitcoinGenesis)?;
            let txid = decode_txid(*chunk.txid());
            let block_hash = decode_hash(*chunk.block_hash());
            let branch = chunk.merkle_branch().to_vec();

            let mut bytes = Vec::with_capacity(total_length);
            bytes.extend_from_slice(chunk.chunk());
            let pending = PendingEvidence {
                bitcoin_network,
                bitcoin_genesis,
                txid,
                block_height: chunk.block_height(),
                block_hash,
                merkle_position: chunk.merkle_position(),
                total_length,
                branch,
                bytes,
            };
            self.reserved_bytes = reserved;
            self.pending.insert(request_id, pending);
        } else {
            let expected_offset = self.pending[&request_id].bytes.len();
            let metadata_matches = {
                let pending = &self.pending[&request_id];
                pending.total_length == chunk.total_tx_length() as usize
                    && pending.bitcoin_genesis == decode_hash(*chunk.bitcoin_genesis())
                    && pending.txid == decode_txid(*chunk.txid())
                    && pending.block_height == chunk.block_height()
                    && pending.block_hash == decode_hash(*chunk.block_hash())
                    && pending.merkle_position == chunk.merkle_position()
            };
            if !metadata_matches {
                self.remove_request(request_id);
                return Err(EvidenceReassemblyError::MetadataChanged);
            }
            if chunk.offset() as usize != expected_offset || !chunk.merkle_branch().is_empty() {
                self.remove_request(request_id);
                return Err(EvidenceReassemblyError::UnexpectedChunk {
                    expected_offset,
                    actual_offset: chunk.offset(),
                });
            }
            let pending = self.pending.get_mut(&request_id).unwrap();
            pending.bytes.extend_from_slice(chunk.chunk());
        }

        let complete = self
            .pending
            .get(&request_id)
            .is_some_and(|pending| pending.bytes.len() == pending.total_length);
        if !complete {
            return Ok(None);
        }

        let pending = self.remove_request(request_id).unwrap();
        let transaction = match deserialize::<Transaction>(&pending.bytes) {
            Ok(transaction) => transaction,
            Err(error) => {
                return Err(EvidenceReassemblyError::MalformedTransaction(
                    error.to_string(),
                ));
            }
        };
        if transaction.compute_txid() != pending.txid {
            return Err(EvidenceReassemblyError::TransactionIdMismatch);
        }

        Ok(Some(BitcoinEvidence {
            network: pending.bitcoin_network,
            transaction: BitcoinTransaction {
                claimed_txid: pending.txid,
                raw_transaction: pending.bytes,
            },
            merkle_proof: MerkleProof {
                block_height: pending.block_height,
                block_hash: pending.block_hash,
                position: pending.merkle_position,
                branch: pending.branch,
            },
        }))
    }

    pub fn cancel(&mut self, request_id: u64) -> bool {
        self.remove_request(request_id).is_some()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }

    fn remove_request(&mut self, request_id: u64) -> Option<PendingEvidence> {
        let pending = self.pending.remove(&request_id)?;
        self.reserved_bytes -= pending.total_length;
        Some(pending)
    }
}

struct PendingEvidence {
    bitcoin_network: BitcoinNetwork,
    bitcoin_genesis: BlockHash,
    txid: Txid,
    block_height: u32,
    block_hash: BlockHash,
    merkle_position: u32,
    total_length: usize,
    branch: Vec<[u8; 32]>,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum EvidenceReassemblyError {
    #[error("first Bitcoin evidence chunk must start at offset zero")]
    FirstChunkMustStartAtZero,
    #[error("too many Bitcoin evidence requests are already being reassembled")]
    TooManyRequests,
    #[error("Bitcoin evidence transaction length is invalid")]
    InvalidTransactionLength,
    #[error("Bitcoin evidence transaction byte reservation limit exceeded")]
    ReservationLimitExceeded,
    #[error("Bitcoin evidence genesis hash is not a supported Bitcoin network")]
    UnsupportedBitcoinGenesis,
    #[error("Bitcoin evidence metadata changed between chunks")]
    MetadataChanged,
    #[error("unexpected Bitcoin evidence chunk offset {actual_offset}, expected {expected_offset}")]
    UnexpectedChunk {
        expected_offset: usize,
        actual_offset: u32,
    },
    #[error("reassembled Bitcoin transaction is malformed: {0}")]
    MalformedTransaction(String),
    #[error("reassembled Bitcoin transaction ID does not match the evidence metadata")]
    TransactionIdMismatch,
}

fn decode_hash(bytes: [u8; 32]) -> BlockHash {
    BlockHash::from_byte_array(bytes)
}

fn decode_txid(bytes: [u8; 32]) -> Txid {
    Txid::from_byte_array(bytes)
}

fn supported_network(genesis: BlockHash) -> Option<BitcoinNetwork> {
    [
        BitcoinNetwork::Mainnet,
        BitcoinNetwork::Testnet4,
        BitcoinNetwork::Regtest,
    ]
    .into_iter()
    .find(|network| genesis_hash(*network) == genesis)
}
