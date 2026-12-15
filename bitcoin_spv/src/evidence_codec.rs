//! Versioned bounded encoding for untrusted cached Bitcoin evidence.

use bitcoin::{BlockHash, Transaction, Txid, consensus::deserialize, hashes::Hash};
use rsnano_messages::{MAX_BITCOIN_EVIDENCE_BRANCH_HASHES, MAX_BITCOIN_EVIDENCE_TX_BYTES};
use thiserror::Error;

use crate::{BitcoinEvidence, BitcoinNetwork, BitcoinTransaction, MerkleProof};

const FORMAT_VERSION: u8 = 1;
const FIXED_SUFFIX_BYTES: usize = 4 + 32 + 4 + 1;

/// Encode an untrusted transaction and Merkle proof for the LMDB evidence cache.
/// The transaction ID is recomputed from the bytes and checked before writing.
pub fn encode_candidate(evidence: &BitcoinEvidence) -> Result<Vec<u8>, EvidenceCodecError> {
    let raw_transaction = &evidence.transaction.raw_transaction;
    validate_transaction(raw_transaction, evidence.transaction.claimed_txid)?;
    if evidence.merkle_proof.branch.len() > MAX_BITCOIN_EVIDENCE_BRANCH_HASHES {
        return Err(EvidenceCodecError::TooManyBranchHashes {
            actual: evidence.merkle_proof.branch.len(),
            maximum: MAX_BITCOIN_EVIDENCE_BRANCH_HASHES,
        });
    }

    let mut payload = Vec::with_capacity(
        raw_transaction.len()
            + 2
            + 4
            + FIXED_SUFFIX_BYTES
            + 32 * evidence.merkle_proof.branch.len(),
    );
    payload.push(FORMAT_VERSION);
    payload.push(encode_network(evidence.network));
    payload.extend_from_slice(&(raw_transaction.len() as u32).to_be_bytes());
    payload.extend_from_slice(raw_transaction);
    payload.extend_from_slice(&evidence.merkle_proof.block_height.to_be_bytes());
    payload.extend_from_slice(&evidence.merkle_proof.block_hash.to_byte_array());
    payload.extend_from_slice(&evidence.merkle_proof.position.to_be_bytes());
    payload.push(evidence.merkle_proof.branch.len() as u8);
    for sibling in &evidence.merkle_proof.branch {
        payload.extend_from_slice(sibling);
    }
    Ok(payload)
}

/// Decode a versioned untrusted cache payload, enforcing all wire and store
/// bounds and verifying that the transaction bytes match their computed txid.
pub fn decode_candidate(payload: &[u8]) -> Result<BitcoinEvidence, EvidenceCodecError> {
    if payload.len() < 2 + 4 + 1 + FIXED_SUFFIX_BYTES {
        return Err(EvidenceCodecError::TruncatedPayload);
    }
    if payload[0] != FORMAT_VERSION {
        return Err(EvidenceCodecError::UnsupportedVersion(payload[0]));
    }
    let network = decode_network(payload[1])?;
    let transaction_length = u32::from_be_bytes(payload[2..6].try_into().unwrap()) as usize;
    validate_transaction_length(transaction_length)?;

    let proof_start = 6usize
        .checked_add(transaction_length)
        .ok_or(EvidenceCodecError::TruncatedPayload)?;
    let proof_fixed_end = proof_start
        .checked_add(FIXED_SUFFIX_BYTES)
        .ok_or(EvidenceCodecError::TruncatedPayload)?;
    if proof_fixed_end > payload.len() {
        return Err(EvidenceCodecError::TruncatedPayload);
    }

    let block_height =
        u32::from_be_bytes(payload[proof_start..proof_start + 4].try_into().unwrap());
    let block_hash = BlockHash::from_byte_array(
        payload[proof_start + 4..proof_start + 36]
            .try_into()
            .unwrap(),
    );
    let position = u32::from_be_bytes(
        payload[proof_start + 36..proof_start + 40]
            .try_into()
            .unwrap(),
    );
    let branch_count = payload[proof_start + 40] as usize;
    if branch_count > MAX_BITCOIN_EVIDENCE_BRANCH_HASHES {
        return Err(EvidenceCodecError::TooManyBranchHashes {
            actual: branch_count,
            maximum: MAX_BITCOIN_EVIDENCE_BRANCH_HASHES,
        });
    }
    let expected_length = proof_fixed_end
        .checked_add(32 * branch_count)
        .ok_or(EvidenceCodecError::TruncatedPayload)?;
    if expected_length != payload.len() {
        return Err(EvidenceCodecError::InvalidPayloadLength {
            expected: expected_length,
            actual: payload.len(),
        });
    }

    let raw_transaction = payload[6..proof_start].to_vec();
    let transaction: Transaction = deserialize(&raw_transaction)
        .map_err(|error| EvidenceCodecError::MalformedTransaction(error.to_string()))?;
    let txid = transaction.compute_txid();
    let branch_start = proof_start + 41;
    let mut branch = Vec::with_capacity(branch_count);
    for sibling in payload[branch_start..].chunks_exact(32) {
        branch.push(sibling.try_into().unwrap());
    }

    Ok(BitcoinEvidence {
        network,
        transaction: BitcoinTransaction {
            claimed_txid: txid,
            raw_transaction,
        },
        merkle_proof: MerkleProof {
            block_height,
            block_hash,
            position,
            branch,
        },
    })
}

/// Decode the C++ Fastcoin `blocks_random_evidence` record format. The
/// network is bound by the request and checked against the record's genesis.
pub fn decode_peer_candidate(
    payload: &[u8],
    network: BitcoinNetwork,
) -> Result<BitcoinEvidence, EvidenceCodecError> {
    if payload.len() < 1 + 32 + 32 + 4 + 1 + 4 + 32 + 1 + 4 {
        return Err(EvidenceCodecError::TruncatedPayload);
    }
    if payload[0] != FORMAT_VERSION {
        return Err(EvidenceCodecError::UnsupportedVersion(payload[0]));
    }
    if payload[1..33] != crate::genesis_hash(network).to_byte_array() {
        return Err(EvidenceCodecError::UnsupportedNetwork(payload[1]));
    }
    let claimed_txid = Txid::from_byte_array(payload[33..65].try_into().unwrap());
    let raw_length = u32::from_be_bytes(payload[65..69].try_into().unwrap()) as usize;
    validate_transaction_length(raw_length)?;
    let proof_start = 69usize
        .checked_add(raw_length)
        .ok_or(EvidenceCodecError::TruncatedPayload)?;
    let fixed_end = proof_start
        .checked_add(4 + 32 + 1 + 4)
        .ok_or(EvidenceCodecError::TruncatedPayload)?;
    if fixed_end > payload.len() {
        return Err(EvidenceCodecError::TruncatedPayload);
    }
    let raw_transaction = &payload[69..proof_start];
    validate_transaction(raw_transaction, claimed_txid)?;
    let block_height =
        u32::from_be_bytes(payload[proof_start..proof_start + 4].try_into().unwrap());
    let block_hash = BlockHash::from_byte_array(
        payload[proof_start + 4..proof_start + 36]
            .try_into()
            .unwrap(),
    );
    let branch_count = payload[proof_start + 36] as usize;
    if branch_count > MAX_BITCOIN_EVIDENCE_BRANCH_HASHES {
        return Err(EvidenceCodecError::TooManyBranchHashes {
            actual: branch_count,
            maximum: MAX_BITCOIN_EVIDENCE_BRANCH_HASHES,
        });
    }
    let position_start = proof_start + 37 + branch_count * 32;
    if position_start + 4 != payload.len() {
        return Err(EvidenceCodecError::InvalidPayloadLength {
            expected: position_start + 4,
            actual: payload.len(),
        });
    }
    let position = u32::from_be_bytes(
        payload[position_start..position_start + 4]
            .try_into()
            .unwrap(),
    );
    let branch = payload[proof_start + 37..position_start]
        .chunks_exact(32)
        .map(|chunk| chunk.try_into().unwrap())
        .collect();
    Ok(BitcoinEvidence {
        network,
        transaction: BitcoinTransaction {
            claimed_txid,
            raw_transaction: raw_transaction.to_vec(),
        },
        merkle_proof: MerkleProof {
            block_height,
            block_hash,
            position,
            branch,
        },
    })
}

/// Encode candidate evidence in the C++ Fastcoin `blocks_random_evidence`
/// record format for capability-advertising peers.
pub fn encode_peer_candidate(evidence: &BitcoinEvidence) -> Result<Vec<u8>, EvidenceCodecError> {
    let raw = &evidence.transaction.raw_transaction;
    validate_transaction(raw, evidence.transaction.claimed_txid)?;
    if evidence.merkle_proof.branch.len() > MAX_BITCOIN_EVIDENCE_BRANCH_HASHES {
        return Err(EvidenceCodecError::TooManyBranchHashes {
            actual: evidence.merkle_proof.branch.len(),
            maximum: MAX_BITCOIN_EVIDENCE_BRANCH_HASHES,
        });
    }
    let mut encoded = Vec::with_capacity(
        1 + 32 + 32 + 4 + raw.len() + 4 + 32 + 1 + 32 * evidence.merkle_proof.branch.len() + 4,
    );
    encoded.push(FORMAT_VERSION);
    encoded.extend_from_slice(&crate::genesis_hash(evidence.network).to_byte_array());
    encoded.extend_from_slice(&evidence.transaction.claimed_txid.to_byte_array());
    encoded.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    encoded.extend_from_slice(raw);
    encoded.extend_from_slice(&evidence.merkle_proof.block_height.to_be_bytes());
    encoded.extend_from_slice(&evidence.merkle_proof.block_hash.to_byte_array());
    encoded.push(evidence.merkle_proof.branch.len() as u8);
    for hash in &evidence.merkle_proof.branch {
        encoded.extend_from_slice(hash);
    }
    encoded.extend_from_slice(&evidence.merkle_proof.position.to_be_bytes());
    Ok(encoded)
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum EvidenceCodecError {
    #[error(
        "Bitcoin evidence transaction length must be between 1 and {MAX_BITCOIN_EVIDENCE_TX_BYTES} bytes"
    )]
    InvalidTransactionLength,
    #[error("Bitcoin evidence transaction is malformed: {0}")]
    MalformedTransaction(String),
    #[error("Bitcoin evidence transaction ID does not match its bytes")]
    TransactionIdMismatch,
    #[error("Bitcoin evidence Merkle branch has {actual} hashes; maximum is {maximum}")]
    TooManyBranchHashes { actual: usize, maximum: usize },
    #[error("Bitcoin evidence payload is truncated")]
    TruncatedPayload,
    #[error("unsupported Bitcoin evidence cache format version {0}")]
    UnsupportedVersion(u8),
    #[error("unsupported Bitcoin evidence network tag {0}")]
    UnsupportedNetwork(u8),
    #[error("Bitcoin evidence payload length is {actual}; expected {expected}")]
    InvalidPayloadLength { expected: usize, actual: usize },
}

fn validate_transaction(raw: &[u8], claimed_txid: Txid) -> Result<(), EvidenceCodecError> {
    validate_transaction_length(raw.len())?;
    let transaction: Transaction = deserialize(raw)
        .map_err(|error| EvidenceCodecError::MalformedTransaction(error.to_string()))?;
    if transaction.compute_txid() != claimed_txid {
        return Err(EvidenceCodecError::TransactionIdMismatch);
    }
    Ok(())
}

fn validate_transaction_length(length: usize) -> Result<(), EvidenceCodecError> {
    if length == 0 || length > MAX_BITCOIN_EVIDENCE_TX_BYTES {
        Err(EvidenceCodecError::InvalidTransactionLength)
    } else {
        Ok(())
    }
}

fn encode_network(network: BitcoinNetwork) -> u8 {
    match network {
        BitcoinNetwork::Mainnet => 0,
        BitcoinNetwork::Testnet4 => 1,
        BitcoinNetwork::Regtest => 2,
    }
}

fn decode_network(network: u8) -> Result<BitcoinNetwork, EvidenceCodecError> {
    match network {
        0 => Ok(BitcoinNetwork::Mainnet),
        1 => Ok(BitcoinNetwork::Testnet4),
        2 => Ok(BitcoinNetwork::Regtest),
        other => Err(EvidenceCodecError::UnsupportedNetwork(other)),
    }
}
