//! Bitcoin evidence types and local SPV checks for Fastcoin claims.
//!
//! Provider implementations only return candidate evidence. Fastcoin nodes
//! validate it against their own Bitcoin header chain before a claim can be
//! admitted or voted for.

mod burn_address;
mod claim;
mod config;
mod evidence;
mod evidence_codec;
mod evidence_reassembler;
mod header_chain;
mod provider;
mod verifier;

pub use burn_address::account_burn_address;
pub use claim::{
    ClaimBlockError, ClaimError, ClaimOutput, ClaimStatus, SATOSHI_RAW, VerifiedClaim,
    link_bytes_from_txid, txid_from_link_bytes, verify_claim_evidence, verify_claim_outputs,
};
pub use config::{BitcoinSpvConfig, BitcoinSpvConfigError, FastcoinProfile};
pub use evidence::{
    BitcoinEvidence, BitcoinNetwork, BitcoinOutpoint, BitcoinTransaction, MerkleProof,
    VerifiedBitcoinHeader,
};
pub use evidence_codec::{
    EvidenceCodecError, decode_candidate, decode_peer_candidate, encode_candidate,
    encode_peer_candidate,
};
pub use evidence_reassembler::{
    BitcoinEvidenceReassembler, EvidenceReassemblyError, MAX_PENDING_EVIDENCE_REQUESTS,
    MAX_RESERVED_EVIDENCE_BYTES,
};
pub use header_chain::{
    ActiveHeaderExtensionBatch, ActiveHeaderExtensionEntry, HeaderAcceptance, HeaderChain,
    HeaderChainError, genesis_hash,
};
pub use provider::{
    BitcoinAccountHistory, BitcoinAccountHistoryEntry, BitcoinEvidenceProvider,
    BitcoinProviderError, ElectrumProvider, FailoverBitcoinProvider, ProviderHeaderBatch,
    ProviderHealthSnapshot,
};
pub use verifier::{BitcoinSpvVerifier, BitcoinSpvVerifierError, StagedBitcoinHeader};
