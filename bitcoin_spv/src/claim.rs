use bitcoin::{BlockHash, Transaction, Txid, consensus::deserialize, hashes::Hash};
use thiserror::Error;

use crate::{BitcoinEvidence, BitcoinOutpoint, VerifiedBitcoinHeader};

/// Nano raw units issued for one Bitcoin satoshi at the selected 1 BTC : 1 FAST ratio.
pub const SATOSHI_RAW: u128 = 10u128.pow(22);

const MAX_TRANSACTION_BYTES: usize = 4_000_000;
const MAX_MERKLE_BRANCH: usize = 32;
const MAX_BITCOIN_SATOSHIS: u64 = 21_000_000 * 100_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimOutput {
    pub outpoint: BitcoinOutpoint,
    pub satoshis: u64,
    pub raw_amount: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimStatus {
    Valid {
        outputs: Vec<ClaimOutput>,
    },
    Immature {
        outputs: Vec<ClaimOutput>,
        confirmations: u32,
        required_confirmations: u32,
    },
    NotSynced,
    Invalid(ClaimError),
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ClaimError {
    #[error("Bitcoin evidence is for a different Bitcoin network")]
    WrongNetwork,
    #[error("locally verified header is from a different Bitcoin network")]
    WrongHeaderNetwork,
    #[error("raw Bitcoin transaction exceeds the size limit")]
    TransactionTooLarge,
    #[error("raw Bitcoin transaction could not be decoded: {0}")]
    MalformedTransaction(String),
    #[error("raw Bitcoin transaction ID does not match the claim")]
    TransactionIdMismatch,
    #[error("Merkle proof has too many siblings")]
    MerkleProofTooDeep,
    #[error("Merkle proof position does not fit its branch")]
    InvalidMerklePosition,
    #[error("Merkle proof does not match the validated Bitcoin header")]
    InvalidMerkleProof,
    #[error("transaction has no positive-value burn output for the Fastcoin account")]
    NoMatchingBurnOutput,
    #[error("claim output amount overflows Fastcoin raw units")]
    AmountOverflow,
    #[error("Bitcoin confirmation threshold must be between 1 and 1,000,000")]
    InvalidConfirmationThreshold,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ClaimBlockError {
    #[error("claim block link does not match the verified Bitcoin transaction ID")]
    TransactionIdMismatch,
    #[error("claim block balance increase does not match its Bitcoin burn outputs")]
    AmountMismatch,
    #[error("Bitcoin claim has not reached this node's confirmation threshold")]
    Immature,
    #[error("Bitcoin headers needed to verify this claim are unavailable")]
    NotSynced,
    #[error("Bitcoin claim evidence is invalid: {0}")]
    InvalidEvidence(ClaimError),
}

/// A claim that the local verifier validated and matched to a signed ledger
/// block. Its private fields prevent external callers from manufacturing one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedClaim {
    link: Txid,
    account_public_key: [u8; 32],
    balance_increase: u128,
    outputs: Vec<ClaimOutput>,
    evidence: BitcoinEvidence,
}

impl VerifiedClaim {
    pub fn link(&self) -> Txid {
        self.link
    }

    pub fn balance_increase(&self) -> u128 {
        self.balance_increase
    }

    pub fn account_public_key(&self) -> [u8; 32] {
        self.account_public_key
    }

    pub fn evidence(&self) -> &BitcoinEvidence {
        &self.evidence
    }

    pub fn link_bytes(&self) -> [u8; 32] {
        link_bytes_from_txid(self.link)
    }

    pub fn matches_block(
        &self,
        account_public_key: [u8; 32],
        link: [u8; 32],
        increase: u128,
    ) -> bool {
        self.account_public_key == account_public_key
            && self.link_bytes() == link
            && self.balance_increase == increase
    }

    /// Raw canonical outpoint components for persistent claim-map keys.
    pub fn outpoint_keys(&self) -> impl Iterator<Item = ([u8; 32], [u8; 32], u32)> + '_ {
        use bitcoin::hashes::Hash;
        self.outputs.iter().map(|output| {
            (
                output.outpoint.bitcoin_genesis.to_byte_array(),
                output.outpoint.txid.to_byte_array(),
                output.outpoint.vout,
            )
        })
    }

    pub fn outputs(&self) -> &[ClaimOutput] {
        &self.outputs
    }
}

/// Convert the bytes stored in a Fastcoin block link to Bitcoin's internal
/// txid representation. Fastcoin links encode the displayed txid, whose bytes
/// are reversed relative to `bitcoin::Txid::to_byte_array()`.
pub fn txid_from_link_bytes(mut link: [u8; 32]) -> Txid {
    link.reverse();
    Txid::from_byte_array(link)
}

/// Convert Bitcoin's internal txid bytes to the order stored in a Fastcoin
/// block link.
pub fn link_bytes_from_txid(txid: Txid) -> [u8; 32] {
    use bitcoin::hashes::Hash;
    let mut bytes = txid.to_byte_array();
    bytes.reverse();
    bytes
}

/// Bind a verifier-produced result to the transaction ID and amount in a
/// signed Fastcoin state receive. This crate-private constructor is called only
/// by `BitcoinSpvVerifier::verify_claim_for_block`.
pub(crate) fn bind_verified_claim_to_block(
    status: &ClaimStatus,
    account_public_key: [u8; 32],
    block_link: Txid,
    balance_increase: u128,
    evidence: &BitcoinEvidence,
) -> Result<VerifiedClaim, ClaimBlockError> {
    let outputs = match status {
        ClaimStatus::Valid { outputs } => outputs,
        ClaimStatus::Immature { .. } => return Err(ClaimBlockError::Immature),
        ClaimStatus::NotSynced => return Err(ClaimBlockError::NotSynced),
        ClaimStatus::Invalid(error) => {
            return Err(ClaimBlockError::InvalidEvidence(error.clone()));
        }
    };

    let mut total = 0u128;
    for output in outputs {
        if output.outpoint.txid != block_link {
            return Err(ClaimBlockError::TransactionIdMismatch);
        }
        total = total
            .checked_add(output.raw_amount)
            .ok_or(ClaimBlockError::AmountMismatch)?;
    }
    if outputs.is_empty() || total != balance_increase {
        return Err(ClaimBlockError::AmountMismatch);
    }
    Ok(VerifiedClaim {
        link: block_link,
        account_public_key,
        balance_increase,
        outputs: outputs.clone(),
        evidence: evidence.clone(),
    })
}

impl From<ClaimError> for ClaimStatus {
    fn from(value: ClaimError) -> Self {
        Self::Invalid(value)
    }
}

/// Validate transaction identity, local active-chain inclusion, maturity, and burn outputs.
///
/// `header` must come from the node's own validated best-work header chain. A
/// provider-supplied header must never be converted into this type directly.
pub fn verify_claim_evidence(
    evidence: &BitcoinEvidence,
    expected_network: crate::BitcoinNetwork,
    account_public_key: &[u8; 32],
    expected_bitcoin_genesis: BlockHash,
    active_header: Option<&VerifiedBitcoinHeader>,
    tip_height: Option<u32>,
    required_confirmations: u32,
) -> ClaimStatus {
    let Some(active_header) = active_header else {
        return ClaimStatus::NotSynced;
    };
    let Some(tip_height) = tip_height else {
        return ClaimStatus::NotSynced;
    };

    if evidence.network != expected_network {
        return ClaimError::WrongNetwork.into();
    }
    if active_header.network() != expected_network {
        return ClaimError::WrongHeaderNetwork.into();
    }
    if !(1..=1_000_000).contains(&required_confirmations) {
        return ClaimError::InvalidConfirmationThreshold.into();
    }
    if evidence.transaction.raw_transaction.len() > MAX_TRANSACTION_BYTES {
        return ClaimError::TransactionTooLarge.into();
    }
    if evidence.merkle_proof.block_height != active_header.height()
        || evidence.merkle_proof.block_hash != active_header.hash()
    {
        return ClaimError::InvalidMerkleProof.into();
    }
    if evidence.merkle_proof.branch.len() > MAX_MERKLE_BRANCH {
        return ClaimError::MerkleProofTooDeep.into();
    }
    if (evidence.merkle_proof.position as u64) >> evidence.merkle_proof.branch.len() != 0 {
        return ClaimError::InvalidMerklePosition.into();
    }

    let transaction = match deserialize::<Transaction>(&evidence.transaction.raw_transaction) {
        Ok(transaction) => transaction,
        Err(error) => return ClaimError::MalformedTransaction(error.to_string()).into(),
    };
    let txid = transaction.compute_txid();
    if txid != evidence.transaction.claimed_txid {
        return ClaimError::TransactionIdMismatch.into();
    }

    let merkle_root = match verify_merkle_branch(
        txid.to_byte_array(),
        evidence.merkle_proof.position,
        &evidence.merkle_proof.branch,
    ) {
        Some(root) => root,
        None => return ClaimError::InvalidMerklePosition.into(),
    };
    if &merkle_root != active_header.merkle_root() {
        return ClaimError::InvalidMerkleProof.into();
    }

    let outputs = match verify_claim_outputs(
        &transaction,
        account_public_key,
        expected_bitcoin_genesis,
        txid,
    ) {
        Ok(outputs) => outputs,
        Err(error) => return error.into(),
    };

    let Some(confirmations) = tip_height
        .checked_sub(active_header.height())
        .and_then(|depth| depth.checked_add(1))
    else {
        return ClaimError::InvalidMerkleProof.into();
    };

    if confirmations < required_confirmations {
        ClaimStatus::Immature {
            outputs,
            confirmations,
            required_confirmations,
        }
    } else {
        ClaimStatus::Valid { outputs }
    }
}

/// Select positive-value outputs using Fastcoin's exact supported burn scripts.
pub fn verify_claim_outputs(
    transaction: &Transaction,
    account_public_key: &[u8; 32],
    bitcoin_genesis: BlockHash,
    txid: Txid,
) -> Result<Vec<ClaimOutput>, ClaimError> {
    let mut outputs = Vec::new();
    let mut total_satoshis = 0u64;
    for (vout, output) in transaction.output.iter().enumerate() {
        if output.value.to_sat() == 0
            || !is_account_burn_script(output.script_pubkey.as_bytes(), account_public_key)
        {
            continue;
        }
        let satoshis = output.value.to_sat();
        if satoshis > MAX_BITCOIN_SATOSHIS {
            return Err(ClaimError::AmountOverflow);
        }
        total_satoshis = total_satoshis
            .checked_add(satoshis)
            .filter(|total| *total <= MAX_BITCOIN_SATOSHIS)
            .ok_or(ClaimError::AmountOverflow)?;
        let raw_amount = (satoshis as u128)
            .checked_mul(SATOSHI_RAW)
            .ok_or(ClaimError::AmountOverflow)?;
        let vout = u32::try_from(vout).map_err(|_| ClaimError::AmountOverflow)?;
        outputs.push(ClaimOutput {
            outpoint: BitcoinOutpoint {
                bitcoin_genesis,
                txid,
                vout,
            },
            satoshis,
            raw_amount,
        });
    }

    if outputs.is_empty() {
        Err(ClaimError::NoMatchingBurnOutput)
    } else {
        Ok(outputs)
    }
}

fn is_account_burn_script(script: &[u8], account_public_key: &[u8; 32]) -> bool {
    const SCRIPT_LEN: usize = 34;
    if script.len() != SCRIPT_LEN || script[1] != 0x20 {
        return false;
    }
    &script[2..] == account_public_key && (script[0] == 0x00 || script[0] == 0x6a)
}

fn verify_merkle_branch(
    txid: [u8; 32],
    mut position: u32,
    branch: &[[u8; 32]],
) -> Option<[u8; 32]> {
    if branch.len() > MAX_MERKLE_BRANCH || (position as u64) >> branch.len() != 0 {
        return None;
    }

    let mut hash = txid;
    for sibling in branch {
        let mut pair = [0u8; 64];
        if position & 1 == 0 {
            pair[..32].copy_from_slice(&hash);
            pair[32..].copy_from_slice(sibling);
        } else {
            pair[..32].copy_from_slice(sibling);
            pair[32..].copy_from_slice(&hash);
        }
        hash = bitcoin::hashes::sha256d::Hash::hash(&pair).to_byte_array();
        position >>= 1;
    }
    Some(hash)
}

#[cfg(test)]
mod link_order_tests {
    use super::{link_bytes_from_txid, txid_from_link_bytes};
    use bitcoin::{Txid, hashes::Hash};

    #[test]
    fn fastcoin_link_uses_display_order_for_bitcoin_txid() {
        let txid = Txid::from_byte_array(std::array::from_fn(|index| index as u8));
        let link = link_bytes_from_txid(txid);
        let link_hex = link
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();

        assert_eq!(link[0], 31);
        assert_eq!(link[31], 0);
        // The C++ node asks Electrum for `link.to_string()`. Rust must send
        // the exact same display hash after converting to `Txid`.
        assert_eq!(txid.to_string(), link_hex);
        assert_eq!(txid_from_link_bytes(link), txid);
    }
}
