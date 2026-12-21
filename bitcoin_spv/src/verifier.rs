use std::sync::Mutex;

use bitcoin::consensus::{deserialize, encode::serialize};
use bitcoin::hashes::Hash;
use thiserror::Error;

use crate::claim::bind_verified_claim_to_block;
use crate::header_chain::{ActiveHeaderExtensionBatch, HeaderCandidate};
use crate::{
    BitcoinEvidence, BitcoinSpvConfig, BitcoinSpvConfigError, ClaimBlockError, ClaimStatus,
    HeaderAcceptance, HeaderChain, HeaderChainError, VerifiedClaim, verify_claim_evidence,
};

/// In-process Fastcoin SPV verifier. Providers and Fastcoin peers may supply
/// headers and evidence, but this object owns the Bitcoin header rules and
/// makes each claim decision against its local best-work chain.
pub struct BitcoinSpvVerifier {
    config: BitcoinSpvConfig,
    headers: Mutex<HeaderChain>,
}

pub struct StagedBitcoinHeader {
    base_tip: bitcoin::BlockHash,
    hash: [u8; 32],
    acceptance: HeaderAcceptance,
    candidate: HeaderCandidate,
    genesis_hash: [u8; 32],
    tip_height: u32,
    tip_hash: [u8; 32],
    tip_chainwork: [u8; 32],
}

impl StagedBitcoinHeader {
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }

    pub fn acceptance(&self) -> &HeaderAcceptance {
        &self.acceptance
    }

    pub fn active_hash_bytes(&self, height: u32) -> Option<[u8; 32]> {
        if height == 0 {
            Some(self.genesis_hash)
        } else {
            self.candidate
                .active_hash(height)
                .map(|hash| hash.to_byte_array())
        }
    }

    pub fn tip_height(&self) -> u32 {
        self.tip_height
    }

    pub fn tip_hash_bytes(&self) -> [u8; 32] {
        self.tip_hash
    }

    pub fn tip_chainwork(&self) -> [u8; 32] {
        self.tip_chainwork
    }

    pub fn genesis_hash_bytes(&self) -> [u8; 32] {
        self.genesis_hash
    }
}

impl BitcoinSpvVerifier {
    pub fn new(config: BitcoinSpvConfig) -> Result<Self, BitcoinSpvConfigError> {
        config.validate()?;
        Ok(Self {
            headers: Mutex::new(HeaderChain::new(config.network)),
            config,
        })
    }

    pub fn config(&self) -> &BitcoinSpvConfig {
        &self.config
    }

    pub fn accept_header(
        &self,
        raw_header: &[u8],
        now_seconds: u64,
    ) -> Result<HeaderAcceptance, HeaderChainError> {
        self.headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .accept_header(raw_header, now_seconds)
    }

    pub fn accept_header_bytes(
        &self,
        raw_header: &[u8],
        now_seconds: u64,
    ) -> Result<HeaderAcceptance, HeaderChainError> {
        self.accept_header(raw_header, now_seconds)
    }

    pub fn accept_header_record(
        &self,
        raw_header: &[u8],
        now_seconds: u64,
    ) -> Result<(HeaderAcceptance, [u8; 32]), HeaderChainError> {
        let header: bitcoin::block::Header = deserialize(raw_header)
            .map_err(|error| HeaderChainError::MalformedHeader(error.to_string()))?;
        let hash = header.block_hash().to_byte_array();
        let acceptance = self
            .headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .accept_header(raw_header, now_seconds)?;
        Ok((acceptance, hash))
    }

    /// Validate without mutating the current chain so persistence can commit
    /// before the candidate becomes visible to claim verification or P2P serving.
    pub fn stage_header_record(
        &self,
        raw_header: &[u8],
        now_seconds: u64,
    ) -> Result<StagedBitcoinHeader, HeaderChainError> {
        let current = self
            .headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned");
        let base_tip = current.tip_hash();
        let header: bitcoin::block::Header = deserialize(raw_header)
            .map_err(|error| HeaderChainError::MalformedHeader(error.to_string()))?;
        let hash = header.block_hash().to_byte_array();
        let candidate = current.stage_header(raw_header, now_seconds)?;
        let acceptance = candidate.acceptance().clone();
        let tip_height = match &acceptance {
            HeaderAcceptance::NewBestChain { tip_height, .. } => *tip_height,
            _ => current.tip_height(),
        };
        let tip_hash = match &acceptance {
            HeaderAcceptance::NewBestChain { .. } => hash,
            _ => current.tip_hash().to_byte_array(),
        };
        let tip_chainwork = candidate
            .tip_chainwork()
            .unwrap_or_else(|| current.tip_chainwork());
        Ok(StagedBitcoinHeader {
            base_tip,
            hash,
            acceptance,
            candidate,
            genesis_hash: current.genesis_hash().to_byte_array(),
            tip_height,
            tip_hash,
            tip_chainwork,
        })
    }

    /// Publish a staged header only after its LMDB writes have committed.
    pub fn commit_staged_header(
        &self,
        staged: StagedBitcoinHeader,
    ) -> Result<(), HeaderChainError> {
        let mut current = self
            .headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned");
        if current.tip_hash() != staged.base_tip {
            return Err(HeaderChainError::StaleHeaderUpdate);
        }
        current.commit_header(staged.candidate)
    }

    /// Validate a contiguous extension using the normal SPV rules, then keep
    /// it hidden under the verifier lock until the persistence closure commits.
    /// Returns `Ok(None)` for non-contiguous/fork input so callers can use the
    /// ordinary per-header path.
    pub fn with_active_extension_batch<T, E>(
        &self,
        raw_headers: &[[u8; 80]],
        now_seconds: u64,
        persist: impl FnOnce(&ActiveHeaderExtensionBatch) -> Result<T, E>,
    ) -> Result<Option<Result<T, E>>, HeaderChainError> {
        self.headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .with_active_extension_batch(raw_headers, now_seconds, persist)
    }

    pub fn header_hash_bytes(&self, raw_header: &[u8]) -> Result<[u8; 32], HeaderChainError> {
        let header: bitcoin::block::Header = deserialize(raw_header)
            .map_err(|error| HeaderChainError::MalformedHeader(error.to_string()))?;
        Ok(header.block_hash().to_byte_array())
    }

    pub fn tip_height(&self) -> u32 {
        self.headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .tip_height()
    }

    pub fn tip_hash(&self) -> bitcoin::BlockHash {
        self.headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .tip_hash()
    }

    pub fn tip_chainwork(&self) -> [u8; 32] {
        self.headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .tip_chainwork()
    }

    pub fn genesis_hash(&self) -> bitcoin::BlockHash {
        self.headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .genesis_hash()
    }

    pub fn active_hash(&self, height: u32) -> Option<bitcoin::BlockHash> {
        self.headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .active_hash(height)
    }

    pub fn active_hash_bytes(&self, height: u32) -> Option<[u8; 32]> {
        self.active_hash(height).map(|hash| hash.to_byte_array())
    }

    pub fn header_height(&self, hash: bitcoin::BlockHash) -> Option<u32> {
        self.headers.lock().unwrap().header_height(hash)
    }

    pub fn tip_hash_bytes(&self) -> [u8; 32] {
        self.tip_hash().to_byte_array()
    }

    pub fn genesis_hash_bytes(&self) -> [u8; 32] {
        self.genesis_hash().to_byte_array()
    }

    pub fn restore_headers(
        &self,
        records: impl IntoIterator<Item = Vec<u8>>,
        preferred_active_tip: Option<[u8; 32]>,
        now_seconds: u64,
    ) -> Result<(), HeaderChainError> {
        self.headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .restore_headers(
                records,
                preferred_active_tip.map(bitcoin::BlockHash::from_byte_array),
                now_seconds,
            )
    }

    /// Read a range and its anchor from one active-chain snapshot.
    pub fn anchored_active_headers(
        &self,
        anchor_height: u32,
        anchor_hash: [u8; 32],
        start: u32,
        count: u16,
    ) -> Option<([u8; 32], Vec<[u8; 80]>)> {
        let headers = self
            .headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned");
        if headers
            .active_hash(anchor_height)
            .map(|h| h.to_byte_array())
            != Some(anchor_hash)
            || start == 0
            || u64::from(start) + u64::from(count) > u64::from(anchor_height) + 1
        {
            return None;
        }
        let base = headers.active_hash(start - 1)?.to_byte_array();
        let range = (0..count)
            .map(|offset| headers.active_header_bytes(start + u32::from(offset)))
            .collect::<Option<Vec<_>>>()?;
        Some((base, range))
    }

    pub fn active_headers(&self, start_height: u32, count: u16) -> Vec<[u8; 80]> {
        let headers = self
            .headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned");
        (0..count)
            .filter_map(|offset| start_height.checked_add(u32::from(offset)))
            .filter_map(|height| headers.active_header_bytes(height))
            .collect()
    }

    pub fn block_locator(&self) -> Vec<[u8; 32]> {
        self.headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .block_locator()
    }

    pub fn block_locator_with_hint(&self, hint: [u8; 32]) -> Vec<[u8; 32]> {
        self.headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .block_locator_with_hint(hint)
    }

    pub fn headers_after_locator(&self, locator: &[[u8; 32]], count: u16) -> (u32, Vec<[u8; 80]>) {
        self.headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned")
            .headers_after_locator(locator, count)
    }

    pub fn verify_claim(
        &self,
        evidence: &BitcoinEvidence,
        account_public_key: &[u8; 32],
    ) -> ClaimStatus {
        self.verify_claim_with_tip(evidence, account_public_key).0
    }

    /// Return the verification result and tip from the same header snapshot.
    pub fn verify_claim_with_tip(
        &self,
        evidence: &BitcoinEvidence,
        account_public_key: &[u8; 32],
    ) -> (ClaimStatus, u32) {
        let headers = self
            .headers
            .lock()
            .expect("Bitcoin header-chain mutex poisoned");
        let active_header = headers.verified_active_header(evidence.merkle_proof.block_height);
        let status = verify_claim_evidence(
            evidence,
            self.config.network,
            account_public_key,
            headers.genesis_hash(),
            active_header.as_ref(),
            Some(headers.tip_height()),
            self.config.minimum_confirmations,
        );
        (status, headers.tip_height())
    }

    /// Verify Bitcoin evidence against this node's local header chain and bind
    /// it to the txid and balance increase in a signed Fastcoin state receive.
    /// The returned token can only be created here and is safe to use as the
    /// admission proof for the matching block.
    pub fn verify_claim_for_block(
        &self,
        evidence: &BitcoinEvidence,
        account_public_key: &[u8; 32],
        block_link: bitcoin::Txid,
        balance_increase: u128,
    ) -> Result<VerifiedClaim, ClaimBlockError> {
        let status = self.verify_claim(evidence, account_public_key);
        bind_verified_claim_to_block(
            &status,
            *account_public_key,
            block_link,
            balance_increase,
            evidence,
        )
    }

    /// Serialize and validate a typed header received from an untrusted source.
    pub fn accept_typed_header(
        &self,
        header: &bitcoin::block::Header,
        now_seconds: u64,
    ) -> Result<HeaderAcceptance, HeaderChainError> {
        self.accept_header_bytes(&serialize(header), now_seconds)
    }
}

#[cfg(test)]
mod claim_verification_tests {
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode, TxOut, Txid, Witness, absolute,
        block, consensus::encode::serialize, hashes::Hash, pow::CompactTarget, transaction,
    };

    use super::*;
    use crate::{BitcoinNetwork, BitcoinTransaction, ClaimError, MerkleProof, SATOSHI_RAW};

    const NOW: u64 = 2_000_000_000;

    fn new_verifier(confirmations: u32) -> BitcoinSpvVerifier {
        BitcoinSpvVerifier::new(BitcoinSpvConfig {
            network: BitcoinNetwork::Regtest,
            minimum_confirmations: confirmations,
            provider_endpoints: Vec::new(),
            discover_providers: false,
            use_discovered_providers_for_evidence: false,
        })
        .unwrap()
    }

    fn transaction_for(account: [u8; 32]) -> bitcoin::Transaction {
        let mut script = vec![0x00, 0x20];
        script.extend_from_slice(&account);
        bitcoin::Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1234),
                script_pubkey: ScriptBuf::from_bytes(script),
            }],
        }
    }

    fn mine_regtest_child(verifier: &BitcoinSpvVerifier, txid: Txid) -> bitcoin::block::Header {
        let mut header = block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: verifier.tip_hash(),
            merkle_root: TxMerkleNode::from_byte_array(txid.to_byte_array()),
            time: 1_296_688_603 + verifier.tip_height(),
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        loop {
            match verifier.accept_typed_header(&header, NOW) {
                Ok(_) => return header,
                Err(HeaderChainError::InvalidProofOfWork) => header.nonce += 1,
                Err(error) => panic!("unexpected regtest header error: {error}"),
            }
        }
    }

    fn make_evidence(
        tx: &bitcoin::Transaction,
        header: &bitcoin::block::Header,
    ) -> BitcoinEvidence {
        BitcoinEvidence {
            network: BitcoinNetwork::Regtest,
            transaction: BitcoinTransaction {
                claimed_txid: tx.compute_txid(),
                raw_transaction: serialize(tx),
            },
            merkle_proof: MerkleProof {
                block_height: 1,
                block_hash: header.block_hash(),
                position: 0,
                branch: Vec::new(),
            },
        }
    }

    #[test]
    fn claim_requires_local_spv_verification_and_account_match() {
        let account = [0x42; 32];
        let tx = transaction_for(account);
        let verifier = new_verifier(1);
        let header = mine_regtest_child(&verifier, tx.compute_txid());
        let evidence = make_evidence(&tx, &header);

        let status = verifier.verify_claim(&evidence, &account);
        let ClaimStatus::Valid { outputs } = status else {
            panic!("expected a locally verified claim, got {status:?}");
        };
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].satoshis, 1234);
        assert_eq!(outputs[0].raw_amount, 1234 * SATOSHI_RAW);

        assert!(matches!(
            verifier.verify_claim(&evidence, &[0x24; 32]),
            ClaimStatus::Invalid(ClaimError::NoMatchingBurnOutput)
        ));

        let stricter_verifier = new_verifier(2);
        let stricter_header = mine_regtest_child(&stricter_verifier, tx.compute_txid());
        let stricter_evidence = make_evidence(&tx, &stricter_header);
        assert!(matches!(
            stricter_verifier.verify_claim(&stricter_evidence, &account),
            ClaimStatus::Immature {
                confirmations: 1,
                required_confirmations: 2,
                ..
            }
        ));
    }

    #[test]
    fn claim_for_block_binds_txid_and_exact_amount() {
        let account = [0x53; 32];
        let tx = transaction_for(account);
        let txid = tx.compute_txid();
        let verifier = new_verifier(1);
        let header = mine_regtest_child(&verifier, txid);
        let evidence = make_evidence(&tx, &header);

        assert!(
            verifier
                .verify_claim_for_block(&evidence, &account, txid, 1234 * SATOSHI_RAW)
                .is_ok()
        );
        assert_eq!(
            verifier.verify_claim_for_block(
                &evidence,
                &account,
                Txid::all_zeros(),
                1234 * SATOSHI_RAW,
            ),
            Err(ClaimBlockError::TransactionIdMismatch)
        );
        assert_eq!(
            verifier.verify_claim_for_block(&evidence, &account, txid, 1235 * SATOSHI_RAW),
            Err(ClaimBlockError::AmountMismatch)
        );
    }

    #[test]
    fn claim_rejects_corrupted_merkle_branch_and_position() {
        let account = [0x61; 32];
        let tx = transaction_for(account);
        let verifier = new_verifier(1);
        let header = mine_regtest_child(&verifier, tx.compute_txid());
        let mut evidence = make_evidence(&tx, &header);
        evidence.merkle_proof.branch.push([0x7a; 32]);
        assert!(matches!(
            verifier.verify_claim(&evidence, &account),
            ClaimStatus::Invalid(ClaimError::InvalidMerkleProof)
        ));

        let mut evidence = make_evidence(&tx, &header);
        evidence.merkle_proof.position = 1;
        assert!(matches!(
            verifier.verify_claim(&evidence, &account),
            ClaimStatus::Invalid(ClaimError::InvalidMerklePosition)
        ));
    }

    #[test]
    fn claim_accepts_supported_op_return_burn_script() {
        let account = [0x62; 32];
        let mut tx = transaction_for(account);
        let mut script = vec![0x6a, 0x20];
        script.extend_from_slice(&account);
        tx.output[0].script_pubkey = ScriptBuf::from_bytes(script);
        let verifier = new_verifier(1);
        let header = mine_regtest_child(&verifier, tx.compute_txid());
        let evidence = make_evidence(&tx, &header);

        assert!(matches!(
            verifier.verify_claim(&evidence, &account),
            ClaimStatus::Valid { outputs } if outputs.len() == 1 && outputs[0].satoshis == 1234
        ));
    }

    fn mine_regtest_extension(count: usize) -> Vec<[u8; 80]> {
        let source = new_verifier(1);
        (0..count)
            .map(|height| {
                let header =
                    mine_regtest_child(&source, Txid::from_byte_array([height as u8 + 1; 32]));
                serialize(&header).try_into().unwrap()
            })
            .collect()
    }

    #[test]
    fn anchored_ranges_require_the_active_anchor_and_stay_within_it() {
        let verifier = new_verifier(1);
        let headers = mine_regtest_extension(3);
        verifier
            .with_active_extension_batch(&headers, NOW, |_| Ok::<_, ()>(()))
            .unwrap()
            .unwrap()
            .unwrap();
        let anchor = verifier.tip_hash_bytes();
        let (base, range) = verifier.anchored_active_headers(3, anchor, 2, 2).unwrap();
        assert_eq!(Some(base), verifier.active_hash_bytes(1));
        assert_eq!(range, headers[1..]);
        assert!(verifier.anchored_active_headers(3, [9; 32], 2, 2).is_none());
        assert!(verifier.anchored_active_headers(3, anchor, 2, 3).is_none());
        assert!(verifier.anchored_active_headers(3, anchor, 0, 1).is_none());
    }

    #[test]
    fn active_extension_batch_validates_then_persists_as_one_unit() {
        let verifier = new_verifier(1);
        let raw_headers = mine_regtest_extension(3);

        let applied = verifier
            .with_active_extension_batch(&raw_headers, NOW, |batch| {
                assert_eq!(batch.base_height, 0);
                assert_eq!(batch.start_height, 1);
                assert_eq!(batch.tip_height, 3);
                assert_eq!(batch.entries.len(), raw_headers.len());
                Ok::<_, ()>(batch.tip_hash)
            })
            .unwrap()
            .unwrap()
            .unwrap();

        assert_eq!(verifier.tip_height(), 3);
        assert_eq!(verifier.tip_hash_bytes(), applied);
    }

    #[test]
    fn active_extension_batch_rolls_back_after_mid_batch_validation_failure() {
        let verifier = new_verifier(1);
        let mut raw_headers = mine_regtest_extension(3);
        raw_headers[1][76] ^= 1;

        assert!(matches!(
            verifier.with_active_extension_batch(&raw_headers, NOW, |_| Ok::<_, ()>(())),
            Err(HeaderChainError::InvalidProofOfWork)
        ));
        assert_eq!(verifier.tip_height(), 0);
        assert_eq!(verifier.active_hash_bytes(1), None);
    }

    #[test]
    fn active_extension_batch_rolls_back_when_persistence_fails() {
        let verifier = new_verifier(1);
        let raw_headers = mine_regtest_extension(2);

        let result = verifier
            .with_active_extension_batch(&raw_headers, NOW, |_| Err::<(), _>("write failed"))
            .unwrap()
            .unwrap();
        assert_eq!(result, Err("write failed"));
        assert_eq!(verifier.tip_height(), 0);
        assert_eq!(verifier.active_hash_bytes(1), None);
    }

    #[test]
    fn active_extension_batch_declines_noncontiguous_headers_without_mutation() {
        let verifier = new_verifier(1);
        let raw_headers = mine_regtest_extension(2);
        let first: bitcoin::block::Header =
            bitcoin::consensus::deserialize(&raw_headers[0]).unwrap();
        verifier.accept_typed_header(&first, NOW).unwrap();

        let result = verifier
            .with_active_extension_batch(&[raw_headers[0]], NOW, |_| Ok::<_, ()>(()))
            .unwrap();
        assert!(result.is_none());
        assert_eq!(verifier.tip_height(), 1);
    }
}

#[derive(Debug, Error)]
pub enum BitcoinSpvVerifierError {
    #[error(transparent)]
    Config(#[from] BitcoinSpvConfigError),
}
