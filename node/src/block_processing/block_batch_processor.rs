use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

use strum::{EnumCount, IntoEnumIterator};
use tracing::{debug, trace};

use bitcoin::hashes::{Hash, sha256};
use fastcoin_bitcoin_spv::{
    BitcoinSpvVerifier, ClaimBlockError, ClaimError, VerifiedClaim, decode_candidate, genesis_hash,
    txid_from_link_bytes,
};
use rsnano_ledger::{AnySet, BlockError, BlockSource, Ledger, LedgerSet, ProcessResult};
use rsnano_nullable_clock::SteadyClock;
use rsnano_store_lmdb::BitcoinEvidenceKey;
use rsnano_types::{Block, BlockHash, BlockPriority, PendingKey};
use rsnano_utils::stats::{StatsCollection, StatsSource};

use super::{BlockContext, UncheckedBlockReenqueuer, UncheckedMap};
use crate::bitcoin_provider_sync::BitcoinProviderSync;

pub(crate) trait BitcoinEvidenceRequester: Send + Sync {
    fn request_evidence(&self, txid: [u8; 32], account_public_key: [u8; 32]);
}

struct EvidenceRetry {
    evidence_key: Option<BitcoinEvidenceKey>,
    evidence_digest: Option<[u8; 32]>,
    txid: [u8; 32],
    account_public_key: [u8; 32],
    error: Option<ClaimBlockError>,
}

pub(crate) struct BlockBatchProcessor {
    pub ledger: Arc<Ledger>,
    pub unchecked: Arc<Mutex<UncheckedMap>>,
    pub stats: Arc<BlockBatchProcessorStats>,
    pub unchecked_reenqueuer: UncheckedBlockReenqueuer,
    pub clock: Arc<SteadyClock>,
    pub bitcoin_spv: Option<Arc<BitcoinSpvVerifier>>,
    pub bitcoin_header_update_lock: Arc<Mutex<()>>,
    pub bitcoin_provider_sync: Option<Arc<BitcoinProviderSync>>,
    pub bitcoin_evidence_requester: Option<Arc<dyn BitcoinEvidenceRequester>>,
}

impl BlockBatchProcessor {
    #[allow(dead_code)]
    pub fn new_null() -> Self {
        Self {
            ledger: Arc::new(Ledger::new_null()),
            unchecked: Arc::new(Mutex::new(UncheckedMap::default())),
            stats: Arc::new(BlockBatchProcessorStats::default()),
            unchecked_reenqueuer: UncheckedBlockReenqueuer::new_null(),
            clock: Arc::new(SteadyClock::new_null()),
            bitcoin_spv: None,
            bitcoin_header_update_lock: Arc::new(Mutex::new(())),
            bitcoin_provider_sync: None,
            bitcoin_evidence_requester: None,
        }
    }

    pub(crate) fn process_blocks(&mut self, batch: VecDeque<Arc<BlockContext>>) {
        let now = self.clock.now();
        let mut evidence_retries: Vec<EvidenceRetry> = Vec::new();

        let process_result = with_bitcoin_header_update_lock(
            &self.bitcoin_header_update_lock,
            self.bitcoin_spv.is_some(),
            || {
                self.roll_back_competitor_blocks(&batch);

                let verified_claims = self.verified_claims(&batch, &mut evidence_retries);
                let process_result = if verified_claims.is_empty() {
                    self.ledger
                        .process_batch(batch.iter().map(|c| (&c.block, c.source)))
                } else {
                    match self.ledger.process_batch_with_claims(
                        batch.iter().map(|c| (&c.block, c.source)),
                        &verified_claims,
                    ) {
                        Ok(results) => results,
                        Err(error) => {
                            tracing::error!(%error, "Failed to atomically admit Fastcoin claim batch");
                            batch
                                .iter()
                                .map(|context| ProcessResult {
                                    block: context.block.clone(),
                                    source: context.source,
                                    status: Err(BlockError::Conflict),
                                    saved_block: None,
                                    priority: BlockPriority::default(),
                                })
                                .collect()
                        }
                    }
                };

                process_result
            },
        );

        // Retry after releasing the header lock because provider and peer
        // requests acquire other node locks.
        for retry in evidence_retries {
            refresh_cached_evidence_if_needed(
                &self.ledger,
                retry.evidence_key,
                retry.evidence_digest,
                retry.error.as_ref(),
                || {
                    if let Some(requester) = &self.bitcoin_evidence_requester {
                        requester.request_evidence(retry.txid, retry.account_public_key);
                    } else if let Some(provider_sync) = &self.bitcoin_provider_sync {
                        provider_sync.request_evidence(retry.txid, retry.account_public_key);
                    }
                },
            );
        }

        assert_eq!(process_result.len(), batch.len());
        let result: Vec<(Result<(), BlockError>, Arc<BlockContext>)> = process_result
            .into_iter()
            .zip(batch.into_iter())
            .map(|(result, block_ctx)| {
                if result.saved_block.is_some() {
                    *block_ctx.saved_block.lock().unwrap() = result.saved_block;
                }

                (result.status, block_ctx)
            })
            .collect();

        // Iterate in reverse order so that when consecutive blocks where processed with
        // gap_previous, that the successful insert of the first block is processed last
        // and the unchecked_map trigger succeeds.
        for (status, block_ctx) in result.iter().rev() {
            match status {
                Ok(()) => {
                    self.stats.progress.fetch_add(1, Relaxed);
                }
                Err(e) => {
                    self.stats.add_error(e);
                }
            }

            self.stats.sources[block_ctx.source as usize].fetch_add(1, Relaxed);

            let hash = block_ctx.block.hash();
            let block = &block_ctx.block;

            match status {
                Ok(()) => {
                    trace!(block_hash = %hash, "Block processed");
                    self.unchecked_reenqueuer
                        .enqueue_blocks_with_dependency(hash);
                }
                Err(error) => {
                    trace!(block_hash = %hash, ?error, "Block processing failed");
                    // Bootstrap has its own block cache which would cause conflicts with the
                    // unchecked map
                    if block_ctx.source != BlockSource::Bootstrap {
                        match error {
                            BlockError::GapPrevious => {
                                self.unchecked.lock().unwrap().put(
                                    block.previous(),
                                    block.clone(),
                                    now,
                                );
                            }
                            BlockError::GapSource => {
                                self.unchecked.lock().unwrap().put(
                                    block.source_or_link(),
                                    block.clone(),
                                    now,
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        // Set results for futures when not holding the lock
        for (res, context) in result.into_iter() {
            if let Some(cb) = &context.callback {
                let saved_block = context.saved_block.lock().unwrap().clone();
                (cb)(&context.block.hash(), res.clone(), saved_block.as_ref());
            }
            context.set_result(res);
        }
    }

    fn roll_back_competitor_blocks(&self, batch: &VecDeque<Arc<BlockContext>>) {
        let fork_blocks = batch.iter().filter_map(|i| {
            if i.source == BlockSource::Forced {
                Some(&i.block)
            } else {
                None
            }
        });
        self.ledger.roll_back_competitors(fork_blocks);
    }

    fn verified_claims(
        &self,
        batch: &VecDeque<Arc<BlockContext>>,
        evidence_retries: &mut Vec<EvidenceRetry>,
    ) -> std::collections::HashMap<BlockHash, VerifiedClaim> {
        let mut claims = std::collections::HashMap::new();
        let Some(verifier) = &self.bitcoin_spv else {
            return claims;
        };

        for context in batch {
            let Some(account) = context.block.account_field() else {
                continue;
            };
            let Block::State(state) = &context.block else {
                continue;
            };
            let link = context.block.source_or_link();
            if link.is_zero() {
                continue;
            }

            let any = self.ledger.any();
            if any.block_exists(&link) || any.get_pending(&PendingKey::new(account, link)).is_some()
            {
                continue;
            }
            let previous_balance = any
                .get_account(&account)
                .map(|info| info.balance)
                .unwrap_or_default();
            if state.balance() <= previous_balance {
                continue;
            }
            let increase = state.balance() - previous_balance;
            let increase = u128::from_be_bytes(increase.to_be_bytes());
            drop(any);

            let txid = txid_from_link_bytes(*link.as_bytes());
            debug!(
                fastcoin_block_hash = %context.block.hash(),
                account = %account,
                fastcoin_link = %link,
                bitcoin_txid = %txid,
                balance_increase = increase,
                "Looking up Bitcoin claim evidence"
            );
            let evidence_key = BitcoinEvidenceKey {
                bitcoin_genesis_hash: genesis_hash(verifier.config().network).to_byte_array(),
                transaction_id: txid.to_byte_array(),
            };
            let (evidence, cached_candidate_invalid, evidence_digest) = {
                let txn = self.ledger.store.begin_read();
                match self
                    .ledger
                    .store
                    .bitcoin_spv
                    .get_evidence(&txn, evidence_key)
                {
                    Ok(Some(payload)) => {
                        let digest = evidence_payload_digest(payload);
                        match decode_candidate(payload) {
                            Ok(evidence)
                                if evidence.network == verifier.config().network
                                    && evidence.transaction.claimed_txid == txid =>
                            {
                                (Some(evidence), false, Some(digest))
                            }
                            Ok(_) => (None, true, Some(digest)),
                            Err(error) => {
                                tracing::warn!(%error, "Ignoring malformed cached Bitcoin evidence");
                                (None, true, Some(digest))
                            }
                        }
                    }
                    Ok(None) => (None, false, None),
                    Err(error) => {
                        tracing::warn!(%error, "Failed to read cached Bitcoin evidence");
                        (None, false, None)
                    }
                }
            };
            let Some(evidence) = evidence else {
                evidence_retries.push(EvidenceRetry {
                    evidence_key: cached_candidate_invalid.then_some(evidence_key),
                    evidence_digest,
                    txid: txid.to_byte_array(),
                    account_public_key: *account.as_bytes(),
                    error: None,
                });
                continue;
            };

            match verifier.verify_claim_for_block(&evidence, account.as_bytes(), txid, increase) {
                Ok(claim) => {
                    claims.insert(context.block.hash(), claim);
                }
                Err(error) => {
                    trace!(block_hash = %context.block.hash(), %error, "Bitcoin claim is not locally admissible yet");
                    if should_retry_cached_candidate(&error) {
                        evidence_retries.push(EvidenceRetry {
                            evidence_key: Some(evidence_key),
                            evidence_digest,
                            txid: txid.to_byte_array(),
                            account_public_key: *account.as_bytes(),
                            error: Some(error),
                        });
                    }
                }
            }
        }
        claims
    }
}

fn should_retry_cached_candidate(error: &ClaimBlockError) -> bool {
    matches!(
        error,
        ClaimBlockError::InvalidEvidence(
            ClaimError::WrongNetwork
                | ClaimError::TransactionTooLarge
                | ClaimError::MalformedTransaction(_)
                | ClaimError::TransactionIdMismatch
                | ClaimError::MerkleProofTooDeep
                | ClaimError::InvalidMerklePosition
                | ClaimError::InvalidMerkleProof
        )
    )
}

fn refresh_cached_evidence_if_needed(
    ledger: &Ledger,
    key: Option<BitcoinEvidenceKey>,
    expected_digest: Option<[u8; 32]>,
    error: Option<&ClaimBlockError>,
    request_alternate: impl FnOnce(),
) -> bool {
    if error.is_some_and(|error| !should_retry_cached_candidate(error)) {
        return false;
    }
    if let (Some(key), Some(expected_digest)) = (key, expected_digest) {
        discard_cached_evidence(ledger, key, expected_digest);
    }
    request_alternate();
    true
}

fn evidence_payload_digest(payload: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(payload).to_byte_array()
}

fn discard_cached_evidence(ledger: &Ledger, key: BitcoinEvidenceKey, expected_digest: [u8; 32]) {
    let mut txn = ledger.store.begin_write();
    let still_expected = match ledger.store.bitcoin_spv.get_evidence(&txn, key) {
        Ok(Some(payload)) => evidence_payload_digest(payload) == expected_digest,
        Ok(None) => false,
        Err(error) => {
            tracing::warn!(%error, "Failed to re-read cached Bitcoin evidence before eviction");
            false
        }
    };
    if !still_expected {
        return;
    }
    match ledger.store.bitcoin_spv.delete_evidence(&mut txn, key) {
        Ok(()) => txn.commit(),
        Err(error) => tracing::warn!(%error, "Failed to discard invalid cached Bitcoin evidence"),
    }
}

/// Serialize Bitcoin claim verification and ledger admission with every path
/// that updates the validated Bitcoin header chain. The lock is released as
/// soon as the LMDB batch commits, before callbacks and re-enqueueing run.
fn with_bitcoin_header_update_lock<T>(
    header_update_lock: &Mutex<()>,
    bitcoin_spv_enabled: bool,
    operation: impl FnOnce() -> T,
) -> T {
    if bitcoin_spv_enabled {
        let _guard = header_update_lock.lock().unwrap();
        operation()
    } else {
        operation()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn cached_evidence_key() -> BitcoinEvidenceKey {
        BitcoinEvidenceKey {
            bitcoin_genesis_hash: [1; 32],
            transaction_id: [2; 32],
        }
    }

    fn cache_candidate(ledger: &Ledger, key: BitcoinEvidenceKey) {
        let mut txn = ledger.store.begin_write();
        ledger
            .store
            .bitcoin_spv
            .put_evidence(&mut txn, key, b"untrusted candidate")
            .unwrap();
        txn.commit();
    }

    #[test]
    fn invalid_cached_merkle_proof_is_evicted_and_alternate_is_requested() {
        let ledger = Ledger::new_null_for(rsnano_types::NetworkType::FastcoinTestNetwork);
        let key = cached_evidence_key();
        cache_candidate(&ledger, key);
        let digest = evidence_payload_digest(b"untrusted candidate");
        let request_count = AtomicUsize::new(0);
        let error = ClaimBlockError::InvalidEvidence(ClaimError::InvalidMerkleProof);

        assert!(refresh_cached_evidence_if_needed(
            &ledger,
            Some(key),
            Some(digest),
            Some(&error),
            || {
                request_count.fetch_add(1, Ordering::SeqCst);
            },
        ));

        let read = ledger.store.begin_read();
        assert_eq!(
            ledger.store.bitcoin_spv.get_evidence(&read, key).unwrap(),
            None
        );
        assert_eq!(request_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn immature_claim_keeps_cached_evidence_without_retrying() {
        let ledger = Ledger::new_null_for(rsnano_types::NetworkType::FastcoinTestNetwork);
        let key = cached_evidence_key();
        cache_candidate(&ledger, key);
        let request_count = AtomicUsize::new(0);

        assert!(!refresh_cached_evidence_if_needed(
            &ledger,
            Some(key),
            Some(evidence_payload_digest(b"untrusted candidate")),
            Some(&ClaimBlockError::Immature),
            || {
                request_count.fetch_add(1, Ordering::SeqCst);
            },
        ));

        let read = ledger.store.begin_read();
        assert_eq!(
            ledger.store.bitcoin_spv.get_evidence(&read, key).unwrap(),
            Some(&b"untrusted candidate"[..])
        );
        assert_eq!(request_count.load(Ordering::SeqCst), 0);
        assert!(!should_retry_cached_candidate(&ClaimBlockError::NotSynced));
        assert!(!should_retry_cached_candidate(
            &ClaimBlockError::AmountMismatch
        ));
    }

    #[test]
    fn replacement_evidence_is_preserved_when_eviction_races_with_peer_cache() {
        let ledger = Ledger::new_null_for(rsnano_types::NetworkType::FastcoinTestNetwork);
        let key = cached_evidence_key();
        cache_candidate(&ledger, key);
        let observed_digest = evidence_payload_digest(b"untrusted candidate");

        let mut txn = ledger.store.begin_write();
        ledger
            .store
            .bitcoin_spv
            .put_evidence(&mut txn, key, b"replacement evidence")
            .unwrap();
        txn.commit();

        discard_cached_evidence(&ledger, key, observed_digest);

        let read = ledger.store.begin_read();
        assert_eq!(
            ledger.store.bitcoin_spv.get_evidence(&read, key).unwrap(),
            Some(&b"replacement evidence"[..])
        );
    }

    #[test]
    fn header_reorg_cannot_interleave_between_claim_verification_and_admission() {
        let header_update_lock = Arc::new(Mutex::new(()));
        let active_chain_contains_claim = Arc::new(AtomicBool::new(true));
        let claim_admitted = Arc::new(AtomicBool::new(false));
        let (verified_tx, verified_rx) = std::sync::mpsc::channel();
        let (update_started_tx, update_started_rx) = std::sync::mpsc::channel();

        let admission_lock = header_update_lock.clone();
        let admission_chain = active_chain_contains_claim.clone();
        let admitted_flag = claim_admitted.clone();
        let admission = std::thread::spawn(move || {
            with_bitcoin_header_update_lock(&admission_lock, true, || {
                assert!(admission_chain.load(Ordering::SeqCst));
                // This is the point where block processing has verified the
                // claim against the active chain and is about to commit it.
                verified_tx.send(()).unwrap();
                update_started_rx.recv().unwrap();
                assert!(admission_chain.load(Ordering::SeqCst));
                admitted_flag.store(true, Ordering::SeqCst);
            });
        });

        let update_lock = header_update_lock.clone();
        let update_chain = active_chain_contains_claim.clone();
        let update_admitted = claim_admitted.clone();
        let update = std::thread::spawn(move || {
            verified_rx.recv().unwrap();
            update_started_tx.send(()).unwrap();
            with_bitcoin_header_update_lock(&update_lock, true, || {
                assert!(update_admitted.load(Ordering::SeqCst));
                update_chain.store(false, Ordering::SeqCst);
            });
        });

        admission.join().unwrap();
        update.join().unwrap();

        assert!(claim_admitted.load(Ordering::SeqCst));
        assert!(!active_chain_contains_claim.load(Ordering::SeqCst));
    }
}

#[derive(Default)]
pub(crate) struct BlockBatchProcessorStats {
    progress: AtomicU64,
    bad_signature: AtomicU64,
    old: AtomicU64,
    negative_spend: AtomicU64,
    fork: AtomicU64,
    unreceivable: AtomicU64,
    gap_previous: AtomicU64,
    gap_source: AtomicU64,
    gap_epoch_open: AtomicU64,
    opened_burn_account: AtomicU64,
    balance_mismatch: AtomicU64,
    representative_mismatch: AtomicU64,
    block_position: AtomicU64,
    insufficient_work: AtomicU64,
    conflict: AtomicU64,
    sources: [AtomicU64; BlockSource::COUNT],
}

impl BlockBatchProcessorStats {
    pub fn add_error(&self, error: &BlockError) {
        let counter = match error {
            BlockError::BadSignature => &self.bad_signature,
            BlockError::Old(_) => &self.old,
            BlockError::NegativeSpend => &self.negative_spend,
            BlockError::Fork => &self.fork,
            BlockError::Unreceivable => &self.unreceivable,
            BlockError::GapPrevious => &self.gap_previous,
            BlockError::GapSource => &self.gap_source,
            BlockError::GapEpochOpenPending => &self.gap_epoch_open,
            BlockError::OpenedBurnAccount => &self.opened_burn_account,
            BlockError::BalanceMismatch => &self.balance_mismatch,
            BlockError::RepresentativeMismatch => &self.representative_mismatch,
            BlockError::BlockPosition => &self.block_position,
            BlockError::InsufficientWork => &self.insufficient_work,
            BlockError::Conflict => &self.conflict,
        };
        counter.fetch_add(1, Relaxed);
    }
}

impl StatsSource for BlockBatchProcessorStats {
    fn collect_stats(&self, result: &mut StatsCollection) {
        const KEY: &'static str = "block_processor_result";

        result.insert(KEY, "progress", self.progress.load(Relaxed));
        result.insert(KEY, "bad_signature", self.bad_signature.load(Relaxed));
        result.insert(KEY, "old", self.old.load(Relaxed));
        result.insert(KEY, "negative_spend", self.negative_spend.load(Relaxed));
        result.insert(KEY, "fork", self.fork.load(Relaxed));
        result.insert(KEY, "unreceivable", self.unreceivable.load(Relaxed));
        result.insert(KEY, "gap_previous", self.gap_previous.load(Relaxed));
        result.insert(KEY, "gap_source", self.gap_source.load(Relaxed));
        result.insert(
            KEY,
            "gap_epoch_open_pending",
            self.gap_epoch_open.load(Relaxed),
        );
        result.insert(
            KEY,
            "opened_burn_account",
            self.opened_burn_account.load(Relaxed),
        );
        result.insert(KEY, "balance_mismatch", self.balance_mismatch.load(Relaxed));
        result.insert(
            KEY,
            "representative_mismatch",
            self.representative_mismatch.load(Relaxed),
        );
        result.insert(KEY, "block_position", self.block_position.load(Relaxed));
        result.insert(
            KEY,
            "insufficient_work",
            self.insufficient_work.load(Relaxed),
        );
        result.insert(KEY, "conflict", self.conflict.load(Relaxed));

        for s in BlockSource::iter() {
            result.insert(
                "block_processor_source",
                s.into(),
                self.sources[s as usize].load(Relaxed),
            );
        }
    }
}
