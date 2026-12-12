use std::{
    collections::HashSet,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use crate::block_processing::UncheckedBlockReenqueuer;
use crate::bootstrap::bootstrapper::Bootstrapper;
use bitcoin::{Txid, hashes::Hash};
use fastcoin_bitcoin_spv::{
    BitcoinEvidence, BitcoinEvidenceProvider, BitcoinNetwork, BitcoinSpvConfig, BitcoinSpvVerifier,
    ElectrumProvider, FailoverBitcoinProvider, HeaderAcceptance, encode_candidate, genesis_hash,
    link_bytes_from_txid,
};
use rsnano_ledger::Ledger;
use rsnano_store_lmdb::BitcoinActiveTip;
use rsnano_store_lmdb::BitcoinEvidenceKey;
use rsnano_types::BlockHash;
use tokio::{
    runtime::Handle,
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

const MAX_PROVIDER_HEADER_BATCH: u32 = 2_000;
const PROVIDER_SYNC_INTERVAL: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_EVIDENCE_FETCHES: usize = 8;

/// Optional, in-process Electrum-compatible header source. All returned
/// headers are validated by the same local verifier used for P2P headers.
pub(crate) struct BitcoinProviderSync {
    network: BitcoinNetwork,
    provider: Arc<FailoverBitcoinProvider>,
    verifier: Arc<BitcoinSpvVerifier>,
    ledger: Arc<Ledger>,
    header_update_lock: Arc<Mutex<()>>,
    unchecked_reenqueuer: Arc<Mutex<UncheckedBlockReenqueuer>>,
    bootstrapper: Mutex<Option<Weak<Bootstrapper>>>,
    runtime: Mutex<Option<Handle>>,
    pending_evidence_fetches: Arc<Mutex<PendingEvidenceFetches>>,
    requested_evidence_dependencies: Arc<Mutex<HashSet<[u8; 32]>>>,
    evidence_fetch_slots: Arc<Semaphore>,
    cancellation: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl BitcoinProviderSync {
    pub(crate) fn new(
        config: &BitcoinSpvConfig,
        verifier: Arc<BitcoinSpvVerifier>,
        ledger: Arc<Ledger>,
        header_update_lock: Arc<Mutex<()>>,
        unchecked_reenqueuer: UncheckedBlockReenqueuer,
    ) -> anyhow::Result<Option<Self>> {
        let Some(provider) = create_provider(config)? else {
            return Ok(None);
        };

        Ok(Some(Self {
            network: config.network,
            provider,
            verifier,
            ledger,
            header_update_lock,
            unchecked_reenqueuer: Arc::new(Mutex::new(unchecked_reenqueuer)),
            bootstrapper: Mutex::new(None),
            runtime: Mutex::new(None),
            pending_evidence_fetches: Arc::new(Mutex::new(PendingEvidenceFetches::default())),
            requested_evidence_dependencies: Arc::new(Mutex::new(HashSet::new())),
            evidence_fetch_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_EVIDENCE_FETCHES)),
            cancellation: CancellationToken::new(),
            task: Mutex::new(None),
        }))
    }

    pub(crate) fn start(&self, runtime: &Handle) {
        let mut task = self.task.lock().unwrap();
        if task.is_some() {
            return;
        }
        *self.runtime.lock().unwrap() = Some(runtime.clone());
        let provider = self.provider.clone();
        let verifier = self.verifier.clone();
        let ledger = self.ledger.clone();
        let header_update_lock = self.header_update_lock.clone();
        let cancellation = self.cancellation.clone();
        let network = self.network;
        let bootstrapper = self.bootstrapper.lock().unwrap().clone();
        let requested_evidence_dependencies = self.requested_evidence_dependencies.clone();

        *task = Some(runtime.spawn(async move {
            loop {
                match provider.best_height(network).await {
                    Ok(best_height) => {
                        let next_height = match find_provider_fork(network, provider.as_ref(), &verifier, best_height).await {
                            Ok(height) => height,
                            Err(error) => {
                                tracing::warn!(%error, "Bitcoin SPV provider fork discovery failed");
                                best_height.saturating_add(1)
                            }
                        };
                        if next_height <= best_height && !cancellation.is_cancelled() {
                            if let Err(error) = sync_provider_batches(
                                network,
                                provider.clone(),
                                verifier.clone(),
                                ledger.clone(),
                                header_update_lock.clone(),
                                cancellation.clone(),
                                MAX_PROVIDER_HEADER_BATCH,
                                next_height,
                                best_height,
                            )
                            .await
                            {
                                tracing::warn!(%error, "Bitcoin SPV provider header sync failed");
                            }
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Bitcoin SPV provider height lookup failed");
                    }
                }

                // Claims may have obtained their candidate proof before the
                // local Bitcoin header chain reached the proof's inclusion
                // height. Reprocess blocked bootstrap blocks after each
                // provider sync pass so they can be checked against the now
                // updated local header chain.
                if let Some(bootstrapper) = bootstrapper.as_ref().and_then(Weak::upgrade) {
                    requeue_requested_evidence_dependencies(
                        &requested_evidence_dependencies,
                        |dependency| bootstrapper.unblock_dependency(dependency),
                    );
                }

                tokio::select! {
                    _ = cancellation.cancelled() => break,
                    _ = tokio::time::sleep(PROVIDER_SYNC_INTERVAL) => {}
                }
            }
        }));
    }

    pub(crate) fn set_bootstrapper(&self, bootstrapper: &Arc<Bootstrapper>) {
        *self.bootstrapper.lock().unwrap() = Some(Arc::downgrade(bootstrapper));
    }

    pub(crate) fn stop(&self) {
        self.cancellation.cancel();
        self.runtime.lock().unwrap().take();
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
    }

    /// Fetch a candidate transaction and proof using the optional direct SPV
    /// providers. The returned data remains untrusted until normal block
    /// processing validates it against the local verifier.
    pub(crate) fn request_evidence(
        &self,
        txid_bytes: [u8; 32],
        account_public_key: [u8; 32],
    ) -> bool {
        let Some(runtime) = self.runtime.lock().unwrap().clone() else {
            return false;
        };
        self.requested_evidence_dependencies
            .lock()
            .unwrap()
            .insert(txid_bytes);
        {
            let mut pending = self.pending_evidence_fetches.lock().unwrap();
            if !pending.begin(txid_bytes) {
                return false;
            }
        }

        let provider = self.provider.clone();
        let network = self.network;
        let ledger = self.ledger.clone();
        let unchecked_reenqueuer = self.unchecked_reenqueuer.clone();
        let bootstrapper = self.bootstrapper.lock().unwrap().clone();
        let pending_evidence_fetches = self.pending_evidence_fetches.clone();
        let evidence_fetch_slots = self.evidence_fetch_slots.clone();
        runtime.spawn(async move {
            let Ok(_permit) = evidence_fetch_slots.acquire_owned().await else {
                pending_evidence_fetches
                    .lock()
                    .unwrap()
                    .complete(&txid_bytes);
                return;
            };
            let txid = Txid::from_byte_array(txid_bytes);
            let result = async {
                let evidence = provider
                    .fetch_evidence(network, txid, account_public_key)
                    .await?;
                let payload = encode_provider_candidate(&evidence, network, txid)?;
                let key = BitcoinEvidenceKey {
                    bitcoin_genesis_hash: genesis_hash(network).to_byte_array(),
                    transaction_id: txid.to_byte_array(),
                };
                let store = &ledger.store.bitcoin_spv;
                let mut txn = ledger.store.begin_write();
                store.put_evidence(&mut txn, key, &payload)?;
                txn.commit();
                let dependency = BlockHash::from_bytes(link_bytes_from_txid(txid));
                unchecked_reenqueuer
                    .lock()
                    .unwrap()
                    .enqueue_blocks_with_dependency(dependency);
                if let Some(bootstrapper) = bootstrapper.as_ref().and_then(Weak::upgrade) {
                    bootstrapper.unblock_dependency(dependency);
                }
                anyhow::Ok(())
            }
            .await;
            if let Err(error) = result {
                tracing::debug!(
                    bitcoin_network = network.name(),
                    %txid,
                    %error,
                    "Bitcoin SPV provider evidence fetch failed"
                );
            }
            pending_evidence_fetches
                .lock()
                .unwrap()
                .complete(&txid_bytes);
        });
        true
    }
}

#[derive(Default)]
struct PendingEvidenceFetches {
    txids: HashSet<[u8; 32]>,
}

impl PendingEvidenceFetches {
    fn begin(&mut self, txid: [u8; 32]) -> bool {
        self.txids.insert(txid)
    }

    fn complete(&mut self, txid: &[u8; 32]) {
        self.txids.remove(txid);
    }
}

fn requeue_requested_evidence_dependencies(
    requested_dependencies: &Arc<Mutex<HashSet<[u8; 32]>>>,
    mut requeue: impl FnMut(BlockHash),
) {
    let dependencies = requested_dependencies.lock().unwrap().clone();
    for txid_bytes in dependencies {
        let txid = Txid::from_byte_array(txid_bytes);
        let dependency = BlockHash::from_bytes(link_bytes_from_txid(txid));
        requeue(dependency);
    }
}

fn create_provider(
    config: &BitcoinSpvConfig,
) -> anyhow::Result<Option<Arc<FailoverBitcoinProvider>>> {
    if config.provider_endpoints.is_empty() {
        return Ok(None);
    }

    let providers = config
        .provider_endpoints
        .iter()
        .map(|endpoint| {
            ElectrumProvider::new(endpoint.clone())
                .map(|provider| Arc::new(provider) as Arc<dyn BitcoinEvidenceProvider>)
                .map_err(|error| anyhow::anyhow!(error))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    Ok(Some(Arc::new(FailoverBitcoinProvider::new(providers))))
}

fn encode_provider_candidate(
    evidence: &BitcoinEvidence,
    network: BitcoinNetwork,
    txid: Txid,
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        evidence.network == network && evidence.transaction.claimed_txid == txid,
        "Bitcoin evidence provider returned evidence for a different network or transaction"
    );
    Ok(encode_candidate(evidence)?)
}

/// Find a known local ancestor of the provider's advertised chain. Probes
/// exponentially backwards from the shorter tip, so deep reorganizations do
/// not require downloading the entire active chain merely to find the fork.
async fn find_provider_fork(
    network: BitcoinNetwork,
    provider: &dyn BitcoinEvidenceProvider,
    verifier: &BitcoinSpvVerifier,
    best_height: u32,
) -> anyhow::Result<u32> {
    let local_tip = verifier.tip_height();
    let mut probe = local_tip.min(best_height);
    let mut distance = 1u32;
    loop {
        let remote = provider.fetch_header(network, probe).await?;
        if verifier.header_hash_bytes(&remote)?
            == verifier.active_hash_bytes(probe).unwrap_or_default()
        {
            return Ok(probe.saturating_add(1));
        }
        if probe == 0 {
            anyhow::bail!("provider chain does not share the configured Bitcoin genesis");
        }
        probe = probe.saturating_sub(distance);
        distance = distance.saturating_mul(2);
    }
}

async fn sync_provider_batches(
    network: BitcoinNetwork,
    provider: Arc<FailoverBitcoinProvider>,
    verifier: Arc<BitcoinSpvVerifier>,
    ledger: Arc<Ledger>,
    header_update_lock: Arc<Mutex<()>>,
    cancellation: CancellationToken,
    batch_limit: u32,
    mut start_height: u32,
    best_height: u32,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        batch_limit > 0,
        "Bitcoin provider batch limit must be positive"
    );
    let mut fetches: JoinSet<(
        u32,
        u32,
        Result<Vec<[u8; 80]>, fastcoin_bitcoin_spv::BitcoinProviderError>,
    )> = JoinSet::new();

    while start_height <= best_height && !cancellation.is_cancelled() {
        let (batch_start, count, headers) = if fetches.is_empty() {
            let count = provider_batch_count(start_height, best_height, batch_limit);
            let headers = provider.fetch_headers(network, start_height, count).await?;
            (start_height, count, headers)
        } else {
            let (batch_start, count, headers) = fetches
                .join_next()
                .await
                .expect("non-empty header fetch set")?;
            (batch_start, count, headers?)
        };
        let last_height = batch_start
            .checked_add(count - 1)
            .ok_or_else(|| anyhow::anyhow!("Bitcoin provider batch height overflow"))?;
        let next_start = (last_height < best_height).then(|| last_height + 1);

        // Fetch the next batch while this one is validated and written to LMDB.
        if let Some(next_start) = next_start.filter(|_| !cancellation.is_cancelled()) {
            let next_count = provider_batch_count(next_start, best_height, batch_limit);
            spawn_provider_header_batch(
                &mut fetches,
                provider.clone(),
                network,
                next_start,
                next_count,
            );
            start_height = next_start;
        }

        let apply_verifier = verifier.clone();
        let apply_ledger = ledger.clone();
        let apply_header_update_lock = header_update_lock.clone();
        let apply_cancellation = cancellation.clone();
        tokio::task::spawn_blocking(move || {
            apply_provider_headers(
                &apply_verifier,
                &apply_ledger,
                &apply_header_update_lock,
                &apply_cancellation,
                count,
                headers,
            )
        })
        .await??;

        if next_start.is_none() || cancellation.is_cancelled() {
            break;
        }
    }
    Ok(())
}

fn provider_batch_count(start_height: u32, best_height: u32, batch_limit: u32) -> u32 {
    best_height
        .saturating_sub(start_height)
        .saturating_add(1)
        .min(batch_limit)
}

fn spawn_provider_header_batch(
    fetches: &mut JoinSet<(
        u32,
        u32,
        Result<Vec<[u8; 80]>, fastcoin_bitcoin_spv::BitcoinProviderError>,
    )>,
    provider: Arc<FailoverBitcoinProvider>,
    network: BitcoinNetwork,
    start_height: u32,
    count: u32,
) {
    fetches.spawn(async move {
        let headers = provider.fetch_headers(network, start_height, count).await;
        (start_height, count, headers)
    });
}

fn apply_provider_headers(
    verifier: &BitcoinSpvVerifier,
    ledger: &Ledger,
    header_update_lock: &Mutex<()>,
    cancellation: &CancellationToken,
    count: u32,
    headers: Vec<[u8; 80]>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        headers.len() == count as usize,
        "Bitcoin provider returned {} headers for a requested batch of {count}",
        headers.len()
    );

    for raw_header in headers {
        let _update_guard = header_update_lock.lock().unwrap();
        if cancellation.is_cancelled() {
            break;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let staged = verifier.stage_header_record(&raw_header, now)?;
        if staged.acceptance() == &HeaderAcceptance::AlreadyKnown {
            continue;
        }
        persist_header(ledger, &staged, &raw_header)?;
        verifier.commit_staged_header(staged)?;
    }
    Ok(())
}

pub(crate) fn persist_header(
    ledger: &Ledger,
    staged: &fastcoin_bitcoin_spv::StagedBitcoinHeader,
    raw_header: &[u8],
) -> anyhow::Result<()> {
    let store = &ledger.store.bitcoin_spv;
    let mut txn = ledger.store.begin_write();
    store.put_header_record(&mut txn, &staged.hash(), raw_header)?;

    if let HeaderAcceptance::NewBestChain {
        fork_height,
        tip_height,
    } = staged.acceptance()
    {
        let old_tip = store.get_active_tip(&txn)?;
        if let Some(old_tip) = old_tip {
            let delete_from = fork_height.saturating_add(1);
            if delete_from <= old_tip.height {
                for height in delete_from..=old_tip.height {
                    store.delete_active_hash(&mut txn, height)?;
                }
            }
        } else {
            store.put_active_hash(&mut txn, 0, &staged.genesis_hash_bytes())?;
        }

        let insert_from = fork_height.saturating_add(1);
        if insert_from <= *tip_height {
            for height in insert_from..=*tip_height {
                let hash = staged.active_hash_bytes(height).ok_or_else(|| {
                    anyhow::anyhow!("Validated Bitcoin chain is missing active height {height}")
                })?;
                store.put_active_hash(&mut txn, height, &hash)?;
            }
        }
        store.put_active_tip(
            &mut txn,
            BitcoinActiveTip {
                height: *tip_height,
                block_hash: staged.tip_hash_bytes(),
                chain_work: staged.tip_chainwork(),
            },
        )?;
    }

    txn.commit();
    Ok(())
}

/// Persist an already locally validated contiguous active-chain extension in a
/// single LMDB transaction. The verifier keeps these provisional headers
/// hidden until this transaction commits.
pub(crate) fn persist_header_extension_batch(
    ledger: &Ledger,
    batch: &fastcoin_bitcoin_spv::ActiveHeaderExtensionBatch,
    raw_headers: &[[u8; 80]],
) -> anyhow::Result<()> {
    anyhow::ensure!(
        batch.entries.len() == raw_headers.len(),
        "validated Bitcoin header batch length does not match raw headers"
    );
    anyhow::ensure!(
        batch.base_height.checked_add(batch.entries.len() as u32) == Some(batch.tip_height),
        "validated Bitcoin header batch has a non-contiguous height range"
    );

    let store = &ledger.store.bitcoin_spv;
    let mut txn = ledger.store.env.try_begin_write()?;
    let stored_tip = store.get_active_tip(&txn)?;
    match stored_tip {
        Some(tip) => anyhow::ensure!(
            tip.height == batch.base_height && tip.block_hash == batch.base_hash,
            "Bitcoin active tip changed before header batch persistence"
        ),
        None => anyhow::ensure!(
            batch.base_height == 0 && batch.base_hash == batch.genesis_hash,
            "Bitcoin header batch does not start at the unstored genesis tip"
        ),
    }

    if batch.base_height == 0 {
        store.put_active_hash(&mut txn, 0, &batch.genesis_hash)?;
    }
    for (entry, raw_header) in batch.entries.iter().zip(raw_headers) {
        store.put_header_record(&mut txn, &entry.hash, raw_header)?;
        store.put_active_hash(&mut txn, entry.height, &entry.hash)?;
    }
    store.put_active_tip(
        &mut txn,
        BitcoinActiveTip {
            height: batch.tip_height,
            block_hash: batch.tip_hash,
            chain_work: batch.tip_chainwork,
        },
    )?;
    txn.try_commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, absolute, block,
        consensus::serialize, hashes::Hash, pow::CompactTarget, transaction,
    };
    use fastcoin_bitcoin_spv::{BitcoinTransaction, ClaimStatus, MerkleProof, decode_candidate};
    use tokio::sync::Notify;

    use super::*;

    fn config(endpoints: Vec<String>) -> BitcoinSpvConfig {
        BitcoinSpvConfig {
            network: BitcoinNetwork::Regtest,
            minimum_confirmations: 1,
            provider_endpoints: endpoints,
        }
    }

    struct FakeHeaderProvider {
        headers: Vec<[u8; 80]>,
        stall_at: Option<u32>,
        stall_started: Option<Arc<std::sync::atomic::AtomicBool>>,
        stalled_fetch_dropped: Option<Arc<std::sync::atomic::AtomicBool>>,
        observe_tip: Option<(Arc<Ledger>, Arc<std::sync::atomic::AtomicU32>, Arc<Notify>)>,
    }

    impl FakeHeaderProvider {
        fn new(headers: Vec<[u8; 80]>) -> Self {
            Self {
                headers,
                stall_at: None,
                stall_started: None,
                stalled_fetch_dropped: None,
                observe_tip: None,
            }
        }
    }

    struct DropSignal(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl BitcoinEvidenceProvider for FakeHeaderProvider {
        async fn fetch_evidence(
            &self,
            _network: BitcoinNetwork,
            _txid: Txid,
            _account_public_key: [u8; 32],
        ) -> Result<BitcoinEvidence, fastcoin_bitcoin_spv::BitcoinProviderError> {
            Err(fastcoin_bitcoin_spv::BitcoinProviderError::Unavailable(
                "evidence is not used by this header test".to_owned(),
            ))
        }

        async fn fetch_headers(
            &self,
            _network: BitcoinNetwork,
            start_height: u32,
            count: u32,
        ) -> Result<Vec<[u8; 80]>, fastcoin_bitcoin_spv::BitcoinProviderError> {
            if start_height > 1 {
                if let Some((ledger, observed_tip, request_started)) = &self.observe_tip {
                    let txn = ledger.store.begin_read();
                    let tip = ledger
                        .store
                        .bitcoin_spv
                        .get_active_tip(&txn)
                        .unwrap()
                        .map(|tip| tip.height)
                        .unwrap_or(0);
                    observed_tip.store(tip, std::sync::atomic::Ordering::SeqCst);
                    request_started.notify_one();
                }
            }
            if self.stall_at == Some(start_height) {
                if let Some(started) = &self.stall_started {
                    started.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                let _drop_signal = self
                    .stalled_fetch_dropped
                    .as_ref()
                    .map(|flag| DropSignal(flag.clone()));
                std::future::pending::<()>().await;
            }
            let start = usize::try_from(start_height.saturating_sub(1)).unwrap();
            let end = start.saturating_add(count as usize);
            self.headers
                .get(start..end)
                .map(<[_]>::to_vec)
                .ok_or_else(|| {
                    fastcoin_bitcoin_spv::BitcoinProviderError::Malformed(
                        "requested fake header range is unavailable".to_owned(),
                    )
                })
        }
    }

    fn mine_regtest_child(expect_valid_pow: bool) -> bitcoin::block::Header {
        const NOW: u64 = 2_000_000_000;
        let verifier = BitcoinSpvVerifier::new(config(Vec::new())).unwrap();
        let mut header = block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: verifier.genesis_hash(),
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time: 1_296_688_603,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };

        for nonce in 0..u32::MAX {
            header.nonce = nonce;
            let raw_header = serialize(&header);
            let is_valid_pow = match verifier.stage_header_record(&raw_header, NOW) {
                Ok(_) => true,
                Err(fastcoin_bitcoin_spv::HeaderChainError::InvalidProofOfWork) => false,
                Err(error) => panic!("unexpected regtest header error: {error}"),
            };
            if is_valid_pow == expect_valid_pow {
                return header;
            }
        }
        panic!("could not find regtest header with the requested proof-of-work state")
    }

    fn mine_regtest_header(previous: bitcoin::BlockHash, time: u32) -> bitcoin::block::Header {
        let mut header = block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: previous,
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        while header.validate_pow(header.bits.into()).is_err() {
            header.nonce += 1;
        }
        header
    }

    #[test]
    fn no_provider_endpoints_leave_provider_sync_disabled() {
        let config = config(Vec::new());
        let verifier = Arc::new(BitcoinSpvVerifier::new(config.clone()).unwrap());
        let sync = BitcoinProviderSync::new(
            &config,
            verifier,
            Arc::new(Ledger::new_null()),
            Arc::new(Mutex::new(())),
            UncheckedBlockReenqueuer::new_null(),
        )
        .unwrap();

        assert!(sync.is_none());
    }

    #[test]
    fn configured_provider_is_created_without_connecting_during_startup() {
        let config = config(vec!["tcp://127.0.0.1:50001".to_owned()]);

        assert!(create_provider(&config).unwrap().is_some());
    }

    #[test]
    fn provider_candidate_still_requires_local_spv_verification() {
        let transaction = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let txid = transaction.compute_txid();
        let evidence = BitcoinEvidence {
            network: BitcoinNetwork::Regtest,
            transaction: BitcoinTransaction {
                claimed_txid: txid,
                raw_transaction: serialize(&transaction),
            },
            merkle_proof: MerkleProof {
                block_height: 0,
                block_hash: genesis_hash(BitcoinNetwork::Regtest),
                position: 0,
                branch: Vec::new(),
            },
        };
        let payload = encode_provider_candidate(&evidence, BitcoinNetwork::Regtest, txid).unwrap();
        let candidate = decode_candidate(&payload).unwrap();
        let verifier = BitcoinSpvVerifier::new(config(Vec::new())).unwrap();

        assert!(matches!(
            verifier.verify_claim(&candidate, &[0x42; 32]),
            ClaimStatus::Invalid(_)
        ));
        assert!(encode_provider_candidate(&evidence, BitcoinNetwork::Mainnet, txid).is_err());
    }

    #[tokio::test]
    async fn provider_header_is_locally_validated_and_persisted_as_active() {
        let header = mine_regtest_child(true);
        let raw_header: [u8; 80] = serialize(&header).try_into().unwrap();
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(
            FakeHeaderProvider::new(vec![raw_header]),
        )]));
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let ledger = Arc::new(Ledger::new_null());

        sync_provider_batches(
            BitcoinNetwork::Regtest,
            provider,
            verifier.clone(),
            ledger.clone(),
            Arc::new(Mutex::new(())),
            CancellationToken::new(),
            MAX_PROVIDER_HEADER_BATCH,
            1,
            1,
        )
        .await
        .unwrap();

        assert_eq!(verifier.tip_height(), 1);
        let header_hash = header.block_hash().to_byte_array();
        assert_eq!(verifier.active_hash_bytes(1), Some(header_hash));

        let txn = ledger.store.begin_read();
        let store = &ledger.store.bitcoin_spv;
        let active_tip = store.get_active_tip(&txn).unwrap().unwrap();
        assert_eq!(active_tip.height, 1);
        assert_eq!(active_tip.block_hash, header_hash);
        assert_eq!(
            store.get_active_hash(&txn, 0).unwrap(),
            Some(genesis_hash(BitcoinNetwork::Regtest).to_byte_array())
        );
        assert_eq!(store.get_active_hash(&txn, 1).unwrap(), Some(header_hash));
        assert_eq!(
            store.get_header_record(&txn, &header_hash).unwrap(),
            Some(raw_header.as_slice())
        );
    }

    #[test]
    fn peer_header_batch_is_persisted_as_one_active_extension() {
        const NOW: u64 = 2_000_000_000;
        let first = mine_regtest_child(true);
        let second = mine_regtest_header(first.block_hash(), first.time + 600);
        let raw_headers = [first, second]
            .into_iter()
            .map(|header| serialize(&header).try_into().unwrap())
            .collect::<Vec<[u8; 80]>>();
        let verifier = BitcoinSpvVerifier::new(config(Vec::new())).unwrap();
        let ledger = Ledger::new_null();

        let persisted = verifier
            .with_active_extension_batch(&raw_headers, NOW, |batch| {
                persist_header_extension_batch(&ledger, batch, &raw_headers)
            })
            .unwrap()
            .unwrap()
            .unwrap();

        assert_eq!(persisted, ());
        assert_eq!(verifier.tip_height(), 2);
        let txn = ledger.store.begin_read();
        let store = &ledger.store.bitcoin_spv;
        let active_tip = store.get_active_tip(&txn).unwrap().unwrap();
        assert_eq!(active_tip.height, 2);
        assert_eq!(active_tip.block_hash, second.block_hash().to_byte_array());
        assert_eq!(
            store.get_active_hash(&txn, 0).unwrap(),
            Some(genesis_hash(BitcoinNetwork::Regtest).to_byte_array())
        );
        assert_eq!(
            store.get_active_hash(&txn, 1).unwrap(),
            Some(first.block_hash().to_byte_array())
        );
        assert_eq!(
            store.get_active_hash(&txn, 2).unwrap(),
            Some(second.block_hash().to_byte_array())
        );
        assert_eq!(
            store
                .get_header_record(&txn, &first.block_hash().to_byte_array())
                .unwrap(),
            Some(raw_headers[0].as_slice())
        );
        assert_eq!(
            store
                .get_header_record(&txn, &second.block_hash().to_byte_array())
                .unwrap(),
            Some(raw_headers[1].as_slice())
        );
    }

    #[tokio::test]
    async fn next_header_batch_is_requested_before_current_batch_is_applied() {
        let first = mine_regtest_child(true);
        let second = mine_regtest_header(first.block_hash(), first.time + 600);
        let headers = [first, second]
            .into_iter()
            .map(|header| serialize(&header).try_into().unwrap())
            .collect();
        let ledger = Arc::new(Ledger::new_null());
        let observed_tip = Arc::new(std::sync::atomic::AtomicU32::new(u32::MAX));
        let request_started = Arc::new(Notify::new());
        let mut fake_provider = FakeHeaderProvider::new(headers);
        fake_provider.observe_tip = Some((
            ledger.clone(),
            observed_tip.clone(),
            request_started.clone(),
        ));
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(fake_provider)]));
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let header_update_lock = Arc::new(Mutex::new(()));
        let (lock_held_tx, lock_held_rx) = tokio::sync::oneshot::channel();
        let (release_lock_tx, release_lock_rx) = std::sync::mpsc::channel();
        let lock_holder = {
            let header_update_lock = header_update_lock.clone();
            std::thread::spawn(move || {
                let _guard = header_update_lock.lock().unwrap();
                let _ = lock_held_tx.send(());
                // Release even if a regression blocks the current-thread runtime.
                let _ = release_lock_rx.recv_timeout(Duration::from_secs(3));
            })
        };
        lock_held_rx.await.unwrap();

        let sync = tokio::spawn(sync_provider_batches(
            BitcoinNetwork::Regtest,
            provider,
            verifier.clone(),
            ledger.clone(),
            header_update_lock.clone(),
            CancellationToken::new(),
            1,
            1,
            2,
        ));
        tokio::time::timeout(Duration::from_secs(2), request_started.notified())
            .await
            .expect("second provider request should start while header application is blocked");
        release_lock_tx.send(()).unwrap();
        lock_holder.join().unwrap();
        sync.await.unwrap().unwrap();

        assert_eq!(
            observed_tip.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the second request should start before the first header is persisted"
        );
        assert_eq!(verifier.tip_height(), 2);
        let txn = ledger.store.begin_read();
        let active_tip = ledger
            .store
            .bitcoin_spv
            .get_active_tip(&txn)
            .unwrap()
            .unwrap();
        assert_eq!(active_tip.height, 2);
        assert_eq!(
            ledger.store.bitcoin_spv.get_active_hash(&txn, 2).unwrap(),
            Some(second.block_hash().to_byte_array())
        );
    }

    #[tokio::test]
    async fn aborting_header_sync_drops_pending_provider_fetch() {
        let header = mine_regtest_child(true);
        let raw_header: [u8; 80] = serialize(&header).try_into().unwrap();
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fake_provider = FakeHeaderProvider {
            stall_at: Some(2),
            stall_started: Some(started.clone()),
            stalled_fetch_dropped: Some(dropped.clone()),
            ..FakeHeaderProvider::new(vec![raw_header, raw_header])
        };
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(fake_provider)]));
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let ledger = Arc::new(Ledger::new_null());
        let cancellation = CancellationToken::new();
        let sync = tokio::spawn(sync_provider_batches(
            BitcoinNetwork::Regtest,
            provider,
            verifier,
            ledger,
            Arc::new(Mutex::new(())),
            cancellation.clone(),
            1,
            1,
            2,
        ));

        tokio::time::timeout(Duration::from_secs(2), async {
            while !started.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("second provider request should start");
        cancellation.cancel();
        sync.abort();
        let _ = sync.await;

        tokio::time::timeout(Duration::from_secs(2), async {
            while !dropped.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("dropping header sync should abort its pending request");
    }

    #[tokio::test]
    async fn invalid_provider_header_does_not_advance_or_persist_chain_tip() {
        let header = mine_regtest_child(false);
        let raw_header: [u8; 80] = serialize(&header).try_into().unwrap();
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(
            FakeHeaderProvider::new(vec![raw_header]),
        )]));
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let ledger = Arc::new(Ledger::new_null());

        let result = sync_provider_batches(
            BitcoinNetwork::Regtest,
            provider,
            verifier.clone(),
            ledger.clone(),
            Arc::new(Mutex::new(())),
            CancellationToken::new(),
            MAX_PROVIDER_HEADER_BATCH,
            1,
            1,
        )
        .await;

        assert!(matches!(
            result
                .unwrap_err()
                .downcast_ref::<fastcoin_bitcoin_spv::HeaderChainError>(),
            Some(fastcoin_bitcoin_spv::HeaderChainError::InvalidProofOfWork)
        ));
        assert_eq!(verifier.tip_height(), 0);
        assert_eq!(verifier.active_hash_bytes(1), None);

        let txn = ledger.store.begin_read();
        let store = &ledger.store.bitcoin_spv;
        assert_eq!(store.get_active_tip(&txn).unwrap(), None);
        assert_eq!(store.get_active_hash(&txn, 0).unwrap(), None);
        assert_eq!(store.get_active_hash(&txn, 1).unwrap(), None);
        assert_eq!(
            store
                .get_header_record(&txn, &header.block_hash().to_byte_array())
                .unwrap(),
            None
        );
    }

    #[test]
    fn pending_fetches_admit_more_claims_than_the_concurrency_limit() {
        let mut pending = PendingEvidenceFetches::default();
        for index in 0..(MAX_CONCURRENT_EVIDENCE_FETCHES + 5) {
            let mut txid = [0; 32];
            txid[0] = index as u8;
            assert!(pending.begin(txid), "new txid {index} was dropped");
        }
        assert_eq!(pending.txids.len(), MAX_CONCURRENT_EVIDENCE_FETCHES + 5);

        let mut duplicate = [0; 32];
        duplicate[0] = 1;
        assert!(!pending.begin(duplicate));
        pending.complete(&duplicate);
        assert!(pending.begin(duplicate));
    }

    #[test]
    fn header_sync_requeues_all_requested_claim_dependencies() {
        let requested = Arc::new(Mutex::new(HashSet::new()));
        let first_txid = Txid::from_byte_array([1; 32]);
        let second_txid = Txid::from_byte_array([2; 32]);
        requested
            .lock()
            .unwrap()
            .extend([first_txid.to_byte_array(), second_txid.to_byte_array()]);
        let mut requeued = HashSet::new();

        requeue_requested_evidence_dependencies(&requested, |dependency| {
            requeued.insert(dependency);
        });

        assert_eq!(requeued.len(), 2);
        assert!(requeued.contains(&BlockHash::from_bytes(link_bytes_from_txid(first_txid))));
        assert!(requeued.contains(&BlockHash::from_bytes(link_bytes_from_txid(second_txid))));
    }
}
