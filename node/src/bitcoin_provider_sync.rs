use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crate::block_processing::UncheckedBlockReenqueuer;
use crate::bootstrap::bootstrapper::Bootstrapper;
use bitcoin::{Txid, hashes::Hash};
use fastcoin_bitcoin_spv::{
    BitcoinAccountHistory, BitcoinEvidence, BitcoinEvidenceProvider, BitcoinNetwork,
    BitcoinProviderError, BitcoinSpvConfig, BitcoinSpvVerifier, FailoverBitcoinProvider,
    HeaderAcceptance, HeaderChainError, ProviderHeaderBatch, encode_candidate, genesis_hash,
    link_bytes_from_txid, verify_claim_outputs,
};
use rsnano_ledger::Ledger;
use rsnano_store_lmdb::{
    BitcoinActiveTip, BitcoinCandidate, BitcoinCandidateKey, BitcoinEvidenceKey,
};
use rsnano_types::BlockHash;
use tokio::{
    runtime::Handle,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

const MAX_PROVIDER_HEADER_BATCH: u32 = 2_000;
const MAX_CONCURRENT_PROVIDER_HEADER_FETCHES: usize = 4;
const PROVIDER_SYNC_INTERVAL: Duration = Duration::from_secs(30);
const PROVIDER_DISCOVERY_INTERVAL: Duration = Duration::from_secs(15 * 60);
const MAX_CONCURRENT_EVIDENCE_FETCHES: usize = 8;
const MAX_TRACKED_EVIDENCE_DEPENDENCIES: usize = 65_536;
const EVIDENCE_DEPENDENCY_TTL: Duration = Duration::from_secs(30 * 60);

fn publish_sync_status(synchronized: &AtomicBool, cancellation: &CancellationToken, ready: bool) {
    synchronized.store(ready && !cancellation.is_cancelled(), Ordering::Relaxed);
    if cancellation.is_cancelled() {
        synchronized.store(false, Ordering::Relaxed);
    }
}

fn provider_tip_matches_active_chain(
    verifier: &BitcoinSpvVerifier,
    height: u32,
    raw_header: &[u8],
) -> bool {
    verifier
        .header_hash_bytes(raw_header)
        .ok()
        .is_some_and(|remote_hash| verifier.active_hash_bytes(height) == Some(remote_hash))
}

/// Optional, in-process Electrum-compatible header source. All returned
/// headers are validated by the same local verifier used for P2P headers.
pub(crate) struct BitcoinProviderSync {
    network: BitcoinNetwork,
    provider_discovery_enabled: bool,
    provider: Arc<FailoverBitcoinProvider>,
    header_providers: Arc<Vec<Arc<FailoverBitcoinProvider>>>,
    verifier: Arc<BitcoinSpvVerifier>,
    ledger: Arc<Ledger>,
    header_update_lock: Arc<Mutex<()>>,
    unchecked_reenqueuer: Arc<Mutex<UncheckedBlockReenqueuer>>,
    bootstrapper: Mutex<Option<Weak<Bootstrapper>>>,
    runtime: Mutex<Option<Handle>>,
    pending_evidence_fetches: Arc<Mutex<PendingEvidenceFetches>>,
    requested_evidence_dependencies: Arc<Mutex<RequestedEvidenceDependencies>>,
    evidence_fetch_slots: Arc<Semaphore>,
    synchronized: Arc<AtomicBool>,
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
        Ok(Some(Self::with_provider(
            config,
            verifier,
            ledger,
            header_update_lock,
            unchecked_reenqueuer,
            provider,
        )))
    }

    fn with_provider(
        config: &BitcoinSpvConfig,
        verifier: Arc<BitcoinSpvVerifier>,
        ledger: Arc<Ledger>,
        header_update_lock: Arc<Mutex<()>>,
        unchecked_reenqueuer: UncheckedBlockReenqueuer,
        provider: Arc<FailoverBitcoinProvider>,
    ) -> Self {
        let header_providers = Arc::new(vec![
            provider.clone();
            MAX_CONCURRENT_PROVIDER_HEADER_FETCHES
        ]);

        Self {
            network: config.network,
            provider_discovery_enabled: config.discover_providers,
            provider,
            header_providers,
            verifier,
            ledger,
            header_update_lock,
            unchecked_reenqueuer: Arc::new(Mutex::new(unchecked_reenqueuer)),
            bootstrapper: Mutex::new(None),
            runtime: Mutex::new(None),
            pending_evidence_fetches: Arc::new(Mutex::new(PendingEvidenceFetches::default())),
            requested_evidence_dependencies: Arc::new(Mutex::new(
                RequestedEvidenceDependencies::default(),
            )),
            evidence_fetch_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_EVIDENCE_FETCHES)),
            synchronized: Arc::new(AtomicBool::new(false)),
            cancellation: CancellationToken::new(),
            task: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn new_with_provider_for_test(
        config: &BitcoinSpvConfig,
        verifier: Arc<BitcoinSpvVerifier>,
        ledger: Arc<Ledger>,
        header_update_lock: Arc<Mutex<()>>,
        unchecked_reenqueuer: UncheckedBlockReenqueuer,
        provider: Arc<FailoverBitcoinProvider>,
    ) -> Self {
        Self::with_provider(
            config,
            verifier,
            ledger,
            header_update_lock,
            unchecked_reenqueuer,
            provider,
        )
    }

    pub(crate) fn start(&self, runtime: &Handle) {
        let mut task = self.task.lock().unwrap();
        if task.is_some() {
            return;
        }
        *self.runtime.lock().unwrap() = Some(runtime.clone());
        let provider = self.provider.clone();
        let header_providers = self.header_providers.clone();
        let verifier = self.verifier.clone();
        let ledger = self.ledger.clone();
        let header_update_lock = self.header_update_lock.clone();
        let cancellation = self.cancellation.clone();
        let network = self.network;
        let unchecked_reenqueuer = self.unchecked_reenqueuer.clone();
        let bootstrapper = self.bootstrapper.lock().unwrap().clone();
        let requested_evidence_dependencies = self.requested_evidence_dependencies.clone();
        let discover_providers = self.provider_discovery_enabled;
        let synchronized = self.synchronized.clone();

        *task = Some(runtime.spawn(async move {
            let mut next_discovery = Instant::now();
            loop {
                let discovery_task = if discover_providers && Instant::now() >= next_discovery {
                    let provider = provider.clone();
                    let cancellation = cancellation.clone();
                    Some(tokio::spawn(async move {
                        tokio::select! {
                            _ = cancellation.cancelled() => None,
                            result = provider.discover_peers(network) => Some(result),
                        }
                    }))
                } else {
                    None
                };
                sync_provider_pass(
                    network,
                    provider.clone(),
                    header_providers.clone(),
                    verifier.clone(),
                    ledger.clone(),
                    header_update_lock.clone(),
                    cancellation.clone(),
                    synchronized.clone(),
                )
                .await;

                // Discover concurrently with the header pass. The shared
                // provider pool makes validated peers available to batches
                // that have not been fetched yet, without waiting on discovery
                // before starting the initial sync.
                if let Some(discovery_task) = discovery_task {
                    match discovery_task.await {
                        Ok(Some(Ok(count))) if count > 0 => {
                            tracing::info!(
                                discovered = count,
                                "Electrum provider discovery completed"
                            )
                        }
                        Ok(Some(Ok(_))) => {
                            tracing::debug!("Electrum provider discovery found no new peers")
                        }
                        Ok(Some(Err(error))) => {
                            tracing::debug!(%error, "Electrum provider discovery failed")
                        }
                        Ok(None) => {}
                        Err(error) => {
                            tracing::warn!(%error, "Electrum provider discovery task failed")
                        }
                    }
                    if !cancellation.is_cancelled() {
                        for health in provider.health_snapshot() {
                            tracing::debug!(
                                endpoint = ?health.endpoint,
                                discovered = health.discovered,
                                height_latency_ms = ?health.height_latency_ms,
                                header_latency_ms = ?health.header_latency_ms,
                                evidence_latency_ms = ?health.evidence_latency_ms,
                                consecutive_failures = health.consecutive_failures,
                                cooldown_remaining_seconds = ?health.cooldown_remaining_seconds,
                                "Electrum provider health"
                            );
                        }
                    }
                    next_discovery = Instant::now() + PROVIDER_DISCOVERY_INTERVAL;
                }

                // Claims may have obtained their candidate proof before the
                // local Bitcoin header chain reached the proof's inclusion
                // height. Reprocess blocked bootstrap blocks after each
                // provider sync pass so they can be checked against the now
                // updated local header chain.
                if let Some(bootstrapper) = bootstrapper.as_ref().and_then(Weak::upgrade) {
                    requeue_requested_evidence_dependencies(
                        &requested_evidence_dependencies,
                        Instant::now(),
                        |dependency| {
                            bootstrapper.unblock_dependency(dependency);
                            unchecked_reenqueuer
                                .lock()
                                .unwrap()
                                .enqueue_blocks_with_dependency(dependency);
                        },
                    );
                } else {
                    requeue_requested_evidence_dependencies(
                        &requested_evidence_dependencies,
                        Instant::now(),
                        |dependency| {
                            unchecked_reenqueuer
                                .lock()
                                .unwrap()
                                .enqueue_blocks_with_dependency(dependency);
                        },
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

    pub(crate) fn is_synchronized(&self) -> bool {
        !self.cancellation.is_cancelled() && self.synchronized.load(Ordering::Relaxed)
    }

    pub(crate) fn stop(&self) {
        self.cancellation.cancel();
        self.synchronized.store(false, Ordering::Relaxed);
        self.runtime.lock().unwrap().take();
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
    }

    /// Search configured Electrum providers for transactions paying to either
    /// burn script for an account. This runs from an RPC blocking worker, so it
    /// can wait on the node's async provider pool without blocking a Tokio I/O
    /// thread.
    pub(crate) fn fetch_account_history(
        &self,
        account_public_key: [u8; 32],
    ) -> Result<BitcoinAccountHistory, BitcoinProviderError> {
        let runtime = self
            .runtime
            .lock()
            .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?
            .clone()
            .ok_or_else(|| {
                BitcoinProviderError::Unavailable("Bitcoin provider sync is not running".to_owned())
            })?;
        runtime.block_on(
            self.provider
                .fetch_account_history(self.network, account_public_key),
        )
    }

    /// Fetch locally untrusted evidence for one discovered transaction. The
    /// caller must verify it against the local header chain before reporting it
    /// as mature or claimable.
    pub(crate) fn fetch_evidence(
        &self,
        txid: Txid,
        account_public_key: [u8; 32],
    ) -> Result<BitcoinEvidence, BitcoinProviderError> {
        let runtime = self
            .runtime
            .lock()
            .map_err(|error| BitcoinProviderError::Unavailable(error.to_string()))?
            .clone()
            .ok_or_else(|| {
                BitcoinProviderError::Unavailable("Bitcoin provider sync is not running".to_owned())
            })?;
        runtime.block_on(
            self.provider
                .fetch_evidence(self.network, txid, account_public_key),
        )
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
        let now = Instant::now();
        self.requested_evidence_dependencies
            .lock()
            .unwrap()
            .track(txid_bytes, now);
        let Some(permit) = reserve_evidence_fetch(
            &self.pending_evidence_fetches,
            &self.evidence_fetch_slots,
            txid_bytes,
        ) else {
            return false;
        };

        let provider = self.provider.clone();
        let network = self.network;
        let ledger = self.ledger.clone();
        let unchecked_reenqueuer = self.unchecked_reenqueuer.clone();
        let bootstrapper = self.bootstrapper.lock().unwrap().clone();
        let pending_evidence_fetches = self.pending_evidence_fetches.clone();
        let cancellation = self.cancellation.clone();
        runtime.spawn(async move {
            let _permit = permit;
            let fetched = tokio::select! {
                _ = cancellation.cancelled() => None,
                result = provider.fetch_evidence(network, Txid::from_byte_array(txid_bytes), account_public_key) => Some(result),
            };
            let Some(fetched) = fetched else {
                pending_evidence_fetches
                    .lock()
                    .unwrap()
                    .complete(&txid_bytes);
                return;
            };
            if cancellation.is_cancelled() {
                pending_evidence_fetches
                    .lock()
                    .unwrap()
                    .complete(&txid_bytes);
                return;
            }
            let txid = Txid::from_byte_array(txid_bytes);
            let result = async {
                let evidence = fetched?;
                let payload = encode_provider_candidate(
                    &evidence,
                    network,
                    txid,
                    account_public_key,
                )?;
                let key = BitcoinEvidenceKey {
                    bitcoin_genesis_hash: genesis_hash(network).to_byte_array(),
                    transaction_id: txid.to_byte_array(),
                };
                let store = &ledger.store.bitcoin_spv;
                let mut txn = ledger.store.begin_write();
                store.put_evidence(&mut txn, key, &payload)?;
                let candidate_key = BitcoinCandidateKey {
                    bitcoin_genesis_hash: key.bitcoin_genesis_hash,
                    account: account_public_key,
                    transaction_id: key.transaction_id,
                };
                let announcement = store
                    .get_candidate(&txn, candidate_key)
                    .ok()
                    .flatten()
                    .map(|candidate| candidate.account_announcement)
                    .unwrap_or_default();
                let _ = store.put_candidate(
                    &mut txn,
                    candidate_key,
                    &BitcoinCandidate {
                        raw_transaction: evidence.transaction.raw_transaction.clone(),
                        account_announcement: announcement,
                    },
                );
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

fn reserve_evidence_fetch(
    pending: &Arc<Mutex<PendingEvidenceFetches>>,
    slots: &Arc<Semaphore>,
    txid: [u8; 32],
) -> Option<OwnedSemaphorePermit> {
    let mut pending = pending.lock().unwrap();
    if !pending.begin(txid) {
        return None;
    }

    match slots.clone().try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(_) => {
            pending.complete(&txid);
            None
        }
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
    requested_dependencies: &Arc<Mutex<RequestedEvidenceDependencies>>,
    now: Instant,
    mut requeue: impl FnMut(BlockHash),
) {
    let dependencies = requested_dependencies.lock().unwrap().active(now);
    for txid_bytes in dependencies {
        let txid = Txid::from_byte_array(txid_bytes);
        let dependency = BlockHash::from_bytes(link_bytes_from_txid(txid));
        requeue(dependency);
    }
}

#[derive(Default)]
struct RequestedEvidenceDependencies {
    txids: HashSet<[u8; 32]>,
    insertion_order: VecDeque<([u8; 32], Instant)>,
}

impl RequestedEvidenceDependencies {
    fn track(&mut self, txid: [u8; 32], now: Instant) {
        self.prune_expired(now);
        if self.txids.contains(&txid) {
            return;
        }

        while self.txids.len() >= MAX_TRACKED_EVIDENCE_DEPENDENCIES {
            self.evict_oldest();
        }
        self.txids.insert(txid);
        self.insertion_order.push_back((txid, now));
    }

    fn active(&mut self, now: Instant) -> Vec<[u8; 32]> {
        self.prune_expired(now);
        self.insertion_order.iter().map(|(txid, _)| *txid).collect()
    }

    fn prune_expired(&mut self, now: Instant) {
        while let Some((txid, inserted_at)) = self.insertion_order.front().copied() {
            if now.saturating_duration_since(inserted_at) < EVIDENCE_DEPENDENCY_TTL {
                break;
            }
            self.insertion_order.pop_front();
            self.txids.remove(&txid);
        }
    }

    fn evict_oldest(&mut self) {
        if let Some((txid, _)) = self.insertion_order.pop_front() {
            self.txids.remove(&txid);
            tracing::warn!("Evicted oldest tracked Bitcoin evidence dependency at capacity");
        }
    }
}

fn create_provider(
    config: &BitcoinSpvConfig,
) -> anyhow::Result<Option<Arc<FailoverBitcoinProvider>>> {
    if config.provider_endpoints.is_empty() {
        return Ok(None);
    }

    Ok(Some(create_failover_provider(
        &config.provider_endpoints,
        config.use_discovered_providers_for_evidence,
    )?))
}

/// Create independent Electrum client sets for concurrent header fetches.
/// Lanes start at different providers in round-robin order, while retaining
/// the remaining endpoints as failover choices.
#[cfg(test)]
fn create_header_providers(
    config: &BitcoinSpvConfig,
) -> anyhow::Result<Vec<Arc<FailoverBitcoinProvider>>> {
    anyhow::ensure!(
        !config.provider_endpoints.is_empty(),
        "Bitcoin provider header endpoints must not be empty"
    );
    let provider = create_failover_provider(
        &config.provider_endpoints,
        config.use_discovered_providers_for_evidence,
    )?;
    Ok(vec![provider; MAX_CONCURRENT_PROVIDER_HEADER_FETCHES])
}

fn create_failover_provider(
    endpoints: &[String],
    use_discovered_for_evidence: bool,
) -> anyhow::Result<Arc<FailoverBitcoinProvider>> {
    Ok(Arc::new(FailoverBitcoinProvider::from_electrum_endpoints(
        endpoints,
        use_discovered_for_evidence,
    )?))
}

pub(crate) fn encode_provider_candidate(
    evidence: &BitcoinEvidence,
    network: BitcoinNetwork,
    txid: Txid,
    account_public_key: [u8; 32],
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        evidence.network == network && evidence.transaction.claimed_txid == txid,
        "Bitcoin evidence provider returned evidence for a different network or transaction"
    );
    let transaction = bitcoin::consensus::deserialize::<bitcoin::Transaction>(
        &evidence.transaction.raw_transaction,
    )?;
    anyhow::ensure!(
        transaction.compute_txid() == txid,
        "Bitcoin evidence provider returned a transaction with a different ID"
    );
    verify_claim_outputs(
        &transaction,
        &account_public_key,
        genesis_hash(network),
        txid,
    )?;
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
) -> anyhow::Result<(u32, Option<[u8; 32]>)> {
    let local_tip = verifier.tip_height();
    let mut probe = local_tip.min(best_height);
    let mut distance = 1u32;
    loop {
        let remote = provider.fetch_header(network, probe).await?;
        let remote_hash = verifier.header_hash_bytes(&remote)?;
        if Some(remote_hash) == verifier.active_hash_bytes(probe) {
            return Ok((
                probe.saturating_add(1),
                (probe == best_height).then_some(remote_hash),
            ));
        }
        if probe == 0 {
            anyhow::bail!("provider chain does not share the configured Bitcoin genesis");
        }
        probe = probe.saturating_sub(distance);
        distance = distance.saturating_mul(2);
    }
}

async fn sync_provider_pass(
    network: BitcoinNetwork,
    provider: Arc<FailoverBitcoinProvider>,
    header_providers: Arc<Vec<Arc<FailoverBitcoinProvider>>>,
    verifier: Arc<BitcoinSpvVerifier>,
    ledger: Arc<Ledger>,
    header_update_lock: Arc<Mutex<()>>,
    cancellation: CancellationToken,
    synchronized: Arc<AtomicBool>,
) {
    let best_height = match provider.best_height(network).await {
        Ok(height) => height,
        Err(error) => {
            publish_sync_status(&synchronized, &cancellation, false);
            tracing::warn!(%error, "Bitcoin SPV provider height lookup failed");
            return;
        }
    };

    let (next_height, fork_tip_hash) =
        match find_provider_fork(network, provider.as_ref(), &verifier, best_height).await {
            Ok(result) => result,
            Err(error) => {
                publish_sync_status(&synchronized, &cancellation, false);
                tracing::warn!(%error, "Bitcoin SPV provider fork discovery failed");
                return;
            }
        };

    if next_height <= best_height && !cancellation.is_cancelled() {
        synchronized.store(false, Ordering::Relaxed);
        if let Err(error) = sync_provider_batches(
            network,
            header_providers,
            verifier.clone(),
            ledger,
            header_update_lock,
            cancellation.clone(),
            MAX_PROVIDER_HEADER_BATCH,
            next_height,
            best_height,
        )
        .await
        {
            tracing::warn!(%error, "Bitcoin SPV provider header sync failed");
            publish_sync_status(&synchronized, &cancellation, false);
            return;
        }
    }

    let provider_tip_is_active = if cancellation.is_cancelled() {
        false
    } else if let Some(remote_hash) = fork_tip_hash {
        verifier.active_hash_bytes(best_height) == Some(remote_hash)
    } else {
        match provider.fetch_header(network, best_height).await {
            Ok(remote_tip) => {
                provider_tip_matches_active_chain(&verifier, best_height, &remote_tip)
            }
            Err(error) => {
                tracing::warn!(%error, "Bitcoin SPV provider tip check failed");
                false
            }
        }
    };
    publish_sync_status(&synchronized, &cancellation, provider_tip_is_active);
}

async fn sync_provider_batches(
    network: BitcoinNetwork,
    header_providers: Arc<Vec<Arc<FailoverBitcoinProvider>>>,
    verifier: Arc<BitcoinSpvVerifier>,
    ledger: Arc<Ledger>,
    header_update_lock: Arc<Mutex<()>>,
    cancellation: CancellationToken,
    batch_limit: u32,
    start_height: u32,
    best_height: u32,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        batch_limit > 0,
        "Bitcoin provider batch limit must be positive"
    );
    anyhow::ensure!(
        !header_providers.is_empty(),
        "Bitcoin provider header fetch lanes must not be empty"
    );
    let mut fetches: JoinSet<(
        u32,
        u32,
        Arc<FailoverBitcoinProvider>,
        Result<ProviderHeaderBatch, fastcoin_bitcoin_spv::BitcoinProviderError>,
    )> = JoinSet::new();

    let mut next_to_fetch = (start_height <= best_height).then_some(start_height);
    let mut next_to_apply = (start_height <= best_height).then_some(start_height);
    let mut next_lane = 0;
    let mut completed: BTreeMap<
        u32,
        (
            u32,
            Arc<FailoverBitcoinProvider>,
            Result<ProviderHeaderBatch, fastcoin_bitcoin_spv::BitcoinProviderError>,
        ),
    > = BTreeMap::new();

    while let Some(apply_height) = next_to_apply {
        if cancellation.is_cancelled() {
            break;
        }
        // Keep a small bounded window of ranges in flight. The provider may
        // return them out of order, so completed batches wait for their turn.
        while let Some(fetch_start) = next_to_fetch {
            if fetch_start > best_height
                || fetches.len() + completed.len() >= MAX_CONCURRENT_PROVIDER_HEADER_FETCHES
                || cancellation.is_cancelled()
            {
                break;
            }
            let count = provider_batch_count(fetch_start, best_height, batch_limit);
            let last_height = fetch_start
                .checked_add(count - 1)
                .ok_or_else(|| anyhow::anyhow!("Bitcoin provider batch height overflow"))?;
            next_to_fetch = (last_height < best_height).then(|| last_height + 1);
            let header_provider = header_providers[next_lane % header_providers.len()].clone();
            spawn_provider_header_batch(&mut fetches, header_provider, network, fetch_start, count);
            next_lane += 1;
        }

        if cancellation.is_cancelled() {
            break;
        }

        let (count, provider_pool, batch) =
            if let Some((count, provider, batch)) = completed.remove(&apply_height) {
                (count, provider, batch)
            } else {
                let (batch_start, count, provider, headers) = fetches
                    .join_next()
                    .await
                    .expect("a provider fetch is pending")?;
                completed.insert(batch_start, (count, provider, headers));
                continue;
            };
        let batch = batch?;
        apply_provider_batch_with_failover(
            network,
            apply_height,
            batch,
            count,
            provider_pool,
            verifier.clone(),
            ledger.clone(),
            header_update_lock.clone(),
            cancellation.clone(),
        )
        .await?;
        let last_height = apply_height
            .checked_add(count - 1)
            .ok_or_else(|| anyhow::anyhow!("Bitcoin provider batch height overflow"))?;
        next_to_apply = (last_height < best_height).then(|| last_height + 1);
    }
    Ok(())
}

async fn apply_provider_batch_with_failover(
    network: BitcoinNetwork,
    start_height: u32,
    mut batch: ProviderHeaderBatch,
    count: u32,
    provider_pool: Arc<FailoverBitcoinProvider>,
    verifier: Arc<BitcoinSpvVerifier>,
    ledger: Arc<Ledger>,
    header_update_lock: Arc<Mutex<()>>,
    cancellation: CancellationToken,
) -> anyhow::Result<()> {
    let attempts = provider_pool.health_snapshot().len().max(1);
    let mut excluded_endpoints = Vec::new();
    for attempt in 0..attempts {
        let source_endpoint = batch.source_endpoint.clone();
        let apply_verifier = verifier.clone();
        let apply_ledger = ledger.clone();
        let apply_header_update_lock = header_update_lock.clone();
        let apply_cancellation = cancellation.clone();
        let apply_pool = provider_pool.clone();
        let result = tokio::task::spawn_blocking(move || {
            apply_provider_headers(
                &apply_verifier,
                &apply_ledger,
                &apply_header_update_lock,
                &apply_cancellation,
                start_height,
                count,
                batch.headers,
                batch.source_endpoint,
                &apply_pool,
            )
        })
        .await?;
        match result {
            Ok(()) => return Ok(()),
            Err(error)
                if error
                    .downcast_ref::<HeaderChainError>()
                    .is_some_and(|header_error| {
                        is_provider_fault(header_error)
                            || matches!(header_error, HeaderChainError::UnknownParent)
                    })
                    && attempt + 1 < attempts =>
            {
                if cancellation.is_cancelled() {
                    return Ok(());
                }
                if let Some(endpoint) = source_endpoint {
                    if !excluded_endpoints.contains(&endpoint) {
                        excluded_endpoints.push(endpoint);
                    }
                }
                batch = provider_pool
                    .fetch_headers_with_source_excluding(
                        network,
                        start_height,
                        count,
                        &excluded_endpoints,
                    )
                    .await?;
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("provider batch attempt count is always at least one")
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
        Arc<FailoverBitcoinProvider>,
        Result<ProviderHeaderBatch, fastcoin_bitcoin_spv::BitcoinProviderError>,
    )>,
    provider: Arc<FailoverBitcoinProvider>,
    network: BitcoinNetwork,
    start_height: u32,
    count: u32,
) {
    fetches.spawn(async move {
        let headers = provider
            .fetch_headers_with_source(network, start_height, count)
            .await;
        (start_height, count, provider, headers)
    });
}

fn apply_provider_headers(
    verifier: &BitcoinSpvVerifier,
    ledger: &Ledger,
    header_update_lock: &Mutex<()>,
    cancellation: &CancellationToken,
    start_height: u32,
    count: u32,
    headers: Vec<[u8; 80]>,
    source_endpoint: Option<String>,
    provider_pool: &FailoverBitcoinProvider,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        headers.len() == count as usize,
        "Bitcoin provider returned {} headers for a requested batch of {count}",
        headers.len()
    );

    let _update_guard = header_update_lock.lock().unwrap();
    if cancellation.is_cancelled() {
        return Ok(());
    }
    let expected_parent_height = start_height.saturating_sub(1);
    let mut previous_hash = None;
    for (index, raw_header) in headers.iter().enumerate() {
        let header: bitcoin::block::Header = match bitcoin::consensus::deserialize(raw_header) {
            Ok(header) => header,
            Err(_) => {
                let error =
                    HeaderChainError::MalformedHeader("malformed provider header bytes".to_owned());
                quarantine_invalid_provider_header(
                    provider_pool,
                    source_endpoint.as_deref(),
                    &error,
                );
                return Err(error.into());
            }
        };
        if index == 0
            && verifier.header_height(header.prev_blockhash) != Some(expected_parent_height)
        {
            return Err(HeaderChainError::UnknownParent.into());
        }
        if previous_hash.is_some_and(|hash| header.prev_blockhash != hash) {
            let error = HeaderChainError::MalformedHeader(
                "provider header batch is not contiguous".to_owned(),
            );
            quarantine_invalid_provider_header(provider_pool, source_endpoint.as_deref(), &error);
            return Err(error.into());
        }
        previous_hash = Some(header.block_hash());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Provider ranges are fetched concurrently, then validated and persisted
    // as one contiguous extension when they are applied in height order.
    // This avoids one LMDB write transaction per Bitcoin header.
    let extension = verifier.with_active_extension_batch(&headers, now, |batch| {
        persist_header_extension_batch(ledger, batch, &headers)
    });
    let extension = match extension {
        Ok(extension) => extension,
        Err(error) => {
            quarantine_invalid_provider_header(provider_pool, source_endpoint.as_deref(), &error);
            return Err(error.into());
        }
    };
    if let Some(persisted) = extension {
        persisted?;
        return Ok(());
    }

    // A duplicate or fork range cannot be handled as a simple active-chain
    // extension; retain the ordinary local fork-selection path for it.
    for raw_header in headers {
        if cancellation.is_cancelled() {
            break;
        }
        let staged = match verifier.stage_header_record(&raw_header, now) {
            Ok(staged) => staged,
            Err(error) => {
                quarantine_invalid_provider_header(
                    provider_pool,
                    source_endpoint.as_deref(),
                    &error,
                );
                return Err(error.into());
            }
        };
        if staged.acceptance() == &HeaderAcceptance::AlreadyKnown {
            continue;
        }
        persist_header(ledger, &staged, &raw_header)?;
        verifier.commit_staged_header(staged)?;
    }
    Ok(())
}

fn quarantine_invalid_provider_header(
    provider_pool: &FailoverBitcoinProvider,
    endpoint: Option<&str>,
    error: &HeaderChainError,
) {
    if is_provider_fault(error) {
        if let Some(endpoint) = endpoint {
            provider_pool.quarantine_provider(endpoint, &error.to_string());
        }
    }
}

fn is_provider_fault(error: &HeaderChainError) -> bool {
    matches!(
        error,
        HeaderChainError::InvalidHeaderSize
            | HeaderChainError::MalformedHeader(_)
            | HeaderChainError::MedianTimePast
            | HeaderChainError::Timewarp
            | HeaderChainError::InvalidTarget
            | HeaderChainError::UnexpectedTarget
            | HeaderChainError::InvalidProofOfWork
    )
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
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::Condvar,
        thread::{self, JoinHandle},
    };

    use async_trait::async_trait;
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, absolute, block,
        consensus::serialize, hashes::Hash, pow::CompactTarget, transaction,
    };
    use fastcoin_bitcoin_spv::{BitcoinTransaction, ClaimStatus, MerkleProof, decode_candidate};
    use serde_json::{Value, json};
    use tokio::sync::Notify;

    use super::*;

    fn config(endpoints: Vec<String>) -> BitcoinSpvConfig {
        BitcoinSpvConfig {
            network: BitcoinNetwork::Regtest,
            minimum_confirmations: 1,
            provider_endpoints: endpoints,
            discover_providers: false,
            use_discovered_providers_for_evidence: false,
        }
    }

    struct FakeHeaderProvider {
        headers: Vec<[u8; 80]>,
        fail_at: Option<u32>,
        stall_at: Option<u32>,
        stall_started: Option<Arc<std::sync::atomic::AtomicBool>>,
        stalled_fetch_dropped: Option<Arc<std::sync::atomic::AtomicBool>>,
        observe_tip: Option<(Arc<Ledger>, Arc<std::sync::atomic::AtomicU32>, Arc<Notify>)>,
        fetch_barrier: Option<Arc<tokio::sync::Barrier>>,
        completion_order: Option<Arc<Mutex<Vec<u32>>>>,
        first_fetch_gate: Option<Arc<Semaphore>>,
        later_fetch_completed: Option<Arc<Notify>>,
    }

    impl FakeHeaderProvider {
        fn new(headers: Vec<[u8; 80]>) -> Self {
            Self {
                headers,
                fail_at: None,
                stall_at: None,
                stall_started: None,
                stalled_fetch_dropped: None,
                observe_tip: None,
                fetch_barrier: None,
                completion_order: None,
                first_fetch_gate: None,
                later_fetch_completed: None,
            }
        }
    }

    struct DropSignal(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct LoopbackServerGuard {
        released: Arc<(Mutex<bool>, Condvar)>,
        server: Option<JoinHandle<()>>,
    }

    impl LoopbackServerGuard {
        fn release(&self) {
            let (released, changed) = &*self.released;
            *released.lock().unwrap() = true;
            changed.notify_all();
        }

        fn join(mut self) {
            if let Some(server) = self.server.take() {
                server.join().unwrap();
            }
        }
    }

    impl Drop for LoopbackServerGuard {
        fn drop(&mut self) {
            self.release();
            if let Some(server) = self.server.take() {
                let _ = server.join();
            }
        }
    }

    fn wait_for_loopback_release(released: &Arc<(Mutex<bool>, Condvar)>) {
        let (released, changed) = &**released;
        let released = released.lock().unwrap();
        let _ = changed
            .wait_timeout_while(released, Duration::from_secs(3), |released| !*released)
            .unwrap();
    }

    #[async_trait]
    impl BitcoinEvidenceProvider for FakeHeaderProvider {
        async fn best_height(
            &self,
            _network: BitcoinNetwork,
        ) -> Result<u32, fastcoin_bitcoin_spv::BitcoinProviderError> {
            Ok(self.headers.len() as u32)
        }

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
            if let Some(barrier) = &self.fetch_barrier {
                barrier.wait().await;
            }
            if start_height == 1 {
                if let Some(gate) = &self.first_fetch_gate {
                    let permit = gate.acquire().await.unwrap();
                    permit.forget();
                }
            }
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
            if let Some(completion_order) = &self.completion_order {
                completion_order.lock().unwrap().push(start_height);
            }
            if self.fail_at == Some(start_height) {
                if start_height > 1 {
                    if let Some(completed) = &self.later_fetch_completed {
                        completed.notify_one();
                    }
                }
                return Err(fastcoin_bitcoin_spv::BitcoinProviderError::Unavailable(
                    "requested fake header range failed".to_owned(),
                ));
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
            let result = self
                .headers
                .get(start..end)
                .map(<[_]>::to_vec)
                .ok_or_else(|| {
                    fastcoin_bitcoin_spv::BitcoinProviderError::Malformed(
                        "requested fake header range is unavailable".to_owned(),
                    )
                });
            if start_height > 1 {
                if let Some(completed) = &self.later_fetch_completed {
                    completed.notify_one();
                }
            }
            result
        }

        async fn fetch_header(
            &self,
            network: BitcoinNetwork,
            height: u32,
        ) -> Result<[u8; 80], fastcoin_bitcoin_spv::BitcoinProviderError> {
            if height == 0 {
                return Ok(serialize(
                    &bitcoin::blockdata::constants::genesis_block(
                        &bitcoin::consensus::Params::new(bitcoin::Network::Regtest),
                    )
                    .header,
                )
                .try_into()
                .unwrap());
            }
            let mut headers = self.fetch_headers(network, height, 1).await?;
            if headers.len() != 1 {
                return Err(fastcoin_bitcoin_spv::BitcoinProviderError::Malformed(
                    "fake provider returned the wrong number of headers".to_owned(),
                ));
            }
            Ok(headers.remove(0))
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
            Arc::new(Ledger::new_null_for(
                rsnano_types::NetworkType::FastcoinTestNetwork,
            )),
            Arc::new(Mutex::new(())),
            UncheckedBlockReenqueuer::new_null(),
        )
        .unwrap();

        assert!(sync.is_none());
    }

    #[test]
    fn provider_readiness_requires_the_advertised_tip_to_be_active() {
        let verifier = BitcoinSpvVerifier::new(config(Vec::new())).unwrap();
        let local_tip = mine_regtest_child(true);
        verifier
            .accept_typed_header(&local_tip, 2_000_000_000)
            .unwrap();
        assert!(provider_tip_matches_active_chain(
            &verifier,
            1,
            &serialize(&local_tip)
        ));

        let competing_tip =
            mine_regtest_header(verifier.genesis_hash(), local_tip.time.saturating_add(600));
        assert_ne!(local_tip.block_hash(), competing_tip.block_hash());
        assert!(!provider_tip_matches_active_chain(
            &verifier,
            1,
            &serialize(&competing_tip)
        ));
    }

    #[test]
    fn provider_readiness_tracks_completed_passes_and_cancellation() {
        let synchronized = AtomicBool::new(false);
        let cancellation = CancellationToken::new();

        publish_sync_status(&synchronized, &cancellation, true);
        assert!(synchronized.load(Ordering::Relaxed));
        publish_sync_status(&synchronized, &cancellation, false);
        assert!(!synchronized.load(Ordering::Relaxed));

        publish_sync_status(&synchronized, &cancellation, true);
        assert!(synchronized.load(Ordering::Relaxed));
        cancellation.cancel();
        publish_sync_status(&synchronized, &cancellation, true);
        assert!(!synchronized.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn provider_sync_pass_preserves_readiness_while_a_healthy_tip_probe_is_in_flight() {
        let local_tip = mine_regtest_child(true);
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        verifier
            .accept_typed_header(&local_tip, 2_000_000_000)
            .unwrap();
        let started = Arc::new(AtomicBool::new(false));
        let mut fake = FakeHeaderProvider::new(vec![serialize(&local_tip).try_into().unwrap()]);
        fake.stall_at = Some(1);
        fake.stall_started = Some(started.clone());
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(fake)]));
        let synchronized = Arc::new(AtomicBool::new(true));
        let cancellation = CancellationToken::new();
        let pass = tokio::spawn(sync_provider_pass(
            BitcoinNetwork::Regtest,
            provider.clone(),
            Arc::new(vec![provider]),
            verifier,
            Arc::new(Ledger::new_null_for(
                rsnano_types::NetworkType::FastcoinTestNetwork,
            )),
            Arc::new(Mutex::new(())),
            cancellation,
            synchronized.clone(),
        ));

        tokio::time::timeout(Duration::from_secs(2), async {
            while !started.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("provider header probe should reach the controlled stall");
        assert!(synchronized.load(Ordering::Relaxed));
        pass.abort();
    }

    #[tokio::test]
    async fn provider_sync_pass_publishes_readiness_after_successful_catch_up() {
        let remote_tip = mine_regtest_child(true);
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let mut fake = FakeHeaderProvider::new(vec![serialize(&remote_tip).try_into().unwrap()]);
        let completion_order = Arc::new(Mutex::new(Vec::new()));
        fake.completion_order = Some(completion_order.clone());
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(fake)]));
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
        let synchronized = Arc::new(AtomicBool::new(false));

        sync_provider_pass(
            BitcoinNetwork::Regtest,
            provider.clone(),
            Arc::new(vec![provider]),
            verifier.clone(),
            ledger.clone(),
            Arc::new(Mutex::new(())),
            CancellationToken::new(),
            synchronized.clone(),
        )
        .await;

        assert_eq!(verifier.tip_height(), 1);
        assert_eq!(
            verifier.tip_hash_bytes(),
            remote_tip.block_hash().to_byte_array()
        );
        assert!(synchronized.load(Ordering::Relaxed));
        assert_eq!(completion_order.lock().unwrap().as_slice(), &[1, 1]);
        let read = ledger.store.begin_read();
        assert_eq!(
            ledger
                .store
                .bitcoin_spv
                .get_active_tip(&read)
                .unwrap()
                .unwrap()
                .height,
            1
        );
    }

    #[tokio::test]
    async fn provider_sync_pass_marks_failed_or_competing_tip_as_not_ready() {
        let local_tip = mine_regtest_child(true);
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        verifier
            .accept_typed_header(&local_tip, 2_000_000_000)
            .unwrap();
        let mut competing_tip =
            mine_regtest_header(verifier.genesis_hash(), local_tip.time.saturating_add(600));
        while competing_tip.block_hash() == local_tip.block_hash() {
            competing_tip.nonce = competing_tip.nonce.wrapping_add(1);
        }

        for (headers, fail_at) in [
            (vec![serialize(&local_tip).try_into().unwrap()], Some(1)),
            (vec![serialize(&competing_tip).try_into().unwrap()], None),
        ] {
            let mut fake = FakeHeaderProvider::new(headers);
            fake.fail_at = fail_at;
            let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(fake)]));
            let synchronized = Arc::new(AtomicBool::new(true));
            sync_provider_pass(
                BitcoinNetwork::Regtest,
                provider.clone(),
                Arc::new(vec![provider]),
                verifier.clone(),
                Arc::new(Ledger::new_null_for(
                    rsnano_types::NetworkType::FastcoinTestNetwork,
                )),
                Arc::new(Mutex::new(())),
                CancellationToken::new(),
                synchronized.clone(),
            )
            .await;
            assert!(!synchronized.load(Ordering::Relaxed));
        }
        assert_eq!(verifier.header_height(competing_tip.block_hash()), Some(1));
        assert_eq!(verifier.active_hash(1), Some(local_tip.block_hash()));
    }

    #[test]
    fn only_invalid_bitcoin_header_data_counts_as_a_provider_fault() {
        assert!(is_provider_fault(&HeaderChainError::InvalidProofOfWork));
        assert!(is_provider_fault(&HeaderChainError::UnexpectedTarget));
        assert!(!is_provider_fault(&HeaderChainError::UnknownParent));
        assert!(!is_provider_fault(&HeaderChainError::FutureTimestamp));
    }

    #[test]
    fn configured_provider_is_created_without_connecting_during_startup() {
        let config = config(vec!["tcp://127.0.0.1:50001".to_owned()]);

        assert!(create_provider(&config).unwrap().is_some());
    }

    #[test]
    fn provider_candidate_still_requires_local_spv_verification() {
        let account = [0x42; 32];
        let mut burn_script = vec![0x00, 0x20];
        burn_script.extend_from_slice(&account);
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
                script_pubkey: ScriptBuf::from_bytes(burn_script),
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
        let payload =
            encode_provider_candidate(&evidence, BitcoinNetwork::Regtest, txid, account).unwrap();
        let candidate = decode_candidate(&payload).unwrap();
        let verifier = BitcoinSpvVerifier::new(config(Vec::new())).unwrap();

        assert!(matches!(
            verifier.verify_claim(&candidate, &account),
            ClaimStatus::Invalid(_)
        ));
        assert!(
            encode_provider_candidate(&evidence, BitcoinNetwork::Mainnet, txid, account).is_err()
        );

        let mut different_transaction = transaction.clone();
        different_transaction.version = transaction::Version::ONE;
        let mut mismatched_evidence = evidence.clone();
        mismatched_evidence.transaction.raw_transaction = serialize(&different_transaction);
        assert!(
            encode_provider_candidate(&mismatched_evidence, BitcoinNetwork::Regtest, txid, account)
                .is_err()
        );
    }

    #[test]
    fn provider_candidate_rejects_zero_value_account_output() {
        let account = [0x43; 32];
        let mut burn_script = vec![0x6a, 0x20];
        burn_script.extend_from_slice(&account);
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
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(burn_script),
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

        assert!(
            encode_provider_candidate(&evidence, BitcoinNetwork::Regtest, txid, account).is_err()
        );
    }

    #[tokio::test]
    async fn provider_header_batch_is_locally_validated_and_persisted_as_active() {
        let first = mine_regtest_child(true);
        let second = mine_regtest_header(first.block_hash(), first.time + 600);
        let headers = [first, second]
            .into_iter()
            .map(|header| serialize(&header).try_into().unwrap())
            .collect::<Vec<[u8; 80]>>();
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(
            FakeHeaderProvider::new(headers.clone()),
        )]));
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));

        sync_provider_batches(
            BitcoinNetwork::Regtest,
            Arc::new(vec![provider.clone(), provider.clone()]),
            verifier.clone(),
            ledger.clone(),
            Arc::new(Mutex::new(())),
            CancellationToken::new(),
            MAX_PROVIDER_HEADER_BATCH,
            1,
            2,
        )
        .await
        .unwrap();

        assert_eq!(verifier.tip_height(), 2);
        assert_eq!(
            verifier.active_hash_bytes(1),
            Some(first.block_hash().to_byte_array())
        );
        assert_eq!(
            verifier.active_hash_bytes(2),
            Some(second.block_hash().to_byte_array())
        );

        let txn = ledger.store.begin_read();
        let store = &ledger.store.bitcoin_spv;
        let active_tip = store.get_active_tip(&txn).unwrap().unwrap();
        assert_eq!(active_tip.height, 2);
        assert_eq!(active_tip.block_hash, second.block_hash().to_byte_array());
        assert_eq!(
            store.get_active_hash(&txn, 0).unwrap(),
            Some(genesis_hash(BitcoinNetwork::Regtest).to_byte_array())
        );
        for (height, header) in [(1, first), (2, second)] {
            let hash = header.block_hash().to_byte_array();
            assert_eq!(store.get_active_hash(&txn, height).unwrap(), Some(hash));
            assert_eq!(
                store.get_header_record(&txn, &hash).unwrap(),
                Some(headers[height as usize - 1].as_slice())
            );
        }
    }

    #[tokio::test]
    async fn provider_batches_fetch_concurrently_and_apply_in_height_order() {
        let first = mine_regtest_child(true);
        let second = mine_regtest_header(first.block_hash(), first.time + 600);
        let headers = [first, second]
            .into_iter()
            .map(|header| serialize(&header).try_into().unwrap())
            .collect();
        let completion_order = Arc::new(Mutex::new(Vec::new()));
        let first_fetch_gate = Arc::new(Semaphore::new(0));
        let later_fetch_completed = Arc::new(Notify::new());
        let mut fake_provider = FakeHeaderProvider::new(headers);
        fake_provider.fetch_barrier = Some(Arc::new(tokio::sync::Barrier::new(2)));
        fake_provider.completion_order = Some(completion_order.clone());
        fake_provider.first_fetch_gate = Some(first_fetch_gate.clone());
        fake_provider.later_fetch_completed = Some(later_fetch_completed.clone());
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(fake_provider)]));
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));

        let later_response = later_fetch_completed.notified();
        let sync = tokio::spawn(sync_provider_batches(
            BitcoinNetwork::Regtest,
            Arc::new(vec![provider.clone(), provider.clone()]),
            verifier.clone(),
            ledger.clone(),
            Arc::new(Mutex::new(())),
            CancellationToken::new(),
            1,
            1,
            2,
        ));
        tokio::time::timeout(Duration::from_secs(2), later_response)
            .await
            .expect("later response should complete while the first response is gated");
        first_fetch_gate.add_permits(1);
        tokio::time::timeout(Duration::from_secs(2), sync)
            .await
            .expect("header sync should finish after releasing the first response")
            .unwrap()
            .unwrap();

        assert_eq!(*completion_order.lock().unwrap(), [2, 1]);
        assert_eq!(verifier.tip_height(), 2);
        assert_eq!(
            verifier.active_hash_bytes(1),
            Some(first.block_hash().to_byte_array())
        );
        assert_eq!(
            verifier.active_hash_bytes(2),
            Some(second.block_hash().to_byte_array())
        );
        let txn = ledger.store.begin_read();
        assert_eq!(
            ledger
                .store
                .bitcoin_spv
                .get_active_tip(&txn)
                .unwrap()
                .unwrap()
                .height,
            2
        );
    }

    #[tokio::test]
    async fn later_provider_batch_failure_waits_for_earlier_batch_to_apply() {
        let first = mine_regtest_child(true);
        let second = mine_regtest_header(first.block_hash(), first.time + 600);
        let headers = [first, second]
            .into_iter()
            .map(|header| serialize(&header).try_into().unwrap())
            .collect();
        let completion_order = Arc::new(Mutex::new(Vec::new()));
        let first_fetch_gate = Arc::new(Semaphore::new(0));
        let later_fetch_completed = Arc::new(Notify::new());
        let mut fake_provider = FakeHeaderProvider::new(headers);
        fake_provider.fetch_barrier = Some(Arc::new(tokio::sync::Barrier::new(2)));
        fake_provider.completion_order = Some(completion_order.clone());
        fake_provider.first_fetch_gate = Some(first_fetch_gate.clone());
        fake_provider.later_fetch_completed = Some(later_fetch_completed.clone());
        fake_provider.fail_at = Some(2);
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(fake_provider)]));
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));

        let later_failure = later_fetch_completed.notified();
        let sync = tokio::spawn(sync_provider_batches(
            BitcoinNetwork::Regtest,
            Arc::new(vec![provider.clone(), provider.clone()]),
            verifier.clone(),
            ledger.clone(),
            Arc::new(Mutex::new(())),
            CancellationToken::new(),
            1,
            1,
            2,
        ));
        tokio::time::timeout(Duration::from_secs(2), later_failure)
            .await
            .expect("later range should fail while the first response is gated");
        first_fetch_gate.add_permits(1);
        let result = tokio::time::timeout(Duration::from_secs(2), sync)
            .await
            .expect("later failure should be returned after applying the first range")
            .unwrap();

        assert!(result.is_err());
        assert_eq!(*completion_order.lock().unwrap(), [2, 1]);
        assert_eq!(verifier.tip_height(), 1);
        assert_eq!(
            verifier.active_hash_bytes(1),
            Some(first.block_hash().to_byte_array())
        );
        assert_eq!(verifier.active_hash_bytes(2), None);
        let txn = ledger.store.begin_read();
        let active_tip = ledger
            .store
            .bitcoin_spv
            .get_active_tip(&txn)
            .unwrap()
            .unwrap();
        assert_eq!(active_tip.height, 1);
        assert_eq!(active_tip.block_hash, first.block_hash().to_byte_array());
        assert_eq!(
            ledger.store.bitcoin_spv.get_active_hash(&txn, 1).unwrap(),
            Some(first.block_hash().to_byte_array())
        );
    }

    #[tokio::test]
    async fn electrum_header_lanes_use_four_separate_connections_concurrently() {
        let first = mine_regtest_child(true);
        let second = mine_regtest_header(first.block_hash(), first.time + 600);
        let third = mine_regtest_header(second.block_hash(), second.time + 600);
        let fourth = mine_regtest_header(third.block_hash(), third.time + 600);
        let raw_headers = [first, second, third, fourth]
            .into_iter()
            .map(|header| serialize(&header).try_into().unwrap())
            .collect::<Vec<[u8; 80]>>();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let release_responses = Arc::new((Mutex::new(false), Condvar::new()));
        let (requested_heights_tx, mut requested_heights_rx) =
            tokio::sync::mpsc::unbounded_channel();
        let server_release = release_responses.clone();
        let server_headers = raw_headers.clone();
        let server = thread::spawn(move || {
            let mut handlers = Vec::new();
            for _ in 0..4 {
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                let (stream, _) = loop {
                    match listener.accept() {
                        Ok(connection) => break connection,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "timed out waiting for all four Electrum header lanes"
                            );
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(error) => panic!("loopback Electrum accept failed: {error}"),
                    }
                };
                let handler_release = server_release.clone();
                let handler_heights = requested_heights_tx.clone();
                let handler_headers = server_headers.clone();
                handlers.push(thread::spawn(move || {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut writer = stream;
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) => break,
                            Ok(_) => {}
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                                ) =>
                            {
                                break;
                            }
                            Err(error) => panic!("loopback Electrum read failed: {error}"),
                        }
                        let request: Value = serde_json::from_str(&line).unwrap();
                        let method = request["method"].as_str().unwrap();
                        let result = match method {
                            "server.version" => json!(["fastcoin-test-mock", "1.6"]),
                            "server.features" => json!({
                                "server_version": "fastcoin-test-mock",
                                "genesis_hash": genesis_hash(BitcoinNetwork::Regtest).to_string(),
                                "protocol_min": "1.4",
                                "protocol_max": "1.6",
                                "hash_function": "sha256",
                                "pruning": null
                            }),
                            "blockchain.block.headers" => {
                                let start_height = request["params"][0].as_u64().unwrap() as u32;
                                let count = request["params"][1].as_u64().unwrap() as usize;
                                let _ = handler_heights.send(start_height);
                                wait_for_loopback_release(&handler_release);
                                let headers = handler_headers
                                    [start_height as usize - 1..start_height as usize - 1 + count]
                                    .iter()
                                    .map(|header| {
                                        header
                                            .iter()
                                            .map(|byte| format!("{byte:02x}"))
                                            .collect::<String>()
                                    })
                                    .collect::<Vec<_>>();
                                json!({"max": 2016, "count": count, "headers": headers})
                            }
                            other => panic!("unexpected Electrum method {other}"),
                        };
                        let response = writeln!(
                            writer,
                            "{}",
                            json!({"jsonrpc": "2.0", "id": request["id"], "result": result})
                        );
                        if response.is_err() || writer.flush().is_err() {
                            break;
                        }
                        if method == "blockchain.block.headers" {
                            break;
                        }
                    }
                }));
            }
            for handler in handlers {
                handler.join().unwrap();
            }
        });
        let server_guard = LoopbackServerGuard {
            released: release_responses,
            server: Some(server),
        };

        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
        let header_providers = Arc::new(create_header_providers(&config(vec![endpoint])).unwrap());
        assert_eq!(
            header_providers.len(),
            MAX_CONCURRENT_PROVIDER_HEADER_FETCHES
        );

        let sync = tokio::spawn(sync_provider_batches(
            BitcoinNetwork::Regtest,
            header_providers,
            verifier.clone(),
            ledger.clone(),
            Arc::new(Mutex::new(())),
            CancellationToken::new(),
            1,
            1,
            4,
        ));
        let mut requested_heights = Vec::new();
        for _ in 0..4 {
            requested_heights.push(
                tokio::time::timeout(Duration::from_secs(2), requested_heights_rx.recv())
                    .await
                    .expect("all four Electrum connections should request headers before release")
                    .unwrap(),
            );
        }
        requested_heights.sort_unstable();
        assert_eq!(requested_heights, [1, 2, 3, 4]);
        server_guard.release();

        sync.await.unwrap().unwrap();
        server_guard.join();
        assert_eq!(verifier.tip_height(), 4);
        assert_eq!(
            verifier.active_hash_bytes(4),
            Some(fourth.block_hash().to_byte_array())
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
        let ledger = Ledger::new_null_for(rsnano_types::NetworkType::FastcoinTestNetwork);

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
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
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
            Arc::new(vec![provider.clone(), provider.clone()]),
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
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
        let cancellation = CancellationToken::new();
        let sync = tokio::spawn(sync_provider_batches(
            BitcoinNetwork::Regtest,
            Arc::new(vec![provider.clone(), provider.clone()]),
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
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));

        let result = sync_provider_batches(
            BitcoinNetwork::Regtest,
            Arc::new(vec![provider.clone(), provider.clone()]),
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

    #[tokio::test]
    async fn invalid_provider_header_is_quarantined_and_the_batch_retries_elsewhere() {
        let invalid: [u8; 80] = serialize(&mine_regtest_child(false)).try_into().unwrap();
        let valid_header = mine_regtest_child(true);
        let valid: [u8; 80] = serialize(&valid_header).try_into().unwrap();
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![
            Arc::new(FakeHeaderProvider::new(vec![invalid])),
            Arc::new(FakeHeaderProvider::new(vec![valid])),
        ]));
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));

        sync_provider_batches(
            BitcoinNetwork::Regtest,
            Arc::new(vec![provider.clone()]),
            verifier.clone(),
            ledger,
            Arc::new(Mutex::new(())),
            CancellationToken::new(),
            MAX_PROVIDER_HEADER_BATCH,
            1,
            1,
        )
        .await
        .unwrap();

        assert_eq!(verifier.tip_height(), 1);
        let health = provider.health_snapshot();
        assert_eq!(health.len(), 2);
        assert!(health[0].cooldown_remaining_seconds.is_some());
        assert_eq!(health[1].cooldown_remaining_seconds, None);
    }

    #[tokio::test]
    async fn unknown_parent_excludes_only_that_provider_for_the_current_range() {
        let first = mine_regtest_child(true);
        let later = mine_regtest_header(first.block_hash(), first.time + 600);
        let wrong_parent: [u8; 80] = serialize(&later).try_into().unwrap();
        let right_parent: [u8; 80] = serialize(&first).try_into().unwrap();
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![
            Arc::new(FakeHeaderProvider::new(vec![wrong_parent])),
            Arc::new(FakeHeaderProvider::new(vec![right_parent])),
        ]));
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));

        sync_provider_batches(
            BitcoinNetwork::Regtest,
            Arc::new(vec![provider.clone()]),
            verifier.clone(),
            ledger,
            Arc::new(Mutex::new(())),
            CancellationToken::new(),
            MAX_PROVIDER_HEADER_BATCH,
            1,
            1,
        )
        .await
        .unwrap();

        assert_eq!(verifier.tip_height(), 1);
        let health = provider.health_snapshot();
        assert_eq!(health.len(), 2);
        assert_eq!(health[0].cooldown_remaining_seconds, None);
        assert_eq!(health[1].cooldown_remaining_seconds, None);
    }

    #[tokio::test]
    async fn provider_sync_can_extend_a_valid_sidechain_across_batches_before_reorg() {
        let local = mine_regtest_child(true);
        let side_first =
            mine_regtest_header(genesis_hash(BitcoinNetwork::Regtest), local.time + 600);
        let side_second = mine_regtest_header(side_first.block_hash(), side_first.time + 600);
        let local_raw: [u8; 80] = serialize(&local).try_into().unwrap();
        let side_headers = [side_first, side_second]
            .into_iter()
            .map(|header| serialize(&header).try_into().unwrap())
            .collect::<Vec<[u8; 80]>>();
        let verifier = Arc::new(BitcoinSpvVerifier::new(config(Vec::new())).unwrap());
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
        let staged = verifier
            .stage_header_record(&local_raw, 2_000_000_000)
            .unwrap();
        persist_header(&ledger, &staged, &local_raw).unwrap();
        verifier.commit_staged_header(staged).unwrap();
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(
            FakeHeaderProvider::new(side_headers),
        )]));

        sync_provider_batches(
            BitcoinNetwork::Regtest,
            Arc::new(vec![provider]),
            verifier.clone(),
            ledger,
            Arc::new(Mutex::new(())),
            CancellationToken::new(),
            1,
            1,
            2,
        )
        .await
        .unwrap();

        assert_eq!(verifier.tip_height(), 2);
        assert_eq!(
            verifier.active_hash_bytes(1),
            Some(side_first.block_hash().to_byte_array())
        );
        assert_eq!(
            verifier.active_hash_bytes(2),
            Some(side_second.block_hash().to_byte_array())
        );
    }

    #[test]
    fn already_known_headers_from_the_wrong_requested_range_are_rejected() {
        let first = mine_regtest_child(true);
        let raw_header: [u8; 80] = serialize(&first).try_into().unwrap();
        let verifier = BitcoinSpvVerifier::new(config(Vec::new())).unwrap();
        let ledger = Ledger::new_null_for(rsnano_types::NetworkType::FastcoinTestNetwork);
        let staged = verifier
            .stage_header_record(&raw_header, 2_000_000_000)
            .unwrap();
        persist_header(&ledger, &staged, &raw_header).unwrap();
        verifier.commit_staged_header(staged).unwrap();
        let provider =
            FailoverBitcoinProvider::new(vec![Arc::new(FakeHeaderProvider::new(vec![raw_header]))]);

        let result = apply_provider_headers(
            &verifier,
            &ledger,
            &Mutex::new(()),
            &CancellationToken::new(),
            2,
            1,
            vec![raw_header],
            Some("provider-0".to_owned()),
            &provider,
        );

        assert!(matches!(
            result.unwrap_err().downcast_ref::<HeaderChainError>(),
            Some(HeaderChainError::UnknownParent)
        ));
        assert_eq!(verifier.tip_height(), 1);
    }

    #[test]
    fn evidence_fetch_reservations_bound_spawned_tasks_and_retry_after_saturation() {
        let pending = Arc::new(Mutex::new(PendingEvidenceFetches::default()));
        let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_EVIDENCE_FETCHES));
        let mut permits = Vec::new();

        for index in 0..MAX_CONCURRENT_EVIDENCE_FETCHES {
            let txid = [index as u8; 32];
            permits.push(reserve_evidence_fetch(&pending, &slots, txid).unwrap());
        }
        assert_eq!(
            pending.lock().unwrap().txids.len(),
            MAX_CONCURRENT_EVIDENCE_FETCHES
        );

        let saturated_txid = [u8::MAX; 32];
        assert!(reserve_evidence_fetch(&pending, &slots, saturated_txid).is_none());
        assert_eq!(
            pending.lock().unwrap().txids.len(),
            MAX_CONCURRENT_EVIDENCE_FETCHES
        );

        drop(permits.pop());
        pending
            .lock()
            .unwrap()
            .complete(&[(MAX_CONCURRENT_EVIDENCE_FETCHES - 1) as u8; 32]);
        assert!(reserve_evidence_fetch(&pending, &slots, saturated_txid).is_some());
        assert_eq!(
            pending.lock().unwrap().txids.len(),
            MAX_CONCURRENT_EVIDENCE_FETCHES
        );
    }

    #[test]
    fn requested_evidence_dependencies_are_capped_and_old_entries_are_evicted() {
        let now = Instant::now();
        let mut requested = RequestedEvidenceDependencies::default();
        for index in 0..MAX_TRACKED_EVIDENCE_DEPENDENCIES {
            let mut txid = [0; 32];
            txid[..8].copy_from_slice(&(index as u64).to_be_bytes());
            requested.track(txid, now);
        }
        let oldest = [0; 32];
        let newest = {
            let mut txid = [0; 32];
            txid[..8].copy_from_slice(&(MAX_TRACKED_EVIDENCE_DEPENDENCIES as u64).to_be_bytes());
            txid
        };

        requested.track(newest, now);

        assert_eq!(requested.txids.len(), MAX_TRACKED_EVIDENCE_DEPENDENCIES);
        assert!(!requested.txids.contains(&oldest));
        assert!(requested.txids.contains(&newest));
    }

    #[test]
    fn requested_evidence_dependencies_expire_and_can_be_retracked() {
        let now = Instant::now();
        let old_txid = [1; 32];
        let fresh_txid = [2; 32];
        let mut requested = RequestedEvidenceDependencies::default();
        requested.track(old_txid, now);
        requested.track(fresh_txid, now + Duration::from_secs(1));

        let expiry_time = now + EVIDENCE_DEPENDENCY_TTL;
        let active = requested.active(expiry_time);

        assert_eq!(active, vec![fresh_txid]);
        assert!(!requested.txids.contains(&old_txid));
        requested.track(old_txid, expiry_time);
        assert!(requested.txids.contains(&old_txid));
    }

    #[test]
    fn header_sync_requeues_all_requested_claim_dependencies() {
        let requested = Arc::new(Mutex::new(RequestedEvidenceDependencies::default()));
        let first_txid = Txid::from_byte_array([1; 32]);
        let second_txid = Txid::from_byte_array([2; 32]);
        let now = Instant::now();
        requested
            .lock()
            .unwrap()
            .track(first_txid.to_byte_array(), now);
        requested
            .lock()
            .unwrap()
            .track(second_txid.to_byte_array(), now);
        let mut requeued = HashSet::new();

        requeue_requested_evidence_dependencies(&requested, now, |dependency| {
            requeued.insert(dependency);
        });

        assert_eq!(requeued.len(), 2);
        assert!(requeued.contains(&BlockHash::from_bytes(link_bytes_from_txid(first_txid))));
        assert!(requeued.contains(&BlockHash::from_bytes(link_bytes_from_txid(second_txid))));
    }
}
