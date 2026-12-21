use std::{
    fs::Permissions,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, RwLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    time::Duration,
};

use bitcoin::{Transaction, Txid, consensus::deserialize, hashes::Hash};
use bounded_vec_deque::BoundedVecDeque;
use fastcoin_bitcoin_spv::{
    BitcoinSpvConfig, BitcoinSpvVerifier, ClaimOutput, ClaimStatus, decode_candidate, genesis_hash,
    txid_from_link_bytes, verify_claim_outputs,
};
use num_format::{Locale, ToFormattedString};
use tracing::{error, info, warn};

use rsnano_ledger::{
    AnySet, BlockError, BlockSource, Ledger, LedgerBuilder, LedgerSet, ProcessResult,
};
use rsnano_messages::NetworkFilter;
use rsnano_network::{
    ChannelEvent, ChannelId, Network, PeerConnector, TcpListener, TcpListenerExt, TcpNetworkAdapter,
};
use rsnano_network_protocol::{
    HandshakeStats, InboundMessageQueue, LatestKeepalives, LatestKeepalivesCleanup,
    NanoDataReceiverFactory, SynCookies,
};
use rsnano_nullable_clock::{SteadyClock, SystemTimeFactory};
use rsnano_nullable_fs::NullableFilesystem;
use rsnano_nullable_lmdb::{
    EnvironmentFlags, EnvironmentOptions, LmdbEnvironment, LmdbEnvironmentFactory,
};
use rsnano_output_tracker::OutputListenerMt;
use rsnano_store_lmdb::{
    BitcoinCandidate, BitcoinCandidateKey, BitcoinEvidenceKey, BitcoinOutpointKey,
};
use rsnano_types::{
    Account, Amount, Block, BlockHash, NetworkType, NodeId, Peer, PrivateKey, QualifiedRoot, Root,
    SavedBlock, Vote, VoteError, WorkNonce, WorkRequest, currency_constants::CURRENCY_NAME,
};
use rsnano_utils::{
    BackpressureHandlerRegistry, CancellationToken, EventHandlerRegistry, EventProcessor,
    container_info::{ContainerInfo, ContainerInfoFactory, ContainerInfoProvider},
    stats::{Direction, Stats, StatsCollection, StatsCollector},
    sync::backpressure_channel,
    thread_factory::ThreadFactory,
    thread_pool::ThreadPool,
    ticker::{Tickable, TickerPool, TimerThread},
};
use rsnano_wallet::{ReceivableSearch, WalletBackup, Wallets, WalletsTicker};

#[cfg(feature = "ledger_snapshots")]
use crate::ledger_snapshots::{LedgerSnapshots, fork_detector::ForkDetector};
use crate::{
    NodeCallbacks, OnlineWeightSampler,
    aec_fact_processor::AecFactProcessor,
    bitcoin_provider_sync::BitcoinProviderSync,
    block_processing::{
        BitcoinClaimReenqueuer, BlockContext, BlockProcessor, BlockProcessorQueue,
        LedgerPipelineEvent, LocalBlockBroadcaster, LocalBlockBroadcasterExt,
        LocalBlockBroadcasterPlugin, ProcessQueueConfig, UncheckedBlockReenqueuer, UncheckedMap,
        backlog_scan::{BacklogScan, UnconfirmedInfo},
        bounded_backlog::BoundedBacklog,
    },
    block_rate_calculator::{BlockRateCalculator, CurrentBlockRates},
    bootstrap::{
        bootstrapper::{BootstrapExt, Bootstrapper},
        responder::BootstrapResponder,
    },
    cementation::{ConfirmingSet, TrackConfirmationTimes},
    config::{GlobalConfig, NetworkParams, NodeConfig, NodeFlags},
    consensus::{
        AecFact, AecForkInserter, AecService, AecTicker, AecVoter, BootstrapElectionActivator,
        BootstrapStaleElections, ConfirmReqSender, ConfirmationSolicitorPlugin, CpsLimiter,
        CurrentRepTiers, DependentElectionsConfirmer, ForkCache, ForkCacheUpdater,
        LocalVoteHistory, LocalVotesRemover, RepTiersCalculator, RequestAggregator, VoteApplier,
        VoteBroadcaster, VoteGenerators, VoteProcessor, VoteProcessorExt, VoteProcessorQueue,
        VoteRebroadcastQueue, VoteRebroadcaster, WalletRepsChecker, WinnerBlockBroadcaster,
        election::ConfirmedElection, election_schedulers::ElectionSchedulers,
        get_bootstrap_weights, log_bootstrap_weights, vote_cache::VoteCache,
    },
    ledger_event_processor::{LedgerEventProcessor, LedgerEventProcessorStats},
    node_id_key_file::NodeIdKeyFile,
    node_monitor::NodeMonitor,
    recently_cemented_inserter::RecentlyCementedInserter,
    representatives::{OnlineWeightCalculation, RepCrawler, RepCrawlerExt, RepresentativeTracker},
    telemetry::{
        TelementryConfig, TelementryExt, Telemetry, TelemetryFactory, rsnano_build_info,
        rsnano_version_string,
    },
    tokio_runner::TokioRunner,
    transport::{
        BitcoinAccountSyncTicker, KeepaliveOnEstablishedHandler, MessageFlooder, MessageProcessor,
        MessageSender, NetworkMessageProcessor, NetworkThreads, PeerCacheConnector,
        PeerCacheUpdater, RepCrawlerOnEstablishedHandler,
        keepalive::{KeepaliveMessageFactory, KeepalivePublisher},
        run_loopback_channel_adapter,
    },
    utils::spawn_backpressure_processor,
    wallets::{
        LocalRepsComputation, WalletRepresentatives, block_processor::WalletBlockProcessor,
        work::WalletWorkProvider,
    },
    work::WorkFactory,
};

const MAX_DEPOSIT_EVIDENCE_FETCHES_PER_LOOKUP: usize = 16;

fn merge_bitcoin_deposit_candidate(
    candidates: &mut std::collections::BTreeMap<Txid, (i32, Option<Vec<u8>>)>,
    txid: Txid,
    height: i32,
    raw_transaction: Option<Vec<u8>>,
) {
    let existing = candidates.entry(txid).or_insert((height, None));
    if height > 0 {
        existing.0 = height;
    }
    if existing.1.is_none() {
        existing.1 = raw_transaction;
    }
}

pub(crate) fn discard_zero_only_evidence(
    ledger: &Ledger,
    txn: &mut rsnano_nullable_lmdb::WriteTransaction,
    evidence_key: BitcoinEvidenceKey,
) -> anyhow::Result<()> {
    let Some(payload) = ledger.store.bitcoin_spv.get_evidence(txn, evidence_key)? else {
        return Ok(());
    };
    let Ok(evidence) = decode_candidate(&payload) else {
        return Ok(());
    };
    if evidence.transaction.claimed_txid.to_byte_array() != evidence_key.transaction_id
        || genesis_hash(evidence.network).to_byte_array() != evidence_key.bitcoin_genesis_hash
    {
        return Ok(());
    }
    let Ok(transaction) = deserialize::<Transaction>(&evidence.transaction.raw_transaction) else {
        return Ok(());
    };
    if transaction.compute_txid().to_byte_array() != evidence_key.transaction_id
        || has_positive_fastcoin_burn_output(&transaction)
    {
        return Ok(());
    }
    ledger
        .store
        .bitcoin_spv
        .delete_evidence(txn, evidence_key)?;
    Ok(())
}

fn has_positive_fastcoin_burn_output(transaction: &Transaction) -> bool {
    transaction.output.iter().any(|output| {
        let script = output.script_pubkey.as_bytes();
        output.value.to_sat() > 0
            && script.len() == 34
            && script[1] == 0x20
            && (script[0] == 0x00 || script[0] == 0x6a)
    })
}

#[allow(dead_code)]
pub struct Node {
    is_nulled: bool,
    pub runtime: tokio::runtime::Handle,
    pub data_path: PathBuf,
    pub steady_clock: Arc<SteadyClock>,
    pub thread_factory: ThreadFactory,
    pub node_id: PrivateKey,
    pub config: NodeConfig,
    pub bitcoin_spv_config: Option<BitcoinSpvConfig>,
    bitcoin_spv: Option<Arc<BitcoinSpvVerifier>>,
    bitcoin_provider_sync: Option<Arc<BitcoinProviderSync>>,
    pub network_params: NetworkParams,
    pub stats: Arc<Stats>,
    workers: Arc<ThreadPool>,
    pub flags: NodeFlags,
    pub work_factory: Arc<WorkFactory>,
    pub unchecked: Arc<Mutex<UncheckedMap>>,
    pub ledger: Arc<Ledger>,
    pub network: Arc<RwLock<Network>>,
    pub telemetry: Arc<Telemetry>,
    pub bootstrap_responder: Arc<BootstrapResponder>,
    pub rep_tracker: Arc<RepresentativeTracker>,
    pub rep_tiers: Arc<CurrentRepTiers>,
    pub vote_processor_queue: Arc<VoteProcessorQueue>,
    pub history: Arc<LocalVoteHistory>,
    pub confirming_set: Arc<ConfirmingSet>,
    pub vote_cache: Arc<VoteCache>,
    pub block_processor: Arc<BlockProcessor>,
    pub block_processor_queue: Arc<BlockProcessorQueue>,
    pub wallets: Arc<Wallets>,
    pub vote_generators: Arc<VoteGenerators>,
    pub aec: Arc<AecService>,
    pub vote_processor: Arc<VoteProcessor>,
    pub rep_crawler: Arc<RepCrawler>,
    pub tcp_listener: Arc<TcpListener>,
    pub election_schedulers: Arc<ElectionSchedulers>,
    pub request_aggregator: Arc<RequestAggregator>,
    pub backlog_scan: Arc<BacklogScan>,
    pub bounded_backlog: Option<Arc<BoundedBacklog>>,
    pub bootstrapper: Arc<Bootstrapper>,
    pub local_block_broadcaster: Arc<LocalBlockBroadcaster>,
    message_processor: Mutex<MessageProcessor>,
    network_message_processor: Arc<NetworkMessageProcessor>,
    network_threads: Arc<Mutex<NetworkThreads>>,
    pub peer_connector: Arc<PeerConnector>,
    pub inbound_message_queue: Arc<InboundMessageQueue>,
    stopped: AtomicBool,
    pub network_filter: Arc<NetworkFilter>,
    pub message_sender: Arc<Mutex<MessageSender>>, // TODO remove this. It is needed right now
    pub message_flooder: Arc<Mutex<MessageFlooder>>, // TODO remove this. It is needed right now
    pub keepalive_publisher: Arc<KeepalivePublisher>,
    start_stop_listener: OutputListenerMt<&'static str>,
    vote_rebroadcaster: VoteRebroadcaster,
    tokio_runner: TokioRunner,
    pub aec_ticker: TimerThread<AecTicker>,
    pub recently_cemented: Arc<Mutex<BoundedVecDeque<ConfirmedElection>>>,
    pub stats_collector: StatsCollector,
    container_info_factory: ContainerInfoFactory,
    winner_block_broadcaster: Arc<Mutex<WinnerBlockBroadcaster>>,
    pub block_rates: Arc<CurrentBlockRates>,
    aec_voter: TimerThread<Arc<Mutex<AecVoter>>>,
    pub wallet_reps: Arc<Mutex<WalletRepresentatives>>,
    ticker_pool: TickerPool,
    channel_event_processor: EventProcessor<ChannelEvent>,
    #[cfg(feature = "ledger_snapshots")]
    pub ledger_snapshots: Arc<LedgerSnapshots>,
}

pub(crate) struct NodeArgs {
    pub data_path: PathBuf,
    pub config: NodeConfig,
    pub bitcoin_spv_config: Option<BitcoinSpvConfig>,
    pub network_params: NetworkParams,
    pub flags: NodeFlags,
    pub callbacks: NodeCallbacks,
    pub event_sender: Option<SyncSender<NodeEvent>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinDepositLookup {
    pub providers_configured: bool,
    pub p2wsh_history_complete: bool,
    pub op_return_history_complete: bool,
    pub transaction_data_complete: bool,
    pub truncated: bool,
    pub bitcoin_tip_height: Option<u32>,
    pub required_confirmations: Option<u32>,
    pub deposits: Vec<BitcoinDeposit>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinDeposit {
    pub txid: bitcoin::Txid,
    pub height: Option<u32>,
    pub confirmations: Option<u32>,
    pub status: BitcoinDepositStatus,
    pub claimable: bool,
    pub outputs: Vec<BitcoinDepositOutput>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BitcoinDepositStatus {
    Unconfirmed,
    EvidenceUnavailable,
    HeadersNotSynced,
    Immature,
    Verified,
    InvalidEvidence,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinDepositOutput {
    pub vout: u32,
    pub satoshis: u64,
    pub fastcoin_raw: u128,
    pub claimed_by: Option<BlockHash>,
}

impl NodeArgs {
    pub fn create_test_instance() -> Self {
        let network_params = NetworkParams::new(NetworkType::NanoLiveNetwork);
        let config = NodeConfig::new(None, &network_params, 2);
        Self {
            data_path: "/home/nulled-node".into(),
            network_params,
            config,
            bitcoin_spv_config: None,
            flags: Default::default(),
            callbacks: Default::default(),
            event_sender: None,
        }
    }
}

impl Node {
    /// Returns the height of the locally verified Bitcoin header-chain tip,
    /// or `None` when Bitcoin verification is not enabled for this node.
    pub fn bitcoin_header_height(&self) -> Option<u32> {
        self.bitcoin_spv
            .as_ref()
            .map(|verifier| verifier.tip_height())
    }

    /// Reports whether the configured Bitcoin provider sync last reached the
    /// provider's advertised best height. Fastcoin peers may still provide
    /// headers when no Electrum provider is configured.
    pub fn bitcoin_spv_source_ready(&self) -> bool {
        self.bitcoin_provider_sync
            .as_ref()
            .is_some_and(|provider_sync| provider_sync.is_synchronized())
    }

    /// Build a receive block whose source is a Bitcoin transaction ID.
    /// The node verifies transaction inclusion, maturity, account binding, and
    /// the exact issued amount against its local best-work Bitcoin chain before
    /// asking the wallet to sign and queue the receive block.
    pub fn receive_bitcoin_claim(
        &self,
        wallet_id: rsnano_types::WalletId,
        account: Account,
        source: BlockHash,
        work: Option<WorkNonce>,
    ) -> anyhow::Result<rsnano_wallet::BlockPromise> {
        let txid = txid_from_link_bytes(*source.as_bytes());
        let verifier = self
            .bitcoin_spv
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Bitcoin SPV verification is not configured"))?;
        let key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: genesis_hash(verifier.config().network).to_byte_array(),
            transaction_id: txid.to_byte_array(),
        };
        let txn = self.ledger.store.begin_read();
        let payload = self.ledger.store.bitcoin_spv.get_evidence(&txn, key)?;
        let Some(payload) = payload else {
            if self
                .network_message_processor
                .request_wallet_claim_evidence(txid.to_byte_array(), *account.as_bytes())
            {
                anyhow::bail!(
                    "claim evidence is not cached; peer/provider evidence retrieval was initiated, retry submission after it completes"
                );
            }
            anyhow::bail!(
                "claim evidence is not cached; no connected peer or provider retrieval could be initiated, or a request is already in progress"
            );
        };
        let evidence = decode_candidate(payload)?;
        anyhow::ensure!(
            evidence.network == verifier.config().network
                && evidence.transaction.claimed_txid == txid,
            "cached claim evidence does not match the requested Bitcoin network and transaction"
        );

        let status = verifier.verify_claim(&evidence, account.as_bytes());
        let outputs = match status {
            ClaimStatus::Valid { outputs } => outputs,
            ClaimStatus::Immature { .. } => anyhow::bail!("Bitcoin claim has not matured"),
            ClaimStatus::NotSynced => {
                anyhow::bail!("Bitcoin headers are not synced for this claim")
            }
            ClaimStatus::Invalid(error) => anyhow::bail!("invalid Bitcoin claim evidence: {error}"),
        };
        let amount = outputs
            .iter()
            .try_fold(0u128, |total, output| total.checked_add(output.raw_amount))
            .ok_or_else(|| anyhow::anyhow!("claim amount overflow"))?;
        anyhow::ensure!(amount > 0, "claim has no positive issuance amount");

        // Bind the locally verified evidence to the exact account, transaction
        // ID, and balance increase before handing it to wallet signing code.
        let verified_claim =
            verifier.verify_claim_for_block(&evidence, account.as_bytes(), txid, amount)?;
        drop(txn);

        if work.is_none() {
            anyhow::ensure!(
                self.work_factory.work_generation_enabled(),
                "Work generation is disabled"
            );
        }
        self.wallets
            .receive_verified_claim(wallet_id, account, verified_claim, work)
    }

    /// Discover Bitcoin burn transactions from this node's retained account
    /// inventory and configured SPV providers. Provider and peer data are
    /// untrusted; only evidence accepted by this node's verifier is reported as
    /// verified, mature, or claimable.
    pub fn discover_bitcoin_deposits(
        &self,
        account: Account,
    ) -> anyhow::Result<BitcoinDepositLookup> {
        anyhow::ensure!(
            self.network_params.network.current_network.is_fastcoin(),
            "Bitcoin deposits are only available on Fastcoin networks"
        );

        let Some(verifier) = self.bitcoin_spv.as_ref() else {
            return Ok(BitcoinDepositLookup {
                providers_configured: false,
                p2wsh_history_complete: false,
                op_return_history_complete: false,
                transaction_data_complete: false,
                truncated: false,
                bitcoin_tip_height: None,
                required_confirmations: None,
                deposits: Vec::new(),
            });
        };

        let config = self.bitcoin_spv_config.as_ref();
        let providers_configured =
            config.is_some_and(|config| !config.provider_endpoints.is_empty());
        let mut lookup = BitcoinDepositLookup {
            providers_configured,
            p2wsh_history_complete: false,
            op_return_history_complete: false,
            transaction_data_complete: false,
            truncated: false,
            bitcoin_tip_height: Some(verifier.tip_height()),
            required_confirmations: Some(verifier.config().minimum_confirmations),
            deposits: Vec::new(),
        };

        let bitcoin_genesis = genesis_hash(verifier.config().network).to_byte_array();
        let provider_sync = self.bitcoin_provider_sync.as_ref();
        let mut candidates = std::collections::BTreeMap::<Txid, (i32, Option<Vec<u8>>)>::new();
        let mut claimed_txids = std::collections::HashSet::new();
        let mut claimed_evidence = std::collections::HashMap::new();
        if let Some(provider_sync) = provider_sync {
            match provider_sync.fetch_account_history(*account.as_bytes()) {
                Ok(history) => {
                    lookup.p2wsh_history_complete = history.p2wsh_history_complete;
                    lookup.op_return_history_complete = history.op_return_history_complete;
                    lookup.transaction_data_complete = history.raw_transactions_complete;
                    lookup.truncated = history.truncated;
                    for entry in history.transactions {
                        merge_bitcoin_deposit_candidate(
                            &mut candidates,
                            entry.txid,
                            entry.height,
                            entry.raw_transaction,
                        );
                    }
                }
                Err(error) => {
                    tracing::debug!(%error, %account, "Bitcoin account deposit discovery failed");
                }
            }
        }

        let read_txn = self.ledger.store.begin_read();
        let mut invalid_candidates = Vec::new();
        for row in self.ledger.store.bitcoin_spv.iter_candidates(
            &read_txn,
            &bitcoin_genesis,
            account.as_bytes(),
        )? {
            let (key, candidate) = row?;
            let txid = Txid::from_byte_array(key.transaction_id);
            let valid_candidate = deserialize::<Transaction>(&candidate.raw_transaction)
                .ok()
                .filter(|transaction| {
                    transaction.compute_txid() == txid
                        && verify_claim_outputs(
                            transaction,
                            account.as_bytes(),
                            genesis_hash(verifier.config().network),
                            txid,
                        )
                        .is_ok()
                });
            if valid_candidate.is_some() {
                merge_bitcoin_deposit_candidate(
                    &mut candidates,
                    txid,
                    0,
                    Some(candidate.raw_transaction),
                );
            } else {
                invalid_candidates.push((key, candidate));
            }
        }
        if !invalid_candidates.is_empty() {
            let mut write_txn = self.ledger.store.begin_write();
            for (key, inspected_candidate) in invalid_candidates {
                let current_candidate = self
                    .ledger
                    .store
                    .bitcoin_spv
                    .get_candidate(&write_txn, key)?;
                if current_candidate.as_ref() == Some(&inspected_candidate) {
                    self.ledger
                        .store
                        .bitcoin_spv
                        .delete_candidate(&mut write_txn, key)?;
                    discard_zero_only_evidence(
                        &self.ledger,
                        &mut write_txn,
                        BitcoinEvidenceKey {
                            bitcoin_genesis_hash: key.bitcoin_genesis_hash,
                            transaction_id: key.transaction_id,
                        },
                    )?;
                }
            }
            write_txn.commit();
        }
        let any = self.ledger.any();
        let mut account_block = any.account_head(&account);
        while let Some(block_hash) = account_block {
            let Some(block) = any.get_block(&block_hash) else {
                break;
            };
            if self
                .ledger
                .store
                .bitcoin_spv
                .has_claims_for_block(&read_txn, block_hash.as_bytes())?
            {
                let txid = txid_from_link_bytes(*block.source_or_link().as_bytes());
                claimed_txids.insert(txid);
                merge_bitcoin_deposit_candidate(&mut candidates, txid, 0, None);
                if let Some(payload) = self
                    .ledger
                    .store
                    .bitcoin_spv
                    .get_claim_evidence(&read_txn, block_hash.as_bytes())?
                {
                    if let Ok(evidence) = decode_candidate(payload)
                        && evidence.network == verifier.config().network
                        && evidence.transaction.claimed_txid == txid
                    {
                        claimed_evidence.insert(txid, evidence);
                    }
                }
            }
            account_block = (!block.previous().is_zero()).then_some(block.previous());
        }
        drop(any);

        // Cemented claims can outlive the candidate cache row. Reuse their
        // retained evidence to reconstruct the same account deposit record.
        // Look up only this account's claimed txids instead of scanning the
        // full evidence table on every account query.
        for txid in claimed_txids.iter().copied() {
            let evidence_key = BitcoinEvidenceKey {
                bitcoin_genesis_hash: bitcoin_genesis,
                transaction_id: txid.to_byte_array(),
            };
            let evidence = match claimed_evidence.get(&txid) {
                Some(evidence) => evidence.clone(),
                None => {
                    let Some(payload) = self
                        .ledger
                        .store
                        .bitcoin_spv
                        .get_evidence(&read_txn, evidence_key)?
                    else {
                        continue;
                    };
                    let Ok(evidence) = decode_candidate(payload) else {
                        continue;
                    };
                    evidence
                }
            };
            if evidence.network != verifier.config().network {
                continue;
            }
            let Ok(transaction) = deserialize::<Transaction>(&evidence.transaction.raw_transaction)
            else {
                continue;
            };
            if transaction.compute_txid() != evidence.transaction.claimed_txid
                || verify_claim_outputs(
                    &transaction,
                    account.as_bytes(),
                    genesis_hash(verifier.config().network),
                    evidence.transaction.claimed_txid,
                )
                .is_err()
            {
                continue;
            }
            merge_bitcoin_deposit_candidate(
                &mut candidates,
                evidence.transaction.claimed_txid,
                i32::try_from(evidence.merkle_proof.block_height).unwrap_or(i32::MAX),
                Some(evidence.transaction.raw_transaction),
            );
        }
        let mut evidence_fetches = 0;
        for (txid, (mut candidate_height, mut raw_transaction)) in candidates {
            if let Some(evidence) = claimed_evidence.get(&txid) {
                candidate_height =
                    i32::try_from(evidence.merkle_proof.block_height).unwrap_or(i32::MAX);
                raw_transaction = Some(evidence.transaction.raw_transaction.clone());
            }
            let Some(raw_transaction) = raw_transaction else {
                if claimed_txids.contains(&txid) {
                    lookup.transaction_data_complete = false;
                    lookup.deposits.push(BitcoinDeposit {
                        txid,
                        height: None,
                        confirmations: None,
                        status: BitcoinDepositStatus::EvidenceUnavailable,
                        claimable: false,
                        outputs: Vec::new(),
                    });
                }
                continue;
            };
            if raw_transaction.len() > 4_000_000 {
                lookup.transaction_data_complete = false;
                continue;
            }
            let transaction: Transaction = match deserialize::<Transaction>(&raw_transaction) {
                Ok(transaction) if transaction.compute_txid() == txid => transaction,
                _ => {
                    lookup.transaction_data_complete = false;
                    continue;
                }
            };
            let mut candidate_outputs = match verify_claim_outputs(
                &transaction,
                account.as_bytes(),
                genesis_hash(verifier.config().network),
                txid,
            ) {
                Ok(outputs) => outputs,
                // Electrum script history also reports transactions that spend
                // from a script without paying back into the burn script.
                Err(_) => continue,
            };

            // Keep provider-discovered transaction bytes in the same local
            // account inventory used by peer anti-entropy and later RPC calls.
            let candidate_key = BitcoinCandidateKey {
                bitcoin_genesis_hash: bitcoin_genesis,
                account: *account.as_bytes(),
                transaction_id: txid.to_byte_array(),
            };
            let candidate_inserted = {
                let mut candidate_txn = self.ledger.store.begin_write();
                let existing_candidate = self
                    .ledger
                    .store
                    .bitcoin_spv
                    .get_candidate(&candidate_txn, candidate_key)?;
                let account_announcement = existing_candidate
                    .as_ref()
                    .map(|candidate| candidate.account_announcement.clone())
                    .unwrap_or_default();
                let candidate_record = BitcoinCandidate {
                    raw_transaction: raw_transaction.clone(),
                    account_announcement,
                };
                if existing_candidate.as_ref() != Some(&candidate_record) {
                    if self
                        .ledger
                        .store
                        .bitcoin_spv
                        .put_candidate(&mut candidate_txn, candidate_key, &candidate_record)
                        .is_ok()
                    {
                        candidate_txn.commit();
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            if candidate_inserted {
                self.network_message_processor.announce_bitcoin_candidate(
                    bitcoin_genesis,
                    txid.to_byte_array(),
                    &raw_transaction,
                );
            }

            let mut height = u32::try_from(candidate_height)
                .ok()
                .filter(|height| *height > 0);
            // A peer may have delivered both the raw candidate and its SPV
            // proof. Use the proof's height to route it through the same local
            // verification path as provider-discovered deposits.
            if height.is_none() {
                let evidence_key = BitcoinEvidenceKey {
                    bitcoin_genesis_hash: bitcoin_genesis,
                    transaction_id: txid.to_byte_array(),
                };
                height = self
                    .ledger
                    .store
                    .bitcoin_spv
                    .get_evidence(&read_txn, evidence_key)?
                    .as_deref()
                    .and_then(|payload| decode_candidate(payload).ok())
                    .filter(|evidence| {
                        evidence.network == verifier.config().network
                            && evidence.transaction.claimed_txid == txid
                            && !matches!(
                                verifier.verify_claim(evidence, account.as_bytes()),
                                ClaimStatus::Invalid(_)
                            )
                    })
                    .map(|evidence| evidence.merkle_proof.block_height);
            }
            let mut confirmations = None;
            let mut status = if height.is_none() {
                BitcoinDepositStatus::Unconfirmed
            } else {
                BitcoinDepositStatus::EvidenceUnavailable
            };

            if height.is_some() {
                let evidence_key = BitcoinEvidenceKey {
                    bitcoin_genesis_hash: bitcoin_genesis,
                    transaction_id: txid.to_byte_array(),
                };
                let cached_payload = self
                    .ledger
                    .store
                    .bitcoin_spv
                    .get_evidence(&read_txn, evidence_key)?;
                let cached_evidence = cached_payload
                    .as_deref()
                    .and_then(|payload| decode_candidate(payload).ok())
                    .filter(|evidence| {
                        evidence.network == verifier.config().network
                            && evidence.transaction.claimed_txid == txid
                            && !matches!(
                                verifier.verify_claim(evidence, account.as_bytes()),
                                ClaimStatus::Invalid(_)
                            )
                    });
                let evidence = match cached_evidence {
                    Some(evidence) => Some(evidence),
                    None if claimed_evidence.get(&txid).is_some_and(|evidence| {
                        !matches!(
                            verifier.verify_claim(evidence, account.as_bytes()),
                            ClaimStatus::Invalid(_)
                        )
                    }) =>
                    {
                        claimed_evidence.get(&txid).cloned()
                    }
                    None if evidence_fetches < MAX_DEPOSIT_EVIDENCE_FETCHES_PER_LOOKUP => {
                        evidence_fetches += 1;
                        provider_sync.and_then(|provider_sync| {
                            provider_sync.fetch_evidence(txid, *account.as_bytes()).ok()
                        })
                    }
                    None => None,
                };

                if let Some(evidence) = evidence {
                    match crate::bitcoin_provider_sync::encode_provider_candidate(
                        &evidence,
                        verifier.config().network,
                        txid,
                        *account.as_bytes(),
                    ) {
                        Err(_) => status = BitcoinDepositStatus::InvalidEvidence,
                        Ok(evidence_payload) => {
                            height = Some(evidence.merkle_proof.block_height);
                            let mut write_txn = self.ledger.store.begin_write();
                            self.ledger.store.bitcoin_spv.put_evidence(
                                &mut write_txn,
                                evidence_key,
                                &evidence_payload,
                            )?;
                            write_txn.commit();
                            let (claim_status, verified_tip) =
                                verifier.verify_claim_with_tip(&evidence, account.as_bytes());
                            match claim_status {
                                ClaimStatus::Valid { outputs } => {
                                    candidate_outputs = outputs;
                                    confirmations = Some(
                                        verified_tip
                                            .saturating_sub(evidence.merkle_proof.block_height)
                                            .saturating_add(1),
                                    );
                                    status = BitcoinDepositStatus::Verified;
                                    self.network_message_processor
                                        .announce_bitcoin_proof(&evidence, *account.as_bytes());
                                }
                                ClaimStatus::Immature {
                                    outputs,
                                    confirmations: seen,
                                    ..
                                } => {
                                    candidate_outputs = outputs;
                                    confirmations = Some(seen);
                                    status = BitcoinDepositStatus::Immature;
                                    self.network_message_processor
                                        .announce_bitcoin_proof(&evidence, *account.as_bytes());
                                }
                                ClaimStatus::NotSynced => {
                                    status = BitcoinDepositStatus::HeadersNotSynced;
                                }
                                ClaimStatus::Invalid(_) => {
                                    status = BitcoinDepositStatus::InvalidEvidence;
                                }
                            }
                        }
                    }
                }
            }

            let outputs: Vec<_> = candidate_outputs
                .into_iter()
                .map(|output: ClaimOutput| {
                    let outpoint = BitcoinOutpointKey {
                        bitcoin_genesis_hash: bitcoin_genesis,
                        transaction_id: output.outpoint.txid.to_byte_array(),
                        output_index: output.outpoint.vout,
                    };
                    let claimed_by = self
                        .ledger
                        .store
                        .bitcoin_spv
                        .get_claim_for_outpoint(&read_txn, outpoint)?
                        .map(BlockHash::from_bytes);
                    anyhow::Ok(BitcoinDepositOutput {
                        vout: output.outpoint.vout,
                        satoshis: output.satoshis,
                        fastcoin_raw: output.raw_amount,
                        claimed_by,
                    })
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            let claimable = status == BitcoinDepositStatus::Verified
                && !outputs.is_empty()
                && outputs.iter().all(|output| output.claimed_by.is_none());
            lookup.deposits.push(BitcoinDeposit {
                txid,
                height,
                confirmations,
                status,
                claimable,
                outputs,
            });
        }
        lookup
            .deposits
            .sort_by(|a, b| b.height.cmp(&a.height).then_with(|| a.txid.cmp(&b.txid)));
        Ok(lookup)
    }

    pub fn new_null() -> Self {
        Self::new_null_with_callbacks(Default::default())
    }

    pub fn new_null_with_callbacks(callbacks: NodeCallbacks) -> Self {
        let args = NodeArgs {
            callbacks,
            ..NodeArgs::create_test_instance()
        };
        Self::new(args, true, NodeIdKeyFile::new_null())
    }

    pub(crate) fn new_with_args(args: NodeArgs) -> Self {
        Self::new(args, false, NodeIdKeyFile::default())
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id.public_key().into()
    }

    fn new(args: NodeArgs, is_nulled: bool, mut node_id_key_file: NodeIdKeyFile) -> Self {
        let steady_clock = if is_nulled {
            Arc::new(SteadyClock::new_null())
        } else {
            Arc::new(SteadyClock::default())
        };
        let startup_time = steady_clock.now();
        let mut tokio_runner = TokioRunner::new(args.config.io_threads);
        tokio_runner.start();
        let runtime = tokio_runner.handle().clone();

        let network_params = args.network_params;
        let current_network = network_params.network.current_network;
        let network_label = network_params.network.get_current_network_as_string();
        let application_path = args.data_path;
        let bitcoin_spv_config = args.bitcoin_spv_config;

        info!("Node started");
        info!("Currency: {}", CURRENCY_NAME);
        info!("Version: {}", rsnano_version_string());
        info!("{}", rsnano_build_info());
        info!("Network: {}", network_label);
        info!("Data path: {:?}", application_path);
        info!(
            "Genesis block: {}",
            network_params.ledger.genesis_block.hash()
        );
        info!(
            "Network identifier: {}",
            network_params.network_identifier()
        );
        info!(
            "Genesis account: {}",
            network_params.ledger.genesis_account.encode_account()
        );

        let mut config = args.config;
        let flags = args.flags;
        if flags.enable_voting {
            config.enable_voting = true;
        }

        let work_factory = Arc::new(
            WorkFactory::builder(runtime.clone())
                .local_work_pool(|p| {
                    p.threads(config.work_threads as usize)
                        .cpu_rate_limit(Duration::from_millis(config.pow_sleep_interval_ns as u64))
                        .opencl_config(config.opencl.clone())
                        .enable_gpu(config.enable_opencl)
                })
                .work_peers(config.work_peers.clone())
                .finish(),
        );
        info!(
            "Work pool threads: {} ({})",
            work_factory.work_threads(),
            if work_factory.has_opencl() {
                "OpenCL"
            } else {
                "CPU"
            }
        );
        info!("Work peers: {}", config.work_peers.len());

        let node_observer = args.event_sender;

        let global_config = &GlobalConfig {
            node_config: config.clone(),
            flags: flags.clone(),
            network_params: network_params.clone(),
        };
        let node_id_key = node_id_key_file.initialize(&application_path).unwrap();
        let node_id = NodeId::from(&node_id_key);
        info!("Node ID: {}", node_id);

        let stats = Arc::new(Stats::new(Default::default()));
        let mut stats_collector = StatsCollector::new();
        let mut container_info = ContainerInfoFactory::new();

        let bootstrap_weights = if network_params.network.is_live_network()
            || network_params.network.is_beta_network()
        {
            get_bootstrap_weights(current_network)
        } else {
            Default::default()
        };

        let fs = if is_nulled {
            NullableFilesystem::new_null()
        } else {
            NullableFilesystem::default()
        };

        if !fs.exists(&application_path) {
            fs.create_dir_all(&application_path)
                .expect("Could not create data dir");
            fs.set_permissions(&application_path, Permissions::from_mode(0o700))
                .expect("Could not set data dir permissions");
        }

        let mut ledger_path = application_path.clone();
        ledger_path.push("data.ldb");

        let lmdb_env_factory = if is_nulled {
            LmdbEnvironmentFactory::new_null()
        } else {
            LmdbEnvironmentFactory::default()
        };

        info!("LMDB sync strategy: {:?}", config.lmdb_config.sync);
        info!("Loading ledger, this may take a while...");
        let (ledger_tx, ledger_rx) = backpressure_channel::channel(1024 * 16);
        let ledger_tx2 = ledger_tx.clone();
        let ledger = LedgerBuilder::new(&ledger_path)
            .env_factory(&lmdb_env_factory)
            .config(config.lmdb_config.clone())
            .constants(network_params.ledger.clone())
            .min_rep_weight(config.representative_vote_weight_minimum)
            .bootstrap_weights(bootstrap_weights)
            .consistency_check(!flags.skip_consistency_check)
            .stats(stats.clone())
            .publish_to(move |ev| {
                ledger_tx2
                    .send(LedgerPipelineEvent::Ledger(ev))
                    .expect("channel should be open")
            })
            .finish();

        let ledger = match ledger {
            Ok(i) => i,
            Err(e) => {
                panic!("Could not open ledger: {:?}. Details: {:?}", ledger_path, e)
            }
        };

        // hard coded version! TODO: read version from Cargo
        info!("Database backend: {}", ledger.store_vendor());

        let rep_weights = ledger.rep_weights.clone();

        let mut event_queues_info = ContainerInfoFactory::new();
        let ledger_tx2 = ledger_tx.clone();
        event_queues_info.add_leaf("ledger", move || ledger_tx2.len());

        let ledger = Arc::new(ledger);
        let bitcoin_spv = bitcoin_spv_config.clone().map(|config| {
            initialize_bitcoin_spv(&ledger, config)
                .expect("Failed to initialize persisted Fastcoin Bitcoin SPV state")
        });
        let header_update_lock = Arc::new(Mutex::new(()));
        info!(
            "Block count:     {}",
            ledger.block_count().to_formatted_string(&Locale::en)
        );
        info!(
            "Confirmed count: {}",
            ledger.confirmed_count().to_formatted_string(&Locale::en)
        );
        info!(
            "Account count:   {}",
            ledger.account_count().to_formatted_string(&Locale::en)
        );
        info!(
            "Representative count: {}",
            rep_weights.len().to_formatted_string(&Locale::en)
        );

        log_bootstrap_weights(&rep_weights);

        let thread_factory = if is_nulled {
            ThreadFactory::new_null()
        } else {
            ThreadFactory::default()
        };

        let mut ledger_event_handlers = EventHandlerRegistry::<LedgerPipelineEvent>::default();
        let mut backpressure_handlers = BackpressureHandlerRegistry::default();

        let syn_cookies = Arc::new(SynCookies::new(network_params.network.max_peers_per_ip));

        let workers = Arc::new(ThreadPool::new(
            config.background_threads as usize,
            "Worker".to_string(),
        ));
        let mut ticker_pool = TickerPool::with_thread_pool(workers.clone());

        let mut inbound_message_queue =
            InboundMessageQueue::new(config.message_processor.max_queue);
        if let Some(cb) = args.callbacks.on_inbound {
            inbound_message_queue.set_inbound_callback(cb);
        }
        if let Some(cb) = args.callbacks.on_inbound_dropped {
            inbound_message_queue.set_inbound_dropped_callback(cb);
        }
        let inbound_message_queue = Arc::new(inbound_message_queue);

        let mut network = Network::new(config.network.clone());

        let (channel_event_processor, channel_event_sender) =
            EventProcessor::<ChannelEvent>::new("channel_events", 128);

        network.publish_to(channel_event_sender);
        runtime.spawn(run_loopback_channel_adapter(
            network.loopback().clone(),
            node_id,
            current_network,
            inbound_message_queue.clone(),
        ));
        let network = Arc::new(RwLock::new(network));

        let mut network_filter = NetworkFilter::new(config.network_duplicate_filter_size);
        network_filter.age_cutoff = config.network_duplicate_filter_cutoff;
        let network_filter = Arc::new(network_filter);

        let unchecked = Arc::new(Mutex::new(UncheckedMap::new(
            config.max_unchecked_blocks as usize,
        )));

        let rep_tracker = Arc::new(
            RepresentativeTracker::builder()
                .rep_weights(rep_weights.clone())
                .online_weight_minimum(config.online_weight_minimum)
                .representative_weight_minimum(config.representative_vote_weight_minimum)
                .finish(),
        );

        let online_weight_sampler =
            OnlineWeightSampler::new(ledger.clone(), network_params.network.current_network);

        let mut online_weight_calculation =
            OnlineWeightCalculation::new(online_weight_sampler, rep_tracker.clone());
        // Make sure that online weight is properly calculated from the beginning;
        online_weight_calculation.tick(&CancellationToken::new());
        ticker_pool.insert(
            online_weight_calculation,
            RepresentativeTracker::default_interval_for(current_network),
        );

        let mut message_sender =
            MessageSender::new(stats.clone(), network_params.network.protocol_info());

        let message_publisher_l = Arc::new(Mutex::new(message_sender.clone()));

        if let Some(callback) = &args.callbacks.on_publish {
            message_sender.set_published_callback(callback.clone());
        }

        let message_flooder = MessageFlooder::new(
            rep_tracker.clone(),
            network.clone(),
            stats.clone(),
            message_sender.clone(),
        );

        let telemetry_config = TelementryConfig {
            enable_ongoing_broadcasts: !flags.disable_providing_telemetry_metrics,
        };
        let telemetry_factory = TelemetryFactory {
            ledger: ledger.clone(),
            network_identifier: network_params.network_identifier(),
            network: network.clone(),
            node_id_key: node_id_key.clone(),
            unchecked: unchecked.clone(),
            startup_time,
            clock: steady_clock.clone(),
        };
        let telemetry = Arc::new(Telemetry::new(
            telemetry_factory,
            telemetry_config,
            stats.clone(),
            network_params.network_identifier(),
            network_params.clone(),
            network.clone(),
            message_sender.clone(),
            steady_clock.clone(),
        ));

        let bootstrap_responder = Arc::new(BootstrapResponder::new(
            config.bootstrap_server.clone(),
            stats.clone(),
            ledger.clone(),
            message_sender.clone(),
        ));

        let vote_processor_queue = Arc::new(VoteProcessorQueue::new(
            config.vote_processor.clone(),
            stats.clone(),
        ));

        let vote_history = Arc::new(LocalVoteHistory::new(
            network_params.network.current_network,
        ));

        let confirming_set = Arc::new(ConfirmingSet::new(
            config.confirming_set.clone(),
            ledger.clone(),
            stats.clone(),
        ));

        let ledger_tx2 = ledger_tx.clone();
        confirming_set.set_event_publisher(Box::new(move |event| {
            ledger_tx2
                .send(LedgerPipelineEvent::ConfirmingSet(event))
                .expect("channel should be open");
        }));

        let mut aec_event_handlers = EventHandlerRegistry::<AecFact>::default();

        let vote_cache = Arc::new(VoteCache::new(
            config.vote_cache.clone(),
            vote_processor_queue.clone(),
        ));
        aec_event_handlers.add(vote_cache.clone());

        let fork_cache = Arc::new(RwLock::new(ForkCache::with(
            config.fork_cache_max_size,
            config.fork_cache_max_forks_per_root,
        )));

        let block_processor_config = ProcessQueueConfig::from(global_config);
        let block_processor_queue = Arc::new(BlockProcessorQueue::new(block_processor_config));

        let unchecked_reenqueuer = UncheckedBlockReenqueuer::new(
            unchecked.clone(),
            ledger.clone(),
            block_processor_queue.clone(),
            steady_clock.clone(),
        );
        ticker_pool.insert(unchecked_reenqueuer.clone(), Duration::from_secs(1));
        let bitcoin_provider_sync = match (&bitcoin_spv_config, &bitcoin_spv) {
            (Some(config), Some(verifier)) => BitcoinProviderSync::new(
                config,
                verifier.clone(),
                ledger.clone(),
                header_update_lock.clone(),
                unchecked_reenqueuer.clone(),
            )
            .expect("Failed to initialize Bitcoin SPV providers")
            .map(Arc::new),
            _ => None,
        };
        if let Some(verifier) = bitcoin_spv.clone() {
            ticker_pool.insert(
                BitcoinClaimReenqueuer::new(
                    unchecked.clone(),
                    ledger.clone(),
                    verifier,
                    unchecked_reenqueuer.clone(),
                ),
                Duration::from_secs(1),
            );
        }

        let mut wallets_path = application_path.clone();
        wallets_path.push("wallets.ldb");

        let wallets_env = if is_nulled {
            Arc::new(LmdbEnvironment::new_null())
        } else {
            let options = EnvironmentOptions {
                path: wallets_path,
                max_dbs: 128,
                map_size: 1024 * 1024 * 1024,
                flags: EnvironmentFlags::NO_SUB_DIR
                    | EnvironmentFlags::NO_TLS
                    | EnvironmentFlags::NO_READAHEAD,
            };
            Arc::new(
                lmdb_env_factory
                    .create(options)
                    .expect("Could not create LMDB env for wallets"),
            )
        };

        let wallets_config = global_config.wallets_config();

        let mut wallets = Wallets::new(
            wallets_config.clone(),
            wallets_env,
            ledger.clone(),
            network_params.work.clone(),
            steady_clock.clone(),
        );
        if !is_nulled {
            wallets.initialize().expect("Could not create wallet");
        }

        let wallets = Arc::new(wallets);

        let (tx_work, rx_work) = mpsc::channel();
        wallets.set_work_queue(tx_work);

        let (tx_block, rx_block) = mpsc::channel();
        wallets.set_block_queue(tx_block);

        let wallet_work = WalletWorkProvider::new(wallets.clone(), rx_work, work_factory.clone());

        std::thread::Builder::new()
            .name("Wallet work".to_owned())
            .spawn(move || {
                wallet_work.run();
            })
            .unwrap();

        let wallet_blocks =
            WalletBlockProcessor::new(rx_block, wallets.clone(), block_processor_queue.clone());

        std::thread::Builder::new()
            .name("Wallet blocks".to_owned())
            .spawn(move || wallet_blocks.run())
            .unwrap();

        let wallet_reps = Arc::new(Mutex::new(WalletRepresentatives::new(
            wallets_config.voting_enabled,
            wallets_config.vote_minimum,
            ledger.rep_weights.clone(),
            wallets.clone(),
            rep_tracker.clone(),
        )));
        wallet_reps.lock().unwrap().compute_reps();

        let vote_broadcaster = Arc::new(VoteBroadcaster::new(
            vote_processor_queue.clone(),
            message_flooder.clone(),
            stats.clone(),
        ));

        let vote_generators = Arc::new(VoteGenerators::new(
            ledger.clone(),
            wallet_reps.clone(),
            vote_history.clone(),
            stats.clone(),
            &config,
            &network_params,
            vote_broadcaster,
            message_sender.clone(),
            steady_clock.clone(),
        ));

        let base_latency = match current_network {
            NetworkType::NanoDevNetwork | NetworkType::FastcoinDevNetwork => {
                Duration::from_millis(25)
            }
            _ => Duration::from_millis(1000),
        };

        let (aec_tx, aec_rx) = backpressure_channel::channel(1024 * 5);
        let aec_rx2 = aec_tx.clone();
        event_queues_info.add_leaf("aec", move || aec_rx2.len());

        let active_elections = Arc::new(AecService::new(
            config.active_elections.clone(),
            base_latency,
        ));
        active_elections.set_observer(aec_tx.clone());

        let block_rate_calculator = BlockRateCalculator::new(steady_clock.clone(), ledger.clone());
        let block_rates = block_rate_calculator.rates().clone();
        ticker_pool.insert(block_rate_calculator, Duration::from_millis(500));
        let cps_limiter = if config.cps_limit > 0 {
            info!(
                "Confirmations per second (CPS) is limited to: {}",
                config.cps_limit
            );
            CpsLimiter::new(block_rates.clone(), config.cps_limit as usize)
        } else {
            info!("Unlimited confirmations per second (CPS)!");
            CpsLimiter::unlimited()
        };

        let vote_applier = VoteApplier::new(
            active_elections.clone(),
            rep_tracker.clone(),
            steady_clock.clone(),
            rep_weights.clone(),
        );

        let vote_processor = Arc::new(VoteProcessor::new(
            vote_processor_queue.clone(),
            vote_applier,
            stats.clone(),
        ));

        let recently_cemented = Arc::new(Mutex::new(BoundedVecDeque::new(
            config.confirmation_history_size,
        )));

        let winner_block_broadcaster = Arc::new(Mutex::new(WinnerBlockBroadcaster::new(
            steady_clock.clone(),
            current_network,
            message_flooder.clone(),
            rep_tracker.clone(),
            network.clone(),
        )));

        let confirm_req_sender = ConfirmReqSender::new(stats.clone(), steady_clock.clone());

        let election_schedulers = Arc::new(ElectionSchedulers::new(
            config.clone(),
            active_elections.clone(),
            ledger.clone(),
            stats.clone(),
            vote_cache.clone(),
            confirming_set.clone(),
            rep_tracker.clone(),
            steady_clock.clone(),
        ));
        ledger_event_handlers.add(election_schedulers.clone());

        let mut bootstrap_sender = MessageSender::new_with_buffer_size(
            stats.clone(),
            network_params.network.protocol_info(),
            512,
        );

        if let Some(callback) = &args.callbacks.on_publish {
            bootstrap_sender.set_published_callback(callback.clone());
        }

        let latest_keepalives = Arc::new(Mutex::new(LatestKeepalives::default()));
        let handshake_stats = Arc::new(HandshakeStats::default());

        let inbound_queue_clone = inbound_message_queue.clone();
        let try_enqueue = Arc::new(move |msg, channel| inbound_queue_clone.put(msg, channel));

        let data_receiver_factory = Box::new(NanoDataReceiverFactory::new(
            &network,
            try_enqueue,
            network_filter.clone(),
            stats.clone(),
            handshake_stats.clone(),
            syn_cookies.clone(),
            node_id_key.clone(),
            latest_keepalives.clone(),
            network_params.network_identifier(),
            if network_params.network.current_network.is_fastcoin() && bitcoin_spv.is_some() {
                rsnano_messages::FASTCOIN_BITCOIN_CAPABILITIES
                    | if bitcoin_provider_sync.is_some() {
                        rsnano_messages::CAPABILITY_BITCOIN_ACCOUNT_SEARCH
                    } else {
                        0
                    }
            } else {
                0
            },
            network_params.network.protocol_info(),
        ));

        network
            .write()
            .unwrap()
            .set_data_receiver_factory(data_receiver_factory);

        let network_adapter = Arc::new(TcpNetworkAdapter::new(
            network.clone(),
            steady_clock.clone(),
            runtime.clone(),
        ));

        let peer_connector = Arc::new(PeerConnector::new(
            config.tcp.connect_timeout,
            network_adapter.clone(),
            runtime.clone(),
        ));

        let keepalive_factory = Arc::new(KeepaliveMessageFactory::new(
            network.clone(),
            Peer::new(config.external_address.clone(), config.external_port),
        ));

        let keepalive_publisher = Arc::new(KeepalivePublisher::new(
            network.clone(),
            peer_connector.clone(),
            message_sender.clone(),
            keepalive_factory.clone(),
        ));

        let rep_crawler = Arc::new(RepCrawler::new(
            rep_tracker.clone(),
            stats.clone(),
            config.rep_crawler_query_timeout,
            config.clone(),
            network_params.clone(),
            network.clone(),
            ledger.clone(),
            steady_clock.clone(),
            message_sender.clone(),
            keepalive_publisher.clone(),
            active_elections.clone(),
            runtime.clone(),
        ));
        aec_event_handlers.add(rep_tracker.clone());
        aec_event_handlers.add(rep_crawler.clone());

        // BEWARE: `bootstrap` takes `network.port` instead of `config.peering_port` because when the user doesn't specify
        //         a peering port and wants the OS to pick one, the picking happens when `network` gets initialized
        //         (if UDP is active, otherwise it happens when `bootstrap` gets initialized), so then for TCP traffic
        //         we want to tell `bootstrap` to use the already picked port instead of itself picking a different one.
        //         Thus, be very careful if you change the order: if `bootstrap` gets constructed before `network`,
        //         the latter would inherit the port from the former (if TCP is active, otherwise `network` picks first)
        //
        let tcp_listener = Arc::new(TcpListener::new(
            network.read().unwrap().listening_port(),
            network_adapter.clone(),
            runtime.clone(),
        ));

        let request_aggregator = Arc::new(RequestAggregator::new(
            config.request_aggregator.clone(),
            stats.clone(),
            vote_generators.clone(),
            ledger.clone(),
        ));

        let backlog_scan = Arc::new(BacklogScan::new(global_config.into(), ledger.clone()));

        if config.bounded_backlog.max_backlog == 0 {
            config.enable_bounded_backlog = false;
        }
        if !config.enable_bounded_backlog {
            config.bounded_backlog.max_backlog = 0;
        }

        let should_throttle_block_processor: Arc<dyn Fn() -> bool + Send + Sync>;
        let bounded_backlog =
            if config.enable_bounded_backlog && config.bounded_backlog.max_backlog > 0 {
                info!(
                    "Bounded backlog enabled: max backlog={}, batch_size={}",
                    config.bounded_backlog.max_backlog, config.bounded_backlog.rollback_batch_size,
                );

                let backlog = Arc::new(BoundedBacklog::new(
                    config.bounded_backlog.clone(),
                    ledger.clone(),
                ));
                let backlog2 = backlog.clone();
                should_throttle_block_processor =
                    Arc::new(move || backlog2.should_throttle_block_processor());
                ledger_event_handlers.add(backlog.clone());
                backpressure_handlers.add(backlog.clone());
                stats_collector.add_source(backlog.clone());
                container_info.add("bounded_backlog", backlog.clone());
                Some(backlog)
            } else {
                info!("Bounded backlog is disabled!");
                should_throttle_block_processor = Arc::new(|| false);
                None
            };

        let track_conf_times = TrackConfirmationTimes::default();
        let conf_time_stats = track_conf_times.stats();
        ledger_event_handlers.add_mut(track_conf_times);

        let bootstrapper = Arc::new(Bootstrapper::new(
            block_processor_queue.clone(),
            ledger.clone(),
            stats.clone(),
            network.clone(),
            message_sender.clone(),
            global_config.node_config.bootstrap.clone(),
        ));
        if let Some(provider_sync) = &bitcoin_provider_sync {
            provider_sync.set_bootstrapper(&bootstrapper);
        }
        ledger_event_handlers.add(bootstrapper.clone());

        // Nano-family ledgers bootstrap from their genesis account. Fastcoin
        // starts empty and will bootstrap claim evidence from peers.
        if network_params.ledger.has_ledger_genesis {
            bootstrapper.enqueue(network_params.ledger.genesis_account);
        }

        let mut aec_ticker = AecTicker::new(active_elections.clone(), steady_clock.clone());

        aec_ticker.add_plugin(ConfirmationSolicitorPlugin {
            message_flooder: message_flooder.clone(),
            rep_tracker: rep_tracker.clone(),
            winner_block_broadcaster: winner_block_broadcaster.clone(),
            confirm_req_sender,
        });

        let mut bootstrap_stale =
            BootstrapStaleElections::new(bootstrapper.clone(), steady_clock.clone());
        bootstrap_stale.set_stale_threshold(config.bootstrap_stale_threshold);
        let bootstrap_stale_stats = bootstrap_stale.stats.clone();
        aec_ticker.add_plugin(bootstrap_stale);

        let local_block_broadcaster = Arc::new(LocalBlockBroadcaster::new(
            config.local_block_broadcaster.clone(),
            stats.clone(),
            ledger.clone(),
            confirming_set.clone(),
            message_flooder.clone(),
            !flags.disable_block_processor_republishing,
        ));

        ledger_event_handlers.add_mut(LocalBlockBroadcasterPlugin::new(
            local_block_broadcaster.clone(),
        ));

        let vote_cache_w = Arc::downgrade(&vote_cache);
        let active_w = Arc::downgrade(&active_elections);
        let scheduler_w = Arc::downgrade(&election_schedulers);
        let confirming_set_w = Arc::downgrade(&confirming_set);
        let local_block_broadcaster_w = Arc::downgrade(&local_block_broadcaster);

        ledger.set_can_roll_back(move |hash| {
            if let Some(i) = vote_cache_w.upgrade()
                && i.contains(hash)
            {
                return false;
            }

            if let Some(i) = active_w.upgrade() {
                if i.is_active_hash(hash) || i.was_recently_confirmed(hash) {
                    return false;
                }
            }

            if let Some(i) = scheduler_w.upgrade()
                && i.contains(hash)
            {
                return false;
            }

            if let Some(i) = confirming_set_w.upgrade()
                && i.contains(hash)
            {
                return false;
            }

            if let Some(i) = local_block_broadcaster_w.upgrade()
                && i.contains(hash)
            {
                return false;
            }
            true
        });

        let mut channel_event_handlers = EventHandlerRegistry::<ChannelEvent>::default();
        channel_event_handlers.add(inbound_message_queue.clone());
        channel_event_handlers.add(rep_tracker.clone());
        channel_event_handlers.add(bootstrap_responder.clone());
        channel_event_handlers.add(vote_processor_queue.clone());
        channel_event_handlers.add(LatestKeepalivesCleanup::new(latest_keepalives.clone()));
        channel_event_handlers.add(network_adapter.clone());
        channel_event_handlers.add(request_aggregator.clone());
        channel_event_handlers.add(bootstrapper.clone());
        channel_event_handlers.add(telemetry.clone());
        channel_event_handlers.add(rep_crawler.clone());

        #[cfg(feature = "ledger_snapshots")]
        let ledger_snapshots = {
            let wallet_reps2 = wallet_reps.clone();
            Arc::new(LedgerSnapshots::new(
                ledger.clone(),
                move || {
                    // TODO: make this nice:
                    let mut keys = Vec::new();
                    wallet_reps2.lock().unwrap().rep_priv_keys(&mut keys);
                    // For simplicity only take the first key.
                    // TODO: allow multiple keys
                    keys.pop()
                },
                message_flooder.clone(),
                rep_tracker.clone(),
            ))
        };

        let network_message_processor = Arc::new(NetworkMessageProcessor::new(
            stats.clone(),
            network.clone(),
            network_filter.clone(),
            block_processor_queue.clone(),
            wallet_reps.clone(),
            request_aggregator.clone(),
            vote_processor_queue.clone(),
            telemetry.clone(),
            bootstrap_responder.clone(),
            bootstrapper.clone(),
            network_params.work.clone(),
            ledger.clone(),
            bitcoin_spv.clone(),
            bitcoin_provider_sync.clone(),
            unchecked_reenqueuer.clone(),
            header_update_lock.clone(),
            message_publisher_l.clone(),
            #[cfg(feature = "ledger_snapshots")]
            ledger_snapshots.clone(),
        ));

        if network_params.network.current_network.is_fastcoin() && bitcoin_spv.is_some() {
            ticker_pool.insert(
                BitcoinAccountSyncTicker(network_message_processor.clone()),
                Duration::from_secs(60),
            );
        }

        let block_processor = Arc::new(BlockProcessor::new(
            block_processor_queue.clone(),
            ledger.clone(),
            unchecked.clone(),
            unchecked_reenqueuer.clone(),
            steady_clock.clone(),
            bitcoin_spv.clone(),
            header_update_lock.clone(),
            bitcoin_provider_sync.clone(),
            Some(network_message_processor.clone()),
        ));
        block_processor.set_should_throttle(should_throttle_block_processor);

        let network_threads = Arc::new(Mutex::new(NetworkThreads::new(
            network.clone(),
            peer_connector.clone(),
            flags.clone(),
            network_params.clone(),
            config.network.clone(),
            stats.clone(),
            syn_cookies.clone(),
            network_filter.clone(),
            keepalive_factory.clone(),
            latest_keepalives.clone(),
            message_flooder.clone(),
            steady_clock.clone(),
        )));

        let message_processor = Mutex::new(MessageProcessor::new(
            config.clone(),
            inbound_message_queue.clone(),
            network_message_processor.clone(),
        ));

        if !flags.disable_rep_crawler {
            channel_event_handlers.add(RepCrawlerOnEstablishedHandler::new(Arc::downgrade(
                &rep_crawler,
            )));
        }

        let vote_rebroadcast_queue = Arc::new(
            VoteRebroadcastQueue::build()
                .max_len(config.vote_rebroadcaster_max_queue)
                .stats(stats.clone())
                .finish(),
        );

        let vote_rebroadcaster = VoteRebroadcaster::new(
            vote_rebroadcast_queue.clone(),
            message_flooder.clone(),
            rep_weights.clone(),
            steady_clock.clone(),
            config.rebroadcast_history.clone(),
        );

        channel_event_handlers.add(KeepaliveOnEstablishedHandler::new(
            Arc::downgrade(&keepalive_factory),
            Arc::downgrade(&message_publisher_l),
        ));

        channel_event_processor.start("channel_ev", channel_event_handlers);

        if !work_factory.work_generation_enabled() {
            info!("Work generation is disabled");
        }

        info!(
            "Outbound bandwidth limit: {} bytes/s, burst ratio: {}",
            config.network.limiter.generic_limit, config.network.limiter.generic_burst_ratio
        );

        let has_local_reps = {
            let reps = wallet_reps.lock().unwrap();
            let has_local_reps = reps.voting_reps() > 0;
            if has_local_reps {
                info!(
                    "Found {} local representatives in wallets",
                    reps.voting_reps()
                );
                for rep in reps.rep_accounts() {
                    info!("Local representative: {}", rep.encode_account());
                }
            }

            has_local_reps
        };

        if has_local_reps {
            if config.enable_voting {
                let voting_reps = wallet_reps.lock().unwrap().voting_reps();
                info!(
                    "Voting is enabled, more system resources will be used, local representatives: {voting_reps}"
                );
                if voting_reps > 1 {
                    warn!("Voting with more than one representative can limit performance");
                }
            } else {
                warn!(
                    "Found local representatives in wallets, but voting is disabled. To enable voting, set `[node] enable_voting=true`n the `config-node.toml` file or use `--enable_voting` command line argument"
                );
            }
        }

        let is_dev_network = network_params.network.is_dev_network();
        let time_factory = SystemTimeFactory::default();

        let peer_cache_updater = PeerCacheUpdater::new(
            network.clone(),
            ledger.clone(),
            time_factory,
            stats.clone(),
            if network_params.network.is_dev_network() {
                Duration::from_secs(10)
            } else {
                Duration::from_hours(1)
            },
        );
        ticker_pool.insert(
            peer_cache_updater,
            if is_dev_network {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(15)
            },
        );

        let peer_cache_connector = PeerCacheConnector::new(
            ledger.clone(),
            peer_connector.clone(),
            stats.clone(),
            config.network.cached_peer_reachout,
        );
        if !config.network.peer_reachout.is_zero() {
            ticker_pool.insert(peer_cache_connector, config.network.cached_peer_reachout);
        }

        if config.enable_monitor {
            let monitor = NodeMonitor::new(
                ledger.clone(),
                network.clone(),
                rep_tracker.clone(),
                active_elections.clone(),
                block_rates.clone(),
            );
            ticker_pool.insert(monitor, config.monitor.interval)
        }

        let wallets_ticker = WalletsTicker(wallets.clone());
        ticker_pool.insert(wallets_ticker, Duration::from_millis(500));

        let mut wallet_reps_checker = WalletRepsChecker::new(wallet_reps.clone());
        wallet_reps_checker.add_consumer(vote_rebroadcast_queue.clone());
        ticker_pool.insert(
            wallet_reps_checker,
            if is_dev_network {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(60)
            },
        );

        let rep_tiers = Arc::new(CurrentRepTiers::new());
        let mut rep_tiers_calculator =
            RepTiersCalculator::new(rep_weights.clone(), rep_tracker.clone(), stats.clone());
        rep_tiers_calculator.add_tiers_consumer(vote_processor_queue.clone());
        rep_tiers_calculator.add_tiers_consumer(vote_rebroadcast_queue.clone());
        rep_tiers_calculator.add_tiers_consumer(rep_tiers.clone());
        ticker_pool.insert(
            rep_tiers_calculator,
            if is_dev_network {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(10)
            },
        );

        let wallet_backup = WalletBackup {
            data_path: application_path.clone(),
            wallets: wallets.clone(),
        };
        if !flags.disable_backup {
            ticker_pool.insert(wallet_backup, Duration::from_mins(5));
        }

        let receivable_search = ReceivableSearch::new(wallets.clone());
        if !flags.disable_search_pending {
            ticker_pool.insert(
                receivable_search,
                if is_dev_network {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(5)
                },
            );
        }

        let local_reps_computation = LocalRepsComputation::new(wallet_reps.clone());
        ticker_pool.insert(
            local_reps_computation,
            if is_dev_network {
                Duration::from_millis(10)
            } else {
                Duration::from_secs(10)
            },
        );
        let message_flooder = Arc::new(Mutex::new(message_flooder.clone()));

        let recently_cemented_inserter = RecentlyCementedInserter {
            recently_cemented: recently_cemented.clone(),
        };

        let bootstrap_election_activator = BootstrapElectionActivator {
            active_elections: active_elections.clone(),
            vote_cache: vote_cache.clone(),
            stats: stats.clone(),
        };

        let local_votes_remover = LocalVotesRemover {
            active_elections: active_elections.clone(),
            vote_history: vote_history.clone(),
        };

        let aec_fork_inserter = Arc::new(AecForkInserter {
            fork_cache: fork_cache.clone(),
            active_elections: active_elections.clone(),
            vote_cache: vote_cache.clone(),
        });

        let aec_voter = Arc::new(Mutex::new(AecVoter::new(
            active_elections.clone(),
            vote_generators.clone(),
            steady_clock.clone(),
            current_network,
            cps_limiter,
        )));

        // With ledger_snapshots we never vote for forked blocks!
        #[cfg(not(feature = "ledger_snapshots"))]
        {
            use crate::consensus::ForkInserterPlugin;

            ledger_event_handlers.add_mut(ForkInserterPlugin::new(aec_fork_inserter.clone()));
        }

        #[cfg(feature = "ledger_snapshots")]
        {
            ledger_event_handlers.add_mut(ForkDetector::new(
                ledger.clone(),
                ledger_snapshots.clone(),
                active_elections.clone(),
            ));
        }

        let aec_fact_processor = AecFactProcessor {
            node_observer: node_observer.clone(),
            election_schedulers: election_schedulers.clone(),
            network_filter: network_filter.clone(),
            bootstrap_election_activator,
            recently_cemented_inserter,
            vote_rebroadcast_queue: vote_rebroadcast_queue.clone(),
            vote_processor: vote_processor.clone(),
            block_processor_queue: block_processor_queue.clone(),
            confirming_set: confirming_set.clone(),
            active_elections: active_elections.clone(),
            clock: steady_clock.clone(),
            local_votes_remover,
            aec_fork_inserter,
            stats: stats.clone(),
            winner_block_broadcaster: winner_block_broadcaster.clone(),
            bootstrapper: bootstrapper.clone(),
            plugins: aec_event_handlers,
        };

        spawn_backpressure_processor("AEC ev proc", aec_rx, aec_fact_processor);

        let dependent_elections_confirmer = DependentElectionsConfirmer {
            confirming_set: confirming_set.clone(),
            active_elections: active_elections.clone(),
            clock: steady_clock.clone(),
        };

        let fork_cache_updater = ForkCacheUpdater::new(fork_cache.clone());

        let ledger_event_processor_stats = Arc::new(LedgerEventProcessorStats::default());
        let ledger_event_processor = LedgerEventProcessor {
            node_event_sender: node_observer.clone(),
            dependent_elections_confirmer,
            confirming_set: confirming_set.clone(),
            stats: ledger_event_processor_stats.clone(),
            vote_history: vote_history.clone(),
            active_elections: active_elections.clone(),
            block_processor_queue: block_processor_queue.clone(),
            fork_cache_updater,
            plugins: ledger_event_handlers,
            backpressure_plugins: backpressure_handlers,
        };

        spawn_backpressure_processor("Ledger ev proc", ledger_rx, ledger_event_processor);

        vote_processor.add_observer(aec_tx);

        stats_collector.add_source(stats.clone());
        stats_collector.add_source(rep_tracker.clone());
        stats_collector.add_source(fork_cache.clone());
        stats_collector.add_source(active_elections.clone());
        stats_collector.add_source(vote_rebroadcaster.stats.clone());
        stats_collector.add_source(election_schedulers.clone());
        stats_collector.add_source(network.clone());
        stats_collector.add_source(backlog_scan.clone());
        stats_collector.add_source(handshake_stats);
        stats_collector.add_source(inbound_message_queue.clone());
        stats_collector.add_source(bootstrap_stale_stats);
        stats_collector.add_source(block_processor.clone());
        stats_collector.add_source(block_processor_queue.clone());
        stats_collector.add_source(conf_time_stats);
        stats_collector.add_source(winner_block_broadcaster.clone());
        stats_collector.add_source(bootstrapper.clone());
        stats_collector.add_source(unchecked.clone());
        stats_collector.add_source(unchecked_reenqueuer.stats().clone());
        stats_collector.add_source(ledger_event_processor_stats);
        stats_collector.add_source(vote_cache.clone());

        container_info.add("work", work_factory.clone());
        container_info.add("ledger", ledger.clone());
        container_info.add("active", active_elections.clone());
        container_info.add("network", network.clone());
        container_info.add("syn_cookies", syn_cookies);
        container_info.add("telemetry", telemetry.clone());
        container_info.add("wallets", wallets.clone());
        container_info.add("vote_processor", vote_processor_queue.clone());
        container_info.add("rep_crawler", rep_crawler.clone());
        container_info.add("block_processor", block_processor_queue.clone());
        container_info.add("online_reps", rep_tracker.clone());
        container_info.add("history", vote_history.clone());
        container_info.add("confirming_set", confirming_set.clone());
        container_info.add("request_aggregator", request_aggregator.clone());
        container_info.add("election_scheduler", election_schedulers.clone());
        container_info.add("vote_cache", vote_cache.clone());
        container_info.add("vote_generators", vote_generators.clone());
        container_info.add("bootstrapper", bootstrapper.clone());
        container_info.add("unchecked", unchecked.clone());
        container_info.add("local_block_broadcaster", local_block_broadcaster.clone());
        container_info.add("rep_tiers", rep_tiers.clone());
        container_info.add("inbound_msg_queue", inbound_message_queue.clone());
        container_info.add("vote_rebroadcaster", vote_rebroadcast_queue.clone());
        container_info.add("fork_cache", fork_cache.clone());
        container_info.add("event_queues", event_queues_info);
        container_info.add("aec_voter", aec_voter.clone());
        container_info.add("backlog_scan", backlog_scan.clone());

        Self {
            is_nulled,
            steady_clock,
            thread_factory,
            peer_connector,
            node_id: node_id_key,
            workers,
            work_factory,
            unchecked,
            telemetry,
            network,
            ledger,
            stats,
            data_path: application_path,
            network_params,
            config,
            bitcoin_spv_config,
            bitcoin_spv,
            bitcoin_provider_sync,
            flags,
            runtime,
            bootstrap_responder,
            rep_tracker,
            rep_tiers,
            vote_processor_queue,
            history: vote_history,
            confirming_set,
            vote_cache,
            block_processor,
            block_processor_queue,
            wallets,
            vote_generators,
            aec: active_elections,
            vote_processor,
            rep_crawler,
            tcp_listener,
            election_schedulers,
            request_aggregator,
            backlog_scan,
            bounded_backlog,
            bootstrapper,
            local_block_broadcaster,
            network_threads,
            message_processor,
            network_message_processor,
            inbound_message_queue,
            message_sender: message_publisher_l,
            message_flooder,
            network_filter,
            keepalive_publisher,
            stopped: AtomicBool::new(false),
            start_stop_listener: OutputListenerMt::new(),
            vote_rebroadcaster,
            tokio_runner,
            aec_ticker: TimerThread::new("AEC ticker", aec_ticker),
            recently_cemented,
            stats_collector,
            container_info_factory: container_info,
            winner_block_broadcaster,
            block_rates,
            aec_voter: TimerThread::new("AEC voter", Arc::clone(&aec_voter)),
            wallet_reps,
            ticker_pool,
            channel_event_processor,
            #[cfg(feature = "ledger_snapshots")]
            ledger_snapshots,
        }
    }

    pub fn container_info(&self) -> ContainerInfo {
        self.container_info_factory.container_info()
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    pub fn process_local(&self, block: Block) -> Result<(), BlockError> {
        if self.submit_bitcoin_account_announcement(&block) {
            return Ok(());
        }
        self.block_processor_queue
            .push_blocking(Arc::new(block), BlockSource::Local)
            .map_err(|_| BlockError::BadSignature)?
            .map(|_| {})
    }

    /// Submit a signed null-state account announcement for Bitcoin discovery.
    /// Such a block is a P2P request and must not be inserted into the ledger.
    pub fn submit_bitcoin_account_announcement(&self, block: &Block) -> bool {
        self.network_message_processor
            .announce_bitcoin_account(block)
    }

    pub fn try_process(&self, block: Block) -> Result<SavedBlock, BlockError> {
        self.ledger.process_one(&block)
    }

    pub fn process(&self, block: Block) -> SavedBlock {
        let hash = block.hash();
        match self.ledger.process_one(&block) {
            Ok(saved_block) => saved_block,
            Err(BlockError::Old(_)) | Err(BlockError::Conflict) => {
                self.block(&hash).expect("block should exist")
            }
            Err(e) => {
                panic!("Could not process block: {:?}", e);
            }
        }
    }

    pub fn process_multi(&self, blocks: &[Block]) {
        for (i, block) in blocks.iter().enumerate() {
            match self.ledger.process_one(block) {
                Ok(_) | Err(BlockError::Old(_)) | Err(BlockError::Conflict) => {}
                Err(e) => {
                    panic!("Could not multi-process block index {}: {:?}", i, e);
                }
            }
        }
    }

    pub fn process_and_confirm_multi(&self, blocks: &[Block]) {
        self.process_multi(blocks);
        self.confirm_multi(blocks);
    }

    pub fn insert_into_wallet(&self, keys: &PrivateKey) {
        let wallet_id = self.wallets.wallet_ids()[0];
        self.wallets
            .insert_adhoc2(&wallet_id, &keys.raw_key(), true)
            .unwrap();
    }

    pub fn process_active(&self, block: Block) {
        self.block_processor_queue.push(BlockContext::new(
            block,
            BlockSource::Live,
            ChannelId::LOOPBACK,
        ));
    }

    pub fn process_local_multi(&self, blocks: &[Block]) {
        for block in blocks {
            let status = self.process_local(block.clone());
            if !matches!(status, Ok(()) | Err(BlockError::Old(_))) {
                panic!("could not process block!");
            }
        }
    }

    pub fn block(&self, hash: &BlockHash) -> Option<SavedBlock> {
        self.ledger.any().get_block(hash)
    }

    pub fn latest(&self, account: &Account) -> BlockHash {
        self.ledger.any().account_head(account).unwrap_or_default()
    }

    pub fn get_node_id(&self) -> NodeId {
        self.node_id.public_key().into()
    }

    pub fn work_generate_dev(&self, root: impl Into<Root>) -> WorkNonce {
        let difficulty = self.network_params.work.threshold_base();
        self.work_factory
            .generate_work(WorkRequest::new(root.into(), difficulty))
            .unwrap()
    }

    pub fn block_exists(&self, hash: &BlockHash) -> bool {
        self.ledger.any().block_exists(hash)
    }

    pub fn blocks_exist(&self, hashes: &[Block]) -> bool {
        self.block_hashes_exist(hashes.iter().map(|b| b.hash()))
    }

    pub fn block_hashes_exist(&self, hashes: impl IntoIterator<Item = BlockHash>) -> bool {
        let any = self.ledger.any();
        hashes.into_iter().all(|h| any.block_exists(&h))
    }

    pub fn balance(&self, account: &Account) -> Amount {
        self.ledger.any().account_balance(account)
    }

    pub fn confirm_multi(&self, blocks: &[Block]) {
        for block in blocks {
            self.confirm(block.hash());
        }
    }

    pub fn confirm(&self, hash: BlockHash) {
        self.ledger.confirm(hash);
    }

    pub fn block_confirmed(&self, hash: &BlockHash) -> bool {
        self.ledger.confirmed().block_exists(hash)
    }

    pub fn block_hashes_confirmed(&self, blocks: &[BlockHash]) -> bool {
        let confirmed = self.ledger.confirmed();
        blocks.iter().all(|b| confirmed.block_exists(b))
    }

    pub fn blocks_confirmed(&self, blocks: &[Block]) -> bool {
        let confirmed = self.ledger.confirmed();
        blocks.iter().all(|b| confirmed.block_exists(&b.hash()))
    }

    pub fn is_active_root(&self, root: &QualifiedRoot) -> bool {
        self.aec.is_active_root(root)
    }

    pub fn is_active_hash(&self, hash: &BlockHash) -> bool {
        self.aec.is_active_hash(hash)
    }

    pub fn force_confirm(&self, hash: &BlockHash) {
        assert!(matches!(
            self.network_params.network.current_network,
            NetworkType::NanoDevNetwork | NetworkType::FastcoinDevNetwork
        ));
        self.aec.force_confirm(hash, self.steady_clock.now());
    }

    pub fn get_stat(&self, stat: &'static str, detail: &'static str, dir: Direction) -> u64 {
        self.stats_collector.collect().get_dir(stat, detail, dir)
    }

    pub fn stats(&self) -> MutexGuard<'_, StatsCollection> {
        self.stats_collector.collect()
    }

    /// Note: Start must not be called from an async thread, because it blocks!
    pub fn start(&mut self) {
        self.start_stop_listener.emit("start");
        if self.is_nulled {
            return; // TODO better nullability implementation
        }

        if self.network_params.ledger.has_ledger_genesis
            && !self
                .ledger
                .any()
                .block_exists(&self.network_params.ledger.genesis_block.hash())
        {
            error!(
                "Genesis block not found. This commonly indicates a configuration issue, check that the --network or --data_path command line arguments are correct, and also the ledger backend node config option. If using a read-only CLI command a ledger must already exist, start the node with --daemon first."
            );

            if self.network_params.network.is_beta_network() {
                error!("Beta network may have reset, try clearing database files");
            }

            panic!("Genesis block not found!");
        }

        if let Some(provider_sync) = &self.bitcoin_provider_sync {
            provider_sync.start(&self.runtime);
        }
        self.network_threads.lock().unwrap().start();
        self.message_processor.lock().unwrap().start();
        self.aec_voter.start(Duration::from_millis(20));

        if !self.flags.disable_rep_crawler {
            self.rep_crawler.start();
        }

        if self.config.tcp.max_inbound_connections > 0 {
            self.tcp_listener.start();
        } else {
            warn!("Peering is disabled");
        }

        if self.config.enable_vote_processor {
            self.vote_processor.start();
        }
        self.vote_cache.start();
        self.block_processor
            .start(self.config.block_processor_threads);
        if !self.flags.disable_request_loop {
            self.aec_ticker
                .start(self.network_params.network.aec_loop_interval);
        }
        self.vote_generators.start();
        if self.config.enable_voting {
            self.request_aggregator.start();
        }
        self.confirming_set.start();
        self.election_schedulers.start();

        let mut unconfirmed_handler: EventHandlerRegistry<Vec<UnconfirmedInfo>> =
            EventHandlerRegistry::default();
        unconfirmed_handler.add(self.election_schedulers.clone());
        if let Some(bounded_backlog) = self.bounded_backlog.as_ref() {
            unconfirmed_handler.add(bounded_backlog.clone());
        }
        self.backlog_scan.start(unconfirmed_handler);

        if let Some(bounded_backlog) = self.bounded_backlog.as_ref() {
            bounded_backlog.start();
        }
        if self.config.enable_bootstrap_responder {
            self.bootstrap_responder.start();
        }
        self.bootstrapper.start();
        self.telemetry.start();
        self.local_block_broadcaster.start();

        if self.config.enable_vote_rebroadcast {
            self.vote_rebroadcaster.start();
        }
        self.ticker_pool.start();
    }

    pub fn stop(&mut self) {
        self.start_stop_listener.emit("stop");
        if self.is_nulled {
            return; // TODO better nullability implementation
        }

        // Ensure stop can only be called once
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        info!("Node stopping...");

        self.ticker_pool.stop();
        self.tcp_listener.stop();
        self.backlog_scan.stop();
        self.aec_voter.stop();
        self.peer_connector.stop();
        // Cancels ongoing work generation tasks, which may be blocking other threads
        // No tasks may wait for work generation in I/O threads, or termination signal capturing will be unable to call node::stop()
        self.work_factory.stop();
        self.bootstrapper.stop();
        if let Some(i) = &self.bounded_backlog {
            i.stop();
        }
        if let Some(backlog) = self.bounded_backlog.as_ref() {
            backlog.stop();
        }
        self.rep_crawler.stop();
        self.block_processor.stop();
        self.request_aggregator.stop();
        self.vote_cache.stop();
        self.vote_processor.stop();
        self.election_schedulers.stop();
        self.aec_ticker.stop();
        self.aec.stop();
        self.vote_generators.stop();
        self.confirming_set.stop();
        self.telemetry.stop();
        self.bootstrap_responder.stop();
        self.wallets.stop();
        self.local_block_broadcaster.stop();
        self.message_processor.lock().unwrap().stop();
        if let Some(provider_sync) = &self.bitcoin_provider_sync {
            provider_sync.stop();
        }
        self.network_threads.lock().unwrap().stop(); // Stop network last to avoid killing in-use sockets
        // Network::stop drops its EventSender, which closes the channel and lets the
        // dispatcher thread exit. Join it before subsystems are dropped so handlers
        // never call into a half-dropped subsystem.
        self.channel_event_processor.join();
        self.vote_rebroadcaster.stop();
        self.ledger.drop_publisher();
        self.workers.join();
        self.tokio_runner.stop();
        // work pool is not stopped on purpose due to testing setup
    }
}

#[derive(Clone)]
pub enum NodeEvent {
    ElectionStarted(BlockHash),
    ElectionStopped(BlockHash),
    BlockConfirmed(SavedBlock, ConfirmedElection),
    VoteProcessed(Arc<Vote>, Result<(), VoteError>),
    BlocksProcessed(Vec<ProcessResult>),
}

pub trait NodeEventHandler {
    fn handle(&mut self, event: &NodeEvent);
}

pub struct CompositeNodeEventHandler {
    receiver: Receiver<NodeEvent>,
    handlers: Vec<Box<dyn NodeEventHandler + Send>>,
}
impl CompositeNodeEventHandler {
    pub fn new(receiver: Receiver<NodeEvent>) -> Self {
        Self {
            receiver,
            handlers: Vec::new(),
        }
    }

    pub fn add(&mut self, handler: impl NodeEventHandler + Send + 'static) {
        self.handlers.push(Box::new(handler));
    }

    pub fn run(&mut self) {
        while let Ok(event) = self.receiver.recv() {
            for handler in self.handlers.iter_mut() {
                handler.handle(&event);
            }
        }
    }
}

fn initialize_bitcoin_spv(
    ledger: &Ledger,
    config: BitcoinSpvConfig,
) -> anyhow::Result<Arc<BitcoinSpvVerifier>> {
    use rsnano_store_lmdb::BitcoinActiveTip;

    let verifier = Arc::new(BitcoinSpvVerifier::new(config)?);
    let store = &ledger.store.bitcoin_spv;
    let read_txn = ledger.store.begin_read();
    let stored_tip = store.get_active_tip(&read_txn)?;
    let mut records = Vec::new();
    for row in store.iter_header_records(&read_txn)? {
        let (key, record) = row?;
        if verifier.header_hash_bytes(&record)? != key {
            anyhow::bail!("Persisted Bitcoin header hash does not match its database key");
        }
        records.push(record);
    }
    verifier.restore_headers(
        records,
        stored_tip.map(|tip| tip.block_hash),
        unix_time_seconds(),
    )?;

    if let Some(tip) = stored_tip
        && (tip.block_hash != verifier.tip_hash_bytes()
            || tip.chain_work != verifier.tip_chainwork())
    {
        anyhow::bail!("Persisted Bitcoin active tip disagrees with validated headers");
    }

    let mut common_height = None;
    if let Some(tip) = stored_tip {
        let highest = tip.height.min(verifier.tip_height());
        for height in (0..=highest).rev() {
            if store.get_active_hash(&read_txn, height)? == verifier.active_hash_bytes(height) {
                common_height = Some(height);
                break;
            }
        }
    }
    drop(read_txn);

    let mut write_txn = ledger.store.begin_write();
    if let Some(old_tip) = stored_tip {
        let delete_from = common_height.map(|height| height + 1).unwrap_or(0);
        if common_height.is_none() {
            for height in 0..=old_tip.height {
                store.delete_active_hash(&mut write_txn, height)?;
            }
        } else if delete_from <= old_tip.height {
            for height in delete_from..=old_tip.height {
                store.delete_active_hash(&mut write_txn, height)?;
            }
        }
    }

    let insert_from = common_height.map(|height| height + 1).unwrap_or(0);
    if insert_from <= verifier.tip_height() {
        for height in insert_from..=verifier.tip_height() {
            let hash = verifier.active_hash_bytes(height).ok_or_else(|| {
                anyhow::anyhow!("Validated Bitcoin chain has a missing active height")
            })?;
            store.put_active_hash(&mut write_txn, height, &hash)?;
        }
    }
    store.put_active_tip(
        &mut write_txn,
        BitcoinActiveTip {
            height: verifier.tip_height(),
            block_hash: verifier.tip_hash_bytes(),
            chain_work: verifier.tip_chainwork(),
        },
    )?;
    write_txn.commit();
    Ok(verifier)
}

fn unix_time_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{
        AecFact, AecTickerPlugin, BootstrapStaleElections, StaleElectionsStats,
    };
    use bitcoin::{
        Amount as BitcoinAmount, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode, TxOut, Witness,
        absolute, block, consensus::encode::serialize, pow::CompactTarget, transaction,
    };
    use fastcoin_bitcoin_spv::{
        BitcoinEvidence, BitcoinNetwork, BitcoinTransaction, MerkleProof, SATOSHI_RAW,
        encode_candidate, genesis_hash, link_bytes_from_txid,
    };
    use rsnano_ledger::BlockSource;
    use rsnano_types::{Link, TestBlockBuilder};
    use rsnano_utils::{stats::StatsSource, ticker::Tickable};
    use std::{any::type_name, collections::HashMap};

    const REGTEST_NOW: u64 = 2_000_000_000;
    const CLAIM_SATOSHIS: u64 = 1234;

    #[test]
    fn bitcoin_spv_startup_revalidates_and_restores_persisted_headers() {
        let ledger = Ledger::new_null_for(rsnano_types::NetworkType::FastcoinTestNetwork);
        let config = BitcoinSpvConfig {
            network: BitcoinNetwork::Regtest,
            minimum_confirmations: 1,
            provider_endpoints: Vec::new(),
            discover_providers: false,
            use_discovered_providers_for_evidence: false,
        };
        let source_verifier = BitcoinSpvVerifier::new(config.clone()).unwrap();
        let genesis = bitcoin::blockdata::constants::genesis_block(
            &bitcoin::consensus::Params::new(bitcoin::Network::Regtest),
        )
        .header;
        let mut header = block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: genesis.block_hash(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: genesis.time + 1,
            bits: genesis.bits,
            nonce: 0,
        };
        let raw_header = loop {
            let raw = serialize(&header);
            match source_verifier.stage_header_record(&raw, REGTEST_NOW) {
                Ok(staged) => {
                    crate::bitcoin_provider_sync::persist_header(&ledger, &staged, &raw).unwrap();
                    source_verifier.commit_staged_header(staged).unwrap();
                    break raw;
                }
                Err(fastcoin_bitcoin_spv::HeaderChainError::InvalidProofOfWork) => {
                    header.nonce += 1;
                }
                Err(error) => panic!("unexpected regtest header error: {error}"),
            }
        };

        let restored = initialize_bitcoin_spv(&ledger, config).unwrap();
        assert_eq!(restored.tip_height(), 1);
        assert_eq!(restored.tip_hash_bytes(), source_verifier.tip_hash_bytes());
        assert_eq!(
            restored.active_headers(1, 1).first().copied(),
            Some(raw_header.try_into().unwrap())
        );
        let read = ledger.store.begin_read();
        let tip = ledger
            .store
            .bitcoin_spv
            .get_active_tip(&read)
            .unwrap()
            .unwrap();
        assert_eq!(tip.height, 1);
        assert_eq!(tip.block_hash, restored.tip_hash_bytes());
    }

    #[test]
    fn bitcoin_claim_without_cached_evidence_returns_before_wallet_submission() {
        let network_params = NetworkParams::new(NetworkType::FastcoinTestNetwork);
        let args = NodeArgs {
            config: NodeConfig::new(None, &network_params, 2),
            network_params,
            bitcoin_spv_config: Some(BitcoinSpvConfig::for_fastcoin_profile(
                fastcoin_bitcoin_spv::FastcoinProfile::Test,
            )),
            ..NodeArgs::create_test_instance()
        };
        let node = Node::new(args, true, NodeIdKeyFile::new_null());
        let account = PrivateKey::from(8103).account();

        let error = match node.receive_bitcoin_claim(
            rsnano_types::WalletId::from(1),
            account,
            BlockHash::from_bytes([9; 32]),
            None,
        ) {
            Ok(_) => panic!("claim without cached evidence must not reach wallet submission"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("claim evidence is not cached"));
    }

    #[test]
    fn signed_account_announcement_is_accepted_without_ledger_insertion() {
        let network_params = NetworkParams::new(NetworkType::FastcoinTestNetwork);
        let args = NodeArgs {
            config: NodeConfig::new(None, &network_params, 2),
            network_params,
            bitcoin_spv_config: Some(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            }),
            ..NodeArgs::create_test_instance()
        };
        let node = Node::new(args, true, NodeIdKeyFile::new_null());
        let key = PrivateKey::from(8102);
        let mut announcement: Block = rsnano_types::StateBlockArgs {
            key: &key,
            previous: BlockHash::ZERO,
            representative: rsnano_types::PublicKey::ZERO,
            balance: Amount::ZERO,
            link: rsnano_types::Link::ZERO,
            work: WorkNonce::from(0),
        }
        .into();
        let root = announcement.root();
        announcement.set_work(node.work_generate_dev(root));
        let hash = announcement.hash();

        assert!(node.process_local(announcement).is_ok());
        assert!(!node.ledger.any().block_exists(&hash));
    }

    #[test]
    fn cached_regtest_claim_is_verified_signed_and_recorded_in_ledger() {
        let network_params = NetworkParams::new(NetworkType::FastcoinTestNetwork);
        let args = NodeArgs {
            config: NodeConfig::new(None, &network_params, 2),
            network_params,
            bitcoin_spv_config: Some(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            }),
            ..NodeArgs::create_test_instance()
        };
        let node = Node::new(args, true, NodeIdKeyFile::new_null());
        let key = PrivateKey::from(8104);
        let account = key.account();
        let wallet_id = rsnano_types::WalletId::from(1);
        node.wallets.create(wallet_id);
        let account_public_key = node
            .wallets
            .insert_adhoc2(&wallet_id, &key.raw_key(), false)
            .unwrap();
        assert_eq!(account_public_key, account.into());

        let verifier = node.bitcoin_spv.as_ref().unwrap();
        let mut script = vec![0x00, 0x20];
        script.extend_from_slice(account.as_bytes());
        let transaction = bitcoin::Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: BitcoinAmount::from_sat(CLAIM_SATOSHIS),
                script_pubkey: ScriptBuf::from_bytes(script),
            }],
        };
        let txid = transaction.compute_txid();
        let mut header = block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: verifier.genesis_hash(),
            merkle_root: TxMerkleNode::from_byte_array(txid.to_byte_array()),
            time: 1_296_688_603,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        loop {
            match verifier.accept_typed_header(&header, REGTEST_NOW) {
                Ok(_) => break,
                Err(fastcoin_bitcoin_spv::HeaderChainError::InvalidProofOfWork) => {
                    header.nonce += 1
                }
                Err(error) => panic!("unexpected regtest header error: {error}"),
            }
        }
        let evidence = BitcoinEvidence {
            network: BitcoinNetwork::Regtest,
            transaction: BitcoinTransaction {
                claimed_txid: txid,
                raw_transaction: serialize(&transaction),
            },
            merkle_proof: MerkleProof {
                block_height: 1,
                block_hash: header.block_hash(),
                position: 0,
                branch: Vec::new(),
            },
        };
        let payload = encode_candidate(&evidence).unwrap();
        let evidence_key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
            transaction_id: txid.to_byte_array(),
        };
        let mut write_txn = node.ledger.store.begin_write();
        node.ledger
            .store
            .bitcoin_spv
            .put_evidence(&mut write_txn, evidence_key, &payload)
            .unwrap();
        write_txn.commit();

        let root = node.ledger.any().latest_root(&account);
        let details =
            rsnano_types::BlockDetails::new(rsnano_types::Epoch::Epoch0, false, true, false);
        let difficulty = node.network_params.work.threshold(&details);
        let work = node
            .work_factory
            .generate_work(WorkRequest::new(root, difficulty))
            .expect("local work generation should succeed");
        node.wallets
            .work_set(&wallet_id, &account_public_key, work)
            .unwrap();

        let invalid_work = (0..100)
            .map(WorkNonce::new)
            .find(|work| node.network_params.work.difficulty(&root, *work) < difficulty)
            .expect("the search should find invalid work");
        let invalid_work_result = node.receive_bitcoin_claim(
            wallet_id,
            account,
            BlockHash::from_bytes(link_bytes_from_txid(txid)),
            Some(invalid_work),
        );
        let invalid_work_error = match invalid_work_result {
            Ok(_) => panic!("invalid claim work must be rejected"),
            Err(error) => error,
        };
        assert_eq!(invalid_work_error.to_string(), "Invalid work");

        node.block_processor.start(1);
        let saved = node
            .receive_bitcoin_claim(
                wallet_id,
                account,
                BlockHash::from_bytes(link_bytes_from_txid(txid)),
                Some(work),
            )
            .unwrap()
            .wait_timeout(Duration::from_secs(5))
            .expect("wallet receive block should reach ledger");
        node.block_processor.stop();

        let expected_amount = Amount::raw(u128::from(CLAIM_SATOSHIS) * SATOSHI_RAW);
        let account_info = node.ledger.any().get_account(&account).unwrap();
        assert_eq!(account_info.balance, expected_amount);
        let outpoint = rsnano_store_lmdb::BitcoinOutpointKey {
            bitcoin_genesis_hash: genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
            transaction_id: txid.to_byte_array(),
            output_index: 0,
        };
        let read_txn = node.ledger.store.begin_read();
        assert_eq!(
            node.ledger
                .store
                .bitcoin_spv
                .get_claim_for_outpoint(&read_txn, outpoint)
                .unwrap(),
            Some(*saved.hash().as_bytes())
        );
    }

    #[test]
    fn fastcoin_deposits_includes_claims_without_candidate_cache_rows() {
        let network_params = NetworkParams::new(NetworkType::FastcoinTestNetwork);
        let args = NodeArgs {
            config: NodeConfig::new(None, &network_params, 2),
            network_params,
            bitcoin_spv_config: Some(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            }),
            ..NodeArgs::create_test_instance()
        };
        let node = Node::new(args, true, NodeIdKeyFile::new_null());
        let key = PrivateKey::from(8124);
        let account = key.account();
        let verifier = node.bitcoin_spv.as_ref().unwrap();
        let mut script = vec![0x00, 0x20];
        script.extend_from_slice(account.as_bytes());
        let transaction = bitcoin::Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: BitcoinAmount::from_sat(CLAIM_SATOSHIS),
                script_pubkey: ScriptBuf::from_bytes(script),
            }],
        };
        let txid = transaction.compute_txid();
        let mut header = block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: verifier.genesis_hash(),
            merkle_root: TxMerkleNode::from_byte_array(txid.to_byte_array()),
            time: 1_296_688_603,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        loop {
            match verifier.accept_typed_header(&header, REGTEST_NOW) {
                Ok(_) => break,
                Err(fastcoin_bitcoin_spv::HeaderChainError::InvalidProofOfWork) => {
                    header.nonce += 1
                }
                Err(error) => panic!("unexpected regtest header error: {error}"),
            }
        }
        let evidence = BitcoinEvidence {
            network: BitcoinNetwork::Regtest,
            transaction: BitcoinTransaction {
                claimed_txid: txid,
                raw_transaction: serialize(&transaction),
            },
            merkle_proof: MerkleProof {
                block_height: 1,
                block_hash: header.block_hash(),
                position: 0,
                branch: Vec::new(),
            },
        };
        let increase = Amount::raw(u128::from(CLAIM_SATOSHIS) * SATOSHI_RAW);
        let claim = verifier
            .verify_claim_for_block(&evidence, account.as_bytes(), txid, increase.number())
            .unwrap();
        let mut block = TestBlockBuilder::state()
            .key(&key)
            .previous(BlockHash::ZERO)
            .representative(account)
            .balance(increase)
            .link(Link::from_bytes(link_bytes_from_txid(txid)))
            .is_receive()
            .build();
        let root = block.root();
        block.set_work(node.work_generate_dev(root));
        let claims = HashMap::from([(block.hash(), claim)]);
        assert!(
            node.ledger
                .process_batch_with_claims([(&block, BlockSource::Local)], &claims)
                .unwrap()[0]
                .status
                .is_ok()
        );

        let evidence_key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
            transaction_id: txid.to_byte_array(),
        };
        let mut write = node.ledger.store.begin_write();
        node.ledger
            .store
            .bitcoin_spv
            .delete_evidence(&mut write, evidence_key)
            .unwrap();
        write.commit();
        let read = node.ledger.store.begin_read();
        assert_eq!(
            node.ledger
                .store
                .bitcoin_spv
                .get_evidence(&read, evidence_key)
                .unwrap(),
            None
        );
        drop(read);

        let mut zero_value_script = vec![0x00, 0x20];
        zero_value_script.extend_from_slice(account.as_bytes());
        let zero_value_transaction = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: BitcoinAmount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(zero_value_script),
            }],
        };
        let zero_value_txid = zero_value_transaction.compute_txid();
        let zero_value_candidate_key = BitcoinCandidateKey {
            bitcoin_genesis_hash: evidence_key.bitcoin_genesis_hash,
            account: *account.as_bytes(),
            transaction_id: zero_value_txid.to_byte_array(),
        };
        let zero_value_evidence = BitcoinEvidence {
            network: BitcoinNetwork::Regtest,
            transaction: BitcoinTransaction {
                claimed_txid: zero_value_txid,
                raw_transaction: serialize(&zero_value_transaction),
            },
            merkle_proof: evidence.merkle_proof.clone(),
        };
        let zero_value_evidence_key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: evidence_key.bitcoin_genesis_hash,
            transaction_id: zero_value_txid.to_byte_array(),
        };
        let other_account = [0x55; 32];
        let mut other_account_script = vec![0x00, 0x20];
        other_account_script.extend_from_slice(&other_account);
        let zero_for_account_transaction = bitcoin::Transaction {
            output: vec![
                TxOut {
                    value: BitcoinAmount::ZERO,
                    script_pubkey: ScriptBuf::from_bytes({
                        let mut script = vec![0x00, 0x20];
                        script.extend_from_slice(account.as_bytes());
                        script
                    }),
                },
                TxOut {
                    value: BitcoinAmount::from_sat(1),
                    script_pubkey: ScriptBuf::from_bytes(other_account_script),
                },
            ],
            ..zero_value_transaction.clone()
        };
        let zero_for_account_txid = zero_for_account_transaction.compute_txid();
        let zero_for_account_candidate_key = BitcoinCandidateKey {
            bitcoin_genesis_hash: evidence_key.bitcoin_genesis_hash,
            account: *account.as_bytes(),
            transaction_id: zero_for_account_txid.to_byte_array(),
        };
        let zero_for_account_evidence_key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: evidence_key.bitcoin_genesis_hash,
            transaction_id: zero_for_account_txid.to_byte_array(),
        };
        let zero_for_account_evidence = BitcoinEvidence {
            network: BitcoinNetwork::Regtest,
            transaction: BitcoinTransaction {
                claimed_txid: zero_for_account_txid,
                raw_transaction: serialize(&zero_for_account_transaction),
            },
            merkle_proof: evidence.merkle_proof.clone(),
        };
        let mut write = node.ledger.store.begin_write();
        node.ledger
            .store
            .bitcoin_spv
            .put_candidate(
                &mut write,
                zero_value_candidate_key,
                &BitcoinCandidate {
                    raw_transaction: serialize(&zero_value_transaction),
                    account_announcement: Vec::new(),
                },
            )
            .unwrap();
        node.ledger
            .store
            .bitcoin_spv
            .put_candidate(
                &mut write,
                zero_for_account_candidate_key,
                &BitcoinCandidate {
                    raw_transaction: serialize(&zero_for_account_transaction),
                    account_announcement: Vec::new(),
                },
            )
            .unwrap();
        node.ledger
            .store
            .bitcoin_spv
            .put_evidence(
                &mut write,
                zero_value_evidence_key,
                &encode_candidate(&zero_value_evidence).unwrap(),
            )
            .unwrap();
        node.ledger
            .store
            .bitcoin_spv
            .put_evidence(
                &mut write,
                zero_for_account_evidence_key,
                &encode_candidate(&zero_for_account_evidence).unwrap(),
            )
            .unwrap();
        write.commit();

        let deposits = node.discover_bitcoin_deposits(account).unwrap();
        let deposit = deposits
            .deposits
            .iter()
            .find(|deposit| deposit.txid == txid)
            .expect("claimed deposit should be listed without a candidate row");
        assert_eq!(deposit.outputs.len(), 1);
        assert_eq!(deposit.outputs[0].claimed_by, Some(block.hash()));
        assert!(!deposit.claimable);
        assert!(
            !deposits
                .deposits
                .iter()
                .any(|deposit| deposit.txid == zero_value_txid)
        );
        let read = node.ledger.store.begin_read();
        assert_eq!(
            node.ledger
                .store
                .bitcoin_spv
                .get_candidate(&read, zero_value_candidate_key)
                .unwrap(),
            None
        );
        assert_eq!(
            node.ledger
                .store
                .bitcoin_spv
                .get_candidate(&read, zero_for_account_candidate_key)
                .unwrap(),
            None
        );
        assert_eq!(
            node.ledger
                .store
                .bitcoin_spv
                .get_evidence(&read, zero_value_evidence_key)
                .unwrap(),
            None
        );
        assert!(
            node.ledger
                .store
                .bitcoin_spv
                .get_evidence(&read, zero_for_account_evidence_key)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn schedule_tickers() {
        let node = Node::new_null();

        assert_ticker::<PeerCacheUpdater>(&node, Duration::from_secs(15));
        assert_ticker::<OnlineWeightCalculation>(&node, Duration::from_secs(10));
        assert_ticker::<RepTiersCalculator>(&node, Duration::from_secs(10));
        assert_ticker::<PeerCacheConnector>(&node, node.config.network.cached_peer_reachout);
        assert_ticker::<NodeMonitor>(&node, node.config.monitor.interval);
        assert_ticker::<WalletBackup>(&node, Duration::from_secs(60 * 5));
        assert_ticker::<ReceivableSearch>(&node, Duration::from_secs(5));
        assert_ticker::<WalletRepsChecker>(&node, Duration::from_secs(60));
        assert_ticker::<BlockRateCalculator>(&node, Duration::from_millis(500));
        assert_ticker::<UncheckedBlockReenqueuer>(&node, Duration::from_secs(1));
        assert_ticker::<LocalRepsComputation>(&node, Duration::from_secs(10));
        assert_ticker::<WalletsTicker>(&node, Duration::from_millis(500));

        // helper:
        fn assert_ticker<T: Tickable + 'static>(node: &Node, expected: Duration) {
            let Some(interval) = node.ticker_pool.get::<T>() else {
                panic!("Should schedule ticker of type: {}", type_name::<T>());
            };
            assert_eq!(interval, expected, "interval for {}", type_name::<T>());
        }
    }

    #[test]
    fn initialize_aec_ticker() {
        let config = NodeConfig {
            bootstrap_stale_threshold: Duration::from_secs(42),
            ..NodeConfig::new_test_instance()
        };
        let args = NodeArgs {
            config: config.clone(),
            ..NodeArgs::create_test_instance()
        };
        let node = Node::new(args, true, NodeIdKeyFile::new_null());
        let task = node.aec_ticker.task();
        let ticker = task.as_ref().unwrap();

        assert_has_aec_ticker_plugin::<ConfirmationSolicitorPlugin>(ticker);

        let stale = assert_has_aec_ticker_plugin::<BootstrapStaleElections>(ticker);
        assert_eq!(
            stale.get_stale_threshold(),
            config.bootstrap_stale_threshold
        );
    }

    fn assert_has_aec_ticker_plugin<T>(ticker: &AecTicker) -> &T
    where
        T: AecTickerPlugin + 'static,
    {
        let plugin = ticker.get_plugin::<T>();
        assert!(
            plugin.is_some(),
            "AEC ticker plugin missing: {}",
            type_name::<T>()
        );
        plugin.unwrap()
    }

    #[test]
    fn initialize_stats_collector() {
        let node = Node::new_null();
        let node_stats = node.stats();
        assert_contains_stats_source(&node_stats, StaleElectionsStats::default());
        assert_contains_stats_source(&node_stats, WinnerBlockBroadcaster::new_null());
    }

    #[test]
    fn peer_candidate_fills_missing_provider_transaction_without_losing_height() {
        let txid = Txid::from_byte_array([7; 32]);
        let mut candidates = std::collections::BTreeMap::new();
        merge_bitcoin_deposit_candidate(&mut candidates, txid, 125, None);
        merge_bitcoin_deposit_candidate(&mut candidates, txid, 0, Some(vec![1, 2, 3]));

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates.get(&txid), Some(&(125, Some(vec![1, 2, 3]))));
    }

    #[test]
    fn connect_winner_block_rebroadcaster() {
        let node = Node::new_null();
        // simulate high block count so that the node thinks it isn't bootstapping
        node.ledger.simulate_block_count(1000 * 1000 * 1000);
        let broadcast_tracker = node.winner_block_broadcaster.lock().unwrap().track();
        let election = ConfirmedElection::new_test_instance();
        let winner_hash = election.winner.hash();

        node.aec
            .simulate_event(AecFact::ElectionConfirmed(election));

        let output = broadcast_tracker.wait_output();
        assert_eq!(output, vec![winner_hash]);
    }

    fn assert_contains_stats_source(node_stats: &StatsCollection, source: impl StatsSource) {
        let mut col = StatsCollection::default();
        source.collect_stats(&mut col);
        let (key, _) = col.iter().next().unwrap().clone();
        assert!(node_stats.contains(key.stat, key.detail, key.dir));
    }
}
