use fastcoin_bitcoin_spv::{VerifiedClaim, encode_candidate};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddrV6,
    ops::{Deref, DerefMut},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};

use tracing::{debug, info, warn};

use rsnano_nullable_lmdb::{LmdbEnvironment, Transaction, WriteTransaction};
#[cfg(feature = "ledger_snapshots")]
use rsnano_store_lmdb::forks_store::ConfiguredForksDatabaseBuilder;
use rsnano_store_lmdb::{
    BitcoinOutpointKey, ClaimOutpointInsert, ConfiguredAccountDatabaseBuilder,
    ConfiguredBlockDatabaseBuilder, ConfiguredConfirmationHeightDatabaseBuilder,
    ConfiguredPeersDatabaseBuilder, ConfiguredPendingDatabaseBuilder,
    ConfiguredRepWeightDatabaseBuilder, LedgerCache, LmdbStore, MemoryStats,
};
use rsnano_types::NetworkType;
#[cfg(feature = "ledger_snapshots")]
use rsnano_types::SnapshotNumber;
use rsnano_types::{
    Account, AccountInfo, Amount, Block, BlockHash, BlockPriority, ConfirmationHeightInfo, Epoch,
    Link, PendingInfo, PendingKey, PublicKey, QualifiedRoot, Root, SavedBlock, UnixTimestamp,
};
use rsnano_utils::{
    container_info::{ContainerInfo, ContainerInfoProvider},
    stats::{DetailType, StatType, Stats},
};
use rsnano_work::{WORK_THRESHOLDS_STUB, WorkThresholds};

use crate::{
    BlockRollbackPerformer, BlockSource, BootstrapWeights, BorrowingAnySet, BorrowingConfirmedSet,
    LedgerConstants, LedgerEvent, LedgerSet, OwningAnySet, OwningConfirmedSet,
    OwningUnconfirmedSet, ProcessResult, RepWeightCache, RepWeightsUpdater, RollbackError,
    block_cementer::BlockCementer,
    block_insertion::{BlockInserter, BlockValidatorFactory},
    vote_verifier::VoteVerifier,
};
use rsnano_output_tracker::{OutputListenerMt, OutputTrackerMt};

// Restore the caches if a write batch exits before its LMDB transaction commits.
struct BatchCacheGuard<'a> {
    ledger: &'a Ledger,
    block_count: u64,
    account_count: u64,
    weights: HashMap<PublicKey, Amount>,
    committed: bool,
}

impl<'a> BatchCacheGuard<'a> {
    fn new(ledger: &'a Ledger) -> Self {
        Self {
            ledger,
            block_count: ledger.block_count(),
            account_count: ledger.account_count(),
            weights: HashMap::new(),
            committed: false,
        }
    }

    fn remember(&mut self, rep: PublicKey) {
        self.weights
            .entry(rep)
            .or_insert_with(|| self.ledger.rep_weights.inner().read().unwrap().weight(&rep));
    }
}

impl Drop for BatchCacheGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let weights = self.ledger.rep_weights.inner();
            let mut weights = weights.write().unwrap();
            for (rep, weight) in &self.weights {
                weights.put(*rep, *weight);
            }
            self.ledger
                .store
                .cache
                .block_count
                .store(self.block_count, Ordering::SeqCst);
            self.ledger
                .store
                .cache
                .account_count
                .store(self.account_count, Ordering::SeqCst);
        }
    }
}

#[derive(PartialEq, Eq, Debug, Clone)]
pub enum BlockError {
    /// Signature was bad, forged or transmission error
    BadSignature,
    /// Already seen and was valid
    Old(SavedBlock),
    /// Malicious attempt to spend a negative amount
    NegativeSpend,
    /// Malicious fork based on previous
    Fork,
    /// Source block doesn't exist, has already been received, or requires an account upgrade (epoch blocks)
    Unreceivable,
    /// Block marked as previous is unknown
    GapPrevious,
    /// Block marked as source is unknown
    GapSource,
    /// Block marked as pending blocks required for epoch open block are unknown
    GapEpochOpenPending,
    /// Block attempts to open the burn account
    OpenedBurnAccount,
    /// Balance and amount delta don't match
    BalanceMismatch,
    /// Representative is changed when it is not allowed
    RepresentativeMismatch,
    /// This block cannot follow the previous block
    BlockPosition,
    /// Insufficient work for this block, even though it passed the minimal validation
    InsufficientWork,
    /// The account got updated while this block was processed. This block is ether old or a fork.
    Conflict,
}

impl BlockError {
    pub fn as_str(&self) -> &'static str {
        match self {
            BlockError::BadSignature => "Bad signature",
            BlockError::Old(_) => "Old",
            BlockError::NegativeSpend => "Negative spend",
            BlockError::Fork => "Fork",
            BlockError::Unreceivable => "Unreceivable",
            BlockError::GapPrevious => "Gap previous",
            BlockError::GapSource => "Gap source",
            BlockError::GapEpochOpenPending => "Gap epoch open pendign",
            BlockError::OpenedBurnAccount => "Opened burn account",
            BlockError::BalanceMismatch => "Balance mismatch",
            BlockError::RepresentativeMismatch => "Representative mismatch",
            BlockError::BlockPosition => "Block position",
            BlockError::InsufficientWork => "Insufficient work",
            BlockError::Conflict => "Conflict",
        }
    }
}

pub struct Ledger {
    pub store: LmdbStore,
    pub rep_weights_updater: RepWeightsUpdater,
    pub rep_weights: Arc<RepWeightCache>,
    pub constants: LedgerConstants,
    pub(crate) stats: Arc<Stats>,
    rollback_listener: OutputListenerMt<BlockHash>,
    store_version: u32,
    pub(crate) publish: RwLock<Option<Box<dyn Fn(LedgerEvent) + Send + Sync>>>,
    can_roll_back: RwLock<Box<dyn Fn(&BlockHash) -> bool + Send + Sync>>,
}

pub struct NullLedgerBuilder {
    blocks: ConfiguredBlockDatabaseBuilder,
    accounts: ConfiguredAccountDatabaseBuilder,
    pending: ConfiguredPendingDatabaseBuilder,
    peers: ConfiguredPeersDatabaseBuilder,
    rep_weights: ConfiguredRepWeightDatabaseBuilder,
    #[cfg(feature = "ledger_snapshots")]
    forks: ConfiguredForksDatabaseBuilder,
    confirmation_height: ConfiguredConfirmationHeightDatabaseBuilder,
    min_rep_weight: Amount,
    bootstrap_weights_max_blocks: u64,
    network: NetworkType,
}

impl NullLedgerBuilder {
    fn new() -> Self {
        Self {
            blocks: ConfiguredBlockDatabaseBuilder::new(),
            accounts: ConfiguredAccountDatabaseBuilder::new(),
            pending: ConfiguredPendingDatabaseBuilder::new(),
            peers: ConfiguredPeersDatabaseBuilder::new(),
            rep_weights: ConfiguredRepWeightDatabaseBuilder::new(),
            #[cfg(feature = "ledger_snapshots")]
            forks: ConfiguredForksDatabaseBuilder::new(),
            confirmation_height: ConfiguredConfirmationHeightDatabaseBuilder::new(),
            min_rep_weight: Amount::ZERO,
            bootstrap_weights_max_blocks: 0,
            network: NetworkType::NanoDevNetwork,
        }
    }

    pub fn block(mut self, block: &SavedBlock) -> Self {
        self.blocks = self.blocks.block(block);
        self
    }

    pub fn blocks<'a>(mut self, blocks: impl IntoIterator<Item = &'a SavedBlock>) -> Self {
        for b in blocks.into_iter() {
            self.blocks = self.blocks.block(b);
        }
        self
    }

    pub fn peers(mut self, peers: impl IntoIterator<Item = (SocketAddrV6, SystemTime)>) -> Self {
        for (peer, time) in peers.into_iter() {
            self.peers = self.peers.peer(peer, time)
        }
        self
    }

    pub fn rep_weights(mut self, weights: impl IntoIterator<Item = (PublicKey, Amount)>) -> Self {
        for (rep, weight) in weights.into_iter() {
            self.rep_weights = self.rep_weights.entry(rep, weight);
        }
        self
    }

    pub fn confirmation_height(mut self, account: &Account, info: &ConfirmationHeightInfo) -> Self {
        self.confirmation_height = self.confirmation_height.height(account, info);
        self
    }

    pub fn account_info(mut self, account: &Account, info: &AccountInfo) -> Self {
        self.accounts = self.accounts.account(account, info);
        self
    }

    pub fn pending(mut self, key: &PendingKey, info: &PendingInfo) -> Self {
        self.pending = self.pending.pending(key, info);
        self
    }

    #[cfg(feature = "ledger_snapshots")]
    pub fn fork(mut self, root: &QualifiedRoot, snapshot_number: SnapshotNumber) -> Self {
        self.forks = self.forks.fork(root, snapshot_number);
        self
    }

    pub fn frontiers(self, frontiers: impl IntoIterator<Item = (Account, BlockHash)>) -> Self {
        let mut builder = self;

        for (account, frontier) in frontiers {
            builder = builder
                .account_info(&account, &AccountInfo::new_test_instance())
                .confirmation_height(
                    &account,
                    &ConfirmationHeightInfo {
                        height: 0,
                        frontier,
                    },
                );
        }

        builder
    }

    #[cfg(feature = "ledger_snapshots")]
    pub fn forks(self, forks: impl IntoIterator<Item = (QualifiedRoot, SnapshotNumber)>) -> Self {
        let mut builder = self;

        for (root, snapshot_number) in forks {
            builder = builder.fork(&root, snapshot_number);
        }

        builder
    }

    pub fn bootstrap_weights_max_blocks(mut self, max_blocks: u64) -> Self {
        self.bootstrap_weights_max_blocks = max_blocks;
        self
    }

    pub fn network(mut self, network: NetworkType) -> Self {
        self.network = network;
        self
    }

    pub fn finish(self) -> Ledger {
        let (block_index, block_data) = self.blocks.build();
        let env_builder = LmdbEnvironment::null_builder()
            .configured_database(block_index)
            .configured_database(block_data)
            .configured_database(self.accounts.build())
            .configured_database(self.pending.build())
            .configured_database(self.confirmation_height.build())
            .configured_database(self.peers.build())
            .configured_database(self.rep_weights.build());

        let env_builder = {
            #[cfg(not(feature = "ledger_snapshots"))]
            {
                env_builder
            }
            #[cfg(feature = "ledger_snapshots")]
            {
                env_builder.configured_database(self.forks.build())
            }
        };
        let env = env_builder.build();
        let ledger_cache = Arc::new(LedgerCache::new());
        let weights = BootstrapWeights {
            weights: Default::default(),
            max_blocks: self.bootstrap_weights_max_blocks,
        };
        let rep_weights_cache =
            RepWeightCache::with_bootstrap_weights(weights, ledger_cache, self.min_rep_weight);
        Ledger::new(
            env,
            LedgerConstants::new(WORK_THRESHOLDS_STUB.clone(), self.network),
            rep_weights_cache.into(),
            Stats::default().into(),
            1,
            false,
        )
        .unwrap()
    }
}

impl Ledger {
    pub fn new_null() -> Self {
        Self::new(
            LmdbEnvironment::new_null(),
            LedgerConstants::unit_test(),
            Arc::new(RepWeightCache::default()),
            Arc::new(Stats::default()),
            1,
            false,
        )
        .unwrap()
    }

    pub fn new_null_for(network: NetworkType) -> Self {
        Self::new(
            LmdbEnvironment::new_null(),
            LedgerConstants::new(WorkThresholds::none(), network),
            Arc::new(RepWeightCache::default()),
            Arc::new(Stats::default()),
            1,
            false,
        )
        .unwrap()
    }

    pub fn new_null_builder() -> NullLedgerBuilder {
        NullLedgerBuilder::new()
    }

    pub(crate) fn new(
        env: LmdbEnvironment,
        constants: LedgerConstants,
        rep_weights: Arc<RepWeightCache>,
        stats: Arc<Stats>,
        thread_count: usize,
        consistency_check: bool,
    ) -> anyhow::Result<Self> {
        let mut store = if constants.has_ledger_genesis {
            LmdbStore::new(env)?
        } else {
            LmdbStore::new_with_bitcoin_spv(env)?
        };
        store.cache = rep_weights.ledger_cache.clone();

        let rep_weights_updater = RepWeightsUpdater::new(store.rep_weight.clone(), &rep_weights);

        let mut ledger = Self {
            rep_weights,
            rep_weights_updater,
            store,
            constants,
            stats,
            rollback_listener: Default::default(),
            store_version: 0,
            publish: RwLock::new(None),
            can_roll_back: RwLock::new(Box::new(|_| true)),
        };

        ledger.initialize(thread_count, consistency_check)?;

        Ok(ledger)
    }

    fn initialize(&mut self, thread_count: usize, consistency_check: bool) -> anyhow::Result<()> {
        {
            let txn = self.store.begin_read();
            self.store_version = self.store.version.get(&txn).unwrap_or_default() as u32;

            // Add genesis block to new ledger
            if self.store.account.iter(&txn).next().is_none() && self.constants.has_ledger_genesis {
                let mut txn = self.store.begin_write();
                self.add_genesis_block(&mut txn);
                txn.commit();
            }
        }

        info!("Generating representative weights cache...");
        let mut total_committed_rep_weight = Amount::ZERO;
        {
            let txn = self.store.begin_read();
            let rep_weights = self.rep_weights.inner();
            let mut write_guard = rep_weights.write().unwrap();
            for (rep, weight) in self.store.rep_weight.iter(&txn) {
                write_guard.put(rep, weight);
                total_committed_rep_weight = total_committed_rep_weight
                    .checked_add(weight)
                    .expect("total rep weight should never overflow");
            }
        }
        info!("Representative weights cache generated");

        info!("Generating block and account count cache...");
        let total_account_balances = Mutex::new(Amount::ZERO);
        self.store
            .account
            .for_each_par(&self.store.env, thread_count, |iter| {
                let mut block_count = 0;
                let mut account_count = 0;
                let mut total = 0u128;

                for (_, info) in iter {
                    block_count += info.block_count;
                    account_count += 1;
                    total = total
                        .checked_add(info.balance.number())
                        .expect("total account balances should never overflow");
                }

                self.store
                    .cache
                    .block_count
                    .fetch_add(block_count, Ordering::SeqCst);

                self.store
                    .cache
                    .account_count
                    .fetch_add(account_count, Ordering::SeqCst);

                let mut guard = total_account_balances.lock().unwrap();
                *guard = guard
                    .checked_add(total.into())
                    .expect("total account balances should never overflow");
            });
        info!("Block and account count cache generated");

        info!("Generating cemented count cache...");
        self.store
            .confirmation_height
            .for_each_par(&self.store.env, thread_count, |iter| {
                let mut confirmed_count = 0;
                for (_, info) in iter {
                    confirmed_count += info.height;
                }
                self.store
                    .cache
                    .confirmed_count
                    .fetch_add(confirmed_count, Ordering::SeqCst);
            });
        info!("Cemented count cache generated");

        // Count pending balances
        if consistency_check {
            info!("Verifying ledger balance consistency...");
            let mut total_pending = Amount::ZERO;
            let txn = self.store.begin_read();
            for (_, info) in self.store.pending.iter(&txn) {
                total_pending = total_pending
                    .checked_add(info.amount)
                    .expect("total pending should never overflow");
            }

            let total_account_balances = *total_account_balances.lock().unwrap();

            assert_eq!(
                total_committed_rep_weight, total_account_balances,
                "the representative weights are inconsistent with the current account states!"
            );

            assert_eq!(
                total_account_balances.wrapping_add(total_pending),
                if self.constants.has_ledger_genesis {
                    Amount::MAX
                } else {
                    self.bitcoin_claimed_supply(&txn)?
                },
                "account balances and pending balances don't add up to max supply!"
            );
            info!("Ledger balance consistency verified");
        } else {
            warn!(
                "Ledger consistency check skipped; ensure your environment provides data-integrity safeguards"
            );
        }

        Ok(())
    }

    pub(crate) fn bitcoin_claimed_supply(&self, txn: &dyn Transaction) -> anyhow::Result<Amount> {
        anyhow::ensure!(
            !self.constants.has_ledger_genesis,
            "Bitcoin claims are unavailable on this network"
        );
        let mut total = Amount::ZERO;
        for claim_hash in self.store.bitcoin_spv.claim_blocks(txn)? {
            let claim_hash = BlockHash::from_bytes(claim_hash);
            let block =
                self.store.block.get(txn, &claim_hash).ok_or_else(|| {
                    anyhow::anyhow!("Bitcoin claim block {claim_hash} is missing")
                })?;
            let previous_balance = if block.previous().is_zero() {
                Amount::ZERO
            } else {
                self.store
                    .block
                    .get(txn, &block.previous())
                    .map(|previous| previous.balance())
                    .unwrap_or(Amount::ZERO)
            };
            let claimed_amount = block
                .balance()
                .number()
                .checked_sub(previous_balance.number())
                .expect("verified Bitcoin claim must increase the account balance");
            total = total
                .checked_add(Amount::raw(claimed_amount))
                .expect("total Bitcoin claimed supply should never overflow");
        }
        Ok(total)
    }

    /// Available Fastcoin supply: Bitcoin-backed issuance less amounts
    /// currently receivable by the burn account.
    pub fn bitcoin_available_supply(&self, txn: &dyn Transaction) -> anyhow::Result<Amount> {
        let issued = self.bitcoin_claimed_supply(txn)?;
        let any = BorrowingAnySet {
            constants: &self.constants,
            store: &self.store,
            tx: txn,
        };
        let burned = any.account_receivable(&self.constants.burn_account);
        Ok(issued - burned)
    }

    fn add_genesis_block(&self, txn: &mut WriteTransaction) {
        let genesis_hash = self.constants.genesis_block.hash();
        let genesis_account = self.constants.genesis_account;
        self.store.block.put(txn, &self.constants.genesis_block);

        self.store.confirmation_height.put(
            txn,
            &genesis_account,
            &ConfirmationHeightInfo::new(1, genesis_hash),
        );

        self.store.account.put(
            txn,
            &genesis_account,
            &AccountInfo {
                head: genesis_hash,
                representative: genesis_account.into(),
                open_block: genesis_hash,
                balance: u128::MAX.into(),
                modified: UnixTimestamp::ZERO,
                block_count: 1,
                epoch: Epoch::Epoch0,
            },
        );
        self.store
            .rep_weight
            .put(txn, genesis_account.into(), Amount::MAX);
    }

    pub fn any(&self) -> OwningAnySet<'_> {
        OwningAnySet::new(&self.store, &self.constants)
    }

    pub fn confirmed(&self) -> OwningConfirmedSet<'_> {
        let tx = self.store.begin_read();
        OwningConfirmedSet::new(&self.store, tx)
    }

    pub fn unconfirmed(&self) -> impl LedgerSet + use<'_> {
        let tx = self.store.begin_read();
        OwningUnconfirmedSet::new(&self.store, tx)
    }

    pub fn bootstrap_weights_max_blocks(&self) -> u64 {
        self.rep_weights.bootstrap_weights_max_blocks()
    }

    /// Returns the cached vote weight for the given representative.
    /// If the weight is below the cache limit it returns 0.
    /// During bootstrap it returns the preconfigured bootstrap weights.
    pub fn weight(&self, rep: &PublicKey) -> Amount {
        self.rep_weights.weight(rep)
    }

    pub fn is_epoch_link(&self, link: &Link) -> bool {
        self.constants.epochs.is_epoch_link(link)
    }

    pub fn epoch_signer(&self, link: &Link) -> Option<Account> {
        self.constants.epochs.epoch_signer(link)
    }

    pub fn epoch_link(&self, epoch: Epoch) -> Option<Link> {
        self.constants.epochs.link(epoch).cloned()
    }

    pub(crate) fn update_account(
        &self,
        txn: &mut WriteTransaction,
        account: &Account,
        old_info: &AccountInfo,
        new_info: &AccountInfo,
    ) {
        if !new_info.head.is_zero() {
            if old_info.head.is_zero() && new_info.open_block == new_info.head {
                self.store
                    .cache
                    .account_count
                    .fetch_add(1, Ordering::SeqCst);
            }
            if !old_info.head.is_zero() && old_info.epoch != new_info.epoch {
                // store.account ().put won't erase existing entries if they're in different tables
                self.store.account.del(txn, account);
            }
            self.store.account.put(txn, account, new_info);
        } else {
            debug_assert!(!self.store.confirmation_height.exists(txn, account));
            self.store.account.del(txn, account);
            debug_assert!(self.store.cache.account_count.load(Ordering::SeqCst) > 0);
            self.store
                .cache
                .account_count
                .fetch_sub(1, Ordering::SeqCst);
        }
    }

    pub fn track_rollbacks(&self) -> Arc<OutputTrackerMt<BlockHash>> {
        self.rollback_listener.track()
    }

    /// Rollback blocks until `block' doesn't exist or it tries to penetrate the confirmation height
    pub fn roll_back(&self, block: &BlockHash) -> Result<usize, RollbackError> {
        self.rollback_listener.emit(*block);
        let result = self.roll_back_batch(&[*block], usize::MAX);
        let rolled_back = result[0].rolled_back.len();
        result[0].error.map_or(Ok(rolled_back), Err)
    }

    pub fn roll_back_batch<'a, T>(&self, targets: T, max_rollbacks: usize) -> RollbackResults
    where
        T: IntoIterator<Item = &'a BlockHash>,
    {
        self.stats
            .inc(StatType::BoundedBacklog, DetailType::PerformingRollbacks);

        let mut rolled_back_count = 0;
        let mut results = RollbackResults::new();
        {
            let mut txn = self.store.begin_write();
            let can_roll_back = self.can_roll_back.read().unwrap();

            for hash in targets {
                // Skip the rollback if the block is being used by the node, this should be race free as it's checked while holding the ledger write lock
                if !can_roll_back(hash) {
                    self.stats
                        .inc(StatType::BoundedBacklog, DetailType::RollbackSkipped);
                    results.push(RollbackResult {
                        target_hash: *hash,
                        target_root: QualifiedRoot::ZERO,
                        rolled_back: Vec::new(),
                        error: Some(RollbackError::Rejected),
                    });
                    continue;
                }

                // Here we check that the block is still OK to rollback, there could be a delay between gathering the targets and performing the rollbacks
                if let Some(block) = self.store.block.get(&txn, hash) {
                    debug!(
                        "Rolling back: {}, account: {}",
                        hash,
                        block.account().encode_account()
                    );

                    let (rollback_list, error) = self.roll_back_with_txn(&mut txn, &block.hash());
                    if error.is_none() {
                        self.stats
                            .inc(StatType::BoundedBacklog, DetailType::Rollback);
                    } else {
                        self.stats
                            .inc(StatType::BoundedBacklog, DetailType::RollbackFailed);
                    }

                    rolled_back_count += rollback_list.len();
                    results.push(RollbackResult {
                        target_hash: *hash,
                        target_root: block.qualified_root(),
                        rolled_back: rollback_list,
                        error,
                    });

                    // Return early if we reached the maximum number of rollbacks
                    if rolled_back_count >= max_rollbacks {
                        break;
                    }
                } else {
                    self.stats
                        .inc(StatType::BoundedBacklog, DetailType::RollbackMissingBlock);
                    rolled_back_count += 1;
                    results.push(RollbackResult {
                        target_hash: *hash,
                        target_root: QualifiedRoot::ZERO,
                        rolled_back: Vec::new(),
                        error: Some(RollbackError::BlockNotFound),
                    });
                }
            }
            txn.commit();
        }

        self.notify(LedgerEvent::BlocksRolledBack(results.clone()));

        results
    }

    fn roll_back_with_txn(
        &self,
        txn: &mut WriteTransaction,
        block: &BlockHash,
    ) -> (Vec<SavedBlock>, Option<RollbackError>) {
        let mut performer = BlockRollbackPerformer::new(self, txn);
        match performer.roll_back(block) {
            Ok(()) => (performer.rolled_back, None),
            Err(e) => (performer.rolled_back, Some(e)),
        }
    }

    pub fn process_one(&self, block: &Block) -> Result<SavedBlock, BlockError> {
        let mut result = self.process_batch(std::iter::once((block, BlockSource::Local)));
        let result = result.pop().expect("should always return one result");
        match result.status {
            Ok(()) => Ok(result
                .saved_block
                .expect("saved block should always be set if block was processed")),
            Err(e) => Err(e),
        }
    }

    pub fn process_batch<'a>(
        &self,
        batch: impl IntoIterator<Item = (&'a Block, BlockSource)>,
    ) -> Vec<ProcessResult> {
        self.process_batch_inner(batch, None)
            .expect("ordinary ledger batch processing must not fail")
    }

    /// Process blocks with explicit locally verified Bitcoin claims. A token is
    /// considered only for a source-less State receive with no source block or
    /// pending entry; generic Nano processing remains on the unchanged path.
    pub fn process_batch_with_claims<'a>(
        &self,
        batch: impl IntoIterator<Item = (&'a Block, BlockSource)>,
        claims: &HashMap<BlockHash, VerifiedClaim>,
    ) -> anyhow::Result<Vec<ProcessResult>> {
        self.process_batch_inner(batch, Some(claims))
    }

    fn process_batch_inner<'a>(
        &self,
        batch: impl IntoIterator<Item = (&'a Block, BlockSource)>,
        claims: Option<&HashMap<BlockHash, VerifiedClaim>>,
    ) -> anyhow::Result<Vec<ProcessResult>> {
        if self.constants.has_ledger_genesis && claims.is_some_and(|claims| !claims.is_empty()) {
            bail!("Bitcoin claims are unavailable on this network");
        }
        let mut validation_results = Vec::new();

        // Validate blocks
        {
            let tx = self.store.begin_read();
            for (block, source) in batch.into_iter() {
                let any = BorrowingAnySet {
                    constants: &self.constants,
                    store: &self.store,
                    tx: &tx,
                };
                let claim = claims.and_then(|claims| claims.get(&block.hash()));
                let factory = BlockValidatorFactory::new(&any, &self.constants, block);
                let validator = match claim {
                    Some(claim) => factory.with_verified_claim(claim).create_validator(),
                    None => factory.create_validator(),
                };
                let verified_claim = validator.is_verified_claim().then_some(claim).flatten();
                let result = validator.validate();
                validation_results.push((result, block, source, verified_claim));
            }
        }

        // Insert blocks
        let mut processed = Vec::with_capacity(validation_results.len());
        {
            let mut txn = self.store.begin_write();
            let mut cache_guard = BatchCacheGuard::new(self);
            for (result, block, source, verified_claim) in validation_results {
                match result {
                    Ok(instructions) => {
                        if let Some(claim) = verified_claim {
                            let claim_link = block.source_or_link();
                            let claim_account = block
                                .account_field()
                                .expect("verified Bitcoin claim is a State block");
                            if self.store.block.exists(&txn, &claim_link)
                                || self
                                    .store
                                    .pending
                                    .exists(&txn, &PendingKey::new(claim_account, claim_link))
                            {
                                processed.push(ProcessResult {
                                    block: block.clone(),
                                    source,
                                    status: Err(BlockError::Conflict),
                                    saved_block: None,
                                    priority: BlockPriority::default(),
                                });
                                continue;
                            }
                            let mut already_claimed = false;
                            for (genesis, txid, vout) in claim.outpoint_keys() {
                                let outpoint = BitcoinOutpointKey {
                                    bitcoin_genesis_hash: genesis,
                                    transaction_id: txid,
                                    output_index: vout,
                                };
                                if self
                                    .store
                                    .bitcoin_spv
                                    .get_claim_for_outpoint(&txn, outpoint)?
                                    .is_some()
                                {
                                    already_claimed = true;
                                    break;
                                }
                            }
                            if already_claimed {
                                processed.push(ProcessResult {
                                    block: block.clone(),
                                    source,
                                    status: Err(BlockError::Conflict),
                                    saved_block: None,
                                    priority: BlockPriority::default(),
                                });
                                continue;
                            }
                        }
                        cache_guard.remember(instructions.old_account_info.representative);
                        cache_guard.remember(instructions.set_account_info.representative);
                        if let Some((saved_block, priority)) =
                            BlockInserter::new(self, &mut txn, block, &instructions).insert()
                        {
                            if let Some(claim) = verified_claim {
                                for (genesis, txid, vout) in claim.outpoint_keys() {
                                    let outpoint = BitcoinOutpointKey {
                                        bitcoin_genesis_hash: genesis,
                                        transaction_id: txid,
                                        output_index: vout,
                                    };
                                    match self.store.bitcoin_spv.insert_claim_for_outpoint(
                                        &mut txn,
                                        outpoint,
                                        block.hash().as_bytes(),
                                    )? {
                                        ClaimOutpointInsert::Inserted => {}
                                        ClaimOutpointInsert::AlreadyClaimedBy(_) => {
                                            bail!(
                                                "Bitcoin claim outpoint changed during ledger insertion"
                                            )
                                        }
                                    }
                                }
                                let evidence = encode_candidate(claim.evidence())?;
                                self.store.bitcoin_spv.put_claim_evidence(
                                    &mut txn,
                                    block.hash().as_bytes(),
                                    &evidence,
                                )?;
                            }
                            processed.push(ProcessResult {
                                block: block.clone(),
                                source,
                                status: Ok(()),
                                saved_block: Some(saved_block),
                                priority,
                            });
                        } else {
                            let err = BlockError::Conflict;
                            processed.push(ProcessResult {
                                block: block.clone(),
                                source,
                                status: Err(err),
                                saved_block: None,
                                priority: BlockPriority::default(),
                            });
                        }
                    }
                    Err(err) => {
                        processed.push(ProcessResult {
                            block: block.clone(),
                            source,
                            status: Err(err),
                            saved_block: None,
                            priority: BlockPriority::default(),
                        });
                    }
                }
            }
            txn.try_commit()?;
            cache_guard.committed = true;
        }

        if !processed.is_empty() {
            self.notify(LedgerEvent::BlocksProcessed(processed.clone()));
        }

        Ok(processed)
    }

    pub fn roll_back_competitors<'a, T>(&self, blocks: T)
    where
        T: IntoIterator<Item = &'a Block>,
    {
        let mut rolled_back = RollbackResults::new();
        {
            let mut txn = self.store.begin_write();
            for block in blocks {
                if txn.is_refresh_needed() {
                    txn.commit();
                    if !rolled_back.is_empty() {
                        self.notify(LedgerEvent::BlocksRolledBack(rolled_back));
                        rolled_back = RollbackResults::new();
                    }
                    txn = self.store.begin_write();
                }
                let rolled_back_blocks = self.rollback_competitor(&mut txn, block);
                if !rolled_back_blocks.is_empty() {
                    rolled_back.push(RollbackResult {
                        target_hash: block.hash(),
                        target_root: block.qualified_root(),
                        rolled_back: rolled_back_blocks,
                        error: None,
                    });
                }
            }
            txn.commit();
        }
        if !rolled_back.is_empty() {
            self.notify(LedgerEvent::BlocksRolledBack(rolled_back));
        }
    }

    fn rollback_competitor(
        &self,
        tx: &mut WriteTransaction,
        fork_block: &Block,
    ) -> Vec<SavedBlock> {
        let mut rollback_list = Vec::new();
        let hash = fork_block.hash();
        if let Some(successor) =
            self.block_successor_by_qualified_root(tx, &fork_block.qualified_root())
            && successor != hash
        {
            // Replace our block with the winner and roll back any dependent blocks
            debug!("Rolling back: {} and replacing with: {}", successor, hash);
            let (list, error) = self.roll_back_with_txn(tx, &successor);
            rollback_list = list;
            match error {
                None => {
                    self.stats.inc(StatType::Ledger, DetailType::Rollback);
                    debug!("Blocks rolled back: {}", rollback_list.len());
                }
                Some(e) => {
                    self.stats.inc(StatType::Ledger, DetailType::RollbackFailed);
                    debug!(error = ?e, "Failed to roll back");
                }
            };
        }

        rollback_list
    }

    fn block_successor_by_qualified_root(
        &self,
        txn: &dyn Transaction,
        root: &QualifiedRoot,
    ) -> Option<BlockHash> {
        if !root.previous.is_zero() {
            self.store.successors.get(txn, &root.previous)
        } else {
            self.store
                .account
                .get(txn, &root.root.into())
                .map(|i| i.open_block)
        }
    }

    pub fn confirm(&self, hash: BlockHash) -> Vec<SavedBlock> {
        let txn = self.store.begin_write();
        let (txn, blocks) = self.confirm_max(txn, hash, 1024 * 128);
        txn.commit();
        blocks
    }

    /// Both stack and result set are bounded to limit maximum memory usage
    /// Callers must ensure that the target block was confirmed, and if not, call this function multiple times
    fn confirm_max(
        &self,
        txn: WriteTransaction,
        target_hash: BlockHash,
        max_blocks: usize,
    ) -> (WriteTransaction, Vec<SavedBlock>) {
        BlockCementer::new(&self.store, &self.constants, &self.stats).confirm(
            txn,
            target_hash,
            max_blocks,
        )
    }

    pub fn confirm_batch<'a, O>(
        &self,
        batch: impl IntoIterator<Item = &'a BlockHash>,
        stopped: &AtomicBool,
        max_blocks: usize,
        cementing_observer: &mut O,
    ) where
        O: CementingObserver,
    {
        let mut confirmed = Vec::new();
        let mut blocks_confirmed = 0;
        {
            let mut txn = self.store.begin_write();

            for confirmation_root in batch.into_iter() {
                let mut success = false;
                loop {
                    if txn.is_refresh_needed() {
                        txn = self.store.env.refresh(txn);
                    }

                    // Cementing deep dependency chains might take a long time, allow for graceful shutdown, ignore notifications
                    if stopped.load(Ordering::Relaxed) {
                        txn.commit();
                        return;
                    }

                    // Issue notifications here, so that `confirmed` set is not too large before we add more blocks
                    if blocks_confirmed >= max_blocks {
                        txn.commit();
                        blocks_confirmed = 0;
                        self.stats
                            .inc(StatType::ConfirmingSet, DetailType::NotifyIntermediate);
                        self.notify(LedgerEvent::BlocksConfirmed(confirmed));
                        confirmed = Vec::new();
                        txn = self.store.env.begin_write();
                    }

                    self.stats
                        .inc(StatType::ConfirmingSet, DetailType::Cementing);

                    // The block might be rolled back before it's fully confirmed
                    if !self.store.block.exists(&txn, confirmation_root) {
                        self.stats
                            .inc(StatType::ConfirmingSet, DetailType::MissingBlock);
                        break;
                    }

                    let (t, added) = self.confirm_max(txn, *confirmation_root, max_blocks);
                    txn = t;

                    if !added.is_empty() {
                        // Confirming this block may implicitly confirm more
                        self.stats.add(
                            StatType::ConfirmingSet,
                            DetailType::Cemented,
                            added.len() as u64,
                        );
                        blocks_confirmed += added.len();
                        for block in added {
                            confirmed.push((block, *confirmation_root));
                        }
                    } else if BorrowingConfirmedSet::new(&self.store, &txn)
                        .block_exists(confirmation_root)
                    {
                        self.stats
                            .inc(StatType::ConfirmingSet, DetailType::AlreadyCemented);
                        cementing_observer.already_confirmed(confirmation_root);
                    }

                    success = {
                        if let Some(block) = self.store.block.get(&txn, confirmation_root) {
                            if let Some(conf_info) =
                                self.store.confirmation_height.get(&txn, &block.account())
                            {
                                block.height() <= conf_info.height
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };

                    if success {
                        break;
                    }
                }

                if success {
                    self.stats
                        .inc(StatType::ConfirmingSet, DetailType::CementedHash);
                } else {
                    self.stats
                        .inc(StatType::ConfirmingSet, DetailType::CementingFailed);

                    // Requeue failed blocks for processing later
                    // Add them to the deferred set while still holding the exclusive database write transaction to avoid block processor races
                    cementing_observer.cementing_failed(confirmation_root);
                }
            }
            txn.commit();
        }

        if !confirmed.is_empty() {
            self.notify(LedgerEvent::BlocksConfirmed(confirmed));
        }
    }

    pub fn verify_votes(
        &self,
        candidates: VecDeque<(Root, BlockHash)>,
        is_final: bool,
    ) -> VecDeque<(Root, BlockHash)> {
        let verifier = VoteVerifier {
            constants: &self.constants,
            store: &self.store,
        };
        verifier.verify_votes(candidates, is_final)
    }

    pub fn block_count(&self) -> u64 {
        self.store.cache.block_count.load(Ordering::SeqCst)
    }

    pub fn simulate_block_count(&self, value: u64) {
        self.store.cache.block_count.store(value, Ordering::SeqCst)
    }

    pub fn confirmed_count(&self) -> u64 {
        self.store.cache.confirmed_count.load(Ordering::SeqCst)
    }

    pub fn simulate_confirmed_count(&self, value: u64) {
        self.store
            .cache
            .confirmed_count
            .store(value, Ordering::SeqCst)
    }

    pub fn account_count(&self) -> u64 {
        self.store.cache.account_count.load(Ordering::SeqCst)
    }

    pub fn backlog_size(&self) -> u64 {
        let blocks = self.block_count();
        let confirmed = self.confirmed_count();
        blocks.saturating_sub(confirmed)
    }

    pub fn genesis(&self) -> &SavedBlock {
        &self.constants.genesis_block
    }

    pub fn work_thresholds(&self) -> &WorkThresholds {
        &self.constants.work
    }

    pub fn version(&self) -> u32 {
        self.store_version
    }

    pub fn store_vendor(&self) -> String {
        // hard coded version! TODO: read version from Cargo
        format!("lmdb-rkv {}.{}.{}", 0, 14, 0)
    }

    pub fn memory_stats(&self) -> anyhow::Result<MemoryStats> {
        self.store.memory_stats()
    }

    #[cfg(feature = "ledger_snapshots")]
    pub fn mark_fork(&self, root: &QualifiedRoot, snapshot_number: SnapshotNumber) {
        let mut txn = self.store.begin_write();
        self.store.forks.put(&mut txn, root, snapshot_number);
        txn.commit();
    }

    #[cfg(feature = "ledger_snapshots")]
    pub fn roll_back_forks_older_than(&self, snapshot_number: SnapshotNumber) {
        use tracing::warn;

        let forks_to_roll_back = self.find_forks_to_roll_back(snapshot_number);

        warn!("Rolling back these forks:");
        for fork in &forks_to_roll_back {
            warn!("fork hash: {:?}", fork);
        }

        for (fork_hash, _) in &forks_to_roll_back {
            if let Err(e) = self.roll_back(fork_hash) {
                use tracing::warn;
                warn!("Could not roll back fork: {e:?}")
            }
        }

        let mut txn = self.store.begin_write();
        for (_, root) in forks_to_roll_back {
            self.store.forks.del(&mut txn, &root);
        }
        txn.commit();
    }

    pub fn set_can_roll_back(&self, f: impl Fn(&BlockHash) -> bool + Send + Sync + 'static) {
        *self.can_roll_back.write().unwrap() = Box::new(f);
    }

    pub fn drop_publisher(&self) {
        *self.publish.write().unwrap() = None;
    }

    #[cfg(feature = "ledger_snapshots")]
    fn find_forks_to_roll_back(&self, snapshot_number: u32) -> Vec<(BlockHash, QualifiedRoot)> {
        let txn = self.store.begin_read();
        let any = BorrowingAnySet {
            constants: &self.constants,
            store: &self.store,
            tx: &txn,
        };

        self.store
            .forks
            .iter(&txn)
            .filter_map(|(root, snap_no)| {
                if snap_no < snapshot_number {
                    use crate::AnySet;
                    any.block_successor_by_qualified_root(&root)
                        .map(|h| (h, root))
                } else {
                    None
                }
            })
            .collect()
    }

    fn notify(&self, ev: LedgerEvent) {
        let guard = self.publish.read().unwrap();
        if let Some(callback) = &*guard {
            (callback)(ev);
        }
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        self.store.env.sync().expect("sync failed");
    }
}

impl ContainerInfoProvider for Ledger {
    fn container_info(&self) -> ContainerInfo {
        ContainerInfo::builder()
            .node("rep_weights", self.rep_weights.container_info())
            .finish()
    }
}

pub struct BatchProcessResult {
    pub processed: Vec<(Result<(), BlockError>, Option<SavedBlock>)>,
}

pub trait CementingObserver {
    fn already_confirmed(&mut self, hash: &BlockHash);
    fn cementing_failed(&mut self, hash: &BlockHash);
}

#[derive(Clone, Default)]
pub struct RollbackResults(Vec<RollbackResult>);

impl Deref for RollbackResults {
    type Target = Vec<RollbackResult>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for RollbackResults {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl RollbackResults {
    pub fn new() -> Self {
        Default::default()
    }

    pub fn affected_accounts(&self) -> impl Iterator<Item = Account> + use<'_> {
        self.iter().flat_map(|i| i.affected_accounts())
    }

    pub fn hashes(&self) -> impl Iterator<Item = BlockHash> + use<'_> {
        self.iter().flat_map(|i| i.hashes())
    }

    pub fn roots(&self) -> impl Iterator<Item = Root> + use<'_> {
        self.iter().flat_map(|i| i.roots())
    }
}

#[derive(Clone)]
pub struct RollbackResult {
    pub target_hash: BlockHash,
    pub target_root: QualifiedRoot,
    pub rolled_back: Vec<SavedBlock>,
    pub error: Option<RollbackError>,
}

impl RollbackResult {
    pub fn affected_accounts(&self) -> impl Iterator<Item = Account> + use<'_> {
        self.rolled_back.iter().map(|b| b.account())
    }

    pub fn hashes(&self) -> impl Iterator<Item = BlockHash> + use<'_> {
        self.rolled_back.iter().map(|b| b.hash())
    }

    pub fn roots(&self) -> impl Iterator<Item = Root> + use<'_> {
        self.rolled_back.iter().map(|b| b.root())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aborted_batch_restores_cached_counts_and_weights() {
        let ledger = Ledger::new_null();
        let rep = PublicKey::from(123);
        let old_blocks = ledger.block_count();
        let old_accounts = ledger.account_count();
        let old_weight = ledger.rep_weights.inner().read().unwrap().weight(&rep);
        {
            let mut guard = BatchCacheGuard::new(&ledger);
            guard.remember(rep);
            ledger
                .rep_weights
                .inner()
                .write()
                .unwrap()
                .put(rep, Amount::raw(123));
            ledger
                .store
                .cache
                .block_count
                .store(old_blocks + 1, Ordering::SeqCst);
            ledger
                .store
                .cache
                .account_count
                .store(old_accounts + 1, Ordering::SeqCst);
        }
        assert_eq!(ledger.block_count(), old_blocks);
        assert_eq!(ledger.account_count(), old_accounts);
        assert_eq!(
            ledger.rep_weights.inner().read().unwrap().weight(&rep),
            old_weight
        );
    }

    #[test]
    fn builds_nulled_ledger() {
        let ledger = Ledger::new_null_builder()
            .bootstrap_weights_max_blocks(123)
            .finish();

        assert_eq!(ledger.bootstrap_weights_max_blocks(), 123);
    }
}
