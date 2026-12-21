use std::sync::{Arc, RwLock, atomic::Ordering::Relaxed};

use rand::Rng;

use rsnano_ledger::{AnySet, ConfirmedSet, Ledger, LedgerSet};
use rsnano_messages::{AscPullReqType, BlocksReqPayload, FrontiersReqPayload, HashType};
use rsnano_network::{Channel, Network, token_bucket::TokenBucket};
use rsnano_nullable_random::NullableRngFactory;
use rsnano_types::{Account, BlockHash, HashOrAccount};

use crate::bootstrap::bootstrapper::{
    AscPullQuerySpec, BootstrapConfig,
    bootstrap_queue::{BootstrapQueue, PullType},
    frontier_scan::FrontierScan,
    peer_scoring::PeerScoring,
    query_tracker::QueryTracker,
    requesters::{PullCountDecider, stats::BootstrapRequesterStats},
};

pub(crate) struct QueryFactory {
    config: BootstrapConfig,
    stats: Arc<BootstrapRequesterStats>,
    network: Arc<RwLock<Network>>,
    request_limiter: TokenBucket,
    bootstrap_queue: Arc<BootstrapQueue>,
    query_tracker: Arc<QueryTracker>,
    peer_scoring: Arc<PeerScoring>,
    rng_factory: NullableRngFactory,
    frontiers_limiter: TokenBucket,
    pull_count_decider: PullCountDecider,
    ledger: Arc<Ledger>,
    frontier_scan: Arc<FrontierScan>,
}

impl QueryFactory {
    pub fn new(
        config: BootstrapConfig,
        stats: Arc<BootstrapRequesterStats>,
        network: Arc<RwLock<Network>>,
        ledger: Arc<Ledger>,
        bootstrap_queue: Arc<BootstrapQueue>,
        frontier_scan: Arc<FrontierScan>,
        query_tracker: Arc<QueryTracker>,
        peer_scoring: Arc<PeerScoring>,
    ) -> Self {
        let pull_count_decider = PullCountDecider::new(config.max_pull_count);
        let limiter = TokenBucket::new(config.rate_limit);
        Self {
            stats,
            network,
            request_limiter: limiter,
            bootstrap_queue,
            query_tracker,
            peer_scoring,
            rng_factory: NullableRngFactory::default(),
            frontiers_limiter: TokenBucket::new(config.frontier_rate_limit),
            config,
            pull_count_decider,
            ledger,
            frontier_scan,
        }
    }

    /// Undoes the bootstrap queue mutations made when the query spec was
    /// created. Must be called when the query could not be sent, because a
    /// query that was never sent is not tracked and can never time out, so
    /// nothing else would release the queue state again.
    pub fn query_failed(&self, spec: &AscPullQuerySpec) {
        match &spec.req_type {
            AscPullReqType::Blocks(_) => self.bootstrap_queue.requeue_download(&spec.account),
            AscPullReqType::AccountInfo(_) => {
                self.bootstrap_queue.remove_dependency_request(&spec.hash)
            }
            AscPullReqType::Frontiers(_) => {}
            AscPullReqType::BlocksRandom(_)
            | AscPullReqType::BitcoinHeaderRange(_)
            | AscPullReqType::BitcoinHeaders(_)
            | AscPullReqType::BitcoinEvidencePage(_) => {}
        }
    }

    pub fn try_query(&mut self) -> Option<AscPullQuerySpec> {
        if self.query_tracker.query_count() >= self.config.max_requests {
            self.stats.queries_overfill.fetch_add(1, Relaxed);
            return None;
        }

        let mut query = self.try_blocks_query();
        if query.is_none() {
            query = self.try_dependency_query();
        }
        if query.is_none() {
            query = self.try_frontier_query();
        }
        query
    }

    fn try_blocks_query(&mut self) -> Option<AscPullQuerySpec> {
        if !self.config.enable_block_requester {
            return None;
        }
        if !self.request_limiter.could_consume(1) {
            self.stats.rate_limit.fetch_add(1, Relaxed);
            return None;
        }
        let Some(target) = self.bootstrap_queue.next_download_target() else {
            self.stats.wait_next_download.fetch_add(1, Relaxed);
            return None;
        };

        let (head, confirmed_frontier) = self.get_account_info(&target.account);
        let pull_start = PullStart::new(target.pull_type, target.account, head, confirmed_frontier);
        let req_type = AscPullReqType::Blocks(BlocksReqPayload {
            start_type: pull_start.start_type,
            start: pull_start.start,
            count: self.pull_count_decider.pull_count(target.priority),
        });

        let channel = self.acquire_channel()?;
        let query_id = self.rng_factory.rng().next_u64();
        let query = AscPullQuerySpec {
            query_id,
            channel: channel,
            req_type,
            hash: pull_start.hash,
            account: target.account,
        };
        tracing::trace!(query_id, pull_type = ?target.pull_type, "Created pull query spec");

        self.request_limiter.consume(1);
        self.bootstrap_queue.download_started(&target.account);

        Some(query)
    }

    fn try_dependency_query(&mut self) -> Option<AscPullQuerySpec> {
        if !self.config.enable_dependency_walker {
            return None;
        }

        if !self.request_limiter.could_consume(1) {
            self.stats.rate_limit.fetch_add(1, Relaxed);
            return None;
        }

        let channel = self.acquire_channel()?;
        let Some(next_hash) = self.bootstrap_queue.next_unknown_blocking_hash() else {
            self.stats.wait_dependency_missing.fetch_add(1, Relaxed);
            return None;
        };
        let query_id = self.rng_factory.rng().next_u64();
        let spec = AscPullQuerySpec {
            query_id,
            channel: channel.clone(),
            req_type: AscPullReqType::account_info_by_hash(next_hash),
            account: Account::ZERO,
            hash: next_hash,
        };
        self.request_limiter.consume(1);
        self.bootstrap_queue
            .dependency_account_requested(&spec.hash);
        Some(spec)
    }

    fn try_frontier_query(&mut self) -> Option<AscPullQuerySpec> {
        if !self.config.enable_frontier_scan {
            return None;
        }
        if self.bootstrap_queue.queue_half_full() {
            return None;
        }
        if !self.frontiers_limiter.could_consume(1) {
            return None;
        }
        if self.frontier_scan.frontier_checker_overfill() {
            return None;
        }
        let channel = self.acquire_channel()?;

        let start = self.frontier_scan.next_account_to_query();
        if !start.is_zero() {
            self.frontiers_limiter.consume(1);
            let id = self.rng_factory.rng().next_u64();
            Some(Self::create_frontier_query_spec(&channel, start, id))
        } else {
            None
        }
    }

    fn acquire_channel(&mut self) -> Option<Arc<Channel>> {
        let Some(channel_id) = self.peer_scoring.channel() else {
            self.stats.no_channel.fetch_add(1, Relaxed);
            return None;
        };
        let network = self.network.read().unwrap();
        let channel = network.get(channel_id).cloned();
        if channel.is_none() {
            self.stats.no_channel.fetch_add(1, Relaxed);
        }
        channel
    }

    fn create_frontier_query_spec(
        channel: &Arc<Channel>,
        start: Account,
        query_id: u64,
    ) -> AscPullQuerySpec {
        let request = Self::request_frontiers(start);
        AscPullQuerySpec {
            query_id,
            channel: channel.clone(),
            req_type: request,
            account: Account::ZERO,
            hash: BlockHash::ZERO,
        }
    }

    fn request_frontiers(start: Account) -> AscPullReqType {
        AscPullReqType::Frontiers(FrontiersReqPayload {
            start,
            count: FrontiersReqPayload::MAX_FRONTIERS,
        })
    }

    fn get_account_info(&self, account: &Account) -> (BlockHash, BlockHash) {
        let any = self.ledger.any();
        let account_info = any.get_account(account);
        let head = account_info.map(|i| i.head).unwrap_or_default();

        if let Some(conf_info) = any.confirmed().get_conf_info(account) {
            (head, conf_info.frontier)
        } else {
            (head, BlockHash::ZERO)
        }
    }
}

pub(crate) struct PullStart {
    start: HashOrAccount,
    start_type: HashType,
    hash: BlockHash,
}

impl PullStart {
    pub fn new(
        pull_type: PullType,
        account: Account,
        head: BlockHash,
        confirmed_frontier: BlockHash,
    ) -> Self {
        // Check if the account picked has blocks, if it does, start the pull from the highest block
        if head.is_zero() {
            PullStart::account(account)
        } else {
            match pull_type {
                PullType::Optimistic => PullStart::block(head),
                PullType::Safe => PullStart::safe(account, confirmed_frontier),
            }
        }
    }

    pub fn safe(account: Account, confirmed_frontier: BlockHash) -> Self {
        if confirmed_frontier.is_zero() {
            PullStart::account(account)
        } else {
            PullStart::block(confirmed_frontier)
        }
    }

    pub fn account(account: Account) -> Self {
        Self {
            start: account.into(),
            start_type: HashType::Account,
            hash: BlockHash::ZERO,
        }
    }

    pub fn block(start: BlockHash) -> Self {
        Self {
            start: start.into(),
            start_type: HashType::Block,
            hash: start,
        }
    }
}
