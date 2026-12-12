use std::{
    collections::HashMap,
    mem::size_of,
    ops::DerefMut,
    sync::{Arc, Condvar, Mutex, MutexGuard, RwLock},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use bounded_vec_deque::BoundedVecDeque;
use tracing::debug;

use rsnano_ledger::{AnySet, Ledger, LedgerSet};
use rsnano_messages::{ConfirmReq, Message};
use rsnano_network::{Channel, ChannelEvent, ChannelId, Network, TrafficType};
use rsnano_nullable_clock::{SteadyClock, Timestamp};
use rsnano_types::{Account, BlockHash, Root, SavedBlock, Vote, VoteDelivery};
use rsnano_utils::{
    EventHandler,
    container_info::{ContainerInfo, ContainerInfoProvider},
    stats::{DetailType, Direction, Sample, StatType, Stats},
};

use super::RepresentativeTracker;
use crate::{
    config::{NetworkParams, NodeConfig},
    consensus::{AecFact, AecService, ReceivedVote},
    transport::{
        MessageSender,
        keepalive::{KeepalivePublisher, PreconfiguredPeersKeepalive},
    },
};

/// Crawls the network for representatives. Queries are performed by requesting confirmation of a
/// random block and observing the corresponding vote.
pub struct RepCrawler {
    rep_crawler_impl: Mutex<RepCrawlerImpl>,
    rep_tracker: Arc<RepresentativeTracker>,
    stats: Arc<Stats>,
    config: NodeConfig,
    network_params: NetworkParams,
    network: Arc<RwLock<Network>>,
    condition: Condvar,
    ledger: Arc<Ledger>,
    thread: Mutex<Option<JoinHandle<()>>>,
    steady_clock: Arc<SteadyClock>,
    message_sender: Mutex<MessageSender>,
    preconfigured_peers: Arc<PreconfiguredPeersKeepalive>,
    active_elections: Arc<AecService>,
    tokio: tokio::runtime::Handle,
}

impl RepCrawler {
    const MAX_RESPONSES: usize = 1024 * 4;

    pub(crate) fn new(
        rep_tracker: Arc<RepresentativeTracker>,
        stats: Arc<Stats>,
        query_timeout: Duration,
        config: NodeConfig,
        network_params: NetworkParams,
        network: Arc<RwLock<Network>>,
        ledger: Arc<Ledger>,
        steady_clock: Arc<SteadyClock>,
        message_sender: MessageSender,
        keepalive_publisher: Arc<KeepalivePublisher>,
        active_elections: Arc<AecService>,
        tokio: tokio::runtime::Handle,
    ) -> Self {
        let is_dev_network = network_params.network.is_dev_network();
        Self {
            rep_tracker: rep_tracker.clone(),
            stats: Arc::clone(&stats),
            config: config.clone(),
            network_params,
            network,
            condition: Condvar::new(),
            ledger,
            thread: Mutex::new(None),
            steady_clock,
            message_sender: Mutex::new(message_sender),
            preconfigured_peers: Arc::new(PreconfiguredPeersKeepalive::new(
                config.preconfigured_peers,
                keepalive_publisher,
            )),
            rep_crawler_impl: Mutex::new(RepCrawlerImpl {
                is_dev_network,
                queries: OrderedQueries::new(),
                stats,
                query_timeout,
                stopped: false,
                last_query: None,
                responses: BoundedVecDeque::new(Self::MAX_RESPONSES),
                prioritized: Default::default(),
                last_request_by_channel: HashMap::new(),
            }),
            active_elections,
            tokio,
        }
    }

    pub fn stop(&self) {
        {
            let mut guard = self.rep_crawler_impl.lock().unwrap();
            guard.stopped = true;
        }
        self.condition.notify_all();
        let handle = self.thread.lock().unwrap().take();
        if let Some(handle) = handle {
            handle.join().unwrap();
        }
    }

    /// Called when a non-replay vote arrives that might be of interest to rep crawler.
    /// @return true, if the vote was of interest and was processed, this indicates that the rep is likely online and voting
    pub fn process(&self, vote: &ReceivedVote) -> bool {
        let Some(channel) = vote.channel_id else {
            return false;
        };
        let mut guard = self.rep_crawler_impl.lock().unwrap();
        let mut processed = false;

        let query_timeout = guard.query_timeout;
        let x = guard.deref_mut();
        let queries = &mut x.queries;
        let responses = &mut x.responses;
        queries.modify_for_channel(channel, |query| {
            // TODO: This linear search could be slow, especially with large votes.
            let target_hash = query.hash;
            let found = vote.hashes.contains(&target_hash);
            if found {
                debug!(
                    "Processing response for block: {} from: {}",
                    target_hash, channel
                );
                self.stats
                    .inc_dir(StatType::RepCrawler, DetailType::Response, Direction::In);

                self.stats.sample(
                    Sample::RepResponseTime,
                    query.time.elapsed().as_millis() as i64,
                    (0, query_timeout.as_millis() as i64),
                );

                responses.push_back(vote.clone());
                query.replies += 1;
                self.condition.notify_all();
                processed = true;
                true // done
            } else {
                false // not done
            }
        });

        processed
    }

    /// Attempt to determine if the peer manages one or more representative accounts
    pub fn query(&self, target_channels: Vec<Arc<Channel>>) {
        let hash_root = self.prepare_query_target();

        let mut guard = self.rep_crawler_impl.lock().unwrap();

        for channel in target_channels {
            guard.track_rep_request(hash_root, channel.channel_id(), self.steady_clock.now());
            drop(guard);
            debug!(
                "Sending query for block: {} to: {}",
                hash_root.0,
                channel.peer_addr()
            );
            self.stats
                .inc_dir(StatType::RepCrawler, DetailType::QuerySent, Direction::In);

            let req = Message::ConfirmReq(ConfirmReq::new(vec![hash_root]));

            self.message_sender
                .lock()
                .unwrap()
                .try_send(&channel, &req, TrafficType::RepCrawler);
            guard = self.rep_crawler_impl.lock().unwrap();
        }
    }

    /// Attempt to determine if the peer manages one or more representative accounts
    pub fn query_with_priority(&self, target_channel: Arc<Channel>) {
        {
            let mut guard = self.rep_crawler_impl.lock().unwrap();
            guard.prioritized.push(target_channel);
        }
        self.condition.notify_all();
    }

    // Only for tests
    pub fn force_process2(&self, vote: ReceivedVote) {
        assert!(self.network_params.network.is_dev_network());
        let mut guard = self.rep_crawler_impl.lock().unwrap();
        guard.responses.push_back(vote);
    }

    // Only for tests
    pub fn force_query(&self, hash: BlockHash, channel_id: ChannelId) {
        assert!(self.network_params.network.is_dev_network());
        let mut guard = self.rep_crawler_impl.lock().unwrap();
        guard.queries.insert(QueryEntry {
            hash,
            channel_id,
            time: Instant::now(),
            replies: 0,
        })
    }

    fn run(&self) {
        let mut guard = self.rep_crawler_impl.lock().unwrap();
        while !guard.stopped {
            drop(guard);

            let current_total_weight;
            let sufficient_weight;
            {
                let specs = self.rep_tracker.quorum_snapshot();
                current_total_weight = specs.peered_weight;
                sufficient_weight = current_total_weight > specs.quorum_delta;
            }

            // If online weight drops below minimum, reach out to preconfigured peers
            if !sufficient_weight {
                self.stats
                    .inc_dir(StatType::RepCrawler, DetailType::Keepalive, Direction::In);

                let peers = self.preconfigured_peers.clone();
                self.tokio.spawn(async move {
                    peers.keepalive().await;
                });
            }

            guard = self.rep_crawler_impl.lock().unwrap();
            let interval = self.query_interval(sufficient_weight);
            guard = self
                .condition
                .wait_timeout_while(guard, interval, |i| {
                    !i.stopped
                        && !i.query_predicate(interval)
                        && i.responses.is_empty()
                        && i.prioritized.is_empty()
                })
                .unwrap()
                .0;

            if guard.stopped {
                return;
            }

            self.stats
                .inc_dir(StatType::RepCrawler, DetailType::Loop, Direction::In);

            if !guard.responses.is_empty() {
                self.validate_and_process(guard);
                guard = self.rep_crawler_impl.lock().unwrap();
            }

            guard.cleanup();

            if !guard.prioritized.is_empty() {
                let mut prioritized_l = Vec::new();
                std::mem::swap(&mut prioritized_l, &mut guard.prioritized);
                drop(guard);
                self.query(prioritized_l);
                guard = self.rep_crawler_impl.lock().unwrap();
            }

            if guard.query_predicate(interval) {
                guard.last_query = Some(Instant::now());
                drop(guard);

                // TODO: Make these values configurable
                const CONSERVATIVE_COUNT: usize = 160;
                const AGGRESSIVE_COUNT: usize = 160;

                // Crawl more aggressively if we lack sufficient total peer weight.
                let required_peer_count = if sufficient_weight {
                    CONSERVATIVE_COUNT
                } else {
                    AGGRESSIVE_COUNT
                };

                let mut random_peers = self
                    .network
                    .read()
                    .unwrap()
                    .shuffled_channels(TrafficType::RepCrawler);
                random_peers.truncate(required_peer_count);

                guard = self.rep_crawler_impl.lock().unwrap();
                let targets = guard.prepare_crawl_targets(
                    sufficient_weight,
                    random_peers,
                    self.steady_clock.now(),
                    &self.rep_tracker,
                );
                drop(guard);
                self.query(targets);
                let loopback = self.network.read().unwrap().loopback().clone();
                self.query(vec![loopback]);
                guard = self.rep_crawler_impl.lock().unwrap();
            }
        }
    }

    fn validate_and_process(&self, mut guard: MutexGuard<RepCrawlerImpl>) {
        let mut responses = BoundedVecDeque::new(Self::MAX_RESPONSES);
        std::mem::swap(&mut guard.responses, &mut responses);
        drop(guard);

        // normally the rep_crawler only tracks principal reps but it can be made to track
        // reps with less weight by setting rep_crawler_weight_minimum to a low value
        let minimum = std::cmp::min(
            self.rep_tracker.quorum_snapshot().minimum_principal_weight,
            self.config.rep_crawler_weight_minimum,
        );

        // TODO: Is it really faster to repeatedly lock/unlock the mutex for each response?
        for vote in responses {
            let Some(channel) = vote.channel_id else {
                continue;
            };
            let rep_weight = self.ledger.weight(&vote.voter);
            if rep_weight < minimum {
                debug!(
                    "Ignoring vote from account: {} with too little voting weight: {}",
                    Account::from(vote.voter).encode_account(),
                    rep_weight.to_string_dec()
                );
                continue;
            }

            self.rep_tracker.set_channel(vote.voter, channel);
        }
    }

    fn prepare_query_target(&self) -> (BlockHash, Root) {
        const MAX_ATTEMPTS: usize = 32;
        let any = self.ledger.any();
        let random_blocks = any.random_blocks(MAX_ATTEMPTS);
        select_rep_query_target(
            &random_blocks,
            |hash| any.confirmed().block_exists(hash),
            |hash| self.active_elections.was_recently_confirmed(hash),
            (
                self.network_params.ledger.genesis_block.hash(),
                self.network_params.ledger.genesis_block.root(),
            ),
        )
    }

    fn query_interval(&self, sufficient_weight: bool) -> Duration {
        if sufficient_weight {
            self.network_params.network.rep_crawler_normal_interval
        } else {
            self.network_params.network.rep_crawler_warmup_interval
        }
    }
}

fn select_rep_query_target(
    blocks: &[SavedBlock],
    mut is_confirmed: impl FnMut(&BlockHash) -> bool,
    mut recently_confirmed: impl FnMut(&BlockHash) -> bool,
    genesis: (BlockHash, Root),
) -> (BlockHash, Root) {
    let mut unconfirmed_fallback = None;
    for block in blocks {
        let hash = block.hash();
        // Avoid blocks that could still have live votes coming in.
        if recently_confirmed(&hash) {
            continue;
        }
        if is_confirmed(&hash) {
            return (hash, block.root());
        }
        // During bootstrap, local confirmation heights may all be zero even
        // though the peer has cemented the downloaded blocks. Query one of
        // those known blocks before falling back to a local genesis the peer
        // may not recognize.
        unconfirmed_fallback.get_or_insert((hash, block.root()));
    }
    unconfirmed_fallback.unwrap_or(genesis)
}

#[cfg(test)]
mod tests {
    use super::select_rep_query_target;
    use rsnano_types::{BlockHash, Root, SavedBlock};

    #[test]
    fn uses_a_known_unconfirmed_block_when_no_local_confirmed_block_exists() {
        let block = SavedBlock::new_test_instance();
        let expected = (block.hash(), block.root());
        let genesis = (BlockHash::from(100), Root::from(101));

        let result = select_rep_query_target(&[block], |_| false, |_| false, genesis);

        assert_eq!(result, expected);
    }

    #[test]
    fn prefers_locally_confirmed_blocks_over_unconfirmed_fallbacks() {
        let unconfirmed = SavedBlock::new_test_instance_with_key(1);
        let confirmed = SavedBlock::new_test_instance_with_key(2);
        let expected = (confirmed.hash(), confirmed.root());
        let genesis = (BlockHash::from(100), Root::from(101));

        let result = select_rep_query_target(
            &[unconfirmed.clone(), confirmed.clone()],
            |hash| *hash == confirmed.hash(),
            |_| false,
            genesis,
        );

        assert_eq!(result, expected);
    }
}

impl Drop for RepCrawler {
    fn drop(&mut self) {
        // Thread must be stopped before destruction
        debug_assert!(self.thread.lock().unwrap().is_none())
    }
}

impl ContainerInfoProvider for RepCrawler {
    fn container_info(&self) -> ContainerInfo {
        let guard = self.rep_crawler_impl.lock().unwrap();
        [
            ("queries", guard.queries.len(), OrderedQueries::ELEMENT_SIZE),
            (
                "responses",
                guard.responses.len(),
                size_of::<Arc<Vote>>() * 2,
            ),
            ("prioritized", guard.prioritized.len(), 0),
        ]
        .into()
    }
}

impl EventHandler<ChannelEvent> for RepCrawler {
    fn handle(&self, event: &ChannelEvent) {
        if let ChannelEvent::Removed(id) = event {
            self.rep_crawler_impl
                .lock()
                .unwrap()
                .last_request_by_channel
                .remove(id);
        }
    }
}

impl EventHandler<AecFact> for RepCrawler {
    fn handle(&self, event: &AecFact) {
        if let AecFact::VoteProcessed(vote, ..) = event
            && vote.delivery == VoteDelivery::Direct
            && let Some(channel_id) = vote.channel_id
            && self.process(vote)
        {
            self.rep_tracker.set_channel(vote.voter, channel_id);
        }
    }
}

struct RepCrawlerImpl {
    queries: OrderedQueries,
    stats: Arc<Stats>,
    query_timeout: Duration,
    stopped: bool,
    last_query: Option<Instant>,
    responses: BoundedVecDeque<ReceivedVote>,

    /// Freshly established connections that should be queried asap
    prioritized: Vec<Arc<Channel>>,
    is_dev_network: bool,

    /// Time of the last query sent to a channel, used to throttle repeated queries
    last_request_by_channel: HashMap<ChannelId, Timestamp>,
}

impl RepCrawlerImpl {
    fn query_predicate(&self, query_interval: Duration) -> bool {
        match &self.last_query {
            Some(last) => last.elapsed() >= query_interval,
            None => true,
        }
    }

    fn prepare_crawl_targets(
        &self,
        sufficient_weight: bool,
        mut random_peers: Vec<Arc<Channel>>,
        now: Timestamp,
        rep_tracker: &RepresentativeTracker,
    ) -> Vec<Arc<Channel>> {
        // TODO: Make these values configurable
        const CONSERVATIVE_MAX_ATTEMPTS: usize = 4;
        const AGGRESSIVE_MAX_ATTEMPTS: usize = 8;

        let rep_query_interval = if self.is_dev_network {
            Duration::from_millis(500)
        } else {
            Duration::from_secs(60)
        };

        self.stats.inc_dir(
            StatType::RepCrawler,
            if sufficient_weight {
                DetailType::CrawlNormal
            } else {
                DetailType::CrawlAggressive
            },
            Direction::In,
        );

        random_peers.retain(|channel| {
            let peered_rep = rep_tracker.is_rep(channel.channel_id());

            if peered_rep {
                let elapsed = self
                    .last_request_by_channel
                    .get(&channel.channel_id())
                    .map(|last| last.elapsed(now));

                // Throttle queries to recently queried representatives
                match elapsed {
                    Some(e) => e >= rep_query_interval,
                    None => true,
                }
            } else {
                // Avoid querying the same peer multiple times when rep crawler is warmed up
                let max_attemts = if sufficient_weight {
                    CONSERVATIVE_MAX_ATTEMPTS
                } else {
                    AGGRESSIVE_MAX_ATTEMPTS
                };
                self.queries.count_by_channel(channel.channel_id()) < max_attemts
            }
        });

        random_peers
    }

    fn track_rep_request(
        &mut self,
        hash_root: (BlockHash, Root),
        channel_id: ChannelId,
        now: Timestamp,
    ) {
        self.queries.insert(QueryEntry {
            hash: hash_root.0,
            channel_id,
            time: Instant::now(),
            replies: 0,
        });
        self.last_request_by_channel.insert(channel_id, now);
    }

    fn cleanup(&mut self) {
        // Evict queries that haven't been responded to in a while
        self.queries.retain(|query| {
            if query.time.elapsed() < self.query_timeout {
                return true; // Retain
            }

            if query.replies == 0 {
                debug!(
                    "Aborting unresponsive query for block: {} from channel: {}",
                    query.hash, query.channel_id
                );
                self.stats.inc_dir(
                    StatType::RepCrawler,
                    DetailType::QueryTimeout,
                    Direction::In,
                );
            } else {
                debug!(
                    "Completion of query with: {} replies for block: {} from channel: {}",
                    query.replies, query.hash, query.channel_id
                );
                self.stats.inc_dir(
                    StatType::RepCrawler,
                    DetailType::QueryCompletion,
                    Direction::In,
                );
            }

            false // Retain
        });
    }
}

struct QueryEntry {
    hash: BlockHash,
    channel_id: ChannelId,
    time: Instant,
    /// number of replies to the query
    replies: usize,
}

struct OrderedQueries {
    entries: HashMap<usize, QueryEntry>,
    sequenced: Vec<usize>,
    by_channel: HashMap<ChannelId, Vec<usize>>,
    by_hash: HashMap<BlockHash, Vec<usize>>,
    next_id: usize,
}

impl OrderedQueries {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            sequenced: Vec::new(),
            by_channel: HashMap::new(),
            by_hash: HashMap::new(),
            next_id: 1,
        }
    }

    pub const ELEMENT_SIZE: usize =
        size_of::<QueryEntry>() + size_of::<BlockHash>() + size_of::<usize>() * 3;

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn insert(&mut self, entry: QueryEntry) {
        let entry_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.sequenced.push(entry_id);
        self.by_channel
            .entry(entry.channel_id)
            .or_default()
            .push(entry_id);
        self.by_hash.entry(entry.hash).or_default().push(entry_id);
        self.entries.insert(entry_id, entry);
    }

    fn retain(&mut self, predicate: impl Fn(&QueryEntry) -> bool) {
        let mut to_delete = Vec::new();
        for (&id, entry) in &self.entries {
            if !predicate(entry) {
                to_delete.push(id);
            }
        }
        for id in to_delete {
            self.remove(id);
        }
    }

    fn remove(&mut self, entry_id: usize) {
        if let Some(entry) = self.entries.remove(&entry_id) {
            self.sequenced.retain(|id| *id != entry_id);
            if let Some(mut by_channel) = self.by_channel.remove(&entry.channel_id)
                && by_channel.len() > 1
            {
                by_channel.retain(|i| *i != entry_id);
                self.by_channel.insert(entry.channel_id, by_channel);
            }
            if let Some(mut by_hash) = self.by_hash.remove(&entry.hash)
                && by_hash.len() > 1
            {
                by_hash.retain(|i| *i != entry_id);
                self.by_hash.insert(entry.hash, by_hash);
            }
        }
    }

    fn count_by_channel(&self, channel_id: ChannelId) -> usize {
        self.by_channel
            .get(&channel_id)
            .map(|i| i.len())
            .unwrap_or_default()
    }

    fn modify_for_channel(
        &mut self,
        channel_id: ChannelId,
        mut f: impl FnMut(&mut QueryEntry) -> bool,
    ) {
        if let Some(ids) = self.by_channel.get(&channel_id) {
            for id in ids {
                if let Some(entry) = self.entries.get_mut(id) {
                    let done = f(entry);
                    if done {
                        return;
                    }
                }
            }
        }
    }
}

pub trait RepCrawlerExt {
    fn start(&self);
}

impl RepCrawlerExt for Arc<RepCrawler> {
    fn start(&self) {
        debug_assert!(self.thread.lock().unwrap().is_none());
        let self_l = Arc::clone(self);
        *self.thread.lock().unwrap() = Some(
            std::thread::Builder::new()
                .name("Rep Crawler".to_string())
                .spawn(Box::new(move || {
                    self_l.run();
                }))
                .unwrap(),
        );
    }
}
