use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    net::SocketAddrV6,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tracing::trace;

use bitcoin::hashes::Hash;
use blake2::{
    Blake2bVar,
    digest::{Update, VariableOutput},
};
use fastcoin_bitcoin_spv::{
    BitcoinEvidence, BitcoinSpvVerifier, HeaderAcceptance, decode_candidate, encode_candidate,
    encode_peer_candidate, genesis_hash, link_bytes_from_txid, txid_from_link_bytes,
};
use rand::RngExt;
use rsnano_messages::{
    AscPullAck, AscPullAckType, AscPullReq, AscPullReqType, BITCOIN_EVIDENCE_PAGE_SIZE,
    BitcoinAccountInventoryRequest, BitcoinAccountInventorySummary, BitcoinEvidencePageReq,
    BitcoinGossipChunk, BitcoinGossipKind, BitcoinHeaderLocator, BitcoinHeaderRangeReq,
    BitcoinHeadersAckPayload, BitcoinHeadersReqPayload, BlocksAckPayload,
    BlocksRandomEvidencePayload, BlocksRandomReqPayload, CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY,
    CAPABILITY_BITCOIN_ACCOUNT_INVENTORY, CAPABILITY_BITCOIN_CANDIDATE_GOSSIP,
    CAPABILITY_BITCOIN_EVIDENCE_PAGES, CAPABILITY_BITCOIN_HEADERS, MAX_BITCOIN_EVIDENCE_PAGE_TOTAL,
    Message, NetworkFilter, encode_bitcoin_gossip_chunks,
};
use rsnano_network::{Channel, ChannelId, Network, TrafficType};
use rsnano_store_lmdb::{BitcoinCandidate, BitcoinCandidateKey, BitcoinEvidenceKey};
use rsnano_types::{Account, Block, BlockBase, BlockHash, PendingKey, VoteDelivery};
use rsnano_utils::stats::{DetailType, Direction, StatType, Stats};
use rsnano_utils::thread_pool::ThreadPool;
use rsnano_utils::{CancellationToken, ticker::Tickable};
use rsnano_work::WorkThresholds;

#[cfg(feature = "ledger_snapshots")]
use crate::ledger_snapshots::LedgerSnapshots;
use crate::{
    bitcoin_provider_sync::BitcoinProviderSync,
    block_processing::{
        BitcoinEvidenceRequester, BlockContext, BlockProcessorQueue, UncheckedBlockReenqueuer,
    },
    bootstrap::{bootstrapper::Bootstrapper, responder::BootstrapResponder},
    consensus::{AggregatorRequest, RequestAggregator, VoteProcessorQueue},
    telemetry::Telemetry,
    transport::MessageSender,
    wallets::WalletRepresentatives,
};

static BITCOIN_ACCOUNT_SEARCH_WORKERS: OnceLock<ThreadPool> = OnceLock::new();
use rsnano_ledger::{AnySet, BlockSource, Ledger, LedgerSet};

/// Process messages that were received from other nodes in the network
pub struct NetworkMessageProcessor {
    stats: Arc<Stats>,
    network_filter: Arc<NetworkFilter>,
    network: Arc<RwLock<Network>>,
    block_processor_queue: Arc<BlockProcessorQueue>,
    wallet_reps: Arc<Mutex<WalletRepresentatives>>,
    request_aggregator: Arc<RequestAggregator>,
    vote_processor_queue: Arc<VoteProcessorQueue>,
    telemetry: Arc<Telemetry>,
    bootstrap_responder: Arc<BootstrapResponder>,
    bootstrapper: Arc<Bootstrapper>,
    work_thresholds: WorkThresholds,
    ledger: Arc<Ledger>,
    bitcoin_spv: Option<Arc<BitcoinSpvVerifier>>,
    bitcoin_provider_sync: Option<Arc<BitcoinProviderSync>>,
    unchecked_reenqueuer: Mutex<UncheckedBlockReenqueuer>,
    header_update_lock: Arc<Mutex<()>>,
    message_sender: Arc<Mutex<MessageSender>>,
    outstanding_bitcoin_requests: Mutex<HashMap<u64, OutstandingBitcoinPeerRequest>>,
    bitcoin_evidence_pages: Mutex<HashMap<u64, EvidencePageTransfer>>,
    header_range_session: Mutex<Option<HeaderRangeSession>>,
    header_range_fallback: Mutex<HashMap<SocketAddrV6, Instant>>,
    served_evidence_pages: Mutex<HashMap<([u8; 32], [u8; 32]), (Arc<Vec<u8>>, Instant)>>,
    automatic_evidence_retries: Mutex<AutomaticEvidenceRetryCooldown>,
    pending_peer_evidence_dependencies: Mutex<HashMap<BlockHash, (u32, [u8; 32])>>,
    last_bitcoin_peer_retry_check: Mutex<Instant>,
    next_bitcoin_request_id: AtomicU64,
    pending_bitcoin_inventory_requests:
        Mutex<HashMap<(ChannelId, [u8; 32], [u8; 32]), (Instant, bool)>>,
    bitcoin_gossip_transfers: Mutex<HashMap<BitcoinGossipTransferKey, BitcoinGossipTransfer>>,
    bitcoin_account_discovery_routes:
        Mutex<HashMap<([u8; 32], [u8; 32]), BitcoinAccountDiscoveryRoute>>,
    bitcoin_account_discovery_cooldowns: Mutex<HashMap<[u8; 32], Instant>>,
    pending_bitcoin_account_announcements:
        Mutex<HashMap<([u8; 32], [u8; 32]), PendingBitcoinAccountAnnouncement>>,
    bitcoin_account_announcement_flushes: Mutex<HashMap<ChannelId, Instant>>,
    pending_bitcoin_watch_proofs: Mutex<HashMap<([u8; 32], [u8; 32], [u8; 32]), (Instant, u32)>>,
    active_bitcoin_account_searches: AtomicUsize,
    announced_bitcoin_watch_proofs: Mutex<HashMap<([u8; 32], [u8; 32], [u8; 32]), Instant>>,
    bitcoin_inventory_announced_peers: Mutex<HashMap<ChannelId, Instant>>,
    bitcoin_inventory_cursors: Mutex<HashMap<ChannelId, [u8; 32]>>,
    bitcoin_inventory_full_candidate_pages: Mutex<HashMap<(ChannelId, [u8; 32]), Instant>>,
    bitcoin_claim_accounts_snapshot: Mutex<BitcoinClaimAccountSnapshot>,
    bitcoin_inventory_summary_candidate_cursors: Mutex<HashMap<(ChannelId, [u8; 32]), [u8; 32]>>,
    bitcoin_inventory_candidate_cursors: Mutex<HashMap<(ChannelId, [u8; 32]), [u8; 32]>>,
    bitcoin_inventory_request_candidate_cursors: Mutex<HashMap<(ChannelId, [u8; 32]), [u8; 32]>>,
    bitcoin_inventory_proof_cursors: Mutex<HashMap<(ChannelId, [u8; 32]), ([u8; 32], [u8; 32])>>,
    bitcoin_inventory_response_priority: Mutex<HashMap<(ChannelId, [u8; 32]), bool>>,
    bitcoin_account_scan_cursor: Mutex<Option<[u8; 32]>>,
    bitcoin_account_history_cursors: Mutex<HashMap<[u8; 32], [u8; 32]>>,
    bitcoin_evidence_accounts: Mutex<Option<BitcoinEvidenceAccountIndex>>,
    received_bitcoin_inventory_requests: Mutex<HashMap<(ChannelId, [u8; 32]), Instant>>,
    seen_bitcoin_spend_alerts: Mutex<HashMap<[u8; 32], Instant>>,
    announced_bitcoin_proofs: Mutex<HashMap<([u8; 32], [u8; 32]), Instant>>,
    #[cfg(feature = "ledger_snapshots")]
    ledger_snapshots: Arc<LedgerSnapshots>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BitcoinGossipTransferKey {
    channel_id: ChannelId,
    kind: u8,
    bitcoin_genesis: [u8; 32],
    txid: [u8; 32],
    block_hash: [u8; 32],
    account: [u8; 32],
    inclusion_hash: [u8; 32],
}

#[derive(Default)]
struct BitcoinClaimAccountSnapshot {
    refreshed_at: Option<Instant>,
    accounts: std::collections::BTreeSet<[u8; 32]>,
}

impl BitcoinClaimAccountSnapshot {
    const TTL: Duration = Duration::from_secs(60);

    fn get_or_refresh(
        &mut self,
        now: Instant,
        refresh: impl FnOnce() -> std::collections::BTreeSet<[u8; 32]>,
    ) -> std::collections::BTreeSet<[u8; 32]> {
        if self
            .refreshed_at
            .is_some_and(|refreshed| now.saturating_duration_since(refreshed) < Self::TTL)
        {
            return self.accounts.clone();
        }
        self.accounts = refresh();
        self.refreshed_at = Some(now);
        self.accounts.clone()
    }
}

struct BitcoinGossipTransfer {
    total_size: usize,
    chunks: BTreeMap<u32, Vec<u8>>,
    received_bytes: usize,
    last_updated: Instant,
}

struct BitcoinAccountDiscoveryRoute {
    announcement: Vec<u8>,
    upstream: Option<ChannelId>,
    peers: HashSet<ChannelId>,
    expires: Instant,
    results: HashSet<[u8; 32]>,
    proofs: HashSet<([u8; 32], [u8; 32])>,
    pending_proofs: HashMap<([u8; 32], [u8; 32]), u32>,
}

struct PendingBitcoinAccountAnnouncement {
    announcement: Vec<u8>,
    expires: Instant,
    sent_peers: HashSet<ChannelId>,
}

struct BitcoinAccountSearchGuard(Arc<NetworkMessageProcessor>);

struct BitcoinEvidenceAccountIndex {
    updated_at: Instant,
    accounts: HashMap<[u8; 32], BTreeSet<[u8; 32]>>,
}

impl Drop for BitcoinAccountSearchGuard {
    fn drop(&mut self) {
        self.0
            .active_bitcoin_account_searches
            .fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone, Copy, Debug)]
enum BitcoinPeerRequestKind {
    Evidence { txid: [u8; 32] },
    Headers,
}

const HEADER_RANGE_WORKERS: usize = 4;
const HEADER_RANGE_MAX_WORKERS: usize = 16;

// Keep one request outstanding near the tip and grow in groups during catch-up.
fn header_range_window(remaining_headers: u64) -> usize {
    let batches = remaining_headers.div_ceil(u64::from(BitcoinHeadersReqPayload::MAX_HEADERS));
    if batches <= 1 {
        return 1;
    }
    let batches = usize::try_from(batches).unwrap_or(usize::MAX);
    batches
        .div_ceil(HEADER_RANGE_WORKERS)
        .saturating_mul(HEADER_RANGE_WORKERS)
        .min(HEADER_RANGE_MAX_WORKERS)
}
const HEADER_RANGE_TIMEOUT: Duration = Duration::from_secs(5);
// Avoid repeatedly disconnecting older peers while using locator synchronization.
const HEADER_RANGE_FALLBACK: Duration = Duration::from_secs(3600);

// Select only a contiguous prefix of complete ranges for one atomic write.
fn ready_header_ranges(
    completed: &BTreeMap<u32, BitcoinHeadersAckPayload>,
    start: u32,
    anchor: u32,
) -> Vec<u32> {
    const COMMIT_RANGES: usize = 8;
    let mut next = u64::from(start);
    let mut starts = Vec::new();
    while let Ok(height) = u32::try_from(next) {
        let Some(batch) = completed.get(&height) else {
            break;
        };
        if batch.headers.is_empty() {
            break;
        }
        starts.push(height);
        next += batch.headers.len() as u64;
        if starts.len() == COMMIT_RANGES || next > u64::from(anchor) {
            break;
        }
    }
    if starts.len() < COMMIT_RANGES && next <= u64::from(anchor) {
        starts.clear();
    }
    starts
}

struct HeaderRangeSession {
    anchor_height: u32,
    anchor_hash: [u8; 32],
    next_fetch: u32,
    next_apply: u32,
    pending: HashMap<u64, (u32, u16, Instant, ChannelId, SocketAddrV6)>,
    retries: BTreeMap<u32, u16>,
    completed: BTreeMap<u32, BitcoinHeadersAckPayload>,
}

struct EvidencePageTransfer {
    inclusion: [u8; 32],
    total: usize,
    bytes: Vec<u8>,
    deadline: Instant,
}

#[derive(Clone, Copy)]
struct OutstandingBitcoinPeerRequest {
    channel_id: ChannelId,
    kind: BitcoinPeerRequestKind,
    last_sent: Instant,
}

#[derive(Default)]
struct AutomaticEvidenceRetryCooldown {
    last_requested: HashMap<[u8; 32], Instant>,
}

impl AutomaticEvidenceRetryCooldown {
    const COOLDOWN: Duration = Duration::from_secs(30);
    const RETENTION: Duration = Duration::from_secs(10 * 60);
    const MAX_TRACKED: usize = 4096;

    fn allow_request(&mut self, txid: [u8; 32], now: Instant) -> bool {
        self.last_requested.retain(|_, requested_at| {
            now.saturating_duration_since(*requested_at) < Self::RETENTION
        });

        if self.last_requested.get(&txid).is_some_and(|requested_at| {
            now.saturating_duration_since(*requested_at) < Self::COOLDOWN
        }) {
            return false;
        }

        if self.last_requested.len() >= Self::MAX_TRACKED {
            if let Some(oldest) = self
                .last_requested
                .iter()
                .min_by_key(|(_, requested_at)| **requested_at)
                .map(|(txid, _)| *txid)
            {
                self.last_requested.remove(&oldest);
            }
        }
        self.last_requested.insert(txid, now);
        true
    }

    fn clear_if_matches(&mut self, txid: [u8; 32], requested_at: Instant) {
        if self.last_requested.get(&txid) == Some(&requested_at) {
            self.last_requested.remove(&txid);
        }
    }
}

impl NetworkMessageProcessor {
    const BITCOIN_PEER_REQUEST_RETRY_INTERVAL: Duration = Duration::from_secs(30);
    const MAX_PENDING_PEER_EVIDENCE_DEPENDENCIES: usize = 4096;
    const MAX_PENDING_INVENTORY_REQUESTS: usize = 4096;
    const MAX_RECEIVED_INVENTORY_REQUESTS: usize = 4096;
    const MAX_GOSSIP_TRANSFERS: usize = 256;
    const MAX_GOSSIP_TRANSFER_BYTES: usize = 32 * 1024 * 1024;
    const MAX_ACCOUNT_DISCOVERY_ITEMS_PER_ROUTE: usize = 256;
    const MAX_CONCURRENT_ACCOUNT_SEARCHES: usize = 8;
    const MAX_BITCOIN_ACCOUNT_SEARCHES_PER_TICK: usize = 16;
    const MAX_PENDING_WATCH_PROOFS: usize = 10_000;
    const GOSSIP_TRANSFER_RETENTION: Duration = Duration::from_secs(60);

    /// Request candidate evidence from configured providers and capable peers.
    /// Every returned proof is independently checked against this node's chain.
    pub(crate) fn request_wallet_claim_evidence(&self, txid: [u8; 32], account: [u8; 32]) -> bool {
        let provider_started = self
            .bitcoin_provider_sync
            .as_ref()
            .is_some_and(|provider_sync| provider_sync.request_evidence(txid, account));
        let peers_started = self.request_evidence_from_capable_peers(txid);
        provider_started || peers_started
    }

    fn request_automatic_claim_evidence(
        &self,
        txid: [u8; 32],
        account_public_key: [u8; 32],
    ) -> bool {
        let requested_at = Instant::now();
        if !self
            .automatic_evidence_retries
            .lock()
            .unwrap()
            .allow_request(txid, requested_at)
        {
            return false;
        }
        let started = self.request_wallet_claim_evidence(txid, account_public_key);
        if !started {
            self.automatic_evidence_retries
                .lock()
                .unwrap()
                .clear_if_matches(txid, requested_at);
        }
        started
    }

    fn request_evidence_from_capable_peers(&self, txid: [u8; 32]) -> bool {
        if self.bitcoin_spv.is_none() {
            return false;
        }
        {
            let outstanding = self.outstanding_bitcoin_requests.lock().unwrap();
            if outstanding.values().any(|request| {
                matches!(request.kind, BitcoinPeerRequestKind::Evidence { txid: requested } if requested == txid)
            }) || outstanding.len() >= 128
            {
                return false;
            }
        }

        let peers = self
            .network
            .read()
            .unwrap()
            .shuffled_channels(TrafficType::Generic);
        let peers = peers
            .into_iter()
            .filter(|channel| {
                channel.remote_capabilities() & CAPABILITY_BITCOIN_EVIDENCE_PAGES != 0
            })
            .take(2)
            .collect::<Vec<_>>();
        tracing::debug!(
            target: "fastcoin_peer_sync",
            bitcoin_txid = %bitcoin::Txid::from_byte_array(txid),
            capable_peer_count = peers.len(),
            "Selected peers for Bitcoin evidence request"
        );
        let mut sent_any = false;
        for channel in peers {
            let id = self.next_bitcoin_request_id.fetch_add(1, Ordering::Relaxed);
            {
                let mut pages = self.bitcoin_evidence_pages.lock().unwrap();
                pages.retain(|_, page| page.deadline > Instant::now());
                if pages.len() >= 8 {
                    break;
                }
                pages.insert(
                    id,
                    EvidencePageTransfer {
                        inclusion: [0; 32],
                        total: 0,
                        bytes: Vec::new(),
                        deadline: Instant::now() + Duration::from_secs(60),
                    },
                );
            }
            self.outstanding_bitcoin_requests.lock().unwrap().insert(
                id,
                OutstandingBitcoinPeerRequest {
                    channel_id: channel.channel_id(),
                    kind: BitcoinPeerRequestKind::Evidence { txid },
                    last_sent: Instant::now(),
                },
            );
            if self.send_bitcoin_peer_request(
                id,
                BitcoinPeerRequestKind::Evidence { txid },
                &channel,
            ) {
                sent_any = true;
            } else {
                self.finish_bitcoin_peer_request(id);
            }
        }
        sent_any
    }

    fn request_headers_from_peer(&self, channel: &Arc<Channel>) {
        if self.bitcoin_spv.is_none() {
            return;
        }
        if self.header_range_session.lock().unwrap().as_ref().is_some() {
            return;
        }
        if channel.remote_capabilities() & CAPABILITY_BITCOIN_HEADERS == 0 {
            return;
        }
        let mut outstanding = self.outstanding_bitcoin_requests.lock().unwrap();
        if outstanding.values().any(|request| {
            request.channel_id == channel.channel_id()
                && matches!(request.kind, BitcoinPeerRequestKind::Headers)
        }) {
            return;
        }
        let id = self.next_bitcoin_request_id.fetch_add(1, Ordering::Relaxed);
        outstanding.insert(
            id,
            OutstandingBitcoinPeerRequest {
                channel_id: channel.channel_id(),
                kind: BitcoinPeerRequestKind::Headers,
                last_sent: Instant::now(),
            },
        );
        drop(outstanding);
        let sent = self.send_bitcoin_peer_request(id, BitcoinPeerRequestKind::Headers, channel);
        tracing::debug!(
            target: "fastcoin_peer_sync",
            peer = %channel.peer_addr(),
            request_id = id,
            sent,
            "Requested Bitcoin headers from peer"
        );
        if !sent {
            self.outstanding_bitcoin_requests
                .lock()
                .unwrap()
                .remove(&id);
        }
    }

    fn serve_bitcoin_header_range(
        &self,
        id: u64,
        request: BitcoinHeaderRangeReq,
        channel: &Arc<Channel>,
    ) {
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        if !request.valid()
            || channel.remote_capabilities() & CAPABILITY_BITCOIN_HEADERS == 0
            || request.genesis != verifier.genesis_hash_bytes()
        {
            return;
        }
        // An empty response signals that the requested anchor is no longer active.
        let (base_hash, headers) = verifier
            .anchored_active_headers(
                request.anchor_height,
                request.anchor_hash,
                request.start_height,
                request.count,
            )
            .unwrap_or(([0; 32], Vec::new()));
        let payload = BitcoinHeadersAckPayload {
            bitcoin_genesis: request.genesis,
            start_height: request.start_height,
            base_hash,
            tip_height: request.anchor_height,
            tip_hash: request.anchor_hash,
            headers,
        };
        self.message_sender.lock().unwrap().try_send(
            channel,
            &Message::AscPullAck(AscPullAck {
                id,
                pull_type: AscPullAckType::BitcoinHeaderRange(payload),
            }),
            TrafficType::Generic,
        );
    }

    fn fill_header_range_window(&self, session: &mut HeaderRangeSession) {
        let remaining = u64::from(session.anchor_height) + 1 - u64::from(session.next_apply);
        let window = header_range_window(remaining);
        let mut peers = self
            .network
            .read()
            .unwrap()
            .shuffled_channels(TrafficType::Generic);
        peers.retain(|peer| {
            peer.remote_capabilities() & CAPABILITY_BITCOIN_HEADERS != 0
                && !self
                    .header_range_fallback
                    .lock()
                    .unwrap()
                    .get(&peer.peer_addr())
                    .is_some_and(|until| *until > Instant::now())
        });
        while (!session.retries.is_empty() || session.next_fetch <= session.anchor_height)
            && session.pending.len() + session.completed.len() < window
        {
            let Some(peer) = peers
                .iter()
                .filter(|peer| {
                    session
                        .pending
                        .values()
                        .filter(|(_, _, _, id, _)| *id == peer.channel_id())
                        .count()
                        < HEADER_RANGE_WORKERS
                })
                .min_by_key(|peer| {
                    session
                        .pending
                        .values()
                        .filter(|(_, _, _, id, _)| *id == peer.channel_id())
                        .count()
                })
            else {
                break;
            };
            let (start, count) = session
                .retries
                .first_key_value()
                .map(|(&start, &count)| (start, count))
                .unwrap_or_else(|| {
                    let start = session.next_fetch;
                    let count = (u64::from(session.anchor_height) + 1 - u64::from(start))
                        .min(u64::from(BitcoinHeadersReqPayload::MAX_HEADERS))
                        as u16;
                    (start, count)
                });
            let Some(verifier) = &self.bitcoin_spv else {
                return;
            };
            let id = self.next_bitcoin_request_id.fetch_add(1, Ordering::Relaxed);
            let request = BitcoinHeaderRangeReq {
                genesis: verifier.genesis_hash_bytes(),
                anchor_height: session.anchor_height,
                anchor_hash: session.anchor_hash,
                start_height: start,
                count,
            };
            if !self.message_sender.lock().unwrap().try_send(
                peer,
                &Message::AscPullReq(AscPullReq {
                    id,
                    req_type: AscPullReqType::BitcoinHeaderRange(request),
                }),
                TrafficType::Generic,
            ) {
                // The channel may have become saturated since selection.
                break;
            }
            session.pending.insert(
                id,
                (
                    start,
                    count,
                    Instant::now(),
                    peer.channel_id(),
                    peer.peer_addr(),
                ),
            );
            if session.retries.remove(&start).is_none() {
                session.next_fetch = start.saturating_add(u32::from(count));
                if session.next_fetch == u32::MAX {
                    break;
                }
            }
        }
    }

    fn start_header_ranges(
        &self,
        channel: &Arc<Channel>,
        tip_height: u32,
        tip_hash: [u8; 32],
    ) -> bool {
        if channel.remote_capabilities() & CAPABILITY_BITCOIN_HEADERS == 0 {
            return false;
        }
        let Some(verifier) = &self.bitcoin_spv else {
            return false;
        };
        let mut state = self.header_range_session.lock().unwrap();
        let _update = self.header_update_lock.lock().unwrap();
        if self
            .header_range_fallback
            .lock()
            .unwrap()
            .get(&channel.peer_addr())
            .is_some_and(|until| *until > Instant::now())
            || state.is_some()
            || tip_height <= verifier.tip_height()
        {
            return false;
        }
        let start = verifier.tip_height().saturating_add(1);
        let mut session = HeaderRangeSession {
            anchor_height: tip_height,
            anchor_hash: tip_hash,
            next_fetch: start,
            next_apply: start,
            pending: HashMap::new(),
            retries: BTreeMap::new(),
            completed: BTreeMap::new(),
        };
        self.fill_header_range_window(&mut session);
        if session.pending.is_empty() {
            return false;
        }
        *state = Some(session);
        // Locator replies from other peers must not advance the tip during this session.
        self.outstanding_bitcoin_requests
            .lock()
            .unwrap()
            .retain(|_, request| !matches!(request.kind, BitcoinPeerRequestKind::Headers));
        true
    }

    fn process_header_range(
        &self,
        id: u64,
        payload: BitcoinHeadersAckPayload,
        channel: &Arc<Channel>,
    ) {
        let mut state = self.header_range_session.lock().unwrap();
        let Some(session) = state.as_mut() else {
            return;
        };
        if !session
            .pending
            .get(&id)
            .is_some_and(|(_, _, _, peer, _)| *peer == channel.channel_id())
        {
            return;
        }
        let Some((start, count, _, _, _)) = session.pending.remove(&id) else {
            return;
        };
        let Some(verifier) = &self.bitcoin_spv else {
            *state = None;
            return;
        };
        if payload.bitcoin_genesis != verifier.genesis_hash_bytes()
            || payload.tip_height != session.anchor_height
            || payload.tip_hash != session.anchor_hash
            || payload.start_height != start
            || payload.headers.len() != usize::from(count)
        {
            self.header_range_fallback
                .lock()
                .unwrap()
                .insert(channel.peer_addr(), Instant::now() + HEADER_RANGE_FALLBACK);
            session.retries.insert(start, count);
            self.fill_header_range_window(session);
            return;
        }
        session.completed.insert(start, payload);
        let mut failed = false;
        loop {
            let starts = ready_header_ranges(
                &session.completed,
                session.next_apply,
                session.anchor_height,
            );
            if starts.is_empty() {
                break;
            }
            let next = u64::from(*starts.last().unwrap())
                + session.completed[starts.last().unwrap()].headers.len() as u64;
            let _update = self.header_update_lock.lock().unwrap();
            let first = &session.completed[&starts[0]];
            if verifier.tip_height().checked_add(1) != Some(first.start_height)
                || verifier.tip_hash_bytes() != first.base_hash
            {
                failed = true;
                break;
            }
            let mut headers = Vec::new();
            let mut parent = first.base_hash;
            for start in starts {
                let batch = session.completed.remove(&start).unwrap();
                if batch.base_hash != parent {
                    failed = true;
                    break;
                }
                let Some(last) = batch.headers.last() else {
                    failed = true;
                    break;
                };
                let Ok(hash) = verifier.header_hash_bytes(last) else {
                    failed = true;
                    break;
                };
                parent = hash;
                headers.extend(batch.headers);
            }
            if failed || (next > u64::from(session.anchor_height) && parent != session.anchor_hash)
            {
                failed = true;
                break;
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            match verifier.with_active_extension_batch(&headers, now, |validated| {
                crate::bitcoin_provider_sync::persist_header_extension_batch(
                    &self.ledger,
                    validated,
                    &headers,
                )
            }) {
                Ok(Some(Ok(()))) => session.next_apply = verifier.tip_height().saturating_add(1),
                _ => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed {
            self.fill_header_range_window(session);
        }
        let done = session.next_apply > session.anchor_height;
        if done && verifier.tip_hash_bytes() != session.anchor_hash {
            failed = true;
        }
        if done || failed {
            *state = None;
            if failed {
                self.header_range_fallback
                    .lock()
                    .unwrap()
                    .insert(channel.peer_addr(), Instant::now() + HEADER_RANGE_FALLBACK);
            }
            drop(state);
            self.wake_peer_evidence_dependencies();
            self.request_headers_from_peer(channel);
        }
    }

    // Ask for the next batch using the candidate tip as a locator. The peer
    // may return it before this batch is validated. Its base is checked again
    // under header_update_lock before any header is accepted.
    fn prefetch_bitcoin_headers(
        &self,
        channel: &Arc<Channel>,
        genesis: [u8; 32],
        height: u32,
        hash: [u8; 32],
        base_height: u32,
        base_hash: [u8; 32],
    ) -> Option<u64> {
        let id = self.next_bitcoin_request_id.fetch_add(1, Ordering::Relaxed);
        let request = AscPullReq {
            id,
            req_type: AscPullReqType::BitcoinHeaders(BitcoinHeadersReqPayload {
                bitcoin_genesis: genesis,
                locator: vec![
                    BitcoinHeaderLocator { height, hash },
                    BitcoinHeaderLocator {
                        height: base_height,
                        hash: base_hash,
                    },
                ],
                count: BitcoinHeadersReqPayload::MAX_HEADERS,
            }),
        };
        self.outstanding_bitcoin_requests.lock().unwrap().insert(
            id,
            OutstandingBitcoinPeerRequest {
                channel_id: channel.channel_id(),
                kind: BitcoinPeerRequestKind::Headers,
                last_sent: Instant::now(),
            },
        );
        if self.message_sender.lock().unwrap().try_send(
            channel,
            &Message::AscPullReq(request),
            TrafficType::Generic,
        ) {
            Some(id)
        } else {
            self.finish_bitcoin_peer_request(id);
            None
        }
    }

    fn maybe_announce_bitcoin_inventory_to_peer(&self, channel: &Arc<Channel>) {
        if channel.remote_capabilities() & CAPABILITY_BITCOIN_ACCOUNT_INVENTORY == 0 {
            return;
        }
        let now = Instant::now();
        let should_announce = {
            let mut announced = self.bitcoin_inventory_announced_peers.lock().unwrap();
            announced
                .retain(|_, last| now.saturating_duration_since(*last) < Duration::from_secs(3600));
            let due = announced
                .get(&channel.channel_id())
                .is_none_or(|last| now.saturating_duration_since(*last) >= Duration::from_secs(60));
            if due {
                if announced.len() >= 4096 {
                    announced.clear();
                }
                announced.insert(channel.channel_id(), now);
            }
            due
        };
        if should_announce {
            self.announce_bitcoin_inventory_to_peer(channel);
        }
    }

    fn scan_bitcoin_accounts(self: &Arc<Self>) {
        if self.bitcoin_provider_sync.is_none() || self.bitcoin_spv.is_none() {
            return;
        }
        let verifier = self.bitcoin_spv.as_ref().unwrap();
        let bitcoin_genesis = genesis_hash(verifier.config().network).to_byte_array();
        let cursor = *self.bitcoin_account_scan_cursor.lock().unwrap();
        let mut watched = BTreeMap::<[u8; 32], Vec<u8>>::new();
        let mut opened_accounts = std::collections::BTreeSet::new();
        {
            let any = self.ledger.any();
            let range = cursor
                .map(|cursor| {
                    (
                        std::ops::Bound::Excluded(Account::from_bytes(cursor)),
                        std::ops::Bound::Unbounded,
                    )
                })
                .unwrap_or((std::ops::Bound::Unbounded, std::ops::Bound::Unbounded));
            for (account, _) in any
                .iter_account_range(range)
                .take(Self::MAX_BITCOIN_ACCOUNT_SEARCHES_PER_TICK)
            {
                opened_accounts.insert(*account.as_bytes());
            }
            if cursor.is_some()
                && opened_accounts.len() < Self::MAX_BITCOIN_ACCOUNT_SEARCHES_PER_TICK
            {
                let remaining = Self::MAX_BITCOIN_ACCOUNT_SEARCHES_PER_TICK - opened_accounts.len();
                for (account, _) in any.iter_accounts().take(remaining) {
                    opened_accounts.insert(*account.as_bytes());
                }
            }
            let txn = self.ledger.store.begin_read();
            if let Ok(rows) = self
                .ledger
                .store
                .bitcoin_spv
                .iter_candidates_for_genesis(&txn, &bitcoin_genesis)
            {
                for row in rows.flatten() {
                    let (key, candidate) = row;
                    if candidate.account_announcement.is_empty()
                        || any
                            .account_head(&Account::from_bytes(key.account))
                            .is_some()
                    {
                        continue;
                    }
                    watched
                        .entry(key.account)
                        .or_insert(candidate.account_announcement);
                }
            }
        }

        let watched_accounts = watched.keys().copied().collect();
        let page = next_bitcoin_account_scan_page(
            &opened_accounts,
            &watched_accounts,
            cursor,
            Self::MAX_BITCOIN_ACCOUNT_SEARCHES_PER_TICK,
        );
        if page.is_empty() {
            return;
        }
        let mut last_scheduled = cursor;
        for account in page {
            let announcement = watched.get(&account).cloned().unwrap_or_default();
            if !self.schedule_bitcoin_account_search(account, [0; 32], announcement, None) {
                break;
            }
            last_scheduled = Some(account);
        }
        if last_scheduled != cursor {
            *self.bitcoin_account_scan_cursor.lock().unwrap() = last_scheduled;
        }
    }

    pub(crate) fn tick_bitcoin_account_sync(self: &Arc<Self>, cancel_token: &CancellationToken) {
        if cancel_token.is_cancelled() {
            return;
        }
        if let Some(verifier) = &self.bitcoin_spv {
            drop(self.refresh_bitcoin_evidence_account_index(
                genesis_hash(verifier.config().network).to_byte_array(),
            ));
        }
        self.scan_bitcoin_accounts();
        let network = self.network.read().unwrap();
        let active_channels = network
            .channels()
            .filter(|channel| channel.is_alive())
            .map(|channel| channel.channel_id())
            .collect::<HashSet<_>>();
        self.bitcoin_inventory_cursors
            .lock()
            .unwrap()
            .retain(|channel_id, _| active_channels.contains(channel_id));
        self.bitcoin_inventory_candidate_cursors
            .lock()
            .unwrap()
            .retain(|(channel_id, _), _| active_channels.contains(channel_id));
        self.bitcoin_inventory_summary_candidate_cursors
            .lock()
            .unwrap()
            .retain(|(channel_id, _), _| active_channels.contains(channel_id));
        self.bitcoin_inventory_request_candidate_cursors
            .lock()
            .unwrap()
            .retain(|(channel_id, _), _| active_channels.contains(channel_id));
        self.bitcoin_inventory_proof_cursors
            .lock()
            .unwrap()
            .retain(|(channel_id, _), _| active_channels.contains(channel_id));
        self.bitcoin_inventory_response_priority
            .lock()
            .unwrap()
            .retain(|(channel_id, _), _| active_channels.contains(channel_id));
        drop(network);
        let channels = self
            .network
            .read()
            .unwrap()
            .shuffled_channels(TrafficType::Generic);
        for channel in channels {
            if cancel_token.is_cancelled() {
                break;
            }
            self.maybe_announce_bitcoin_inventory_to_peer(&channel);
        }
    }

    fn send_bitcoin_peer_request(
        &self,
        id: u64,
        kind: BitcoinPeerRequestKind,
        channel: &Arc<Channel>,
    ) -> bool {
        let req_type = match kind {
            BitcoinPeerRequestKind::Evidence { txid } => {
                let Some(verifier) = &self.bitcoin_spv else {
                    return false;
                };
                let (inclusion, offset) = {
                    let pages = self.bitcoin_evidence_pages.lock().unwrap();
                    let Some(page) = pages.get(&id) else {
                        return false;
                    };
                    (page.inclusion, page.bytes.len() as u32)
                };
                AscPullReqType::BitcoinEvidencePage(BitcoinEvidencePageReq {
                    genesis: genesis_hash(verifier.config().network).to_byte_array(),
                    txid,
                    inclusion,
                    offset,
                })
            }
            BitcoinPeerRequestKind::Headers => {
                let Some(verifier) = &self.bitcoin_spv else {
                    return false;
                };
                let mut locator = Vec::new();
                let mut height = verifier.tip_height();
                let mut step = 1u32;
                loop {
                    if let Some(hash) = verifier.active_hash_bytes(height) {
                        locator.push(BitcoinHeaderLocator { height, hash });
                    }
                    if height == 0 || locator.len() >= 31 {
                        break;
                    }
                    if locator.len() > 10 {
                        step = step.saturating_mul(2);
                    }
                    height = height.saturating_sub(step);
                }
                if locator.last().is_none_or(|point| point.height != 0) {
                    if let Some(genesis) = verifier.active_hash_bytes(0) {
                        locator.push(BitcoinHeaderLocator {
                            height: 0,
                            hash: genesis,
                        });
                    }
                }
                AscPullReqType::BitcoinHeaders(BitcoinHeadersReqPayload {
                    bitcoin_genesis: genesis_hash(verifier.config().network).to_byte_array(),
                    locator,
                    count: BitcoinHeadersReqPayload::MAX_HEADERS,
                })
            }
        };
        self.message_sender.lock().unwrap().try_send(
            channel,
            &Message::AscPullReq(AscPullReq { id, req_type }),
            TrafficType::Generic,
        )
    }

    /// Retry peer requests after a timeout. Keepalives and other inbound traffic drive this
    /// check, so requests recover from peers that were temporarily unable to serve the data.
    fn retry_bitcoin_peer_requests(&self) {
        let now = Instant::now();
        {
            let mut last_check = self.last_bitcoin_peer_retry_check.lock().unwrap();
            if now.duration_since(*last_check) < Duration::from_secs(1) {
                return;
            }
            *last_check = now;
        }
        self.header_range_fallback
            .lock()
            .unwrap()
            .retain(|_, until| *until > now);
        let live_channels = self
            .network
            .read()
            .unwrap()
            .channels()
            .map(|c| c.channel_id())
            .collect::<HashSet<_>>();
        let mut resume_locator = false;
        {
            let mut state = self.header_range_session.lock().unwrap();
            if let Some(session) = state.as_mut() {
                let expired = session
                    .pending
                    .iter()
                    .filter(|(_, (_, _, sent, peer, _))| {
                        !live_channels.contains(peer)
                            || now.duration_since(*sent) >= HEADER_RANGE_TIMEOUT
                    })
                    .map(|(&id, _)| id)
                    .collect::<Vec<_>>();
                for id in expired {
                    let (start, count, _, _, addr) = session.pending.remove(&id).unwrap();
                    session.retries.insert(start, count);
                    self.header_range_fallback
                        .lock()
                        .unwrap()
                        .insert(addr, now + HEADER_RANGE_FALLBACK);
                }
                self.fill_header_range_window(session);
                // With no usable range peers, resume via the locator protocol.
                let usable = self.network.read().unwrap().channels().any(|peer| {
                    peer.remote_capabilities() & CAPABILITY_BITCOIN_HEADERS != 0
                        && !self
                            .header_range_fallback
                            .lock()
                            .unwrap()
                            .get(&peer.peer_addr())
                            .is_some_and(|until| *until > now)
                });
                if !usable && session.pending.is_empty() {
                    *state = None;
                    resume_locator = true;
                }
            }
        }
        if resume_locator {
            let peer = self
                .network
                .read()
                .unwrap()
                .channels()
                .find(|peer| peer.remote_capabilities() & CAPABILITY_BITCOIN_HEADERS != 0)
                .cloned();
            if let Some(peer) = peer {
                self.request_headers_from_peer(&peer);
            }
        }
        let expired = {
            let mut pages = self.bitcoin_evidence_pages.lock().unwrap();
            let expired = pages
                .iter()
                .filter_map(|(id, page)| (page.deadline <= now).then_some(*id))
                .collect::<Vec<_>>();
            pages.retain(|_, page| page.deadline > now);
            expired
        };
        for id in expired {
            self.finish_bitcoin_peer_request(id);
        }
        let due = {
            let mut outstanding = self.outstanding_bitcoin_requests.lock().unwrap();
            outstanding
                .iter_mut()
                .filter_map(|(id, request)| {
                    (now.duration_since(request.last_sent)
                        >= Self::BITCOIN_PEER_REQUEST_RETRY_INTERVAL)
                        .then(|| {
                            request.last_sent = now;
                            (*id, *request)
                        })
                })
                .collect::<Vec<_>>()
        };

        for (id, request) in due {
            let channel = self
                .network
                .read()
                .unwrap()
                .channels()
                .find(|channel| channel.channel_id() == request.channel_id)
                .cloned();
            let Some(channel) = channel else {
                self.finish_bitcoin_peer_request(id);
                continue;
            };
            let sent = self.send_bitcoin_peer_request(id, request.kind, &channel);
            tracing::debug!(
                target: "fastcoin_peer_sync",
                peer = %channel.peer_addr(),
                request_id = id,
                sent,
                "Retried Bitcoin peer request"
            );
            // Retain the request on transient channel backpressure.
            let _ = sent;
        }
        self.wake_peer_evidence_dependencies();
    }

    fn defer_bitcoin_peer_request(&self, id: u64) {
        if let Some(request) = self
            .outstanding_bitcoin_requests
            .lock()
            .unwrap()
            .get_mut(&id)
        {
            request.last_sent = Instant::now();
        }
    }

    fn finish_bitcoin_peer_request(&self, id: u64) {
        self.bitcoin_evidence_pages.lock().unwrap().remove(&id);
        self.outstanding_bitcoin_requests
            .lock()
            .unwrap()
            .remove(&id);
    }

    fn serve_bitcoin_evidence_page(
        &self,
        id: u64,
        request: BitcoinEvidencePageReq,
        channel: &Arc<Channel>,
    ) {
        if !request.valid()
            || channel.remote_capabilities() & CAPABILITY_BITCOIN_EVIDENCE_PAGES == 0
        {
            return;
        }
        let mut payload = BlocksRandomEvidencePayload::default();
        if let Some(verifier) = &self.bitcoin_spv
            && request.genesis == genesis_hash(verifier.config().network).to_byte_array()
        {
            let now = Instant::now();
            let mut cache = self.served_evidence_pages.lock().unwrap();
            cache.retain(|_, (_, expiry)| *expiry > now);
            let key = (request.txid, request.inclusion);
            let cached = cache
                .get(&key)
                .or_else(|| {
                    if request.inclusion == [0; 32] {
                        cache
                            .iter()
                            .find(|((txid, _), _)| *txid == request.txid)
                            .map(|(_, value)| value)
                    } else {
                        None
                    }
                })
                .map(|(body, _)| body.clone());
            let body = cached.or_else(|| {
                let txn = self.ledger.store.begin_read();
                let key = BitcoinEvidenceKey {
                    bitcoin_genesis_hash: request.genesis,
                    transaction_id: request.txid,
                };
                let archived = self
                    .ledger
                    .store
                    .bitcoin_spv
                    .claim_evidence_for_txid(&txn, key)
                    .ok()
                    .into_iter()
                    .flatten()
                    .filter_map(|p| decode_candidate(&p).ok());
                let current = self
                    .ledger
                    .store
                    .bitcoin_spv
                    .get_evidence(&txn, key)
                    .ok()
                    .flatten()
                    .and_then(|p| decode_candidate(&p).ok());
                let evidence = archived.chain(current).find(|e| {
                    e.transaction.claimed_txid.to_byte_array() == request.txid
                        && (request.inclusion == [0; 32]
                            || e.merkle_proof.block_hash.to_byte_array() == request.inclusion)
                        && verifier.active_hash_bytes(e.merkle_proof.block_height)
                            == Some(e.merkle_proof.block_hash.to_byte_array())
                })?;
                let inclusion = evidence.merkle_proof.block_hash.to_byte_array();
                let body = Arc::new(encode_peer_candidate(&evidence).ok()?);
                if cache.len() >= 8 {
                    if let Some(old) = cache.keys().next().copied() {
                        cache.remove(&old);
                    }
                }
                cache.insert(
                    (request.txid, inclusion),
                    (body.clone(), now + Duration::from_secs(60)),
                );
                Some(body)
            });
            if let Some(body) = body {
                // The inclusion hash follows the raw transaction in the proof body.
                if body.len() >= 69 {
                    let raw_len = u32::from_be_bytes(body[65..69].try_into().unwrap()) as usize;
                    if let Some(hash) = body.get(73 + raw_len..105 + raw_len) {
                        let offset = request.offset as usize;
                        let height = u32::from_be_bytes(
                            body[69 + raw_len..73 + raw_len].try_into().unwrap(),
                        );
                        if offset < body.len()
                            && verifier
                                .active_hash_bytes(height)
                                .as_ref()
                                .is_some_and(|active| active.as_slice() == hash)
                            && (request.inclusion == [0; 32] || request.inclusion == hash)
                        {
                            let mut record = Vec::with_capacity(106 + BITCOIN_EVIDENCE_PAGE_SIZE);
                            record.extend_from_slice(&[1, 2]);
                            record.extend_from_slice(&request.genesis);
                            record.extend_from_slice(&request.txid);
                            record.extend_from_slice(hash);
                            record.extend_from_slice(&(body.len() as u32).to_be_bytes());
                            record.extend_from_slice(&request.offset.to_be_bytes());
                            record.extend_from_slice(
                                &body[offset..body.len().min(offset + BITCOIN_EVIDENCE_PAGE_SIZE)],
                            );
                            payload.evidence_records.push(record);
                        }
                    }
                }
            }
        }
        self.message_sender.lock().unwrap().try_send(
            channel,
            &Message::AscPullAck(AscPullAck {
                id,
                pull_type: AscPullAckType::BitcoinEvidencePage(payload),
            }),
            TrafficType::Generic,
        );
    }

    fn serve_random_blocks_or_evidence(
        &self,
        id: u64,
        request: BlocksRandomReqPayload,
        channel: &Arc<Channel>,
    ) {
        let mut blocks = std::collections::VecDeque::new();
        let mut response_size = 1usize;
        let any = self.ledger.any();
        for hash in request.hashes {
            if let Some(block) = any.get_block(&hash).map(Block::from) {
                let mut encoded = Vec::new();
                if block.serialize(&mut encoded).is_ok()
                    && blocks.len() < 100
                    && response_size + encoded.len() + 1 <= u16::MAX as usize
                    && blocks.len() < BlocksAckPayload::MAX_BLOCKS as usize
                {
                    response_size += encoded.len() + 1;
                    blocks.push_back(block);
                }
            }
        }
        let response_type = AscPullAckType::BlocksRandom(BlocksAckPayload::new(blocks));
        let response = AscPullAck {
            id,
            pull_type: response_type,
        };
        self.message_sender.lock().unwrap().try_send(
            channel,
            &Message::AscPullAck(response),
            TrafficType::Generic,
        );
    }

    fn serve_bitcoin_headers(
        &self,
        id: u64,
        request: BitcoinHeadersReqPayload,
        channel: &Arc<Channel>,
    ) {
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        if channel.remote_capabilities() & CAPABILITY_BITCOIN_HEADERS == 0
            || request.bitcoin_genesis != genesis_hash(verifier.config().network).to_byte_array()
        {
            return;
        }
        let hashes: Vec<_> = request.locator.iter().map(|point| point.hash).collect();
        let (start_height, headers) = verifier.headers_after_locator(&hashes, request.count);
        let tip_height = verifier.tip_height();
        let base_hash = if start_height == 0 {
            [0; 32]
        } else {
            verifier
                .active_hash_bytes(start_height - 1)
                .unwrap_or_default()
        };
        let response = AscPullAck {
            id,
            pull_type: AscPullAckType::BitcoinHeaders(BitcoinHeadersAckPayload {
                bitcoin_genesis: request.bitcoin_genesis,
                start_height,
                base_hash,
                tip_height,
                tip_hash: verifier.tip_hash_bytes(),
                headers,
            }),
        };
        self.message_sender.lock().unwrap().try_send(
            channel,
            &Message::AscPullAck(response),
            TrafficType::Generic,
        );
    }

    fn process_bitcoin_gossip_ack(
        self: &Arc<Self>,
        response: AscPullAck,
        channel: &Arc<Channel>,
    ) -> bool {
        let AscPullAckType::BitcoinGossip(payload) = response.pull_type else {
            return false;
        };
        if response.id != 0 || !payload.blocks.is_empty() {
            return true;
        }
        for record in payload.evidence_records {
            let Ok(chunk) = BitcoinGossipChunk::decode(&record) else {
                continue;
            };
            let required_capability = match chunk.kind {
                BitcoinGossipKind::Candidate
                | BitcoinGossipKind::Proof
                | BitcoinGossipKind::SpendAlert => CAPABILITY_BITCOIN_CANDIDATE_GOSSIP,
                BitcoinGossipKind::AccountAnnouncement
                | BitcoinGossipKind::AccountResult
                | BitcoinGossipKind::AccountEvidence => CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY,
                BitcoinGossipKind::AccountInventory
                | BitcoinGossipKind::AccountInventoryRequest
                | BitcoinGossipKind::AccountInventoryCandidate
                | BitcoinGossipKind::AccountInventoryRaw
                | BitcoinGossipKind::AccountInventoryProof => CAPABILITY_BITCOIN_ACCOUNT_INVENTORY,
            };
            if channel.remote_capabilities() & required_capability == 0 {
                continue;
            }
            let Some(body) = self.add_bitcoin_gossip_chunk(channel.channel_id(), chunk.clone())
            else {
                continue;
            };
            self.process_bitcoin_gossip_body(channel, chunk, &body);
        }
        true
    }

    fn add_bitcoin_gossip_chunk(
        &self,
        channel_id: ChannelId,
        chunk: BitcoinGossipChunk,
    ) -> Option<Vec<u8>> {
        let key = BitcoinGossipTransferKey {
            channel_id,
            kind: chunk.kind as u8,
            bitcoin_genesis: chunk.bitcoin_genesis,
            txid: chunk.txid,
            block_hash: chunk.block_hash,
            account: chunk.account,
            inclusion_hash: chunk.inclusion_hash,
        };
        let total_size = chunk.total_size as usize;
        let offset = chunk.offset;
        let mut transfers = self.bitcoin_gossip_transfers.lock().unwrap();
        let now = Instant::now();
        transfers.retain(|_, transfer| {
            now.saturating_duration_since(transfer.last_updated) < Self::GOSSIP_TRANSFER_RETENTION
        });
        if !transfers.contains_key(&key) {
            let total_bytes: usize = transfers.values().map(|transfer| transfer.total_size).sum();
            if transfers.len() >= Self::MAX_GOSSIP_TRANSFERS
                || total_bytes.saturating_add(total_size) > Self::MAX_GOSSIP_TRANSFER_BYTES
            {
                return None;
            }
            transfers.insert(
                key.clone(),
                BitcoinGossipTransfer {
                    total_size,
                    chunks: BTreeMap::new(),
                    received_bytes: 0,
                    last_updated: now,
                },
            );
        }
        let transfer = transfers.get_mut(&key)?;
        if transfer.total_size != total_size {
            transfers.remove(&key);
            return None;
        }
        transfer.last_updated = now;
        if let Some(existing) = transfer.chunks.get(&offset) {
            if existing != &chunk.data {
                transfers.remove(&key);
                return None;
            }
            return None;
        }
        let start = offset as usize;
        let end = start.checked_add(chunk.data.len())?;
        if transfer.chunks.iter().any(|(other_offset, data)| {
            let other_start = *other_offset as usize;
            let other_end = other_start + data.len();
            start < other_end && other_start < end
        }) {
            transfers.remove(&key);
            return None;
        }
        transfer.received_bytes = transfer.received_bytes.saturating_add(chunk.data.len());
        transfer.chunks.insert(offset, chunk.data);
        if transfer.received_bytes != transfer.total_size {
            return None;
        }
        let mut expected_offset = 0usize;
        let mut body = Vec::with_capacity(transfer.total_size);
        for (offset, data) in &transfer.chunks {
            if *offset as usize != expected_offset {
                return None;
            }
            body.extend_from_slice(data);
            expected_offset += data.len();
        }
        if expected_offset != transfer.total_size {
            return None;
        }
        transfers.remove(&key);
        Some(body)
    }

    fn process_bitcoin_gossip_body(
        self: &Arc<Self>,
        channel: &Arc<Channel>,
        chunk: BitcoinGossipChunk,
        body: &[u8],
    ) {
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        let bitcoin_genesis = genesis_hash(verifier.config().network).to_byte_array();
        if chunk.bitcoin_genesis != bitcoin_genesis {
            return;
        }
        match chunk.kind {
            BitcoinGossipKind::Candidate
            | BitcoinGossipKind::Proof
            | BitcoinGossipKind::SpendAlert => {
                self.process_bitcoin_candidate_gossip(channel, chunk, body, bitcoin_genesis);
            }
            BitcoinGossipKind::AccountInventory => {
                let Ok(remote) = BitcoinAccountInventorySummary::decode(body) else {
                    return;
                };
                if chunk.account != remote.account {
                    return;
                }
                let account = Account::from_bytes(remote.account);
                let requester_open = self.ledger.any().account_head(&account).is_some();
                if remote.candidate_count as usize
                    > rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES
                    || remote.proof_count as usize > rsnano_messages::MAX_ACCOUNT_INVENTORY_PROOFS
                {
                    return;
                }
                let account_key = (channel.channel_id(), remote.account);
                let now = Instant::now();
                let peer_sent_full_candidate_page = {
                    let mut full_pages =
                        self.bitcoin_inventory_full_candidate_pages.lock().unwrap();
                    full_pages.retain(|_, seen| {
                        now.saturating_duration_since(*seen) < Duration::from_secs(3600)
                    });
                    if remote.candidate_count as usize
                        == rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES
                    {
                        if full_pages.len() >= 4096 && !full_pages.contains_key(&account_key) {
                            full_pages.clear();
                        }
                        full_pages.insert(account_key, now);
                        true
                    } else {
                        full_pages.contains_key(&account_key)
                    }
                };
                let (all_candidate_txids, all_proofs) =
                    self.local_bitcoin_inventory(bitcoin_genesis, remote.account);
                let request_cursor_key = (channel.channel_id(), remote.account);
                let (candidate_txids, proofs, candidate_cursor) = {
                    let cursors = self
                        .bitcoin_inventory_request_candidate_cursors
                        .lock()
                        .unwrap();
                    let cursor = cursors.get(&request_cursor_key).copied();
                    let candidate_txids = next_txid_page(
                        &all_candidate_txids,
                        cursor,
                        rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES,
                    );
                    let candidate_set = candidate_txids.iter().copied().collect::<HashSet<_>>();
                    let proofs = if requester_open {
                        all_proofs
                    } else {
                        all_proofs
                            .into_iter()
                            .filter(|proof| candidate_set.contains(&proof.txid))
                            .collect()
                    };
                    (candidate_txids, proofs, cursor)
                };
                let candidate_digest = xor_hashes(&candidate_txids);
                let proof_digest = xor_hashes(
                    &proofs
                        .iter()
                        .map(|proof| inventory_proof_identity(proof.txid, proof.inclusion_hash))
                        .collect::<Vec<_>>(),
                );
                let candidate_inventory_is_worth_requesting = inventory_may_have_missing_records(
                    remote.candidate_count,
                    remote.candidate_digest,
                    candidate_txids.len() as u32,
                    candidate_digest,
                );
                let proof_inventory_is_worth_requesting = inventory_may_have_missing_records(
                    remote.proof_count,
                    remote.proof_digest,
                    proofs.len() as u32,
                    proof_digest,
                );
                let differing_short_candidate_page = peer_sent_full_candidate_page
                    && remote.candidate_count > 0
                    && remote.candidate_count < candidate_txids.len() as u32
                    && remote.candidate_digest != candidate_digest;
                if !candidate_inventory_is_worth_requesting
                    && !proof_inventory_is_worth_requesting
                    && !differing_short_candidate_page
                {
                    return;
                }
                let next_candidate_cursor = candidate_txids.last().copied();
                let mut request_id = [0; 32];
                request_id[..8].copy_from_slice(
                    &self
                        .next_bitcoin_request_id
                        .fetch_add(1, Ordering::Relaxed)
                        .to_be_bytes(),
                );
                let request = BitcoinAccountInventoryRequest {
                    account: remote.account,
                    requester_open,
                    candidate_txids,
                    proofs,
                };
                let Ok(request_body) = request.encode() else {
                    return;
                };
                let pending_key = (channel.channel_id(), remote.account, request_id);
                {
                    let mut pending = self.pending_bitcoin_inventory_requests.lock().unwrap();
                    pending.retain(|_, (sent, _)| now_is_recent(*sent, Duration::from_secs(30)));
                    if pending.len() >= Self::MAX_PENDING_INVENTORY_REQUESTS {
                        return;
                    }
                    pending.insert(pending_key, (Instant::now(), requester_open));
                }
                if !self.send_bitcoin_gossip_record(
                    channel,
                    BitcoinGossipKind::AccountInventoryRequest,
                    bitcoin_genesis,
                    [0; 32],
                    request_id,
                    [0; 32],
                    &request_body,
                ) {
                    self.pending_bitcoin_inventory_requests
                        .lock()
                        .unwrap()
                        .remove(&pending_key);
                } else {
                    let mut cursors = self
                        .bitcoin_inventory_request_candidate_cursors
                        .lock()
                        .unwrap();
                    if cursors.get(&request_cursor_key).copied() == candidate_cursor {
                        if all_candidate_txids.len()
                            > rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES
                        {
                            if let Some(last) = next_candidate_cursor {
                                if cursors.len() >= 4096
                                    && !cursors.contains_key(&request_cursor_key)
                                {
                                    cursors.clear();
                                }
                                cursors.insert(request_cursor_key, last);
                            }
                        } else {
                            cursors.remove(&request_cursor_key);
                        }
                    }
                    drop(cursors);
                    tracing::debug!(
                        target: "fastcoin_bitcoin_gossip",
                        peer = %channel.peer_addr(),
                        account = %account,
                        requester_open,
                        remote_candidates = remote.candidate_count,
                        remote_proofs = remote.proof_count,
                        "Requested missing Bitcoin account inventory"
                    );
                }
            }
            BitcoinGossipKind::AccountAnnouncement
            | BitcoinGossipKind::AccountResult
            | BitcoinGossipKind::AccountEvidence => {
                self.process_bitcoin_account_discovery(channel, chunk, body, bitcoin_genesis);
            }
            BitcoinGossipKind::AccountInventoryRequest => {
                self.serve_bitcoin_inventory_request(channel, chunk, body, bitcoin_genesis);
            }
            BitcoinGossipKind::AccountInventoryCandidate
            | BitcoinGossipKind::AccountInventoryRaw
            | BitcoinGossipKind::AccountInventoryProof => {
                let account = chunk.account;
                let pending_key = (channel.channel_id(), account, chunk.block_hash);
                let pending = {
                    let mut pending = self.pending_bitcoin_inventory_requests.lock().unwrap();
                    pending.retain(|_, (sent, _)| now_is_recent(*sent, Duration::from_secs(30)));
                    pending.get(&pending_key).map(|(_, open)| *open)
                };
                let Some(requester_open) = pending else {
                    return;
                };
                if body.len() <= 32 || body[..32] != account {
                    return;
                }
                if chunk.kind == BitcoinGossipKind::AccountInventoryProof {
                    if !requester_open
                        && !self.local_candidate_has_announcement(
                            bitcoin_genesis,
                            account,
                            chunk.txid,
                        )
                    {
                        return;
                    }
                    let raw_or_evidence = &body[32..];
                    let Ok(evidence) = fastcoin_bitcoin_spv::decode_peer_candidate(
                        raw_or_evidence,
                        verifier.config().network,
                    ) else {
                        return;
                    };
                    if evidence.transaction.claimed_txid.to_byte_array() != chunk.txid
                        || evidence.merkle_proof.block_hash.to_byte_array() != chunk.inclusion_hash
                        || bitcoin::consensus::deserialize::<bitcoin::Transaction>(
                            &evidence.transaction.raw_transaction,
                        )
                        .ok()
                        .is_none_or(|transaction| {
                            fastcoin_bitcoin_spv::verify_claim_outputs(
                                &transaction,
                                &account,
                                genesis_hash(verifier.config().network),
                                evidence.transaction.claimed_txid,
                            )
                            .is_err()
                        })
                    {
                        return;
                    }
                    if self
                        .persist_bitcoin_evidence_candidate(&evidence, Some(account))
                        .is_ok()
                    {
                        self.put_bitcoin_candidate(
                            bitcoin_genesis,
                            account,
                            chunk.txid,
                            &evidence.transaction.raw_transaction,
                            &[],
                        );
                    }
                    return;
                }
                let (raw_transaction, announcement) =
                    if chunk.kind == BitcoinGossipKind::AccountInventoryCandidate {
                        if requester_open || body.len() < 35 {
                            return;
                        }
                        let announcement_size =
                            u16::from_be_bytes(body[32..34].try_into().unwrap()) as usize;
                        let Some(transaction_start) = 34usize.checked_add(announcement_size) else {
                            return;
                        };
                        if announcement_size == 0 || transaction_start >= body.len() {
                            return;
                        }
                        let announcement = &body[34..transaction_start];
                        if !validate_inventory_announcement(
                            announcement,
                            account,
                            &self.work_thresholds,
                        ) || self
                            .ledger
                            .any()
                            .account_head(&Account::from_bytes(account))
                            .is_some()
                        {
                            return;
                        }
                        (&body[transaction_start..], announcement)
                    } else {
                        if !requester_open || chunk.kind != BitcoinGossipKind::AccountInventoryRaw {
                            return;
                        }
                        (&body[32..], &[][..])
                    };
                let Ok(transaction) =
                    bitcoin::consensus::deserialize::<bitcoin::Transaction>(raw_transaction)
                else {
                    return;
                };
                let txid = transaction.compute_txid();
                if txid.to_byte_array() != chunk.txid
                    || fastcoin_bitcoin_spv::verify_claim_outputs(
                        &transaction,
                        &account,
                        genesis_hash(verifier.config().network),
                        txid,
                    )
                    .is_err()
                {
                    return;
                }
                let inserted = self.put_bitcoin_candidate(
                    bitcoin_genesis,
                    account,
                    chunk.txid,
                    raw_transaction,
                    announcement,
                );
                if inserted {
                    tracing::debug!(
                        target: "fastcoin_bitcoin_gossip",
                        peer = %channel.peer_addr(),
                        account = %Account::from_bytes(account),
                        bitcoin_txid = %bitcoin::Txid::from_byte_array(chunk.txid),
                        signed_announcement = !announcement.is_empty(),
                        "Stored Bitcoin account inventory candidate"
                    );
                }
            }
        }
    }

    pub(crate) fn announce_bitcoin_account(self: &Arc<Self>, announcement: &Block) -> bool {
        let Some(verifier) = &self.bitcoin_spv else {
            return false;
        };
        let Some(account) = announcement.account_field() else {
            return false;
        };
        let account_bytes = *account.as_bytes();
        let mut announcement_bytes = Vec::new();
        if announcement.serialize(&mut announcement_bytes).is_err()
            || !validate_inventory_announcement(
                &announcement_bytes,
                account_bytes,
                &self.work_thresholds,
            )
            || self.ledger.any().account_head(&account).is_some()
        {
            return false;
        }

        let now = Instant::now();
        {
            let mut cooldowns = self.bitcoin_account_discovery_cooldowns.lock().unwrap();
            cooldowns.retain(|_, expiry| *expiry > now);
            if cooldowns.contains_key(&account_bytes) {
                return true;
            }
            if cooldowns.len() >= 10_000 {
                cooldowns.clear();
            }
            cooldowns.insert(account_bytes, now + Duration::from_secs(30));
        }

        let channels = self
            .network
            .read()
            .unwrap()
            .shuffled_channels(TrafficType::Generic)
            .into_iter()
            .filter(|channel| {
                channel.remote_capabilities() & CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY != 0
            })
            .collect::<Vec<_>>();
        let targets = channels;
        let mut request_id = [0; 32];
        rand::rng().fill(&mut request_id);
        if request_id == [0; 32] {
            request_id[0] = 1;
        }
        self.remember_bitcoin_discovery_route(
            account_bytes,
            request_id,
            announcement_bytes.clone(),
            None,
            HashSet::new(),
        );
        if !targets.is_empty()
            && let Some(route) = self
                .bitcoin_account_discovery_routes
                .lock()
                .unwrap()
                .get_mut(&(account_bytes, request_id))
        {
            route
                .peers
                .extend(targets.iter().map(|channel| channel.channel_id()));
        }
        let genesis = genesis_hash(verifier.config().network).to_byte_array();
        let mut sent_peers = HashSet::new();
        for channel in &targets {
            if self.send_bitcoin_gossip_record(
                channel,
                BitcoinGossipKind::AccountAnnouncement,
                genesis,
                account_bytes,
                request_id,
                [0; 32],
                &announcement_bytes,
            ) {
                sent_peers.insert(channel.channel_id());
            } else if let Some(route) = self
                .bitcoin_account_discovery_routes
                .lock()
                .unwrap()
                .get_mut(&(account_bytes, request_id))
            {
                route.peers.remove(&channel.channel_id());
            }
        }
        if targets.is_empty() || sent_peers.len() != targets.len() {
            let now = Instant::now();
            let mut pending = self.pending_bitcoin_account_announcements.lock().unwrap();
            pending.retain(|_, item| item.expires > now);
            if pending.len() >= 1_000
                && let Some(oldest) = pending
                    .iter()
                    .min_by_key(|(_, item)| item.expires)
                    .map(|(key, _)| *key)
            {
                pending.remove(&oldest);
            }
            pending.insert(
                (account_bytes, request_id),
                PendingBitcoinAccountAnnouncement {
                    announcement: announcement_bytes.clone(),
                    expires: now + Duration::from_secs(120),
                    sent_peers,
                },
            );
        }

        // A locally configured provider can search immediately while the
        // announcement also asks capable peers to search or relay it.
        if self.bitcoin_provider_sync.is_some() {
            self.schedule_bitcoin_account_search(
                account_bytes,
                request_id,
                announcement_bytes,
                None,
            );
        }
        true
    }

    fn announce_pending_bitcoin_accounts_to_peer(&self, channel: &Arc<Channel>) {
        if channel.remote_capabilities() & CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY == 0 {
            return;
        }
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        let now = Instant::now();
        {
            let mut flushes = self.bitcoin_account_announcement_flushes.lock().unwrap();
            flushes
                .retain(|_, last| now.saturating_duration_since(*last) < Duration::from_secs(60));
            if flushes
                .get(&channel.channel_id())
                .is_some_and(|last| now.saturating_duration_since(*last) < Duration::from_secs(5))
            {
                return;
            }
            if flushes.len() >= 4096 {
                if let Some(oldest) = flushes
                    .iter()
                    .min_by_key(|(_, last)| **last)
                    .map(|(peer, _)| *peer)
                {
                    flushes.remove(&oldest);
                }
            }
            flushes.insert(channel.channel_id(), now);
        }
        let pending = {
            let mut pending = self.pending_bitcoin_account_announcements.lock().unwrap();
            pending.retain(|_, item| item.expires > now);
            pending
                .iter()
                .filter_map(|((account, request_id), item)| {
                    (!item.sent_peers.contains(&channel.channel_id()))
                        .then(|| (*account, *request_id, item.announcement.clone()))
                })
                .collect::<Vec<_>>()
        };
        let bitcoin_genesis = genesis_hash(verifier.config().network).to_byte_array();
        for (account, request_id, announcement) in pending {
            let sent = {
                let mut routes = self.bitcoin_account_discovery_routes.lock().unwrap();
                routes.retain(|_, route| route.expires > now);
                if !routes.contains_key(&(account, request_id)) {
                    if routes.len() >= 1_000 {
                        if let Some(oldest) = routes
                            .iter()
                            .min_by_key(|(_, route)| route.expires)
                            .map(|(key, _)| *key)
                        {
                            routes.remove(&oldest);
                        }
                    }
                    routes.insert(
                        (account, request_id),
                        BitcoinAccountDiscoveryRoute {
                            announcement: announcement.clone(),
                            upstream: None,
                            peers: HashSet::new(),
                            expires: now + Duration::from_secs(120),
                            results: HashSet::new(),
                            proofs: HashSet::new(),
                            pending_proofs: HashMap::new(),
                        },
                    );
                }
                let route = routes.get_mut(&(account, request_id)).unwrap();
                route.announcement.clone_from(&announcement);
                route.expires = now + Duration::from_secs(120);
                route.peers.insert(channel.channel_id());
                let sent = self.send_bitcoin_gossip_record(
                    channel,
                    BitcoinGossipKind::AccountAnnouncement,
                    bitcoin_genesis,
                    account,
                    request_id,
                    [0; 32],
                    &announcement,
                );
                if !sent {
                    route.peers.remove(&channel.channel_id());
                }
                sent
            };
            if sent {
                if let Some(item) = self
                    .pending_bitcoin_account_announcements
                    .lock()
                    .unwrap()
                    .get_mut(&(account, request_id))
                {
                    item.sent_peers.insert(channel.channel_id());
                }
            }
        }
    }

    fn process_bitcoin_account_discovery(
        self: &Arc<Self>,
        channel: &Arc<Channel>,
        chunk: BitcoinGossipChunk,
        body: &[u8],
        bitcoin_genesis: [u8; 32],
    ) {
        if channel.remote_capabilities() & CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY == 0 {
            return;
        }
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        match chunk.kind {
            BitcoinGossipKind::AccountAnnouncement => {
                let account = chunk.txid;
                if chunk.block_hash == [0; 32]
                    || !validate_inventory_announcement(body, account, &self.work_thresholds)
                    || self
                        .ledger
                        .any()
                        .account_head(&Account::from_bytes(account))
                        .is_some()
                {
                    return;
                }
                let now = Instant::now();
                {
                    let mut cooldowns = self.bitcoin_account_discovery_cooldowns.lock().unwrap();
                    cooldowns.retain(|_, expiry| *expiry > now);
                    if cooldowns.get(&account).is_some_and(|expiry| *expiry > now) {
                        return;
                    }
                    if cooldowns.len() >= 10_000 {
                        cooldowns.clear();
                    }
                    cooldowns.insert(account, now + Duration::from_secs(30));
                }
                let channels = self
                    .network
                    .read()
                    .unwrap()
                    .shuffled_channels(TrafficType::Generic)
                    .into_iter()
                    .filter(|peer| {
                        peer.channel_id() != channel.channel_id()
                            && peer.remote_capabilities() & CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY
                                != 0
                    })
                    .collect::<Vec<_>>();
                let targets = channels;
                let peers = targets.iter().map(|peer| peer.channel_id()).collect();
                self.remember_bitcoin_discovery_route(
                    account,
                    chunk.block_hash,
                    body.to_vec(),
                    Some(channel.channel_id()),
                    peers,
                );
                for peer in &targets {
                    self.send_bitcoin_gossip_record(
                        peer,
                        BitcoinGossipKind::AccountAnnouncement,
                        bitcoin_genesis,
                        account,
                        chunk.block_hash,
                        [0; 32],
                        body,
                    );
                }
                self.respond_from_bitcoin_cache(
                    channel,
                    account,
                    chunk.block_hash,
                    body,
                    bitcoin_genesis,
                );
                if self.bitcoin_provider_sync.is_some() {
                    self.schedule_bitcoin_account_search(
                        account,
                        chunk.block_hash,
                        body.to_vec(),
                        Some(channel.clone()),
                    );
                }
            }
            BitcoinGossipKind::AccountResult => {
                if body.len() <= 32 || body[..32] != chunk.account {
                    return;
                }
                let account = chunk.account;
                let Some((announcement, upstream)) = self.discovery_update_context(
                    account,
                    chunk.block_hash,
                    channel.channel_id(),
                    bitcoin_genesis,
                ) else {
                    return;
                };
                if self
                    .ledger
                    .any()
                    .account_head(&Account::from_bytes(account))
                    .is_some()
                {
                    return;
                }
                let raw_transaction = &body[32..];
                let Ok(transaction) =
                    bitcoin::consensus::deserialize::<bitcoin::Transaction>(raw_transaction)
                else {
                    return;
                };
                if transaction.compute_txid().to_byte_array() != chunk.txid
                    || fastcoin_bitcoin_spv::verify_claim_outputs(
                        &transaction,
                        &account,
                        genesis_hash(verifier.config().network),
                        transaction.compute_txid(),
                    )
                    .is_err()
                {
                    return;
                }
                let upstream = if chunk.block_hash != [0; 32] {
                    let Some((_, upstream)) = self.reserve_discovery_result(
                        account,
                        chunk.block_hash,
                        chunk.txid,
                        channel.channel_id(),
                    ) else {
                        return;
                    };
                    upstream
                } else {
                    upstream
                };
                let candidate_changed = self.put_bitcoin_candidate(
                    bitcoin_genesis,
                    account,
                    chunk.txid,
                    raw_transaction,
                    &announcement,
                );
                if chunk.block_hash == [0; 32] && candidate_changed {
                    self.broadcast_bitcoin_gossip_record(
                        BitcoinGossipKind::AccountResult,
                        bitcoin_genesis,
                        chunk.txid,
                        [0; 32],
                        [0; 32],
                        body,
                        Some(channel.channel_id()),
                    );
                }
                if chunk.block_hash != [0; 32]
                    && let Some(upstream) = upstream
                    && upstream != channel.channel_id()
                {
                    self.relay_discovery_record(
                        upstream,
                        BitcoinGossipKind::AccountResult,
                        bitcoin_genesis,
                        chunk.txid,
                        chunk.block_hash,
                        [0; 32],
                        body,
                    );
                }
            }
            BitcoinGossipKind::AccountEvidence => {
                if body.len() <= 32 || body[..32] != chunk.account {
                    return;
                }
                let account = chunk.account;
                if self
                    .ledger
                    .any()
                    .account_head(&Account::from_bytes(account))
                    .is_some()
                {
                    return;
                }
                let Ok(evidence) = fastcoin_bitcoin_spv::decode_peer_candidate(
                    &body[32..],
                    verifier.config().network,
                ) else {
                    return;
                };
                if evidence.network != verifier.config().network
                    || evidence.transaction.claimed_txid.to_byte_array() != chunk.txid
                {
                    return;
                }
                let Ok(transaction) = bitcoin::consensus::deserialize::<bitcoin::Transaction>(
                    &evidence.transaction.raw_transaction,
                ) else {
                    return;
                };
                if transaction.compute_txid().to_byte_array() != chunk.txid
                    || fastcoin_bitcoin_spv::verify_claim_outputs(
                        &transaction,
                        &account,
                        genesis_hash(verifier.config().network),
                        evidence.transaction.claimed_txid,
                    )
                    .is_err()
                {
                    return;
                }
                let inclusion_hash = evidence.merkle_proof.block_hash.to_byte_array();
                let Some((announcement, upstream)) = self.discovery_update_context(
                    account,
                    chunk.block_hash,
                    channel.channel_id(),
                    bitcoin_genesis,
                ) else {
                    return;
                };
                // A proof can independently establish the raw transaction's
                // account output, even while local Bitcoin headers are missing.
                let (raw_result_allowed, raw_result_upstream) = if chunk.block_hash == [0; 32] {
                    (true, None)
                } else if let Some((_, upstream)) = self.reserve_discovery_result(
                    account,
                    chunk.block_hash,
                    chunk.txid,
                    channel.channel_id(),
                ) {
                    (true, upstream)
                } else {
                    let routes = self.bitcoin_account_discovery_routes.lock().unwrap();
                    let existing = routes.get(&(account, chunk.block_hash)).filter(|route| {
                        route.expires > Instant::now()
                            && route.peers.contains(&channel.channel_id())
                            && route.results.contains(&chunk.txid)
                    });
                    existing.map_or((false, None), |_| (true, None))
                };
                if !raw_result_allowed {
                    return;
                }
                let raw_transaction = &evidence.transaction.raw_transaction;
                let candidate_changed = self.put_bitcoin_candidate(
                    bitcoin_genesis,
                    account,
                    chunk.txid,
                    raw_transaction,
                    &announcement,
                );
                if chunk.block_hash == [0; 32] && candidate_changed {
                    let mut raw_body = Vec::with_capacity(32 + raw_transaction.len());
                    raw_body.extend_from_slice(&account);
                    raw_body.extend_from_slice(raw_transaction);
                    self.broadcast_bitcoin_gossip_record(
                        BitcoinGossipKind::AccountResult,
                        bitcoin_genesis,
                        chunk.txid,
                        [0; 32],
                        [0; 32],
                        &raw_body,
                        Some(channel.channel_id()),
                    );
                }
                if chunk.block_hash != [0; 32]
                    && let Some(upstream) = raw_result_upstream
                    && upstream != channel.channel_id()
                {
                    let mut raw_body = Vec::with_capacity(32 + raw_transaction.len());
                    raw_body.extend_from_slice(&account);
                    raw_body.extend_from_slice(raw_transaction);
                    self.relay_discovery_record(
                        upstream,
                        BitcoinGossipKind::AccountResult,
                        bitcoin_genesis,
                        chunk.txid,
                        chunk.block_hash,
                        [0; 32],
                        &raw_body,
                    );
                }
                let status = verifier.verify_claim(&evidence, &account);
                if matches!(&status, fastcoin_bitcoin_spv::ClaimStatus::Invalid(_)) {
                    return;
                }
                let route_proof = matches!(
                    &status,
                    fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                        | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
                ) && chunk.block_hash != [0; 32];
                if route_proof
                    && self
                        .reserve_discovery_proof(
                            account,
                            chunk.block_hash,
                            chunk.txid,
                            inclusion_hash,
                            channel.channel_id(),
                        )
                        .is_none()
                {
                    return;
                }
                if matches!(&status, fastcoin_bitcoin_spv::ClaimStatus::NotSynced)
                    && chunk.block_hash != [0; 32]
                    && !self.reserve_pending_discovery_proof(
                        account,
                        chunk.block_hash,
                        chunk.txid,
                        inclusion_hash,
                        evidence.merkle_proof.block_height,
                        channel.channel_id(),
                    )
                {
                    return;
                }
                let pending_watch_proof =
                    matches!(&status, fastcoin_bitcoin_spv::ClaimStatus::NotSynced)
                        && chunk.block_hash == [0; 32];
                if pending_watch_proof
                    && !self.reserve_pending_watch_proof(
                        account,
                        chunk.txid,
                        inclusion_hash,
                        evidence.merkle_proof.block_height,
                    )
                {
                    return;
                }
                if self
                    .persist_bitcoin_evidence_candidate(&evidence, Some(account))
                    .is_err()
                {
                    if route_proof {
                        self.release_discovery_proof(
                            account,
                            chunk.block_hash,
                            chunk.txid,
                            inclusion_hash,
                        );
                    } else if matches!(&status, fastcoin_bitcoin_spv::ClaimStatus::NotSynced)
                        && chunk.block_hash != [0; 32]
                    {
                        self.release_pending_discovery_proof(
                            account,
                            chunk.block_hash,
                            chunk.txid,
                            inclusion_hash,
                        );
                    } else if pending_watch_proof {
                        self.release_pending_watch_proof(account, chunk.txid, inclusion_hash);
                    }
                    return;
                }
                // Evidence received before this node has the relevant Bitcoin
                // headers is cached and checked again as headers arrive. Keep it
                // out of the relayed, verified discovery path until then.
                if matches!(&status, fastcoin_bitcoin_spv::ClaimStatus::NotSynced) {
                    return;
                }
                if !matches!(
                    &status,
                    fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                        | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
                ) {
                    return;
                }
                if route_proof
                    && let Some(upstream) = upstream
                    && upstream != channel.channel_id()
                {
                    self.relay_discovery_record(
                        upstream,
                        BitcoinGossipKind::AccountEvidence,
                        bitcoin_genesis,
                        chunk.txid,
                        chunk.block_hash,
                        inclusion_hash,
                        body,
                    );
                }
                if chunk.block_hash == [0; 32]
                    && self.reserve_watch_proof_announcement(account, chunk.txid, inclusion_hash)
                {
                    let sent = self.broadcast_bitcoin_gossip_record(
                        BitcoinGossipKind::AccountEvidence,
                        bitcoin_genesis,
                        chunk.txid,
                        [0; 32],
                        inclusion_hash,
                        body,
                        Some(channel.channel_id()),
                    );
                    if !sent {
                        self.announced_bitcoin_watch_proofs
                            .lock()
                            .unwrap()
                            .remove(&(account, chunk.txid, inclusion_hash));
                    }
                }
            }
            _ => {}
        }
    }

    fn remember_bitcoin_discovery_route(
        &self,
        account: [u8; 32],
        request_id: [u8; 32],
        announcement: Vec<u8>,
        upstream: Option<ChannelId>,
        peers: HashSet<ChannelId>,
    ) {
        let mut routes = self.bitcoin_account_discovery_routes.lock().unwrap();
        let now = Instant::now();
        routes.retain(|_, route| route.expires > now);
        if routes.len() >= 1_000 {
            if let Some(oldest) = routes
                .iter()
                .min_by_key(|(_, route)| route.expires)
                .map(|(key, _)| *key)
            {
                routes.remove(&oldest);
            }
        }
        routes.insert(
            (account, request_id),
            BitcoinAccountDiscoveryRoute {
                announcement,
                upstream,
                peers,
                expires: now + Duration::from_secs(120),
                results: HashSet::new(),
                proofs: HashSet::new(),
                pending_proofs: HashMap::new(),
            },
        );
    }

    fn reserve_discovery_result(
        &self,
        account: [u8; 32],
        request_id: [u8; 32],
        txid: [u8; 32],
        source: ChannelId,
    ) -> Option<(Vec<u8>, Option<ChannelId>)> {
        let mut routes = self.bitcoin_account_discovery_routes.lock().unwrap();
        let route = routes.get_mut(&(account, request_id))?;
        if route.expires <= Instant::now() || !route.peers.contains(&source) {
            return None;
        }
        if route.results.len() >= Self::MAX_ACCOUNT_DISCOVERY_ITEMS_PER_ROUTE {
            return None;
        }
        if !route.results.insert(txid) {
            return None;
        }
        Some((route.announcement.clone(), route.upstream))
    }

    fn get_discovery_route(
        &self,
        account: [u8; 32],
        request_id: [u8; 32],
        source: ChannelId,
    ) -> Option<(Vec<u8>, Option<ChannelId>)> {
        let routes = self.bitcoin_account_discovery_routes.lock().unwrap();
        let route = routes.get(&(account, request_id))?;
        if route.expires <= Instant::now() || !route.peers.contains(&source) {
            return None;
        }
        Some((route.announcement.clone(), route.upstream))
    }

    fn discovery_update_context(
        &self,
        account: [u8; 32],
        request_id: [u8; 32],
        source: ChannelId,
        bitcoin_genesis: [u8; 32],
    ) -> Option<(Vec<u8>, Option<ChannelId>)> {
        if request_id != [0; 32] {
            return self.get_discovery_route(account, request_id, source);
        }

        let now = Instant::now();
        if let Some((_, route)) = self
            .bitcoin_account_discovery_routes
            .lock()
            .unwrap()
            .iter()
            .find(|((route_account, _), route)| {
                *route_account == account && route.expires > now && route.peers.contains(&source)
            })
        {
            return Some((route.announcement.clone(), route.upstream));
        }

        let read_txn = self.ledger.store.begin_read();
        self.ledger
            .store
            .bitcoin_spv
            .iter_candidates(&read_txn, &bitcoin_genesis, &account)
            .ok()?
            .flatten()
            .find_map(|(_, candidate)| {
                (!candidate.account_announcement.is_empty())
                    .then_some((candidate.account_announcement, None))
            })
    }

    fn reserve_discovery_proof(
        &self,
        account: [u8; 32],
        request_id: [u8; 32],
        txid: [u8; 32],
        inclusion_hash: [u8; 32],
        source: ChannelId,
    ) -> Option<(Vec<u8>, Option<ChannelId>)> {
        let mut routes = self.bitcoin_account_discovery_routes.lock().unwrap();
        let route = routes.get_mut(&(account, request_id))?;
        if route.expires <= Instant::now() || !route.peers.contains(&source) {
            return None;
        }
        let proof_identity = (txid, inclusion_hash);
        if route.pending_proofs.remove(&proof_identity).is_some() {
            route.proofs.insert(proof_identity);
            return Some((route.announcement.clone(), route.upstream));
        }
        if route.proofs.len() + route.pending_proofs.len()
            >= Self::MAX_ACCOUNT_DISCOVERY_ITEMS_PER_ROUTE
        {
            return None;
        }
        if !route.proofs.insert(proof_identity) {
            return None;
        }
        Some((route.announcement.clone(), route.upstream))
    }

    fn reserve_pending_discovery_proof(
        &self,
        account: [u8; 32],
        request_id: [u8; 32],
        txid: [u8; 32],
        inclusion_hash: [u8; 32],
        height: u32,
        source: ChannelId,
    ) -> bool {
        let mut routes = self.bitcoin_account_discovery_routes.lock().unwrap();
        let Some(route) = routes.get_mut(&(account, request_id)) else {
            return false;
        };
        if route.expires <= Instant::now() || !route.peers.contains(&source) {
            return false;
        }
        let proof_identity = (txid, inclusion_hash);
        if route.proofs.contains(&proof_identity)
            || route.pending_proofs.contains_key(&proof_identity)
        {
            return false;
        }
        if route.proofs.len() + route.pending_proofs.len()
            >= Self::MAX_ACCOUNT_DISCOVERY_ITEMS_PER_ROUTE
        {
            return false;
        }
        route
            .pending_proofs
            .insert(proof_identity, height)
            .is_none()
    }

    fn release_discovery_proof(
        &self,
        account: [u8; 32],
        request_id: [u8; 32],
        txid: [u8; 32],
        inclusion_hash: [u8; 32],
    ) {
        if let Some(route) = self
            .bitcoin_account_discovery_routes
            .lock()
            .unwrap()
            .get_mut(&(account, request_id))
        {
            route.proofs.remove(&(txid, inclusion_hash));
        }
    }

    fn release_pending_discovery_proof(
        &self,
        account: [u8; 32],
        request_id: [u8; 32],
        txid: [u8; 32],
        inclusion_hash: [u8; 32],
    ) {
        if let Some(route) = self
            .bitcoin_account_discovery_routes
            .lock()
            .unwrap()
            .get_mut(&(account, request_id))
        {
            route.pending_proofs.remove(&(txid, inclusion_hash));
        }
    }

    fn relay_discovery_record(
        &self,
        target_id: ChannelId,
        kind: BitcoinGossipKind,
        bitcoin_genesis: [u8; 32],
        txid: [u8; 32],
        request_id: [u8; 32],
        inclusion_hash: [u8; 32],
        body: &[u8],
    ) -> bool {
        let target = self
            .network
            .read()
            .unwrap()
            .shuffled_channels(TrafficType::Generic)
            .into_iter()
            .find(|channel| channel.channel_id() == target_id);
        if let Some(target) = target {
            self.send_bitcoin_gossip_record(
                &target,
                kind,
                bitcoin_genesis,
                txid,
                request_id,
                inclusion_hash,
                body,
            )
        } else {
            false
        }
    }

    fn respond_from_bitcoin_cache(
        &self,
        channel: &Arc<Channel>,
        account: [u8; 32],
        request_id: [u8; 32],
        announcement: &[u8],
        bitcoin_genesis: [u8; 32],
    ) {
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        let read_txn = self.ledger.store.begin_read();
        let Ok(candidates) =
            self.ledger
                .store
                .bitcoin_spv
                .iter_candidates(&read_txn, &bitcoin_genesis, &account)
        else {
            return;
        };
        for (key, candidate) in candidates.flatten().take(16) {
            let Ok(transaction) =
                bitcoin::consensus::deserialize::<bitcoin::Transaction>(&candidate.raw_transaction)
            else {
                continue;
            };
            if transaction.compute_txid().to_byte_array() != key.transaction_id
                || fastcoin_bitcoin_spv::verify_claim_outputs(
                    &transaction,
                    &account,
                    genesis_hash(verifier.config().network),
                    transaction.compute_txid(),
                )
                .is_err()
            {
                continue;
            }
            self.put_bitcoin_candidate(
                bitcoin_genesis,
                account,
                key.transaction_id,
                &candidate.raw_transaction,
                announcement,
            );
            let mut body = Vec::with_capacity(32 + candidate.raw_transaction.len());
            body.extend_from_slice(&account);
            body.extend_from_slice(&candidate.raw_transaction);
            self.send_bitcoin_gossip_record(
                channel,
                BitcoinGossipKind::AccountResult,
                bitcoin_genesis,
                key.transaction_id,
                request_id,
                [0; 32],
                &body,
            );

            let evidence_key = BitcoinEvidenceKey {
                bitcoin_genesis_hash: bitcoin_genesis,
                transaction_id: key.transaction_id,
            };
            let Some(payload) = self
                .ledger
                .store
                .bitcoin_spv
                .get_evidence(&read_txn, evidence_key)
                .ok()
                .flatten()
            else {
                continue;
            };
            let Ok(evidence) = decode_candidate(&payload) else {
                continue;
            };
            if !matches!(
                verifier.verify_claim(&evidence, &account),
                fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                    | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
            ) {
                continue;
            }
            let Ok(proof) = encode_peer_candidate(&evidence) else {
                continue;
            };
            let mut body = Vec::with_capacity(32 + proof.len());
            body.extend_from_slice(&account);
            body.extend_from_slice(&proof);
            self.send_bitcoin_gossip_record(
                channel,
                BitcoinGossipKind::AccountEvidence,
                bitcoin_genesis,
                key.transaction_id,
                request_id,
                evidence.merkle_proof.block_hash.to_byte_array(),
                &body,
            );
        }
    }

    fn schedule_bitcoin_account_search(
        self: &Arc<Self>,
        account: [u8; 32],
        request_id: [u8; 32],
        announcement: Vec<u8>,
        response_to: Option<Arc<Channel>>,
    ) -> bool {
        if self.bitcoin_provider_sync.is_none() || self.bitcoin_spv.is_none() {
            return false;
        }
        let mut active = self.active_bitcoin_account_searches.load(Ordering::Acquire);
        loop {
            if active >= Self::MAX_CONCURRENT_ACCOUNT_SEARCHES {
                return false;
            }
            match self.active_bitcoin_account_searches.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => active = actual,
            }
        }
        let processor = Arc::clone(self);
        let workers = BITCOIN_ACCOUNT_SEARCH_WORKERS.get_or_init(|| {
            ThreadPool::new(
                Self::MAX_CONCURRENT_ACCOUNT_SEARCHES,
                "Bitcoin account search",
            )
        });
        workers.execute(move || {
            let _guard = BitcoinAccountSearchGuard(processor.clone());
            processor.search_bitcoin_account(
                account,
                request_id,
                &announcement,
                response_to.as_ref(),
            );
        });
        true
    }

    fn search_bitcoin_account(
        &self,
        account: [u8; 32],
        request_id: [u8; 32],
        announcement: &[u8],
        response_to: Option<&Arc<Channel>>,
    ) {
        let (Some(provider_sync), Some(verifier)) =
            (&self.bitcoin_provider_sync, &self.bitcoin_spv)
        else {
            return;
        };
        // Provider lookups block, so the caller schedules this work on a bounded
        // background pool instead of holding a P2P message worker.
        let Ok(history) = provider_sync.fetch_account_history(account) else {
            return;
        };
        let bitcoin_genesis = genesis_hash(verifier.config().network).to_byte_array();
        let entries = {
            let mut cursors = self.bitcoin_account_history_cursors.lock().unwrap();
            let cursor = cursors.get(&account).copied();
            let (entries, next_cursor) =
                next_bitcoin_history_page(history.transactions, cursor, 16);
            if let Some(next_cursor) = next_cursor {
                if cursors.len() >= 4096 && !cursors.contains_key(&account) {
                    cursors.clear();
                }
                cursors.insert(account, next_cursor);
            } else {
                cursors.remove(&account);
            }
            entries
        };
        for entry in entries {
            let Some(raw_transaction) = entry.raw_transaction else {
                continue;
            };
            let Ok(transaction) =
                bitcoin::consensus::deserialize::<bitcoin::Transaction>(&raw_transaction)
            else {
                continue;
            };
            if transaction.compute_txid() != entry.txid
                || fastcoin_bitcoin_spv::verify_claim_outputs(
                    &transaction,
                    &account,
                    genesis_hash(verifier.config().network),
                    entry.txid,
                )
                .is_err()
            {
                continue;
            }
            let txid = entry.txid.to_byte_array();
            if self.put_bitcoin_candidate(
                bitcoin_genesis,
                account,
                txid,
                &raw_transaction,
                announcement,
            ) {
                self.announce_bitcoin_candidate(bitcoin_genesis, txid, &raw_transaction);
            }
            if let Some(channel) = response_to {
                let mut body = Vec::with_capacity(32 + raw_transaction.len());
                body.extend_from_slice(&account);
                body.extend_from_slice(&raw_transaction);
                self.send_bitcoin_gossip_record(
                    channel,
                    BitcoinGossipKind::AccountResult,
                    bitcoin_genesis,
                    txid,
                    request_id,
                    [0; 32],
                    &body,
                );
            }
            let evidence_key = BitcoinEvidenceKey {
                bitcoin_genesis_hash: bitcoin_genesis,
                transaction_id: txid,
            };
            let cached_evidence = {
                let read = self.ledger.store.begin_read();
                self.ledger
                    .store
                    .bitcoin_spv
                    .get_evidence(&read, evidence_key)
                    .ok()
                    .flatten()
                    .and_then(|payload| decode_candidate(&payload).ok())
            }
            .filter(|evidence| {
                evidence.network == verifier.config().network
                    && evidence.transaction.claimed_txid == entry.txid
                    && evidence.transaction.raw_transaction == raw_transaction
                    && matches!(
                        verifier.verify_claim(evidence, &account),
                        fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                            | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
                    )
            });
            let evidence = match cached_evidence {
                Some(evidence) => evidence,
                None => match provider_sync.fetch_evidence(entry.txid, account) {
                    Ok(evidence) => evidence,
                    Err(_) => continue,
                },
            };
            if evidence.network != verifier.config().network
                || evidence.transaction.claimed_txid != entry.txid
                || evidence.transaction.raw_transaction != raw_transaction
            {
                continue;
            }
            let status = verifier.verify_claim(&evidence, &account);
            if matches!(&status, fastcoin_bitcoin_spv::ClaimStatus::Invalid(_))
                || self
                    .persist_bitcoin_evidence_candidate(&evidence, Some(account))
                    .is_err()
            {
                continue;
            }
            if !matches!(
                status,
                fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                    | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
            ) {
                continue;
            }
            self.announce_bitcoin_proof(&evidence, account);
            let Ok(proof) = encode_peer_candidate(&evidence) else {
                continue;
            };
            if let Some(channel) = response_to {
                let mut body = Vec::with_capacity(32 + proof.len());
                body.extend_from_slice(&account);
                body.extend_from_slice(&proof);
                self.send_bitcoin_gossip_record(
                    channel,
                    BitcoinGossipKind::AccountEvidence,
                    bitcoin_genesis,
                    txid,
                    request_id,
                    evidence.merkle_proof.block_hash.to_byte_array(),
                    &body,
                );
            }
        }
    }

    fn serve_bitcoin_inventory_request(
        &self,
        channel: &Arc<Channel>,
        chunk: BitcoinGossipChunk,
        body: &[u8],
        bitcoin_genesis: [u8; 32],
    ) {
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        if channel.remote_capabilities() & CAPABILITY_BITCOIN_ACCOUNT_INVENTORY == 0
            || chunk.block_hash == [0; 32]
        {
            return;
        }
        let Ok(request) = BitcoinAccountInventoryRequest::decode(body) else {
            return;
        };
        if chunk.account != request.account {
            return;
        }
        {
            let mut received = self.received_bitcoin_inventory_requests.lock().unwrap();
            let now = Instant::now();
            received
                .retain(|_, last| now.saturating_duration_since(*last) < Duration::from_secs(30));
            let key = (channel.channel_id(), request.account);
            if received
                .get(&key)
                .is_some_and(|last| now.saturating_duration_since(*last) < Duration::from_secs(10))
            {
                return;
            }
            if received.len() >= Self::MAX_RECEIVED_INVENTORY_REQUESTS {
                if let Some(oldest) = received
                    .iter()
                    .min_by_key(|(_, timestamp)| **timestamp)
                    .map(|(key, _)| *key)
                {
                    received.remove(&oldest);
                }
            }
            received.insert(key, now);
        }
        let wanted_candidates = request.candidate_txids.into_iter().collect::<HashSet<_>>();
        let wanted_proofs = request
            .proofs
            .into_iter()
            .map(|proof| (proof.txid, proof.inclusion_hash))
            .collect::<HashSet<_>>();
        let read_txn = self.ledger.store.begin_read();
        let mut sent_records = 0usize;
        let mut sent_bytes = 0usize;
        let candidate_keys = self.ledger.store.bitcoin_spv.candidate_keys(
            &read_txn,
            &bitcoin_genesis,
            &request.account,
        );
        let candidate_keys = candidate_keys.unwrap_or_default();
        let cursor_key = (channel.channel_id(), request.account);
        let cursor = self
            .bitcoin_inventory_candidate_cursors
            .lock()
            .unwrap()
            .get(&cursor_key)
            .copied();
        let candidate_count = candidate_keys.len();
        let candidate_page = next_bitcoin_candidate_page(candidate_keys, cursor, 64);
        let mut sent_candidate_txids = HashSet::new();
        let mut sent_proof_ids = HashSet::new();
        let mut last_candidate = cursor;
        let response_key = (channel.channel_id(), request.account);
        let proof_first = {
            let mut priorities = self.bitcoin_inventory_response_priority.lock().unwrap();
            if priorities.len() >= 4096 && !priorities.contains_key(&response_key) {
                priorities.clear();
            }
            let priority = priorities.entry(response_key).or_insert(true);
            let proof_first = *priority;
            *priority = !proof_first;
            proof_first
        };
        if proof_first {
            self.serve_bitcoin_inventory_proofs(
                channel,
                bitcoin_genesis,
                chunk.block_hash,
                request.account,
                &wanted_proofs,
                &mut sent_proof_ids,
                &mut sent_records,
                &mut sent_bytes,
            );
        }
        let mut candidate_page_complete = true;
        for key in candidate_page {
            let previous_cursor = last_candidate;
            last_candidate = Some(key.transaction_id);
            if wanted_candidates.contains(&key.transaction_id) {
                continue;
            }
            let Some(candidate) = self
                .ledger
                .store
                .bitcoin_spv
                .get_candidate(&read_txn, key)
                .ok()
                .flatten()
            else {
                continue;
            };
            let Ok(transaction) =
                bitcoin::consensus::deserialize::<bitcoin::Transaction>(&candidate.raw_transaction)
            else {
                continue;
            };
            if transaction.compute_txid().to_byte_array() != key.transaction_id
                || fastcoin_bitcoin_spv::verify_claim_outputs(
                    &transaction,
                    &request.account,
                    genesis_hash(verifier.config().network),
                    transaction.compute_txid(),
                )
                .is_err()
            {
                continue;
            }
            let mut response_body = Vec::new();
            response_body.extend_from_slice(&request.account);
            let kind = if request.requester_open {
                response_body.extend_from_slice(&candidate.raw_transaction);
                BitcoinGossipKind::AccountInventoryRaw
            } else if !candidate.account_announcement.is_empty() {
                response_body.extend_from_slice(
                    &(candidate.account_announcement.len() as u16).to_be_bytes(),
                );
                response_body.extend_from_slice(&candidate.account_announcement);
                response_body.extend_from_slice(&candidate.raw_transaction);
                BitcoinGossipKind::AccountInventoryCandidate
            } else {
                continue;
            };
            if sent_candidate_txids.len() >= 32
                || sent_records >= 64
                || sent_bytes.saturating_add(response_body.len()) > 4 * 1024 * 1024
            {
                last_candidate = previous_cursor;
                candidate_page_complete = false;
                break;
            }
            if !self.send_bitcoin_gossip_record(
                channel,
                kind,
                bitcoin_genesis,
                key.transaction_id,
                chunk.block_hash,
                [0; 32],
                &response_body,
            ) {
                last_candidate = previous_cursor;
                candidate_page_complete = false;
                break;
            }
            sent_candidate_txids.insert(key.transaction_id);
            sent_records += 1;
            sent_bytes += response_body.len();
        }
        if candidate_count <= 64 && candidate_page_complete {
            self.bitcoin_inventory_candidate_cursors
                .lock()
                .unwrap()
                .remove(&cursor_key);
        } else if last_candidate != cursor {
            let mut cursors = self.bitcoin_inventory_candidate_cursors.lock().unwrap();
            if cursors.len() >= 4096 && !cursors.contains_key(&cursor_key) {
                cursors.clear();
            }
            cursors.insert(cursor_key, last_candidate.unwrap());
        }
        self.serve_bitcoin_inventory_proofs(
            channel,
            bitcoin_genesis,
            chunk.block_hash,
            request.account,
            &wanted_proofs,
            &mut sent_proof_ids,
            &mut sent_records,
            &mut sent_bytes,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_bitcoin_inventory_proofs(
        &self,
        channel: &Arc<Channel>,
        bitcoin_genesis: [u8; 32],
        request_id: [u8; 32],
        account: [u8; 32],
        wanted_proofs: &HashSet<([u8; 32], [u8; 32])>,
        sent_proof_ids: &mut HashSet<([u8; 32], [u8; 32])>,
        sent_records: &mut usize,
        sent_bytes: &mut usize,
    ) {
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        let read_txn = self.ledger.store.begin_read();
        let (_, available_proofs) = self.local_bitcoin_inventory(bitcoin_genesis, account);
        let eligible_proofs = available_proofs
            .into_iter()
            .filter(|proof| {
                !wanted_proofs.contains(&(proof.txid, proof.inclusion_hash))
                    && !sent_proof_ids.contains(&(proof.txid, proof.inclusion_hash))
            })
            .collect();
        let proof_cursor_key = (channel.channel_id(), account);
        let proof_cursor = self
            .bitcoin_inventory_proof_cursors
            .lock()
            .unwrap()
            .get(&proof_cursor_key)
            .copied();
        for proof_id in next_bitcoin_proof_page(eligible_proofs, proof_cursor, 32) {
            let txid = proof_id.txid;
            let inclusion_hash = proof_id.inclusion_hash;
            if wanted_proofs.contains(&(txid, inclusion_hash))
                || sent_proof_ids.contains(&(txid, inclusion_hash))
            {
                continue;
            }
            let evidence_key = BitcoinEvidenceKey {
                bitcoin_genesis_hash: bitcoin_genesis,
                transaction_id: txid,
            };
            let cached_evidence = self
                .ledger
                .store
                .bitcoin_spv
                .get_evidence(&read_txn, evidence_key)
                .ok()
                .flatten()
                .and_then(|payload| decode_candidate(payload).ok())
                .filter(|evidence| {
                    evidence.network == verifier.config().network
                        && evidence.transaction.claimed_txid.to_byte_array() == txid
                        && evidence.merkle_proof.block_hash.to_byte_array() == inclusion_hash
                        && matches!(
                            verifier.verify_claim(evidence, &account),
                            fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                                | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
                        )
                });
            let evidence = cached_evidence.or_else(|| {
                self.bitcoin_claim_history_evidence_for_account(account, txid, inclusion_hash)
            });
            let Some(evidence) = evidence else {
                continue;
            };
            if evidence.merkle_proof.block_hash.to_byte_array() != inclusion_hash
                || evidence.network != verifier.config().network
                || !matches!(
                    verifier.verify_claim(&evidence, &account),
                    fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                        | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
                )
            {
                continue;
            }
            let Ok(transaction) = bitcoin::consensus::deserialize::<bitcoin::Transaction>(
                &evidence.transaction.raw_transaction,
            ) else {
                continue;
            };
            if fastcoin_bitcoin_spv::verify_claim_outputs(
                &transaction,
                &account,
                genesis_hash(verifier.config().network),
                evidence.transaction.claimed_txid,
            )
            .is_err()
            {
                continue;
            }
            let Ok(proof_body) = encode_peer_candidate(&evidence) else {
                continue;
            };
            let mut response_body = Vec::with_capacity(32 + proof_body.len());
            response_body.extend_from_slice(&account);
            response_body.extend_from_slice(&proof_body);
            if sent_proof_ids.len() >= 32
                || *sent_records >= 64
                || sent_bytes.saturating_add(response_body.len()) > 4 * 1024 * 1024
            {
                break;
            }
            if !self.send_bitcoin_gossip_record(
                channel,
                BitcoinGossipKind::AccountInventoryProof,
                bitcoin_genesis,
                txid,
                request_id,
                inclusion_hash,
                &response_body,
            ) {
                break;
            }
            *sent_records += 1;
            sent_proof_ids.insert((txid, inclusion_hash));
            *sent_bytes += response_body.len();
            let mut cursors = self.bitcoin_inventory_proof_cursors.lock().unwrap();
            if cursors.len() >= 4096 && !cursors.contains_key(&proof_cursor_key) {
                cursors.clear();
            }
            cursors.insert(proof_cursor_key, (txid, inclusion_hash));
        }
    }

    fn process_bitcoin_candidate_gossip(
        &self,
        channel: &Arc<Channel>,
        chunk: BitcoinGossipChunk,
        body: &[u8],
        bitcoin_genesis: [u8; 32],
    ) {
        if channel.remote_capabilities() & CAPABILITY_BITCOIN_CANDIDATE_GOSSIP == 0 {
            return;
        }
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        match chunk.kind {
            BitcoinGossipKind::Candidate => {
                if chunk.block_hash != [0; 32] {
                    return;
                }
                let Ok(transaction) = bitcoin::consensus::deserialize::<bitcoin::Transaction>(body)
                else {
                    return;
                };
                if transaction.compute_txid().to_byte_array() != chunk.txid {
                    return;
                }
                let mut inserted = false;
                for account in bitcoin_accounts_from_outputs(&transaction) {
                    if self
                        .ledger
                        .any()
                        .account_head(&Account::from_bytes(account))
                        .is_none()
                        || fastcoin_bitcoin_spv::verify_claim_outputs(
                            &transaction,
                            &account,
                            genesis_hash(verifier.config().network),
                            transaction.compute_txid(),
                        )
                        .is_err()
                    {
                        continue;
                    }
                    inserted |=
                        self.put_bitcoin_candidate(bitcoin_genesis, account, chunk.txid, body, &[]);
                }
                if inserted {
                    self.broadcast_bitcoin_gossip_record(
                        BitcoinGossipKind::Candidate,
                        bitcoin_genesis,
                        chunk.txid,
                        [0; 32],
                        [0; 32],
                        body,
                        Some(channel.channel_id()),
                    );
                }
            }
            BitcoinGossipKind::Proof => {
                if chunk.block_hash == [0; 32] {
                    return;
                }
                let Ok(evidence) =
                    fastcoin_bitcoin_spv::decode_peer_candidate(body, verifier.config().network)
                else {
                    return;
                };
                if evidence.transaction.claimed_txid.to_byte_array() != chunk.txid
                    || evidence.merkle_proof.block_hash.to_byte_array() != chunk.block_hash
                {
                    return;
                }
                let Ok(transaction) = bitcoin::consensus::deserialize::<bitcoin::Transaction>(
                    &evidence.transaction.raw_transaction,
                ) else {
                    return;
                };
                let accounts = bitcoin_accounts_from_outputs(&transaction)
                    .into_iter()
                    .filter(|account| {
                        self.ledger
                            .any()
                            .account_head(&Account::from_bytes(*account))
                            .is_some()
                    })
                    .collect::<Vec<_>>();
                if accounts.is_empty() {
                    return;
                }
                let verified_account = accounts
                    .iter()
                    .find(|account| {
                        matches!(
                            verifier.verify_claim(&evidence, account),
                            fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                                | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
                        )
                    })
                    .copied();
                let proof_verified = verified_account.is_some();
                let evidence_key = BitcoinEvidenceKey {
                    bitcoin_genesis_hash: bitcoin_genesis,
                    transaction_id: chunk.txid,
                };
                let Ok(encoded_evidence) = encode_candidate(&evidence) else {
                    return;
                };
                let read_txn = self.ledger.store.begin_read();
                let evidence_changed = self
                    .ledger
                    .store
                    .bitcoin_spv
                    .get_evidence(&read_txn, evidence_key)
                    .ok()
                    .flatten()
                    .is_none_or(|existing| existing != encoded_evidence.as_slice());
                drop(read_txn);
                if self
                    .persist_bitcoin_evidence_candidate(
                        &evidence,
                        Some(verified_account.unwrap_or(accounts[0])),
                    )
                    .is_err()
                {
                    return;
                }
                let mut candidate_inserted = false;
                for account in accounts {
                    candidate_inserted |= self.put_bitcoin_candidate(
                        bitcoin_genesis,
                        account,
                        chunk.txid,
                        &evidence.transaction.raw_transaction,
                        &[],
                    );
                }
                if proof_verified && (evidence_changed || candidate_inserted) {
                    self.broadcast_bitcoin_gossip_record(
                        BitcoinGossipKind::Proof,
                        bitcoin_genesis,
                        chunk.txid,
                        chunk.block_hash,
                        [0; 32],
                        body,
                        Some(channel.channel_id()),
                    );
                }
            }
            BitcoinGossipKind::SpendAlert => {
                if chunk.block_hash != [0; 32] {
                    return;
                }
                let Ok(spend) = bitcoin::consensus::deserialize::<bitcoin::Transaction>(body)
                else {
                    return;
                };
                if spend.compute_txid().to_byte_array() != chunk.txid {
                    return;
                }
                let mut matched_accounts = HashSet::new();
                let read_txn = self.ledger.store.begin_read();
                for input in &spend.input {
                    if !input.script_sig.is_empty() {
                        continue;
                    }
                    let Some(witness_script) = input.witness.last() else {
                        continue;
                    };
                    if witness_script.is_empty() {
                        continue;
                    }
                    let account =
                        bitcoin::hashes::sha256::Hash::hash(witness_script).to_byte_array();
                    if self
                        .ledger
                        .any()
                        .account_head(&Account::from_bytes(account))
                        .is_none()
                    {
                        continue;
                    }
                    let parent_txid = input.previous_output.txid.to_byte_array();
                    let key = BitcoinCandidateKey {
                        bitcoin_genesis_hash: bitcoin_genesis,
                        account,
                        transaction_id: parent_txid,
                    };
                    let raw_parent = self
                        .ledger
                        .store
                        .bitcoin_spv
                        .get_candidate(&read_txn, key)
                        .ok()
                        .flatten()
                        .map(|candidate| candidate.raw_transaction)
                        .or_else(|| {
                            self.ledger
                                .store
                                .bitcoin_spv
                                .get_evidence(
                                    &read_txn,
                                    BitcoinEvidenceKey {
                                        bitcoin_genesis_hash: bitcoin_genesis,
                                        transaction_id: parent_txid,
                                    },
                                )
                                .ok()
                                .flatten()
                                .and_then(|payload| decode_candidate(payload).ok())
                                .map(|evidence| evidence.transaction.raw_transaction)
                        });
                    let Some(raw_parent) = raw_parent else {
                        continue;
                    };
                    let Ok(parent) =
                        bitcoin::consensus::deserialize::<bitcoin::Transaction>(&raw_parent)
                    else {
                        continue;
                    };
                    let output_index = input.previous_output.vout as usize;
                    let Some(output) = parent.output.get(output_index) else {
                        continue;
                    };
                    let script = output.script_pubkey.as_bytes();
                    if script.len() == 34
                        && script[0] == 0x00
                        && script[1] == 0x20
                        && script[2..] == account
                    {
                        matched_accounts.insert(account);
                    }
                }
                drop(read_txn);
                if matched_accounts.is_empty() {
                    return;
                }
                let should_relay = {
                    let mut seen = self.seen_bitcoin_spend_alerts.lock().unwrap();
                    let now = Instant::now();
                    seen.retain(|_, received| {
                        now.saturating_duration_since(*received) < Duration::from_secs(600)
                    });
                    if seen.contains_key(&chunk.txid) {
                        false
                    } else {
                        if seen.len() >= 10_000 {
                            if let Some(oldest) = seen
                                .iter()
                                .min_by_key(|(_, received)| **received)
                                .map(|(txid, _)| *txid)
                            {
                                seen.remove(&oldest);
                            }
                        }
                        seen.insert(chunk.txid, now);
                        true
                    }
                };
                if should_relay {
                    tracing::warn!(
                        target: "fastcoin_bitcoin_gossip",
                        bitcoin_txid = %bitcoin::Txid::from_byte_array(chunk.txid),
                        revealed_account_count = matched_accounts.len(),
                        "Bitcoin spend witness revealed a Fastcoin burn-script preimage"
                    );
                    self.broadcast_bitcoin_gossip_record(
                        BitcoinGossipKind::SpendAlert,
                        bitcoin_genesis,
                        chunk.txid,
                        [0; 32],
                        [0; 32],
                        body,
                        Some(channel.channel_id()),
                    );
                }
            }
            _ => {}
        }
    }

    fn broadcast_bitcoin_gossip_record(
        &self,
        kind: BitcoinGossipKind,
        bitcoin_genesis: [u8; 32],
        txid: [u8; 32],
        block_hash: [u8; 32],
        inclusion_hash: [u8; 32],
        body: &[u8],
        exclude: Option<ChannelId>,
    ) -> bool {
        let required_capability = match kind {
            BitcoinGossipKind::Candidate
            | BitcoinGossipKind::Proof
            | BitcoinGossipKind::SpendAlert => CAPABILITY_BITCOIN_CANDIDATE_GOSSIP,
            BitcoinGossipKind::AccountAnnouncement
            | BitcoinGossipKind::AccountResult
            | BitcoinGossipKind::AccountEvidence => CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY,
            BitcoinGossipKind::AccountInventory
            | BitcoinGossipKind::AccountInventoryRequest
            | BitcoinGossipKind::AccountInventoryCandidate
            | BitcoinGossipKind::AccountInventoryRaw
            | BitcoinGossipKind::AccountInventoryProof => CAPABILITY_BITCOIN_ACCOUNT_INVENTORY,
        };
        let channels = self
            .network
            .read()
            .unwrap()
            .shuffled_channels(TrafficType::Generic)
            .into_iter()
            .filter(|channel| {
                exclude.is_none_or(|exclude| channel.channel_id() != exclude)
                    && channel.remote_capabilities() & required_capability != 0
            })
            .collect::<Vec<_>>();
        let mut sent = false;
        for channel in channels {
            sent |= self.send_bitcoin_gossip_record(
                &channel,
                kind,
                bitcoin_genesis,
                txid,
                block_hash,
                inclusion_hash,
                body,
            );
        }
        sent
    }

    pub(crate) fn announce_bitcoin_candidate(
        &self,
        bitcoin_genesis: [u8; 32],
        txid: [u8; 32],
        raw_transaction: &[u8],
    ) {
        if self.bitcoin_spv.as_ref().is_none_or(|verifier| {
            genesis_hash(verifier.config().network).to_byte_array() != bitcoin_genesis
        }) {
            return;
        }
        let Ok(transaction) =
            bitcoin::consensus::deserialize::<bitcoin::Transaction>(raw_transaction)
        else {
            return;
        };
        if transaction.compute_txid().to_byte_array() != txid {
            return;
        }
        for account in bitcoin_accounts_from_outputs(&transaction) {
            if self
                .ledger
                .any()
                .account_head(&Account::from_bytes(account))
                .is_some()
                || !self.local_candidate_has_announcement(bitcoin_genesis, account, txid)
            {
                continue;
            }
            let mut body = Vec::with_capacity(32 + raw_transaction.len());
            body.extend_from_slice(&account);
            body.extend_from_slice(raw_transaction);
            self.broadcast_bitcoin_gossip_record(
                BitcoinGossipKind::AccountResult,
                bitcoin_genesis,
                txid,
                [0; 32],
                [0; 32],
                &body,
                None,
            );
        }
        self.broadcast_bitcoin_gossip_record(
            BitcoinGossipKind::Candidate,
            bitcoin_genesis,
            txid,
            [0; 32],
            [0; 32],
            raw_transaction,
            None,
        );
    }

    pub(crate) fn announce_bitcoin_proof(&self, evidence: &BitcoinEvidence, account: [u8; 32]) {
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        if evidence.network != verifier.config().network
            || !matches!(
                verifier.verify_claim(evidence, &account),
                fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                    | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
            )
        {
            return;
        }
        let identity = (
            evidence.transaction.claimed_txid.to_byte_array(),
            evidence.merkle_proof.block_hash.to_byte_array(),
        );
        let bitcoin_genesis = genesis_hash(evidence.network).to_byte_array();
        if self.local_candidate_has_announcement(bitcoin_genesis, account, identity.0) {
            if self.reserve_watch_proof_announcement(account, identity.0, identity.1)
                && let Ok(proof) = encode_peer_candidate(evidence)
            {
                let mut body = Vec::with_capacity(32 + proof.len());
                body.extend_from_slice(&account);
                body.extend_from_slice(&proof);
                self.broadcast_bitcoin_gossip_record(
                    BitcoinGossipKind::AccountEvidence,
                    bitcoin_genesis,
                    identity.0,
                    [0; 32],
                    identity.1,
                    &body,
                    None,
                );
            }
        }
        {
            let mut announced = self.announced_bitcoin_proofs.lock().unwrap();
            let now = Instant::now();
            announced
                .retain(|_, sent| now.saturating_duration_since(*sent) < Duration::from_secs(600));
            if announced.contains_key(&identity) {
                return;
            }
            if announced.len() >= 10_000 {
                if let Some(oldest) = announced
                    .iter()
                    .min_by_key(|(_, sent)| **sent)
                    .map(|(identity, _)| *identity)
                {
                    announced.remove(&oldest);
                }
            }
            announced.insert(identity, now);
        }
        let Ok(body) = encode_peer_candidate(evidence) else {
            return;
        };
        self.broadcast_bitcoin_gossip_record(
            BitcoinGossipKind::Proof,
            bitcoin_genesis,
            identity.0,
            identity.1,
            [0; 32],
            &body,
            None,
        );
    }

    fn local_bitcoin_inventory(
        &self,
        bitcoin_genesis: [u8; 32],
        account: [u8; 32],
    ) -> (
        Vec<[u8; 32]>,
        Vec<rsnano_messages::BitcoinAccountInventoryProofId>,
    ) {
        let read_txn = self.ledger.store.begin_read();
        let mut candidate_txids = Vec::new();
        let mut invalid_candidates = Vec::new();
        if let Some(verifier) = &self.bitcoin_spv {
            if let Ok(rows) =
                self.ledger
                    .store
                    .bitcoin_spv
                    .iter_candidates(&read_txn, &bitcoin_genesis, &account)
            {
                for row in rows.flatten() {
                    let (key, candidate) = row;
                    let transaction = bitcoin::consensus::deserialize::<bitcoin::Transaction>(
                        &candidate.raw_transaction,
                    );
                    let valid = transaction.ok().filter(|transaction| {
                        transaction.compute_txid().to_byte_array() == key.transaction_id
                            && fastcoin_bitcoin_spv::verify_claim_outputs(
                                transaction,
                                &account,
                                genesis_hash(verifier.config().network),
                                transaction.compute_txid(),
                            )
                            .is_ok()
                    });
                    if let Some(transaction) = valid {
                        candidate_txids.push(transaction.compute_txid().to_byte_array());
                    } else {
                        invalid_candidates.push((key, candidate));
                    }
                }
            }
        }
        if !invalid_candidates.is_empty() {
            let mut write_txn = self.ledger.store.begin_write();
            for (key, inspected_candidate) in invalid_candidates {
                let current_candidate =
                    self.ledger.store.bitcoin_spv.get_candidate(&write_txn, key);
                if !matches!(current_candidate, Ok(Some(ref candidate)) if candidate == &inspected_candidate)
                {
                    continue;
                }
                if let Err(error) = self
                    .ledger
                    .store
                    .bitcoin_spv
                    .delete_candidate(&mut write_txn, key)
                {
                    tracing::warn!(%error, "Failed to discard invalid Bitcoin account candidate");
                    continue;
                }
                if let Err(error) = crate::node::discard_zero_only_evidence(
                    &self.ledger,
                    &mut write_txn,
                    BitcoinEvidenceKey {
                        bitcoin_genesis_hash: key.bitcoin_genesis_hash,
                        transaction_id: key.transaction_id,
                    },
                ) {
                    tracing::warn!(%error, "Failed to discard zero-only Bitcoin evidence");
                }
            }
            write_txn.commit();
        }
        let mut proofs = Vec::new();
        if let Some(verifier) = &self.bitcoin_spv {
            let mut proof_txids = candidate_txids.iter().copied().collect::<BTreeSet<_>>();
            let mut historical_proofs = Vec::new();
            let account_open = self
                .ledger
                .any()
                .account_head(&Account::from_bytes(account))
                .is_some();
            if account_open {
                proof_txids
                    .extend(self.bitcoin_evidence_txids_for_account(bitcoin_genesis, account));
            }
            let any = self.ledger.any();
            let mut account_block = any.account_head(&Account::from_bytes(account));
            while let Some(block_hash) = account_block {
                let Some(block) = any.get_block(&block_hash) else {
                    break;
                };
                if self
                    .ledger
                    .store
                    .bitcoin_spv
                    .has_claims_for_block(&read_txn, block_hash.as_bytes())
                    .unwrap_or(false)
                {
                    let txid = txid_from_link_bytes(*block.source_or_link().as_bytes());
                    proof_txids.insert(txid.to_byte_array());
                    if let Ok(Some(payload)) = self
                        .ledger
                        .store
                        .bitcoin_spv
                        .get_claim_evidence(&read_txn, block_hash.as_bytes())
                        && let Ok(evidence) = decode_candidate(payload)
                        && evidence.network == verifier.config().network
                        && evidence.transaction.claimed_txid == txid
                        && verifier.active_hash_bytes(evidence.merkle_proof.block_height)
                            == Some(evidence.merkle_proof.block_hash.to_byte_array())
                        && matches!(
                            verifier.verify_claim(&evidence, &account),
                            fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                                | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
                        )
                    {
                        historical_proofs.push(rsnano_messages::BitcoinAccountInventoryProofId {
                            txid: txid.to_byte_array(),
                            inclusion_hash: evidence.merkle_proof.block_hash.to_byte_array(),
                        });
                    }
                }
                account_block = (!block.previous().is_zero()).then_some(block.previous());
            }
            for txid in proof_txids {
                let evidence_key = BitcoinEvidenceKey {
                    bitcoin_genesis_hash: bitcoin_genesis,
                    transaction_id: txid,
                };
                let Ok(Some(payload)) = self
                    .ledger
                    .store
                    .bitcoin_spv
                    .get_evidence(&read_txn, evidence_key)
                else {
                    continue;
                };
                let Ok(evidence) = decode_candidate(&payload) else {
                    continue;
                };
                if evidence.network != verifier.config().network
                    || evidence.transaction.claimed_txid.to_byte_array() != txid
                {
                    continue;
                }
                let Ok(transaction) = bitcoin::consensus::deserialize::<bitcoin::Transaction>(
                    &evidence.transaction.raw_transaction,
                ) else {
                    continue;
                };
                if fastcoin_bitcoin_spv::verify_claim_outputs(
                    &transaction,
                    &account,
                    genesis_hash(verifier.config().network),
                    evidence.transaction.claimed_txid,
                )
                .is_ok()
                    && matches!(
                        verifier.verify_claim(&evidence, &account),
                        fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                            | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
                    )
                {
                    proofs.push(rsnano_messages::BitcoinAccountInventoryProofId {
                        txid,
                        inclusion_hash: evidence.merkle_proof.block_hash.to_byte_array(),
                    });
                }
            }
            proofs.extend(historical_proofs);
        }
        proofs.sort_unstable();
        proofs.dedup();
        proofs.truncate(rsnano_messages::MAX_ACCOUNT_INVENTORY_PROOFS);
        (candidate_txids, proofs)
    }

    fn bitcoin_claim_history_evidence_for_account(
        &self,
        account: [u8; 32],
        txid: [u8; 32],
        inclusion_hash: [u8; 32],
    ) -> Option<BitcoinEvidence> {
        let verifier = self.bitcoin_spv.as_ref()?;
        let read = self.ledger.store.begin_read();
        let any = self.ledger.any();
        let mut block_hash = any.account_head(&Account::from_bytes(account));
        while let Some(hash) = block_hash {
            let Some(block) = any.get_block(&hash) else {
                break;
            };
            let is_claim = self
                .ledger
                .store
                .bitcoin_spv
                .has_claims_for_block(&read, hash.as_bytes())
                .unwrap_or(false);
            if is_claim
                && txid_from_link_bytes(*block.source_or_link().as_bytes()).to_byte_array() == txid
                && let Ok(Some(payload)) = self
                    .ledger
                    .store
                    .bitcoin_spv
                    .get_claim_evidence(&read, hash.as_bytes())
                && let Ok(evidence) = decode_candidate(payload)
                && evidence.network == verifier.config().network
                && evidence.transaction.claimed_txid.to_byte_array() == txid
                && evidence.merkle_proof.block_hash.to_byte_array() == inclusion_hash
                && verifier.active_hash_bytes(evidence.merkle_proof.block_height)
                    == Some(inclusion_hash)
            {
                return Some(evidence);
            }
            block_hash = (!block.previous().is_zero()).then_some(block.previous());
        }
        None
    }

    fn refresh_bitcoin_evidence_account_index(
        &self,
        bitcoin_genesis: [u8; 32],
    ) -> MutexGuard<'_, Option<BitcoinEvidenceAccountIndex>> {
        let mut index = self.bitcoin_evidence_accounts.lock().unwrap();
        if index
            .as_ref()
            .is_none_or(|index| index.updated_at.elapsed() >= Duration::from_secs(60))
        {
            let mut accounts = HashMap::<[u8; 32], BTreeSet<[u8; 32]>>::new();
            let mut zero_only_evidence_keys = Vec::new();
            let read = self.ledger.store.begin_read();
            if let Ok(rows) = self
                .ledger
                .store
                .bitcoin_spv
                .iter_evidence(&read, &bitcoin_genesis)
            {
                for row in rows.flatten() {
                    let (key, payload) = row;
                    let Ok(evidence) = decode_candidate(&payload) else {
                        continue;
                    };
                    if evidence.network != self.bitcoin_spv.as_ref().unwrap().config().network {
                        continue;
                    }
                    let Ok(transaction) = bitcoin::consensus::deserialize::<bitcoin::Transaction>(
                        &evidence.transaction.raw_transaction,
                    ) else {
                        continue;
                    };
                    let txid = transaction.compute_txid();
                    if txid != evidence.transaction.claimed_txid
                        || txid.to_byte_array() != key.transaction_id
                    {
                        continue;
                    }
                    let output_accounts = bitcoin_accounts_from_outputs(&transaction);
                    if output_accounts.is_empty() {
                        zero_only_evidence_keys.push(key);
                        continue;
                    }
                    for account in output_accounts {
                        accounts
                            .entry(account)
                            .or_default()
                            .insert(evidence.transaction.claimed_txid.to_byte_array());
                    }
                }
            }
            drop(read);
            if !zero_only_evidence_keys.is_empty() {
                let mut write = self.ledger.store.begin_write();
                for key in zero_only_evidence_keys {
                    if let Err(error) =
                        crate::node::discard_zero_only_evidence(&self.ledger, &mut write, key)
                    {
                        tracing::warn!(%error, "Failed to discard orphaned zero-only Bitcoin evidence");
                    }
                }
                write.commit();
            }
            *index = Some(BitcoinEvidenceAccountIndex {
                updated_at: Instant::now(),
                accounts,
            });
        }
        index
    }

    fn bitcoin_evidence_txids_for_account(
        &self,
        bitcoin_genesis: [u8; 32],
        account: [u8; 32],
    ) -> BTreeSet<[u8; 32]> {
        let index = self.refresh_bitcoin_evidence_account_index(bitcoin_genesis);
        index
            .as_ref()
            .and_then(|index| index.accounts.get(&account))
            .cloned()
            .unwrap_or_default()
    }

    fn announce_bitcoin_inventory_to_peer(&self, channel: &Arc<Channel>) {
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        let bitcoin_genesis = genesis_hash(verifier.config().network).to_byte_array();
        let (accounts, initial_cursor) = {
            let txn = self.ledger.store.begin_read();
            let mut accounts = std::collections::BTreeSet::new();
            if let Ok(rows) = self
                .ledger
                .store
                .bitcoin_spv
                .iter_candidates_for_genesis(&txn, &bitcoin_genesis)
            {
                for row in rows.flatten() {
                    let (key, candidate) = row;
                    let account_open = self
                        .ledger
                        .store
                        .account
                        .get(&txn, &Account::from_bytes(key.account))
                        .is_some();
                    if should_advertise_bitcoin_inventory(account_open, &candidate) {
                        accounts.insert(key.account);
                    }
                }
            }

            // Evidence can exist without a corresponding candidate cache row (for
            // example, when it arrived with a cemented claim). Include its open
            // burn accounts in the same inventory snapshot as C++ Fastcoin.
            if let Ok(rows) = self
                .ledger
                .store
                .bitcoin_spv
                .iter_evidence(&txn, &bitcoin_genesis)
            {
                for row in rows.flatten() {
                    let Ok(evidence) = decode_candidate(&row.1) else {
                        continue;
                    };
                    if evidence.network != verifier.config().network {
                        continue;
                    }
                    let Ok(transaction) = bitcoin::consensus::deserialize::<bitcoin::Transaction>(
                        &evidence.transaction.raw_transaction,
                    ) else {
                        continue;
                    };
                    for account in bitcoin_accounts_from_outputs(&transaction) {
                        if self
                            .ledger
                            .store
                            .account
                            .get(&txn, &Account::from_bytes(account))
                            .is_some()
                        {
                            accounts.insert(account);
                        }
                    }
                }
            }

            // A cemented claim's account remains discoverable after its
            // replaceable candidate and proof cache rows have been evicted.
            // Reuse a bounded-age ledger snapshot so each peer advertisement
            // does not walk the full claim history.
            for account in self.bitcoin_claim_accounts_snapshot() {
                if self
                    .ledger
                    .store
                    .account
                    .get(&txn, &Account::from_bytes(account))
                    .is_some()
                {
                    accounts.insert(account);
                }
            }
            let cursors = self.bitcoin_inventory_cursors.lock().unwrap();
            let cursor = cursors.get(&channel.channel_id()).copied();
            let page = next_bitcoin_inventory_page(&accounts, cursor, 64);
            (page, cursor)
        };
        let last_processed = enqueue_bitcoin_inventory_page(accounts, initial_cursor, |account| {
            let (all_candidate_txids, all_proofs) =
                self.local_bitcoin_inventory(bitcoin_genesis, account);
            let candidate_cursor_key = (channel.channel_id(), account);
            let candidate_cursor = self
                .bitcoin_inventory_summary_candidate_cursors
                .lock()
                .unwrap()
                .get(&candidate_cursor_key)
                .copied();
            let candidate_txids = next_txid_page(
                &all_candidate_txids,
                candidate_cursor,
                rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES,
            );
            let candidate_set = candidate_txids.iter().copied().collect::<HashSet<_>>();
            let account_open = self
                .ledger
                .any()
                .account_head(&Account::from_bytes(account))
                .is_some();
            let proofs = all_proofs
                .into_iter()
                .filter(|proof| account_open || candidate_set.contains(&proof.txid))
                .collect::<Vec<_>>();
            if candidate_txids.is_empty() && proofs.is_empty() {
                self.bitcoin_inventory_summary_candidate_cursors
                    .lock()
                    .unwrap()
                    .remove(&candidate_cursor_key);
                return true;
            }
            let summary = BitcoinAccountInventorySummary {
                account,
                fastcoin_height: 0,
                candidate_count: candidate_txids.len() as u32,
                candidate_digest: xor_hashes(&candidate_txids),
                proof_count: proofs.len() as u32,
                proof_digest: xor_hashes(
                    &proofs
                        .iter()
                        .map(|proof| inventory_proof_identity(proof.txid, proof.inclusion_hash))
                        .collect::<Vec<_>>(),
                ),
            };
            let Ok(body) = summary.encode() else {
                return false;
            };
            let sent = self.send_bitcoin_gossip_record(
                channel,
                BitcoinGossipKind::AccountInventory,
                bitcoin_genesis,
                [0; 32],
                [0; 32],
                [0; 32],
                &body,
            );
            if sent {
                if all_candidate_txids.len() > rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES {
                    if let Some(last) = candidate_txids.last() {
                        let mut cursors = self
                            .bitcoin_inventory_summary_candidate_cursors
                            .lock()
                            .unwrap();
                        if cursors.len() >= 4096 && !cursors.contains_key(&candidate_cursor_key) {
                            cursors.clear();
                        }
                        cursors.insert(candidate_cursor_key, *last);
                    }
                } else {
                    self.bitcoin_inventory_summary_candidate_cursors
                        .lock()
                        .unwrap()
                        .remove(&candidate_cursor_key);
                }
            }
            sent
        });
        if last_processed != initial_cursor {
            self.bitcoin_inventory_cursors
                .lock()
                .unwrap()
                .insert(channel.channel_id(), last_processed.unwrap());
        }
    }

    fn bitcoin_claim_accounts_snapshot(&self) -> std::collections::BTreeSet<[u8; 32]> {
        let now = Instant::now();
        self.bitcoin_claim_accounts_snapshot
            .lock()
            .unwrap()
            .get_or_refresh(now, || {
                let mut accounts = std::collections::BTreeSet::new();
                let txn = self.ledger.store.begin_read();
                if let Ok(claim_blocks) = self.ledger.store.bitcoin_spv.claim_blocks(&txn) {
                    let any = self.ledger.any();
                    for claim_hash in claim_blocks {
                        let Some(block) = any.get_block(&BlockHash::from_bytes(claim_hash)) else {
                            continue;
                        };
                        let Some(account) = block.account_field() else {
                            continue;
                        };
                        accounts.insert(*account.as_bytes());
                    }
                }
                accounts
            })
    }

    fn put_bitcoin_candidate(
        &self,
        bitcoin_genesis: [u8; 32],
        account: [u8; 32],
        txid: [u8; 32],
        raw_transaction: &[u8],
        account_announcement: &[u8],
    ) -> bool {
        let mut txn = self.ledger.store.begin_write();
        let key = BitcoinCandidateKey {
            bitcoin_genesis_hash: bitcoin_genesis,
            account,
            transaction_id: txid,
        };
        let existing = self
            .ledger
            .store
            .bitcoin_spv
            .get_candidate(&txn, key)
            .ok()
            .flatten();
        let announcement = if account_announcement.is_empty() {
            existing
                .as_ref()
                .map(|candidate| candidate.account_announcement.as_slice())
                .unwrap_or_default()
        } else {
            account_announcement
        };
        let candidate = BitcoinCandidate {
            raw_transaction: raw_transaction.to_vec(),
            account_announcement: announcement.to_vec(),
        };
        if existing.as_ref() == Some(&candidate) {
            return false;
        }
        if self
            .ledger
            .store
            .bitcoin_spv
            .put_candidate(&mut txn, key, &candidate)
            .is_ok()
        {
            txn.commit();
            true
        } else {
            false
        }
    }

    fn local_candidate_has_announcement(
        &self,
        bitcoin_genesis: [u8; 32],
        account: [u8; 32],
        txid: [u8; 32],
    ) -> bool {
        let txn = self.ledger.store.begin_read();
        self.ledger
            .store
            .bitcoin_spv
            .get_candidate(
                &txn,
                BitcoinCandidateKey {
                    bitcoin_genesis_hash: bitcoin_genesis,
                    account,
                    transaction_id: txid,
                },
            )
            .ok()
            .flatten()
            .is_some_and(|candidate| !candidate.account_announcement.is_empty())
    }

    fn reserve_watch_proof_announcement(
        &self,
        account: [u8; 32],
        txid: [u8; 32],
        inclusion_hash: [u8; 32],
    ) -> bool {
        let identity = (account, txid, inclusion_hash);
        let mut announced = self.announced_bitcoin_watch_proofs.lock().unwrap();
        let now = Instant::now();
        announced.retain(|_, sent| now.saturating_duration_since(*sent) < Duration::from_secs(600));
        if announced.contains_key(&identity) {
            return false;
        }
        if announced.len() >= 10_000
            && let Some(oldest) = announced
                .iter()
                .min_by_key(|(_, sent)| **sent)
                .map(|(identity, _)| *identity)
        {
            announced.remove(&oldest);
        }
        announced.insert(identity, now);
        true
    }

    fn reserve_pending_watch_proof(
        &self,
        account: [u8; 32],
        txid: [u8; 32],
        inclusion_hash: [u8; 32],
        height: u32,
    ) -> bool {
        let now = Instant::now();
        let mut pending = self.pending_bitcoin_watch_proofs.lock().unwrap();
        pending.retain(|_, (created, _)| {
            now.saturating_duration_since(*created) < Duration::from_secs(600)
        });
        let identity = (account, txid, inclusion_hash);
        if pending.contains_key(&identity) {
            return false;
        }
        if pending.len() >= Self::MAX_PENDING_WATCH_PROOFS {
            if let Some(oldest) = pending
                .iter()
                .min_by_key(|(_, (created, _))| *created)
                .map(|(identity, _)| *identity)
            {
                pending.remove(&oldest);
            }
        }
        pending.insert(identity, (now, height));
        true
    }

    fn release_pending_watch_proof(
        &self,
        account: [u8; 32],
        txid: [u8; 32],
        inclusion_hash: [u8; 32],
    ) {
        self.pending_bitcoin_watch_proofs
            .lock()
            .unwrap()
            .remove(&(account, txid, inclusion_hash));
    }

    fn send_bitcoin_gossip_record(
        &self,
        channel: &Arc<Channel>,
        kind: BitcoinGossipKind,
        bitcoin_genesis: [u8; 32],
        txid: [u8; 32],
        block_hash: [u8; 32],
        inclusion_hash: [u8; 32],
        body: &[u8],
    ) -> bool {
        let Ok(records) = encode_bitcoin_gossip_chunks(
            kind,
            bitcoin_genesis,
            txid,
            block_hash,
            inclusion_hash,
            body,
        ) else {
            return false;
        };
        records.into_iter().all(|record| {
            let response = AscPullAck {
                id: 0,
                pull_type: AscPullAckType::BitcoinGossip(BlocksRandomEvidencePayload {
                    blocks: Default::default(),
                    evidence_records: vec![record],
                }),
            };
            self.message_sender.lock().unwrap().try_send(
                channel,
                &Message::AscPullAck(response),
                TrafficType::Generic,
            )
        })
    }

    fn process_bitcoin_peer_response(&self, response: AscPullAck, channel: &Arc<Channel>) -> bool {
        if !matches!(
            &response.pull_type,
            AscPullAckType::BitcoinHeaders(_) | AscPullAckType::BitcoinEvidencePage(_)
        ) {
            return false;
        }
        let request = self
            .outstanding_bitcoin_requests
            .lock()
            .unwrap()
            .get(&response.id)
            .copied();
        let Some(request) = request.filter(|request| request.channel_id == channel.channel_id())
        else {
            return true;
        };
        tracing::debug!(
            target: "fastcoin_peer_sync",
            peer = %channel.peer_addr(),
            request_id = response.id,
            request_kind = ?request.kind,
            "Received Bitcoin peer response"
        );
        match (request.kind, response.pull_type) {
            (
                BitcoinPeerRequestKind::Evidence { txid },
                AscPullAckType::BitcoinEvidencePage(payload),
            ) => {
                let id = response.id;
                let Some(verifier) = &self.bitcoin_spv else {
                    self.finish_bitcoin_peer_request(id);
                    return true;
                };
                if payload.blocks.is_empty() && payload.evidence_records.is_empty() {
                    self.defer_bitcoin_peer_request(id);
                    return true;
                }
                if !payload.blocks.is_empty() || payload.evidence_records.len() != 1 {
                    self.finish_bitcoin_peer_request(id);
                    return true;
                }
                let Ok(page) = BitcoinGossipChunk::decode(&payload.evidence_records[0]) else {
                    self.finish_bitcoin_peer_request(id);
                    return true;
                };
                let mut transfers = self.bitcoin_evidence_pages.lock().unwrap();
                let now = Instant::now();
                transfers.retain(|_, transfer| transfer.deadline > now);
                let expected_offset = transfers
                    .get(&id)
                    .map_or(0, |transfer| transfer.bytes.len());
                let valid = page.version == 1
                    && page.kind == BitcoinGossipKind::Proof
                    && page.bitcoin_genesis
                        == genesis_hash(verifier.config().network).to_byte_array()
                    && page.txid == txid
                    && page.block_hash != [0; 32]
                    && page.offset as usize == expected_offset
                    && (page.offset as usize).is_multiple_of(BITCOIN_EVIDENCE_PAGE_SIZE)
                    && page.total_size as usize <= MAX_BITCOIN_EVIDENCE_PAGE_TOTAL
                    && expected_offset < page.total_size as usize
                    && page.data.len()
                        == BITCOIN_EVIDENCE_PAGE_SIZE
                            .min(page.total_size as usize - expected_offset)
                    && transfers.get(&id).is_some_and(|t| {
                        t.total == 0
                            || (t.inclusion == page.block_hash
                                && t.total == page.total_size as usize)
                    });
                if !valid || (!transfers.contains_key(&id) && transfers.len() >= 8) {
                    drop(transfers);
                    self.finish_bitcoin_peer_request(id);
                    return true;
                }
                let transfer = transfers.entry(id).or_insert_with(|| EvidencePageTransfer {
                    inclusion: page.block_hash,
                    total: page.total_size as usize,
                    bytes: Vec::with_capacity(page.total_size as usize),
                    deadline: now + Duration::from_secs(60),
                });
                if transfer.total == 0 {
                    transfer.inclusion = page.block_hash;
                    transfer.total = page.total_size as usize;
                }
                transfer.bytes.extend_from_slice(&page.data);
                if transfer.bytes.len() < transfer.total {
                    drop(transfers);
                    let sent = self.send_bitcoin_peer_request(id, request.kind, channel);
                    // Retry the same offset if the channel is temporarily full.
                    let _ = sent;
                    self.defer_bitcoin_peer_request(id);
                    return true;
                }
                let body = transfers.remove(&id).unwrap().bytes;
                drop(transfers);
                if let Ok(evidence) =
                    fastcoin_bitcoin_spv::decode_peer_candidate(&body, verifier.config().network)
                    && evidence.transaction.claimed_txid.to_byte_array() == txid
                    && evidence.merkle_proof.block_hash.to_byte_array() == page.block_hash
                {
                    let _ = self.persist_bitcoin_evidence_candidate(&evidence, None);
                }
                self.finish_bitcoin_peer_request(id);
                true
            }
            (BitcoinPeerRequestKind::Headers, AscPullAckType::BitcoinHeaders(payload)) => {
                let Some(verifier) = &self.bitcoin_spv else {
                    self.finish_bitcoin_peer_request(response.id);
                    return true;
                };
                if payload.bitcoin_genesis
                    != genesis_hash(verifier.config().network).to_byte_array()
                {
                    self.defer_bitcoin_peer_request(response.id);
                    return true;
                }
                tracing::debug!(
                    target: "fastcoin_peer_sync",
                    request_id = response.id,
                    start_height = payload.start_height,
                    header_count = payload.headers.len(),
                    tip_height = payload.tip_height,
                    "Received candidate Bitcoin headers"
                );
                let mut batch_persistence_failed = false;
                let mut current_request_finished = false;
                let mut prefetched = None;
                let mut accepted_tip = false;
                let mut stale_request = false;
                let mut stale_base = false;
                // Send outside the update lock. A response still has to pass the
                // ancestry check below before it can modify the chain.
                if payload.start_height == verifier.tip_height().saturating_add(1)
                    && payload.base_hash == verifier.tip_hash_bytes()
                    && payload.headers.len() == BitcoinHeadersAckPayload::MAX_HEADERS
                    && let Some(last) = payload.headers.last()
                    && let Ok(hash) = verifier.header_hash_bytes(last)
                    && let Some(height) = payload
                        .start_height
                        .checked_add(payload.headers.len() as u32 - 1)
                {
                    prefetched = self.prefetch_bitcoin_headers(
                        channel,
                        payload.bitcoin_genesis,
                        height,
                        hash,
                        payload.start_height - 1,
                        payload.base_hash,
                    );
                }
                {
                    let _update_guard = self.header_update_lock.lock().unwrap();
                    let current_request = self
                        .outstanding_bitcoin_requests
                        .lock()
                        .unwrap()
                        .get(&response.id)
                        .copied();
                    if !current_request.is_some_and(|current| {
                        current.channel_id == channel.channel_id()
                            && matches!(current.kind, BitcoinPeerRequestKind::Headers)
                    }) {
                        stale_request = true;
                    }
                    let expected_base = if payload.start_height == 0 {
                        Some([0; 32])
                    } else {
                        verifier.active_hash_bytes(payload.start_height - 1)
                    };
                    if !stale_request && expected_base != Some(payload.base_hash) {
                        stale_base = true;
                    }
                    if stale_request || stale_base {
                        // Recheck identity and ancestry after waiting for an earlier ACK to finish.
                    } else {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let is_tip_extension = payload.start_height
                            == verifier.tip_height().saturating_add(1)
                            && payload.base_hash == verifier.tip_hash_bytes();
                        let mut batched = false;
                        if is_tip_extension {
                            let batch_started = Instant::now();
                            match verifier.with_active_extension_batch(
                                &payload.headers,
                                now,
                                |batch| {
                                    crate::bitcoin_provider_sync::persist_header_extension_batch(
                                        &self.ledger,
                                        batch,
                                        &payload.headers,
                                    )
                                },
                            ) {
                                Ok(Some(Ok(()))) => {
                                    batched = true;
                                    accepted_tip = true;
                                    if payload.headers.len()
                                        == BitcoinHeadersAckPayload::MAX_HEADERS
                                    {
                                        current_request_finished = true;
                                        self.finish_bitcoin_peer_request(response.id);
                                    }
                                    tracing::debug!(
                                        target: "fastcoin_peer_sync",
                                        start_height = payload.start_height,
                                        header_count = payload.headers.len(),
                                        elapsed_ms = batch_started.elapsed().as_millis(),
                                        "Persisted Bitcoin header batch in one transaction"
                                    );
                                }
                                Ok(None) => {}
                                Ok(Some(Err(error))) => {
                                    batch_persistence_failed = true;
                                    tracing::warn!(
                                        target: "fastcoin_peer_sync",
                                        %error,
                                        "Bitcoin header batch persistence failed; retaining request for retry"
                                    );
                                }
                                Err(error) => {
                                    tracing::warn!(
                                        target: "fastcoin_peer_sync",
                                        %error,
                                        "Bitcoin header batch validation failed; retrying headers individually"
                                    );
                                }
                            }
                        }
                        if !batched && !batch_persistence_failed {
                            for header in &payload.headers {
                                let Ok(staged) = verifier.stage_header_record(header, now) else {
                                    break;
                                };
                                if staged.acceptance() == &HeaderAcceptance::AlreadyKnown {
                                    continue;
                                }
                                if crate::bitcoin_provider_sync::persist_header(
                                    &self.ledger,
                                    &staged,
                                    header,
                                )
                                .is_err()
                                {
                                    break;
                                }
                                if verifier.commit_staged_header(staged).is_err() {
                                    break;
                                }
                            }
                        }
                        if prefetched.is_some() && !accepted_tip {
                            accepted_tip = payload
                                .headers
                                .last()
                                .and_then(|header| verifier.header_hash_bytes(header).ok())
                                .is_some_and(|hash| hash == verifier.tip_hash_bytes());
                        }
                        if !accepted_tip && let Some(id) = prefetched.take() {
                            self.finish_bitcoin_peer_request(id);
                        }
                    }
                }
                if (stale_request || stale_base)
                    && let Some(id) = prefetched.take()
                {
                    self.finish_bitcoin_peer_request(id);
                }
                if stale_request {
                    return true;
                }
                if stale_base {
                    self.defer_bitcoin_peer_request(response.id);
                    return true;
                }
                self.wake_peer_evidence_dependencies();
                if !batch_persistence_failed
                    && accepted_tip
                    && payload.tip_height > verifier.tip_height()
                    && self.start_header_ranges(channel, payload.tip_height, payload.tip_hash)
                {
                    self.finish_bitcoin_peer_request(response.id);
                    if let Some(id) = prefetched.take() {
                        self.finish_bitcoin_peer_request(id);
                    }
                    return true;
                }
                if batch_persistence_failed {
                    self.defer_bitcoin_peer_request(response.id);
                } else if payload.headers.len() == BitcoinHeadersAckPayload::MAX_HEADERS {
                    if !current_request_finished {
                        self.finish_bitcoin_peer_request(response.id);
                    }
                    self.request_headers_from_peer(channel);
                } else {
                    // Poll again later: the peer may still be catching its Bitcoin headers up.
                    self.defer_bitcoin_peer_request(response.id);
                }
                true
            }
            _ => {
                self.defer_bitcoin_peer_request(response.id);
                true
            }
        }
    }

    fn persist_bitcoin_evidence_candidate(
        &self,
        evidence: &BitcoinEvidence,
        account_hint: Option<[u8; 32]>,
    ) -> anyhow::Result<()> {
        let dependency =
            BlockHash::from_bytes(link_bytes_from_txid(evidence.transaction.claimed_txid));
        let payload = encode_candidate(evidence)?;
        let key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: genesis_hash(evidence.network).to_byte_array(),
            transaction_id: evidence.transaction.claimed_txid.to_byte_array(),
        };
        let verifier = self
            .bitcoin_spv
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Bitcoin SPV verifier is unavailable"))?;
        anyhow::ensure!(
            evidence.network == verifier.config().network,
            "Bitcoin evidence is for the wrong network"
        );
        let transaction = bitcoin::consensus::deserialize::<bitcoin::Transaction>(
            &evidence.transaction.raw_transaction,
        )?;
        let accounts = bitcoin_accounts_from_outputs(&transaction);
        anyhow::ensure!(
            !accounts.is_empty(),
            "Bitcoin evidence has no Fastcoin burn output"
        );
        if let Some(account) = account_hint {
            anyhow::ensure!(
                accounts.contains(&account),
                "Bitcoin evidence has no burn output for the requested account"
            );
        }
        let account_candidates = account_hint
            .map(|account| vec![account])
            .unwrap_or(accounts);
        let inclusion_height = evidence.merkle_proof.block_height;
        let proof_is_ready = {
            let _update_guard = self.header_update_lock.lock().unwrap();
            let mut new_status = None;
            for account in &account_candidates {
                let status = verifier.verify_claim(evidence, account);
                match &status {
                    fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                    | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
                    | fastcoin_bitcoin_spv::ClaimStatus::NotSynced => {
                        new_status = Some(status);
                        break;
                    }
                    fastcoin_bitcoin_spv::ClaimStatus::Invalid(error)
                        if matches!(
                            error,
                            fastcoin_bitcoin_spv::ClaimError::NoMatchingBurnOutput
                                | fastcoin_bitcoin_spv::ClaimError::AmountOverflow
                        ) => {}
                    fastcoin_bitcoin_spv::ClaimStatus::Invalid(_) => {
                        // Network, transaction ID, header, and Merkle failures
                        // are independent of the account; retrying every output
                        // would repeat the same full transaction verification.
                        new_status = Some(status);
                        break;
                    }
                }
            }
            let new_status =
                new_status.ok_or_else(|| anyhow::anyhow!("Bitcoin evidence is invalid"))?;
            let new_evidence_is_usable = matches!(
                &new_status,
                fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                    | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. }
            );
            let new_evidence_is_waiting_for_headers =
                matches!(&new_status, fastcoin_bitcoin_spv::ClaimStatus::NotSynced);
            anyhow::ensure!(
                new_evidence_is_usable || new_evidence_is_waiting_for_headers,
                "Bitcoin evidence is invalid"
            );
            let read_txn = self.ledger.store.begin_read();
            let existing = self
                .ledger
                .store
                .bitcoin_spv
                .get_evidence(&read_txn, key)?
                .map(|payload| payload.to_vec());
            drop(read_txn);
            let existing_evidence_is_usable = existing
                .as_deref()
                .and_then(|payload| decode_candidate(payload).ok())
                .is_some_and(|existing| {
                    let Ok(existing_transaction) =
                        bitcoin::consensus::deserialize::<bitcoin::Transaction>(
                            &existing.transaction.raw_transaction,
                        )
                    else {
                        return false;
                    };
                    let existing_accounts = bitcoin_accounts_from_outputs(&existing_transaction);
                    if existing_accounts.is_empty() {
                        return false;
                    }
                    for account in &existing_accounts {
                        match verifier.verify_claim(&existing, account) {
                            fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                            | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. } => return true,
                            fastcoin_bitcoin_spv::ClaimStatus::Invalid(
                                fastcoin_bitcoin_spv::ClaimError::NoMatchingBurnOutput
                                | fastcoin_bitcoin_spv::ClaimError::AmountOverflow,
                            ) => {}
                            _ => return false,
                        }
                    }
                    false
                });
            if existing_evidence_is_usable && !new_evidence_is_usable {
                return Ok(());
            }
            let mature_height = inclusion_height
                .saturating_add(verifier.config().minimum_confirmations.saturating_sub(1));
            let proof_is_ready = verifier.tip_height() >= mature_height
                && verifier.active_hash_bytes(inclusion_height)
                    == Some(evidence.merkle_proof.block_hash.to_byte_array());
            let mut pending = self.pending_peer_evidence_dependencies.lock().unwrap();
            if !proof_is_ready
                && !pending.contains_key(&dependency)
                && pending.len() >= Self::MAX_PENDING_PEER_EVIDENCE_DEPENDENCIES
            {
                anyhow::bail!("too many peer Bitcoin proofs are waiting for headers");
            }
            let mut txn = self.ledger.store.begin_write();
            self.ledger
                .store
                .bitcoin_spv
                .put_evidence(&mut txn, key, &payload)?;
            txn.commit();
            *self.bitcoin_evidence_accounts.lock().unwrap() = None;
            if proof_is_ready {
                pending.remove(&dependency);
            } else {
                pending.insert(
                    dependency,
                    (
                        inclusion_height,
                        evidence.merkle_proof.block_hash.to_byte_array(),
                    ),
                );
            }
            proof_is_ready
        };
        if proof_is_ready {
            self.wake_peer_evidence_dependency(dependency);
        }
        Ok(())
    }

    /// Claims received before their Bitcoin headers remain blocked in the
    /// bootstrap queue. Retry them when peer header sync makes their proof
    /// verifiable at the configured confirmation depth.
    fn wake_peer_evidence_dependencies(&self) {
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        let (ready, stale) = {
            let _update_guard = self.header_update_lock.lock().unwrap();
            let tip_height = verifier.tip_height();
            let minimum_confirmations = verifier.config().minimum_confirmations;
            let mut pending = self.pending_peer_evidence_dependencies.lock().unwrap();
            let mut ready = Vec::new();
            let mut stale = Vec::new();
            pending.retain(|dependency, (inclusion_height, inclusion_hash)| {
                let mature_height =
                    inclusion_height.saturating_add(minimum_confirmations.saturating_sub(1));
                if tip_height < mature_height {
                    return true;
                }
                match verifier.active_hash_bytes(*inclusion_height) {
                    Some(hash) if hash == *inclusion_hash => {
                        ready.push(*dependency);
                        false
                    }
                    Some(_) => {
                        stale.push((*dependency, *inclusion_height, *inclusion_hash));
                        false
                    }
                    None => true,
                }
            });
            (ready, stale)
        };

        for dependency in ready {
            self.wake_peer_evidence_dependency(dependency);
        }
        for (dependency, inclusion_height, inclusion_hash) in stale {
            let txid = txid_from_link_bytes(*dependency.as_bytes());
            if !self.request_evidence_from_capable_peers(txid.to_byte_array()) {
                let mut pending = self.pending_peer_evidence_dependencies.lock().unwrap();
                if pending.len() < Self::MAX_PENDING_PEER_EVIDENCE_DEPENDENCIES {
                    pending
                        .entry(dependency)
                        .or_insert((inclusion_height, inclusion_hash));
                }
            }
        }
        self.relay_pending_discovery_proofs();
    }

    fn relay_pending_discovery_proofs(&self) {
        let Some(verifier) = &self.bitcoin_spv else {
            return;
        };
        let now = Instant::now();
        let (pending_routes, pending_watch) = {
            let routes = self.bitcoin_account_discovery_routes.lock().unwrap();
            let routes = routes
                .iter()
                .filter(|(_, route)| route.expires > now)
                .flat_map(|((account, request_id), route)| {
                    route
                        .pending_proofs
                        .iter()
                        .filter(|((_, inclusion_hash), height)| {
                            verifier.active_hash_bytes(**height) == Some(*inclusion_hash)
                        })
                        .map(|((txid, inclusion_hash), height)| {
                            (*account, *request_id, *txid, *inclusion_hash, *height)
                        })
                        .collect::<Vec<_>>()
                })
                .take(256)
                .collect::<Vec<_>>();
            let mut watch = self.pending_bitcoin_watch_proofs.lock().unwrap();
            watch.retain(|_, (created, _)| {
                now.saturating_duration_since(*created) < Duration::from_secs(600)
            });
            let watch = watch
                .iter()
                .filter(|((_, _, inclusion_hash), (_, height))| {
                    verifier.active_hash_bytes(*height) == Some(*inclusion_hash)
                })
                .map(|(identity, (_, height))| (*identity, *height))
                .take(256)
                .collect::<Vec<_>>();
            (routes, watch)
        };
        let bitcoin_genesis = genesis_hash(verifier.config().network).to_byte_array();
        let read_txn = self.ledger.store.begin_read();
        for (account, request_id, txid, inclusion_hash, _height) in pending_routes {
            let key = BitcoinEvidenceKey {
                bitcoin_genesis_hash: bitcoin_genesis,
                transaction_id: txid,
            };
            let evidence = self
                .ledger
                .store
                .bitcoin_spv
                .get_evidence(&read_txn, key)
                .ok()
                .flatten()
                .and_then(|payload| decode_candidate(payload).ok());
            let Some(evidence) = evidence else {
                self.release_pending_discovery_proof(account, request_id, txid, inclusion_hash);
                continue;
            };
            if evidence.merkle_proof.block_hash.to_byte_array() != inclusion_hash {
                self.release_pending_discovery_proof(account, request_id, txid, inclusion_hash);
                continue;
            }
            match verifier.verify_claim(&evidence, &account) {
                fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. } => {}
                fastcoin_bitcoin_spv::ClaimStatus::NotSynced => continue,
                fastcoin_bitcoin_spv::ClaimStatus::Invalid(_) => {
                    self.release_pending_discovery_proof(account, request_id, txid, inclusion_hash);
                    continue;
                }
            }
            let Ok(proof) = encode_peer_candidate(&evidence) else {
                self.release_pending_discovery_proof(account, request_id, txid, inclusion_hash);
                continue;
            };
            let mut body = Vec::with_capacity(32 + proof.len());
            body.extend_from_slice(&account);
            body.extend_from_slice(&proof);
            let target = {
                let mut routes = self.bitcoin_account_discovery_routes.lock().unwrap();
                let Some(route) = routes.get_mut(&(account, request_id)) else {
                    continue;
                };
                if route.expires <= Instant::now()
                    || route
                        .pending_proofs
                        .remove(&(txid, inclusion_hash))
                        .is_none()
                {
                    continue;
                }
                if route.proofs.len() >= Self::MAX_ACCOUNT_DISCOVERY_ITEMS_PER_ROUTE {
                    continue;
                }
                route.proofs.insert((txid, inclusion_hash));
                route.upstream
            };
            let Some(target) = target else {
                continue;
            };
            if !self.relay_discovery_record(
                target,
                BitcoinGossipKind::AccountEvidence,
                bitcoin_genesis,
                txid,
                request_id,
                inclusion_hash,
                &body,
            ) {
                if let Some(route) = self
                    .bitcoin_account_discovery_routes
                    .lock()
                    .unwrap()
                    .get_mut(&(account, request_id))
                {
                    if route.proofs.remove(&(txid, inclusion_hash)) {
                        route
                            .pending_proofs
                            .insert((txid, inclusion_hash), evidence.merkle_proof.block_height);
                    }
                }
            }
        }
        for ((account, txid, inclusion_hash), _height) in pending_watch {
            let key = BitcoinEvidenceKey {
                bitcoin_genesis_hash: bitcoin_genesis,
                transaction_id: txid,
            };
            let evidence = self
                .ledger
                .store
                .bitcoin_spv
                .get_evidence(&read_txn, key)
                .ok()
                .flatten()
                .and_then(|payload| decode_candidate(payload).ok());
            let Some(evidence) = evidence else {
                self.release_pending_watch_proof(account, txid, inclusion_hash);
                continue;
            };
            if evidence.merkle_proof.block_hash.to_byte_array() != inclusion_hash {
                self.release_pending_watch_proof(account, txid, inclusion_hash);
                continue;
            }
            match verifier.verify_claim(&evidence, &account) {
                fastcoin_bitcoin_spv::ClaimStatus::Valid { .. }
                | fastcoin_bitcoin_spv::ClaimStatus::Immature { .. } => {}
                fastcoin_bitcoin_spv::ClaimStatus::NotSynced => continue,
                fastcoin_bitcoin_spv::ClaimStatus::Invalid(_) => {
                    self.release_pending_watch_proof(account, txid, inclusion_hash);
                    continue;
                }
            }
            let Ok(proof) = encode_peer_candidate(&evidence) else {
                self.release_pending_watch_proof(account, txid, inclusion_hash);
                continue;
            };
            let mut body = Vec::with_capacity(32 + proof.len());
            body.extend_from_slice(&account);
            body.extend_from_slice(&proof);
            if !self.reserve_watch_proof_announcement(account, txid, inclusion_hash) {
                continue;
            }
            if self.broadcast_bitcoin_gossip_record(
                BitcoinGossipKind::AccountEvidence,
                bitcoin_genesis,
                txid,
                [0; 32],
                inclusion_hash,
                &body,
                None,
            ) {
                self.release_pending_watch_proof(account, txid, inclusion_hash);
            } else {
                self.announced_bitcoin_watch_proofs
                    .lock()
                    .unwrap()
                    .remove(&(account, txid, inclusion_hash));
            }
        }
    }

    fn wake_peer_evidence_dependency(&self, dependency: BlockHash) {
        self.unchecked_reenqueuer
            .lock()
            .unwrap()
            .enqueue_blocks_with_dependency(dependency);
        self.bootstrapper.unblock_dependency(dependency);
    }

    fn request_evidence_for_bootstrap_blocks(&self, response: &AscPullAck, channel: &Arc<Channel>) {
        match &response.pull_type {
            AscPullAckType::Blocks(blocks) | AscPullAckType::BlocksRandom(blocks) => {
                for block in blocks.blocks() {
                    self.request_missing_bitcoin_evidence(block, channel);
                }
            }
            AscPullAckType::BlocksRandomEvidence(payload) => {
                for block in &payload.blocks {
                    self.request_missing_bitcoin_evidence(block, channel);
                }
            }
            AscPullAckType::AccountInfo(_)
            | AscPullAckType::Frontiers(_)
            | AscPullAckType::BitcoinHeaders(_)
            | AscPullAckType::BitcoinHeaderRange(_)
            | AscPullAckType::BitcoinGossip(_)
            | AscPullAckType::BitcoinEvidencePage(_) => {}
        }
    }

    pub(crate) fn new(
        stats: Arc<Stats>,
        network: Arc<RwLock<Network>>,
        network_filter: Arc<NetworkFilter>,
        block_processor_queue: Arc<BlockProcessorQueue>,
        wallet_reps: Arc<Mutex<WalletRepresentatives>>,
        request_aggregator: Arc<RequestAggregator>,
        vote_processor_queue: Arc<VoteProcessorQueue>,
        telemetry: Arc<Telemetry>,
        bootstrap_responder: Arc<BootstrapResponder>,
        bootstrapper: Arc<Bootstrapper>,
        work_thresholds: WorkThresholds,
        ledger: Arc<Ledger>,
        bitcoin_spv: Option<Arc<BitcoinSpvVerifier>>,
        bitcoin_provider_sync: Option<Arc<BitcoinProviderSync>>,
        unchecked_reenqueuer: UncheckedBlockReenqueuer,
        header_update_lock: Arc<Mutex<()>>,
        message_sender: Arc<Mutex<MessageSender>>,
        #[cfg(feature = "ledger_snapshots")] ledger_snapshots: Arc<LedgerSnapshots>,
    ) -> Self {
        Self {
            stats,
            network,
            network_filter,
            block_processor_queue,
            wallet_reps,
            request_aggregator,
            vote_processor_queue,
            telemetry,
            bootstrap_responder,
            bootstrapper,
            work_thresholds,
            ledger,
            bitcoin_spv,
            bitcoin_provider_sync,
            unchecked_reenqueuer: Mutex::new(unchecked_reenqueuer),
            header_update_lock,
            message_sender,
            outstanding_bitcoin_requests: Mutex::new(HashMap::new()),
            bitcoin_evidence_pages: Mutex::new(HashMap::new()),
            header_range_session: Mutex::new(None),
            header_range_fallback: Mutex::new(HashMap::new()),
            served_evidence_pages: Mutex::new(HashMap::new()),
            automatic_evidence_retries: Mutex::new(AutomaticEvidenceRetryCooldown::default()),
            pending_peer_evidence_dependencies: Mutex::new(HashMap::new()),
            last_bitcoin_peer_retry_check: Mutex::new(Instant::now()),
            next_bitcoin_request_id: AtomicU64::new(1),
            pending_bitcoin_inventory_requests: Mutex::new(HashMap::new()),
            bitcoin_gossip_transfers: Mutex::new(HashMap::new()),
            bitcoin_account_discovery_routes: Mutex::new(HashMap::new()),
            bitcoin_account_discovery_cooldowns: Mutex::new(HashMap::new()),
            pending_bitcoin_account_announcements: Mutex::new(HashMap::new()),
            bitcoin_account_announcement_flushes: Mutex::new(HashMap::new()),
            pending_bitcoin_watch_proofs: Mutex::new(HashMap::new()),
            active_bitcoin_account_searches: AtomicUsize::new(0),
            announced_bitcoin_watch_proofs: Mutex::new(HashMap::new()),
            bitcoin_inventory_announced_peers: Mutex::new(HashMap::new()),
            bitcoin_inventory_cursors: Mutex::new(HashMap::new()),
            bitcoin_inventory_full_candidate_pages: Mutex::new(HashMap::new()),
            bitcoin_claim_accounts_snapshot: Mutex::new(BitcoinClaimAccountSnapshot::default()),
            bitcoin_inventory_summary_candidate_cursors: Mutex::new(HashMap::new()),
            bitcoin_inventory_candidate_cursors: Mutex::new(HashMap::new()),
            bitcoin_inventory_request_candidate_cursors: Mutex::new(HashMap::new()),
            bitcoin_inventory_proof_cursors: Mutex::new(HashMap::new()),
            bitcoin_inventory_response_priority: Mutex::new(HashMap::new()),
            bitcoin_account_scan_cursor: Mutex::new(None),
            bitcoin_account_history_cursors: Mutex::new(HashMap::new()),
            bitcoin_evidence_accounts: Mutex::new(None),
            received_bitcoin_inventory_requests: Mutex::new(HashMap::new()),
            seen_bitcoin_spend_alerts: Mutex::new(HashMap::new()),
            announced_bitcoin_proofs: Mutex::new(HashMap::new()),
            #[cfg(feature = "ledger_snapshots")]
            ledger_snapshots,
        }
    }

    pub fn process(self: &Arc<Self>, message: Message, channel: &Arc<Channel>) {
        // The handshake is consumed by NanoDataReceiver before established messages reach this
        // processor, so use the first established message to begin peer header sync.
        if channel.remote_capabilities() & CAPABILITY_BITCOIN_HEADERS != 0 {
            self.request_headers_from_peer(channel);
        }
        self.announce_pending_bitcoin_accounts_to_peer(channel);
        self.maybe_announce_bitcoin_inventory_to_peer(channel);
        let message_type = message.message_type();
        self.stats
            .inc_dir(StatType::Message, message_type.into(), Direction::In);

        trace!(
            ?message,
            channel_id = ?channel.channel_id(),
            "network processed"
        );

        match message {
            Message::Keepalive(keepalive) => {
                // Check for special node port data
                let peer0 = keepalive.peers[0];
                // The first entry is used to inform us of the peering address of the sending node
                if peer0.ip().is_unspecified() && peer0.port() != 0 {
                    let peering_addr =
                        SocketAddrV6::new(*channel.peer_addr().ip(), peer0.port(), 0, 0);

                    // Remember this for future forwarding to other peers
                    self.network
                        .read()
                        .unwrap()
                        .set_peering_addr(channel.channel_id(), peering_addr);
                }
            }
            Message::Publish(publish) => {
                let mut ok = true;

                if !self.work_thresholds.validate_entry_block(&publish.block) {
                    self.stats
                        .inc(StatType::BlockProcessor, DetailType::InsufficientWork);
                    ok = false;
                }

                if ok {
                    // Put blocks that are being initially broadcasted in a separate queue, so that they won't have to compete with rebroadcasted blocks
                    // Both queues have the same priority and size, so the potential for exploiting this is limited
                    let source = if publish.is_originator {
                        BlockSource::LiveOriginator
                    } else {
                        BlockSource::Live
                    };

                    trace!(block_hash = ?publish.block.hash(), channel_id = ?channel.channel_id(), "Received publish");

                    if self.bootstrapper.is_bootstrapping() {
                        // We ignore live blocks during bootstrap, so that those live blocks won't
                        // fill up the bootstrap queue
                        ok = false;
                    } else {
                        self.request_missing_bitcoin_evidence(&publish.block, channel);
                        ok = self.block_processor_queue.push(BlockContext::new(
                            publish.block,
                            source,
                            channel.channel_id(),
                        ));
                    }
                }

                if !ok {
                    // The message couldn't be handled. We have to remove it from the duplicate
                    // filter, so that it can be retransmitted and handled later
                    self.network_filter.clear(publish.digest);
                    self.stats
                        .inc_dir(StatType::Drop, DetailType::Publish, Direction::In);
                }
            }
            Message::ConfirmReq(req) => {
                // Don't load nodes with disabled voting
                // TODO: This check should be cached somewhere
                if self.wallet_reps.lock().unwrap().voting_enabled() {
                    let aggregator_req = AggregatorRequest {
                        channel: channel.clone(),
                        roots_hashes: req.roots_hashes,
                    };
                    self.request_aggregator.request(aggregator_req);
                }
            }
            Message::ConfirmAck(ack) => {
                // Ignore zero account votes
                if ack.vote().voter.is_zero() {
                    self.stats.inc_dir(
                        StatType::Drop,
                        DetailType::ConfirmAckZeroAccount,
                        Direction::In,
                    );
                }

                let source = match ack.is_rebroadcasted() {
                    true => VoteDelivery::Forwarded,
                    false => VoteDelivery::Direct,
                };

                let added = self.vote_processor_queue.enqueue(
                    Arc::new(ack.vote().clone()),
                    Some(channel.clone()),
                    source,
                    None,
                );

                if !added {
                    // The message couldn't be handled. We have to remove it from the duplicate
                    // filter, so that it can be retransmitted and handled later
                    self.network_filter.clear(ack.digest);
                    self.stats
                        .inc_dir(StatType::Drop, DetailType::ConfirmAck, Direction::In);
                }
            }
            Message::Handshake(_) => {
                self.stats.inc_dir(
                    StatType::Message,
                    DetailType::NodeIdHandshake,
                    Direction::In,
                );
                self.request_headers_from_peer(channel);
            }
            Message::TelemetryReq => {
                // Ignore telemetry requests as telemetry is being periodically broadcasted since V25+
            }
            Message::TelemetryAck(ack) => self.telemetry.process(&ack, channel),
            Message::AscPullReq(req) => match req.req_type.clone() {
                AscPullReqType::BitcoinHeaderRange(request) => {
                    self.serve_bitcoin_header_range(req.id, request, channel);
                }
                AscPullReqType::BitcoinEvidencePage(request) => {
                    self.serve_bitcoin_evidence_page(req.id, request, channel);
                }
                AscPullReqType::BlocksRandom(request) => {
                    self.serve_random_blocks_or_evidence(req.id, request, channel);
                }
                AscPullReqType::BitcoinHeaders(request) => {
                    self.serve_bitcoin_headers(req.id, request, channel);
                }
                _ => {
                    self.bootstrap_responder.enqueue(req, channel.clone());
                }
            },
            Message::AscPullAck(ack) => {
                if let AscPullAckType::BitcoinHeaderRange(payload) = ack.pull_type {
                    self.process_header_range(ack.id, payload, channel);
                    return;
                }
                if matches!(ack.pull_type, AscPullAckType::BitcoinGossip(_)) {
                    self.process_bitcoin_gossip_ack(ack, channel);
                    return;
                }
                self.request_evidence_for_bootstrap_blocks(&ack, channel);
                if !self.process_bitcoin_peer_response(ack.clone(), channel) {
                    self.bootstrapper.process(ack);
                }
            }
            Message::BitcoinHeadersReq(_)
            | Message::BitcoinHeadersAck(_)
            | Message::BitcoinEvidenceReq(_)
            | Message::BitcoinEvidenceAck(_) => {
                self.stats
                    .inc_dir(StatType::Drop, message_type.into(), Direction::In);
            }
            Message::FrontierReq(_)
            | Message::BulkPush
            | Message::BulkPull(_)
            | Message::BulkPullAccount(_) => {
                // obsolete messages
            }
            #[cfg(feature = "ledger_snapshots")]
            Message::SnapshotPreproposal(preproposal) => {
                self.ledger_snapshots.handle_preproposal(preproposal);
            }
            #[cfg(feature = "ledger_snapshots")]
            Message::SnapshotProposal(proposal) => {
                self.ledger_snapshots.handle_proposal(proposal);
            }
            #[cfg(feature = "ledger_snapshots")]
            Message::SnapshotProposalVote(proposal_vote) => {
                self.ledger_snapshots.handle_vote(proposal_vote);
            }
        }
        self.retry_bitcoin_peer_requests();
    }

    fn request_missing_bitcoin_evidence(&self, block: &Block, _channel: &Arc<Channel>) {
        if self.bitcoin_spv.is_none() {
            return;
        }
        let Block::State(state) = block else {
            return;
        };
        let link = state.link();
        if link.is_zero() {
            return;
        }

        let account = state.account();
        let ledger = self.ledger.any();
        let current_balance = ledger
            .get_account(&account)
            .map(|info| info.balance)
            .unwrap_or_default();
        if state.balance() <= current_balance {
            return;
        }

        let source: rsnano_types::BlockHash = link.into();
        if ledger
            .get_pending(&PendingKey::new(account, source))
            .is_some()
        {
            return;
        }

        let txid = txid_from_link_bytes(*source.as_bytes()).to_byte_array();
        self.request_automatic_claim_evidence(txid, *account.as_bytes());
    }
}

fn bitcoin_accounts_from_outputs(transaction: &bitcoin::Transaction) -> Vec<[u8; 32]> {
    let mut accounts = Vec::new();
    let mut seen = HashSet::new();
    for output in &transaction.output {
        let script = output.script_pubkey.as_bytes();
        if output.value.to_sat() == 0
            || script.len() != 34
            || (script[0] != 0x00 && script[0] != 0x6a)
            || script[1] != 0x20
        {
            continue;
        }
        let account: [u8; 32] = script[2..].try_into().unwrap();
        if seen.insert(account) {
            accounts.push(account);
        }
    }
    accounts
}

fn xor_hashes(hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut digest = [0; 32];
    for hash in hashes {
        for (output, byte) in digest.iter_mut().zip(hash) {
            *output ^= byte;
        }
    }
    digest
}

fn inventory_may_have_missing_records(
    remote_count: u32,
    remote_digest: [u8; 32],
    local_count: u32,
    local_digest: [u8; 32],
) -> bool {
    remote_count > local_count || (remote_count == local_count && remote_digest != local_digest)
}

fn should_advertise_bitcoin_inventory(account_open: bool, candidate: &BitcoinCandidate) -> bool {
    account_open || !candidate.account_announcement.is_empty()
}

fn next_bitcoin_inventory_page(
    accounts: &std::collections::BTreeSet<[u8; 32]>,
    cursor: Option<[u8; 32]>,
    limit: usize,
) -> Vec<[u8; 32]> {
    if limit == 0 || accounts.is_empty() {
        return Vec::new();
    }
    let ordered = accounts.iter().copied().collect::<Vec<_>>();
    let start = cursor
        .map(|last| ordered.partition_point(|account| *account <= last))
        .unwrap_or(0);
    ordered
        .iter()
        .skip(if start == ordered.len() { 0 } else { start })
        .take(limit)
        .copied()
        .collect()
}

fn next_txid_page(txids: &[[u8; 32]], cursor: Option<[u8; 32]>, limit: usize) -> Vec<[u8; 32]> {
    if limit == 0 || txids.is_empty() {
        return Vec::new();
    }
    let start = cursor
        .map(|last| txids.partition_point(|txid| *txid <= last))
        .unwrap_or(0);
    txids
        .iter()
        .skip(if start == txids.len() { 0 } else { start })
        .take(limit)
        .copied()
        .collect()
}

fn next_bitcoin_proof_page(
    mut proofs: Vec<rsnano_messages::BitcoinAccountInventoryProofId>,
    cursor: Option<([u8; 32], [u8; 32])>,
    limit: usize,
) -> Vec<rsnano_messages::BitcoinAccountInventoryProofId> {
    proofs.sort_unstable();
    proofs.dedup();
    if limit == 0 || proofs.is_empty() {
        return Vec::new();
    }
    let start = cursor
        .map(|last| proofs.partition_point(|proof| (proof.txid, proof.inclusion_hash) <= last))
        .unwrap_or(0);
    let start = if start == proofs.len() { 0 } else { start };
    (0..limit.min(proofs.len()))
        .map(|offset| proofs[(start + offset) % proofs.len()])
        .collect()
}

fn next_bitcoin_candidate_page(
    mut candidates: Vec<BitcoinCandidateKey>,
    cursor: Option<[u8; 32]>,
    limit: usize,
) -> Vec<BitcoinCandidateKey> {
    if limit == 0 || candidates.is_empty() {
        return Vec::new();
    }
    candidates.sort_by_key(|key| key.transaction_id);
    let candidate_count = candidates.len();
    let start = cursor
        .map(|last| candidates.partition_point(|key| key.transaction_id <= last))
        .unwrap_or(0);
    let start = if start == candidate_count { 0 } else { start };
    (0..limit.min(candidate_count))
        .map(|offset| candidates[(start + offset) % candidate_count])
        .collect()
}

fn next_bitcoin_account_scan_page(
    opened: &std::collections::BTreeSet<[u8; 32]>,
    watched: &std::collections::BTreeSet<[u8; 32]>,
    cursor: Option<[u8; 32]>,
    limit: usize,
) -> Vec<[u8; 32]> {
    let accounts = opened.union(watched).copied().collect();
    next_bitcoin_inventory_page(&accounts, cursor, limit)
}

fn enqueue_bitcoin_inventory_page(
    accounts: Vec<[u8; 32]>,
    initial_cursor: Option<[u8; 32]>,
    mut enqueue: impl FnMut([u8; 32]) -> bool,
) -> Option<[u8; 32]> {
    let mut cursor = initial_cursor;
    for account in accounts {
        if !enqueue(account) {
            break;
        }
        cursor = Some(account);
    }
    cursor
}

fn next_bitcoin_history_page(
    mut entries: Vec<fastcoin_bitcoin_spv::BitcoinAccountHistoryEntry>,
    cursor: Option<[u8; 32]>,
    limit: usize,
) -> (
    Vec<fastcoin_bitcoin_spv::BitcoinAccountHistoryEntry>,
    Option<[u8; 32]>,
) {
    if limit == 0 || entries.is_empty() {
        return (Vec::new(), None);
    }
    entries.sort_by_key(|entry| entry.txid.to_byte_array());
    if entries.len() <= limit {
        return (entries, None);
    }
    let start = cursor
        .map(|last| entries.partition_point(|entry| entry.txid.to_byte_array() <= last))
        .unwrap_or(0);
    if start == entries.len() {
        return next_bitcoin_history_page(entries, None, limit);
    }
    let page = entries
        .into_iter()
        .skip(start)
        .take(limit)
        .collect::<Vec<_>>();
    let next_cursor = page.last().map(|entry| entry.txid.to_byte_array());
    (page, next_cursor)
}

fn inventory_proof_identity(txid: [u8; 32], inclusion_hash: [u8; 32]) -> [u8; 32] {
    let mut hasher = Blake2bVar::new(32).unwrap();
    hasher.update(b"fastcoin bitcoin proof inventory");
    hasher.update(&txid);
    hasher.update(&inclusion_hash);
    let mut digest = [0; 32];
    hasher.finalize_variable(&mut digest).unwrap();
    digest
}

fn validate_inventory_announcement(
    bytes: &[u8],
    account: [u8; 32],
    work_thresholds: &WorkThresholds,
) -> bool {
    let mut reader = bytes;
    let Ok(block) = Block::deserialize(&mut reader) else {
        return false;
    };
    reader.is_empty()
        && matches!(&block, Block::State(state)
            if state.account().as_bytes() == &account
                && state.previous().is_zero()
                && state.representative().is_zero()
                && state.balance().is_zero()
                && state.link().is_zero()
                && state.verify_signature().is_ok())
        && work_thresholds.validate_entry_block(&block)
}

fn now_is_recent(instant: Instant, maximum_age: Duration) -> bool {
    Instant::now().saturating_duration_since(instant) < maximum_age
}

#[cfg(test)]
mod bitcoin_gossip_validation_tests {
    use super::*;

    #[test]
    fn account_inventory_announcement_requires_signed_null_state_and_matching_account() {
        let key = rsnano_types::PrivateKey::new();
        let block: Block = rsnano_types::StateBlockArgs {
            key: &key,
            previous: BlockHash::ZERO,
            representative: rsnano_types::PublicKey::ZERO,
            balance: rsnano_types::Amount::ZERO,
            link: rsnano_types::Link::ZERO,
            work: rsnano_types::WorkNonce::from(0),
        }
        .into();
        let account = *block.account_field().unwrap().as_bytes();
        let mut bytes = Vec::new();
        block.serialize(&mut bytes).unwrap();
        let thresholds = WorkThresholds::none();
        assert!(validate_inventory_announcement(
            &bytes,
            account,
            &thresholds
        ));
        assert!(!validate_inventory_announcement(
            &bytes,
            [0; 32],
            &thresholds
        ));

        let mut invalid_signature = bytes;
        invalid_signature[145] ^= 1;
        assert!(!validate_inventory_announcement(
            &invalid_signature,
            account,
            &thresholds
        ));
    }

    #[test]
    fn closed_accounts_are_advertised_only_when_they_have_a_signed_announcement() {
        let candidate_without_announcement = BitcoinCandidate {
            raw_transaction: vec![1],
            account_announcement: Vec::new(),
        };
        let candidate_with_announcement = BitcoinCandidate {
            raw_transaction: vec![1],
            account_announcement: vec![2],
        };

        assert!(should_advertise_bitcoin_inventory(
            true,
            &candidate_without_announcement
        ));
        assert!(!should_advertise_bitcoin_inventory(
            false,
            &candidate_without_announcement
        ));
        assert!(should_advertise_bitcoin_inventory(
            false,
            &candidate_with_announcement
        ));
    }

    #[test]
    fn candidate_transaction_account_extraction_matches_cpp_burn_scripts() {
        let account = [0x91; 32];
        let mut script = vec![0x00, 0x20];
        script.extend_from_slice(&account);
        let transaction = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: vec![
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(1),
                    script_pubkey: bitcoin::ScriptBuf::from_bytes(script.clone()),
                },
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(2),
                    script_pubkey: bitcoin::ScriptBuf::from_bytes(script),
                },
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(3),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                },
            ],
        };
        assert_eq!(bitcoin_accounts_from_outputs(&transaction), vec![account]);
    }
}

#[cfg(test)]
mod bitcoin_account_inventory_flow_tests {
    use super::*;
    use rsnano_store_lmdb::BitcoinOutpointKey;

    #[test]
    fn orphaned_zero_value_evidence_is_discarded_from_the_evidence_cache() {
        let account = [0x45; 32];
        let bitcoin_genesis = genesis_hash(BitcoinNetwork::Regtest).to_byte_array();
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
        let mut burn_script = vec![0x00, 0x20];
        burn_script.extend_from_slice(&account);
        let transaction = bitcoin::Transaction {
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
                script_pubkey: ScriptBuf::from_bytes(burn_script),
            }],
        };
        let txid = transaction.compute_txid();
        let evidence_key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: bitcoin_genesis,
            transaction_id: txid.to_byte_array(),
        };
        let evidence = fastcoin_bitcoin_spv::BitcoinEvidence {
            network: BitcoinNetwork::Regtest,
            transaction: fastcoin_bitcoin_spv::BitcoinTransaction {
                claimed_txid: txid,
                raw_transaction: serialize(&transaction),
            },
            merkle_proof: fastcoin_bitcoin_spv::MerkleProof {
                block_height: 0,
                block_hash: genesis_hash(BitcoinNetwork::Regtest),
                position: 0,
                branch: Vec::new(),
            },
        };
        let mut write = ledger.store.begin_write();
        ledger
            .store
            .bitcoin_spv
            .put_evidence(
                &mut write,
                evidence_key,
                &encode_candidate(&evidence).unwrap(),
            )
            .unwrap();
        write.commit();

        let processor = processor(
            ledger.clone(),
            verifier,
            Arc::new(Mutex::new(MessageSender::new_null())),
        );
        processor.tick_bitcoin_account_sync(&CancellationToken::new());
        let read = ledger.store.begin_read();
        assert_eq!(
            ledger
                .store
                .bitcoin_spv
                .get_evidence(&read, evidence_key)
                .unwrap(),
            None
        );
    }

    #[test]
    fn zero_value_account_candidates_are_discarded_from_the_inventory_cache() {
        let account = [0x44; 32];
        let bitcoin_genesis = genesis_hash(BitcoinNetwork::Regtest).to_byte_array();
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
        let mut burn_script = vec![0x00, 0x20];
        burn_script.extend_from_slice(&account);
        let transaction = bitcoin::Transaction {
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
                script_pubkey: ScriptBuf::from_bytes(burn_script),
            }],
        };
        let txid = transaction.compute_txid().to_byte_array();
        let key = BitcoinCandidateKey {
            bitcoin_genesis_hash: bitcoin_genesis,
            account,
            transaction_id: txid,
        };
        let mut write = ledger.store.begin_write();
        ledger
            .store
            .bitcoin_spv
            .put_candidate(
                &mut write,
                key,
                &BitcoinCandidate {
                    raw_transaction: serialize(&transaction),
                    account_announcement: Vec::new(),
                },
            )
            .unwrap();
        write.commit();

        let processor = processor(
            ledger.clone(),
            verifier,
            Arc::new(Mutex::new(MessageSender::new_null())),
        );
        assert!(
            processor
                .local_bitcoin_inventory(bitcoin_genesis, account)
                .0
                .is_empty()
        );
        let read = ledger.store.begin_read();
        assert_eq!(
            ledger.store.bitcoin_spv.get_candidate(&read, key).unwrap(),
            None
        );
    }

    #[test]
    fn inventory_reconciliation_is_directional_by_count_and_digest() {
        let local_digest = [0x11; 32];
        let different_digest = [0x22; 32];

        assert!(!inventory_may_have_missing_records(
            2,
            different_digest,
            3,
            local_digest
        ));
        assert!(inventory_may_have_missing_records(
            4,
            local_digest,
            3,
            local_digest
        ));
        assert!(inventory_may_have_missing_records(
            3,
            different_digest,
            3,
            local_digest
        ));
        assert!(!inventory_may_have_missing_records(
            3,
            local_digest,
            3,
            local_digest
        ));
    }

    #[test]
    fn claim_account_snapshot_is_shared_until_its_ttl_expires() {
        let now = Instant::now();
        let mut snapshot = BitcoinClaimAccountSnapshot::default();
        let mut rebuilds = 0;

        let first = snapshot.get_or_refresh(now, || {
            rebuilds += 1;
            [[1; 32]].into_iter().collect()
        });
        let second = snapshot.get_or_refresh(now + Duration::from_secs(30), || {
            rebuilds += 1;
            [[2; 32]].into_iter().collect()
        });
        let after_expiry = snapshot.get_or_refresh(now + BitcoinClaimAccountSnapshot::TTL, || {
            rebuilds += 1;
            [[3; 32]].into_iter().collect()
        });

        assert_eq!(first, [[1; 32]].into_iter().collect());
        assert_eq!(second, first);
        assert_eq!(after_expiry, [[3; 32]].into_iter().collect());
        assert_eq!(rebuilds, 2);
    }

    #[test]
    fn proof_response_cursor_rotates_after_the_first_bounded_page() {
        let proofs = (0..33)
            .map(|txid| rsnano_messages::BitcoinAccountInventoryProofId {
                txid: [txid; 32],
                inclusion_hash: [txid.wrapping_add(1); 32],
            })
            .collect::<Vec<_>>();
        let first = next_bitcoin_proof_page(proofs.clone(), None, 32);
        let second = next_bitcoin_proof_page(
            proofs,
            first.last().map(|proof| (proof.txid, proof.inclusion_hash)),
            32,
        );

        assert_eq!(first.len(), 32);
        assert_eq!(second.len(), 32);
        assert_eq!(second[0].txid, [32; 32]);
        assert!(second.iter().any(|proof| proof.txid == [0; 32]));
        assert_eq!(
            second.iter().find(|proof| proof.txid == [0; 32]),
            Some(&first[0])
        );
    }

    #[test]
    fn proof_response_pages_after_filtering_requester_known_proofs() {
        let proofs = (0..33)
            .map(|txid| rsnano_messages::BitcoinAccountInventoryProofId {
                txid: [txid; 32],
                inclusion_hash: [txid.wrapping_add(1); 32],
            })
            .collect::<Vec<_>>();
        let known = proofs[..32]
            .iter()
            .map(|proof| (proof.txid, proof.inclusion_hash))
            .collect::<HashSet<_>>();
        let eligible = proofs
            .into_iter()
            .filter(|proof| !known.contains(&(proof.txid, proof.inclusion_hash)))
            .collect();

        let page = next_bitcoin_proof_page(eligible, None, 32);

        assert_eq!(page.len(), 1);
        assert_eq!(page[0].txid, [32; 32]);
    }
    use async_trait::async_trait;
    use bitcoin::{
        Amount as BitcoinAmount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness, absolute,
        block, consensus::serialize, hashes::Hash, pow::CompactTarget, transaction,
    };
    use fastcoin_bitcoin_spv::{
        BitcoinAccountHistory, BitcoinAccountHistoryEntry, BitcoinEvidence,
        BitcoinEvidenceProvider, BitcoinNetwork, BitcoinProviderError, BitcoinSpvConfig,
        BitcoinTransaction, FailoverBitcoinProvider, MerkleProof, encode_candidate, genesis_hash,
    };
    use rsnano_network::ChannelMode;
    use rsnano_store_lmdb::{BitcoinCandidate, BitcoinCandidateKey};
    use rsnano_types::{PrivateKey, PublicKey, StateBlockArgs, WorkNonce};
    use std::{collections::BTreeSet, thread, time::Duration};

    fn processor(
        ledger: Arc<Ledger>,
        verifier: Arc<BitcoinSpvVerifier>,
        sender: Arc<Mutex<MessageSender>>,
    ) -> Arc<NetworkMessageProcessor> {
        processor_with_provider(ledger, verifier, None, sender)
    }

    fn processor_with_provider(
        ledger: Arc<Ledger>,
        verifier: Arc<BitcoinSpvVerifier>,
        provider_sync: Option<Arc<crate::bitcoin_provider_sync::BitcoinProviderSync>>,
        sender: Arc<Mutex<MessageSender>>,
    ) -> Arc<NetworkMessageProcessor> {
        Arc::new(NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(Network::new_null()).into(),
            NetworkFilter::default().into(),
            BlockProcessorQueue::new_null().into(),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::none(),
            ledger,
            Some(verifier),
            provider_sync,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            sender,
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        ))
    }

    struct FakeAccountHistoryProvider {
        header: [u8; 80],
        evidence: BitcoinEvidence,
        history: BitcoinAccountHistory,
        history_requests: Option<Arc<Mutex<Vec<[u8; 32]>>>>,
    }

    #[async_trait]
    impl BitcoinEvidenceProvider for FakeAccountHistoryProvider {
        async fn best_height(&self, _network: BitcoinNetwork) -> Result<u32, BitcoinProviderError> {
            Ok(1)
        }

        async fn fetch_evidence(
            &self,
            _network: BitcoinNetwork,
            _txid: bitcoin::Txid,
            _account_public_key: [u8; 32],
        ) -> Result<BitcoinEvidence, BitcoinProviderError> {
            Ok(self.evidence.clone())
        }

        async fn fetch_account_history(
            &self,
            _network: BitcoinNetwork,
            account_public_key: [u8; 32],
        ) -> Result<BitcoinAccountHistory, BitcoinProviderError> {
            if let Some(requests) = &self.history_requests {
                requests.lock().unwrap().push(account_public_key);
            }
            Ok(self.history.clone())
        }

        async fn fetch_headers(
            &self,
            _network: BitcoinNetwork,
            start_height: u32,
            count: u32,
        ) -> Result<Vec<[u8; 80]>, BitcoinProviderError> {
            if start_height == 1 && count == 1 {
                Ok(vec![self.header])
            } else {
                Err(BitcoinProviderError::OutOfRange(
                    "fake provider only has its first header".to_owned(),
                ))
            }
        }

        async fn fetch_header(
            &self,
            network: BitcoinNetwork,
            height: u32,
        ) -> Result<[u8; 80], BitcoinProviderError> {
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
            Ok(headers.remove(0))
        }
    }

    fn next_gossip_ack(
        sent: &rsnano_output_tracker::OutputTrackerMt<crate::transport::message_sender::SendEvent>,
        channel_id: ChannelId,
        kind: BitcoinGossipKind,
    ) -> AscPullAck {
        sent.output()
            .into_iter()
            .filter(|event| event.channel_id == channel_id)
            .find_map(|event| match event.message {
                Message::AscPullAck(ack) => match &ack.pull_type {
                    AscPullAckType::BitcoinGossip(payload)
                        if payload.evidence_records.iter().any(|record| {
                            BitcoinGossipChunk::decode(record).is_ok_and(|chunk| chunk.kind == kind)
                        }) =>
                    {
                        Some(ack)
                    }
                    _ => None,
                },
                _ => None,
            })
            .expect("expected Bitcoin account inventory gossip record")
    }

    #[test]
    fn inventory_pages_rotate_past_the_first_64_accounts() {
        let accounts = (0..65)
            .map(|index| {
                let mut account = [0; 32];
                account[31] = index;
                account
            })
            .collect::<BTreeSet<_>>();

        let first = next_bitcoin_inventory_page(&accounts, None, 64);
        let second = next_bitcoin_inventory_page(&accounts, first.last().copied(), 64);
        let third = next_bitcoin_inventory_page(&accounts, second.last().copied(), 64);

        assert_eq!(first.len(), 64);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0][31], 64);
        assert_eq!(third, first);
    }

    #[test]
    fn inventory_page_cursor_stops_at_backpressure_and_resumes_at_failed_account() {
        let accounts = (0..4)
            .map(|index| {
                let mut account = [0; 32];
                account[31] = index;
                account
            })
            .collect::<Vec<_>>();
        let mut accepted = Vec::new();
        let cursor = enqueue_bitcoin_inventory_page(accounts.clone(), None, |account| {
            if accepted.len() == 1 {
                return false;
            }
            accepted.push(account);
            true
        });
        assert_eq!(accepted, accounts[..1]);
        assert_eq!(cursor, Some(accounts[0]));

        let remaining = accounts.into_iter().skip(1).collect::<Vec<_>>();
        let resumed = enqueue_bitcoin_inventory_page(remaining.clone(), cursor, |_| true);
        assert_eq!(resumed, remaining.last().copied());
    }

    #[test]
    fn candidate_response_pages_rotate_after_the_64_record_budget() {
        let candidates = (0..130)
            .map(|index| BitcoinCandidateKey {
                bitcoin_genesis_hash: [0; 32],
                account: [1; 32],
                transaction_id: [index; 32],
            })
            .collect::<Vec<_>>();
        let first = next_bitcoin_candidate_page(candidates.clone(), None, 64);
        let second = next_bitcoin_candidate_page(
            candidates.clone(),
            first.last().map(|key| key.transaction_id),
            64,
        );
        let third = next_bitcoin_candidate_page(
            candidates.clone(),
            second.last().map(|key| key.transaction_id),
            64,
        );

        assert_eq!(first.len(), 64);
        assert_eq!(second.len(), 64);
        assert_eq!(third.len(), 64);
        assert_eq!(first[0].transaction_id, [0; 32]);
        assert_eq!(second[0].transaction_id, [64; 32]);
        assert_eq!(third[0].transaction_id, [128; 32]);
    }

    #[test]
    fn inventory_summaries_rotate_candidate_sets_above_the_protocol_limit() {
        let txids = (0u16..1_200)
            .map(|index| {
                let mut txid = [0; 32];
                txid[30..].copy_from_slice(&index.to_be_bytes());
                txid
            })
            .collect::<Vec<_>>();
        let first = next_txid_page(
            &txids,
            None,
            rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES,
        );
        let second = next_txid_page(
            &txids,
            first.last().copied(),
            rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES,
        );

        assert_eq!(first.len(), 1_000);
        assert_eq!(second.len(), 200);
        assert_eq!(first[0], txids[0]);
        assert_eq!(second[0], txids[1_000]);
        let request = BitcoinAccountInventoryRequest {
            account: [7; 32],
            requester_open: true,
            candidate_txids: first,
            proofs: Vec::new(),
        };
        assert_eq!(
            BitcoinAccountInventoryRequest::decode(&request.encode().unwrap())
                .unwrap()
                .candidate_txids
                .len(),
            rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES
        );
    }

    #[test]
    fn short_inventory_tail_is_requested_after_matching_full_page() {
        use rsnano_types::AccountInfo;

        let key = PrivateKey::from(9334);
        let account = *key.account().as_bytes();
        let genesis = genesis_hash(BitcoinNetwork::Regtest).to_byte_array();
        let ledger = Arc::new(
            Ledger::new_null_builder()
                .network(rsnano_types::NetworkType::FastcoinTestNetwork)
                .account_info(&key.account(), &AccountInfo::new_test_instance())
                .finish(),
        );
        let mut script = vec![0x00, 0x20];
        script.extend_from_slice(&account);
        let mut write = ledger.store.begin_write();
        for index in 0..rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES as u32 {
            let transaction = bitcoin::Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::from_consensus(index),
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: BitcoinAmount::from_sat(u64::from(index) + 1),
                    script_pubkey: ScriptBuf::from_bytes(script.clone()),
                }],
            };
            let txid = transaction.compute_txid().to_byte_array();
            ledger
                .store
                .bitcoin_spv
                .put_candidate(
                    &mut write,
                    BitcoinCandidateKey {
                        bitcoin_genesis_hash: genesis,
                        account,
                        transaction_id: txid,
                    },
                    &BitcoinCandidate {
                        raw_transaction: serialize(&transaction),
                        account_announcement: Vec::new(),
                    },
                )
                .unwrap();
        }
        write.commit();

        let sender = Arc::new(Mutex::new(MessageSender::new_null()));
        let sent = sender.lock().unwrap().track();
        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
        let processor = processor(ledger, verifier, sender);
        let channel = Arc::new(Channel::new_test_instance());
        channel.set_mode(ChannelMode::Established);
        channel.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_INVENTORY);
        let local_txids = processor.local_bitcoin_inventory(genesis, account).0;
        let local_first_page = next_txid_page(
            &local_txids,
            None,
            rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES,
        );
        let matching_full_page_summary = BitcoinAccountInventorySummary {
            account,
            fastcoin_height: 0,
            candidate_count: local_first_page.len() as u32,
            candidate_digest: xor_hashes(&local_first_page),
            proof_count: 0,
            proof_digest: [0; 32],
        }
        .encode()
        .unwrap();
        let matching_full_page_records = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountInventory,
            genesis,
            [0; 32],
            [9; 32],
            [0; 32],
            &matching_full_page_summary,
        )
        .unwrap();
        processor.process_bitcoin_gossip_ack(
            AscPullAck {
                id: 0,
                pull_type: AscPullAckType::BitcoinGossip(BlocksRandomEvidencePayload {
                    blocks: Default::default(),
                    evidence_records: matching_full_page_records,
                }),
            },
            &channel,
        );
        assert!(sent.output().is_empty());

        let remote_tail_summary = BitcoinAccountInventorySummary {
            account,
            fastcoin_height: 0,
            candidate_count: 1,
            candidate_digest: [0x55; 32],
            proof_count: 0,
            proof_digest: [0; 32],
        }
        .encode()
        .unwrap();
        let records = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountInventory,
            genesis,
            [0; 32],
            [9; 32],
            [0; 32],
            &remote_tail_summary,
        )
        .unwrap();
        channel.close();
        processor.process_bitcoin_gossip_ack(
            AscPullAck {
                id: 0,
                pull_type: AscPullAckType::BitcoinGossip(BlocksRandomEvidencePayload {
                    blocks: Default::default(),
                    evidence_records: records.clone(),
                }),
            },
            &channel,
        );
        sent.clear();

        let channel = Arc::new(Channel::new_test_instance_with_id(channel.channel_id()));
        channel.set_mode(ChannelMode::Established);
        channel.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_INVENTORY);
        processor.process_bitcoin_gossip_ack(
            AscPullAck {
                id: 0,
                pull_type: AscPullAckType::BitcoinGossip(BlocksRandomEvidencePayload {
                    blocks: Default::default(),
                    evidence_records: records,
                }),
            },
            &channel,
        );

        let request = next_gossip_ack(
            &sent,
            channel.channel_id(),
            BitcoinGossipKind::AccountInventoryRequest,
        );
        let AscPullAckType::BitcoinGossip(payload) = request.pull_type else {
            panic!("expected inventory request payload")
        };
        let chunk = BitcoinGossipChunk::decode(&payload.evidence_records[0]).unwrap();
        let decoded = BitcoinAccountInventoryRequest::decode(&chunk.data).unwrap();
        assert_eq!(
            decoded.candidate_txids.len(),
            rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES
        );

        let extra_transaction = bitcoin::Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::from_consensus(10_001),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: BitcoinAmount::from_sat(10_002),
                script_pubkey: ScriptBuf::from_bytes(script),
            }],
        };
        let extra_txid = extra_transaction.compute_txid().to_byte_array();
        let mut write = processor.ledger.store.begin_write();
        processor
            .ledger
            .store
            .bitcoin_spv
            .put_candidate(
                &mut write,
                BitcoinCandidateKey {
                    bitcoin_genesis_hash: genesis,
                    account,
                    transaction_id: extra_txid,
                },
                &BitcoinCandidate {
                    raw_transaction: serialize(&extra_transaction),
                    account_announcement: Vec::new(),
                },
            )
            .unwrap();
        write.commit();

        let updated_local_txids = processor.local_bitcoin_inventory(genesis, account).0;
        assert_eq!(updated_local_txids.len(), 1_001);
        let updated_local_page = next_txid_page(
            &updated_local_txids,
            None,
            rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES,
        );
        let mut different_digest = xor_hashes(&updated_local_page);
        different_digest[0] ^= 1;
        let larger_local_summary = BitcoinAccountInventorySummary {
            account,
            fastcoin_height: 0,
            candidate_count: rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES as u32,
            candidate_digest: different_digest,
            proof_count: 0,
            proof_digest: [0; 32],
        }
        .encode()
        .unwrap();
        let larger_local_records = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountInventory,
            genesis,
            [0; 32],
            [10; 32],
            [0; 32],
            &larger_local_summary,
        )
        .unwrap();
        channel.close();
        processor.process_bitcoin_gossip_ack(
            AscPullAck {
                id: 0,
                pull_type: AscPullAckType::BitcoinGossip(BlocksRandomEvidencePayload {
                    blocks: Default::default(),
                    evidence_records: larger_local_records.clone(),
                }),
            },
            &channel,
        );
        sent.clear();

        let channel = Arc::new(Channel::new_test_instance_with_id(channel.channel_id()));
        channel.set_mode(ChannelMode::Established);
        channel.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_INVENTORY);
        processor.process_bitcoin_gossip_ack(
            AscPullAck {
                id: 0,
                pull_type: AscPullAckType::BitcoinGossip(BlocksRandomEvidencePayload {
                    blocks: Default::default(),
                    evidence_records: larger_local_records,
                }),
            },
            &channel,
        );
        let request = next_gossip_ack(
            &sent,
            channel.channel_id(),
            BitcoinGossipKind::AccountInventoryRequest,
        );
        let AscPullAckType::BitcoinGossip(payload) = request.pull_type else {
            panic!("expected inventory request payload")
        };
        let chunk = BitcoinGossipChunk::decode(&payload.evidence_records[0]).unwrap();
        let decoded = BitcoinAccountInventoryRequest::decode(&chunk.data).unwrap();
        assert_eq!(
            decoded.candidate_txids.len(),
            rsnano_messages::MAX_ACCOUNT_INVENTORY_CANDIDATES
        );
    }

    #[test]
    fn account_history_pages_cover_more_than_one_provider_batch() {
        let history = (0u8..20)
            .map(|index| BitcoinAccountHistoryEntry {
                txid: bitcoin::Txid::from_byte_array([index; 32]),
                height: i32::from(index),
                raw_transaction: None,
            })
            .collect::<Vec<_>>();
        let (first, cursor) = next_bitcoin_history_page(history.clone(), None, 16);
        let (second, next_cursor) = next_bitcoin_history_page(history.clone(), cursor, 16);
        let (third, _) = next_bitcoin_history_page(history, next_cursor, 16);

        assert_eq!(first.len(), 16);
        assert_eq!(second.len(), 4);
        assert_eq!(third.len(), 16);
        assert_eq!(first[0].txid, bitcoin::Txid::from_byte_array([0; 32]));
        assert_eq!(second[0].txid, bitcoin::Txid::from_byte_array([16; 32]));
        assert_eq!(third, first);
    }

    #[test]
    fn provider_scan_pages_include_open_and_watched_accounts_across_ticks() {
        let opened = (0..18)
            .map(|index| {
                let mut account = [0; 32];
                account[31] = index;
                account
            })
            .collect::<BTreeSet<_>>();
        let watched = (18..35)
            .map(|index| {
                let mut account = [0; 32];
                account[31] = index;
                account
            })
            .collect::<BTreeSet<_>>();

        let first = next_bitcoin_account_scan_page(&opened, &watched, None, 16);
        let second = next_bitcoin_account_scan_page(&opened, &watched, first.last().copied(), 16);
        let third = next_bitcoin_account_scan_page(&opened, &watched, second.last().copied(), 16);

        assert_eq!(first.len(), 16);
        assert_eq!(second.len(), 16);
        assert_eq!(third.len(), 3);
        assert!(first.iter().all(|account| account[31] < 18));
        assert!(second.iter().any(|account| account[31] >= 18));
        assert!(third.iter().any(|account| account[31] == 34));
    }

    #[tokio::test]
    async fn periodic_provider_scan_fetches_and_caches_open_account_evidence() {
        use rsnano_types::AccountInfo;

        let key = PrivateKey::from(9332);
        let account = *key.account().as_bytes();
        let config = BitcoinSpvConfig {
            network: BitcoinNetwork::Regtest,
            minimum_confirmations: 1,
            provider_endpoints: Vec::new(),
            discover_providers: false,
            use_discovered_providers_for_evidence: false,
        };
        let verifier = Arc::new(BitcoinSpvVerifier::new(config.clone()).unwrap());
        let mut script = vec![0x00, 0x20];
        script.extend_from_slice(&account);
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
                value: BitcoinAmount::from_sat(9876),
                script_pubkey: ScriptBuf::from_bytes(script),
            }],
        };
        let txid = transaction.compute_txid();
        let raw_transaction = serialize(&transaction);
        let mut header = block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: verifier.genesis_hash(),
            merkle_root: bitcoin::TxMerkleNode::from_byte_array(txid.to_byte_array()),
            time: 1_296_688_603,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        loop {
            match verifier.accept_typed_header(&header, 2_000_000_000) {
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
                raw_transaction: raw_transaction.clone(),
            },
            merkle_proof: MerkleProof {
                block_height: 1,
                block_hash: header.block_hash(),
                position: 0,
                branch: Vec::new(),
            },
        };
        let history = BitcoinAccountHistory {
            transactions: vec![BitcoinAccountHistoryEntry {
                txid,
                height: 1,
                raw_transaction: Some(raw_transaction),
            }],
            p2wsh_history_complete: true,
            op_return_history_complete: true,
            raw_transactions_complete: true,
            truncated: false,
        };
        let history_requests = Arc::new(Mutex::new(Vec::new()));
        let provider = Arc::new(FailoverBitcoinProvider::new(vec![Arc::new(
            FakeAccountHistoryProvider {
                header: serialize(&header).try_into().unwrap(),
                evidence,
                history,
                history_requests: Some(history_requests.clone()),
            },
        )]));
        let watched_key = PrivateKey::from(9333);
        let watched_account = *watched_key.account().as_bytes();
        let announcement: Block = StateBlockArgs {
            key: &watched_key,
            previous: BlockHash::ZERO,
            representative: PublicKey::ZERO,
            balance: rsnano_types::Amount::ZERO,
            link: rsnano_types::Link::ZERO,
            work: WorkNonce::from(0),
        }
        .into();
        let mut announcement_bytes = Vec::new();
        announcement.serialize(&mut announcement_bytes).unwrap();
        let ledger = Arc::new(
            Ledger::new_null_builder()
                .network(rsnano_types::NetworkType::FastcoinTestNetwork)
                .account_info(&key.account(), &AccountInfo::new_test_instance())
                .finish(),
        );
        let mut write = ledger.store.begin_write();
        ledger
            .store
            .bitcoin_spv
            .put_candidate(
                &mut write,
                BitcoinCandidateKey {
                    bitcoin_genesis_hash: genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
                    account: watched_account,
                    transaction_id: txid.to_byte_array(),
                },
                &BitcoinCandidate {
                    raw_transaction: serialize(&transaction),
                    account_announcement: announcement_bytes,
                },
            )
            .unwrap();
        write.commit();
        let provider_sync = Arc::new(
            crate::bitcoin_provider_sync::BitcoinProviderSync::new_with_provider_for_test(
                &config,
                verifier.clone(),
                ledger.clone(),
                Arc::new(Mutex::new(())),
                UncheckedBlockReenqueuer::new_null(),
                provider,
            ),
        );
        provider_sync.start(&tokio::runtime::Handle::current());
        let processor = processor_with_provider(
            ledger.clone(),
            verifier.clone(),
            Some(provider_sync.clone()),
            Arc::new(Mutex::new(MessageSender::new_null())),
        );

        processor.scan_bitcoin_accounts();

        let evidence_key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
            transaction_id: txid.to_byte_array(),
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let read = ledger.store.begin_read();
            if ledger
                .store
                .bitcoin_spv
                .get_evidence(&read, evidence_key)
                .unwrap()
                .is_some()
                && history_requests.lock().unwrap().contains(&watched_account)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "provider scan did not cache evidence"
            );
            thread::sleep(Duration::from_millis(10));
        }
        provider_sync.stop();
    }

    #[test]
    fn unopened_account_inventory_request_retrieves_signed_candidate() {
        let key = PrivateKey::from(9331);
        let account = key.account();
        let account_bytes = *account.as_bytes();
        let genesis = genesis_hash(BitcoinNetwork::Regtest).to_byte_array();
        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );

        let announcement: Block = StateBlockArgs {
            key: &key,
            previous: BlockHash::ZERO,
            representative: PublicKey::ZERO,
            balance: rsnano_types::Amount::ZERO,
            link: rsnano_types::Link::ZERO,
            work: WorkNonce::from(0),
        }
        .into();
        let mut announcement_bytes = Vec::new();
        announcement.serialize(&mut announcement_bytes).unwrap();

        let mut script = vec![0x00, 0x20];
        script.extend_from_slice(&account_bytes);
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
                value: BitcoinAmount::from_sat(1234),
                script_pubkey: ScriptBuf::from_bytes(script),
            }],
        };
        let txid = transaction.compute_txid();
        let raw_transaction = serialize(&transaction);

        let mut header = block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: verifier.genesis_hash(),
            merkle_root: bitcoin::TxMerkleNode::from_byte_array(txid.to_byte_array()),
            time: 1_296_688_603,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        loop {
            match verifier.accept_typed_header(&header, 2_000_000_000) {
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
                raw_transaction: raw_transaction.clone(),
            },
            merkle_proof: MerkleProof {
                block_height: 1,
                block_hash: header.block_hash(),
                position: 0,
                branch: Vec::new(),
            },
        };
        let evidence_key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: genesis,
            transaction_id: txid.to_byte_array(),
        };

        let claim_block: Block = rsnano_types::StateBlockArgs {
            key: &key,
            previous: BlockHash::ZERO,
            representative: rsnano_types::PublicKey::ZERO,
            balance: rsnano_types::Amount::raw(1234u128 * fastcoin_bitcoin_spv::SATOSHI_RAW),
            link: rsnano_types::Link::from_bytes(link_bytes_from_txid(txid)),
            work: rsnano_types::WorkNonce::from(0),
        }
        .into();
        let saved_claim = rsnano_types::SavedBlock::new_test_instance_with(claim_block.clone());
        let mut account_info = rsnano_types::AccountInfo::new_test_instance();
        account_info.head = claim_block.hash();
        account_info.open_block = claim_block.hash();
        account_info.balance =
            rsnano_types::Amount::raw(1234u128 * fastcoin_bitcoin_spv::SATOSHI_RAW);
        let source_ledger = Arc::new(
            Ledger::new_null_builder()
                .network(rsnano_types::NetworkType::FastcoinTestNetwork)
                .block(&saved_claim)
                .account_info(&account.into(), &account_info)
                .finish(),
        );
        let candidate_key = BitcoinCandidateKey {
            bitcoin_genesis_hash: genesis,
            account: account_bytes,
            transaction_id: txid.to_byte_array(),
        };
        let mut write = source_ledger.store.begin_write();
        source_ledger
            .store
            .bitcoin_spv
            .put_candidate(
                &mut write,
                candidate_key,
                &BitcoinCandidate {
                    raw_transaction: raw_transaction.clone(),
                    account_announcement: announcement_bytes.clone(),
                },
            )
            .unwrap();
        source_ledger
            .store
            .bitcoin_spv
            .put_evidence(
                &mut write,
                evidence_key,
                &encode_candidate(&evidence).unwrap(),
            )
            .unwrap();
        source_ledger
            .store
            .bitcoin_spv
            .put_claim_evidence(
                &mut write,
                claim_block.hash().as_bytes(),
                &encode_candidate(&evidence).unwrap(),
            )
            .unwrap();
        source_ledger
            .store
            .bitcoin_spv
            .insert_claim_for_outpoint(
                &mut write,
                BitcoinOutpointKey {
                    bitcoin_genesis_hash: genesis,
                    transaction_id: txid.to_byte_array(),
                    output_index: 0,
                },
                claim_block.hash().as_bytes(),
            )
            .unwrap();
        write.commit();
        let mut write = source_ledger.store.begin_write();
        source_ledger
            .store
            .bitcoin_spv
            .delete_evidence(&mut write, evidence_key)
            .unwrap();
        write.commit();

        let receiver_ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
        let source_sender = Arc::new(Mutex::new(MessageSender::new_null()));
        let source_sent = source_sender.lock().unwrap().track();
        let receiver_sender = Arc::new(Mutex::new(MessageSender::new_null()));
        let receiver_sent = receiver_sender.lock().unwrap().track();
        let source = processor(source_ledger.clone(), verifier.clone(), source_sender);
        let receiver = processor(receiver_ledger.clone(), verifier.clone(), receiver_sender);
        let source_channel = Arc::new(Channel::new_test_instance());
        source_channel.set_mode(ChannelMode::Established);
        source_channel.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_INVENTORY);
        let receiver_channel = Arc::new(Channel::new_test_instance());
        receiver_channel.set_mode(ChannelMode::Established);
        receiver_channel.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_INVENTORY);

        source.announce_bitcoin_inventory_to_peer(&source_channel);
        let summary = next_gossip_ack(
            &source_sent,
            source_channel.channel_id(),
            BitcoinGossipKind::AccountInventory,
        );
        match &summary.pull_type {
            AscPullAckType::BitcoinGossip(payload) => {
                let chunk = payload
                    .evidence_records
                    .iter()
                    .find_map(|record| BitcoinGossipChunk::decode(record).ok())
                    .unwrap();
                assert_eq!(
                    BitcoinAccountInventorySummary::decode(&chunk.data)
                        .unwrap()
                        .proof_count,
                    1
                );
            }
            other => panic!("unexpected inventory response: {other:?}"),
        }
        assert!(receiver.process_bitcoin_gossip_ack(summary, &receiver_channel));

        let request = next_gossip_ack(
            &receiver_sent,
            receiver_channel.channel_id(),
            BitcoinGossipKind::AccountInventoryRequest,
        );
        assert!(source.process_bitcoin_gossip_ack(request, &source_channel));

        let response = next_gossip_ack(
            &source_sent,
            source_channel.channel_id(),
            BitcoinGossipKind::AccountInventoryCandidate,
        );
        assert!(receiver.process_bitcoin_gossip_ack(response, &receiver_channel));

        let proof = next_gossip_ack(
            &source_sent,
            source_channel.channel_id(),
            BitcoinGossipKind::AccountInventoryProof,
        );
        assert!(receiver.process_bitcoin_gossip_ack(proof, &receiver_channel));

        let read = receiver_ledger.store.begin_read();
        let received = receiver_ledger
            .store
            .bitcoin_spv
            .get_candidate(&read, candidate_key)
            .unwrap()
            .unwrap();
        assert_eq!(received.raw_transaction, raw_transaction);
        assert_eq!(received.account_announcement, announcement_bytes);
        assert!(
            receiver_ledger
                .store
                .bitcoin_spv
                .get_evidence(&read, evidence_key)
                .unwrap()
                .is_some()
        );

        // With both replaceable rows removed, the claim's account still gets
        // advertised and the archived proof is served to a fresh peer.
        let mut write = source_ledger.store.begin_write();
        source_ledger
            .store
            .bitcoin_spv
            .delete_candidate(&mut write, candidate_key)
            .unwrap();
        write.commit();
        let read = source_ledger.store.begin_read();
        assert_eq!(
            source_ledger
                .store
                .bitcoin_spv
                .get_candidate(&read, candidate_key)
                .unwrap(),
            None
        );
        drop(read);
        let archive_channel = Arc::new(Channel::new_test_instance_with_id(43));
        archive_channel.set_mode(ChannelMode::Established);
        archive_channel.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_INVENTORY);
        let archive_receiver_sender = Arc::new(Mutex::new(MessageSender::new_null()));
        let archive_receiver_sent = archive_receiver_sender.lock().unwrap().track();
        let mut write = receiver_ledger.store.begin_write();
        receiver_ledger
            .store
            .bitcoin_spv
            .delete_evidence(&mut write, evidence_key)
            .unwrap();
        write.commit();
        let archive_receiver = processor(
            receiver_ledger.clone(),
            verifier.clone(),
            archive_receiver_sender,
        );
        let archive_receiver_channel = Arc::new(Channel::new_test_instance_with_id(44));
        archive_receiver_channel.set_mode(ChannelMode::Established);
        archive_receiver_channel.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_INVENTORY);
        source.announce_bitcoin_inventory_to_peer(&archive_channel);
        let archived_summary = next_gossip_ack(
            &source_sent,
            archive_channel.channel_id(),
            BitcoinGossipKind::AccountInventory,
        );
        match &archived_summary.pull_type {
            AscPullAckType::BitcoinGossip(payload) => {
                let chunk = payload
                    .evidence_records
                    .iter()
                    .find_map(|record| BitcoinGossipChunk::decode(record).ok())
                    .unwrap();
                let summary = BitcoinAccountInventorySummary::decode(&chunk.data).unwrap();
                assert_eq!(summary.candidate_count, 0);
                assert_eq!(summary.proof_count, 1);
            }
            other => panic!("unexpected archive inventory response: {other:?}"),
        }
        assert!(
            archive_receiver
                .process_bitcoin_gossip_ack(archived_summary, &archive_receiver_channel)
        );
        let archived_request = next_gossip_ack(
            &archive_receiver_sent,
            archive_receiver_channel.channel_id(),
            BitcoinGossipKind::AccountInventoryRequest,
        );
        let mut invalid_cached_evidence = evidence.clone();
        invalid_cached_evidence.merkle_proof.branch.push([0xff; 32]);
        let mut write = source_ledger.store.begin_write();
        source_ledger
            .store
            .bitcoin_spv
            .put_evidence(
                &mut write,
                evidence_key,
                &encode_candidate(&invalid_cached_evidence).unwrap(),
            )
            .unwrap();
        write.commit();
        assert!(source.process_bitcoin_gossip_ack(archived_request, &archive_channel));
        let archived_proof = next_gossip_ack(
            &source_sent,
            archive_channel.channel_id(),
            BitcoinGossipKind::AccountInventoryProof,
        );
        assert!(
            archive_receiver.process_bitcoin_gossip_ack(archived_proof, &archive_receiver_channel)
        );
        let read = archive_receiver.ledger.store.begin_read();
        assert!(
            archive_receiver
                .ledger
                .store
                .bitcoin_spv
                .get_evidence(&read, evidence_key)
                .unwrap()
                .is_some()
        );

        let evidence_only_ledger = Arc::new(
            Ledger::new_null_builder()
                .network(rsnano_types::NetworkType::FastcoinTestNetwork)
                .account_info(
                    &account.into(),
                    &rsnano_types::AccountInfo::new_test_instance(),
                )
                .finish(),
        );
        let evidence_only = processor(
            evidence_only_ledger,
            verifier.clone(),
            Arc::new(Mutex::new(MessageSender::new_null())),
        );
        assert!(
            evidence_only
                .local_bitcoin_inventory(genesis, account_bytes)
                .1
                .is_empty()
        );
        evidence_only
            .persist_bitcoin_evidence_candidate(&evidence, None)
            .unwrap();
        let (_, evidence_only_proofs) =
            evidence_only.local_bitcoin_inventory(genesis, account_bytes);
        assert!(
            evidence_only_proofs
                .iter()
                .any(|proof| proof.txid == txid.to_byte_array())
        );
    }
}

#[cfg(test)]
mod mixed_block_and_bitcoin_request_tests {
    use super::*;
    use bitcoin::{
        Amount as BitcoinAmount, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode, TxOut, Witness,
        absolute, block, consensus::serialize, hashes::Hash, pow::CompactTarget, transaction,
    };
    use fastcoin_bitcoin_spv::{
        BitcoinNetwork, BitcoinSpvConfig, BitcoinTransaction, encode_candidate,
        link_bytes_from_txid,
    };
    use rsnano_network::ChannelMode;
    use rsnano_store_lmdb::{BitcoinEvidenceKey, BitcoinOutpointKey};
    use rsnano_types::SavedBlock;

    #[test]
    fn mixed_random_request_preserves_legacy_blocks_and_adds_evidence_only_for_capable_peers() {
        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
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
                value: BitcoinAmount::from_sat(1),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51; 70_000]),
            }],
        };
        let txid = transaction.compute_txid();
        let bitcoin_genesis = genesis_hash(BitcoinNetwork::Regtest).to_byte_array();
        let mut header = block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: verifier.genesis_hash(),
            merkle_root: TxMerkleNode::from_byte_array(txid.to_byte_array()),
            time: 1_296_688_603,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        loop {
            match verifier.accept_typed_header(&header, 2_000_000_000) {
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
            merkle_proof: fastcoin_bitcoin_spv::MerkleProof {
                block_height: 1,
                block_hash: header.block_hash(),
                position: 0,
                branch: Vec::new(),
            },
        };
        let evidence_key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: bitcoin_genesis,
            transaction_id: txid.to_byte_array(),
        };
        let saved_block = SavedBlock::new_test_instance();
        let fastcoin_hash = saved_block.hash();
        let bitcoin_link = BlockHash::from_bytes(link_bytes_from_txid(txid));
        let ledger = Arc::new(
            Ledger::new_null_builder()
                .network(rsnano_types::NetworkType::FastcoinTestNetwork)
                .block(&saved_block)
                .finish(),
        );
        let mut write = ledger.store.begin_write();
        let evidence_payload = encode_candidate(&evidence).unwrap();
        ledger
            .store
            .bitcoin_spv
            .put_evidence(&mut write, evidence_key, &evidence_payload)
            .unwrap();
        ledger
            .store
            .bitcoin_spv
            .put_claim_evidence(&mut write, fastcoin_hash.as_bytes(), &evidence_payload)
            .unwrap();
        ledger
            .store
            .bitcoin_spv
            .insert_claim_for_outpoint(
                &mut write,
                BitcoinOutpointKey {
                    bitcoin_genesis_hash: bitcoin_genesis,
                    transaction_id: txid.to_byte_array(),
                    output_index: 0,
                },
                fastcoin_hash.as_bytes(),
            )
            .unwrap();
        write.commit();
        let mut write = ledger.store.begin_write();
        ledger
            .store
            .bitcoin_spv
            .delete_evidence(&mut write, evidence_key)
            .unwrap();
        write.commit();

        let serve = |capabilities| {
            let sender = Arc::new(Mutex::new(MessageSender::new_null()));
            let sent = sender.lock().unwrap().track();
            let processor = NetworkMessageProcessor::new(
                Stats::default().into(),
                RwLock::new(Network::new_null()).into(),
                NetworkFilter::default().into(),
                BlockProcessorQueue::new_null().into(),
                Mutex::new(WalletRepresentatives::new_null()).into(),
                RequestAggregator::new_null().into(),
                VoteProcessorQueue::new_null().into(),
                Telemetry::new_null().into(),
                BootstrapResponder::new_null().into(),
                Bootstrapper::new_null().into(),
                WorkThresholds::none(),
                ledger.clone(),
                Some(verifier.clone()),
                None,
                UncheckedBlockReenqueuer::new_null(),
                Arc::new(Mutex::new(())),
                sender,
                #[cfg(feature = "ledger_snapshots")]
                LedgerSnapshots::new_null().into(),
            );
            let channel = Arc::new(Channel::new_test_instance());
            channel.set_mode(ChannelMode::Established);
            channel.set_remote_capabilities(capabilities);
            if capabilities & CAPABILITY_BITCOIN_EVIDENCE_PAGES != 0 {
                let request = BitcoinEvidencePageReq {
                    genesis: bitcoin_genesis,
                    txid: txid.to_byte_array(),
                    inclusion: [0; 32],
                    offset: 0,
                };
                processor.serve_bitcoin_evidence_page(78, request, &channel);
                processor.serve_bitcoin_evidence_page(
                    78,
                    BitcoinEvidencePageReq {
                        inclusion: header.block_hash().to_byte_array(),
                        offset: BITCOIN_EVIDENCE_PAGE_SIZE as u32,
                        ..request
                    },
                    &channel,
                );
                let mut pages = Vec::new();
                for event in sent.output() {
                    if let Message::AscPullAck(AscPullAck {
                        id: 78,
                        pull_type: AscPullAckType::BitcoinEvidencePage(payload),
                    }) = event.message
                    {
                        pages.push(payload.evidence_records.into_iter().next().unwrap());
                    }
                }
                assert_eq!(pages.len(), 2);
                let first = BitcoinGossipChunk::decode(&pages[0]).unwrap();
                let second = BitcoinGossipChunk::decode(&pages[1]).unwrap();
                assert_eq!(first.offset, 0);
                assert_eq!(second.offset as usize, BITCOIN_EVIDENCE_PAGE_SIZE);
                assert_eq!(first.block_hash, header.block_hash().to_byte_array());
                let body = [first.data, second.data].concat();
                assert_eq!(
                    body,
                    fastcoin_bitcoin_spv::encode_peer_candidate(&evidence).unwrap()
                );
                sent.clear();
            }
            processor.serve_random_blocks_or_evidence(
                77,
                BlocksRandomReqPayload {
                    hashes: vec![fastcoin_hash, bitcoin_link],
                },
                &channel,
            );
            sent.output()
                .into_iter()
                .find_map(|event| match event.message {
                    Message::AscPullAck(ack) => Some(ack),
                    _ => None,
                })
                .expect("random-block response should be sent")
        };

        let legacy = serve(0);
        assert_eq!(legacy.id, 77);
        match legacy.pull_type {
            AscPullAckType::BlocksRandom(payload) => {
                assert_eq!(payload.blocks().len(), 1);
                assert_eq!(payload.blocks()[0].hash(), fastcoin_hash);
            }
            other => panic!("legacy peer received unexpected response: {other:?}"),
        }

        let capable = serve(CAPABILITY_BITCOIN_EVIDENCE_PAGES);
        assert_eq!(capable.id, 77);
        match capable.pull_type {
            AscPullAckType::BlocksRandom(payload) => {
                assert_eq!(payload.blocks().len(), 1);
                assert_eq!(payload.blocks()[0].hash(), fastcoin_hash);
            }
            other => panic!("capable peer received unexpected response: {other:?}"),
        }
    }
}

pub(crate) struct BitcoinAccountSyncTicker(pub Arc<NetworkMessageProcessor>);

impl Tickable for BitcoinAccountSyncTicker {
    fn tick(&mut self, cancel_token: &CancellationToken) {
        self.0.tick_bitcoin_account_sync(cancel_token);
    }
}

impl BitcoinEvidenceRequester for NetworkMessageProcessor {
    fn request_evidence(&self, txid: [u8; 32], account_public_key: [u8; 32]) {
        self.request_automatic_claim_evidence(txid, account_public_key);
    }
}

#[cfg(test)]
mod automatic_evidence_retry_tests {
    use super::AutomaticEvidenceRetryCooldown;
    use std::time::{Duration, Instant};

    fn txid(index: u64) -> [u8; 32] {
        let mut result = [0; 32];
        result[..8].copy_from_slice(&index.to_be_bytes());
        result
    }

    #[test]
    fn automatic_retries_are_suppressed_until_cooldown_expires() {
        let now = Instant::now();
        let mut cooldown = AutomaticEvidenceRetryCooldown::default();
        assert!(cooldown.allow_request(txid(1), now));
        assert!(!cooldown.allow_request(txid(1), now + Duration::from_secs(1)));
        assert!(cooldown.allow_request(txid(1), now + AutomaticEvidenceRetryCooldown::COOLDOWN));
    }

    #[test]
    fn automatic_retry_entries_expire() {
        let now = Instant::now();
        let mut cooldown = AutomaticEvidenceRetryCooldown::default();
        assert!(cooldown.allow_request(txid(1), now));
        assert!(cooldown.allow_request(txid(1), now + AutomaticEvidenceRetryCooldown::RETENTION));
        assert_eq!(cooldown.last_requested.len(), 1);
    }

    #[test]
    fn automatic_retry_tracking_is_capped_and_evicts_oldest() {
        let now = Instant::now();
        let mut cooldown = AutomaticEvidenceRetryCooldown::default();
        for index in 0..AutomaticEvidenceRetryCooldown::MAX_TRACKED as u64 {
            assert!(cooldown.allow_request(txid(index), now + Duration::from_millis(index)));
        }

        let after_inserts = now + Duration::from_secs(5);
        assert!(cooldown.allow_request(
            txid(AutomaticEvidenceRetryCooldown::MAX_TRACKED as u64),
            after_inserts
        ));
        assert_eq!(
            cooldown.last_requested.len(),
            AutomaticEvidenceRetryCooldown::MAX_TRACKED
        );
        assert!(cooldown.allow_request(txid(0), after_inserts));
    }

    #[test]
    fn failed_request_start_clears_only_its_own_cooldown_reservation() {
        let now = Instant::now();
        let mut cooldown = AutomaticEvidenceRetryCooldown::default();
        assert!(cooldown.allow_request(txid(1), now));
        let newer = now + AutomaticEvidenceRetryCooldown::COOLDOWN;
        assert!(cooldown.allow_request(txid(1), newer));

        cooldown.clear_if_matches(txid(1), now);
        assert!(!cooldown.allow_request(txid(1), newer + Duration::from_secs(1)));

        cooldown.clear_if_matches(txid(1), newer);
        assert!(cooldown.allow_request(txid(1), newer + Duration::from_secs(1)));
    }
}

#[cfg(feature = "ledger_snapshots")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preproposal_is_received() {
        use rsnano_messages::Preproposal;

        let ledger_snapshots = LedgerSnapshots::new_null();
        let receive_tracker = ledger_snapshots.track_received_preproposals();
        let network_message_processor = create_network_message_processor(ledger_snapshots);
        let preproposal = Preproposal::new_test_instance();

        network_message_processor.process(
            Message::SnapshotPreproposal(preproposal.clone()),
            &Channel::new_test_instance().into(),
        );

        assert_eq!(receive_tracker.output(), vec![preproposal]);
    }

    #[test]
    fn proposal_is_received() {
        use rsnano_messages::Proposal;

        let ledger_snapshots: LedgerSnapshots = LedgerSnapshots::new_null();
        let receive_tracker = ledger_snapshots.track_received_proposals();
        let network_message_processor = create_network_message_processor(ledger_snapshots);
        let proposal = Proposal::new_test_instance();

        network_message_processor.process(
            Message::SnapshotProposal(proposal.clone()),
            &Channel::new_test_instance().into(),
        );

        assert_eq!(receive_tracker.output(), vec![proposal]);
    }

    #[test]
    fn proposal_vote_is_received() {
        use rsnano_messages::ProposalVote;

        let ledger_snapshots: LedgerSnapshots = LedgerSnapshots::new_null();
        let receive_tracker = ledger_snapshots.track_received_votes();
        let network_message_processor = create_network_message_processor(ledger_snapshots);
        let proposal_vote = ProposalVote::new_test_instance();

        network_message_processor.process(
            Message::SnapshotProposalVote(proposal_vote.clone()),
            &Channel::new_test_instance().into(),
        );

        assert_eq!(receive_tracker.output(), vec![proposal_vote]);
    }

    fn create_network_message_processor(
        ledger_snapshots: LedgerSnapshots,
    ) -> Arc<NetworkMessageProcessor> {
        Arc::new(NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(Network::new_null()).into(),
            NetworkFilter::default().into(),
            BlockProcessorQueue::new_null().into(),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::new_stub(),
            Arc::new(Ledger::new_null()),
            None,
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            Arc::new(Mutex::new(MessageSender::new_null())),
            ledger_snapshots.into(),
        ))
    }
}

#[cfg(test)]
mod bitcoin_account_discovery_tests {
    use super::*;
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode, TxOut, Witness,
        block::{Header, Version},
        consensus::serialize,
        hashes::Hash,
        pow::CompactTarget,
        transaction,
    };
    use fastcoin_bitcoin_spv::{
        BitcoinEvidence, BitcoinNetwork, BitcoinSpvConfig, BitcoinTransaction, MerkleProof,
        encode_peer_candidate,
    };
    use rsnano_network::ChannelDirection;
    use rsnano_nullable_clock::Timestamp;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[test]
    fn signed_announcement_creates_a_bounded_route_for_cpp_peers() {
        let key = rsnano_types::PrivateKey::new();
        let announcement: Block = rsnano_types::StateBlockArgs {
            key: &key,
            previous: BlockHash::ZERO,
            representative: rsnano_types::PublicKey::ZERO,
            balance: rsnano_types::Amount::ZERO,
            link: rsnano_types::Link::ZERO,
            work: rsnano_types::WorkNonce::from(0),
        }
        .into();
        let account = *announcement.account_field().unwrap().as_bytes();
        let mut announcement_bytes = Vec::new();
        announcement.serialize(&mut announcement_bytes).unwrap();
        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
        let processor = Arc::new(NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(Network::new_null()).into(),
            NetworkFilter::default().into(),
            BlockProcessorQueue::new_null().into(),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::none(),
            Arc::new(Ledger::new_null_for(
                rsnano_types::NetworkType::FastcoinTestNetwork,
            )),
            Some(verifier.clone()),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            Arc::new(Mutex::new(MessageSender::new_null())),
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        ));
        let channel = Arc::new(Channel::new_test_instance());
        channel.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY);
        let request_id = [0x7a; 32];
        let bitcoin_genesis = genesis_hash(BitcoinNetwork::Regtest).to_byte_array();
        let record = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountAnnouncement,
            bitcoin_genesis,
            account,
            request_id,
            [0; 32],
            &announcement_bytes,
        )
        .unwrap()
        .pop()
        .unwrap();
        let response = AscPullAck {
            id: 0,
            pull_type: AscPullAckType::BitcoinGossip(BlocksRandomEvidencePayload {
                blocks: Default::default(),
                evidence_records: vec![record],
            }),
        };
        assert!(processor.process_bitcoin_gossip_ack(response, &channel));

        let routes = processor.bitcoin_account_discovery_routes.lock().unwrap();
        let route = routes.get(&(account, request_id)).unwrap();
        assert_eq!(route.upstream, Some(channel.channel_id()));
        assert_eq!(route.announcement, announcement_bytes);
        assert!(route.peers.is_empty());
        drop(routes);

        {
            let mut routes = processor.bitcoin_account_discovery_routes.lock().unwrap();
            let route = routes.get_mut(&(account, request_id)).unwrap();
            route.peers.insert(channel.channel_id());
            route.results.extend(
                (0..NetworkMessageProcessor::MAX_ACCOUNT_DISCOVERY_ITEMS_PER_ROUTE)
                    .map(|item| [item as u8; 32]),
            );
        }
        let watch_update = processor
            .discovery_update_context(account, [0; 32], channel.channel_id(), bitcoin_genesis)
            .unwrap();
        assert_eq!(watch_update.0, announcement_bytes);
        let proof_txid = [0x44; 32];
        let inclusion_hash = [0x55; 32];
        assert!(processor.reserve_pending_discovery_proof(
            account,
            request_id,
            proof_txid,
            inclusion_hash,
            123,
            channel.channel_id(),
        ));
        processor.release_pending_discovery_proof(account, request_id, proof_txid, inclusion_hash);
        assert!(processor.reserve_pending_discovery_proof(
            account,
            request_id,
            proof_txid,
            inclusion_hash,
            123,
            channel.channel_id(),
        ));
        assert!(
            processor
                .reserve_discovery_proof(
                    account,
                    request_id,
                    proof_txid,
                    inclusion_hash,
                    channel.channel_id(),
                )
                .is_some()
        );
        processor.release_discovery_proof(account, request_id, proof_txid, inclusion_hash);
        assert!(
            processor
                .reserve_discovery_proof(
                    account,
                    request_id,
                    proof_txid,
                    inclusion_hash,
                    channel.channel_id(),
                )
                .is_some()
        );
        assert!(
            processor
                .reserve_discovery_result(
                    account,
                    request_id,
                    std::array::from_fn(|index| index as u8),
                    channel.channel_id(),
                )
                .is_none()
        );
    }

    #[test]
    fn failed_announcement_enqueue_keeps_a_route_and_pending_retry() {
        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
        let processor = Arc::new(NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(Network::new_null()).into(),
            NetworkFilter::default().into(),
            BlockProcessorQueue::new_null().into(),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::none(),
            Arc::new(Ledger::new_null_for(
                rsnano_types::NetworkType::FastcoinTestNetwork,
            )),
            Some(verifier),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            Arc::new(Mutex::new(MessageSender::new_null())),
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        ));
        let key = rsnano_types::PrivateKey::new();
        let announcement: Block = rsnano_types::StateBlockArgs {
            key: &key,
            previous: BlockHash::ZERO,
            representative: rsnano_types::PublicKey::ZERO,
            balance: rsnano_types::Amount::ZERO,
            link: rsnano_types::Link::ZERO,
            work: rsnano_types::WorkNonce::from(0),
        }
        .into();
        assert!(processor.announce_bitcoin_account(&announcement));
        let account = *announcement.account_field().unwrap().as_bytes();
        let request_id = processor
            .pending_bitcoin_account_announcements
            .lock()
            .unwrap()
            .keys()
            .find(|(queued_account, _)| queued_account == &account)
            .unwrap()
            .1;

        let channel = Arc::new(Channel::new_test_instance());
        channel.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY);
        channel.close();
        processor.announce_pending_bitcoin_accounts_to_peer(&channel);

        assert!(
            processor
                .pending_bitcoin_account_announcements
                .lock()
                .unwrap()
                .get(&(account, request_id))
                .unwrap()
                .sent_peers
                .is_empty()
        );
        assert!(
            !processor
                .bitcoin_account_discovery_routes
                .lock()
                .unwrap()
                .get(&(account, request_id))
                .unwrap()
                .peers
                .contains(&channel.channel_id())
        );
        let retry_channel = Arc::new(Channel::new_test_instance());
        retry_channel.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY);
        processor
            .bitcoin_account_announcement_flushes
            .lock()
            .unwrap()
            .clear();
        processor.announce_pending_bitcoin_accounts_to_peer(&retry_channel);
        assert!(
            processor
                .pending_bitcoin_account_announcements
                .lock()
                .unwrap()
                .get(&(account, request_id))
                .unwrap()
                .sent_peers
                .contains(&retry_channel.channel_id())
        );
        assert!(
            processor
                .get_discovery_route(account, request_id, retry_channel.channel_id())
                .is_some()
        );
    }

    #[test]
    fn proof_received_before_headers_is_relayed_after_header_acceptance() {
        let config = BitcoinSpvConfig {
            network: BitcoinNetwork::Regtest,
            minimum_confirmations: 1_008,
            provider_endpoints: Vec::new(),
            discover_providers: false,
            use_discovered_providers_for_evidence: false,
        };
        let verifier = Arc::new(BitcoinSpvVerifier::new(config.clone()).unwrap());
        let key = rsnano_types::PrivateKey::from(42);
        let account = *key.account().as_bytes();
        let announcement: Block = rsnano_types::StateBlockArgs {
            key: &key,
            previous: BlockHash::ZERO,
            representative: rsnano_types::PublicKey::ZERO,
            balance: rsnano_types::Amount::ZERO,
            link: rsnano_types::Link::ZERO,
            work: rsnano_types::WorkNonce::from(0),
        }
        .into();
        let mut announcement_bytes = Vec::new();
        announcement.serialize(&mut announcement_bytes).unwrap();

        let mut burn_script = vec![0x00, 0x20];
        burn_script.extend_from_slice(&account);
        let transaction = bitcoin::Transaction {
            version: transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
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
        let mut header = Header {
            version: Version::from_consensus(1),
            prev_blockhash: verifier.genesis_hash(),
            merkle_root: TxMerkleNode::from_byte_array(txid.to_byte_array()),
            time: 1_296_688_603,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        let miner = BitcoinSpvVerifier::new(config).unwrap();
        loop {
            match miner.accept_typed_header(&header, 2_000_000_000) {
                Ok(_) => break,
                Err(fastcoin_bitcoin_spv::HeaderChainError::InvalidProofOfWork) => {
                    header.nonce += 1;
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

        let mut network = Network::new_null();
        let endpoint = |port| SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0);
        let (upstream, _) = network
            .add(
                endpoint(31_001),
                endpoint(31_002),
                ChannelDirection::Outbound,
                Timestamp::new_test_instance(),
            )
            .unwrap();
        let (source, _) = network
            .add(
                endpoint(32_001),
                endpoint(32_002),
                ChannelDirection::Outbound,
                Timestamp::new_test_instance(),
            )
            .unwrap();
        upstream.set_mode(rsnano_network::ChannelMode::Established);
        source.set_mode(rsnano_network::ChannelMode::Established);
        upstream.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY);
        source.set_remote_capabilities(CAPABILITY_BITCOIN_ACCOUNT_DISCOVERY);
        let sender = MessageSender::new_null();
        let sent = sender.track();
        let processor = Arc::new(NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(network).into(),
            NetworkFilter::default().into(),
            BlockProcessorQueue::new_null().into(),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::none(),
            Arc::new(Ledger::new_null_for(
                rsnano_types::NetworkType::FastcoinTestNetwork,
            )),
            Some(verifier.clone()),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            Arc::new(Mutex::new(sender)),
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        ));
        let request_id = [0x7a; 32];
        processor.remember_bitcoin_discovery_route(
            account,
            request_id,
            announcement_bytes,
            Some(upstream.channel_id()),
            HashSet::from([source.channel_id()]),
        );
        let mut body = Vec::new();
        body.extend_from_slice(&account);
        body.extend_from_slice(&encode_peer_candidate(&evidence).unwrap());
        let record = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountEvidence,
            genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
            txid.to_byte_array(),
            request_id,
            evidence.merkle_proof.block_hash.to_byte_array(),
            &body,
        )
        .unwrap()
        .pop()
        .unwrap();
        let chunk = BitcoinGossipChunk::decode(&record).unwrap();
        processor.process_bitcoin_account_discovery(
            &source,
            chunk,
            &body,
            genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
        );
        assert!(
            processor
                .bitcoin_account_discovery_routes
                .lock()
                .unwrap()
                .get(&(account, request_id))
                .unwrap()
                .pending_proofs
                .contains_key(&(
                    txid.to_byte_array(),
                    evidence.merkle_proof.block_hash.to_byte_array()
                ))
        );
        let watch_record = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountEvidence,
            genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
            txid.to_byte_array(),
            [0; 32],
            evidence.merkle_proof.block_hash.to_byte_array(),
            &body,
        )
        .unwrap()
        .pop()
        .unwrap();
        processor.process_bitcoin_account_discovery(
            &source,
            BitcoinGossipChunk::decode(&watch_record).unwrap(),
            &body,
            genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
        );
        assert!(
            processor
                .pending_bitcoin_watch_proofs
                .lock()
                .unwrap()
                .contains_key(&(
                    account,
                    txid.to_byte_array(),
                    evidence.merkle_proof.block_hash.to_byte_array()
                ))
        );

        let upstream_capacity_before_headers = upstream.free_capacity(TrafficType::Generic);
        verifier
            .accept_typed_header(&header, 2_000_000_000)
            .unwrap();
        processor.wake_peer_evidence_dependencies();
        assert!(
            upstream.free_capacity(TrafficType::Generic)
                <= upstream_capacity_before_headers.saturating_sub(2)
        );

        let proof_records = sent
            .output()
            .into_iter()
            .filter_map(|event| {
                if event.channel_id != upstream.channel_id() {
                    return None;
                }
                match event.message {
                    Message::AscPullAck(ack) => match ack.pull_type {
                        AscPullAckType::BitcoinGossip(payload) => Some(payload.evidence_records),
                        _ => None,
                    },
                    _ => None,
                }
            })
            .flatten()
            .filter_map(|record| BitcoinGossipChunk::decode(&record).ok())
            .collect::<Vec<_>>();
        assert!(proof_records.iter().any(|chunk| {
            chunk.kind == BitcoinGossipKind::AccountEvidence
                && chunk.account == account
                && chunk.txid == txid.to_byte_array()
                && chunk.block_hash == request_id
                && chunk.inclusion_hash == evidence.merkle_proof.block_hash.to_byte_array()
        }));
        assert!(proof_records.iter().any(|chunk| {
            chunk.kind == BitcoinGossipKind::AccountEvidence
                && chunk.account == account
                && chunk.txid == txid.to_byte_array()
                && chunk.block_hash == [0; 32]
                && chunk.inclusion_hash == evidence.merkle_proof.block_hash.to_byte_array()
        }));
    }
}

#[cfg(test)]
mod bitcoin_header_peer_tests {
    use super::*;

    #[test]
    fn range_groups_wait_for_gaps_and_flush_short_final_group() {
        let mut completed = BTreeMap::new();
        let batch = |start, count| BitcoinHeadersAckPayload {
            bitcoin_genesis: [1; 32],
            start_height: start,
            base_hash: [2; 32],
            tip_height: 3000,
            tip_hash: [3; 32],
            headers: vec![[0; 80]; count],
        };
        completed.insert(701, batch(701, 700));
        completed.insert(1401, batch(1401, 700));
        completed.insert(2101, batch(2101, 700));
        assert!(ready_header_ranges(&completed, 1, 3000).is_empty());
        completed.insert(1, batch(1, 700));
        assert!(ready_header_ranges(&completed, 1, 3000).is_empty());
        assert_eq!(
            ready_header_ranges(&completed, 1, 2800),
            vec![1, 701, 1401, 2101]
        );
        for start in [2801, 3501, 4201, 4901] {
            completed.insert(start, batch(start, 700));
        }
        assert_eq!(
            ready_header_ranges(&completed, 1, 6000),
            vec![1, 701, 1401, 2101, 2801, 3501, 4201, 4901]
        );
        for start in [1, 701, 1401, 2101, 2801, 3501, 4201, 4901] {
            completed.remove(&start);
        }
        completed.insert(2801, batch(2801, 200));
        assert_eq!(ready_header_ranges(&completed, 2801, 3000), vec![2801]);
        completed.insert(2801, batch(2801, 0));
        assert!(ready_header_ranges(&completed, 2801, 3000).is_empty());
    }

    #[test]
    fn range_response_rejects_wrong_peer_and_mismatched_anchor() {
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
        let processor = NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(Network::new_null()).into(),
            NetworkFilter::default().into(),
            Arc::new(BlockProcessorQueue::default()),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::new_stub(),
            ledger.clone(),
            Some(verifier.clone()),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            Arc::new(Mutex::new(MessageSender::new_null())),
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        );
        let peer = Arc::new(Channel::new_test_instance());
        let other = Arc::new(Channel::new_test_instance_with_id(43));
        let genesis =
            bitcoin::blockdata::constants::genesis_block(BitcoinNetworkType::Regtest).header;
        let mut candidate = Header {
            version: Version::from_consensus(1),
            prev_blockhash: genesis.block_hash(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: genesis.time + 600,
            bits: genesis.bits,
            nonce: 0,
        };
        while candidate.validate_pow(candidate.target()).is_err() {
            candidate.nonce += 1;
        }
        let raw: [u8; 80] = serialize(&candidate).try_into().unwrap();
        let mut pending = HashMap::new();
        pending.insert(
            1,
            (1, 1, Instant::now(), peer.channel_id(), peer.peer_addr()),
        );
        *processor.header_range_session.lock().unwrap() = Some(HeaderRangeSession {
            anchor_height: 1,
            anchor_hash: [9; 32],
            next_fetch: 2,
            next_apply: 1,
            pending,
            retries: BTreeMap::new(),
            completed: BTreeMap::new(),
        });
        let payload = BitcoinHeadersAckPayload {
            bitcoin_genesis: verifier.genesis_hash_bytes(),
            start_height: 1,
            base_hash: verifier.tip_hash_bytes(),
            tip_height: 1,
            tip_hash: [9; 32],
            headers: vec![raw],
        };
        processor.process_header_range(1, payload.clone(), &other);
        assert!(
            processor
                .header_range_session
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .pending
                .contains_key(&1)
        );
        // A malformed response should requeue only its own range and preserve
        // unrelated in-flight requests and already downloaded ranges.
        {
            let mut state = processor.header_range_session.lock().unwrap();
            let session = state.as_mut().unwrap();
            session.pending.insert(
                2,
                (2, 1, Instant::now(), other.channel_id(), other.peer_addr()),
            );
            session.completed.insert(3, payload.clone());
        }
        let mut malformed = payload.clone();
        malformed.tip_hash = [8; 32];
        processor.process_header_range(1, malformed, &peer);
        {
            let mut state = processor.header_range_session.lock().unwrap();
            let session = state.as_mut().unwrap();
            assert_eq!(session.retries.get(&1), Some(&1));
            assert!(session.pending.contains_key(&2));
            assert!(session.completed.contains_key(&3));
            session.pending.insert(
                1,
                (1, 1, Instant::now(), peer.channel_id(), peer.peer_addr()),
            );
            session.completed.clear();
        }
        processor.process_header_range(1, payload, &peer);
        assert_eq!(verifier.tip_height(), 0);
        assert!(
            ledger
                .store
                .bitcoin_spv
                .get_active_tip(&ledger.store.begin_read())
                .unwrap()
                .is_none()
        );
        assert!(processor.header_range_session.lock().unwrap().is_none());
    }

    #[test]
    fn range_window_shrinks_near_tip() {
        assert_eq!(header_range_window(0), 1);
        assert_eq!(header_range_window(700), 1);
        assert_eq!(header_range_window(701), 4);
        assert_eq!(header_range_window(2800), 4);
        assert_eq!(header_range_window(2801), 8);
        assert_eq!(header_range_window(11200), 16);
        assert_eq!(header_range_window(1_000_000), 16);
    }
    use bitcoin::{
        Network as BitcoinNetworkType, TxMerkleNode,
        block::{Header, Version},
        consensus::{Params, encode::serialize},
    };
    use fastcoin_bitcoin_spv::{BitcoinNetwork, BitcoinSpvConfig};
    use rsnano_messages::{BitcoinHeadersAckPayload, CAPABILITY_BITCOIN_HEADERS};
    use rsnano_nullable_clock::{SteadyClock, Timestamp};

    #[test]
    fn full_peer_header_batch_persists_and_requests_the_next_batch() {
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 2,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
        let source_verifier = BitcoinSpvVerifier::new(BitcoinSpvConfig {
            network: BitcoinNetwork::Regtest,
            minimum_confirmations: 1,
            provider_endpoints: Vec::new(),
            discover_providers: false,
            use_discovered_providers_for_evidence: false,
        })
        .unwrap();
        let block_queue = Arc::new(BlockProcessorQueue::new(
            crate::block_processing::ProcessQueueConfig::default(),
        ));
        let unchecked = Arc::new(Mutex::new(crate::block_processing::UncheckedMap::new(10)));
        let unchecked_reenqueuer = UncheckedBlockReenqueuer::new(
            unchecked.clone(),
            ledger.clone(),
            block_queue.clone(),
            Arc::new(SteadyClock::new_null()),
        );
        let header_update_lock = Arc::new(Mutex::new(()));
        let callback_saw_unlocked_state = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let callback_verifier = verifier.clone();
        let callback_lock = header_update_lock.clone();
        let callback_saw_unlocked_state_clone = callback_saw_unlocked_state.clone();
        let mut message_sender = MessageSender::new_null();
        message_sender.set_published_callback(Arc::new(move |_, _| {
            let update_lock_is_free = callback_lock.try_lock().is_ok();
            let _ = callback_verifier.tip_height();
            callback_saw_unlocked_state_clone
                .store(update_lock_is_free, std::sync::atomic::Ordering::SeqCst);
        }));
        let sender = Arc::new(Mutex::new(message_sender));
        let sent = sender.lock().unwrap().track();
        let processor = Arc::new(NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(Network::new_null()).into(),
            NetworkFilter::default().into(),
            block_queue.clone(),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::new_stub(),
            ledger.clone(),
            Some(verifier.clone()),
            None,
            unchecked_reenqueuer,
            header_update_lock,
            sender,
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        ));

        let channel = Arc::new(Channel::new_test_instance());
        channel.set_remote_capabilities(CAPABILITY_BITCOIN_HEADERS);
        // Exercise the legacy locator path independently of range negotiation.
        processor.header_range_fallback.lock().unwrap().insert(
            channel.peer_addr(),
            Instant::now() + Duration::from_secs(300),
        );
        const REQUEST_ID: u64 = 42;
        processor
            .outstanding_bitcoin_requests
            .lock()
            .unwrap()
            .insert(
                REQUEST_ID,
                OutstandingBitcoinPeerRequest {
                    channel_id: channel.channel_id(),
                    kind: BitcoinPeerRequestKind::Headers,
                    last_sent: Instant::now(),
                },
            );

        let params = Params::new(BitcoinNetworkType::Regtest);
        let mut parent = bitcoin::blockdata::constants::genesis_block(&params).header;
        let base_hash = source_verifier.genesis_hash_bytes();
        let two_batches = BitcoinHeadersAckPayload::MAX_HEADERS * 2;
        let mut headers: Vec<[u8; 80]> = Vec::with_capacity(two_batches + 1);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        for _ in 0..=two_batches {
            let mut candidate = Header {
                version: Version::from_consensus(1),
                prev_blockhash: parent.block_hash(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: parent.time + 600,
                bits: parent.bits,
                nonce: 0,
            };
            let raw = loop {
                let raw = serialize(&candidate);
                match source_verifier.stage_header_record(&raw, now) {
                    Ok(staged) => {
                        source_verifier.commit_staged_header(staged).unwrap();
                        break <[u8; 80]>::try_from(raw).unwrap();
                    }
                    Err(fastcoin_bitcoin_spv::HeaderChainError::InvalidProofOfWork) => {
                        candidate.nonce += 1;
                    }
                    Err(error) => panic!("unexpected regtest header error: {error}"),
                }
            };
            headers.push(raw);
            parent = bitcoin::consensus::deserialize(&raw).unwrap();
        }
        let waiting_dependency = BlockHash::from(123);
        let stale_dependency = BlockHash::from(124);
        unchecked.lock().unwrap().put(
            waiting_dependency,
            Block::new_test_instance(),
            Timestamp::new_test_instance(),
        );
        processor
            .pending_peer_evidence_dependencies
            .lock()
            .unwrap()
            .insert(
                waiting_dependency,
                (
                    two_batches as u32,
                    source_verifier
                        .header_hash_bytes(&headers[two_batches - 1])
                        .unwrap(),
                ),
            );
        processor
            .pending_peer_evidence_dependencies
            .lock()
            .unwrap()
            .insert(stale_dependency, (1, [9; 32]));

        let response = AscPullAck {
            id: REQUEST_ID,
            pull_type: AscPullAckType::BitcoinHeaders(BitcoinHeadersAckPayload {
                bitcoin_genesis: genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
                start_height: 1,
                base_hash,
                tip_height: headers.len() as u32,
                tip_hash: parent.block_hash().to_byte_array(),
                headers: headers[..BitcoinHeadersAckPayload::MAX_HEADERS].to_vec(),
            }),
        };
        assert!(processor.process_bitcoin_peer_response(response, &channel));
        assert!(callback_saw_unlocked_state.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            verifier.tip_height(),
            BitcoinHeadersAckPayload::MAX_HEADERS as u32
        );
        assert!(
            processor
                .pending_peer_evidence_dependencies
                .lock()
                .unwrap()
                .contains_key(&waiting_dependency)
        );
        assert!(
            processor
                .pending_peer_evidence_dependencies
                .lock()
                .unwrap()
                .contains_key(&stale_dependency)
        );

        let read = ledger.store.begin_read();
        let stored_tip = ledger
            .store
            .bitcoin_spv
            .get_active_tip(&read)
            .unwrap()
            .unwrap();
        assert_eq!(
            stored_tip.height,
            BitcoinHeadersAckPayload::MAX_HEADERS as u32
        );
        assert_eq!(stored_tip.block_hash, verifier.tip_hash_bytes());
        assert_eq!(
            ledger
                .store
                .bitcoin_spv
                .get_active_hash(&read, stored_tip.height)
                .unwrap(),
            Some(stored_tip.block_hash)
        );
        assert_eq!(
            ledger
                .store
                .bitcoin_spv
                .iter_header_records(&read)
                .unwrap()
                .count(),
            BitcoinHeadersAckPayload::MAX_HEADERS
        );
        drop(read);

        let continuations = sent
            .output()
            .into_iter()
            .filter_map(|event| match event.message {
                Message::AscPullReq(request) => match request.req_type {
                    AscPullReqType::BitcoinHeaders(payload) => Some((request.id, payload)),
                    _ => None,
                },
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            continuations.len(),
            1,
            "one continuation is requested after the batch commits"
        );
        let (continuation_id, continuation) = continuations.into_iter().next().unwrap();
        assert_eq!(
            continuation.count,
            BitcoinHeadersAckPayload::MAX_HEADERS as u16
        );
        assert_eq!(
            continuation.bitcoin_genesis,
            genesis_hash(BitcoinNetwork::Regtest).to_byte_array()
        );
        assert_eq!(
            continuation.locator.first().unwrap().height,
            BitcoinHeadersAckPayload::MAX_HEADERS as u32
        );
        assert_eq!(
            continuation.locator.first().unwrap().hash,
            verifier.tip_hash_bytes()
        );
        assert_eq!(continuation.locator.last().unwrap().height, 0);
        assert_eq!(
            continuation.locator.last().unwrap().hash,
            genesis_hash(BitcoinNetwork::Regtest).to_byte_array()
        );
        assert!(
            continuation
                .locator
                .windows(2)
                .all(|points| points[0].height > points[1].height)
        );
        processor.request_headers_from_peer(&channel);
        assert_eq!(
            sent.output().len(),
            1,
            "a channel has one outstanding request"
        );

        let second_response = AscPullAck {
            id: continuation_id,
            pull_type: AscPullAckType::BitcoinHeaders(BitcoinHeadersAckPayload {
                bitcoin_genesis: genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
                start_height: BitcoinHeadersAckPayload::MAX_HEADERS as u32 + 1,
                base_hash: verifier
                    .active_hash_bytes(BitcoinHeadersAckPayload::MAX_HEADERS as u32)
                    .unwrap(),
                tip_height: headers.len() as u32,
                tip_hash: parent.block_hash().to_byte_array(),
                headers: headers
                    [BitcoinHeadersAckPayload::MAX_HEADERS as usize..two_batches as usize]
                    .to_vec(),
            }),
        };
        assert!(processor.process_bitcoin_peer_response(second_response, &channel));
        assert_eq!(verifier.tip_height(), two_batches as u32);
        assert!(
            processor
                .pending_peer_evidence_dependencies
                .lock()
                .unwrap()
                .contains_key(&waiting_dependency)
        );
        let continuations = sent
            .output()
            .into_iter()
            .filter_map(|event| match event.message {
                Message::AscPullReq(request) => match request.req_type {
                    AscPullReqType::BitcoinHeaders(payload) => Some((request.id, payload)),
                    _ => None,
                },
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            continuations.len(),
            2,
            "both full batches request a continuation"
        );
        assert_eq!(continuations[1].1.locator[0].height, two_batches as u32);
        assert_eq!(
            continuations[1].1.count,
            BitcoinHeadersAckPayload::MAX_HEADERS as u16
        );
        assert_eq!(
            continuations[1].1.locator[1].height,
            BitcoinHeadersAckPayload::MAX_HEADERS as u32
        );
        assert_eq!(
            continuations[1].1.locator[1].hash,
            verifier
                .active_hash_bytes(BitcoinHeadersAckPayload::MAX_HEADERS as u32)
                .unwrap()
        );
        assert_eq!(
            processor.outstanding_bitcoin_requests.lock().unwrap().len(),
            1
        );
        let third_response = AscPullAck {
            id: continuations[1].0,
            pull_type: AscPullAckType::BitcoinHeaders(BitcoinHeadersAckPayload {
                bitcoin_genesis: genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
                start_height: two_batches as u32 + 1,
                base_hash: verifier.active_hash_bytes(two_batches as u32).unwrap(),
                tip_height: headers.len() as u32,
                tip_hash: parent.block_hash().to_byte_array(),
                headers: vec![headers[two_batches]],
            }),
        };
        assert!(processor.process_bitcoin_peer_response(third_response, &channel));
        assert!(
            !processor
                .pending_peer_evidence_dependencies
                .lock()
                .unwrap()
                .contains_key(&waiting_dependency)
        );
        assert_eq!(block_queue.queue_len(BlockSource::Unchecked), 1);
        assert!(unchecked.lock().unwrap().is_empty());
        assert!(
            processor
                .pending_peer_evidence_dependencies
                .lock()
                .unwrap()
                .contains_key(&stale_dependency)
        );
        let read = ledger.store.begin_read();
        let final_tip = ledger
            .store
            .bitcoin_spv
            .get_active_tip(&read)
            .unwrap()
            .unwrap();
        assert_eq!(final_tip.height, headers.len() as u32);
        assert_eq!(final_tip.block_hash, parent.block_hash().to_byte_array());
        assert_eq!(
            ledger
                .store
                .bitcoin_spv
                .iter_header_records(&read)
                .unwrap()
                .count(),
            headers.len()
        );
    }

    #[test]
    fn failed_peer_header_batch_stays_retryable_without_partial_persistence() {
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
        let wrong_tip = [9; 32];
        let mut txn = ledger.store.begin_write();
        ledger
            .store
            .bitcoin_spv
            .put_active_tip(
                &mut txn,
                rsnano_store_lmdb::BitcoinActiveTip {
                    height: 0,
                    block_hash: wrong_tip,
                    chain_work: [0; 32],
                },
            )
            .unwrap();
        txn.commit();

        let sender = Arc::new(Mutex::new(MessageSender::new_null()));
        let sent = sender.lock().unwrap().track();
        let processor = Arc::new(NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(Network::new_null()).into(),
            NetworkFilter::default().into(),
            Arc::new(BlockProcessorQueue::default()),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::new_stub(),
            ledger.clone(),
            Some(verifier.clone()),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            sender,
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        ));
        let channel = Arc::new(Channel::new_test_instance());
        channel.set_remote_capabilities(CAPABILITY_BITCOIN_HEADERS);
        const REQUEST_ID: u64 = 76;
        processor
            .outstanding_bitcoin_requests
            .lock()
            .unwrap()
            .insert(
                REQUEST_ID,
                OutstandingBitcoinPeerRequest {
                    channel_id: channel.channel_id(),
                    kind: BitcoinPeerRequestKind::Headers,
                    last_sent: Instant::now(),
                },
            );

        let source = BitcoinSpvVerifier::new(BitcoinSpvConfig {
            network: BitcoinNetwork::Regtest,
            minimum_confirmations: 1,
            provider_endpoints: Vec::new(),
            discover_providers: false,
            use_discovered_providers_for_evidence: false,
        })
        .unwrap();
        let params = Params::new(BitcoinNetworkType::Regtest);
        let mut parent = bitcoin::blockdata::constants::genesis_block(&params).header;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut raw_headers = Vec::with_capacity(BitcoinHeadersAckPayload::MAX_HEADERS);
        for _ in 0..BitcoinHeadersAckPayload::MAX_HEADERS {
            let mut candidate = Header {
                version: Version::from_consensus(1),
                prev_blockhash: parent.block_hash(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: parent.time + 600,
                bits: parent.bits,
                nonce: 0,
            };
            let raw_header = loop {
                let raw = serialize(&candidate);
                match source.stage_header_record(&raw, now) {
                    Ok(staged) => {
                        source.commit_staged_header(staged).unwrap();
                        break <[u8; 80]>::try_from(raw).unwrap();
                    }
                    Err(fastcoin_bitcoin_spv::HeaderChainError::InvalidProofOfWork) => {
                        candidate.nonce += 1;
                    }
                    Err(error) => panic!("unexpected regtest header error: {error}"),
                }
            };
            parent = bitcoin::consensus::deserialize(&raw_header).unwrap();
            raw_headers.push(raw_header);
        }

        assert!(processor.process_bitcoin_peer_response(
            AscPullAck {
                id: REQUEST_ID,
                pull_type: AscPullAckType::BitcoinHeaders(BitcoinHeadersAckPayload {
                    bitcoin_genesis: genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
                    start_height: 1,
                    base_hash: verifier.genesis_hash_bytes(),
                    tip_height: raw_headers.len() as u32,
                    tip_hash: source.tip_hash_bytes(),
                    headers: raw_headers,
                }),
            },
            &channel,
        ));

        assert_eq!(verifier.tip_height(), 0);
        assert!(
            processor
                .outstanding_bitcoin_requests
                .lock()
                .unwrap()
                .contains_key(&REQUEST_ID)
        );
        assert_eq!(
            processor.outstanding_bitcoin_requests.lock().unwrap().len(),
            1,
            "the failed batch leaves only its request retryable"
        );
        assert_eq!(
            sent.output().len(),
            1,
            "the speculative continuation is sent before persistence"
        );
        let sent_id = match &sent.output()[0].message {
            Message::AscPullReq(request) => request.id,
            other => panic!("unexpected speculative message {other:?}"),
        };
        assert!(
            !processor
                .outstanding_bitcoin_requests
                .lock()
                .unwrap()
                .contains_key(&sent_id),
            "failed persistence cancels the speculative continuation"
        );
        let read = ledger.store.begin_read();
        let store = &ledger.store.bitcoin_spv;
        assert_eq!(
            store.get_active_tip(&read).unwrap().unwrap().block_hash,
            wrong_tip
        );
        assert_eq!(store.iter_header_records(&read).unwrap().count(), 0);
    }
}

#[cfg(test)]
mod bitcoin_peer_retry_tests {
    use super::*;
    use fastcoin_bitcoin_spv::{BitcoinNetwork, BitcoinSpvConfig};

    #[test]
    fn empty_evidence_response_keeps_request_for_retry() {
        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
        let processor = NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(Network::new_null()).into(),
            NetworkFilter::default().into(),
            BlockProcessorQueue::new_null().into(),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::new_stub(),
            Arc::new(Ledger::new_null_for(
                rsnano_types::NetworkType::FastcoinTestNetwork,
            )),
            Some(verifier),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            Arc::new(Mutex::new(MessageSender::new_null())),
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        );
        let channel = Arc::new(Channel::new_test_instance());
        let request_id = 91;
        let original_send = Instant::now() - Duration::from_secs(60);
        processor
            .outstanding_bitcoin_requests
            .lock()
            .unwrap()
            .insert(
                request_id,
                OutstandingBitcoinPeerRequest {
                    channel_id: channel.channel_id(),
                    kind: BitcoinPeerRequestKind::Evidence { txid: [7; 32] },
                    last_sent: original_send,
                },
            );

        let response = AscPullAck {
            id: request_id,
            pull_type: AscPullAckType::BitcoinEvidencePage(BlocksRandomEvidencePayload::default()),
        };
        assert!(processor.process_bitcoin_peer_response(response, &channel));

        let outstanding = processor.outstanding_bitcoin_requests.lock().unwrap();
        let retry = outstanding
            .get(&request_id)
            .expect("empty evidence response must leave the request retryable");
        assert!(retry.last_sent > original_send);
        assert!(
            retry.last_sent.elapsed()
                < NetworkMessageProcessor::BITCOIN_PEER_REQUEST_RETRY_INTERVAL
        );
    }

    #[test]
    fn timed_out_header_request_is_retried_with_its_request_id() {
        use rsnano_messages::CAPABILITY_BITCOIN_HEADERS;

        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
        let mut network = Network::new_null();
        let channel = network.add_test_channel();
        channel.set_remote_capabilities(CAPABILITY_BITCOIN_HEADERS);
        let sender = Arc::new(Mutex::new(MessageSender::new_null()));
        let sent = sender.lock().unwrap().track();
        let processor = Arc::new(NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(network).into(),
            NetworkFilter::default().into(),
            BlockProcessorQueue::new_null().into(),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::new_stub(),
            Arc::new(Ledger::new_null_for(
                rsnano_types::NetworkType::FastcoinTestNetwork,
            )),
            Some(verifier),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            sender,
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        ));
        let request_id = 92;
        *processor.last_bitcoin_peer_retry_check.lock().unwrap() =
            Instant::now() - Duration::from_secs(2);
        processor
            .outstanding_bitcoin_requests
            .lock()
            .unwrap()
            .insert(
                request_id,
                OutstandingBitcoinPeerRequest {
                    channel_id: channel.channel_id(),
                    kind: BitcoinPeerRequestKind::Headers,
                    last_sent: Instant::now()
                        - NetworkMessageProcessor::BITCOIN_PEER_REQUEST_RETRY_INTERVAL,
                },
            );

        processor.retry_bitcoin_peer_requests();

        assert!(sent.output().into_iter().any(|event| match event.message {
            Message::AscPullReq(request) =>
                request.id == request_id
                    && matches!(request.req_type, AscPullReqType::BitcoinHeaders(_)),
            _ => false,
        }));
        let outstanding = processor.outstanding_bitcoin_requests.lock().unwrap();
        assert!(
            outstanding[&request_id].last_sent.elapsed()
                < NetworkMessageProcessor::BITCOIN_PEER_REQUEST_RETRY_INTERVAL
        );
    }

    #[test]
    fn first_established_message_starts_bitcoin_header_sync() {
        use rsnano_messages::CAPABILITY_BITCOIN_HEADERS;

        let verifier = Arc::new(
            BitcoinSpvVerifier::new(BitcoinSpvConfig {
                network: BitcoinNetwork::Regtest,
                minimum_confirmations: 1,
                provider_endpoints: Vec::new(),
                discover_providers: false,
                use_discovered_providers_for_evidence: false,
            })
            .unwrap(),
        );
        let sender = Arc::new(Mutex::new(MessageSender::new_null()));
        let sent = sender.lock().unwrap().track();
        let processor = Arc::new(NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(Network::new_null()).into(),
            NetworkFilter::default().into(),
            BlockProcessorQueue::new_null().into(),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::new_stub(),
            Arc::new(Ledger::new_null_for(
                rsnano_types::NetworkType::FastcoinTestNetwork,
            )),
            Some(verifier),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            sender,
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        ));
        let channel = Arc::new(Channel::new_test_instance());
        channel.set_remote_capabilities(CAPABILITY_BITCOIN_HEADERS);

        processor.process(
            Message::Keepalive(rsnano_messages::Keepalive::new_test_instance()),
            &channel,
        );

        assert!(sent.output().into_iter().any(|event| match event.message {
            Message::AscPullReq(request) => {
                matches!(request.req_type, AscPullReqType::BitcoinHeaders(_))
            }
            _ => false,
        }));
    }

    #[test]
    fn account_inventory_chunks_reassemble_out_of_order_and_ignore_duplicates() {
        use rsnano_messages::encode_bitcoin_gossip_chunks;

        let processor = NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(Network::new_null()).into(),
            NetworkFilter::default().into(),
            BlockProcessorQueue::new_null().into(),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::new_stub(),
            Arc::new(Ledger::new_null_for(
                rsnano_types::NetworkType::FastcoinTestNetwork,
            )),
            None,
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            Arc::new(Mutex::new(MessageSender::new_null())),
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        );
        let account = [0x91; 32];
        let mut body = vec![0x5a; 128 * 1024];
        body[..32].copy_from_slice(&account);
        let records = encode_bitcoin_gossip_chunks(
            BitcoinGossipKind::AccountInventoryRaw,
            [1; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            &body,
        )
        .unwrap();
        assert!(records.len() > 1);
        let channel_id = Channel::new_test_instance().channel_id();
        let chunks = records
            .iter()
            .map(|record| BitcoinGossipChunk::decode(record).unwrap())
            .collect::<Vec<_>>();

        assert!(
            processor
                .add_bitcoin_gossip_chunk(channel_id, chunks[0].clone())
                .is_none()
        );
        assert!(
            processor
                .add_bitcoin_gossip_chunk(channel_id, chunks[0].clone())
                .is_none()
        );
        for chunk in chunks.iter().skip(2).rev() {
            assert!(
                processor
                    .add_bitcoin_gossip_chunk(channel_id, chunk.clone())
                    .is_none()
            );
        }
        let completed = processor
            .add_bitcoin_gossip_chunk(channel_id, chunks[1].clone())
            .unwrap();
        assert_eq!(completed, body);
    }
}
