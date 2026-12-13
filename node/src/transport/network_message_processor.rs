use std::{
    collections::HashMap,
    net::SocketAddrV6,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tracing::trace;

use bitcoin::hashes::Hash;
use fastcoin_bitcoin_spv::{
    BitcoinEvidence, BitcoinSpvVerifier, HeaderAcceptance, decode_candidate, encode_candidate,
    encode_peer_candidate, genesis_hash, link_bytes_from_txid, txid_from_link_bytes,
};
use rsnano_messages::{
    AscPullAck, AscPullAckType, AscPullReq, AscPullReqType, BitcoinHeaderLocator,
    BitcoinHeadersAckPayload, BitcoinHeadersReqPayload, BlocksAckPayload,
    BlocksRandomEvidencePayload, BlocksRandomReqPayload, CAPABILITY_BITCOIN_EVIDENCE,
    CAPABILITY_BITCOIN_HEADERS, Message, NetworkFilter,
};
use rsnano_network::{Channel, ChannelId, Network, TrafficType};
use rsnano_store_lmdb::BitcoinEvidenceKey;
use rsnano_types::{Block, BlockHash, PendingKey, VoteDelivery};
use rsnano_utils::stats::{DetailType, Direction, StatType, Stats};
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
    automatic_evidence_retries: Mutex<AutomaticEvidenceRetryCooldown>,
    pending_peer_evidence_dependencies: Mutex<HashMap<BlockHash, (u32, [u8; 32])>>,
    last_bitcoin_peer_retry_check: Mutex<Instant>,
    next_bitcoin_request_id: AtomicU64,
    #[cfg(feature = "ledger_snapshots")]
    ledger_snapshots: Arc<LedgerSnapshots>,
}

#[derive(Clone, Copy, Debug)]
enum BitcoinPeerRequestKind {
    Evidence { txid: [u8; 32] },
    Headers,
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
            .filter(|channel| channel.remote_capabilities() & CAPABILITY_BITCOIN_EVIDENCE != 0)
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
                self.outstanding_bitcoin_requests
                    .lock()
                    .unwrap()
                    .remove(&id);
            }
        }
        sent_any
    }

    fn request_headers_from_peer(&self, channel: &Arc<Channel>) {
        if self.bitcoin_spv.is_none() {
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

    fn send_bitcoin_peer_request(
        &self,
        id: u64,
        kind: BitcoinPeerRequestKind,
        channel: &Arc<Channel>,
    ) -> bool {
        let req_type = match kind {
            BitcoinPeerRequestKind::Evidence { txid } => {
                let link = rsnano_types::BlockHash::from_bytes(link_bytes_from_txid(
                    bitcoin::Txid::from_byte_array(txid),
                ));
                let Ok(payload) = BlocksRandomReqPayload::new(vec![link]) else {
                    return false;
                };
                AscPullReqType::BlocksRandom(payload)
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
                .shuffled_channels(TrafficType::Generic)
                .into_iter()
                .find(|channel| channel.channel_id() == request.channel_id);
            let Some(channel) = channel else {
                self.outstanding_bitcoin_requests
                    .lock()
                    .unwrap()
                    .remove(&id);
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
            if !sent {
                self.outstanding_bitcoin_requests
                    .lock()
                    .unwrap()
                    .remove(&id);
            }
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
        self.outstanding_bitcoin_requests
            .lock()
            .unwrap()
            .remove(&id);
    }

    fn serve_random_blocks_or_evidence(
        &self,
        id: u64,
        request: BlocksRandomReqPayload,
        channel: &Arc<Channel>,
    ) {
        let supports_evidence = channel.remote_capabilities() & CAPABILITY_BITCOIN_EVIDENCE != 0;
        let mut blocks = std::collections::VecDeque::new();
        let mut evidence_records = Vec::new();
        let mut response_size = 1usize;
        let any = self.ledger.any();
        for hash in request.hashes {
            if let Some(block) = any.get_block(&hash).map(Block::from) {
                let mut encoded = Vec::new();
                if block.serialize(&mut encoded).is_ok()
                    && response_size + encoded.len() + 1 <= u16::MAX as usize
                    && blocks.len() < BlocksAckPayload::MAX_BLOCKS as usize
                {
                    response_size += encoded.len() + 1;
                    blocks.push_back(block);
                }
                continue;
            }
            if !supports_evidence {
                continue;
            }
            let Some(verifier) = &self.bitcoin_spv else {
                continue;
            };
            let txid = txid_from_link_bytes(*hash.as_bytes());
            let key = BitcoinEvidenceKey {
                bitcoin_genesis_hash: genesis_hash(verifier.config().network).to_byte_array(),
                transaction_id: txid.to_byte_array(),
            };
            let txn = self.ledger.store.begin_read();
            let Some(candidate) = self
                .ledger
                .store
                .bitcoin_spv
                .get_evidence(&txn, key)
                .ok()
                .flatten()
            else {
                continue;
            };
            let Ok(evidence) = decode_candidate(candidate) else {
                continue;
            };
            let Ok(record) = encode_peer_candidate(&evidence) else {
                continue;
            };
            let framed_size = 5 + record.len();
            if record.len() <= BlocksRandomEvidencePayload::MAX_EVIDENCE_RECORD_SIZE
                && evidence_records.len() < BlocksRandomEvidencePayload::MAX_EVIDENCE_RECORDS
                && response_size + framed_size <= u16::MAX as usize
            {
                response_size += framed_size;
                evidence_records.push(record);
            }
        }
        let response_type = if supports_evidence {
            AscPullAckType::BlocksRandomEvidence(BlocksRandomEvidencePayload {
                blocks,
                evidence_records,
            })
        } else {
            AscPullAckType::BlocksRandom(BlocksAckPayload::new(blocks))
        };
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
            verifier.active_hash_bytes(0).unwrap_or_default()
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

    fn process_bitcoin_peer_response(&self, response: AscPullAck, channel: &Arc<Channel>) -> bool {
        if !matches!(
            &response.pull_type,
            AscPullAckType::BlocksRandomEvidence(_) | AscPullAckType::BitcoinHeaders(_)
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
                AscPullAckType::BlocksRandomEvidence(payload),
            ) => {
                tracing::debug!(
                    target: "fastcoin_peer_sync",
                    request_id = response.id,
                    bitcoin_txid = %bitcoin::Txid::from_byte_array(txid),
                    block_count = payload.blocks.len(),
                    evidence_record_count = payload.evidence_records.len(),
                    "Received candidate Bitcoin evidence"
                );
                let requested_link = BlockHash::from_bytes(link_bytes_from_txid(
                    bitcoin::Txid::from_byte_array(txid),
                ));
                let mut matching_block_received = false;
                for block in payload.blocks {
                    if block.hash() != requested_link {
                        continue;
                    }
                    matching_block_received |= self.ledger.any().block_exists(&requested_link)
                        || self.block_processor_queue.push(BlockContext::new(
                            block,
                            BlockSource::Bootstrap,
                            channel.channel_id(),
                        ));
                }
                let Some(verifier) = &self.bitcoin_spv else {
                    self.finish_bitcoin_peer_request(response.id);
                    return true;
                };
                let mut evidence_received = false;
                for record in payload.evidence_records {
                    let Ok(evidence) = fastcoin_bitcoin_spv::decode_peer_candidate(
                        &record,
                        verifier.config().network,
                    ) else {
                        continue;
                    };
                    if evidence.transaction.claimed_txid.to_byte_array() != txid {
                        continue;
                    }
                    if self.persist_bitcoin_evidence_candidate(&evidence).is_ok() {
                        evidence_received = true;
                    }
                }
                if evidence_received || matching_block_received {
                    self.finish_bitcoin_peer_request(response.id);
                } else {
                    // A capable peer may not have backfilled this claim yet. Keep asking so a
                    // later response can deliver evidence after its own SPV sync completes.
                    self.defer_bitcoin_peer_request(response.id);
                }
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
                let mut stale_request = false;
                let mut stale_base = false;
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
                        verifier.active_hash_bytes(0)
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
                    }
                }
                if stale_request {
                    return true;
                }
                if stale_base {
                    self.defer_bitcoin_peer_request(response.id);
                    return true;
                }
                self.wake_peer_evidence_dependencies();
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

    fn persist_bitcoin_evidence_candidate(&self, evidence: &BitcoinEvidence) -> anyhow::Result<()> {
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
        let inclusion_height = evidence.merkle_proof.block_height;
        let proof_is_ready = {
            let _update_guard = self.header_update_lock.lock().unwrap();
            let mut txn = self.ledger.store.begin_write();
            self.ledger
                .store
                .bitcoin_spv
                .put_evidence(&mut txn, key, &payload)?;
            txn.commit();

            let mature_height = inclusion_height
                .saturating_add(verifier.config().minimum_confirmations.saturating_sub(1));
            let proof_is_ready = verifier.tip_height() >= mature_height
                && verifier.active_hash_bytes(inclusion_height)
                    == Some(evidence.merkle_proof.block_hash.to_byte_array());
            if proof_is_ready {
                self.pending_peer_evidence_dependencies
                    .lock()
                    .unwrap()
                    .remove(&dependency);
            } else {
                let mut pending = self.pending_peer_evidence_dependencies.lock().unwrap();
                if !pending.contains_key(&dependency)
                    && pending.len() >= Self::MAX_PENDING_PEER_EVIDENCE_DEPENDENCIES
                {
                    anyhow::bail!("too many peer Bitcoin proofs are waiting for headers");
                }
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
            | AscPullAckType::BitcoinHeaders(_) => {}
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
            automatic_evidence_retries: Mutex::new(AutomaticEvidenceRetryCooldown::default()),
            pending_peer_evidence_dependencies: Mutex::new(HashMap::new()),
            last_bitcoin_peer_retry_check: Mutex::new(Instant::now()),
            next_bitcoin_request_id: AtomicU64::new(1),
            #[cfg(feature = "ledger_snapshots")]
            ledger_snapshots,
        }
    }

    pub fn process(&self, message: Message, channel: &Arc<Channel>) {
        // The handshake is consumed by NanoDataReceiver before established messages reach this
        // processor, so use the first established message to begin peer header sync.
        if channel.remote_capabilities() & CAPABILITY_BITCOIN_HEADERS != 0 {
            self.request_headers_from_peer(channel);
        }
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
    ) -> NetworkMessageProcessor {
        NetworkMessageProcessor::new(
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
        )
    }
}

#[cfg(test)]
mod bitcoin_header_peer_tests {
    use super::*;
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
        let ledger = Arc::new(Ledger::new_null());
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
            let verifier_is_usable = callback_verifier.tip_height() > 0;
            callback_saw_unlocked_state_clone.store(
                update_lock_is_free && verifier_is_usable,
                std::sync::atomic::Ordering::SeqCst,
            );
        }));
        let sender = Arc::new(Mutex::new(message_sender));
        let sent = sender.lock().unwrap().track();
        let processor = NetworkMessageProcessor::new(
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
        );

        let channel = Arc::new(Channel::new_test_instance());
        channel.set_remote_capabilities(CAPABILITY_BITCOIN_HEADERS);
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
        let ledger = Arc::new(Ledger::new_null());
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
            sender,
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        );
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
        assert!(
            sent.output().is_empty(),
            "failed persistence requests no continuation"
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
            Arc::new(Ledger::new_null()),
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
            pull_type: AscPullAckType::BlocksRandomEvidence(BlocksRandomEvidencePayload::default()),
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
    fn matching_fastcoin_block_finishes_evidence_request() {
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
        let block_queue = Arc::new(BlockProcessorQueue::new(
            crate::block_processing::ProcessQueueConfig::default(),
        ));
        let processor = NetworkMessageProcessor::new(
            Stats::default().into(),
            RwLock::new(network).into(),
            NetworkFilter::default().into(),
            block_queue.clone(),
            Mutex::new(WalletRepresentatives::new_null()).into(),
            RequestAggregator::new_null().into(),
            VoteProcessorQueue::new_null().into(),
            Telemetry::new_null().into(),
            BootstrapResponder::new_null().into(),
            Bootstrapper::new_null().into(),
            WorkThresholds::new_stub(),
            Arc::new(Ledger::new_null()),
            Some(verifier),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            Arc::new(Mutex::new(MessageSender::new_null())),
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        );
        let block = Block::new_test_instance();
        let requested_link = block.hash();
        let txid = txid_from_link_bytes(*requested_link.as_bytes());
        let request_id = 93;
        processor
            .outstanding_bitcoin_requests
            .lock()
            .unwrap()
            .insert(
                request_id,
                OutstandingBitcoinPeerRequest {
                    channel_id: channel.channel_id(),
                    kind: BitcoinPeerRequestKind::Evidence {
                        txid: txid.to_byte_array(),
                    },
                    last_sent: Instant::now(),
                },
            );

        let response = AscPullAck {
            id: request_id,
            pull_type: AscPullAckType::BlocksRandomEvidence(BlocksRandomEvidencePayload {
                blocks: std::collections::VecDeque::from([block]),
                evidence_records: Vec::new(),
            }),
        };
        assert!(processor.process_bitcoin_peer_response(response, &channel));
        assert!(
            processor
                .outstanding_bitcoin_requests
                .lock()
                .unwrap()
                .get(&request_id)
                .is_none()
        );
        assert_eq!(block_queue.queue_len(BlockSource::Bootstrap), 1);
    }

    #[test]
    fn matching_fastcoin_block_keeps_request_open_when_queue_rejects_it() {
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
        let processor = NetworkMessageProcessor::new(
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
            Arc::new(Ledger::new_null()),
            Some(verifier),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            Arc::new(Mutex::new(MessageSender::new_null())),
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        );
        let block = Block::new_test_instance();
        let requested_link = block.hash();
        let txid = txid_from_link_bytes(*requested_link.as_bytes());
        let request_id = 94;
        processor
            .outstanding_bitcoin_requests
            .lock()
            .unwrap()
            .insert(
                request_id,
                OutstandingBitcoinPeerRequest {
                    channel_id: channel.channel_id(),
                    kind: BitcoinPeerRequestKind::Evidence {
                        txid: txid.to_byte_array(),
                    },
                    last_sent: Instant::now(),
                },
            );

        let response = AscPullAck {
            id: request_id,
            pull_type: AscPullAckType::BlocksRandomEvidence(BlocksRandomEvidencePayload {
                blocks: std::collections::VecDeque::from([block]),
                evidence_records: Vec::new(),
            }),
        };
        assert!(processor.process_bitcoin_peer_response(response, &channel));
        assert!(
            processor
                .outstanding_bitcoin_requests
                .lock()
                .unwrap()
                .contains_key(&request_id)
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
        let processor = NetworkMessageProcessor::new(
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
            Arc::new(Ledger::new_null()),
            Some(verifier),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            sender,
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        );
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
            Arc::new(Ledger::new_null()),
            Some(verifier),
            None,
            UncheckedBlockReenqueuer::new_null(),
            Arc::new(Mutex::new(())),
            sender,
            #[cfg(feature = "ledger_snapshots")]
            LedgerSnapshots::new_null().into(),
        );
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
}
