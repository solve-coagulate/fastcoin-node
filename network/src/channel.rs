use std::{
    net::{Ipv6Addr, SocketAddrV6},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

use num_traits::FromPrimitive;
use rsnano_nullable_clock::Timestamp;
use rsnano_types::NodeId;
use tokio_util::sync::{CancellationToken, WaitForCancellationFuture};

use crate::{
    ChannelDirection, ChannelId, ChannelMode, TEST_ENDPOINT_1, TEST_ENDPOINT_2, TrafficType,
    bandwidth_limiter::BandwidthLimiter,
    channel_stats::ChannelStats,
    utils::{ipv4_address_or_ipv6_subnet, map_address_to_subnetwork},
    write_queue::{Entry, WriteQueue},
};

pub struct Channel {
    channel_id: ChannelId,
    local_addr: SocketAddrV6,
    peer_addr: SocketAddrV6,
    data: Mutex<PeerInfo>,
    protocol_version: AtomicU8,
    remote_capabilities: AtomicU64,
    direction: ChannelDirection,

    created_at: Timestamp,

    /// the timestamp of the last time there was successful activity on the socket
    last_activity: AtomicI64,

    /// Set by close() - completion handlers must check this. This is more reliable than checking
    /// error codes as the OS may have already completed the async operation.
    closed: AtomicBool,

    mode: AtomicU8,
    write_queue: WriteQueue,
    cancel_token: CancellationToken,
    limiter: Arc<BandwidthLimiter>,
    stats: Arc<ChannelStats>,
}

impl Channel {
    pub const MAX_QUEUE_SIZE: usize = 64;

    pub(crate) fn new(
        channel_id: ChannelId,
        local_addr: SocketAddrV6,
        peer_addr: SocketAddrV6,
        direction: ChannelDirection,
        protocol_version: u8,
        now: Timestamp,
        limiter: Arc<BandwidthLimiter>,
        stats: Arc<ChannelStats>,
    ) -> Self {
        Self {
            channel_id,
            local_addr,
            peer_addr,
            protocol_version: AtomicU8::new(protocol_version),
            remote_capabilities: AtomicU64::new(0),
            direction,
            created_at: now,
            last_activity: AtomicI64::new(now.millis()),
            mode: AtomicU8::new(ChannelMode::Handshake as u8),
            closed: AtomicBool::new(false),
            data: Mutex::new(PeerInfo {
                node_id: None,
                peering_addr: if direction == ChannelDirection::Outbound {
                    Some(peer_addr)
                } else {
                    None
                },
            }),
            write_queue: WriteQueue::new(Self::MAX_QUEUE_SIZE, stats.clone()),
            cancel_token: CancellationToken::new(),
            limiter,
            stats,
        }
    }

    pub fn new_test_instance() -> Self {
        Self::new_test_instance_with_id(42)
    }

    pub fn new_test_instance_with_id(id: impl Into<ChannelId>) -> Self {
        Self::new(
            id.into(),
            TEST_ENDPOINT_1,
            TEST_ENDPOINT_2,
            ChannelDirection::Outbound,
            u8::MAX,
            Timestamp::new_test_instance(),
            Arc::new(BandwidthLimiter::default()),
            Arc::new(ChannelStats::default()),
        )
    }

    pub fn channel_id(&self) -> ChannelId {
        self.channel_id
    }

    pub fn node_id(&self) -> Option<NodeId> {
        self.data.lock().unwrap().node_id
    }

    pub fn direction(&self) -> ChannelDirection {
        self.direction
    }

    pub fn local_addr(&self) -> SocketAddrV6 {
        self.local_addr
    }

    /// The address that we are connected to. If this is an incoming channel, then
    /// the peer_addr uses an ephemeral port
    pub fn peer_addr(&self) -> SocketAddrV6 {
        self.peer_addr
    }

    /// The address where the peer accepts incoming connections. In case of an outbound
    /// channel, the peer_addr and peering_addr are the same
    pub fn peering_addr(&self) -> Option<SocketAddrV6> {
        self.data.lock().unwrap().peering_addr
    }

    pub fn peering_addr_or_peer_addr(&self) -> SocketAddrV6 {
        self.data
            .lock()
            .unwrap()
            .peering_addr
            .unwrap_or(self.peer_addr)
    }

    pub fn ipv4_address_or_ipv6_subnet(&self) -> Ipv6Addr {
        ipv4_address_or_ipv6_subnet(self.peer_addr().ip())
    }

    pub fn subnetwork(&self) -> Ipv6Addr {
        map_address_to_subnetwork(self.peer_addr().ip())
    }

    pub fn protocol_version(&self) -> u8 {
        self.protocol_version.load(Ordering::Relaxed)
    }

    pub fn set_protocol_version(&self, version: u8) {
        self.protocol_version.store(version, Ordering::Relaxed);
    }

    pub fn remote_capabilities(&self) -> u64 {
        self.remote_capabilities.load(Ordering::Relaxed)
    }

    pub fn set_remote_capabilities(&self, capabilities: u64) {
        self.remote_capabilities
            .store(capabilities, Ordering::Relaxed);
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    pub fn last_activity(&self) -> Timestamp {
        Timestamp::new(self.last_activity.load(Ordering::Relaxed) as i128 * 1_000_000)
    }

    pub fn set_last_activity(&self, now: Timestamp) {
        self.last_activity.store(now.millis(), Ordering::Relaxed);
    }

    pub fn is_alive(&self) -> bool {
        !self.is_closed()
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub fn write_error(&self) {
        self.stats.write_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn close(&self) {
        let already_closed = self.closed.swap(true, Ordering::Relaxed);
        if already_closed {
            return;
        }
        self.write_queue.close();
        self.cancel_token.cancel();
    }

    pub fn set_node_id(&self, node_id: NodeId) {
        self.data.lock().unwrap().node_id = Some(node_id);
    }

    pub fn set_peering_addr(&self, peering_addr: SocketAddrV6) {
        self.data.lock().unwrap().peering_addr = Some(peering_addr);
    }

    pub fn has_timed_out(
        &self,
        now: Timestamp,
        handshake_timeout: Duration,
        idle_timeout: Duration,
    ) -> bool {
        match self.mode() {
            ChannelMode::Handshake => now - self.created_at >= handshake_timeout,
            ChannelMode::Established => now - self.last_activity() >= idle_timeout,
        }
    }

    pub fn mode(&self) -> ChannelMode {
        FromPrimitive::from_u8(self.mode.load(Ordering::SeqCst)).unwrap()
    }

    pub fn set_mode(&self, mode: ChannelMode) {
        self.mode.store(mode as u8, Ordering::SeqCst);
    }

    pub fn should_drop(&self, traffic_type: TrafficType) -> bool {
        self.write_queue.free_capacity(traffic_type) == 0
    }

    pub fn send(&self, buffer: &[u8], traffic_type: TrafficType) -> bool {
        if self.is_closed() {
            return false;
        }

        if self.should_drop(traffic_type) {
            return false;
        }

        let should_pass = self.limiter.should_pass(buffer.len(), traffic_type);
        if !should_pass {
            return false;
        }

        // TODO don't copy into vec. Split into fixed size packets
        self.write_queue
            .try_insert(Arc::new(buffer.to_vec()), traffic_type)
    }

    pub fn free_capacity(&self, traffic_type: TrafficType) -> usize {
        self.write_queue.free_capacity(traffic_type)
    }

    pub fn queue_len(&self) -> usize {
        self.write_queue.len()
    }

    pub async fn pop(&self) -> Option<Entry> {
        self.write_queue.pop().await
    }

    pub fn cancelled(&self) -> WaitForCancellationFuture<'_> {
        self.cancel_token.cancelled()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel_token.is_cancelled()
    }

    pub fn read_succeeded(&self, count: usize, now: Timestamp) {
        self.stats
            .read_succeeded
            .fetch_add(count, Ordering::Relaxed);
        self.set_last_activity(now);
    }

    pub fn read_failed(&self) {
        self.stats.read_failed.fetch_add(1, Ordering::Relaxed);
        self.close();
    }
}

impl PartialEq for Channel {
    fn eq(&self, other: &Self) -> bool {
        self.channel_id() == other.channel_id()
    }
}

impl Eq for Channel {}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel")
            .field("id", &self.channel_id.as_usize())
            .field("peer", &self.peer_addr())
            .finish()
    }
}

struct PeerInfo {
    node_id: Option<NodeId>,
    peering_addr: Option<SocketAddrV6>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug() {
        let channel = Channel::new_test_instance();
        let output = format!("{:?}", channel);
        assert_eq!("Channel { id: 42, peer: [::ffff:10:0:0:2]:2222 }", output);
    }
}
