use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tracing::trace;

use rsnano_ledger::{BlockSource, Ledger, LedgerSet};
use rsnano_network::ChannelId;
use rsnano_nullable_clock::SteadyClock;
use rsnano_types::{Block, BlockHash};
use rsnano_utils::{
    CancellationToken,
    stats::{StatsCollection, StatsSource},
    ticker::Tickable,
};

use super::UncheckedMap;
use crate::block_processing::{BlockContext, BlockProcessorQueue};

/// Re-enqueues an unchecked block when its missing dependency block got inserted into the ledger
#[derive(Clone)]
pub struct UncheckedBlockReenqueuer {
    unchecked: Arc<Mutex<UncheckedMap>>,
    ledger: Arc<Ledger>,
    process_queue: Arc<BlockProcessorQueue>,
    stats: Arc<UncheckedBlockReenqueuerStats>,
    clock: Arc<SteadyClock>,
    candidates: Vec<BlockHash>,
    satisfied_blocks: Arc<Mutex<Vec<Block>>>,
    max_satisfied_blocks: usize,
    batch_size: usize,
    next_search_start: BlockHash,
}

impl UncheckedBlockReenqueuer {
    pub fn new(
        unchecked: Arc<Mutex<UncheckedMap>>,
        ledger: Arc<Ledger>,
        process_queue: Arc<BlockProcessorQueue>,
        clock: Arc<SteadyClock>,
    ) -> Self {
        let max_satisfied_blocks = unchecked.lock().unwrap().max_blocks();
        Self {
            unchecked,
            ledger,
            process_queue,
            stats: Arc::new(UncheckedBlockReenqueuerStats::default()),
            clock,
            satisfied_blocks: Arc::new(Mutex::new(Vec::new())),
            max_satisfied_blocks,
            candidates: Vec::new(),
            batch_size: 1000,
            next_search_start: BlockHash::ZERO,
        }
    }

    pub fn new_null() -> Self {
        Self::new(
            Arc::new(Mutex::new(UncheckedMap::default())),
            Arc::new(Ledger::new_null()),
            Arc::new(BlockProcessorQueue::new_null()),
            Arc::new(SteadyClock::new_null()),
        )
    }

    pub fn set_batch_size(&mut self, batch_size: usize) {
        self.batch_size = batch_size;
    }

    pub(crate) fn stats(&self) -> &Arc<UncheckedBlockReenqueuerStats> {
        &self.stats
    }

    pub fn enqueue_blocks_with_dependency(&mut self, dependency_hash: BlockHash) {
        self.find_satisfied_blocks_for(dependency_hash);
        self.enqueue_satisfied_blocks();
    }

    fn find_satisfied_blocks_for(&mut self, dependency_hash: BlockHash) {
        let mut unchecked = self.unchecked.lock().unwrap();
        let mut satisfied = self.satisfied_blocks.lock().unwrap();
        let available = self.max_satisfied_blocks.saturating_sub(satisfied.len());
        unchecked.pop_dependend_blocks_limited(dependency_hash, &mut satisfied, available);
    }

    fn find_satisfied_blocks(&mut self) {
        self.fill_candidates();
        self.filter_satisfied_candidates();
        self.pop_satisfied_candidates();
    }

    fn fill_candidates(&mut self) {
        self.candidates.clear();
        let unchecked = self.unchecked.lock().unwrap();

        self.candidates.extend(
            unchecked
                .iter_start(self.next_search_start)
                .map(|(dependency_hash, _)| *dependency_hash)
                .take(self.batch_size),
        );

        self.next_search_start = self
            .candidates
            .last()
            .and_then(|i| i.inc())
            .unwrap_or(BlockHash::ZERO)
    }

    fn filter_satisfied_candidates(&mut self) {
        let any = self.ledger.any();
        self.candidates.retain(|h| any.block_exists(h));
    }

    fn pop_satisfied_candidates(&mut self) {
        let mut unchecked = self.unchecked.lock().unwrap();
        let mut satisfied = self.satisfied_blocks.lock().unwrap();
        for dependency_hash in self.candidates.drain(..) {
            let available = self.max_satisfied_blocks.saturating_sub(satisfied.len());
            if available == 0 {
                break;
            }
            unchecked.pop_dependend_blocks_limited(dependency_hash, &mut satisfied, available);
        }
    }

    fn enqueue_satisfied_blocks(&mut self) {
        // Hold the retry lock while attempting queue insertion so another
        // clone cannot refill capacity while this batch is in flight.
        let mut satisfied = self.satisfied_blocks.lock().unwrap();
        let batch_size = self.batch_size.min(satisfied.len());
        let blocks = satisfied.drain(..batch_size).collect::<Vec<_>>();
        for block in blocks {
            if self.process_queue.push(BlockContext::new(
                block.clone(),
                BlockSource::Unchecked,
                ChannelId::LOOPBACK,
            )) {
                self.stats
                    .unchecked_satisfied
                    .fetch_add(1, Ordering::Relaxed);
                trace!(block_hash = ?block.hash(), "Reenqueue unchecked block");
            } else {
                // The block was removed from the unchecked map once its
                // dependency arrived. Keep it here if the processor is full
                // so a later tick can try again instead of dropping it.
                satisfied.push(block);
            }
        }
    }

    fn discard_old_entries(&mut self) {
        let now = self.clock.now();
        let cutoff = now - Duration::from_mins(15);
        self.unchecked.lock().unwrap().discard_old_entries(cutoff);
    }
}

impl Tickable for UncheckedBlockReenqueuer {
    fn tick(&mut self, _cancel_token: &CancellationToken) {
        self.find_satisfied_blocks();
        self.enqueue_satisfied_blocks();
        self.discard_old_entries();
    }
}

#[derive(Default)]
pub(crate) struct UncheckedBlockReenqueuerStats {
    unchecked_satisfied: AtomicU64,
}

impl StatsSource for UncheckedBlockReenqueuerStats {
    fn collect_stats(&self, result: &mut StatsCollection) {
        result.insert(
            "unchecked",
            "satisfied",
            self.unchecked_satisfied.load(Ordering::Relaxed),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_processing::ProcessQueueConfig;
    use rsnano_nullable_clock::Timestamp;
    use rsnano_types::{Block, BlockHash, SavedBlock};
    use std::time::Duration;

    #[test]
    fn reenqueue_satisfied_block() {
        let now = Timestamp::new_test_instance();
        let dependency_block = SavedBlock::new_test_instance();
        let unchecked_block = Block::new_test_instance_with_key(2);

        let unchecked = Arc::new(Mutex::new(UncheckedMap::default()));
        unchecked
            .lock()
            .unwrap()
            .put(dependency_block.hash(), unchecked_block.clone(), now);

        let ledger = Arc::new(Ledger::new_null_builder().block(&dependency_block).finish());
        let process_queue = Arc::new(BlockProcessorQueue::default());
        let clock = Arc::new(SteadyClock::new_null());
        let mut reenqueuer =
            UncheckedBlockReenqueuer::new(unchecked, ledger, process_queue.clone(), clock);

        reenqueuer.tick(&CancellationToken::new_null());

        assert_eq!(process_queue.total_queue_len(), 1, "enqueued blocks count");
        let enqueued = process_queue.pop_blocking().unwrap().pop_front().unwrap();
        assert_eq!(enqueued.block.hash(), unchecked_block.hash());
        assert_eq!(enqueued.source, BlockSource::Unchecked);
    }

    #[test]
    fn retain_satisfied_block_when_processor_queue_rejects_it() {
        let now = Timestamp::new_test_instance();
        let dependency_block = SavedBlock::new_test_instance();
        let unchecked_block = Block::new_test_instance_with_key(2);
        let unchecked = Arc::new(Mutex::new(UncheckedMap::default()));
        unchecked
            .lock()
            .unwrap()
            .put(dependency_block.hash(), unchecked_block.clone(), now);

        let ledger = Arc::new(Ledger::new_null_builder().block(&dependency_block).finish());
        let process_queue = Arc::new(BlockProcessorQueue::new_null());
        let clock = Arc::new(SteadyClock::new_null());
        let mut reenqueuer =
            UncheckedBlockReenqueuer::new(unchecked.clone(), ledger, process_queue, clock);

        reenqueuer.enqueue_blocks_with_dependency(dependency_block.hash());

        assert!(unchecked.lock().unwrap().is_empty());
        assert_eq!(
            *reenqueuer.satisfied_blocks.lock().unwrap(),
            [unchecked_block]
        );
    }

    #[test]
    fn retry_after_queue_rejection_is_shared_with_ticker_clone() {
        let now = Timestamp::new_test_instance();
        let dependency_block = SavedBlock::new_test_instance();
        let unchecked_block = Block::new_test_instance_with_key(2);
        let filler_block = Block::new_test_instance_with_key(3);
        let unchecked = Arc::new(Mutex::new(UncheckedMap::default()));
        unchecked
            .lock()
            .unwrap()
            .put(dependency_block.hash(), unchecked_block.clone(), now);

        let ledger = Arc::new(Ledger::new_null_builder().block(&dependency_block).finish());
        let process_queue = Arc::new(BlockProcessorQueue::new(ProcessQueueConfig {
            max_system_queue: 1,
            ..Default::default()
        }));
        assert!(process_queue.push(BlockContext::new(
            filler_block,
            BlockSource::Unchecked,
            ChannelId::LOOPBACK,
        )));
        let clock = Arc::new(SteadyClock::new_null());
        let mut peer_reenqueuer = UncheckedBlockReenqueuer::new(
            unchecked.clone(),
            ledger.clone(),
            process_queue.clone(),
            clock.clone(),
        );
        let mut ticker_reenqueuer = peer_reenqueuer.clone();

        // The peer path removes the now-satisfied block, but the full queue
        // rejects it. Its retry must be visible to the separately registered
        // ticker clone.
        peer_reenqueuer.enqueue_blocks_with_dependency(dependency_block.hash());
        assert!(unchecked.lock().unwrap().is_empty());
        assert_eq!(process_queue.total_queue_len(), 1);

        process_queue.pop_blocking().unwrap();
        ticker_reenqueuer.tick(&CancellationToken::new_null());

        assert_eq!(process_queue.total_queue_len(), 1);
        let enqueued = process_queue.pop_blocking().unwrap().pop_front().unwrap();
        assert_eq!(enqueued.block.hash(), unchecked_block.hash());
        assert_eq!(enqueued.source, BlockSource::Unchecked);
    }

    #[test]
    fn retry_backlog_cap_leaves_overflow_in_unchecked_map() {
        let now = Timestamp::new_test_instance();
        let dependency_block = SavedBlock::new_test_instance();
        let first_unchecked = Block::new_test_instance_with_key(2);
        let overflow_unchecked = Block::new_test_instance_with_key(3);
        let unchecked = Arc::new(Mutex::new(UncheckedMap::new(2)));
        unchecked
            .lock()
            .unwrap()
            .put(dependency_block.hash(), first_unchecked.clone(), now);
        unchecked
            .lock()
            .unwrap()
            .put(dependency_block.hash(), overflow_unchecked.clone(), now);

        let ledger = Arc::new(Ledger::new_null_builder().block(&dependency_block).finish());
        let process_queue = Arc::new(BlockProcessorQueue::new(ProcessQueueConfig {
            max_system_queue: 1,
            ..Default::default()
        }));
        assert!(process_queue.push(BlockContext::new(
            Block::new_test_instance_with_key(4),
            BlockSource::Unchecked,
            ChannelId::LOOPBACK,
        )));
        let clock = Arc::new(SteadyClock::new_null());
        let mut reenqueuer =
            UncheckedBlockReenqueuer::new(unchecked.clone(), ledger, process_queue.clone(), clock);
        reenqueuer.max_satisfied_blocks = 1;

        reenqueuer.enqueue_blocks_with_dependency(dependency_block.hash());

        assert_eq!(reenqueuer.satisfied_blocks.lock().unwrap().len(), 1);
        assert_eq!(unchecked.lock().unwrap().len(), 1);
        assert!(
            unchecked
                .lock()
                .unwrap()
                .contains_dependency(dependency_block.hash())
        );

        // Once the retry backlog drains, the remaining satisfied dependency
        // can move from the bounded unchecked map into the processor queue.
        let (first_expected, overflow_expected) =
            if first_unchecked.hash() < overflow_unchecked.hash() {
                (&first_unchecked, &overflow_unchecked)
            } else {
                (&overflow_unchecked, &first_unchecked)
            };
        process_queue.pop_blocking().unwrap();
        reenqueuer.tick(&CancellationToken::new_null());
        let first = process_queue.pop_blocking().unwrap().pop_front().unwrap();
        assert_eq!(first.block.hash(), first_expected.hash());
        reenqueuer.enqueue_blocks_with_dependency(dependency_block.hash());

        let overflow = process_queue.pop_blocking().unwrap().pop_front().unwrap();
        assert_eq!(overflow.block.hash(), overflow_expected.hash());
        assert!(unchecked.lock().unwrap().is_empty());
    }

    #[test]
    fn dont_enqueue_if_dependency_still_isnt_satisfied() {
        let now = Timestamp::new_test_instance();
        let dependency_hash = BlockHash::from(123);
        let unchecked_block = Block::new_test_instance_with_key(2);

        let unchecked = Arc::new(Mutex::new(UncheckedMap::default()));
        unchecked
            .lock()
            .unwrap()
            .put(dependency_hash, unchecked_block.clone(), now);

        let ledger = Arc::new(Ledger::new_null());
        let process_queue = Arc::new(BlockProcessorQueue::default());
        let clock = Arc::new(SteadyClock::new_null());
        let mut reenqueuer =
            UncheckedBlockReenqueuer::new(unchecked, ledger, process_queue.clone(), clock);

        reenqueuer.tick(&CancellationToken::new_null());

        assert_eq!(process_queue.total_queue_len(), 0, "enqueued blocks count");
    }

    #[test]
    fn reenqueue_multiple() {
        let now = Timestamp::new_test_instance();
        let dependency_block1 = SavedBlock::new_test_instance_with_key(1);
        let unchecked_block1 = Block::new_test_instance_with_key(2);

        let dependency_block2 = SavedBlock::new_test_instance_with_key(3);
        let unchecked_block2 = Block::new_test_instance_with_key(4);

        let mut unchecked = UncheckedMap::default();
        unchecked.put(dependency_block1.hash(), unchecked_block1.clone(), now);
        unchecked.put(dependency_block2.hash(), unchecked_block2.clone(), now);
        let unchecked = Arc::new(Mutex::new(unchecked));

        let ledger = Arc::new(
            Ledger::new_null_builder()
                .block(&dependency_block1)
                .block(&dependency_block2)
                .finish(),
        );
        let process_queue = Arc::new(BlockProcessorQueue::default());
        let clock = Arc::new(SteadyClock::new_null());
        let mut reenqueuer =
            UncheckedBlockReenqueuer::new(unchecked, ledger, process_queue.clone(), clock);

        reenqueuer.tick(&CancellationToken::new_null());

        assert_eq!(process_queue.total_queue_len(), 2, "enqueued blocks count");
    }

    #[test]
    fn work_in_batches() {
        let now = Timestamp::new_test_instance();
        let dependency_block1 = SavedBlock::new_test_instance_with_key(1);
        let unchecked_block1 = Block::new_test_instance_with_key(2);

        let dependency_block2 = SavedBlock::new_test_instance_with_key(3);
        let unchecked_block2 = Block::new_test_instance_with_key(4);

        let dependency_block3 = SavedBlock::new_test_instance_with_key(5);
        let unchecked_block3 = Block::new_test_instance_with_key(6);

        let mut unchecked = UncheckedMap::default();
        unchecked.put(dependency_block1.hash(), unchecked_block1.clone(), now);
        unchecked.put(dependency_block2.hash(), unchecked_block2.clone(), now);
        unchecked.put(dependency_block3.hash(), unchecked_block3.clone(), now);
        let unchecked = Arc::new(Mutex::new(unchecked));

        let ledger = Arc::new(
            Ledger::new_null_builder()
                .block(&dependency_block1)
                .block(&dependency_block2)
                .block(&dependency_block3)
                .finish(),
        );
        let process_queue = Arc::new(BlockProcessorQueue::default());
        let clock = Arc::new(SteadyClock::new_null());
        let mut reenqueuer =
            UncheckedBlockReenqueuer::new(unchecked, ledger, process_queue.clone(), clock);
        reenqueuer.set_batch_size(2);

        reenqueuer.tick(&CancellationToken::new_null());
        assert_eq!(
            process_queue.total_queue_len(),
            2,
            "enqueued blocks count (first batch)"
        );

        reenqueuer.tick(&CancellationToken::new_null());
        assert_eq!(
            process_queue.total_queue_len(),
            3,
            "enqueued blocks count (second batch)"
        );
    }

    #[test]
    fn continue_search_from_last_tick() {
        let now = Timestamp::new_test_instance();
        let dependency_block1 = SavedBlock::new_test_instance_with_key(1);
        let unchecked_block1 = Block::new_test_instance_with_key(2);

        let dependency_block2 = SavedBlock::new_test_instance_with_key(3);
        let unchecked_block2 = Block::new_test_instance_with_key(4);

        let dependency_block3 = SavedBlock::new_test_instance_with_key(5);
        let unchecked_block3 = Block::new_test_instance_with_key(6);

        let mut unchecked = UncheckedMap::default();
        unchecked.put(dependency_block1.hash(), unchecked_block1.clone(), now);
        unchecked.put(dependency_block2.hash(), unchecked_block2.clone(), now);
        unchecked.put(dependency_block3.hash(), unchecked_block3.clone(), now);
        let unchecked = Arc::new(Mutex::new(unchecked));

        let mut blocks = vec![dependency_block1, dependency_block2, dependency_block3];
        blocks.sort_by_key(|b| b.hash());

        let ledger = Arc::new(Ledger::new_null_builder().block(&blocks[2]).finish());
        let process_queue = Arc::new(BlockProcessorQueue::default());
        let clock = Arc::new(SteadyClock::new_null());
        let mut reenqueuer =
            UncheckedBlockReenqueuer::new(unchecked, ledger, process_queue.clone(), clock);
        reenqueuer.set_batch_size(2);

        reenqueuer.tick(&CancellationToken::new_null());
        assert_eq!(
            process_queue.total_queue_len(),
            0,
            "enqueued blocks count (first batch)"
        );

        reenqueuer.tick(&CancellationToken::new_null());
        assert_eq!(
            process_queue.total_queue_len(),
            1,
            "enqueued blocks count (second batch)"
        );
    }

    #[test]
    fn discard_old_entries() {
        let now = Timestamp::new_test_instance();
        let dependency_block1 = SavedBlock::new_test_instance_with_key(1);
        let unchecked_block1 = Block::new_test_instance_with_key(2);

        let dependency_block2 = SavedBlock::new_test_instance_with_key(3);
        let unchecked_block2 = Block::new_test_instance_with_key(4);

        let dependency_block3 = SavedBlock::new_test_instance_with_key(5);
        let unchecked_block3 = Block::new_test_instance_with_key(6);

        let mut unchecked = UncheckedMap::default();
        unchecked.put(
            dependency_block1.hash(),
            unchecked_block1.clone(),
            now - Duration::from_mins(15),
        );
        unchecked.put(dependency_block2.hash(), unchecked_block2.clone(), now);
        unchecked.put(dependency_block3.hash(), unchecked_block3.clone(), now);
        let unchecked = Arc::new(Mutex::new(unchecked));

        let ledger = Arc::new(Ledger::new_null());
        let process_queue = Arc::new(BlockProcessorQueue::default());
        let clock = Arc::new(SteadyClock::new_null());
        let mut reenqueuer =
            UncheckedBlockReenqueuer::new(unchecked.clone(), ledger, process_queue.clone(), clock);

        reenqueuer.tick(&CancellationToken::new_null());

        assert_eq!(unchecked.lock().unwrap().len(), 2);
    }
}
