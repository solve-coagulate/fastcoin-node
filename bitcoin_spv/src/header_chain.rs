use std::collections::{HashMap, HashSet, VecDeque};

use bitcoin::{
    BlockHash, Network, Target,
    block::Header,
    consensus::{Params, deserialize, encode::Error as DecodeError, serialize},
    hashes::Hash,
    pow::{CompactTarget, Work},
};
use thiserror::Error;

use crate::{BitcoinNetwork, VerifiedBitcoinHeader};

const HEADER_SIZE: usize = 80;
const MAX_FUTURE_BLOCK_TIME_SECONDS: u64 = 2 * 60 * 60;
const TESTNET4_MAX_TIMEWARP_SECONDS: u32 = 600;
const MAX_PARALLEL_POW_CHECKS: usize = 4;
const MIN_PARALLEL_POW_BATCH_SIZE: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeaderAcceptance {
    AlreadyKnown,
    StoredSideChain { height: u32 },
    NewBestChain { fork_height: u32, tip_height: u32 },
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum HeaderChainError {
    #[error("Bitcoin header must be exactly 80 bytes")]
    InvalidHeaderSize,
    #[error("Bitcoin header could not be decoded: {0}")]
    MalformedHeader(String),
    #[error("Bitcoin header references an unknown parent")]
    UnknownParent,
    #[error("Bitcoin header timestamp is not greater than median time past")]
    MedianTimePast,
    #[error("Bitcoin header timestamp is too far in the future")]
    FutureTimestamp,
    #[error("Bitcoin header violates Testnet4's difficulty-period timewarp rule")]
    Timewarp,
    #[error("Bitcoin header has an invalid proof-of-work target")]
    InvalidTarget,
    #[error("Bitcoin header has an unexpected difficulty target")]
    UnexpectedTarget,
    #[error("Bitcoin header does not satisfy proof of work")]
    InvalidProofOfWork,
    #[error("Bitcoin header height overflow")]
    HeightOverflow,
    #[error("persisted Bitcoin headers contain a missing parent or cycle")]
    IncompletePersistedChain,
    #[error("persisted active Bitcoin tip is not on a best-work chain")]
    InvalidPersistedActiveTip,
    #[error("Bitcoin header candidate was based on a stale verifier tip")]
    StaleHeaderUpdate,
}

struct HeaderEntry {
    header: Header,
    height: u32,
    chainwork: Work,
}

/// In-memory Bitcoin header DAG and best cumulative-work chain.
///
/// This validates header continuity, median time past, target transitions,
/// Testnet4 BIP94, proof of work, and chainwork selection. Persistence and
/// provider synchronization are layered on this type by the node.
pub struct HeaderChain {
    bitcoin_network: BitcoinNetwork,
    params: Params,
    entries: HashMap<BlockHash, HeaderEntry>,
    active_chain: Vec<BlockHash>,
}

/// A validated but unpublished header. Ordinary extensions carry only the
/// single new entry; a full active-chain vector is allocated only for a reorg.
pub struct HeaderCandidate {
    base_tip: BlockHash,
    hash: BlockHash,
    entry: Option<HeaderEntry>,
    acceptance: HeaderAcceptance,
    active_update: ActiveChainUpdate,
}

/// Metadata for a sequence of headers that extends the current active tip.
/// The entries are visible to other verifier users only after the caller's
/// persistence closure returns successfully.
pub struct ActiveHeaderExtensionBatch {
    pub base_height: u32,
    pub start_height: u32,
    pub base_hash: [u8; 32],
    pub genesis_hash: [u8; 32],
    pub tip_height: u32,
    pub tip_hash: [u8; 32],
    pub tip_chainwork: [u8; 32],
    pub entries: Vec<ActiveHeaderExtensionEntry>,
}

pub struct ActiveHeaderExtensionEntry {
    pub height: u32,
    pub hash: [u8; 32],
}

enum ActiveChainUpdate {
    None,
    Append,
    Replace(Vec<BlockHash>),
}

impl HeaderCandidate {
    pub fn hash(&self) -> BlockHash {
        self.hash
    }

    pub fn acceptance(&self) -> &HeaderAcceptance {
        &self.acceptance
    }

    pub fn active_hash(&self, height: u32) -> Option<BlockHash> {
        match &self.active_update {
            ActiveChainUpdate::None => None,
            ActiveChainUpdate::Append => self
                .entry
                .as_ref()
                .filter(|entry| entry.height == height)
                .map(|_| self.hash),
            ActiveChainUpdate::Replace(chain) => chain.get(height as usize).copied(),
        }
    }

    pub fn tip_chainwork(&self) -> Option<[u8; 32]> {
        self.entry
            .as_ref()
            .map(|entry| entry.chainwork.to_be_bytes())
    }
}

impl HeaderChain {
    pub fn new(bitcoin_network: BitcoinNetwork) -> Self {
        let network = to_bitcoin_network(bitcoin_network);
        let params = Params::new(network);
        let genesis = bitcoin::blockdata::constants::genesis_block(&params).header;
        let hash = genesis.block_hash();
        let entry = HeaderEntry {
            header: genesis,
            height: 0,
            chainwork: genesis.work(),
        };

        Self {
            bitcoin_network,
            params,
            entries: HashMap::from([(hash, entry)]),
            active_chain: vec![hash],
        }
    }

    pub fn bitcoin_network(&self) -> BitcoinNetwork {
        self.bitcoin_network
    }

    pub fn genesis_hash(&self) -> BlockHash {
        self.active_chain[0]
    }

    pub fn tip_height(&self) -> u32 {
        (self.active_chain.len() - 1) as u32
    }

    pub fn tip_hash(&self) -> BlockHash {
        *self.active_chain.last().expect("genesis always exists")
    }

    pub fn tip_chainwork(&self) -> [u8; 32] {
        let tip = self
            .entries
            .get(&self.tip_hash())
            .expect("genesis always exists");
        tip.chainwork.to_be_bytes()
    }

    pub fn header_height(&self, hash: BlockHash) -> Option<u32> {
        self.entries.get(&hash).map(|entry| entry.height)
    }

    /// Rebuild the validated header DAG from opaque stored raw headers.
    /// Every record is revalidated; storage alone never makes a header trusted.
    pub fn restore_headers(
        &mut self,
        records: impl IntoIterator<Item = Vec<u8>>,
        preferred_active_tip: Option<BlockHash>,
        now_seconds: u64,
    ) -> Result<(), HeaderChainError> {
        let mut children = HashMap::<BlockHash, Vec<(BlockHash, Vec<u8>)>>::new();
        let mut seen = HashSet::new();
        for record in records {
            let header: Header = deserialize(&record).map_err(|error: DecodeError| {
                HeaderChainError::MalformedHeader(error.to_string())
            })?;
            let hash = header.block_hash();
            if self.entries.contains_key(&hash) || !seen.insert(hash) {
                continue;
            }
            children
                .entry(header.prev_blockhash)
                .or_default()
                .push((hash, record));
        }

        let mut ready: VecDeque<_> = self.entries.keys().copied().collect();
        while let Some(parent_hash) = ready.pop_front() {
            if let Some(descendants) = children.remove(&parent_hash) {
                for (hash, record) in descendants {
                    self.accept_header(&record, now_seconds)?;
                    ready.push_back(hash);
                }
            }
        }
        if !children.is_empty() {
            return Err(HeaderChainError::IncompletePersistedChain);
        }
        if let Some(preferred_tip) = preferred_active_tip {
            let preferred = self
                .entries
                .get(&preferred_tip)
                .ok_or(HeaderChainError::IncompletePersistedChain)?;
            let current = self
                .entries
                .get(&self.tip_hash())
                .expect("genesis always exists");
            if preferred.chainwork < current.chainwork {
                return Err(HeaderChainError::InvalidPersistedActiveTip);
            }
            self.active_chain = self.path_to_genesis(preferred_tip)?;
        }
        Ok(())
    }

    pub fn active_hash(&self, height: u32) -> Option<BlockHash> {
        self.active_chain.get(height as usize).copied()
    }

    /// Return an exponentially spaced active-chain locator, newest first, with
    /// genesis always included so peers can recover from deep reorgs.
    pub fn block_locator(&self) -> Vec<[u8; 32]> {
        let mut locator = Vec::with_capacity(32);
        let mut height = self.tip_height();
        let mut step = 1u32;
        loop {
            if let Some(hash) = self.active_hash(height) {
                locator.push(hash.to_byte_array());
            }
            if height == 0 || locator.len() >= 31 {
                break;
            }
            if locator.len() > 10 {
                step = step.saturating_mul(2);
            }
            height = height.saturating_sub(step);
        }
        if locator.last().copied() != Some(self.genesis_hash().to_byte_array()) {
            locator.push(self.genesis_hash().to_byte_array());
        }
        locator
    }

    pub fn block_locator_with_hint(&self, hint: [u8; 32]) -> Vec<[u8; 32]> {
        let mut locator = self.block_locator();
        let genesis = locator.pop().expect("Bitcoin locator contains genesis");
        if hint == genesis {
            locator.push(genesis);
            return locator;
        }
        let mut result = Vec::with_capacity(32);
        result.push(hint);
        for hash in locator {
            if hash != hint && result.len() < 31 {
                result.push(hash);
            }
        }
        result.push(genesis);
        result
    }

    /// Find the highest locator hash on this node's active chain and return the
    /// following bounded header range. If there is no common locator, return the
    /// chain from its genesis header, matching Fastcoin's ASC_PULL wire contract.
    pub fn headers_after_locator(&self, locator: &[[u8; 32]], count: u16) -> (u32, Vec<[u8; 80]>) {
        let locator: HashSet<_> = locator
            .iter()
            .copied()
            .map(BlockHash::from_byte_array)
            .collect();
        let common_height = self
            .active_chain
            .iter()
            .enumerate()
            .rev()
            .find_map(|(height, hash)| locator.contains(hash).then_some(height as u32));
        let start_height = common_height.map_or(0, |height| height.saturating_add(1));
        let headers = (0..count)
            .filter_map(|offset| start_height.checked_add(u32::from(offset)))
            .filter_map(|height| self.active_header_bytes(height))
            .collect();
        (start_height, headers)
    }

    pub fn active_header_bytes(&self, height: u32) -> Option<[u8; 80]> {
        let hash = self.active_hash(height)?;
        let entry = self.entries.get(&hash)?;
        Some(
            serialize(&entry.header)
                .try_into()
                .expect("Bitcoin headers serialize to exactly 80 bytes"),
        )
    }

    pub fn verified_active_header(&self, height: u32) -> Option<VerifiedBitcoinHeader> {
        let hash = self.active_hash(height)?;
        let entry = self.entries.get(&hash)?;
        Some(VerifiedBitcoinHeader::new(
            self.bitcoin_network,
            entry.height,
            hash,
            entry.header.merkle_root.to_byte_array(),
        ))
    }

    /// Add an untrusted serialized header after validating it against its parent.
    ///
    /// `now_seconds` is supplied by the caller to support deterministic clocks
    /// and to keep future-time validation explicit.
    pub fn accept_header(
        &mut self,
        raw_header: &[u8],
        now_seconds: u64,
    ) -> Result<HeaderAcceptance, HeaderChainError> {
        let candidate = self.stage_header(raw_header, now_seconds)?;
        let acceptance = candidate.acceptance.clone();
        self.commit_header(candidate)?;
        Ok(acceptance)
    }

    /// Validate and provisionally append a contiguous active-tip extension,
    /// then persist it through one caller-provided operation. The chain lock
    /// is held by the caller, so the provisional state cannot be observed
    /// before persistence succeeds. Validation, non-contiguity, or persistence
    /// failure restores the original active chain and removes staged entries.
    pub fn with_active_extension_batch<T, E>(
        &mut self,
        raw_headers: &[[u8; 80]],
        now_seconds: u64,
        persist: impl FnOnce(&ActiveHeaderExtensionBatch) -> Result<T, E>,
    ) -> Result<Option<Result<T, E>>, HeaderChainError> {
        if raw_headers.is_empty() {
            return Ok(None);
        }

        let original_len = self.active_chain.len();
        let base_height = self.tip_height();
        let base_hash = self.tip_hash();
        let mut inserted = Vec::with_capacity(raw_headers.len());
        let mut entries = Vec::with_capacity(raw_headers.len());
        let parsed_headers = raw_headers
            .iter()
            .map(|raw_header| Self::parse_header(raw_header))
            .collect::<Vec<_>>();
        let mut pow_results = self.precheck_pow_batch(&parsed_headers);

        for (index, parsed_header) in parsed_headers.into_iter().enumerate() {
            let header = match parsed_header {
                Ok(header) => header,
                Err(error) => {
                    self.rollback_active_extension(original_len, &inserted);
                    return Err(error);
                }
            };
            if header.prev_blockhash != self.tip_hash() {
                self.rollback_active_extension(original_len, &inserted);
                return Ok(None);
            }

            let pow_result = pow_results[index]
                .take()
                .expect("parsed headers have a proof-of-work result");
            let candidate = match self.stage_parsed_header(header, now_seconds, Some(pow_result)) {
                Ok(candidate) => candidate,
                Err(error) => {
                    self.rollback_active_extension(original_len, &inserted);
                    return Err(error);
                }
            };
            let expected_height = self.tip_height().saturating_add(1);
            if !matches!(
                candidate.acceptance(),
                HeaderAcceptance::NewBestChain { fork_height, tip_height }
                    if *fork_height == expected_height - 1 && *tip_height == expected_height
            ) {
                self.rollback_active_extension(original_len, &inserted);
                return Ok(None);
            }

            let hash = candidate.hash;
            if let Err(error) = self.commit_header(candidate) {
                self.rollback_active_extension(original_len, &inserted);
                return Err(error);
            }
            inserted.push(hash);
            entries.push(ActiveHeaderExtensionEntry {
                height: expected_height,
                hash: hash.to_byte_array(),
            });
        }

        let batch = ActiveHeaderExtensionBatch {
            base_height,
            start_height: base_height.saturating_add(1),
            base_hash: base_hash.to_byte_array(),
            genesis_hash: self.genesis_hash().to_byte_array(),
            tip_height: self.tip_height(),
            tip_hash: self.tip_hash().to_byte_array(),
            tip_chainwork: self
                .entries
                .get(&self.tip_hash())
                .expect("active tip exists")
                .chainwork
                .to_be_bytes(),
            entries,
        };
        let result = persist(&batch);
        if result.is_err() {
            self.rollback_active_extension(original_len, &inserted);
        }
        Ok(Some(result))
    }

    fn rollback_active_extension(&mut self, original_len: usize, inserted: &[BlockHash]) {
        for hash in inserted {
            self.entries.remove(hash);
        }
        self.active_chain.truncate(original_len);
    }

    pub fn stage_header(
        &self,
        raw_header: &[u8],
        now_seconds: u64,
    ) -> Result<HeaderCandidate, HeaderChainError> {
        let header = Self::parse_header(raw_header)?;
        self.stage_parsed_header(header, now_seconds, None)
    }

    fn parse_header(raw_header: &[u8]) -> Result<Header, HeaderChainError> {
        if raw_header.len() != HEADER_SIZE {
            return Err(HeaderChainError::InvalidHeaderSize);
        }
        deserialize(raw_header)
            .map_err(|error: DecodeError| HeaderChainError::MalformedHeader(error.to_string()))
    }

    fn stage_parsed_header(
        &self,
        header: Header,
        now_seconds: u64,
        prechecked_pow: Option<Result<BlockHash, HeaderChainError>>,
    ) -> Result<HeaderCandidate, HeaderChainError> {
        let (hash, pow_result) = match prechecked_pow {
            Some(Ok(hash)) => (hash, Ok(())),
            Some(Err(error)) => (header.block_hash(), Err(error)),
            None => (header.block_hash(), Ok(())),
        };
        if self.entries.contains_key(&hash) {
            return Ok(HeaderCandidate {
                base_tip: self.tip_hash(),
                hash,
                entry: None,
                acceptance: HeaderAcceptance::AlreadyKnown,
                active_update: ActiveChainUpdate::None,
            });
        }

        let parent = self
            .entries
            .get(&header.prev_blockhash)
            .ok_or(HeaderChainError::UnknownParent)?;
        let extends_active_tip = header.prev_blockhash == self.tip_hash();
        let height = parent
            .height
            .checked_add(1)
            .ok_or(HeaderChainError::HeightOverflow)?;

        self.validate_timestamp(&header, parent, height, now_seconds)?;
        let expected_bits = self.required_bits(&header, parent, height)?;
        if header.bits != expected_bits {
            return Err(HeaderChainError::UnexpectedTarget);
        }

        let target: Target = header.bits.into();
        if target == Target::ZERO || target > self.params.max_attainable_target {
            return Err(HeaderChainError::InvalidTarget);
        }
        pow_result?;
        if !target.is_met_by(hash) {
            return Err(HeaderChainError::InvalidProofOfWork);
        }

        let chainwork = parent.chainwork + header.work();
        let best_work = self
            .entries
            .get(&self.tip_hash())
            .expect("active tip is in the header map")
            .chainwork;
        let (acceptance, active_update) = if chainwork <= best_work {
            (
                HeaderAcceptance::StoredSideChain { height },
                ActiveChainUpdate::None,
            )
        } else if extends_active_tip {
            (
                HeaderAcceptance::NewBestChain {
                    fork_height: height - 1,
                    tip_height: height,
                },
                ActiveChainUpdate::Append,
            )
        } else {
            let mut replacement = self.path_to_genesis(header.prev_blockhash)?;
            replacement.push(hash);
            let common_prefix_len = self
                .active_chain
                .iter()
                .zip(&replacement)
                .take_while(|(old, new)| old == new)
                .count();
            let fork_height = common_prefix_len.saturating_sub(1) as u32;
            (
                HeaderAcceptance::NewBestChain {
                    fork_height,
                    tip_height: height,
                },
                ActiveChainUpdate::Replace(replacement),
            )
        };

        Ok(HeaderCandidate {
            base_tip: self.tip_hash(),
            hash,
            entry: Some(HeaderEntry {
                header,
                height,
                chainwork,
            }),
            acceptance,
            active_update,
        })
    }

    fn precheck_pow_batch(
        &self,
        parsed_headers: &[Result<Header, HeaderChainError>],
    ) -> Vec<Option<Result<BlockHash, HeaderChainError>>> {
        let available = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        let worker_count = if parsed_headers.len() >= MIN_PARALLEL_POW_BATCH_SIZE {
            available.min(MAX_PARALLEL_POW_CHECKS)
        } else {
            1
        };
        self.precheck_pow_batch_with_workers(parsed_headers, worker_count)
    }

    fn precheck_pow_batch_with_workers(
        &self,
        parsed_headers: &[Result<Header, HeaderChainError>],
        requested_workers: usize,
    ) -> Vec<Option<Result<BlockHash, HeaderChainError>>> {
        let mut results = (0..parsed_headers.len())
            .map(|_| None)
            .collect::<Vec<Option<Result<BlockHash, HeaderChainError>>>>();
        let worker_count = requested_workers.max(1).min(parsed_headers.len().max(1));
        let max_target = &self.params.max_attainable_target;

        if worker_count == 1 {
            for (index, parsed) in parsed_headers.iter().enumerate() {
                if let Ok(header) = parsed {
                    results[index] = Some(Self::precheck_pow(header, max_target));
                }
            }
            return results;
        }

        let chunk_size = parsed_headers.len().div_ceil(worker_count);

        std::thread::scope(|scope| {
            let workers = parsed_headers
                .chunks(chunk_size)
                .enumerate()
                .map(|(chunk_index, chunk)| {
                    let start = chunk_index * chunk_size;
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .enumerate()
                            .filter_map(|(offset, parsed)| {
                                parsed.as_ref().ok().map(|header| {
                                    (start + offset, Self::precheck_pow(header, max_target))
                                })
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect::<Vec<_>>();

            for worker in workers {
                for (index, result) in worker.join().expect("header proof-of-work worker panicked")
                {
                    results[index] = Some(result);
                }
            }
        });

        results
    }

    fn precheck_pow(header: &Header, max_target: &Target) -> Result<BlockHash, HeaderChainError> {
        let target: Target = header.bits.into();
        let hash = header.block_hash();
        // Contextual validation reports invalid targets in consensus order.
        if target != Target::ZERO && target <= *max_target && !target.is_met_by(hash) {
            return Err(HeaderChainError::InvalidProofOfWork);
        }
        Ok(hash)
    }

    pub fn commit_header(&mut self, candidate: HeaderCandidate) -> Result<(), HeaderChainError> {
        if self.tip_hash() != candidate.base_tip {
            return Err(HeaderChainError::StaleHeaderUpdate);
        }
        if let Some(entry) = candidate.entry {
            self.entries.insert(candidate.hash, entry);
        }
        match candidate.active_update {
            ActiveChainUpdate::None => {}
            ActiveChainUpdate::Append => self.active_chain.push(candidate.hash),
            ActiveChainUpdate::Replace(chain) => self.active_chain = chain,
        }
        Ok(())
    }

    fn validate_timestamp(
        &self,
        header: &Header,
        parent: &HeaderEntry,
        height: u32,
        now_seconds: u64,
    ) -> Result<(), HeaderChainError> {
        let mut timestamps = Vec::with_capacity(11);
        let mut hash = header.prev_blockhash;
        for _ in 0..11 {
            let Some(entry) = self.entries.get(&hash) else {
                break;
            };
            timestamps.push(entry.header.time);
            if entry.height == 0 {
                break;
            }
            hash = entry.header.prev_blockhash;
        }
        timestamps.sort_unstable();
        if !timestamps.is_empty() && header.time <= timestamps[timestamps.len() / 2] {
            return Err(HeaderChainError::MedianTimePast);
        }

        if header.time as u64 > now_seconds.saturating_add(MAX_FUTURE_BLOCK_TIME_SECONDS) {
            return Err(HeaderChainError::FutureTimestamp);
        }

        if self.bitcoin_network == BitcoinNetwork::Testnet4
            && height as u64 % self.params.difficulty_adjustment_interval() == 0
            && header.time
                < parent
                    .header
                    .time
                    .saturating_sub(TESTNET4_MAX_TIMEWARP_SECONDS)
        {
            return Err(HeaderChainError::Timewarp);
        }
        Ok(())
    }

    fn required_bits(
        &self,
        header: &Header,
        parent: &HeaderEntry,
        height: u32,
    ) -> Result<CompactTarget, HeaderChainError> {
        let interval = self.params.difficulty_adjustment_interval();
        let height = height as u64;
        let pow_limit_bits = self.params.max_attainable_target.to_compact_lossy();

        if height % interval != 0 {
            if self.params.allow_min_difficulty_blocks
                && header.time as u64
                    > parent.header.time as u64 + self.params.pow_target_spacing * 2
            {
                return Ok(pow_limit_bits);
            }

            if self.params.allow_min_difficulty_blocks {
                let mut cursor = parent;
                while cursor.height as u64 % interval != 0 && cursor.header.bits == pow_limit_bits {
                    cursor = self
                        .entries
                        .get(&cursor.header.prev_blockhash)
                        .ok_or(HeaderChainError::UnknownParent)?;
                }
                return Ok(cursor.header.bits);
            }
            return Ok(parent.header.bits);
        }

        if self.params.no_pow_retargeting {
            return Ok(parent.header.bits);
        }

        let first_height = height
            .checked_sub(interval)
            .ok_or(HeaderChainError::HeightOverflow)? as u32;
        let first_hash = self
            .ancestor_hash(parent, first_height)
            .ok_or(HeaderChainError::UnknownParent)?;
        let first = self
            .entries
            .get(&first_hash)
            .ok_or(HeaderChainError::UnknownParent)?;
        let actual_timespan = (parent.header.time as i64 - first.header.time as i64).clamp(
            (self.params.pow_target_timespan / 4) as i64,
            (self.params.pow_target_timespan * 4) as i64,
        ) as u64;

        // Testnet4's BIP94 uses the first block of the period as the target
        // source, preserving the period's real difficulty after min-difficulty
        // exceptions. Mainnet uses the previous header's target.
        let base_bits = if self.bitcoin_network == BitcoinNetwork::Testnet4 {
            first.header.bits
        } else {
            parent.header.bits
        };
        Ok(CompactTarget::from_next_work_required(
            base_bits,
            actual_timespan,
            &self.params,
        ))
    }

    fn ancestor_hash<'a>(&'a self, mut entry: &'a HeaderEntry, height: u32) -> Option<BlockHash> {
        if height > entry.height {
            return None;
        }
        while entry.height > height {
            entry = self.entries.get(&entry.header.prev_blockhash)?;
        }
        Some(entry.header.block_hash())
    }

    fn path_to_genesis(&self, mut hash: BlockHash) -> Result<Vec<BlockHash>, HeaderChainError> {
        let mut path = Vec::new();
        loop {
            path.push(hash);
            let entry = self
                .entries
                .get(&hash)
                .ok_or(HeaderChainError::UnknownParent)?;
            if entry.height == 0 {
                break;
            }
            hash = entry.header.prev_blockhash;
        }
        path.reverse();
        Ok(path)
    }
}

pub fn genesis_hash(bitcoin_network: BitcoinNetwork) -> BlockHash {
    let network = to_bitcoin_network(bitcoin_network);
    bitcoin::blockdata::constants::genesis_block(network).block_hash()
}

fn to_bitcoin_network(bitcoin_network: BitcoinNetwork) -> Network {
    match bitcoin_network {
        BitcoinNetwork::Mainnet => Network::Bitcoin,
        BitcoinNetwork::Testnet4 => Network::Testnet4,
        BitcoinNetwork::Regtest => Network::Regtest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_testnet4_chain() -> HeaderChain {
        let mut chain = HeaderChain::new(BitcoinNetwork::Testnet4);
        let interval = chain.params.difficulty_adjustment_interval();
        let target_timespan = chain.params.pow_target_timespan;
        let pow_limit_bits = chain.params.max_attainable_target.to_compact_lossy();
        let period_start_bits = CompactTarget::from_consensus(0x1c7f_ffff);

        // Build a synthetic ancestry directly so this consensus-rule test does
        // not need to mine thousands of testnet-difficulty headers.
        chain.entries.clear();
        let start_time = 1_700_000_000u32;
        let mut previous_hash = BlockHash::all_zeros();
        for height in 0..interval {
            let time = start_time + (target_timespan * height / (interval - 1)) as u32;
            let bits = if height == 0 {
                period_start_bits
            } else if height == interval - 1 {
                pow_limit_bits
            } else {
                period_start_bits
            };
            let header = Header {
                version: bitcoin::block::Version::from_consensus(1),
                prev_blockhash: previous_hash,
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time,
                bits,
                nonce: height as u32,
            };
            previous_hash = header.block_hash();
            chain.entries.insert(
                previous_hash,
                HeaderEntry {
                    chainwork: header.work(),
                    header,
                    height: height as u32,
                },
            );
        }
        chain
    }

    #[test]
    fn testnet4_retargets_at_the_network_boundary_from_period_start_bits() {
        let chain = synthetic_testnet4_chain();
        let interval = chain.params.difficulty_adjustment_interval() as u32;
        let parent = chain
            .entries
            .values()
            .find(|entry| entry.height == interval - 1)
            .unwrap();
        let parent_hash = parent.header.block_hash();
        let candidate = Header {
            version: bitcoin::block::Version::from_consensus(1),
            prev_blockhash: parent_hash,
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time: parent.header.time + 600,
            bits: parent.header.bits,
            nonce: 0,
        };

        let actual_timespan = u64::from(parent.header.time - 1_700_000_000);
        assert_eq!(actual_timespan, chain.params.pow_target_timespan);
        let expected = CompactTarget::from_next_work_required(
            CompactTarget::from_consensus(0x1c7f_ffff),
            actual_timespan,
            &chain.params,
        );
        assert_eq!(
            chain.required_bits(&candidate, parent, interval).unwrap(),
            expected
        );
        assert_ne!(expected, parent.header.bits);

        // Before the boundary, normal timestamps restore the period's last
        // non-minimum target after any temporary minimum-difficulty blocks.
        assert_eq!(
            chain
                .required_bits(&candidate, parent, interval - 1)
                .unwrap(),
            CompactTarget::from_consensus(0x1c7f_ffff)
        );

        // Testnet4 still permits a minimum-difficulty block after a long delay.
        let delayed = Header {
            time: parent.header.time + 1_201,
            ..candidate
        };
        assert_eq!(
            chain.required_bits(&delayed, parent, interval - 1).unwrap(),
            chain.params.max_attainable_target.to_compact_lossy()
        );
    }

    #[test]
    fn header_sync_without_a_common_locator_starts_at_genesis() {
        let chain = HeaderChain::new(BitcoinNetwork::Regtest);
        let (start_height, headers) = chain.headers_after_locator(&[[7; 32]], 10);
        let genesis = bitcoin::blockdata::constants::genesis_block(Network::Regtest).header;
        let expected: [u8; 80] = bitcoin::consensus::serialize(&genesis).try_into().unwrap();

        assert_eq!(start_height, 0);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0], expected);
    }

    #[test]
    fn parallel_pow_prechecks_keep_results_at_their_header_indexes() {
        let chain = HeaderChain::new(BitcoinNetwork::Mainnet);
        let genesis = bitcoin::blockdata::constants::genesis_block(Network::Bitcoin).header;
        let mut headers = vec![Ok(genesis); MIN_PARALLEL_POW_BATCH_SIZE];
        let mut invalid_pow = genesis;
        invalid_pow.nonce = 0;
        headers[17] = Ok(invalid_pow);

        let results = chain.precheck_pow_batch_with_workers(&headers, MAX_PARALLEL_POW_CHECKS);

        assert_eq!(results.len(), headers.len());
        for (index, result) in results.into_iter().enumerate() {
            let result = result.expect("valid parsed headers receive precheck results");
            if index == 17 {
                assert_eq!(result, Err(HeaderChainError::InvalidProofOfWork));
            } else {
                assert_eq!(result, Ok(genesis.block_hash()));
            }
        }
    }
}
