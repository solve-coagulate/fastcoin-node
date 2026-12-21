use rsnano_nullable_lmdb::{
    DatabaseFlags, Error, LmdbDatabase, LmdbEnvironment, RoCursor, Transaction, WriteFlags,
    WriteTransaction,
    sys::{MDB_FIRST, MDB_NEXT, MDB_SET_RANGE},
};

const HEADER_RECORDS_DB: &str = "fastcoin_bitcoin_headers";
const ACTIVE_CHAIN_DB: &str = "fastcoin_bitcoin_active";
const CLAIM_OUTPOINTS_DB: &str = "fastcoin_bitcoin_claims";
const CLAIMS_BY_BLOCK_DB: &str = "fastcoin_bitcoin_claims_by_block";
const CLAIM_EVIDENCE_DB: &str = "fastcoin_bitcoin_claim_evidence";
const EVIDENCE_DB: &str = "fastcoin_bitcoin_evidence";
const CANDIDATES_DB: &str = "fastcoin_bitcoin_candidates";

const HEADER_HASH_BYTES: usize = 32;
const OUTPOINT_KEY_BYTES: usize = 68;
const CLAIM_BY_BLOCK_KEY_BYTES: usize = 32 + OUTPOINT_KEY_BYTES;
const EVIDENCE_KEY_BYTES: usize = 64;
const EVIDENCE_CACHE_BYTES_KEY: [u8; EVIDENCE_KEY_BYTES] = [0xFF; EVIDENCE_KEY_BYTES];
const CANDIDATE_KEY_BYTES: usize = 96;
const CANDIDATE_PREFIX_BYTES: usize = 64;
// A 97-byte key cannot collide with any 96-byte candidate key.
const CANDIDATE_CACHE_BYTES_KEY: [u8; CANDIDATE_KEY_BYTES + 1] = [0xFF; CANDIDATE_KEY_BYTES + 1];
const CANDIDATE_VALUE_VERSION: u8 = 1;
const CANDIDATE_VALUE_PREFIX_BYTES: usize = 1 + 2;
const TIP_VALUE_BYTES: usize = 68;
const ACTIVE_HEIGHT_KEY_KIND: u8 = 0;
const ACTIVE_TIP_KEY_KIND: u8 = 1;

/// Maximum serialized evidence: the current 4 MB transaction limit plus the
/// fixed claim and 32-level Merkle-proof fields.
pub const MAX_BITCOIN_EVIDENCE_BYTES: usize = 4_000_000 + 1_101;
/// Bound untrusted peer/provider evidence retained in LMDB.
pub const MAX_BITCOIN_EVIDENCE_CACHE_BYTES: usize = 128 * 1024 * 1024;
/// Maximum raw transaction size retained in the untrusted account-candidate cache.
pub const MAX_BITCOIN_CANDIDATE_BYTES: usize = 4_000_000;
/// Bound peer-supplied raw transaction and account-announcement data retained in LMDB.
pub const MAX_BITCOIN_CANDIDATE_CACHE_BYTES: usize = 128 * 1024 * 1024;

/// Candidate identity scoped by Bitcoin network and Fastcoin account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BitcoinCandidateKey {
    pub bitcoin_genesis_hash: [u8; 32],
    pub account: [u8; 32],
    pub transaction_id: [u8; 32],
}

impl BitcoinCandidateKey {
    fn to_key(self) -> [u8; CANDIDATE_KEY_BYTES] {
        let mut key = [0; CANDIDATE_KEY_BYTES];
        key[..32].copy_from_slice(&self.bitcoin_genesis_hash);
        key[32..64].copy_from_slice(&self.account);
        key[64..].copy_from_slice(&self.transaction_id);
        key
    }

    fn from_key(key: &[u8]) -> Result<Self, BitcoinCandidateStoreError> {
        if key.len() != CANDIDATE_KEY_BYTES {
            return Err(BitcoinCandidateStoreError::InvalidKeyLength { actual: key.len() });
        }
        Ok(Self {
            bitcoin_genesis_hash: key[..32].try_into().unwrap(),
            account: key[32..64].try_into().unwrap(),
            transaction_id: key[64..].try_into().unwrap(),
        })
    }
}

/// Opaque, untrusted transaction bytes retained for a known account. The
/// optional signed announcement is used by the separate unopened-account
/// discovery protocol; this store does not validate either field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcoinCandidate {
    pub raw_transaction: Vec<u8>,
    pub account_announcement: Vec<u8>,
}

#[derive(Debug)]
pub enum BitcoinCandidateStoreError {
    RawTransactionTooLarge { actual: usize, maximum: usize },
    AnnouncementTooLarge { actual: usize, maximum: usize },
    EmptyRawTransaction,
    CacheQuotaExceeded { attempted: usize, maximum: usize },
    InvalidCacheMetadata,
    InvalidKeyLength { actual: usize },
    InvalidValue(&'static str),
    Database(Error),
}

impl std::fmt::Display for BitcoinCandidateStoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RawTransactionTooLarge { actual, maximum } => write!(
                formatter,
                "Bitcoin candidate transaction is {actual} bytes; maximum is {maximum} bytes"
            ),
            Self::AnnouncementTooLarge { actual, maximum } => write!(
                formatter,
                "Bitcoin account announcement is {actual} bytes; maximum is {maximum} bytes"
            ),
            Self::EmptyRawTransaction => {
                formatter.write_str("Bitcoin candidate transaction is empty")
            }
            Self::CacheQuotaExceeded { attempted, maximum } => write!(
                formatter,
                "Bitcoin candidate cache would use {attempted} bytes; maximum is {maximum} bytes"
            ),
            Self::InvalidCacheMetadata => {
                formatter.write_str("Bitcoin candidate cache size metadata is malformed")
            }
            Self::InvalidKeyLength { actual } => write!(
                formatter,
                "Bitcoin candidate key must be {CANDIDATE_KEY_BYTES} bytes, got {actual}"
            ),
            Self::InvalidValue(reason) => {
                write!(formatter, "Invalid Bitcoin candidate record: {reason}")
            }
            Self::Database(error) => write!(formatter, "Bitcoin candidate database error: {error}"),
        }
    }
}

impl std::error::Error for BitcoinCandidateStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}

impl From<Error> for BitcoinCandidateStoreError {
    fn from(error: Error) -> Self {
        Self::Database(error)
    }
}

/// Scoped iterator over opaque candidate rows for one Bitcoin network/account.
pub struct BitcoinCandidateIterator<'txn> {
    cursor: RoCursor<'txn>,
    prefix: Vec<u8>,
    next_operation: u32,
    finished: bool,
}

impl Iterator for BitcoinCandidateIterator<'_> {
    type Item = Result<(BitcoinCandidateKey, BitcoinCandidate), BitcoinCandidateStoreError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let operation = std::mem::replace(&mut self.next_operation, MDB_NEXT);
        match self.cursor.get(
            (operation == MDB_SET_RANGE).then_some(self.prefix.as_slice()),
            None,
            operation,
        ) {
            Ok((Some(key), _)) if key == CANDIDATE_CACHE_BYTES_KEY => {
                self.finished = true;
                None
            }
            Ok((Some(key), value)) if key.starts_with(&self.prefix) => {
                let result = BitcoinCandidateKey::from_key(key).and_then(|key| {
                    decode_candidate_value(value).map(|candidate| (key, candidate))
                });
                if result.is_err() {
                    self.finished = true;
                }
                Some(result)
            }
            Ok(_) | Err(Error::NotFound) => {
                self.finished = true;
                None
            }
            Err(error) => {
                self.finished = true;
                Some(Err(error.into()))
            }
        }
    }
}

/// Unambiguous evidence key scoped to a Bitcoin network genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BitcoinEvidenceKey {
    pub bitcoin_genesis_hash: [u8; 32],
    pub transaction_id: [u8; 32],
}

impl BitcoinEvidenceKey {
    fn to_key(self) -> [u8; EVIDENCE_KEY_BYTES] {
        let mut key = [0; EVIDENCE_KEY_BYTES];
        key[..32].copy_from_slice(&self.bitcoin_genesis_hash);
        key[32..].copy_from_slice(&self.transaction_id);
        key
    }

    fn from_key(key: &[u8]) -> Result<Self, BitcoinEvidenceStoreError> {
        if key.len() != EVIDENCE_KEY_BYTES {
            return Err(BitcoinEvidenceStoreError::InvalidKeyLength { actual: key.len() });
        }
        Ok(Self {
            bitcoin_genesis_hash: key[..32].try_into().unwrap(),
            transaction_id: key[32..].try_into().unwrap(),
        })
    }
}

#[derive(Debug)]
pub enum BitcoinEvidenceStoreError {
    PayloadTooLarge { actual: usize, maximum: usize },
    InvalidKeyLength { actual: usize },
    CacheQuotaExceeded { attempted: usize, maximum: usize },
    InvalidCacheMetadata,
    Database(Error),
}

impl std::fmt::Display for BitcoinEvidenceStoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PayloadTooLarge { actual, maximum } => write!(
                formatter,
                "Bitcoin evidence payload is {actual} bytes; maximum is {maximum} bytes"
            ),
            Self::InvalidKeyLength { actual } => write!(
                formatter,
                "Bitcoin evidence key must be {EVIDENCE_KEY_BYTES} bytes, got {actual}"
            ),
            Self::CacheQuotaExceeded { attempted, maximum } => write!(
                formatter,
                "Bitcoin evidence cache would use {attempted} bytes; maximum is {maximum} bytes"
            ),
            Self::InvalidCacheMetadata => {
                formatter.write_str("Bitcoin evidence cache size metadata is malformed")
            }
            Self::Database(error) => write!(formatter, "Bitcoin evidence database error: {error}"),
        }
    }
}

impl std::error::Error for BitcoinEvidenceStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PayloadTooLarge { .. }
            | Self::InvalidKeyLength { .. }
            | Self::CacheQuotaExceeded { .. }
            | Self::InvalidCacheMetadata => None,
            Self::Database(error) => Some(error),
        }
    }
}

/// Streaming evidence iterator scoped to one Bitcoin network genesis.
pub struct BitcoinEvidenceIterator<'txn> {
    cursor: RoCursor<'txn>,
    prefix: Vec<u8>,
    next_operation: u32,
    finished: bool,
}

impl Iterator for BitcoinEvidenceIterator<'_> {
    type Item = Result<(BitcoinEvidenceKey, Vec<u8>), BitcoinEvidenceStoreError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        loop {
            let operation = std::mem::replace(&mut self.next_operation, MDB_NEXT);
            match self.cursor.get(
                (operation == MDB_SET_RANGE).then_some(self.prefix.as_slice()),
                None,
                operation,
            ) {
                Ok((Some(key), _)) if key == EVIDENCE_CACHE_BYTES_KEY => continue,
                Ok((Some(key), value)) if key.starts_with(&self.prefix) => {
                    let result = BitcoinEvidenceKey::from_key(key).map(|key| (key, value.to_vec()));
                    return Some(result);
                }
                Ok(_) | Err(Error::NotFound) => {
                    self.finished = true;
                    return None;
                }
                Err(error) => {
                    self.finished = true;
                    return Some(Err(error.into()));
                }
            }
        }
    }
}

#[derive(Debug)]
pub enum HeaderRecordReadError {
    Database(Error),
    InvalidHashKeyLength { length: usize },
}

impl std::fmt::Display for HeaderRecordReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(error) => write!(formatter, "Bitcoin header database error: {error}"),
            Self::InvalidHashKeyLength { length } => write!(
                formatter,
                "Bitcoin header record key must be 32 bytes, got {length}"
            ),
        }
    }
}

impl std::error::Error for HeaderRecordReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::InvalidHashKeyLength { .. } => None,
        }
    }
}

/// Streaming owned-row iterator for startup recovery. It copies one record at
/// a time and reports malformed hash keys without panicking.
pub struct HeaderRecordIterator<'txn> {
    cursor: RoCursor<'txn>,
    next_operation: u32,
    finished: bool,
}

impl Iterator for HeaderRecordIterator<'_> {
    type Item = Result<([u8; 32], Vec<u8>), HeaderRecordReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }

        let operation = std::mem::replace(&mut self.next_operation, MDB_NEXT);
        match self.cursor.get(None, None, operation) {
            Ok((Some(key), value)) if key.len() == HEADER_HASH_BYTES => {
                let mut hash = [0; HEADER_HASH_BYTES];
                hash.copy_from_slice(key);
                Some(Ok((hash, value.to_vec())))
            }
            Ok((Some(key), _)) => Some(Err(HeaderRecordReadError::InvalidHashKeyLength {
                length: key.len(),
            })),
            Ok((None, _)) => Some(Err(HeaderRecordReadError::InvalidHashKeyLength {
                length: 0,
            })),
            Err(Error::NotFound) => {
                self.finished = true;
                None
            }
            Err(error) => {
                self.finished = true;
                Some(Err(HeaderRecordReadError::Database(error)))
            }
        }
    }
}

impl From<Error> for BitcoinEvidenceStoreError {
    fn from(error: Error) -> Self {
        Self::Database(error)
    }
}

/// The persisted Bitcoin outpoint identity. Hash arrays use the Bitcoin
/// implementation's canonical 32-byte internal order, not display-order hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BitcoinOutpointKey {
    pub bitcoin_genesis_hash: [u8; 32],
    pub transaction_id: [u8; 32],
    pub output_index: u32,
}

impl BitcoinOutpointKey {
    fn to_key(self) -> [u8; OUTPOINT_KEY_BYTES] {
        let mut key = [0; OUTPOINT_KEY_BYTES];
        key[..32].copy_from_slice(&self.bitcoin_genesis_hash);
        key[32..64].copy_from_slice(&self.transaction_id);
        key[64..].copy_from_slice(&self.output_index.to_be_bytes());
        key
    }
}

/// Bitcoin best-chain tip metadata. `chain_work` is a 256-bit unsigned integer
/// encoded in big-endian order so byte ordering matches numeric ordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitcoinActiveTip {
    pub height: u32,
    pub block_hash: [u8; 32],
    pub chain_work: [u8; 32],
}

/// Result when inserting a claim mapping. An existing mapping is never
/// overwritten; callers can compare the returned block hash to make retries
/// idempotent or reject a competing claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimOutpointInsert {
    Inserted,
    AlreadyClaimedBy([u8; 32]),
}

/// Low-level LMDB tables for Bitcoin header-chain state and Fastcoin claims.
///
/// Header record values are opaque to this crate. The caller must only store
/// records after local Bitcoin header validation; this store does not establish
/// proof-of-work or active-chain validity itself.
pub struct LmdbBitcoinSpvStore {
    header_records: LmdbDatabase,
    active_chain: LmdbDatabase,
    claim_outpoints: LmdbDatabase,
    claims_by_block: LmdbDatabase,
    claim_evidence: LmdbDatabase,
    evidence: LmdbDatabase,
    candidates: LmdbDatabase,
}

impl LmdbBitcoinSpvStore {
    pub(crate) fn new_null() -> Self {
        Self {
            header_records: LmdbDatabase::new_null(10_001),
            active_chain: LmdbDatabase::new_null(10_002),
            claim_outpoints: LmdbDatabase::new_null(10_003),
            claims_by_block: LmdbDatabase::new_null(10_004),
            claim_evidence: LmdbDatabase::new_null(10_005),
            evidence: LmdbDatabase::new_null(10_006),
            candidates: LmdbDatabase::new_null(10_007),
        }
    }

    pub fn new(env: &LmdbEnvironment) -> anyhow::Result<Self> {
        Ok(Self {
            header_records: env.create_db(Some(HEADER_RECORDS_DB), DatabaseFlags::empty())?,
            active_chain: env.create_db(Some(ACTIVE_CHAIN_DB), DatabaseFlags::empty())?,
            claim_outpoints: env.create_db(Some(CLAIM_OUTPOINTS_DB), DatabaseFlags::empty())?,
            claims_by_block: env.create_db(Some(CLAIMS_BY_BLOCK_DB), DatabaseFlags::empty())?,
            claim_evidence: env.create_db(Some(CLAIM_EVIDENCE_DB), DatabaseFlags::empty())?,
            evidence: env.create_db(Some(EVIDENCE_DB), DatabaseFlags::empty())?,
            candidates: env.create_db(Some(CANDIDATES_DB), DatabaseFlags::empty())?,
        })
    }

    /// Store an opaque serialized header record under its canonical hash.
    pub fn put_header_record(
        &self,
        txn: &mut WriteTransaction,
        hash: &[u8; 32],
        record: &[u8],
    ) -> Result<(), Error> {
        txn.put(self.header_records, hash, record, WriteFlags::empty())
    }

    pub fn get_header_record<'txn>(
        &self,
        txn: &'txn dyn Transaction,
        hash: &[u8; 32],
    ) -> Result<Option<&'txn [u8]>, Error> {
        match txn.get(self.header_records, hash) {
            Ok(record) => Ok(Some(record)),
            Err(Error::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Iterate over all stored header records under `txn`, copying one row at
    /// a time so startup recovery does not require holding the whole store in
    /// memory. Record contents remain opaque. A malformed hash key is yielded
    /// as an error and iteration continues with the next database row.
    pub fn iter_header_records<'txn>(
        &self,
        txn: &'txn dyn Transaction,
    ) -> Result<HeaderRecordIterator<'txn>, Error> {
        Ok(HeaderRecordIterator {
            cursor: txn.open_ro_cursor(self.header_records)?,
            next_operation: MDB_FIRST,
            finished: false,
        })
    }

    pub fn delete_header_record(
        &self,
        txn: &mut WriteTransaction,
        hash: &[u8; 32],
    ) -> Result<(), Error> {
        match txn.delete(self.header_records, hash, None) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Persist opaque serialized Bitcoin evidence. This enforces only a size
    /// bound; callers must verify all transaction and proof contents locally.
    pub fn put_evidence(
        &self,
        txn: &mut WriteTransaction,
        key: BitcoinEvidenceKey,
        payload: &[u8],
    ) -> Result<(), BitcoinEvidenceStoreError> {
        self.put_evidence_with_limit(txn, key, payload, MAX_BITCOIN_EVIDENCE_CACHE_BYTES)
    }

    fn put_evidence_with_limit(
        &self,
        txn: &mut WriteTransaction,
        key: BitcoinEvidenceKey,
        payload: &[u8],
        cache_limit: usize,
    ) -> Result<(), BitcoinEvidenceStoreError> {
        if payload.len() > MAX_BITCOIN_EVIDENCE_BYTES {
            return Err(BitcoinEvidenceStoreError::PayloadTooLarge {
                actual: payload.len(),
                maximum: MAX_BITCOIN_EVIDENCE_BYTES,
            });
        }
        let key = key.to_key();
        let existing_length = match txn.get(self.evidence, &key) {
            Ok(existing) => existing.len(),
            Err(Error::NotFound) => 0,
            Err(error) => return Err(error.into()),
        };
        let current_bytes = self.evidence_cache_bytes(txn)?;
        let attempted = current_bytes
            .saturating_sub(existing_length)
            .saturating_add(payload.len());
        // Evidence is an untrusted cache. If it is full, evict rows in stable
        // LMDB key order until the incoming row fits. Claim mappings and
        // validated header databases are separate and are never touched here.
        // Exclude the target key: its old value is already accounted for above.
        let mut resulting_bytes = attempted;
        let mut evictions = Vec::new();
        if resulting_bytes > cache_limit {
            {
                let cursor = txn.open_ro_cursor(self.evidence)?;
                let mut operation = MDB_FIRST;
                loop {
                    match cursor.get(None, None, operation) {
                        Ok((Some(candidate), value)) => {
                            operation = MDB_NEXT;
                            if candidate == EVIDENCE_CACHE_BYTES_KEY || candidate == key {
                                continue;
                            }
                            evictions.push((candidate.to_vec(), value.len()));
                            resulting_bytes = resulting_bytes.saturating_sub(value.len());
                            if resulting_bytes <= cache_limit {
                                break;
                            }
                        }
                        Ok((None, _)) | Err(Error::NotFound) => break,
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
        if resulting_bytes > cache_limit {
            return Err(BitcoinEvidenceStoreError::CacheQuotaExceeded {
                attempted: resulting_bytes,
                maximum: cache_limit,
            });
        }
        for (candidate, _) in evictions {
            txn.delete(self.evidence, &candidate, None)?;
        }
        txn.put(self.evidence, &key, payload, WriteFlags::empty())?;
        txn.put(
            self.evidence,
            &EVIDENCE_CACHE_BYTES_KEY,
            &(resulting_bytes as u64).to_be_bytes(),
            WriteFlags::empty(),
        )?;
        Ok(())
    }

    pub fn get_evidence<'txn>(
        &self,
        txn: &'txn dyn Transaction,
        key: BitcoinEvidenceKey,
    ) -> Result<Option<&'txn [u8]>, Error> {
        match txn.get(self.evidence, &key.to_key()) {
            Ok(payload) => Ok(Some(payload)),
            Err(Error::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Iterate evidence payloads for one Bitcoin network genesis in txid order.
    pub fn iter_evidence<'txn>(
        &self,
        txn: &'txn dyn Transaction,
        bitcoin_genesis_hash: &[u8; 32],
    ) -> Result<BitcoinEvidenceIterator<'txn>, BitcoinEvidenceStoreError> {
        Ok(BitcoinEvidenceIterator {
            cursor: txn.open_ro_cursor(self.evidence)?,
            prefix: bitcoin_genesis_hash.to_vec(),
            next_operation: MDB_SET_RANGE,
            finished: false,
        })
    }

    /// Persist untrusted candidate bytes for an account. The caller must
    /// validate the Bitcoin transaction ID, burn script, proof, and local
    /// active-chain membership before treating these bytes as evidence.
    pub fn put_candidate(
        &self,
        txn: &mut WriteTransaction,
        key: BitcoinCandidateKey,
        candidate: &BitcoinCandidate,
    ) -> Result<(), BitcoinCandidateStoreError> {
        self.put_candidate_with_limit(txn, key, candidate, MAX_BITCOIN_CANDIDATE_CACHE_BYTES)
    }

    fn put_candidate_with_limit(
        &self,
        txn: &mut WriteTransaction,
        key: BitcoinCandidateKey,
        candidate: &BitcoinCandidate,
        cache_limit: usize,
    ) -> Result<(), BitcoinCandidateStoreError> {
        if candidate.raw_transaction.is_empty() {
            return Err(BitcoinCandidateStoreError::EmptyRawTransaction);
        }
        if candidate.raw_transaction.len() > MAX_BITCOIN_CANDIDATE_BYTES {
            return Err(BitcoinCandidateStoreError::RawTransactionTooLarge {
                actual: candidate.raw_transaction.len(),
                maximum: MAX_BITCOIN_CANDIDATE_BYTES,
            });
        }
        if candidate.account_announcement.len() > u16::MAX as usize {
            return Err(BitcoinCandidateStoreError::AnnouncementTooLarge {
                actual: candidate.account_announcement.len(),
                maximum: u16::MAX as usize,
            });
        }

        let payload = encode_candidate_value(candidate);
        let key = key.to_key();
        let existing_length = match txn.get(self.candidates, &key) {
            Ok(existing) => {
                decode_candidate_value(existing)?;
                existing.len()
            }
            Err(Error::NotFound) => 0,
            Err(error) => return Err(error.into()),
        };
        let current_bytes = self.candidate_cache_bytes(txn)?;
        let mut resulting_bytes = current_bytes
            .saturating_sub(existing_length)
            .saturating_add(payload.len());
        if resulting_bytes > cache_limit {
            let mut evictions = Vec::new();
            {
                let cursor = txn.open_ro_cursor(self.candidates)?;
                let mut operation = MDB_FIRST;
                loop {
                    match cursor.get(None, None, operation) {
                        Ok((Some(candidate_key), value)) => {
                            operation = MDB_NEXT;
                            if candidate_key == CANDIDATE_CACHE_BYTES_KEY || candidate_key == key {
                                continue;
                            }
                            if candidate_key.len() != CANDIDATE_KEY_BYTES {
                                return Err(BitcoinCandidateStoreError::InvalidKeyLength {
                                    actual: candidate_key.len(),
                                });
                            }
                            decode_candidate_value(value)?;
                            evictions.push((candidate_key.to_vec(), value.len()));
                            resulting_bytes = resulting_bytes.saturating_sub(value.len());
                            if resulting_bytes <= cache_limit {
                                break;
                            }
                        }
                        Ok((None, _)) | Err(Error::NotFound) => break,
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            for (candidate_key, _) in evictions {
                txn.delete(self.candidates, &candidate_key, None)?;
            }
        }
        if resulting_bytes > cache_limit {
            return Err(BitcoinCandidateStoreError::CacheQuotaExceeded {
                attempted: resulting_bytes,
                maximum: cache_limit,
            });
        }
        txn.put(self.candidates, &key, &payload, WriteFlags::empty())?;
        txn.put(
            self.candidates,
            &CANDIDATE_CACHE_BYTES_KEY,
            &(resulting_bytes as u64).to_be_bytes(),
            WriteFlags::empty(),
        )?;
        Ok(())
    }

    /// Read an untrusted account candidate by its network/account/txid key.
    pub fn get_candidate(
        &self,
        txn: &dyn Transaction,
        key: BitcoinCandidateKey,
    ) -> Result<Option<BitcoinCandidate>, BitcoinCandidateStoreError> {
        match txn.get(self.candidates, &key.to_key()) {
            Ok(payload) => decode_candidate_value(payload).map(Some),
            Err(Error::NotFound) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Iterate candidates for one Bitcoin network and Fastcoin account in
    /// transaction-ID key order.
    pub fn iter_candidates<'txn>(
        &self,
        txn: &'txn dyn Transaction,
        bitcoin_genesis_hash: &[u8; 32],
        account: &[u8; 32],
    ) -> Result<BitcoinCandidateIterator<'txn>, BitcoinCandidateStoreError> {
        let mut prefix = [0; CANDIDATE_PREFIX_BYTES];
        prefix[..32].copy_from_slice(bitcoin_genesis_hash);
        prefix[32..].copy_from_slice(account);
        Ok(BitcoinCandidateIterator {
            cursor: txn.open_ro_cursor(self.candidates)?,
            prefix: prefix.to_vec(),
            next_operation: MDB_SET_RANGE,
            finished: false,
        })
    }

    /// Return ordered candidate identities without decoding or copying their
    /// raw transaction payloads.
    pub fn candidate_keys(
        &self,
        txn: &dyn Transaction,
        bitcoin_genesis_hash: &[u8; 32],
        account: &[u8; 32],
    ) -> Result<Vec<BitcoinCandidateKey>, BitcoinCandidateStoreError> {
        let mut prefix = Vec::with_capacity(CANDIDATE_PREFIX_BYTES);
        prefix.extend_from_slice(bitcoin_genesis_hash);
        prefix.extend_from_slice(account);
        let cursor = txn.open_ro_cursor(self.candidates)?;
        let mut operation = MDB_SET_RANGE;
        let mut keys = Vec::new();
        loop {
            match cursor.get(
                (operation == MDB_SET_RANGE).then_some(prefix.as_slice()),
                None,
                operation,
            ) {
                Ok((Some(key), _)) if key.starts_with(&prefix) => {
                    keys.push(BitcoinCandidateKey::from_key(key)?);
                    operation = MDB_NEXT;
                }
                Ok(_) | Err(Error::NotFound) => break,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(keys)
    }

    /// Iterate all account candidates for one Bitcoin genesis in database key order.
    pub fn iter_candidates_for_genesis<'txn>(
        &self,
        txn: &'txn dyn Transaction,
        bitcoin_genesis_hash: &[u8; 32],
    ) -> Result<BitcoinCandidateIterator<'txn>, BitcoinCandidateStoreError> {
        Ok(BitcoinCandidateIterator {
            cursor: txn.open_ro_cursor(self.candidates)?,
            prefix: bitcoin_genesis_hash.to_vec(),
            next_operation: MDB_SET_RANGE,
            finished: false,
        })
    }

    /// Delete one untrusted account candidate and keep cache accounting in the
    /// same LMDB transaction.
    pub fn delete_candidate(
        &self,
        txn: &mut WriteTransaction,
        key: BitcoinCandidateKey,
    ) -> Result<(), BitcoinCandidateStoreError> {
        let key = key.to_key();
        let existing_length = match txn.get(self.candidates, &key) {
            Ok(existing) => {
                decode_candidate_value(existing)?;
                existing.len()
            }
            Err(Error::NotFound) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let remaining = self
            .candidate_cache_bytes(txn)?
            .saturating_sub(existing_length);
        match txn.delete(self.candidates, &key, None) {
            Ok(()) | Err(Error::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
        txn.put(
            self.candidates,
            &CANDIDATE_CACHE_BYTES_KEY,
            &(remaining as u64).to_be_bytes(),
            WriteFlags::empty(),
        )?;
        Ok(())
    }

    fn candidate_cache_bytes(
        &self,
        txn: &dyn Transaction,
    ) -> Result<usize, BitcoinCandidateStoreError> {
        match txn.get(self.candidates, &CANDIDATE_CACHE_BYTES_KEY) {
            Ok(bytes) if bytes.len() == 8 => {
                let bytes: [u8; 8] = bytes.try_into().unwrap();
                usize::try_from(u64::from_be_bytes(bytes))
                    .map_err(|_| BitcoinCandidateStoreError::InvalidCacheMetadata)
            }
            Ok(_) => Err(BitcoinCandidateStoreError::InvalidCacheMetadata),
            Err(Error::NotFound) => {
                let cursor = txn.open_ro_cursor(self.candidates)?;
                let mut operation = MDB_FIRST;
                let mut total = 0usize;
                loop {
                    match cursor.get(None, None, operation) {
                        Ok((Some(key), value)) => {
                            operation = MDB_NEXT;
                            if key == CANDIDATE_CACHE_BYTES_KEY {
                                continue;
                            }
                            if key.len() != CANDIDATE_KEY_BYTES {
                                return Err(BitcoinCandidateStoreError::InvalidKeyLength {
                                    actual: key.len(),
                                });
                            }
                            decode_candidate_value(value)?;
                            total = total.saturating_add(value.len());
                        }
                        Ok((None, _)) | Err(Error::NotFound) => break,
                        Err(error) => return Err(error.into()),
                    }
                }
                Ok(total)
            }
            Err(error) => Err(error.into()),
        }
    }

    pub fn delete_evidence(
        &self,
        txn: &mut WriteTransaction,
        key: BitcoinEvidenceKey,
    ) -> Result<(), BitcoinEvidenceStoreError> {
        let key = key.to_key();
        let existing_length = match txn.get(self.evidence, &key) {
            Ok(existing) => existing.len(),
            Err(Error::NotFound) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let current_bytes = self.evidence_cache_bytes(txn)?;
        let remaining = current_bytes.saturating_sub(existing_length);
        match txn.delete(self.evidence, &key, None) {
            Ok(()) | Err(Error::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
        txn.put(
            self.evidence,
            &EVIDENCE_CACHE_BYTES_KEY,
            &(remaining as u64).to_be_bytes(),
            WriteFlags::empty(),
        )?;
        Ok(())
    }

    /// Persist the exact locally verified evidence used by a Fastcoin claim.
    /// Unlike the replaceable txid cache, this record is keyed by the Fastcoin
    /// claim block and is written atomically with its outpoint mappings.
    pub fn put_claim_evidence(
        &self,
        txn: &mut WriteTransaction,
        fastcoin_claim_hash: &[u8; 32],
        payload: &[u8],
    ) -> Result<(), Error> {
        match txn.get(self.claim_evidence, fastcoin_claim_hash) {
            Ok(_) => Ok(()),
            Err(Error::NotFound) => txn.put(
                self.claim_evidence,
                fastcoin_claim_hash,
                payload,
                WriteFlags::NO_OVERWRITE,
            ),
            Err(error) => Err(error),
        }
    }

    pub fn get_claim_evidence<'txn>(
        &self,
        txn: &'txn dyn Transaction,
        fastcoin_claim_hash: &[u8; 32],
    ) -> Result<Option<&'txn [u8]>, Error> {
        match txn.get(self.claim_evidence, fastcoin_claim_hash) {
            Ok(payload) => Ok(Some(payload)),
            Err(Error::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Return retained evidence records for claims that spent outputs from a
    /// Bitcoin transaction. Several Fastcoin claim blocks may share a txid.
    pub fn claim_evidence_for_txid<'txn>(
        &self,
        txn: &'txn dyn Transaction,
        key: BitcoinEvidenceKey,
    ) -> Result<Vec<&'txn [u8]>, Error> {
        let evidence_key = key.to_key();
        let cursor = txn.open_ro_cursor(self.claim_outpoints)?;
        let mut operation = MDB_SET_RANGE;
        let mut seen_claims = std::collections::HashSet::new();
        let mut evidence_records = Vec::new();
        loop {
            match cursor.get(Some(&evidence_key), None, operation) {
                Ok((Some(outpoint_key), claim_hash))
                    if outpoint_key.len() == OUTPOINT_KEY_BYTES
                        && outpoint_key.starts_with(&evidence_key) =>
                {
                    operation = MDB_NEXT;
                    let claim_hash: [u8; 32] = claim_hash
                        .try_into()
                        .expect("Bitcoin claim mapping values must be 32-byte block hashes");
                    if seen_claims.insert(claim_hash)
                        && let Some(payload) = self.get_claim_evidence(txn, &claim_hash)?
                    {
                        evidence_records.push(payload);
                    }
                }
                Ok(_) | Err(Error::NotFound) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(evidence_records)
    }

    pub fn delete_claim_evidence(
        &self,
        txn: &mut WriteTransaction,
        fastcoin_claim_hash: &[u8; 32],
    ) -> Result<(), Error> {
        match txn.delete(self.claim_evidence, fastcoin_claim_hash, None) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn evidence_cache_bytes(
        &self,
        txn: &dyn Transaction,
    ) -> Result<usize, BitcoinEvidenceStoreError> {
        match txn.get(self.evidence, &EVIDENCE_CACHE_BYTES_KEY) {
            Ok(bytes) if bytes.len() == 8 => {
                let bytes: [u8; 8] = bytes.try_into().unwrap();
                usize::try_from(u64::from_be_bytes(bytes))
                    .map_err(|_| BitcoinEvidenceStoreError::InvalidCacheMetadata)
            }
            Ok(_) => Err(BitcoinEvidenceStoreError::InvalidCacheMetadata),
            Err(Error::NotFound) => {
                let cursor = txn.open_ro_cursor(self.evidence)?;
                let mut operation = MDB_FIRST;
                let mut total = 0usize;
                loop {
                    match cursor.get(None, None, operation) {
                        Ok((Some(key), value)) => {
                            if key != EVIDENCE_CACHE_BYTES_KEY {
                                total = total.saturating_add(value.len());
                            }
                            operation = MDB_NEXT;
                        }
                        Ok((None, _)) | Err(Error::NotFound) => break,
                        Err(error) => return Err(error.into()),
                    }
                }
                Ok(total)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Read the best-chain block hash indexed by height.
    pub fn get_active_hash(
        &self,
        txn: &dyn Transaction,
        height: u32,
    ) -> Result<Option<[u8; 32]>, Error> {
        let key = active_height_key(height);
        match txn.get(self.active_chain, &key) {
            Ok(value) => Ok(Some(decode_hash(value))),
            Err(Error::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Set or replace a best-chain height mapping. Callers should update this,
    /// the removed old branch, and the tip in one LMDB write transaction.
    pub fn put_active_hash(
        &self,
        txn: &mut WriteTransaction,
        height: u32,
        hash: &[u8; 32],
    ) -> Result<(), Error> {
        let key = active_height_key(height);
        txn.put(self.active_chain, &key, hash, WriteFlags::empty())
    }

    pub fn delete_active_hash(&self, txn: &mut WriteTransaction, height: u32) -> Result<(), Error> {
        let key = active_height_key(height);
        match txn.delete(self.active_chain, &key, None) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub fn get_active_tip(&self, txn: &dyn Transaction) -> Result<Option<BitcoinActiveTip>, Error> {
        match txn.get(self.active_chain, &active_tip_key()) {
            Ok(value) => Ok(Some(decode_tip(value))),
            Err(Error::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn put_active_tip(
        &self,
        txn: &mut WriteTransaction,
        tip: BitcoinActiveTip,
    ) -> Result<(), Error> {
        let key = active_tip_key();
        let value = encode_tip(tip);
        txn.put(self.active_chain, &key, &value, WriteFlags::empty())
    }

    /// Insert an outpoint-to-Fastcoin-claim mapping without replacing an
    /// existing claim. The mapping can be removed during a Fastcoin rollback by
    /// calling `delete_claim_for_outpoint` in the same ledger transaction.
    pub fn insert_claim_for_outpoint(
        &self,
        txn: &mut WriteTransaction,
        outpoint: BitcoinOutpointKey,
        fastcoin_claim_hash: &[u8; 32],
    ) -> Result<ClaimOutpointInsert, Error> {
        let key = outpoint.to_key();
        match txn.get(self.claim_outpoints, &key) {
            Ok(value) => Ok(ClaimOutpointInsert::AlreadyClaimedBy(decode_hash(value))),
            Err(Error::NotFound) => {
                txn.put(
                    self.claim_outpoints,
                    &key,
                    fastcoin_claim_hash,
                    WriteFlags::NO_OVERWRITE,
                )?;
                let reverse_key = claim_by_block_key(fastcoin_claim_hash, &key);
                txn.put(
                    self.claims_by_block,
                    &reverse_key,
                    &[],
                    WriteFlags::NO_OVERWRITE,
                )?;
                Ok(ClaimOutpointInsert::Inserted)
            }
            Err(error) => Err(error),
        }
    }

    pub fn get_claim_for_outpoint(
        &self,
        txn: &dyn Transaction,
        outpoint: BitcoinOutpointKey,
    ) -> Result<Option<[u8; 32]>, Error> {
        let key = outpoint.to_key();
        match txn.get(self.claim_outpoints, &key) {
            Ok(value) => Ok(Some(decode_hash(value))),
            Err(Error::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn delete_claim_for_outpoint(
        &self,
        txn: &mut WriteTransaction,
        outpoint: BitcoinOutpointKey,
    ) -> Result<(), Error> {
        let key = outpoint.to_key();
        let existing = match txn.get(self.claim_outpoints, &key) {
            Ok(value) => Some(decode_hash(value)),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        match txn.delete(self.claim_outpoints, &key, None) {
            Ok(()) | Err(Error::NotFound) => {}
            Err(error) => return Err(error),
        }
        if let Some(block_hash) = existing {
            let reverse_key = claim_by_block_key(&block_hash, &key);
            match txn.delete(self.claims_by_block, &reverse_key, None) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Delete all Bitcoin outpoint mappings owned by a Fastcoin block. Used by
    /// ledger rollback in the same LMDB transaction as the block deletion.
    pub fn delete_claims_for_block(
        &self,
        txn: &mut WriteTransaction,
        fastcoin_claim_hash: &[u8; 32],
    ) -> Result<(), Error> {
        let cursor = txn.open_ro_cursor(self.claims_by_block)?;
        let prefix = *fastcoin_claim_hash;
        let mut operation = MDB_SET_RANGE;
        let mut reverse_keys = Vec::new();
        loop {
            match cursor.get(Some(&prefix), None, operation) {
                Ok((Some(key), _))
                    if key.len() == CLAIM_BY_BLOCK_KEY_BYTES && key.starts_with(&prefix) =>
                {
                    reverse_keys.push(key.to_vec());
                    operation = MDB_NEXT;
                }
                Ok(_) | Err(Error::NotFound) => break,
                Err(error) => return Err(error),
            }
        }
        drop(cursor);
        for reverse_key in reverse_keys {
            match txn.delete(self.claim_outpoints, &reverse_key[32..], None) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(error) => return Err(error),
            }
            match txn.delete(self.claims_by_block, &reverse_key, None) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        self.delete_claim_evidence(txn, fastcoin_claim_hash)?;
        Ok(())
    }

    pub fn has_claims_for_block(
        &self,
        txn: &dyn Transaction,
        fastcoin_claim_hash: &[u8; 32],
    ) -> Result<bool, Error> {
        let cursor = txn.open_ro_cursor(self.claims_by_block)?;
        match cursor.get(Some(fastcoin_claim_hash), None, MDB_SET_RANGE) {
            Ok((Some(key), _)) => {
                Ok(key.len() == CLAIM_BY_BLOCK_KEY_BYTES && key.starts_with(fastcoin_claim_hash))
            }
            Ok((None, _)) | Err(Error::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Return each Fastcoin block with one or more Bitcoin claim outpoints.
    /// The reverse index is ordered by block hash, so multiple outputs from a
    /// claim block produce only one entry in the result.
    pub fn claim_blocks(&self, txn: &dyn Transaction) -> anyhow::Result<Vec<[u8; 32]>> {
        let cursor = txn.open_ro_cursor(self.claims_by_block)?;
        let mut operation = MDB_FIRST;
        let mut last_block_hash = None;
        let mut block_hashes = Vec::new();
        loop {
            match cursor.get(None, None, operation) {
                Ok((Some(key), _)) if key.len() == CLAIM_BY_BLOCK_KEY_BYTES => {
                    let block_hash: [u8; 32] = key[..32]
                        .try_into()
                        .expect("validated claim index keys have a 32-byte block hash");
                    if last_block_hash != Some(block_hash) {
                        block_hashes.push(block_hash);
                        last_block_hash = Some(block_hash);
                    }
                    operation = MDB_NEXT;
                }
                Ok((Some(_), _)) => {
                    anyhow::bail!("Bitcoin claim-by-block key has an invalid length");
                }
                Ok((None, _)) | Err(Error::NotFound) => break,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(block_hashes)
    }
}

fn claim_by_block_key(
    block_hash: &[u8; 32],
    outpoint_key: &[u8; OUTPOINT_KEY_BYTES],
) -> [u8; CLAIM_BY_BLOCK_KEY_BYTES] {
    let mut key = [0; CLAIM_BY_BLOCK_KEY_BYTES];
    key[..32].copy_from_slice(block_hash);
    key[32..].copy_from_slice(outpoint_key);
    key
}

fn active_height_key(height: u32) -> [u8; 5] {
    let mut key = [0; 5];
    key[0] = ACTIVE_HEIGHT_KEY_KIND;
    key[1..].copy_from_slice(&height.to_be_bytes());
    key
}

fn active_tip_key() -> [u8; 5] {
    [ACTIVE_TIP_KEY_KIND, 0, 0, 0, 0]
}

fn encode_candidate_value(candidate: &BitcoinCandidate) -> Vec<u8> {
    let mut value = Vec::with_capacity(
        CANDIDATE_VALUE_PREFIX_BYTES
            + candidate.account_announcement.len()
            + candidate.raw_transaction.len(),
    );
    value.push(CANDIDATE_VALUE_VERSION);
    value.extend_from_slice(&(candidate.account_announcement.len() as u16).to_be_bytes());
    value.extend_from_slice(&candidate.account_announcement);
    value.extend_from_slice(&candidate.raw_transaction);
    value
}

fn decode_candidate_value(value: &[u8]) -> Result<BitcoinCandidate, BitcoinCandidateStoreError> {
    if value.len() < CANDIDATE_VALUE_PREFIX_BYTES + 1 {
        return Err(BitcoinCandidateStoreError::InvalidValue("truncated"));
    }
    if value[0] != CANDIDATE_VALUE_VERSION {
        return Err(BitcoinCandidateStoreError::InvalidValue(
            "unsupported value version",
        ));
    }
    let announcement_length = u16::from_be_bytes(value[1..3].try_into().unwrap()) as usize;
    let raw_start = CANDIDATE_VALUE_PREFIX_BYTES
        .checked_add(announcement_length)
        .ok_or(BitcoinCandidateStoreError::InvalidValue("length overflow"))?;
    if raw_start >= value.len() {
        return Err(BitcoinCandidateStoreError::InvalidValue(
            "announcement length exceeds payload or transaction is empty",
        ));
    }
    let raw_transaction = &value[raw_start..];
    if raw_transaction.len() > MAX_BITCOIN_CANDIDATE_BYTES {
        return Err(BitcoinCandidateStoreError::RawTransactionTooLarge {
            actual: raw_transaction.len(),
            maximum: MAX_BITCOIN_CANDIDATE_BYTES,
        });
    }
    Ok(BitcoinCandidate {
        account_announcement: value[CANDIDATE_VALUE_PREFIX_BYTES..raw_start].to_vec(),
        raw_transaction: raw_transaction.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct Fixture {
        env: Arc<LmdbEnvironment>,
        store: LmdbBitcoinSpvStore,
    }

    impl Fixture {
        fn new() -> Self {
            let env = Arc::new(LmdbEnvironment::new_null());
            let store = LmdbBitcoinSpvStore::new(&env).unwrap();
            Self { env, store }
        }

        fn candidate_key(genesis: u8, account: u8, txid: u8) -> BitcoinCandidateKey {
            BitcoinCandidateKey {
                bitcoin_genesis_hash: [genesis; 32],
                account: [account; 32],
                transaction_id: [txid; 32],
            }
        }

        fn candidate(raw_transaction: &[u8], account_announcement: &[u8]) -> BitcoinCandidate {
            BitcoinCandidate {
                raw_transaction: raw_transaction.to_vec(),
                account_announcement: account_announcement.to_vec(),
            }
        }
    }

    #[test]
    fn account_candidate_round_trips_and_deletes() {
        let fixture = Fixture::new();
        let key = Fixture::candidate_key(1, 2, 3);
        let candidate = Fixture::candidate(&[0x01, 0x00, 0xff], &[0xaa, 0x00, 0xbb]);
        let mut write = fixture.env.begin_write();
        fixture
            .store
            .put_candidate(&mut write, key, &candidate)
            .unwrap();
        write.commit();

        let read = fixture.env.begin_read();
        assert_eq!(
            fixture.store.get_candidate(&read, key).unwrap(),
            Some(candidate.clone())
        );
        let rows = fixture
            .store
            .iter_candidates(&read, &key.bitcoin_genesis_hash, &key.account)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(rows, vec![(key, candidate)]);
        drop(read);

        let mut write = fixture.env.begin_write();
        fixture.store.delete_candidate(&mut write, key).unwrap();
        write.commit();
        let read = fixture.env.begin_read();
        assert_eq!(fixture.store.get_candidate(&read, key).unwrap(), None);
        assert_eq!(
            fixture
                .store
                .iter_candidates(&read, &key.bitcoin_genesis_hash, &key.account)
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn evidence_iterator_is_scoped_to_genesis_and_skips_cache_metadata() {
        let fixture = Fixture::new();
        let first = BitcoinEvidenceKey {
            bitcoin_genesis_hash: [1; 32],
            transaction_id: [2; 32],
        };
        let second = BitcoinEvidenceKey {
            bitcoin_genesis_hash: [1; 32],
            transaction_id: [3; 32],
        };
        let other_network = BitcoinEvidenceKey {
            bitcoin_genesis_hash: [4; 32],
            transaction_id: [2; 32],
        };
        let mut write = fixture.env.begin_write();
        fixture
            .store
            .put_evidence(&mut write, first, &[0xaa])
            .unwrap();
        fixture
            .store
            .put_evidence(&mut write, second, &[0xbb, 0xcc])
            .unwrap();
        fixture
            .store
            .put_evidence(&mut write, other_network, &[0xdd])
            .unwrap();
        write.commit();

        let read = fixture.env.begin_read();
        let rows = fixture
            .store
            .iter_evidence(&read, &[1; 32])
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(rows, vec![(first, vec![0xaa]), (second, vec![0xbb, 0xcc])]);
    }

    #[test]
    fn claim_history_is_separate_from_replaceable_evidence_cache_and_quota_failure_is_atomic() {
        let fixture = Fixture::new();
        let key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: [1; 32],
            transaction_id: [2; 32],
        };
        let outpoint = BitcoinOutpointKey {
            bitcoin_genesis_hash: key.bitcoin_genesis_hash,
            transaction_id: key.transaction_id,
            output_index: 0,
        };
        let filler = BitcoinEvidenceKey {
            bitcoin_genesis_hash: [1; 32],
            transaction_id: [3; 32],
        };
        let original = [0xaa; 4];
        // This history payload is larger than the small cache limit below;
        // permanent claim records do not consume replaceable-cache quota.
        let historical = [0xdd; 16];
        let mut write = fixture.env.begin_write();
        fixture
            .store
            .put_evidence(&mut write, key, &original)
            .unwrap();
        fixture
            .store
            .put_claim_evidence(&mut write, &[4; 32], &historical)
            .unwrap();
        fixture
            .store
            .put_claim_evidence(&mut write, &[4; 32], &[0xff])
            .unwrap();
        fixture
            .store
            .insert_claim_for_outpoint(&mut write, outpoint, &[4; 32])
            .unwrap();
        write.commit();

        let mut write = fixture.env.begin_write();
        fixture
            .store
            .put_evidence(&mut write, key, &[0xbb; 4])
            .unwrap();
        fixture
            .store
            .put_evidence_with_limit(&mut write, filler, &[0xcc; 4], 4)
            .unwrap();
        assert!(matches!(
            fixture.store.put_evidence_with_limit(
                &mut write,
                BitcoinEvidenceKey {
                    bitcoin_genesis_hash: [1; 32],
                    transaction_id: [5; 32],
                },
                &[0xee; 4],
                3,
            ),
            Err(BitcoinEvidenceStoreError::CacheQuotaExceeded { .. })
        ));
        fixture.store.delete_evidence(&mut write, key).unwrap();
        assert_eq!(
            fixture.store.get_evidence(&write, filler).unwrap(),
            Some(&[0xcc; 4][..])
        );
        write.commit();

        let read = fixture.env.begin_read();
        assert_eq!(fixture.store.get_evidence(&read, key).unwrap(), None);
        assert_eq!(
            fixture.store.get_claim_evidence(&read, &[4; 32]).unwrap(),
            Some(&historical[..])
        );
    }

    #[test]
    fn candidate_iterator_can_scan_one_genesis_across_accounts() {
        let fixture = Fixture::new();
        let first = Fixture::candidate_key(1, 2, 3);
        let second = Fixture::candidate_key(1, 4, 5);
        let other_network = Fixture::candidate_key(6, 2, 3);
        let mut write = fixture.env.begin_write();
        for key in [first, second, other_network] {
            fixture
                .store
                .put_candidate(
                    &mut write,
                    key,
                    &Fixture::candidate(&[key.transaction_id[0]], &[]),
                )
                .unwrap();
        }
        write.commit();

        let read = fixture.env.begin_read();
        let rows = fixture
            .store
            .iter_candidates_for_genesis(&read, &[1; 32])
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            rows.iter().map(|(key, _)| *key).collect::<Vec<_>>(),
            vec![first, second]
        );
    }

    #[test]
    fn account_candidate_iteration_is_scoped_by_genesis_and_account() {
        let fixture = Fixture::new();
        let first = Fixture::candidate_key(1, 2, 3);
        let second = Fixture::candidate_key(1, 2, 4);
        let other_account = Fixture::candidate_key(1, 9, 5);
        let other_genesis = Fixture::candidate_key(8, 2, 6);
        let candidate = Fixture::candidate(&[0x01], &[]);
        let mut write = fixture.env.begin_write();
        for key in [first, second, other_account, other_genesis] {
            fixture
                .store
                .put_candidate(&mut write, key, &candidate)
                .unwrap();
        }
        write.commit();

        let read = fixture.env.begin_read();
        let rows = fixture
            .store
            .iter_candidates(&read, &first.bitcoin_genesis_hash, &first.account)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(rows, vec![(first, candidate.clone()), (second, candidate)]);
    }

    #[test]
    fn account_candidate_rejects_empty_and_oversized_fields() {
        let fixture = Fixture::new();
        let key = Fixture::candidate_key(1, 2, 3);
        let mut write = fixture.env.begin_write();
        assert!(matches!(
            fixture
                .store
                .put_candidate(&mut write, key, &Fixture::candidate(&[], &[])),
            Err(BitcoinCandidateStoreError::EmptyRawTransaction)
        ));
        assert!(matches!(
            fixture.store.put_candidate(
                &mut write,
                key,
                &Fixture::candidate(&vec![0; MAX_BITCOIN_CANDIDATE_BYTES + 1], &[])
            ),
            Err(BitcoinCandidateStoreError::RawTransactionTooLarge { .. })
        ));
        assert!(matches!(
            fixture.store.put_candidate(
                &mut write,
                key,
                &Fixture::candidate(&[1], &vec![0; u16::MAX as usize + 1])
            ),
            Err(BitcoinCandidateStoreError::AnnouncementTooLarge { .. })
        ));
    }

    #[test]
    fn account_candidate_decode_rejects_malformed_values() {
        assert!(matches!(
            decode_candidate_value(&[]),
            Err(BitcoinCandidateStoreError::InvalidValue("truncated"))
        ));
        assert!(matches!(
            decode_candidate_value(&[2, 0, 0, 1]),
            Err(BitcoinCandidateStoreError::InvalidValue(
                "unsupported value version"
            ))
        ));
        assert!(matches!(
            decode_candidate_value(&[CANDIDATE_VALUE_VERSION, 0, 2, 0xaa]),
            Err(BitcoinCandidateStoreError::InvalidValue(_))
        ));
        assert!(matches!(
            decode_candidate_value(&[CANDIDATE_VALUE_VERSION, 0, 0]),
            Err(BitcoinCandidateStoreError::InvalidValue(_))
        ));
        assert!(matches!(
            BitcoinCandidateKey::from_key(&[1; 95]),
            Err(BitcoinCandidateStoreError::InvalidKeyLength { actual: 95 })
        ));
    }

    #[test]
    fn account_candidate_cache_evicts_oldest_key_deterministically() {
        let fixture = Fixture::new();
        let first = Fixture::candidate_key(1, 2, 1);
        let second = Fixture::candidate_key(1, 2, 2);
        let third = Fixture::candidate_key(1, 2, 3);
        let candidate = Fixture::candidate(&[0xaa], &[]);
        let limit = encode_candidate_value(&candidate).len() * 2;
        let mut write = fixture.env.begin_write();
        fixture
            .store
            .put_candidate_with_limit(&mut write, second, &candidate, limit)
            .unwrap();
        fixture
            .store
            .put_candidate_with_limit(&mut write, first, &candidate, limit)
            .unwrap();
        fixture
            .store
            .put_candidate_with_limit(&mut write, third, &candidate, limit)
            .unwrap();
        write.commit();

        let read = fixture.env.begin_read();
        assert_eq!(fixture.store.get_candidate(&read, first).unwrap(), None);
        assert_eq!(
            fixture.store.get_candidate(&read, second).unwrap(),
            Some(candidate.clone())
        );
        assert_eq!(
            fixture.store.get_candidate(&read, third).unwrap(),
            Some(candidate)
        );
    }

    #[test]
    fn header_records_and_active_tip_round_trip_and_delete() {
        let fixture = Fixture::new();
        let hash = [0x11; 32];
        let record = [0x22; 80];
        let tip = BitcoinActiveTip {
            height: 17,
            block_hash: hash,
            chain_work: [0x33; 32],
        };
        let mut write = fixture.env.begin_write();
        fixture
            .store
            .put_header_record(&mut write, &hash, &record)
            .unwrap();
        fixture
            .store
            .put_active_hash(&mut write, tip.height, &hash)
            .unwrap();
        fixture.store.put_active_tip(&mut write, tip).unwrap();
        write.commit();

        let read = fixture.env.begin_read();
        assert_eq!(
            fixture.store.get_header_record(&read, &hash).unwrap(),
            Some(record.as_slice())
        );
        assert_eq!(
            fixture.store.get_active_hash(&read, tip.height).unwrap(),
            Some(hash)
        );
        assert_eq!(fixture.store.get_active_tip(&read).unwrap(), Some(tip));
        let records = fixture
            .store
            .iter_header_records(&read)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(records, vec![(hash, record.to_vec())]);
        drop(read);

        let mut write = fixture.env.begin_write();
        fixture
            .store
            .delete_header_record(&mut write, &hash)
            .unwrap();
        fixture
            .store
            .delete_active_hash(&mut write, tip.height)
            .unwrap();
        write.commit();
        let read = fixture.env.begin_read();
        assert_eq!(fixture.store.get_header_record(&read, &hash).unwrap(), None);
        assert_eq!(
            fixture.store.get_active_hash(&read, tip.height).unwrap(),
            None
        );
    }

    #[test]
    fn outpoint_claim_mapping_is_idempotent_and_block_deletion_clears_indexes() {
        let fixture = Fixture::new();
        let outpoint = BitcoinOutpointKey {
            bitcoin_genesis_hash: [1; 32],
            transaction_id: [2; 32],
            output_index: 3,
        };
        let first_claim = [4; 32];
        let competing_claim = [5; 32];
        let mut write = fixture.env.begin_write();
        assert_eq!(
            fixture
                .store
                .insert_claim_for_outpoint(&mut write, outpoint, &first_claim)
                .unwrap(),
            ClaimOutpointInsert::Inserted
        );
        assert_eq!(
            fixture
                .store
                .insert_claim_for_outpoint(&mut write, outpoint, &competing_claim)
                .unwrap(),
            ClaimOutpointInsert::AlreadyClaimedBy(first_claim)
        );
        write.commit();

        let read = fixture.env.begin_read();
        assert_eq!(
            fixture
                .store
                .get_claim_for_outpoint(&read, outpoint)
                .unwrap(),
            Some(first_claim)
        );
        assert!(
            fixture
                .store
                .has_claims_for_block(&read, &first_claim)
                .unwrap()
        );
        drop(read);

        let mut write = fixture.env.begin_write();
        fixture
            .store
            .delete_claims_for_block(&mut write, &first_claim)
            .unwrap();
        write.commit();
        let read = fixture.env.begin_read();
        assert_eq!(
            fixture
                .store
                .get_claim_for_outpoint(&read, outpoint)
                .unwrap(),
            None
        );
        assert!(
            !fixture
                .store
                .has_claims_for_block(&read, &first_claim)
                .unwrap()
        );
    }
}

fn encode_tip(tip: BitcoinActiveTip) -> [u8; TIP_VALUE_BYTES] {
    let mut value = [0; TIP_VALUE_BYTES];
    value[..4].copy_from_slice(&tip.height.to_be_bytes());
    value[4..36].copy_from_slice(&tip.block_hash);
    value[36..].copy_from_slice(&tip.chain_work);
    value
}

fn decode_tip(value: &[u8]) -> BitcoinActiveTip {
    assert_eq!(value.len(), TIP_VALUE_BYTES, "Invalid Bitcoin tip record");
    BitcoinActiveTip {
        height: u32::from_be_bytes(value[..4].try_into().unwrap()),
        block_hash: decode_hash(&value[4..36]),
        chain_work: value[36..].try_into().unwrap(),
    }
}

fn decode_hash(value: &[u8]) -> [u8; HEADER_HASH_BYTES] {
    value
        .try_into()
        .expect("Invalid 32-byte Bitcoin hash in SPV store")
}
