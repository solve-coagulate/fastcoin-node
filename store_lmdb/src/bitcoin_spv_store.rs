use rsnano_nullable_lmdb::{
    DatabaseFlags, Error, LmdbDatabase, LmdbEnvironment, RoCursor, Transaction, WriteFlags,
    WriteTransaction,
    sys::{MDB_FIRST, MDB_NEXT, MDB_SET_RANGE},
};

const HEADER_RECORDS_DB: &str = "fastcoin_bitcoin_headers";
const ACTIVE_CHAIN_DB: &str = "fastcoin_bitcoin_active";
const CLAIM_OUTPOINTS_DB: &str = "fastcoin_bitcoin_claims";
const CLAIMS_BY_BLOCK_DB: &str = "fastcoin_bitcoin_claims_by_block";
const EVIDENCE_DB: &str = "fastcoin_bitcoin_evidence";

const HEADER_HASH_BYTES: usize = 32;
const OUTPOINT_KEY_BYTES: usize = 68;
const CLAIM_BY_BLOCK_KEY_BYTES: usize = 32 + OUTPOINT_KEY_BYTES;
const EVIDENCE_KEY_BYTES: usize = 64;
const EVIDENCE_CACHE_BYTES_KEY: [u8; EVIDENCE_KEY_BYTES] = [0xFF; EVIDENCE_KEY_BYTES];
const TIP_VALUE_BYTES: usize = 68;
const ACTIVE_HEIGHT_KEY_KIND: u8 = 0;
const ACTIVE_TIP_KEY_KIND: u8 = 1;

/// Maximum serialized evidence: the current 4 MB transaction limit plus the
/// fixed claim and 32-level Merkle-proof fields.
pub const MAX_BITCOIN_EVIDENCE_BYTES: usize = 4_000_000 + 1_101;
/// Bound untrusted peer/provider evidence retained in LMDB.
pub const MAX_BITCOIN_EVIDENCE_CACHE_BYTES: usize = 128 * 1024 * 1024;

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
}

#[derive(Debug)]
pub enum BitcoinEvidenceStoreError {
    PayloadTooLarge { actual: usize, maximum: usize },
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
            | Self::CacheQuotaExceeded { .. }
            | Self::InvalidCacheMetadata => None,
            Self::Database(error) => Some(error),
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
    evidence: LmdbDatabase,
}

impl LmdbBitcoinSpvStore {
    pub fn new(env: &LmdbEnvironment) -> anyhow::Result<Self> {
        Ok(Self {
            header_records: env.create_db(Some(HEADER_RECORDS_DB), DatabaseFlags::empty())?,
            active_chain: env.create_db(Some(ACTIVE_CHAIN_DB), DatabaseFlags::empty())?,
            claim_outpoints: env.create_db(Some(CLAIM_OUTPOINTS_DB), DatabaseFlags::empty())?,
            claims_by_block: env.create_db(Some(CLAIMS_BY_BLOCK_DB), DatabaseFlags::empty())?,
            evidence: env.create_db(Some(EVIDENCE_DB), DatabaseFlags::empty())?,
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
        if resulting_bytes > MAX_BITCOIN_EVIDENCE_CACHE_BYTES {
            let mut evictions = Vec::new();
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
                            if resulting_bytes <= MAX_BITCOIN_EVIDENCE_CACHE_BYTES {
                                break;
                            }
                        }
                        Ok((None, _)) | Err(Error::NotFound) => break,
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            for (candidate, _) in evictions {
                txn.delete(self.evidence, &candidate, None)?;
            }
        }
        if resulting_bytes > MAX_BITCOIN_EVIDENCE_CACHE_BYTES {
            return Err(BitcoinEvidenceStoreError::CacheQuotaExceeded {
                attempted: resulting_bytes,
                maximum: MAX_BITCOIN_EVIDENCE_CACHE_BYTES,
            });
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
