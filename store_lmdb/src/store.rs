#[cfg(feature = "ledger_snapshots")]
use crate::forks_store::LmdbForksStore;
use crate::{
    LmdbAccountStore, LmdbBitcoinSpvStore, LmdbBlockStore, LmdbConfirmationHeightStore,
    LmdbFinalVoteStore, LmdbOnlineWeightStore, LmdbPeerStore, LmdbPendingStore, LmdbRepWeightStore,
    LmdbVersionStore, successor_store::LmdbSuccessorStore,
};
use rsnano_nullable_lmdb::{LmdbEnvironment, ReadTransaction, WriteTransaction};
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[derive(Default)]
pub struct LedgerCache {
    pub confirmed_count: AtomicU64,
    pub block_count: AtomicU64,
    pub account_count: AtomicU64,
}

impl LedgerCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&self) {
        self.confirmed_count.store(0, Ordering::SeqCst);
        self.block_count.store(0, Ordering::SeqCst);
        self.account_count.store(0, Ordering::SeqCst);
    }
}

pub struct LmdbStore {
    pub env: LmdbEnvironment,
    pub cache: Arc<LedgerCache>,
    pub block: LmdbBlockStore,
    pub account: LmdbAccountStore,
    pub pending: LmdbPendingStore,
    pub rep_weight: Arc<LmdbRepWeightStore>,
    pub confirmation_height: LmdbConfirmationHeightStore,
    pub successors: LmdbSuccessorStore,
    // extract these?
    pub final_vote: LmdbFinalVoteStore,
    pub online_weight: LmdbOnlineWeightStore,
    pub peer: LmdbPeerStore,
    pub version: LmdbVersionStore,
    pub bitcoin_spv: LmdbBitcoinSpvStore,
    #[cfg(feature = "ledger_snapshots")]
    pub forks: LmdbForksStore,
}

impl LmdbStore {
    pub fn new_null() -> Self {
        Self::new_with_bitcoin_spv(LmdbEnvironment::new_null()).unwrap()
    }

    /// Open the Nano ledger tables without adding Fastcoin Bitcoin tables.
    pub fn new(env: LmdbEnvironment) -> anyhow::Result<Self> {
        Self::new_with_options(env, false)
    }

    /// Open the ledger tables and create Fastcoin Bitcoin SPV tables.
    pub fn new_with_bitcoin_spv(env: LmdbEnvironment) -> anyhow::Result<Self> {
        Self::new_with_options(env, true)
    }

    fn new_with_options(env: LmdbEnvironment, enable_bitcoin_spv: bool) -> anyhow::Result<Self> {
        Ok(Self {
            cache: Arc::new(LedgerCache::new()),
            block: LmdbBlockStore::new(&env)?,
            account: LmdbAccountStore::new(&env)?,
            pending: LmdbPendingStore::new(&env)?,
            online_weight: LmdbOnlineWeightStore::new(&env)?,
            rep_weight: Arc::new(LmdbRepWeightStore::new(&env)?),
            peer: LmdbPeerStore::new(&env)?,
            confirmation_height: LmdbConfirmationHeightStore::new(&env)?,
            final_vote: LmdbFinalVoteStore::new(&env)?,
            successors: LmdbSuccessorStore::new(&env)?,
            version: LmdbVersionStore::new(&env)?,
            bitcoin_spv: if enable_bitcoin_spv {
                LmdbBitcoinSpvStore::new(&env)?
            } else {
                LmdbBitcoinSpvStore::new_null()
            },
            #[cfg(feature = "ledger_snapshots")]
            forks: LmdbForksStore::new(&env)?,
            env,
        })
    }

    pub fn memory_stats(&self) -> anyhow::Result<MemoryStats> {
        let stats = self.env.stat()?;
        Ok(MemoryStats {
            branch_pages: stats.branch_pages(),
            depth: stats.depth(),
            entries: stats.entries(),
            leaf_pages: stats.leaf_pages(),
            overflow_pages: stats.overflow_pages(),
            page_size: stats.page_size(),
        })
    }

    pub fn begin_read(&self) -> ReadTransaction {
        self.env.begin_read()
    }

    pub fn begin_write(&self) -> WriteTransaction {
        self.env.begin_write()
    }
}

#[derive(Serialize, Deserialize)]
pub struct MemoryStats {
    pub branch_pages: usize,
    pub depth: u32,
    pub entries: usize,
    pub leaf_pages: usize,
    pub overflow_pages: usize,
    pub page_size: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsnano_nullable_lmdb::{EnvironmentFlags, EnvironmentOptions, LmdbEnvironmentFactory};

    const BITCOIN_DATABASES: [&str; 7] = [
        "fastcoin_bitcoin_headers",
        "fastcoin_bitcoin_active",
        "fastcoin_bitcoin_claims",
        "fastcoin_bitcoin_claims_by_block",
        "fastcoin_bitcoin_claim_evidence",
        "fastcoin_bitcoin_evidence",
        "fastcoin_bitcoin_candidates",
    ];

    #[test]
    fn create_store() -> anyhow::Result<()> {
        let options = EnvironmentOptions {
            max_dbs: 100,
            map_size: 1024,
            flags: EnvironmentFlags::empty(),
            path: "/nulled/store.ldb".into(),
        };
        let env = LmdbEnvironmentFactory::new_null().create(options)?;
        let _ = LmdbStore::new(env)?;
        Ok(())
    }

    #[test]
    fn nano_store_does_not_create_bitcoin_databases() -> anyhow::Result<()> {
        let store = LmdbStore::new(LmdbEnvironment::new_null())?;

        for database_name in BITCOIN_DATABASES {
            assert!(store.env.open_db(Some(database_name)).is_err());
        }

        Ok(())
    }

    #[test]
    fn fastcoin_store_creates_bitcoin_databases() -> anyhow::Result<()> {
        let store = LmdbStore::new_with_bitcoin_spv(LmdbEnvironment::new_null())?;

        for database_name in BITCOIN_DATABASES {
            assert!(store.env.open_db(Some(database_name)).is_ok());
        }

        Ok(())
    }
}
