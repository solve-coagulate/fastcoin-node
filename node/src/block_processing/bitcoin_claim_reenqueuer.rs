use std::sync::{Arc, Mutex};

use bitcoin::hashes::Hash;
use fastcoin_bitcoin_spv::{
    BitcoinSpvVerifier, decode_candidate, genesis_hash, txid_from_link_bytes,
};
use rsnano_ledger::{AnySet, Ledger, LedgerSet};
use rsnano_store_lmdb::BitcoinEvidenceKey;
use rsnano_types::{Block, BlockHash, PendingKey};
use rsnano_utils::{CancellationToken, ticker::Tickable};

use super::{UncheckedBlockReenqueuer, UncheckedMap};

const MAX_UNCHECKED_BLOCKS_PER_TICK: usize = 128;

/// Rechecks a bounded rotating slice of unchecked state receives for Bitcoin
/// claim maturity. Ordinary dependencies remain governed by the standard
/// unchecked-block reenqueuer.
pub(crate) struct BitcoinClaimReenqueuer {
    unchecked: Arc<Mutex<UncheckedMap>>,
    ledger: Arc<Ledger>,
    verifier: Arc<BitcoinSpvVerifier>,
    unchecked_reenqueuer: UncheckedBlockReenqueuer,
    cursor: Option<(BlockHash, BlockHash)>,
}

impl BitcoinClaimReenqueuer {
    pub(crate) fn new(
        unchecked: Arc<Mutex<UncheckedMap>>,
        ledger: Arc<Ledger>,
        verifier: Arc<BitcoinSpvVerifier>,
        unchecked_reenqueuer: UncheckedBlockReenqueuer,
    ) -> Self {
        Self {
            unchecked,
            ledger,
            verifier,
            unchecked_reenqueuer,
            cursor: None,
        }
    }

    fn has_mature_evidence(&self, block: &Block, link: BlockHash) -> bool {
        let Block::State(state) = block else {
            return false;
        };
        if state.link().is_zero() {
            return false;
        }

        let account = state.account();
        let any = self.ledger.any();
        if any.block_exists(&link) || any.get_pending(&PendingKey::new(account, link)).is_some() {
            return false;
        }
        let previous_balance = any
            .get_account(&account)
            .map(|info| info.balance)
            .unwrap_or_default();
        if state.balance() <= previous_balance {
            return false;
        }
        let increase = state.balance() - previous_balance;
        let increase = u128::from_be_bytes(increase.to_be_bytes());
        drop(any);

        let txid = txid_from_link_bytes(*link.as_bytes());
        let key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: genesis_hash(self.verifier.config().network).to_byte_array(),
            transaction_id: txid.to_byte_array(),
        };
        let evidence = {
            let txn = self.ledger.store.begin_read();
            match self.ledger.store.bitcoin_spv.get_evidence(&txn, key) {
                Ok(Some(payload)) => match decode_candidate(payload) {
                    Ok(evidence)
                        if evidence.network == self.verifier.config().network
                            && evidence.transaction.claimed_txid == txid =>
                    {
                        Some(evidence)
                    }
                    Ok(_) => None,
                    Err(error) => {
                        tracing::debug!(%error, "Ignoring malformed cached Bitcoin claim evidence");
                        None
                    }
                },
                Ok(None) => None,
                Err(error) => {
                    tracing::debug!(%error, "Could not read cached Bitcoin claim evidence");
                    None
                }
            }
        };
        let Some(evidence) = evidence else {
            return false;
        };

        self.verifier
            .verify_claim_for_block(&evidence, account.as_bytes(), txid, increase)
            .is_ok()
    }
}

impl Tickable for BitcoinClaimReenqueuer {
    fn tick(&mut self, cancel_token: &CancellationToken) {
        if cancel_token.is_cancelled() {
            return;
        }

        let page = self
            .unchecked
            .lock()
            .unwrap()
            .scan_after(self.cursor, MAX_UNCHECKED_BLOCKS_PER_TICK);
        if let Some((dependency, block_hash, _)) = page.last() {
            self.cursor = Some((*dependency, *block_hash));
        }

        let mut ready_dependencies = Vec::new();
        for (dependency, _block_hash, block) in page {
            if cancel_token.is_cancelled() {
                break;
            }
            if self.has_mature_evidence(&block, dependency)
                && !ready_dependencies.contains(&dependency)
            {
                ready_dependencies.push(dependency);
            }
        }

        for dependency in ready_dependencies {
            if cancel_token.is_cancelled() {
                break;
            }
            self.unchecked_reenqueuer
                .enqueue_blocks_with_dependency(dependency);
        }
    }
}
