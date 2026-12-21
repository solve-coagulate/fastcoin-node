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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_processing::{
        BlockContext, BlockProcessorQueue,
        block_batch_processor::{BlockBatchProcessor, BlockBatchProcessorStats},
    };
    use bitcoin::{
        Amount as BitcoinAmount, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode, TxOut, Witness,
        absolute, block, consensus::encode::serialize, hashes::Hash, transaction,
    };
    use fastcoin_bitcoin_spv::{
        BitcoinNetwork, BitcoinSpvConfig, BitcoinTransaction, MerkleProof, SATOSHI_RAW,
        encode_candidate, genesis_hash, link_bytes_from_txid,
    };
    use rsnano_ledger::Ledger;
    use rsnano_network::ChannelId;
    use rsnano_nullable_clock::SteadyClock;
    use rsnano_store_lmdb::BitcoinEvidenceKey;
    use rsnano_types::{Amount, Block, BlockHash, Link, PrivateKey, TestBlockBuilder};
    use rsnano_utils::CancellationToken;

    const NOW: u64 = 2_000_000_000;

    #[test]
    fn immature_claim_is_reenqueued_after_its_cached_proof_matures() {
        let account_key = PrivateKey::from(9201);
        let account = account_key.account();
        let mut script = vec![0x00, 0x20];
        script.extend_from_slice(account.as_bytes());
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
        let evidence_header = mine_header(
            None,
            TxMerkleNode::from_byte_array(txid.to_byte_array()),
            1_296_688_603,
        );
        let evidence = fastcoin_bitcoin_spv::BitcoinEvidence {
            network: BitcoinNetwork::Regtest,
            transaction: BitcoinTransaction {
                claimed_txid: txid,
                raw_transaction: serialize(&transaction),
            },
            merkle_proof: MerkleProof {
                block_height: 1,
                block_hash: evidence_header.block_hash(),
                position: 0,
                branch: Vec::new(),
            },
        };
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
        verifier.accept_typed_header(&evidence_header, NOW).unwrap();

        let increase = Amount::raw(1234 * SATOSHI_RAW);
        let block: Block = TestBlockBuilder::state()
            .key(&account_key)
            .previous(BlockHash::ZERO)
            .representative(account)
            .balance(increase)
            .link(Link::from_bytes(link_bytes_from_txid(txid)))
            .is_receive()
            .build();
        let payload = encode_candidate(&evidence).unwrap();
        let ledger = Arc::new(Ledger::new_null_for(
            rsnano_types::NetworkType::FastcoinTestNetwork,
        ));
        let evidence_key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
            transaction_id: txid.to_byte_array(),
        };
        let mut write = ledger.store.begin_write();
        ledger
            .store
            .bitcoin_spv
            .put_evidence(&mut write, evidence_key, &payload)
            .unwrap();
        write.commit();

        let dependency = BlockHash::from_bytes(link_bytes_from_txid(txid));
        let unchecked = Arc::new(Mutex::new(UncheckedMap::default()));
        let process_queue = Arc::new(BlockProcessorQueue::new(Default::default()));
        let unchecked_reenqueuer = UncheckedBlockReenqueuer::new(
            unchecked.clone(),
            ledger.clone(),
            process_queue.clone(),
            Arc::new(SteadyClock::new_null()),
        );
        let mut reenqueuer = BitcoinClaimReenqueuer::new(
            unchecked.clone(),
            ledger.clone(),
            verifier.clone(),
            unchecked_reenqueuer.clone(),
        );

        let mut processor = BlockBatchProcessor {
            ledger: ledger.clone(),
            unchecked: unchecked.clone(),
            stats: Arc::new(BlockBatchProcessorStats::default()),
            unchecked_reenqueuer,
            clock: Arc::new(SteadyClock::new_null()),
            bitcoin_spv: Some(verifier.clone()),
            bitcoin_header_update_lock: Arc::new(Mutex::new(())),
            bitcoin_provider_sync: None,
            bitcoin_evidence_requester: None,
        };

        let incoming = Arc::new(BlockContext::new(
            block.clone(),
            rsnano_ledger::BlockSource::Live,
            ChannelId::LOOPBACK,
        ));
        processor.process_blocks(std::collections::VecDeque::from([incoming]));
        assert!(unchecked.lock().unwrap().contains_dependency(dependency));
        assert!(!ledger.any().block_exists(&block.hash()));

        reenqueuer.tick(&CancellationToken::new_null());
        assert_eq!(process_queue.total_queue_len(), 0);
        assert_eq!(unchecked.lock().unwrap().len(), 1);

        let second_header = mine_header(
            Some(evidence_header),
            TxMerkleNode::all_zeros(),
            1_296_689_203,
        );
        verifier.accept_typed_header(&second_header, NOW).unwrap();
        reenqueuer.tick(&CancellationToken::new_null());

        assert_eq!(process_queue.total_queue_len(), 1);
        assert!(unchecked.lock().unwrap().is_empty());
        let queued = process_queue.pop_blocking().unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].block.hash(), block.hash());
        assert_eq!(queued[0].source, rsnano_ledger::BlockSource::Unchecked);
        processor.process_blocks(queued);
        assert!(ledger.any().block_exists(&block.hash()));
        let read = ledger.store.begin_read();
        assert_eq!(
            ledger
                .store
                .bitcoin_spv
                .get_claim_for_outpoint(
                    &read,
                    rsnano_store_lmdb::BitcoinOutpointKey {
                        bitcoin_genesis_hash: genesis_hash(BitcoinNetwork::Regtest).to_byte_array(),
                        transaction_id: txid.to_byte_array(),
                        output_index: 0,
                    },
                )
                .unwrap(),
            Some(*block.hash().as_bytes())
        );
    }

    fn mine_header(
        parent: Option<block::Header>,
        merkle_root: TxMerkleNode,
        time: u32,
    ) -> block::Header {
        let parent_hash = parent
            .map(|header| header.block_hash())
            .unwrap_or_else(|| genesis_hash(BitcoinNetwork::Regtest));
        let bits = parent
            .map(|header| header.bits)
            .unwrap_or_else(|| bitcoin::CompactTarget::from_consensus(0x207f_ffff));
        let mut header = block::Header {
            version: block::Version::from_consensus(1),
            prev_blockhash: parent_hash,
            merkle_root,
            time,
            bits,
            nonce: 0,
        };
        let verifier = BitcoinSpvVerifier::new(BitcoinSpvConfig {
            network: BitcoinNetwork::Regtest,
            minimum_confirmations: 1,
            provider_endpoints: Vec::new(),
            discover_providers: false,
            use_discovered_providers_for_evidence: false,
        })
        .unwrap();
        if let Some(parent) = parent {
            verifier.accept_typed_header(&parent, NOW).unwrap();
        }
        loop {
            match verifier.accept_typed_header(&header, NOW) {
                Ok(_) => return header,
                Err(fastcoin_bitcoin_spv::HeaderChainError::InvalidProofOfWork) => {}
                Err(error) => panic!("unexpected test header error: {error}"),
            }
            header.nonce = header.nonce.wrapping_add(1);
            if header.nonce == 0 {
                panic!("could not mine test regtest header");
            }
        }
    }
}
