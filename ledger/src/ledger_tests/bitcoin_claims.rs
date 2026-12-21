use bitcoin::{
    Amount as BitcoinAmount, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode, TxOut, Witness,
    absolute, block, consensus::encode::serialize, hashes::Hash, transaction,
};
use fastcoin_bitcoin_spv::{
    BitcoinEvidence, BitcoinNetwork, BitcoinSpvConfig, BitcoinSpvVerifier, BitcoinTransaction,
    MerkleProof, SATOSHI_RAW, encode_candidate,
};
use rsnano_nullable_lmdb::LmdbEnvironmentFactory;
use rsnano_store_lmdb::{BitcoinEvidenceKey, BitcoinOutpointKey};
use rsnano_store_lmdb::{LmdbConfig, SyncStrategy};
use rsnano_types::{Amount, Block, BlockHash, Link, NetworkType, PrivateKey, TestBlockBuilder};
use rsnano_work::WorkThresholds;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use crate::{AnySet, BlockSource, Ledger, LedgerBuilder, LedgerConstants, LedgerSet};

const NOW: u64 = 2_000_000_000;
const SATOSHIS: u64 = 1234;
static NEXT_PERSISTENT_LEDGER_ID: AtomicU64 = AtomicU64::new(0);

struct PersistentLedgerFixture {
    directory: PathBuf,
    database: PathBuf,
}

impl PersistentLedgerFixture {
    fn new() -> Self {
        let id = NEXT_PERSISTENT_LEDGER_ID.fetch_add(1, Ordering::Relaxed);
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../target/fastcoin-claim-test-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let database = directory.join("ledger.ldb");
        Self {
            directory,
            database,
        }
    }

    fn open_ledger(&self) -> Ledger {
        self.open_ledger_for(NetworkType::FastcoinTestNetwork)
    }

    fn open_ledger_for(&self, network: NetworkType) -> Ledger {
        let environment = LmdbEnvironmentFactory::default();
        LedgerBuilder::new(&self.database)
            .env_factory(&environment)
            .constants(LedgerConstants::new(WorkThresholds::none(), network))
            .config(LmdbConfig {
                sync: SyncStrategy::Always,
                max_databases: 128,
                map_size: 64 * 1024 * 1024,
                mem_init: false,
            })
            .init_thread_count(1)
            .consistency_check(false)
            .finish()
            .unwrap()
    }
}

impl Drop for PersistentLedgerFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn claim_fixture(key: &PrivateKey) -> (BitcoinSpvVerifier, fastcoin_bitcoin_spv::VerifiedClaim) {
    claim_fixture_for_amount(key, SATOSHIS)
}

fn claim_fixture_for_amount(
    key: &PrivateKey,
    satoshis: u64,
) -> (BitcoinSpvVerifier, fastcoin_bitcoin_spv::VerifiedClaim) {
    let (verifier, claim, _) = claim_fixture_with_outputs_and_evidence(key, &[satoshis]);
    (verifier, claim)
}

fn claim_fixture_for_outputs(
    key: &PrivateKey,
    satoshis: &[u64],
) -> (BitcoinSpvVerifier, fastcoin_bitcoin_spv::VerifiedClaim) {
    let (verifier, claim, _) = claim_fixture_with_outputs_and_evidence(key, satoshis);
    (verifier, claim)
}

fn claim_fixture_with_evidence(
    key: &PrivateKey,
    satoshis: u64,
) -> (
    BitcoinSpvVerifier,
    fastcoin_bitcoin_spv::VerifiedClaim,
    BitcoinEvidence,
) {
    claim_fixture_with_outputs_and_evidence(key, &[satoshis])
}

fn claim_fixture_with_outputs_and_evidence(
    key: &PrivateKey,
    satoshis: &[u64],
) -> (
    BitcoinSpvVerifier,
    fastcoin_bitcoin_spv::VerifiedClaim,
    BitcoinEvidence,
) {
    let verifier = BitcoinSpvVerifier::new(BitcoinSpvConfig {
        network: BitcoinNetwork::Regtest,
        minimum_confirmations: 1,
        provider_endpoints: Vec::new(),
        discover_providers: false,
        use_discovered_providers_for_evidence: false,
    })
    .unwrap();

    let mut script = vec![0x00, 0x20];
    script.extend_from_slice(key.public_key().as_bytes());
    let tx = bitcoin::Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: satoshis
            .iter()
            .map(|amount| TxOut {
                value: BitcoinAmount::from_sat(*amount),
                script_pubkey: ScriptBuf::from_bytes(script.clone()),
            })
            .collect(),
    };
    let total_satoshis: u64 = satoshis.iter().sum();
    let txid = tx.compute_txid();
    let mut header = block::Header {
        version: block::Version::from_consensus(1),
        prev_blockhash: verifier.genesis_hash(),
        merkle_root: TxMerkleNode::from_byte_array(txid.to_byte_array()),
        time: 1_296_688_603,
        bits: bitcoin::CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    loop {
        match verifier.accept_typed_header(&header, NOW) {
            Ok(_) => break,
            Err(fastcoin_bitcoin_spv::HeaderChainError::InvalidProofOfWork) => header.nonce += 1,
            Err(error) => panic!("unexpected regtest header error: {error}"),
        }
    }

    let evidence = BitcoinEvidence {
        network: BitcoinNetwork::Regtest,
        transaction: BitcoinTransaction {
            claimed_txid: txid,
            raw_transaction: serialize(&tx),
        },
        merkle_proof: MerkleProof {
            block_height: 1,
            block_hash: header.block_hash(),
            position: 0,
            branch: Vec::new(),
        },
    };
    let claim = verifier
        .verify_claim_for_block(
            &evidence,
            key.public_key().as_bytes(),
            txid,
            u128::from(total_satoshis) * SATOSHI_RAW,
        )
        .unwrap();
    (verifier, claim, evidence)
}

fn claim_block(
    key: &PrivateKey,
    claim: &fastcoin_bitcoin_spv::VerifiedClaim,
    representative: u8,
) -> Block {
    claim_block_for_amount(key, claim, SATOSHIS, representative)
}

fn claim_block_for_amount(
    key: &PrivateKey,
    claim: &fastcoin_bitcoin_spv::VerifiedClaim,
    satoshis: u64,
    representative: u8,
) -> Block {
    TestBlockBuilder::state()
        .key(key)
        .previous(BlockHash::ZERO)
        .representative(u64::from(representative))
        .balance(Amount::raw(u128::from(satoshis) * SATOSHI_RAW))
        .link(Link::from_bytes(claim.link_bytes()))
        .is_receive()
        .build()
}

fn mine_regtest_header(
    verifier: &BitcoinSpvVerifier,
    previous: bitcoin::BlockHash,
    time: u32,
) -> block::Header {
    mine_regtest_header_with_root(verifier, previous, time, TxMerkleNode::all_zeros())
}

fn mine_regtest_header_with_root(
    verifier: &BitcoinSpvVerifier,
    previous: bitcoin::BlockHash,
    time: u32,
    merkle_root: TxMerkleNode,
) -> block::Header {
    let mut header = block::Header {
        version: block::Version::from_consensus(1),
        prev_blockhash: previous,
        merkle_root,
        time,
        bits: bitcoin::CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    loop {
        match verifier.accept_typed_header(&header, NOW) {
            Ok(_) => return header,
            Err(fastcoin_bitcoin_spv::HeaderChainError::InvalidProofOfWork) => {
                header.nonce += 1;
            }
            Err(error) => panic!("unexpected regtest header error: {error}"),
        }
    }
}

fn subsequent_claim_block(
    key: &PrivateKey,
    claim: &fastcoin_bitcoin_spv::VerifiedClaim,
    previous: BlockHash,
    balance: u128,
    representative: u8,
) -> Block {
    TestBlockBuilder::state()
        .key(key)
        .previous(previous)
        .representative(u64::from(representative))
        .balance(Amount::raw(balance))
        .link(Link::from_bytes(claim.link_bytes()))
        .is_receive()
        .build()
}

fn outpoint_key(
    verifier: &BitcoinSpvVerifier,
    claim: &fastcoin_bitcoin_spv::VerifiedClaim,
) -> BitcoinOutpointKey {
    let (bitcoin_genesis_hash, transaction_id, output_index) =
        claim.outpoint_keys().next().unwrap();
    assert_eq!(
        bitcoin_genesis_hash,
        verifier.genesis_hash().to_byte_array()
    );
    BitcoinOutpointKey {
        bitcoin_genesis_hash,
        transaction_id,
        output_index,
    }
}

#[test]
fn nano_ledger_rejects_fastcoin_only_claim_operations() {
    let fixture = PersistentLedgerFixture::new();
    let ledger = fixture.open_ledger_for(NetworkType::NanoTestNetwork);
    assert!(
        ledger
            .store
            .env
            .open_db(Some("fastcoin_bitcoin_headers"))
            .is_err()
    );
    let read = ledger.store.begin_read();
    assert!(ledger.bitcoin_available_supply(&read).is_err());

    let key = PrivateKey::from(8100);
    let (_verifier, claim) = claim_fixture(&key);
    let block = claim_block(&key, &claim, 1);
    let claims = HashMap::from([(block.hash(), claim)]);
    assert!(
        ledger
            .process_batch_with_claims([(&block, BlockSource::Local)], &claims)
            .is_err()
    );

    assert!(ledger
        .process_batch_with_claims(
            std::iter::empty::<(&Block, BlockSource)>(),
            &HashMap::new(),
        )
        .is_ok());
}

#[test]
fn duplicate_bitcoin_outpoint_is_rejected_within_claim_batch() {
    let ledger = Ledger::new_null_for(NetworkType::FastcoinTestNetwork);
    let key = PrivateKey::from(8101);
    let (_verifier, claim) = claim_fixture(&key);
    let first = claim_block(&key, &claim, 1);
    let second = claim_block(&key, &claim, 2);
    let claims = HashMap::from([(first.hash(), claim.clone()), (second.hash(), claim)]);

    let results = ledger
        .process_batch_with_claims(
            [(&first, BlockSource::Local), (&second, BlockSource::Local)],
            &claims,
        )
        .unwrap();

    assert!(results[0].status.is_ok());
    assert_eq!(results[1].status, Err(crate::BlockError::Conflict));
}

#[test]
fn confirmed_bitcoin_claim_does_not_treat_its_txid_as_a_ledger_dependency() {
    let ledger = Ledger::new_null_for(NetworkType::FastcoinTestNetwork);
    let key = PrivateKey::from(8103);
    let (_verifier, claim) = claim_fixture(&key);
    let block = claim_block(&key, &claim, 1);
    let claims = HashMap::from([(block.hash(), claim)]);
    let results = ledger
        .process_batch_with_claims([(&block, BlockSource::Local)], &claims)
        .unwrap();
    assert!(results[0].status.is_ok());

    let txn = ledger.store.begin_read();
    assert_eq!(
        ledger.bitcoin_claimed_supply(&txn).unwrap(),
        Amount::raw(u128::from(SATOSHIS) * SATOSHI_RAW)
    );
    drop(txn);

    let cemented = ledger.confirm(block.hash());

    assert_eq!(cemented.len(), 1);
    assert_eq!(cemented[0].hash(), block.hash());
    assert_eq!(ledger.confirmed_count(), 1);
}

#[test]
fn cemented_claim_remains_ledger_truth_after_bitcoin_reorg_excludes_its_proof() {
    let ledger = Ledger::new_null_for(NetworkType::FastcoinTestNetwork);
    let key = PrivateKey::from(8112);
    let (verifier, claim, evidence) = claim_fixture_with_evidence(&key, SATOSHIS);
    let block = claim_block(&key, &claim, 1);
    let claims = HashMap::from([(block.hash(), claim.clone())]);
    let evidence_key = BitcoinEvidenceKey {
        bitcoin_genesis_hash: verifier.genesis_hash().to_byte_array(),
        transaction_id: claim.link().to_byte_array(),
    };
    // Model a concurrent provider/RPC cache update after verification but
    // before ledger admission. The verified token must carry the exact proof
    // bytes that admission archives for this claim block.
    let mut cache_update = ledger.store.begin_write();
    ledger
        .store
        .bitcoin_spv
        .put_evidence(&mut cache_update, evidence_key, b"replacement candidate")
        .unwrap();
    cache_update.commit();
    assert!(
        ledger
            .process_batch_with_claims([(&block, BlockSource::Local)], &claims)
            .unwrap()[0]
            .status
            .is_ok()
    );
    assert_eq!(ledger.confirm(block.hash()).len(), 1);

    let txn = ledger.store.begin_read();
    assert_eq!(
        ledger
            .store
            .bitcoin_spv
            .get_claim_evidence(&txn, block.hash().as_bytes())
            .unwrap(),
        Some(encode_candidate(&evidence).unwrap().as_slice())
    );
    drop(txn);

    let genesis = verifier.genesis_hash();
    let competing_first = mine_regtest_header(&verifier, genesis, 1_296_688_604);
    mine_regtest_header(&verifier, competing_first.block_hash(), 1_296_689_204);
    assert_eq!(verifier.tip_height(), 2);
    assert_ne!(
        verifier.active_hash(1),
        Some(evidence.merkle_proof.block_hash)
    );
    assert!(
        verifier
            .verify_claim_for_block(
                &evidence,
                key.public_key().as_bytes(),
                claim.link(),
                claim.balance_increase(),
            )
            .is_err()
    );

    assert!(ledger.any().block_exists(&block.hash()));
    assert!(ledger.confirmed().block_exists(&block.hash()));
    assert!(ledger.roll_back(&block.hash()).is_err());
    assert_eq!(ledger.confirmed_count(), 1);
    assert!(ledger.confirmed().block_exists(&block.hash()));
    let txn = ledger.store.begin_read();
    assert_eq!(
        ledger
            .store
            .bitcoin_spv
            .get_claim_for_outpoint(&txn, outpoint_key(&verifier, &claim))
            .unwrap(),
        Some(*block.hash().as_bytes())
    );
    assert_eq!(
        ledger.bitcoin_available_supply(&txn).unwrap(),
        Amount::raw(u128::from(SATOSHIS) * SATOSHI_RAW)
    );
}

#[test]
fn reincluded_transaction_keeps_separate_evidence_for_each_fastcoin_claim() {
    let ledger = Ledger::new_null_for(NetworkType::FastcoinTestNetwork);
    let account_a = PrivateKey::from(8121);
    let account_b = PrivateKey::from(8122);
    let verifier = BitcoinSpvVerifier::new(BitcoinSpvConfig {
        network: BitcoinNetwork::Regtest,
        minimum_confirmations: 1,
        provider_endpoints: Vec::new(),
        discover_providers: false,
        use_discovered_providers_for_evidence: false,
    })
    .unwrap();
    let outputs = [&account_a, &account_b]
        .into_iter()
        .map(|key| {
            let mut script = vec![0x00, 0x20];
            script.extend_from_slice(key.public_key().as_bytes());
            TxOut {
                value: BitcoinAmount::from_sat(SATOSHIS),
                script_pubkey: ScriptBuf::from_bytes(script),
            }
        })
        .collect();
    let transaction = bitcoin::Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: outputs,
    };
    let txid = transaction.compute_txid();
    let raw_transaction = serialize(&transaction);
    let first_header = mine_regtest_header_with_root(
        &verifier,
        verifier.genesis_hash(),
        1_296_688_603,
        TxMerkleNode::from_byte_array(txid.to_byte_array()),
    );
    let first_evidence = BitcoinEvidence {
        network: BitcoinNetwork::Regtest,
        transaction: BitcoinTransaction {
            claimed_txid: txid,
            raw_transaction: raw_transaction.clone(),
        },
        merkle_proof: MerkleProof {
            block_height: 1,
            block_hash: first_header.block_hash(),
            position: 0,
            branch: Vec::new(),
        },
    };
    let claim_a = verifier
        .verify_claim_for_block(
            &first_evidence,
            account_a.public_key().as_bytes(),
            txid,
            u128::from(SATOSHIS) * SATOSHI_RAW,
        )
        .unwrap();
    let block_a = claim_block(&account_a, &claim_a, 1);
    let claims_a = HashMap::from([(block_a.hash(), claim_a)]);
    assert!(
        ledger
            .process_batch_with_claims([(&block_a, BlockSource::Local)], &claims_a)
            .unwrap()[0]
            .status
            .is_ok()
    );
    assert_eq!(ledger.confirm(block_a.hash()).len(), 1);

    let competing_first = mine_regtest_header_with_root(
        &verifier,
        verifier.genesis_hash(),
        1_296_688_604,
        TxMerkleNode::from_byte_array(txid.to_byte_array()),
    );
    let competing_second =
        mine_regtest_header(&verifier, competing_first.block_hash(), 1_296_689_204);
    assert_eq!(verifier.active_hash(1), Some(competing_first.block_hash()));
    let reincluded_evidence = BitcoinEvidence {
        network: BitcoinNetwork::Regtest,
        transaction: BitcoinTransaction {
            claimed_txid: txid,
            raw_transaction,
        },
        merkle_proof: MerkleProof {
            block_height: 1,
            block_hash: competing_first.block_hash(),
            position: 0,
            branch: Vec::new(),
        },
    };
    let claim_b = verifier
        .verify_claim_for_block(
            &reincluded_evidence,
            account_b.public_key().as_bytes(),
            txid,
            u128::from(SATOSHIS) * SATOSHI_RAW,
        )
        .unwrap();
    let block_b = claim_block(&account_b, &claim_b, 2);
    let claims_b = HashMap::from([(block_b.hash(), claim_b)]);
    assert!(
        ledger
            .process_batch_with_claims([(&block_b, BlockSource::Local)], &claims_b)
            .unwrap()[0]
            .status
            .is_ok()
    );

    let txn = ledger.store.begin_read();
    assert_eq!(
        ledger
            .store
            .bitcoin_spv
            .get_claim_evidence(&txn, block_a.hash().as_bytes())
            .unwrap(),
        Some(encode_candidate(&first_evidence).unwrap().as_slice())
    );
    assert_eq!(
        ledger
            .store
            .bitcoin_spv
            .get_claim_evidence(&txn, block_b.hash().as_bytes())
            .unwrap(),
        Some(encode_candidate(&reincluded_evidence).unwrap().as_slice())
    );
    assert_eq!(verifier.active_hash(1), Some(competing_first.block_hash()));
    assert_ne!(first_header.block_hash(), competing_second.block_hash());
}

#[test]
fn rollback_claim_removes_outpoint_reservation_without_pending_send() {
    let ledger = Ledger::new_null_for(NetworkType::FastcoinTestNetwork);
    let key = PrivateKey::from(8102);
    let (verifier, claim) = claim_fixture(&key);
    let block = claim_block(&key, &claim, 1);
    let claims = HashMap::from([(block.hash(), claim.clone())]);
    let results = ledger
        .process_batch_with_claims([(&block, BlockSource::Local)], &claims)
        .unwrap();
    assert!(results[0].status.is_ok());

    let outpoint = outpoint_key(&verifier, &claim);
    let txn = ledger.store.begin_read();
    assert_eq!(
        ledger
            .store
            .bitcoin_spv
            .get_claim_for_outpoint(&txn, outpoint)
            .unwrap(),
        Some(*block.hash().as_bytes())
    );
    assert!(
        ledger
            .store
            .bitcoin_spv
            .get_claim_evidence(&txn, block.hash().as_bytes())
            .unwrap()
            .is_some()
    );
    drop(txn);

    ledger.roll_back(&block.hash()).unwrap();

    let txn = ledger.store.begin_read();
    assert_eq!(
        ledger
            .store
            .bitcoin_spv
            .get_claim_for_outpoint(&txn, outpoint)
            .unwrap(),
        None
    );
    assert_eq!(
        ledger
            .store
            .bitcoin_spv
            .get_claim_evidence(&txn, block.hash().as_bytes())
            .unwrap(),
        None
    );
    assert!(
        ledger
            .any()
            .get_pending(&rsnano_types::PendingKey::new(
                key.account(),
                BlockHash::from_bytes(claim.link_bytes())
            ))
            .is_none()
    );
}

#[test]
fn claim_to_existing_account_increases_balance_and_claimed_supply() {
    let ledger = Ledger::new_null_for(NetworkType::FastcoinTestNetwork);
    let key = PrivateKey::from(8104);
    let (_first_verifier, first_claim) = claim_fixture_for_amount(&key, SATOSHIS);
    let (second_verifier, second_claim) = claim_fixture_for_amount(&key, 500);
    let first = claim_block(&key, &first_claim, 1);
    let total_satoshis = SATOSHIS + 500;
    let second = subsequent_claim_block(
        &key,
        &second_claim,
        first.hash(),
        u128::from(total_satoshis) * SATOSHI_RAW,
        1,
    );
    let first_claims = HashMap::from([(first.hash(), first_claim)]);
    let first_results = ledger
        .process_batch_with_claims([(&first, BlockSource::Local)], &first_claims)
        .unwrap();
    assert!(first_results[0].status.is_ok());
    let second_claims = HashMap::from([(second.hash(), second_claim.clone())]);
    let second_results = ledger
        .process_batch_with_claims([(&second, BlockSource::Local)], &second_claims)
        .unwrap();
    assert!(second_results[0].status.is_ok());
    assert_eq!(
        ledger.any().get_account(&key.account()).unwrap().balance,
        Amount::raw(u128::from(total_satoshis) * SATOSHI_RAW)
    );
    let txn = ledger.store.begin_read();
    assert_eq!(
        ledger.bitcoin_claimed_supply(&txn).unwrap(),
        Amount::raw(u128::from(total_satoshis) * SATOSHI_RAW)
    );
    assert_eq!(
        ledger
            .store
            .bitcoin_spv
            .get_claim_for_outpoint(&txn, outpoint_key(&second_verifier, &second_claim))
            .unwrap(),
        Some(*second.hash().as_bytes())
    );
}

#[test]
fn available_supply_counts_claim_outputs_once_and_tracks_burns_and_rollbacks() {
    let ledger = Ledger::new_null_for(NetworkType::FastcoinTestNetwork);
    let owner = PrivateKey::from(8110);
    let recipient = PrivateKey::from(8111);
    let outputs = [SATOSHIS, 500];
    let total_satoshis: u64 = outputs.iter().sum();
    let (_verifier, claim) = claim_fixture_for_outputs(&owner, &outputs);
    let claim_block = claim_block_for_amount(&owner, &claim, total_satoshis, 1);
    let claims = HashMap::from([(claim_block.hash(), claim)]);
    assert!(
        ledger
            .process_batch_with_claims([(&claim_block, BlockSource::Local)], &claims)
            .unwrap()[0]
            .status
            .is_ok()
    );

    let supply = || {
        let txn = ledger.store.begin_read();
        ledger.bitcoin_available_supply(&txn).unwrap()
    };
    let issued = Amount::raw(u128::from(total_satoshis) * SATOSHI_RAW);
    assert_eq!(supply(), issued);

    let regular_send = TestBlockBuilder::state()
        .key(&owner)
        .previous(claim_block.hash())
        .representative(1)
        .balance(issued - Amount::raw(7 * SATOSHI_RAW))
        .link(recipient.account())
        .is_send()
        .build();
    assert!(ledger.process_one(&regular_send).is_ok());
    assert_eq!(supply(), issued);

    let burn_send = TestBlockBuilder::state()
        .key(&owner)
        .previous(regular_send.hash())
        .representative(1)
        .balance(issued - Amount::raw(18 * SATOSHI_RAW))
        .link(ledger.constants.burn_account)
        .is_send()
        .build();
    assert!(ledger.process_one(&burn_send).is_ok());
    assert_eq!(supply(), issued - Amount::raw(11 * SATOSHI_RAW));

    ledger.roll_back(&burn_send.hash()).unwrap();
    assert_eq!(supply(), issued);
    ledger.roll_back(&regular_send.hash()).unwrap();
    assert_eq!(supply(), issued);
    ledger.roll_back(&claim_block.hash()).unwrap();
    assert_eq!(supply(), Amount::ZERO);
}

#[test]
fn claimed_outpoint_and_issuance_survive_ledger_reopen_and_block_replay() {
    let fixture = PersistentLedgerFixture::new();
    let key = PrivateKey::from(8105);
    let (verifier, claim) = claim_fixture(&key);
    let first = claim_block(&key, &claim, 1);
    let first_claims = HashMap::from([(first.hash(), claim.clone())]);

    let ledger = fixture.open_ledger();
    let first_result = ledger
        .process_batch_with_claims([(&first, BlockSource::Local)], &first_claims)
        .unwrap();
    assert!(first_result[0].status.is_ok());
    drop(ledger);

    let reopened = fixture.open_ledger();
    assert_eq!(
        reopened.any().get_account(&key.account()).unwrap().balance,
        Amount::raw(u128::from(SATOSHIS) * SATOSHI_RAW)
    );
    let outpoint = outpoint_key(&verifier, &claim);
    let read = reopened.store.begin_read();
    assert_eq!(
        reopened.bitcoin_claimed_supply(&read).unwrap(),
        Amount::raw(u128::from(SATOSHIS) * SATOSHI_RAW)
    );
    assert_eq!(
        reopened
            .store
            .bitcoin_spv
            .get_claim_for_outpoint(&read, outpoint)
            .unwrap(),
        Some(*first.hash().as_bytes())
    );
    drop(read);

    let replay = subsequent_claim_block(
        &key,
        &claim,
        first.hash(),
        u128::from(SATOSHIS * 2) * SATOSHI_RAW,
        1,
    );
    let replay_claims = HashMap::from([(replay.hash(), claim)]);
    let replay_result = reopened
        .process_batch_with_claims([(&replay, BlockSource::Local)], &replay_claims)
        .unwrap();
    assert_eq!(replay_result[0].status, Err(crate::BlockError::Conflict));
}
