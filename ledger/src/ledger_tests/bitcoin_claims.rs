use bitcoin::{
    Amount as BitcoinAmount, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode, TxOut, Witness,
    absolute, block, consensus::encode::serialize, hashes::Hash, transaction,
};
use fastcoin_bitcoin_spv::{
    BitcoinEvidence, BitcoinNetwork, BitcoinSpvConfig, BitcoinSpvVerifier, BitcoinTransaction,
    MerkleProof, SATOSHI_RAW,
};
use rsnano_store_lmdb::BitcoinOutpointKey;
use rsnano_types::{Amount, Block, BlockHash, Link, NetworkType, PrivateKey, TestBlockBuilder};
use std::collections::HashMap;

use crate::{AnySet, BlockSource, Ledger, LedgerSet};

const NOW: u64 = 2_000_000_000;
const SATOSHIS: u64 = 1234;

fn claim_fixture(key: &PrivateKey) -> (BitcoinSpvVerifier, fastcoin_bitcoin_spv::VerifiedClaim) {
    claim_fixture_for_amount(key, SATOSHIS)
}

fn claim_fixture_for_amount(
    key: &PrivateKey,
    satoshis: u64,
) -> (BitcoinSpvVerifier, fastcoin_bitcoin_spv::VerifiedClaim) {
    let verifier = BitcoinSpvVerifier::new(BitcoinSpvConfig {
        network: BitcoinNetwork::Regtest,
        minimum_confirmations: 1,
        provider_endpoints: Vec::new(),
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
        output: vec![TxOut {
            value: BitcoinAmount::from_sat(satoshis),
            script_pubkey: ScriptBuf::from_bytes(script),
        }],
    };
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
            u128::from(satoshis) * SATOSHI_RAW,
        )
        .unwrap();
    (verifier, claim)
}

fn claim_block(
    key: &PrivateKey,
    claim: &fastcoin_bitcoin_spv::VerifiedClaim,
    representative: u8,
) -> Block {
    TestBlockBuilder::state()
        .key(key)
        .previous(BlockHash::ZERO)
        .representative(u64::from(representative))
        .balance(Amount::raw(u128::from(SATOSHIS) * SATOSHI_RAW))
        .link(Link::from_bytes(claim.link_bytes()))
        .is_receive()
        .build()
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
fn rollback_claim_removes_outpoint_reservation_without_pending_send() {
    let ledger = Ledger::new_null();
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
