use anyhow::{Context, Result, ensure};
use bitcoin::{
    Txid,
    consensus::deserialize,
    hashes::{Hash, sha256d},
};
use fastcoin_bitcoin_spv::{
    BitcoinNetwork, BitcoinSpvConfig, BitcoinSpvVerifier, decode_candidate,
};
use rsnano_nullable_lmdb::{
    Error, LmdbEnvironmentFactory, Transaction,
    sys::{MDB_FIRST, MDB_NEXT},
};
use rsnano_store_lmdb::{BitcoinEvidenceKey, EnvironmentFlags, EnvironmentOptions, LmdbStore};
use std::path::PathBuf;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let first_arg = args
        .next()
        .context("expected --rust, --read-only, or a data.ldb path")?;
    let rust_store_mode = first_arg == "--rust";
    let read_only = first_arg == "--read-only";
    let db_path = PathBuf::from(if rust_store_mode || read_only {
        args.next().context("expected path to node data.ldb")?
    } else {
        first_arg
    });
    let link = args.next().context("expected Fastcoin claim link hex")?;
    let account = args.next();
    let amount = args.next();
    ensure!(args.next().is_none(), "unexpected extra arguments");
    ensure!(link.len() == 64, "claim link must be 32-byte hex");

    let mut link_bytes = [0u8; 32];
    hex_decode(&link, &mut link_bytes)?;
    let txid = Txid::from_byte_array({
        let mut bytes = link_bytes;
        bytes.reverse();
        bytes
    });

    if rust_store_mode {
        let env = LmdbEnvironmentFactory::default().create(EnvironmentOptions {
            path: db_path,
            max_dbs: 128,
            map_size: 256 * 1024 * 1024 * 1024,
            flags: EnvironmentFlags::NO_SUB_DIR
                | EnvironmentFlags::NO_TLS
                | EnvironmentFlags::NO_READAHEAD,
        })?;
        let store = LmdbStore::new(env)?;
        let txn = store.env.begin_read();
        let key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: bitcoin::blockdata::constants::genesis_block(
                bitcoin::Network::Testnet4,
            )
            .block_hash()
            .to_byte_array(),
            transaction_id: txid.to_byte_array(),
        };
        let payload = store
            .bitcoin_spv
            .get_evidence(&txn, key)?
            .context("provider evidence candidate not found in Rust LMDB")?;
        let account = account.context("Rust evidence verification needs claim account hex")?;
        let amount = amount
            .context("Rust evidence verification needs expected raw amount")?
            .parse()?;
        inspect_rust_evidence(&store.env, &txn, payload, txid, &account, amount)?;
        return Ok(());
    }

    let env = LmdbEnvironmentFactory::default()
        .create(EnvironmentOptions {
            path: db_path,
            max_dbs: 128,
            map_size: 256 * 1024 * 1024 * 1024,
            flags: EnvironmentFlags::NO_SUB_DIR
                | EnvironmentFlags::NO_TLS
                | EnvironmentFlags::NO_READAHEAD
                | if read_only {
                    EnvironmentFlags::READ_ONLY | EnvironmentFlags::NO_LOCK
                } else {
                    EnvironmentFlags::empty()
                },
        })
        .context("open LMDB environment")?;
    let db = env
        .open_db(Some("fastcoin_bitcoin_evidence"))
        .context("open fastcoin_bitcoin_evidence table")?;
    let mut key = Vec::with_capacity(64);
    let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Testnet4)
        .block_hash()
        .to_byte_array();
    key.extend_from_slice(&genesis);
    key.extend_from_slice(&txid.to_byte_array());
    let txn = env.begin_read();
    let (value, key_order): (&[u8], String) = match txn.get(db, &key) {
        Ok(value) => {
            if value.first() == Some(&1) {
                let account =
                    account.context("Rust evidence verification needs claim account hex")?;
                let amount = amount
                    .context("Rust evidence verification needs expected raw amount")?
                    .parse()?;
                inspect_rust_evidence(&env, &txn, value, txid, &account, amount)?;
                return Ok(());
            }
            (value, "expected genesis/internal txid".to_string())
        }
        Err(Error::NotFound) => {
            let mut reverse_genesis = genesis;
            reverse_genesis.reverse();
            let mut reverse_txid = txid.to_byte_array();
            reverse_txid.reverse();
            let mut candidates = Vec::new();
            for (genesis_name, candidate_genesis) in [
                ("internal genesis", genesis),
                ("display genesis", reverse_genesis),
            ] {
                for (txid_name, candidate_txid) in [
                    ("internal txid", txid.to_byte_array()),
                    ("display txid", reverse_txid),
                ] {
                    let mut candidate = Vec::with_capacity(64);
                    candidate.extend_from_slice(&candidate_genesis);
                    candidate.extend_from_slice(&candidate_txid);
                    if let Ok(value) = txn.get(db, &candidate) {
                        candidates.push((value, format!("{genesis_name}/{txid_name}")));
                    }
                }
            }
            let mut count = 0usize;
            let cursor = txn.open_ro_cursor(db)?;
            let mut operation = MDB_FIRST;
            loop {
                match cursor.get(None, None, operation) {
                    Ok((Some(cursor_key), _)) => {
                        if cursor_key.len() == 64 {
                            count += 1;
                            let txid_hex = cursor_key[32..]
                                .iter()
                                .rev()
                                .map(|byte| format!("{byte:02x}"))
                                .collect::<String>();
                            println!("cxx_evidence_txid_{count}={txid_hex}");
                        }
                        operation = MDB_NEXT;
                    }
                    Ok((None, _)) | Err(Error::NotFound) => break,
                    Err(error) => return Err(error.into()),
                }
            }
            println!("cxx_evidence_record_count={count}");
            if candidates.is_empty() {
                anyhow::bail!("claim evidence not found under any byte-order combination")
            }
            candidates.remove(0)
        }
        Err(error) => return Err(error).context("read evidence key"),
    };

    ensure!(value.len() >= 46, "evidence record is truncated");
    let version = value[0];
    let raw_len = u32::from_be_bytes(value[1..5].try_into()?) as usize;
    let raw_start = 5;
    let raw_end = raw_start + raw_len;
    ensure!(raw_end + 41 <= value.len(), "evidence record is truncated");
    let raw_tx = &value[raw_start..raw_end];
    let tx: bitcoin::Transaction = deserialize(raw_tx).context("raw transaction is invalid")?;
    let height = u32::from_be_bytes(value[raw_end..raw_end + 4].try_into()?);
    let inclusion_hash: [u8; 32] = value[raw_end + 4..raw_end + 36].try_into()?;
    let branch_len = value[raw_end + 36] as usize;
    let position_start = raw_end + 37 + branch_len * 32;
    ensure!(
        position_start + 4 <= value.len(),
        "evidence proof is truncated"
    );
    let position = u32::from_be_bytes(value[position_start..position_start + 4].try_into()?);
    let mut merkle_root = txid.to_byte_array();
    let mut position_bits = position;
    for sibling in value[raw_end + 37..position_start].chunks_exact(32) {
        let mut pair = [0; 64];
        if position_bits & 1 == 0 {
            pair[..32].copy_from_slice(&merkle_root);
            pair[32..].copy_from_slice(sibling);
        } else {
            pair[..32].copy_from_slice(sibling);
            pair[32..].copy_from_slice(&merkle_root);
        }
        merkle_root = sha256d::Hash::hash(&pair).to_byte_array();
        position_bits >>= 1;
    }
    let headers_db = env.open_db(Some("fastcoin_bitcoin_headers"))?;
    let mut header_key = Vec::with_capacity(64);
    header_key.extend_from_slice(&genesis);
    header_key.extend_from_slice(&inclusion_hash);
    let header_value = txn.get(headers_db, &header_key).ok();
    let active_db = env.open_db(Some("fastcoin_bitcoin_header_chain"))?;
    let mut active_key = Vec::with_capacity(37);
    active_key.push(0);
    active_key.extend_from_slice(&genesis);
    active_key.extend_from_slice(&height.to_be_bytes());
    let active_hash = txn.get(active_db, &active_key).ok();
    let header_hash_matches = header_value
        .map(|header_value| -> Result<bool> {
            ensure!(
                header_value.len() >= 85,
                "Bitcoin header record is truncated"
            );
            Ok(sha256d::Hash::hash(&header_value[5..85]).to_byte_array() == inclusion_hash)
        })
        .transpose()?;
    let merkle_root_matches = header_value
        .map(|header_value| -> Result<bool> {
            ensure!(
                header_value.len() >= 85,
                "Bitcoin header record is truncated"
            );
            Ok(merkle_root == header_value[41..73])
        })
        .transpose()?;
    let active_chain_matches = active_hash.map(|hash| hash == inclusion_hash);

    println!("fastcoin_link={link}");
    println!("evidence_key_order={key_order}");
    println!("cxx_evidence_record_version={version}");
    println!("transaction_id_from_link={txid}");
    println!("transaction_id_from_raw_transaction={}", tx.compute_txid());
    println!("evidence_inclusion_height={height}");
    println!(
        "evidence_inclusion_block_hash={}",
        display_hex(&inclusion_hash)
    );
    println!("evidence_merkle_branch_length={branch_len}");
    println!("evidence_transaction_position={position}");
    println!("header_record_present={}", header_value.is_some());
    println!("active_chain_entry_present={}", active_hash.is_some());
    println!("header_hash_matches_evidence={header_hash_matches:?}");
    println!("merkle_proof_matches_header={merkle_root_matches:?}");
    println!("header_is_active_at_inclusion_height={active_chain_matches:?}");
    Ok(())
}

fn display_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .rev()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn inspect_rust_evidence(
    env: &rsnano_nullable_lmdb::LmdbEnvironment,
    txn: &rsnano_nullable_lmdb::ReadTransaction,
    payload: &[u8],
    txid: Txid,
    account_hex: &str,
    expected_amount: u128,
) -> Result<()> {
    let evidence = decode_candidate(payload).context("decode Rust evidence candidate")?;
    ensure!(
        evidence.network == BitcoinNetwork::Testnet4,
        "evidence is not Testnet4"
    );
    ensure!(
        evidence.transaction.claimed_txid == txid,
        "evidence txid differs from claim link"
    );
    let account = parse_hex_32(account_hex)?;

    let headers_db = env
        .open_db(Some("fastcoin_bitcoin_headers"))
        .context("open local Bitcoin headers table")?;
    let cursor = txn.open_ro_cursor(headers_db)?;
    let mut records = Vec::new();
    let mut operation = MDB_FIRST;
    loop {
        match cursor.get(None, None, operation) {
            Ok((Some(_), value)) => {
                records.push(value.to_vec());
                operation = MDB_NEXT;
            }
            Ok((None, _)) | Err(Error::NotFound) => break,
            Err(error) => return Err(error.into()),
        }
    }

    let active_db = env
        .open_db(Some("fastcoin_bitcoin_active"))
        .context("open local active Bitcoin chain table")?;
    let tip_value = txn
        .get(active_db, &[1, 0, 0, 0, 0])
        .context("read local active Bitcoin tip")?;
    ensure!(
        tip_value.len() == 68,
        "active Bitcoin tip record has invalid size"
    );
    let tip_height = u32::from_be_bytes(tip_value[..4].try_into()?);
    let tip_hash: [u8; 32] = tip_value[4..36].try_into()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let verifier = BitcoinSpvVerifier::new(BitcoinSpvConfig {
        network: BitcoinNetwork::Testnet4,
        minimum_confirmations: 6,
        provider_endpoints: Vec::new(),
        discover_providers: false,
        use_discovered_providers_for_evidence: false,
    })
    .context("create Testnet4 verifier")?;
    verifier
        .restore_headers(records, Some(tip_hash), now)
        .context("restore headers from local LMDB")?;
    ensure!(
        verifier.tip_height() == tip_height,
        "restored Bitcoin tip height differs from LMDB"
    );
    let claim = verifier.verify_claim_for_block(&evidence, &account, txid, expected_amount);

    println!("evidence_source=Rust LMDB provider candidate");
    println!(
        "transaction_id_from_raw_transaction={}",
        evidence.transaction.claimed_txid
    );
    println!(
        "evidence_inclusion_height={}",
        evidence.merkle_proof.block_height
    );
    println!(
        "evidence_inclusion_block_hash={}",
        evidence.merkle_proof.block_hash
    );
    println!(
        "evidence_merkle_branch_length={}",
        evidence.merkle_proof.branch.len()
    );
    println!(
        "evidence_transaction_position={}",
        evidence.merkle_proof.position
    );
    println!("local_testnet4_tip_height={}", verifier.tip_height());
    println!("local_testnet4_tip_hash={}", verifier.tip_hash());
    println!("claim_validation={claim:?}");
    Ok(())
}

fn hex_decode(input: &str, output: &mut [u8]) -> Result<()> {
    ensure!(input.len() == output.len() * 2, "expected 32-byte hex");
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&input[index * 2..index * 2 + 2], 16)?;
    }
    Ok(())
}

fn parse_hex_32(input: &str) -> Result<[u8; 32]> {
    let mut bytes = [0u8; 32];
    hex_decode(input, &mut bytes)?;
    Ok(bytes)
}
