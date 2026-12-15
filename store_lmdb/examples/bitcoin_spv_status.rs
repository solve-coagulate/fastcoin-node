use anyhow::Result;
use rsnano_nullable_lmdb::LmdbEnvironmentFactory;
use rsnano_store_lmdb::{
    BitcoinEvidenceKey, EnvironmentFlags, EnvironmentOptions, LmdbBitcoinSpvStore,
};
use std::path::PathBuf;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let data_dir = args.next().unwrap_or_else(|| "../data".to_string());
    let txids = args.collect::<Vec<_>>();
    let options = EnvironmentOptions {
        path: PathBuf::from(data_dir).join("data.ldb"),
        max_dbs: 128,
        map_size: 256 * 1024 * 1024 * 1024,
        flags: EnvironmentFlags::NO_SUB_DIR
            | EnvironmentFlags::NO_TLS
            | EnvironmentFlags::NO_READAHEAD
            | EnvironmentFlags::READ_ONLY
            | EnvironmentFlags::NO_LOCK,
    };
    let env = LmdbEnvironmentFactory::default().create(options)?;
    let store = LmdbBitcoinSpvStore::new(&env)?;
    let txn = env.begin_read();
    let tip = store.get_active_tip(&txn)?;
    let mut records = 0usize;
    for row in store.iter_header_records(&txn)? {
        row?;
        records += 1;
    }

    println!("header_records={records}");
    let genesis_hash =
        reverse_hex_32("00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043")?;
    for txid in txids {
        let txid_bytes = reverse_hex_32(&txid)?;
        let key = BitcoinEvidenceKey {
            bitcoin_genesis_hash: genesis_hash,
            transaction_id: txid_bytes,
        };
        let present = store.get_evidence(&txn, key)?.is_some();
        println!("evidence_present_{txid}={present}");
    }
    match tip {
        Some(tip) => {
            let hash = tip
                .block_hash
                .iter()
                .rev()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            println!("active_tip_height={}", tip.height);
            println!("active_tip_hash={hash}");
            for height in tip.height.saturating_sub(3)..=tip.height {
                if let Some(mut block_hash) = store.get_active_hash(&txn, height)? {
                    block_hash.reverse();
                    let hash = block_hash
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>();
                    println!("active_hash_{height}={hash}");
                }
            }
        }
        None => println!("active_tip=none"),
    }
    Ok(())
}

fn reverse_hex_32(value: &str) -> Result<[u8; 32]> {
    anyhow::ensure!(value.len() == 64, "expected a 32-byte hex value");
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    bytes.reverse();
    Ok(bytes)
}
