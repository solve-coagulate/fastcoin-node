# Electrum connection-pool experiment

Saved candidate patch: `pool.patch` (applies to provider code at `ce8602e2a`). It adds a lazy pool of four persistent Electrum clients per endpoint so up to four evidence requests can use independent sockets at once. Each socket validates the Electrum genesis before serving requests. The patch adds a localhost mock test for four concurrent calls and retained connections.

## Measurements

- Existing record: 63.07 seconds to 104 cemented blocks.
- Four connections: 63.25 seconds; 104 blocks, zero unchecked.
- Eight connections: 63.59 seconds; 104 blocks, zero unchecked.
- The experimental candidate passed the SPV crate tests and Fastcoin node build. Both clean syncs used the standard public seed and configured public Testnet4 SPV endpoints on isolated ports.

The pool did not improve the record. Benchmark logs/data remain in `target/fastcoin-pool-after/` and `target/fastcoin-pool8/`.

Reapply from the repository root with: `patch -p1 < experiments/electrum-connection-pool/pool.patch`.

## Profile follow-up

A third four-connection run with CPU samples took 63.74 seconds (104 cemented, zero unchecked); blocks arrived by about 55.7 seconds and cementing completed at about 63.7 seconds. It still did not beat the 63.07-second record.

Samples are in `target/fastcoin-pool-profile/`. Early samples show work under `BitcoinProviderSync::sync_provider_batch`, `BitcoinSpvVerifier::stage_header_record`, and `persist_header`, which performs an LMDB write transaction for each accepted header. The busy sample also shows provider header-fetch/network waits. The cementing sample is largely thread waits. This points the next optimization pass at Bitcoin header catch-up and persistence, rather than Electrum evidence socket reuse.
