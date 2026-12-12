# Bitcoin header batch prefetch experiment

The node fetches one Bitcoin header batch ahead while applying the current batch. Header validation and persistence stay ordered. Application runs on Tokio's blocking pool so the prefetch can make progress even when the node runtime has one I/O thread. A `JoinSet` owns the async prefetch task and aborts it if sync stops or current-batch application fails. If an Electrum request has already entered `spawn_blocking`, that blocking call can continue until its configured timeout.

## Results

- Prior record: 63.07 seconds to 104 cemented blocks. The baseline script rounded launch time to a whole second and polled RPC about once per second.
- Pipelined run 1: 62.86 seconds; 104 blocks, zero unchecked. It used the same one-second polling script, so the 0.21-second edge is within its measurement resolution.
- Pipelined run 2: 61.818 seconds; 104 blocks, zero unchecked. It used a fractional launch timestamp and polled RPC every 0.25 seconds (log rows are emitted about every 0.5 seconds), so it is not a controlled comparison with the baseline.

The observed lower time is provisional. These measurements predate the reviewed change that moves header application to Tokio's blocking pool, so they measure the earlier candidate. Alternate baseline and candidate runs with the same timing harness before attributing a speedup to prefetch. Both candidate runs used the standard public seed and configured public Testnet4 SPV providers, with isolated ports and fresh data directories. The first run's CPU samples are under `target/fastcoin-header-pipeline/`; run 2 data is under `target/fastcoin-header-pipeline-repeat/`.

Validation after review fixes: `cargo fmt --check`, `cargo test -p rsnano_node bitcoin_provider_sync::tests` (9 passed), and the Fastcoin node build. Existing deprecation and future-incompatibility warnings remain.
