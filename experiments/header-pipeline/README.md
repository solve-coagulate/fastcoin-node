# Bitcoin header batch prefetch experiment

The node now fetches one Bitcoin header batch ahead while validating and persisting the current batch. Header application stays in order. Cancellation is checked between batches, and a speculative fetch is aborted on validation or persistence failure. The test exercises two one-header batches and verifies the resulting active chain.

## Results

- Existing record: 63.07 seconds to 104 cemented blocks.
- Pipelined run 1: 62.86 seconds; 104 blocks, zero unchecked.
- Pipelined run 2: 61.818 seconds; 104 blocks, zero unchecked. This run polled RPC at roughly 0.5-second intervals.
- Best observed time: 1.25 seconds (about 2%) faster than the prior record.

Both runs used the standard public seed and configured public Testnet4 SPV providers with isolated ports and fresh data directories. The first run included early and busy CPU samples under `target/fastcoin-header-pipeline/`; run 2 data is under `target/fastcoin-header-pipeline-repeat/`.

Validation: `cargo fmt --check`, `cargo test -p rsnano_node bitcoin_provider_sync::tests` (8 passed), and `cargo build -q -p rsnano_cli --bin fastcoin_node --features fastcoin` all passed. Existing deprecation and future-incompatibility warnings remain.
