# Bitcoin header batch prefetch experiment

The node fetches one Bitcoin header batch ahead while applying the current batch. Header validation and persistence stay ordered. Application runs on Tokio's blocking pool so the prefetch can make progress even when the node runtime has one I/O thread. A `JoinSet` owns the async prefetch task and aborts it if sync stops or current-batch application fails. If an Electrum request has already entered `spawn_blocking`, that blocking call can continue until its configured timeout.

## Results

- Prior record: 63.07 seconds to 104 cemented blocks. The baseline script rounded launch time to a whole second and polled RPC about once per second.
- Pipelined run 1: 62.86 seconds; 104 blocks, zero unchecked. It used the same one-second polling script, so the 0.21-second edge is within its measurement resolution.
- Pipelined run 2: 61.818 seconds; 104 blocks, zero unchecked. It used a fractional launch timestamp and polled RPC every 0.25 seconds (log rows are emitted about every 0.5 seconds), so it is not a controlled comparison with the baseline.

The earlier candidate timings are not a controlled comparison: the baseline used a different polling script, and the candidate timings predate moving header application to Tokio's blocking pool. Do not use them to claim a speedup. Their data remains under `target/fastcoin-header-pipeline/` and `target/fastcoin-header-pipeline-repeat/`.

### Controlled follow-up

On 2026-12-12, the pre-pipeline parent (`ce8602e2a`) and reviewed candidate (`4ea59e110`) were run in baseline-candidate-candidate-baseline order. Each used a fresh data directory, the standard public seed and configured public Testnet4 SPV providers, unique ports, the same monotonic timer, and 0.25-second RPC polling. Runs stopped at 100 cemented blocks with zero unchecked.

| Variant | Run times (seconds) | Mean |
| --- | ---: | ---: |
| Parent baseline | 62.222, 61.715 | 61.969 |
| Reviewed candidate | 62.590, 61.628 | 62.109 |

All runs reached 104 blocks and cemented all 104. The candidate averaged 0.141 seconds slower, which is below the polling interval and within ordinary network variation. This measurement shows no speedup. Raw timing rows and run data are under `target/fastcoin-controlled-ab/`.

Validation after review fixes: `cargo fmt --check`, `cargo test -p rsnano_node bitcoin_provider_sync::tests` (9 passed), and the Fastcoin node build. Existing deprecation and future-incompatibility warnings remain.
