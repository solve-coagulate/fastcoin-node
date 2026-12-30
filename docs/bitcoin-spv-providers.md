# Bitcoin SPV providers

Fastcoin nodes support direct Electrum protocol 1.4 providers over TCP. Configure zero or more `host:port` endpoints under `[node]`:

```toml
fastcoin_bitcoin_spv_servers = [
  "electrum-one.example:50001",
  "electrum-two.example:50001",
]
fastcoin_bitcoin_spv_timeout_ms = 10000
fastcoin_bitcoin_max_concurrent_deposit_lookups = 16
```

An empty list is valid. In that mode, the node relies on Fastcoin peers for Bitcoin headers and claim evidence. Mainnet and Testnet profiles enable Bitcoin claim rules without requiring an external provider.

Configured providers supply candidate header ranges, transaction histories, raw transactions, and Merkle branches. The node independently checks Bitcoin header consensus and cumulative work, recomputes transaction IDs, verifies Merkle inclusion against its best-work chain, enforces the configured confirmation threshold, checks the exact burn scripts, and prevents output reuse. A provider response alone never authorizes a claim.

`fastcoin_bitcoin_max_concurrent_deposit_lookups` is a node-wide cap shared by all RPC clients. It defaults to 16 and accepts values from 1 through 128. Raise it only when the node and configured Electrum providers can handle more simultaneous account-history lookups.

Nodes with several endpoints try each source during header sync and claim lookups. A source can delay or omit information; peer evidence remains available as a separate route. Nodes with providers also rotate through the accounts already present in their signed Fastcoin ledger, querying both supported burn scripts (`OP_0` and `OP_RETURN`) in bounded batches. This scan runs independently of the GUI and retains matching raw transactions in a bounded local candidate table, including transactions with zero confirmations. Candidates are not claims or verified proofs. If all configured providers complete a scan and no longer report a candidate, it is removed. Once a transaction reaches the configured confirmation threshold, the node validates its Merkle proof against its own Bitcoin header chain, stores the resulting evidence, and drops the candidate record. The candidate cache holds at most 1,000 transactions and 64 MiB of raw transaction data, evicting the oldest candidates when either limit is reached. A node with no provider does not discover Bitcoin deposits from account history. Providers currently use plain Electrum TCP endpoints; TLS transports and other provider protocols are follow-up work.

The regtest integration test runs a local Bitcoin Core `bitcoind` instance as its disposable regtest chain backend. The test uses Core's RPC to mine blocks and create funding transactions. `electrs` indexes that local chain and exposes the Electrum TCP endpoint consumed by Fastcoin nodes; Fastcoin does not query Bitcoin Core's RPC as its SPV provider. This local Core-plus-electrs stack is test infrastructure, not a production requirement. The test uses multiple Fastcoin nodes to check maturity, ledger credit, peer evidence replay, and restart recovery:

```sh
python3 systest/fastcoin_claim_regtest.py build/node/nano_node
```
