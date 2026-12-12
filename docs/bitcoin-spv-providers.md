# Bitcoin SPV providers

Fastcoin nodes support direct Electrum protocol 1.4 providers over TCP. Configure zero or more `host:port` endpoints under `[node]`:

```toml
fastcoin_bitcoin_spv_servers = [
  "electrum-one.example:50001",
  "electrum-two.example:50001",
]
fastcoin_bitcoin_spv_timeout_ms = 10000
```

An empty list is valid. In that mode, the node relies on Fastcoin peers for Bitcoin headers and claim evidence. Mainnet and Testnet profiles enable Bitcoin claim rules without requiring an external provider.

Configured providers supply candidate header ranges, transaction histories, raw transactions, and Merkle branches. The node independently checks Bitcoin header consensus and cumulative work, recomputes transaction IDs, verifies Merkle inclusion against its best-work chain, enforces the configured confirmation threshold, checks the exact burn scripts, and prevents output reuse. A provider response alone never authorizes a claim.

Nodes with several endpoints try each source during header sync and claim lookups. A source can delay or omit information; peer evidence remains available as a separate route. The node does not scan wallet history. Providers currently use plain Electrum TCP endpoints; TLS transports and other provider protocols are follow-up work.

The regtest integration test runs a local Bitcoin Core `bitcoind` instance as its disposable regtest chain backend. The test uses Core's RPC to mine blocks and create funding transactions. `electrs` indexes that local chain and exposes the Electrum TCP endpoint consumed by Fastcoin nodes; Fastcoin does not query Bitcoin Core's RPC as its SPV provider. This local Core-plus-electrs stack is test infrastructure, not a production requirement. The test uses multiple Fastcoin nodes to check maturity, ledger credit, peer evidence replay, and restart recovery:

```sh
python3 systest/fastcoin_claim_regtest.py build/node/nano_node
```
