# Fastcoin node operator guide

This repository is a Rust implementation of Fastcoin based on the full RsNano node. It retains RsNano's peer network, Nano-style account ledger, representative voting, RPC, wallet, and work-generation components, then adds Fastcoin-specific behavior in stages.

Read the [Fastcoin whitepaper](../WHITEPAPER.md) for the issuance and consensus design. The run instructions below describe the current Rust node and its development status.

## Status

This Rust node is early development. Fastcoin's live network is active, and the Rust `fastcoin` profile targets it with Bitcoin mainnet settings. The node has distinct Fastcoin network profiles, an empty-ledger startup path, and Bitcoin SPV configuration in `config-node.toml`. It validates and persists Bitcoin headers from peers and optional Rust Electrum-compatible providers, retrieves and exchanges bounded claim evidence, verifies claims locally before ledger admission, and records claim outpoints atomically in LMDB. Mainnet Bitcoin header sync has been benchmarked. A live-profile Rust node handshook with the active seed and received empty frontiers, matching the expected zero-block live ledger. No live claims were available for runtime claim validation. The node supports provider-backed deposit lookup, bounded background discovery and compatible peer account searches. **Do not use this early Rust implementation for deposits or production funds.**

See [the implementation plan and recorded decisions](fastcoin-rust-plan.md) for scope and progress.

## Build the Fastcoin node

Install the stable Rust toolchain, then build the Fastcoin binary:

```sh
cargo build -p rsnano_cli --features fastcoin --bin rsfast
```

Run a local development profile:

```sh
cargo run -p rsnano_cli --features fastcoin --bin rsfast -- --network fastcoin-dev node run
```

Print a test-profile node config (Testnet4 with six local confirmations):

```sh
cargo run -p rsnano_cli --features fastcoin --bin rsfast -- --network fastcoin-test config default --node --use-defaults
```

Run the Fastcoin test profile:

```sh
cargo run -p rsnano_cli --features fastcoin --bin rsfast -- --network fastcoin-test node run
```

For an isolated test node with its own data directory, generate the profile config into that directory and start the node with the same profile:

```sh
mkdir -p ./fastcoin-test-data
cargo run -p rsnano_cli --features fastcoin --bin rsfast -- --network fastcoin-test config default --node --use-defaults > ./fastcoin-test-data/config-node.toml
cargo run -p rsnano_cli --features fastcoin --bin rsfast -- --network fastcoin-test --data-path ./fastcoin-test-data node run
```

The Fastcoin test profile defaults to the reference seed at `198.44.11.15:28075`. The generated config leaves direct Bitcoin providers empty. Configure the shared `fastcoin_bitcoin_spv_servers` list under `[node]` when direct Bitcoin data is wanted. Compatible Fastcoin peers can relay Bitcoin data. Nodes can also exchange Bitcoin headers and claim evidence with Fastcoin peers, and every claim is verified locally. An explicit `preconfigured_peers` list in `config-node.toml` replaces the profile's default seed list.

The Rust RPC listener does not add CORS headers. Browser wallets must reach it through a same-origin proxy; do not point a hosted wallet directly at a cross-origin Rust RPC endpoint. The public restricted wallet API documented for the website is currently provided by the C++ node.

The `fastcoin-dev`, `fastcoin-test`, and `fastcoin` profiles have separate wire identities, data directories, and default ports. The dev profile is the default for the Fastcoin binary. The live profile uses Bitcoin mainnet and the active network's zero-valued Fastcoin identity. The reference seed `198.44.11.15` is configured for all Fastcoin profiles. The ledger starts with no accounts and no premine.

Print the Bitcoin burn address for a Fastcoin account (select the matching Bitcoin network explicitly):

```sh
cargo run -p rsnano_cli --features fastcoin --bin rsfast -- utils bitcoin-burn-address \
  --account fast_... --bitcoin-network testnet4
```

## Bitcoin verification design

Every node verifies Bitcoin evidence against its own header chain and configured confirmation threshold before admitting a claim for voting. Direct connections to Bitcoin SPV providers are optional: a node can obtain headers from configured providers and claim evidence from providers or Fastcoin peers. Provider and peer responses are untrusted inputs and must pass the same local checks.

To configure a direct Electrum-compatible SPV provider, add its endpoint to the generated node config:

```toml
[node]
fastcoin_bitcoin_spv_servers = ["electrum.example:50001"]

[node.bitcoin_spv]
discover_providers = true
use_discovered_providers_for_evidence = false
```

The shared endpoint format is `host:port` and uses plain Electrum TCP, matching the C++ node. Rust also accepts explicit `ssl://` and `tcp://` endpoints. The Rust node does not configure SOCKS5 proxies.

Older RsFast configs placed this list at `[node.bitcoin_spv].provider_endpoints`. That key is no longer read or written. Move its values to `[node].fastcoin_bitcoin_spv_servers` as shown above; bare `host:port` values use Electrum TCP. Rust keeps `discover_providers` and `use_discovered_providers_for_evidence` under `[node.bitcoin_spv]`.

The public website wallet deployment currently requires the C++ node's isolated `[public_wallet_api]` listener. RsFast has only its regular RPC listener and does not provide an equivalent restricted public wallet endpoint. Do not expose Rust RPC with `enable_control = true` to serve the public wallet; use the C++ public listener until Rust gains a separate allowlisted listener.

Provider discovery asks configured Electrum servers for their peer lists and checks candidate TLS servers against the selected Bitcoin network. Discovered hostnames are resolved and pinned to public IP addresses for each connection, while TLS still verifies the hostname. Discovery runs in the background alongside header sync, so validated peers can join later batch fetches without delaying the first header request; it repeats every 15 minutes. Before admission, a candidate must return a full 2,000-header batch. Configured providers remain responsible for advertising the sync height and supplying fork-probe headers; discovered providers can help fetch bounded header batches after configured providers have supplied a batch sample or failed. The node tracks response time separately for height, header batches, and evidence requests; it prefers responsive servers and cools down providers that fail or return malformed data. It caps discovered providers at 16 and replaces stale or quarantined discoveries. Discovered providers are not used for claim transaction lookups by default because those requests reveal the transaction ID; set `use_discovered_providers_for_evidence = true` to opt in. Providers supply Bitcoin data but do not verify claims. A node with no direct providers still verifies Bitcoin data received from Fastcoin peers.

For an unopened account, wallet front ends should first submit a signed null-state account announcement through the node's `process` RPC. The account key signs the block, and its work must meet the node's entry-work threshold. The all-zero state fields identify it as a discovery request; the node does not add it to the Fastcoin ledger. For example:

```json
{
  "action": "process",
  "json_block": "true",
  "block": {
    "type": "state",
    "account": "fast_...",
    "previous": "0000000000000000000000000000000000000000000000000000000000000000",
    "representative": "fast_1111111111111111111111111111111111111111111111111111hifc8npp",
    "balance": "0",
    "link": "0000000000000000000000000000000000000000000000000000000000000000",
    "signature": "<signature by the account key>",
    "work": "<valid entry work>"
  }
}
```

This asks compatible Fastcoin peers and any configured providers to search for deposits. The wallet can then poll `fastcoin_deposits` for results known to this node:

```json
{"action":"fastcoin_deposits","account":"fast_..."}
```

The response lists matching transactions and outputs, whether this node considers each deposit verified, mature, or claimable, and whether each output is already claimed on this Fastcoin ledger. `claimable` reflects this node's local header chain and confirmation threshold only. `history_complete` describes provider history retrieval; it is false when required provider data is unavailable or a resource bound was reached. An empty or partial result does not prove the account has no deposits. Results can also arrive asynchronously from compatible peers after an account announcement, so wallets should poll again after submitting it. The RPC lookup requires control access because it may disclose the account to configured providers.

## LMDB durability and recovery

Fastcoin profiles default to `node.lmdb.sync = "always"`. This asks LMDB to flush each committed transaction to disk, which favors crash durability and may reduce write throughput. Sync performance depends on the workload and filesystem.

The setting can be overridden in `config-node.toml` under `[node.lmdb]`:

```toml
[node.lmdb]
sync = "always"
```

Other supported choices are `nosync_safe`, which avoids eagerly flushing metadata and may lose recent committed transactions after a crash while preserving database integrity, and `nosync_unsafe`, which lets the operating system choose when to flush. `nosync_unsafe` can corrupt the database after a crash on filesystems without suitable write ordering. The `nosync_unsafe_large_memory` option is intended for specific memory-resident workloads and can perform worse when the database does not fit in memory. These choices follow the underlying [Nano LMDB sync options](https://docs.nano.org/running-a-node/ledger-management/); RsNano's shared default is `nosync_unsafe`, while Fastcoin selects `always`.

Recovery from a corrupted ledger uses the standard full-resync path: stop the node, start with a fresh data path, and bootstrap the ledger again from peers. Fastcoin claim outpoint mappings are rebuilt as valid claim blocks are admitted. Bitcoin headers and candidate evidence are synced or fetched again from Fastcoin peers or configured SPV providers. A fresh node still applies its own Bitcoin view and can reject cemented history whose claims no longer validate under that view.

The initial implementation is in [`bitcoin_spv`](../bitcoin_spv/src/lib.rs). It supports Testnet4, regtest, and mainnet headers, checks proof of work, median time past, difficulty transitions and best-work chain selection, verifies Merkle inclusion and the exact account burn scripts, and exposes an Electrum-compatible provider with endpoint failover. The provider is an optional Rust client; no Electrum or Python verifier process runs alongside the node. Nodes without direct Bitcoin providers can receive headers from Fastcoin peers and validate them locally. Configured providers sync and probe backward for a shared ancestor to discover reorgs; they can fetch candidate transaction evidence for claims and search configured providers when `fastcoin_deposits` is called. Signed account announcements also trigger peer discovery; peers can relay candidate transactions and proofs back to the requester. All Bitcoin candidates still pass local verification before admission. Each node's confirmation default (1 for dev, 6 for test, and 1008 for live) is operator-local. Cemented Fastcoin blocks are irreversible local history: a later Bitcoin reorganization does not roll them back for that node. A new node may reject that history if the claim is invalid under its own Bitcoin view. Claim-like incoming blocks can request cached evidence from their publishing peer; evidence responses are bounded, peer/request matched, reassembled, and cached as untrusted candidates. The cache is capped at 128 MiB and evicts candidates in deterministic key order when full. Block processing verifies cached evidence locally before using the ledger's atomic claim path, which records outpoint ownership and removes it on rollback. A bounded ticker retries unchecked claim blocks when evidence arrives or local confirmations advance. The standard wallet `receive` RPC accepts a source hash: known Fastcoin sends follow ordinary receive handling, while an unknown hash is checked as a Bitcoin txid and, if valid and mature for the account, produces the same signed receive-block form. On a cache miss, the node requests candidate evidence from connected peers and configured providers and asks the caller to retry. The active live ledger is empty, so live claim handling could not be exercised.

For a Bitcoin claim, call the same `receive` action with the Bitcoin txid in the `block` field, using its conventional displayed hex order:

```json
{"action":"receive","wallet":"<wallet id>","account":"fast_...","block":"<Bitcoin txid>"}
```

The node verifies the Bitcoin evidence locally and builds the Fastcoin receive block. If evidence is not cached yet, it requests it from peers or configured SPV providers; retry the receive request after retrieval. This replaces the earlier `submit_bitcoin_claim` RPC action.

## Upstream

The Rust node is based on [RsNano](https://github.com/rsnano-node/rsnano-node). The `upstream` Git remote tracks RsNano; the development branch is `develop`.
