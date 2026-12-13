# Fastcoin Rust node plan

This file records the initial implementation choices for the Rust Fastcoin node. Update it when protocol decisions change.

## Starting point

- Base the node on the complete RsNano implementation, preserving its Git history and documenting upstream sync points.
- Initial upstream snapshot: `rsnano-node/rsnano-node` `develop` at `414dd884c162f78f151b9d912a029bbc9a340866` (2026-07-03). RsNano V3.1 is the latest tagged release present in this snapshot.
- Keep the work in this repository. The current upstream remote is named `upstream`; add an `origin` only when a Fastcoin Rust GitHub repository exists.
- Retain RsNano's existing LMDB ledger backend. The repository has no RocksDB backend or storage-backend selector; keep Bitcoin headers, proofs, and claim outpoints in the same LMDB environment so related writes can be atomic.
- Treat the adjacent C++ Fastcoin node as a behavior/reference implementation, not as the source of Rust code.

## Protocol and operator choices

- Implement Fastcoin-specific network profiles: `fastcoin-dev`, `fastcoin-test`, and `fastcoin`. Keep them isolated from Nano and Banano at the wire, ledger, wallet, and data-directory levels.
- Keep the Fastcoin wire network identifiers distinct from peer identities: dev/test/live use `0x5241`/`0x5258`/`0x5243` in message headers. The existing handshake genesis field carries the reference Fastcoin profile identity instead of a ledger genesis hash: dev `000102…1F`, test `000000…01`, and live all-zero. Use account prefix `fast` and profile ports dev `44100/45100/47100`, test `28075/28076/28078`, and live `18075/18076/18078` (node/RPC/WebSocket).
- The Fastcoin dev, test, and live profiles use the reference daemon seed `198.44.11.15` on each profile's default port. Custom local listener ports do not change the seed's remote port.
- Fastcoin has no ledger-genesis account, so a new node's normal Nano frontier scan cannot find any known account to bootstrap. While a Fastcoin ledger is empty, valid remote frontiers are queued as candidate account histories; every returned block still goes through the ordinary block, signature, work, and local Bitcoin claim validation paths.
- Fastcoin starts with an empty ledger and no premine. Do not use RsNano's Nano/Banano genesis distribution as Fastcoin issuance.
- Bitcoin claims issue FAST at the documented 1 BTC to 1 FAST ratio, with one satoshi represented as `10^22` Nano raw units (since the Nano raw unit is `10^-30` FAST).
- Bitcoin verification is mandatory for every claim on every node. Operators choose their own Bitcoin confirmation threshold; a node only votes for claims that satisfy its local threshold. There is no network-wide Bitcoin maturity threshold. Existing RsNano representative-weight quorum rules continue to determine Fastcoin consensus; each node's local Bitcoin policy determines which claims it votes for.
- Bitcoin validation is mandatory. A node can retrieve headers and proofs from its in-process SPV provider client, or exchange them over Fastcoin P2P with peers that advertise the corresponding capability. Every node validates received data locally. Claims remain pending until locally validated Bitcoin evidence is available.
- There is no separate Electrum or Bitcoin verifier process. Header storage, SPV checks, claim decisions, and maturity policy run inside the Rust Fastcoin node. The Rust Electrum client is only one optional transport for candidate evidence.
- A claim uses an existing signed Fastcoin state receive: its account is the destination, its link is the Bitcoin transaction ID, and its balance increase must equal the sum of the transaction's qualifying burn outputs for that account. A claim does not introduce a new generic Nano block type.
- Every node validates Bitcoin transaction IDs, claim outputs, Merkle inclusion, Bitcoin header proof of work, difficulty transitions, cumulative chainwork, active-chain membership, and local maturity before accepting a claim for voting. This is SPV: it proves transaction inclusion against a locally validated header chain, not full Bitcoin block validity.
- Persist the locally validated Bitcoin chain and provider-sourced claim evidence in LMDB. Provider responses remain untrusted until the node checks the transaction ID, Merkle proof, inclusion header, active chain, maturity, claim account, and amount itself.
- Claim-to-ledger association contract: first resolve the block link against Fastcoin pending sends. If it names a pending send, process it as an ordinary receive under existing Nano rules; Bitcoin evidence cannot change that path. If there is no pending send, it may be admitted only as a Bitcoin claim after matching locally verified evidence is available. The signed block binds the claim to the Bitcoin txid (link), destination public key (account/signature), and minted amount (balance delta). Verification must find the same txid, exact account burn scripts, and a sum of qualifying outputs equal to the balance delta. Derive the claimed outpoints deterministically as all qualifying outputs for that account in that transaction; do not accept a caller-supplied outpoint list. Store each outpoint-to-Fastcoin-block mapping in the same LMDB transaction as block admission. If evidence is absent or immature, keep the block pending/unvoted; if evidence is invalid, reject it. This leaves generic Nano opens and receives unchanged while requiring every source-less claim to prove issuance.
- This contract uses the existing block fields and avoids an unbound sidecar claim marker. Provider claim evidence can arrive before or after the signed block; pending candidate blocks are indexed by link/txid until both are present. Nodes must never turn a source-less receive into an ordinary receive merely because claim verification failed. Claim outpoint mappings are removed atomically when ledger rollback removes their associated claim block.
- The local threshold controls whether that node votes for a new claim. Once a Fastcoin block is cemented, it is irreversible local history and remains that node's truth across later Bitcoin reorganizations; the node does not roll it back. Ordinary Fastcoin fork resolution can remove an uncemented claim. A fresh node may reject the cemented history if the claim is no longer valid under that node's current Bitcoin view, so nodes can disagree about whether the history is importable. Preserve operator-local confirmation thresholds; there is no network-wide Bitcoin maturity threshold.
- Initial operator-local confirmation defaults: 1 Bitcoin confirmation for `fastcoin-dev`, 6 for `fastcoin-test` (Testnet4), and 1008 for `fastcoin` (mainnet). These are starting defaults only, remain configurable per node, and do not define a shared network rule.
- Initial runnable target is a headless `fastcoin-dev`/`fastcoin-test` node. Do not enable a public Fastcoin mainnet profile until the new ledger and Bitcoin proof paths have been exercised against a controlled test network.

## Implementation stages

1. **Done:** Establish a clean Rust Fastcoin fork, preserve its upstream history, and record the upstream snapshot.
2. **Done:** Add Fastcoin network identities, account prefix, units, ports, paths, and an empty-ledger initialization path. Preserve existing RsNano test and dev networks for upstream work.
3. **Done at library level:** Add the Bitcoin evidence model, optional Electrum-protocol Rust client, Testnet4/regtest/mainnet header validation, Merkle proof validation, and claim-output checks. Provider results are never trusted without local validation.
4. **Implemented in the current workspace:** Start a local verifier from profile config, persist Bitcoin header-chain state, apply per-node maturity policy, and make locally verified claim acceptance part of ledger processing and representative voting.
5. **In progress:** Support both direct SPV-provider retrieval and capability-gated Bitcoin header/evidence exchange over the existing Fastcoin ASC_PULL protocol. Nodes without providers can use capable peers and validate all received data locally.
6. **In progress:** The standard wallet receive RPC handles Bitcoin txids after evidence is locally verified, and configured providers can fetch missing evidence. Automatic wallet deposit discovery, broader runtime validation, and benchmarking/upstream synchronization remain to do.

## Current implementation status (2026-12-11)

- The RsNano baseline builds with stable Rust 1.100.1.
- Added `FastcoinDevNetwork`, `FastcoinTestNetwork`, and `FastcoinLiveNetwork` with isolated protocol IDs, profile ports, data directories, work thresholds, and an empty ledger. The Fastcoin CLI build uses the `fastcoin` feature and defaults to `fastcoin-dev`.
- The dev, test, and live profiles can be selected in the CLI. Config generation uses the selected profile: Testnet4/six-confirmation defaults for `fastcoin-test`, and Bitcoin mainnet/1,008 confirmations for `fastcoin`. All Fastcoin profiles include the active network's reference seed at their default port. The live network is active, and the Rust live smoke check confirmed the expected empty ledger.
- Added `fastcoin_bitcoin_spv`: local best-work header tracking for mainnet/Testnet4/regtest, median-time-past and future-time checks, difficulty adjustment including Testnet4 BIP94/min-difficulty rules, local proof-of-work checks, a Rust Electrum-protocol data client with network-genesis checks and failover, Merkle inclusion validation, both burn script formats, per-node maturity, and checked satoshi-to-raw conversion. No Python runtime or separate verifier process is required.
- Added Fastcoin Bitcoin SPV configuration to the node configuration: `bitcoin_spv.network`, `bitcoin_spv.minimum_confirmations`, and optional `bitcoin_spv.provider_endpoints`. Generated defaults are profile-specific (regtest/1 for dev, Testnet4/6 for test, mainnet/1008 for live). Partial TOML overrides preserve the selected profile's other defaults.
- Provider management (2026-12-13): configured Electrum servers can advertise up to 16 additional TLS peers for header batches. Candidates require explicit SSL ports, DNS hostnames that resolve only to public IP addresses, a successful Electrum handshake, the selected network's genesis hash, and a successful 2,000-header probe. Discovered connections pin the vetted IP addresses while retaining TLS hostname verification. Discovery is one hop and starts in the background with header sync, so validated providers can join later batches without delaying the first header request; it repeats every 15 minutes. Configured providers supply the target height and fork-probe headers; discovered peers only help fetch bounded header batches after configured providers have supplied a batch sample or failed. The node keeps separate EWMA response times for height, header-batch, and evidence requests, rotates within the responsive provider group for parallel batch lanes, and applies exponential cooldowns to unavailable providers and 30-minute quarantines to malformed responses or locally invalid headers. Invalid batches are quarantined and retried from another provider. Repeatedly failing and quarantined discoveries are evicted and the discovery candidate budget rotates. Discovered servers are excluded from claim transaction lookups by default because those requests expose txids; operators can opt in with `bitcoin_spv.use_discovered_providers_for_evidence = true`. Health is in-memory and available in debug/trace logs; every header and claim remains subject to local verification.
- The node constructs an in-process `BitcoinSpvVerifier` from this configuration, restores stored headers by revalidating each record from the selected Bitcoin genesis block, and persists provider-synchronized headers and best-chain index updates in LMDB. Configured Rust Electrum clients sync bounded batches and probe backward exponentially for a shared active-chain ancestor before syncing, so provider-only deep reorgs can be discovered when a common local ancestor is available. Provider responses still pass local verification. Claim-like incoming blocks and standard wallet `receive` requests for unknown source hashes ask peers or configured providers for candidate evidence, which is cached only as untrusted data. Block processing verifies the candidate against its local Bitcoin chain and block account before passing an opaque `VerifiedClaim` to the ledger. A bounded ticker retries unchecked claim blocks as evidence arrives and confirmation depth advances.
- Added low-level LMDB tables and transaction-scoped methods for Bitcoin header records, active-chain indices/tip metadata, Bitcoin claim evidence, and non-overwriting Bitcoin-outpoint-to-Fastcoin-claim mappings. `Ledger::process_batch_with_claims` atomically admits valid source-less State receives with outpoint ownership; rollback removes those mappings without creating a fake pending send. The persisted candidate-evidence cache is capped at 128 MiB per LMDB environment and evicts untrusted evidence rows in deterministic LMDB key order when needed. Configured providers can fetch candidate transaction/proof bundles for incoming claims, which remain untrusted until local SPV validation. The standard wallet `receive` RPC accepts the source hash: it handles a pending Fastcoin send normally or, if the hash is unknown to the Fastcoin ledger, verifies it as a Bitcoin txid and queues the same signed receive-block form. A cache miss starts evidence retrieval from peers or configured providers, then tells the caller to retry. Automatic wallet deposit discovery is incomplete. The live ledger has no claims to exercise in runtime checks. Do not use the node for deposits or production funds.
- Offline checks passed for the Fastcoin CLI, Nano CLI, and RPC server; `cargo fmt --all -- --check` and `git diff --check` pass. Running `fastcoin-test config default --node --use-defaults` produced Testnet4, six confirmations, and port 28075 with no provider endpoints. A short daemon run initialized LMDB and successfully listened on an unused local port (39075, temporary override); the default test port 28075 was occupied by an existing `nano_node` process. The daemon was stopped and temporary data removed. An isolated two-node Fastcoin testnet smoke run completed the direct peer handshake on both sides; one node reported one established peer. The run exposed self-dials caused by keepalive reachout, so `ReachoutLoop` now filters the configured external endpoint and matching local channel IP/listening port. After rebuilding, a 35-second captured-log smoke run showed the expected handshake and no own-ID warning. Focused reachout tests passed (3), provider-path and header-sync tests passed (5), covering optional configuration, local rejection of invalid evidence, accepted-header persistence, and invalid-header rejection without state changes, three loopback Electrum protocol tests passed for header parsing, full evidence retrieval, and genesis checks, the peer response matcher/reassembly/candidate-cache test passed (1), the wallet cache-miss test passed, and a cached regtest claim test exercised local SPV re-verification, wallet signing, block processing, ledger balance update, and outpoint reservation. Peer evidence exchange over connected sockets and live public-provider exchange remain unverified at runtime. Focused tests passed for local regtest claim verification, account/maturity checks, txid/amount binding, RPC default-work behavior, the 165 earlier `rsnano_ledger` tests, and two new claim replay/rollback ledger tests; the full workspace test suite was not run.
- Local standard-port peer check (2026-12-11): one Rust node ran on P2P/RPC ports `49371/49372` with a clean data directory and connected to the existing Fastcoin peer at `[::1]:28075`. It fetched 33 Fastcoin blocks and processed 14, but those 14 failed with `GapSource`; the ledger stayed at 0 blocks. Bootstrap requested Bitcoin evidence for eight claim-link txids. All eight exact display-order txids and all eight byte-reversed forms returned HTTP 404 from the public Testnet4 explorer; a known current-tip transaction returned HTTP 200. The configured Testnet4 Electrum providers also returned “No such mempool or blockchain transaction” for the eight claim txids. The exact txids are recorded in `target/fastcoin-testnet-sync/attempt-7/local-peer-debug.log`.
- Bitcoin header verification in attempt 7: the node restored and validated 165,973 Testnet4 headers from LMDB. The active tip was height `165973`, hash `00000000931a65f083345afc0d777e7103b69eb5a2223ebb65a005c9b7caf8ce`; the last four active hashes matched the Testnet4 explorer, and all three configured Electrum providers reported the same header chain. The LMDB evidence lookup returned `false` for each of the eight claim txids. Header validation is working, but the claim transactions and evidence have not been located, so the 99-block Fastcoin ledger sync is not complete. The node and logs are under `target/fastcoin-testnet-sync/attempt-7/`; `store_lmdb/examples/bitcoin_spv_status.rs` reads the stored header tip and checks selected evidence keys.

## Decisions still to record

- Subnet/operator diversity limits for discovered providers, and deep-reorg treatment after a Fastcoin claim is cemented.
- Database upgrade/version strategy.

## P2P design notes

- Fastcoin peers relay ledger traffic plus Bitcoin data only when they advertise the relevant capability. The v3 handshake uses C++ Fastcoin's bit 3 (`bitcoin_evidence`) and bit 4 (`bitcoin_headers`). Evidence requests use ASC_PULL subtype 4 and capable peers reply with subtype 6; header requests and replies use subtype 7. The Rust node advertises both implemented capabilities, requests data only from peers advertising that capability, and serves cached evidence or locally validated headers. Nodes may also fetch from one or more in-process SPV providers; every source remains untrusted until local verification.
- Keep the Bitcoin P2P wire format aligned with the C++ Fastcoin ASC_PULL implementation. The Rust-only top-level Bitcoin message IDs are not used for peer exchange. Electrum remains a transport in the Rust process, not a separate verifier service.

## Later testnet sync result (2026-12-13)

- At the earlier sync point, 99 Fastcoin testnet blocks existed. The operator
  subsequently created five more blocks. A later four-SPV-provider run recorded
  104 total blocks, 104 cemented, zero unchecked, and 62.271 seconds in
  `target/fastcoin-peer-compare/spv_four_lanes/measurement.json`. A restart
  check also recorded 102 cemented blocks. This corrects the historical
  attempt-7 status above; the old 99-block result was accurate for that earlier
  point in time.
- Fresh Bitcoin mainnet header-only runs are a separate benchmark. They used
  the Fastcoin test profile with Bitcoin SPV configured for Mainnet and zero
  Fastcoin ledger blocks. They establish Bitcoin mainnet header-sync behavior,
  but do not establish Fastcoin live-ledger bootstrap or claim handling.

## Live profile smoke check (2026-12-14)

- Removed a stale CLI guard that rejected `--network fastcoin`, and added a
  profile-selection test. A Rust node using the live profile connected to
  `198.44.11.15:18075` from local P2P port `39175`; peer details showed
  protocol version 22. Its local status RPC was bound to loopback port `39176`.
- `block_count` remained `0` blocks, `0` cemented, and `0` unchecked, matching
  the expected empty live ledger. The frontier scanner recorded 4,304 empty
  responses and no nonempty frontiers. Bootstrap requests continued; the node
  exposes no sync-complete flag for this expected empty state. No live claims
  were available to exercise claim validation. Config, LMDB, and wallet data
  are under `target/fastcoin-live-sync/run-1/`.

## Testnet4 and wallet check (2026-12-14)

- From a fresh Rust data path, the Testnet4 node connected to
  `198.44.11.15:28075`, synchronized with four configured SPV providers, and
  reached 104 total blocks, 104 cemented, and zero unchecked. The final count
  persisted across a node restart. The run config, LMDB, and wallet data are
  under `target/fastcoin-testnet-check/run-1/`.
- Over loopback RPC, created a disposable wallet and account, set the wallet
  representative to the online Testnet4 representative, and verified the
  stored choice. The new account correctly remained at zero balance. Tests
  passed for all 38 SPV cases, 46 wallet integration cases, the signed and
  recorded regtest claim flow, and live-profile CLI selection. No Bitcoin
  mainnet transaction was created.

## Provider proof verification record

- On 2026-12-11, inspected Rust LMDB candidate evidence for Fastcoin receive block `B61280C9F724A95F8F2B2FE3E7812210FFEBF802F2FED4AD564FCF3069A8F3CD`, Bitcoin txid `3ae5b7baaacc7b33c31126f534a06dc72a24d65d4228dc613576e7f9c42d67ca`, account `CDA8C947A251E1A48BD0B240DE7EB9239C13F15DFD61272E1040DD3C7B52A682`, and raw balance increase `3874710000000000000000000000`.
- The raw transaction txid matches the Fastcoin link. The candidate reports Testnet4 inclusion height `158971`, block hash `00000000000000022ec09a81ee0a29a2f8aa8b593c63e4ef7a49efd7546a9de4`, Merkle branch length 6, and transaction position 34. The node restored its own active Testnet4 header chain through height `165979` and independently ran `verify_claim_for_block`; result: `VerifiedClaim`, including the expected account, amount, and 387,471-satoshi output.
- A separate read-only TLS query to `testnet4-electrum.mineracks.com:50002` independently returned the confirmed account-script history entry, raw transaction, six-branch Merkle proof, and inclusion header for the same txid. The raw transaction's stripped txid matched; its Merkle branch validated against the provider header, whose hash matched the node's locally stored active header. The Rust verifier then returned `VerifiedClaim` from its LMDB candidate. This check establishes one configured provider serves this historical claim, not that every provider serves every claim.
