# Fastcoin Rust release readiness

Review baseline: commit `973b6a4e9` (2026-12-13).

## Current assessment

Fastcoin's live network is active. The Rust `fastcoin` profile targets the
existing live network, uses Bitcoin mainnet, and has the reference seed
configured. Mainnet Bitcoin header sync has been benchmarked. A live-profile
Rust node handshook with the reference seed and observed the expected empty
ledger. There are no live claims to exercise in that run. The Rust node is an
early implementation, not a production release candidate; do not use it for
deposits or production funds.

The user clarified the testnet block count: 99 blocks were present at the
earlier sync point, then five more were created. A later four-provider run
recorded 104 total blocks, all 104 cemented, and no unchecked blocks in 62.271
seconds. This is Fastcoin testnet ledger evidence, not a Bitcoin mainnet
header-sync measurement. The corresponding artifact is
`target/fastcoin-peer-compare/spv_four_lanes/measurement.json`.

## Release blockers

### Network launch and bootstrap

- [x] Configure the reference Fastcoin seed for the live profile, matching the
  C++ daemon's default peer behavior.
- [x] Enable selection of the active Fastcoin live profile, verify its Rust
  P2P handshake with the reference seed, and confirm the expected empty live
  ledger from the seed's empty frontier responses. No funded genesis account
  or premine is used.

### Bitcoin claim safety and policy

- [x] Bind the production Fastcoin profile to Bitcoin mainnet while keeping
  provider endpoints and local confirmation thresholds operator-configurable;
  the live profile defaults to 1,008 confirmations and no direct providers.
- [x] Document cemented-claim finality: cemented Fastcoin history remains that
  node's truth across later Bitcoin reorganizations; a new node may reject it
  against its own Bitcoin view.
- [x] For newly admitted claims, preserve the exact verified Bitcoin
  transaction and proof under the Fastcoin claim block in a separate LMDB table,
  outside the replaceable evidence-cache quota. Existing claim rows are not
  backfilled automatically.
- [x] Keep the mainnet first-burn flow operator-initiated: the live node
  validates a Bitcoin mainnet burn locally after the configured confirmation
  threshold; no sacrificial mainnet transaction is required for release.

### Evidence and provider operations

- [x] Recover from invalid cached peer evidence by retrying alternate sources
  when appropriate, while retaining valid evidence that is only awaiting local
  headers or maturity.
- [x] Sync the available Testnet4 Fastcoin ledger from a fresh Rust data path
  using four SPV providers: 104 blocks, 104 cemented, zero unchecked.
- [x] Exercise wallet RPC setup on Testnet4: create a wallet and account, set
  its representative to an online representative, and verify the stored
  representative. Wallet integration tests and a signed regtest claim test
  also pass.

### Data safety and release process

- [x] Document Fastcoin's LMDB durability default, alternatives, and standard
  full-resync recovery path.
- [x] Add CI that explicitly builds and tests `rsfast` with the Fastcoin
  feature, plus the Fastcoin SPV crate.
- [x] Refresh `docs/fastcoin-rust-plan.md` with the current testnet result and
  keep mainnet-header benchmark data separate.

## Completed release-hardening fixes

- [x] Remove inherited bootstrap weights for Fastcoin and add profile tests.
- [x] Close the Bitcoin proof-to-ledger-admission reorganization race and add a
  regression test.
- [x] Use a production-appropriate LMDB durability default for Fastcoin.
- [x] Bound evidence retrieval and dependency tracking; add saturation/retry
  tests.
- [x] Evict invalid cached Bitcoin proof candidates and retry providers and
  capable peers without evicting evidence that is merely immature or unsynced.
- [x] Compare provider heights and test stale-provider behavior.

## Later GitHub release preparation

- [ ] Define Fastcoin release artifacts, publishing destinations, versioning,
  checksums, and upgrade instructions. Existing image workflows target Nano
  and Banano.
- [ ] Replace the Nano-specific security reporting instructions in
  `SECURITY.md` with Fastcoin-owned contact and disclosure guidance.
