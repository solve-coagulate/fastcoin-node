# Fastcoin Rust release readiness

Review baseline: commit `973b6a4e9` (2026-12-13).

## Current assessment

Fastcoin's live network is active. The Rust `fastcoin` profile targets the
existing live network, uses Bitcoin mainnet, and has the reference seed
configured. Mainnet Bitcoin header sync has been benchmarked. The recorded
Fastcoin ledger bootstrap result is from testnet, so end-to-end Rust live-ledger
bootstrap and claim handling remain unverified. The Rust node is an early
implementation, not a production release candidate; do not use it for deposits
or production funds.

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
- [x] Enable selection of the active Fastcoin live profile and verify a Rust
  P2P handshake with its reference seed.
- [ ] Verify live ledger bootstrap and Bitcoin-backed claim validation. In the
  initial smoke run, the seed returned only empty frontier lists; the Rust
  node remained at zero blocks and continued issuing bootstrap requests. This
  does not establish whether the remote live ledger is empty or the bootstrap
  path is failing. Do not add a funded genesis account or premine.

### Bitcoin claim safety and policy

- [x] Bind the production Fastcoin profile to Bitcoin mainnet while keeping
  provider endpoints and local confirmation thresholds operator-configurable.
- [x] Document cemented-claim finality: cemented Fastcoin history remains that
  node's truth across later Bitcoin reorganizations; a new node may reject it
  against its own Bitcoin view.

### Evidence and provider operations

- [x] Recover from invalid cached peer evidence by retrying alternate sources
  when appropriate, while retaining valid evidence that is only awaiting local
  headers or maturity.

### Data safety and release process

- [x] Document Fastcoin's LMDB durability default, alternatives, and standard
  full-resync recovery path.
- [x] Add CI that explicitly builds and tests `fastcoin_node` with the Fastcoin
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
