# Fastcoin Rust release readiness

Review baseline: commit `973b6a4e9` (2026-12-13).

## Current assessment

The Rust node is a testnet preview, not a production release candidate. The
Fastcoin live profile is deliberately disabled while network startup and
bootstrap behavior are unfinished. Do not use it for deposits or production
funds.

The user clarified the testnet block count: 99 blocks were present at the
earlier sync point, then five more were created. A later four-provider run
recorded 104 total blocks, all 104 cemented, and no unchecked blocks in 62.271
seconds. This is Fastcoin testnet ledger evidence, not a Bitcoin mainnet
header-sync measurement. The corresponding artifact is
`target/fastcoin-peer-compare/spv_four_lanes/measurement.json`.

## Release blockers

### Network launch and bootstrap

- [ ] Finalize the Fastcoin live protocol identity, seeds, representative
  bootstrap behavior, and startup checks. Do not add a funded genesis account
  or premine as a shortcut; Fastcoin is designed to start with an empty ledger.
- [ ] Decide how a fresh node handles representative weights and claim history
  when bootstrapping a ledger with no genesis account.

### Bitcoin claim safety and policy

- [ ] Specify how nodes recover when a Bitcoin reorganization removes an
  already cemented Fastcoin claim and descendants. Preserve the operator-local
  Bitcoin confirmation threshold; this is not a network-wide quorum setting.
- [x] Bind the production Fastcoin profile to Bitcoin mainnet while keeping
  provider endpoints and local confirmation thresholds operator-configurable.

### Evidence and provider operations

- [ ] Recover from invalid cached peer evidence by retrying an alternate source
  when appropriate, while retaining valid evidence that is only awaiting local
  headers or maturity.

### Data safety and release process

- [ ] Document the performance tradeoffs of the production-appropriate LMDB
  durability default before release.
- [ ] Define and test database upgrade, backup, restore, and crash-recovery
  procedures for Bitcoin headers, evidence, claims, and the Nano-derived ledger.
- [x] Add CI that explicitly builds and tests `fastcoin_node` with the Fastcoin
  feature, plus the Fastcoin SPV crate.
- [ ] Define Fastcoin release artifacts, publishing destinations, versioning,
  checksums, and upgrade instructions. Existing image workflows target Nano
  and Banano.
- [ ] Replace the Nano-specific security reporting instructions in
  `SECURITY.md` with Fastcoin-owned contact and disclosure guidance.
- [x] Refresh `docs/fastcoin-rust-plan.md` with the current testnet result and
  keep mainnet-header benchmark data separate.

## Completed release-hardening fixes

- [x] Remove inherited bootstrap weights for Fastcoin and add profile tests.
- [x] Close the Bitcoin proof-to-ledger-admission reorganization race and add a
  regression test.
- [x] Use a production-appropriate LMDB durability default for Fastcoin.
- [x] Bound evidence retrieval and dependency tracking; add saturation/retry
  tests.
- [x] Compare provider heights and test stale-provider behavior.
