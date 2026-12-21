# Repository guidance

RsFast is the Fastcoin build of RsNano. The workspace also builds Nano and
Banano. Preserve their network profiles and storage behavior when changing
Fastcoin code. See `README.md`, `README.rsnano.md` and
`docs/fastcoin-rust-plan.md` for project context.

## Work file placement

Keep task-created source files, scratch work, logs, patches, reports and
generated artifacts inside the active repository or worktree, preferably in
its designated build or investigation directory. Avoid `/tmp`, `/private/tmp`
and other operating-system temporary directories. If a tool requires a
temporary path, move useful output into the worktree.

## Architecture

The workspace follows A-frame architecture and uses nullable infrastructure.
Keep decisions in logic components that accept inputs and return results.
Infrastructure handles databases, networking, clocks and threads. Application
code coordinates reads, decisions and writes. Follow nearby code when adding
components and keep pure logic testable without infrastructure setup.

Use `new_null()` or related constructors for infrastructure in tests where
available. Null implementations should avoid real I/O and background threads.
Use `OutputTracker` or `OutputTrackerMt` to inspect observable outputs. Prefer
state and output assertions. Place test helpers at the bottom of the test
module under `/* Test helpers */` when following the existing pattern.
Keep nullable implementations alongside their production counterparts where
the existing wrapper follows that convention.

## Storage and Fastcoin

The ledger uses LMDB through `store_lmdb`. Preserve transaction boundaries,
consistent reads and atomic updates to claim outpoints and evidence. Keep
Fastcoin storage isolated from Nano and Banano. Bitcoin evidence from peers
and providers must pass local verification. Confirmation thresholds are local
operator settings. Cemented claims remain part of the node's history through
later Bitcoin reorganizations.

## Commands

Build the Fastcoin executable with

```sh
cargo build -p rsnano_cli --features fastcoin --bin rsfast
```

Run a testnet node with

```sh
cargo run -p rsnano_cli --features fastcoin --bin rsfast -- --network fastcoin-test --data-path ./target/rsfast-testnet node run
```

For requested checks, use `cargo check --tests` for compilation,
`cargo test --lib -q -p <crate>` for focused unit tests and
`cargo fmt --all --check` for formatting. The workspace also supports
`cargo test --lib -q` for a broader unit test run. Choose the relevant package
and feature flags for the change. Avoid running tests when the task does not
request testing or verification.

For the feature-gated RsFast executable, use

```sh
cargo check -p rsnano_cli --features fastcoin --bin rsfast
cargo test -p rsnano_cli --features fastcoin --bin rsfast
```

## Style

Prefer imports at the top of files. Follow existing naming and module
patterns. Keep constructors free of I/O and thread startup where practical,
and use explicit start methods for background work. Preserve compatibility
with the C++ Fastcoin wire protocol when changing peer messages.
