# Fastcoin Rust node

RsFast is the Fastcoin build of [RsNano](https://github.com/rsnano-node/rsnano-node). It provides a Rust node with Fastcoin networking, wallet RPC and locally verified Bitcoin claims.

**Development software. Do not use for deposits or production funds.**

## Build and run

Install the stable Rust toolchain, then build and run the test profile from the repository root.

```sh
cargo build -p rsnano_cli --features fastcoin --bin rsfast
./target/debug/rsfast --network fastcoin-test node run
```

The default profile is `fastcoin-dev`. Use `fastcoin` for the live network. Each profile has its own data directory and ports.

## Documentation

- [Operator guide](docs/fastcoin-operator-guide.md) — configuration, Bitcoin providers, wallet RPC and database recovery
- [Fastcoin whitepaper](WHITEPAPER.md) — issuance and consensus design
- [Implementation plan](docs/fastcoin-rust-plan.md) — design decisions and progress
- [Release readiness](docs/fastcoin-release-readiness.md) — verification and release work
- [RsNano upstream](https://github.com/rsnano-node/rsnano-node) — original project

Licensed under [BSD-3-Clause](LICENSE).
