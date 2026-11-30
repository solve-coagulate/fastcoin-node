# Fastcoin Node v1.0

Fastcoin is an independent peer-to-peer currency using Nano-style account chains and representative voting. FAST issuance is tied to irreversible Bitcoin burns: one BTC makes one FAST eligible for issuance. Fastcoin has its own network identities and profiles and does not connect to Nano's networks.

## How it works

A Fastcoin account can derive a Bitcoin funding address from its public key. A user sends BTC to that address and signs a claim on the Fastcoin ledger. A separate local Electrum SPV verifier checks Bitcoin headers, transaction inclusion, and matching outputs. The node checks the claim against its own account-chain, identity, amount, and outpoint rules. A claim cannot first cement until its deposit satisfies the configured Bitcoin maturity threshold and the claim receives representative quorum.

The node does not run a Bitcoin full node or provide a Bitcoin wallet. The Bitcoin burn is irreversible; there is no redemption path.

Read the [Fastcoin Whitepaper](WHITEPAPER.md) for the system design and its finality, bootstrap, and market limits.

## v1.0 source release status

This repository contains the Fastcoin node source and mainnet profile. It is not a hosted deposit service or a ready-to-join public network:

- The mainnet profile uses Bitcoin mainnet, 1,008 confirmations, and ports 18075–18078.
- The Testnet4 profile uses six confirmations and ports 28075–28078.
- The node requires a separately run local Electrum SPV verifier. That verifier is not packaged in this repository.
- Public Fastcoin bootstrap peers are not configured here. Operators must configure compatible peers for nodes to discover one another.
- Public-network startup and live claim settlement have not been validated end to end.

Do not treat a configured mainnet profile as evidence that a live network or deposit service is available. Bitcoin sent to a Fastcoin funding address cannot be recovered through this software.

## Related repositories

- [Fastcoin Wallet](https://github.com/solve-coagulate/fastcoin-wallet) — browser wallet source.
- [Issues](https://github.com/solve-coagulate/fastcoin-node/issues) — report node-specific problems.

## Source and license

Fastcoin Node is derived from [Nano Node](https://github.com/nanocurrency/nano-node). The inherited source license and copyright notices are preserved in [LICENSE](LICENSE). This repository describes Fastcoin; upstream Nano badges, support links, and documentation do not describe the Fastcoin network.
