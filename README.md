<p style="text-align:center;"><img src="/images/logo.svg" width"300px" height="auto" alt="Logo"></p>

## Fastcoin fork status

This fork adds Fastcoin network profiles and Bitcoin-backed claims to the Nano
node. It is independent of Nano's production network. Select a Fastcoin profile
explicitly (`--network fastcoin`, `fastcoin-test`, or `fastcoin-dev`); never use
the inherited Nano Live profile for Fastcoin data.

The mainnet profile uses Bitcoin mainnet, 1,008 confirmations, and ports
18075–18078. Bitcoin proofs are checked by a separate local Electrum SPV
verifier. Fastcoin mainnet has no configured public peers or bootstrap nodes in
this fork yet, so a node started with these settings is isolated. Public-network
bootstrap, live claim settlement, and release validation remain open. Bitcoin
outputs to the selected account-derived addresses are irreversible burns; no
redemption path is implemented. Do not use this source as a live deposit
service.

The original Nano documentation and license below remain relevant to the
underlying node. They are not a description of Fastcoin's network status.


[![GitHub release (latest by date)](https://img.shields.io/github/v/release/nanocurrency/nano-node)](https://github.com/nanocurrency/nano-node/releases/latest)
[![GitHub tag (latest by date)](https://img.shields.io/github/v/tag/nanocurrency/nano-node?color=darkblue&label=beta)](https://github.com/nanocurrency/nano-node/tags)
[![Nano CT Status](https://raw.githubusercontent.com/gr0vity-dev/nano-node-builder/main/status_latest.svg)](https://ct.bnano.info)
[![Discord](https://img.shields.io/badge/discord-join%20chat-orange.svg)](https://chat.nano.org)

---

### What is Nano?

Nano is a digital payment protocol designed to be accessible and lightweight, with a focus on removing inefficiencies present in other cryptocurrencies. With ultrafast transactions and zero fees on a secure, green and decentralized network, this makes Nano ideal for everyday transactions.

---

### Guides & Documentation

* [Whitepaper](https://nano.org/en/whitepaper)
* [Running a Node](https://docs.nano.org/running-a-node/overview/)
* [Integration Guides](https://docs.nano.org/integration-guides/the-basics/)
* [Command Line Interface](https://docs.nano.org/commands/command-line-interface/)
* [RPC Protocol](https://docs.nano.org/commands/rpc-protocol/)

Other documentation details can be found at https://docs.nano.org.

---

### Links & Resources

* [Nano Website](https://nano.org)
* [Documentation](https://docs.nano.org)
* [Discord Chat](https://chat.nano.org/)
* [Reddit](https://reddit.com/r/nanocurrency)
* [Medium](https://medium.com/nanocurrency)
* [Twitter](https://twitter.com/nano)

---

### Want to Contribute?

Please see the [contributors guide](https://docs.nano.org/node-implementation/contributing/).

---

### Contact us

We want to hear about any trouble, success, delight, or pain you experience when
using Nano. Let us know by [filing an issue](https://github.com/nanocurrency/nano-node/issues), joining us on [Reddit](https://reddit.com/r/nanocurrency), or joining us on [Discord](https://chat.nano.org/).
