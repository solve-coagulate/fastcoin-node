# Fastcoin

Fastcoin is a peer-to-peer currency. A verified Bitcoin burn can be claimed as FAST by the account owner.

**Under development. Start on Testnet4 with test coins. Bitcoin burns are irreversible.**

## Get the desktop wallet

1. Open [Fastcoin Packages in GitHub Actions](https://github.com/solve-coagulate/fastcoin-node/actions/workflows/fastcoin_packages.yml).
2. Open a successful run and download the artifact for your operating system. Artifacts appear after the first successful build.
3. Extract the download. On macOS, choose `macOS-arm64` for Apple silicon (macOS 15+) or `macOS-intel` for Intel (macOS 14+), then open the DMG and move the wallet to Applications. On Windows, run the installer or extract the portable ZIP. On Ubuntu, install the DEB to get the Qt runtime, then run `nano_wallet`. For the tar archive, install Qt 5 runtime libraries and run `bin/nano_wallet`.
4. Open the wallet. It defaults to Fastcoin testnet. Allow it to connect and sync.

Back up your wallet seed securely before using it. These development builds are unsigned. Your operating system may warn before opening them. Actions artifacts expire.

Maintainers can start a build with **Run workflow** on the same Actions page. Builds do not run automatically on pushes.

## Running from source

See the [node operator guide](docs/node-operator-guide.md) for build instructions, mainnet and testnet profiles, RPC, and peer settings.

## Learn more

- [Whitepaper](WHITEPAPER.md) explains issuance and consensus.
- [Bitcoin SPV setup](docs/bitcoin-spv-providers.md) explains optional direct Bitcoin access.
- [Browser wallet](https://github.com/solve-coagulate/fastcoin-wallet)
- [License](LICENSE)

Fastcoin Node derives from [Nano Node](https://github.com/nanocurrency/nano-node).
