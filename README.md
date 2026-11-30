# Fastcoin Node

Fastcoin is a peer-to-peer currency built on account chains and representative voting. A Bitcoin burn makes a corresponding amount of FAST eligible for issuance. The [whitepaper](WHITEPAPER.md) describes issuance, finality, and bootstrap.

**Under development.** Public bootstrap peers are still needed, and live public claim settlement remains unvalidated. Start with Bitcoin Testnet4. Bitcoin burns are irreversible.

## Build and run a Testnet4 node

Clone with submodules. With CMake and a C++20 toolchain installed, run from the checkout:

```sh
git clone --recurse-submodules https://github.com/solve-coagulate/fastcoin-node.git
cd fastcoin-node
cmake -S . -B build/node -DNANO_GUI=OFF
cmake --build build/node --target nano_node --parallel
```

Install Python 3.10 or newer and follow the [verifier setup](docs/verifier.md). Then run both processes in the foreground:

```sh
python3 tools/run_fastcoin_testnet.py build/node/nano_node
```

The launcher selects `--network fastcoin-test`, stores node and verifier data separately under `build/fastcoin-test/`, and stops both processes when either exits or you press Ctrl+C. Electrum may take time to sync, and claims remain pending while the verifier cannot confirm their Bitcoin state.

| Node profile | Bitcoin chain | Confirmations | Default P2P / RPC / IPC / WebSocket ports |
| --- | --- | ---: | --- |
| `fastcoin-test` | Testnet4 | 6 | 28075 / 28076 / 28077 / 28078 |
| `fastcoin` | Mainnet | 1,008 | 18075 / 18076 / 18077 / 18078 |

Set `preconfigured_peers` in the node configuration when joining other Fastcoin nodes. The node binary also has inherited Nano profiles, so select the Fastcoin profile explicitly when starting it directly.

## Source and license

The [Fastcoin Wallet](https://github.com/solve-coagulate/fastcoin-wallet) lives in its own repository. The node is derived from [Nano Node](https://github.com/nanocurrency/nano-node). See [LICENSE](LICENSE) for the inherited license and copyright notice.
