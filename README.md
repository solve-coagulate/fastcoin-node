# Fastcoin Node

Fastcoin is a peer-to-peer currency built on Nano-style account chains and representative voting. A verified Bitcoin burn lets the account owner claim the corresponding amount of FAST. The [whitepaper](WHITEPAPER.md) explains issuance, finality, and bootstrap.

**Under development.** Start with Testnet4 and test coins. Bitcoin burns are irreversible, and settlement on a public Fastcoin network still needs validation.

## Choose a network

For wallet use, choose `fastcoin-test` for the public testnet or `fastcoin` for mainnet. `fastcoin-dev` is for development and automated tests.

The Fastcoin profile selects the **Fastcoin peer network**. Its Bitcoin setting selects the **chain that the verifier checks for deposits**. A `fastcoin-dev` node can verify Testnet4 deposits and still belongs to a separate Fastcoin network from `fastcoin-test`.

| Profile | Use it for | Bitcoin chain and maturity | Default ports (P2P / RPC / IPC / WebSocket) |
| --- | --- | --- | --- |
| `fastcoin-test` | Shared testnet and wallet trials with test coins | Bitcoin Testnet4, 6 confirmations | 28075 / 28076 / 28077 / 28078 |
| `fastcoin-dev` | Developer fixtures, unit and integration tests, and private development networks | Verification is off by default. Configure regtest or Testnet4 and choose a threshold. The example below uses 6 confirmations. | 44100 / 45100 / 46100 / 47100 |
| `fastcoin` | Fastcoin mainnet, including operating a node that tracks mainnet | Bitcoin mainnet; confirmation depth is a per-node setting (default 1,008) | 18075 / 18076 / 18077 / 18078 |

Mainnet and community Testnet enable Bitcoin claim verification by default using their own loopback verifier. The node stays online if the verifier is unavailable or syncing, and defers new Bitcoin claims until it can verify them. Dev requires explicit opt-in.

Testnet and dev use inexpensive proof of work. Mainnet uses production work thresholds. The three profiles have separate peer networks, balances, and representative votes. Peers must use the same profile and Fastcoin network ID. Give each instance its own data directory. The headless node also supports inherited Nano profiles, so pass `--network` explicitly.

Switching profiles leaves balances and account history on the original Fastcoin ledger. Reusing an account on `fastcoin-test` lets its owner claim qualifying Testnet4 deposits that are still unclaimed on that ledger, including deposits previously claimed on a separate dev ledger.

## Build from source

Install Git, CMake, and a C++20 toolchain. The headless node does not require Qt. For the verifier, install Python 3.10 or newer with virtual environment support and follow the [verifier setup](docs/verifier.md).

On Ubuntu 24.04, a headless build can start with:

```sh
sudo apt update
sudo apt install git cmake build-essential zlib1g-dev libbz2-dev curl python3 python3-venv libsecp256k1-dev
```

On macOS, use the Xcode Command Line Tools and install CMake separately. For the desktop wallet, install the Qt 5 development libraries (`qtbase5-dev` on Ubuntu). Set `CMAKE_PREFIX_PATH` to the Qt 5 installation prefix at configure time if CMake cannot find it.

Clone the repository with its pinned dependencies and build:

```sh
git clone --recurse-submodules https://github.com/solve-coagulate/fastcoin-node.git
cd fastcoin-node
cmake -S . -B build/node -DCMAKE_BUILD_TYPE=Release -DNANO_GUI=OFF -DNANO_TEST=OFF
cmake --build build/node --target nano_node --parallel
build/node/nano_node --network fastcoin-test --version
```

For an existing checkout, run `git submodule update --init --recursive` after switching revisions. The examples below run the resulting binary directly from the checkout.

## Build and run a Testnet4 node

Run the [verifier setup](docs/verifier.md) first. Start the Testnet4 verifier in one terminal from the checkout:

```sh
sh tools/run_fastcoin_electrum_verifier.sh --network testnet4 --port 8761 \
  --data-dir build/fastcoin-test/electrum
```

Start the node in a second terminal:

```sh
build/node/nano_node --daemon --network fastcoin-test \
  --data_path "$PWD/build/fastcoin-test/node" --enable_rpc \
  --config node.enable_upnp=false
```

Check the Bitcoin verifier and query the node's local RPC:

```sh
curl -fsS http://127.0.0.1:8761/v1/status
curl --noproxy '*' -fsS 'http://[::1]:28076/' \
  -H 'Content-Type: application/json' -d '{"action":"version"}'
```

The RPC reports `network: "fastcoin-test"`, `bitcoin_network: "testnet4"`, and whether the verifier is ready. Electrum may take time to sync before the node can admit Bitcoin claims. Use the `peers` RPC to check Fastcoin connections. Bitcoin verifier sync and Fastcoin peering are separate.

The repository also includes a foreground launcher that runs both processes and stops them together. For this launcher, put the following settings in `build/fastcoin-test/node/config-node.toml`, merging them into any existing sections first:

```toml
[node]
enable_upnp = false

[rpc]
enable = true
```

Then run `python3 tools/run_fastcoin_testnet.py build/node/nano_node`. Use either this launcher or the two-terminal commands. They use the same verifier port and data directories.

## Run a development node

For private peering or RPC experiments, start a dev node with an empty seed list and no Bitcoin verifier:

```sh
build/node/nano_node --daemon --network fastcoin-dev \
  --data_path "$PWD/build/fastcoin-dev/node" --enable_rpc \
  --config node.enable_upnp=false 'node.preconfigured_peers=[]'
```

This starts with an empty ledger in a fresh directory. To test issuance on this profile, configure a verifier too. For example, the following commands use Bitcoin Testnet4 and six confirmations on a separate verifier port. Run them in separate terminals:

```sh
sh tools/run_fastcoin_electrum_verifier.sh --network testnet4 --port 8762 --maturity 6 \
  --data-dir build/fastcoin-dev-testnet4/electrum
```

```sh
build/node/nano_node --daemon --network fastcoin-dev \
  --data_path "$PWD/build/fastcoin-dev-testnet4/node" --enable_rpc \
  --config node.enable_upnp=false node.fastcoin_bitcoin_enabled=true \
    'node.fastcoin_bitcoin_network="testnet4"' \
    'node.fastcoin_bitcoin_verifier_port="8762"' \
    node.fastcoin_bitcoin_required_confirmations=6
```

Stop the first dev example before starting the second on the same host, or assign different P2P and RPC ports. For Bitcoin regtest issuance, use a regtest verifier connected to your local Electrum-compatible regtest backend. Set the same confirmation threshold explicitly on both processes. A dev node inherits a fallback of 1,008 confirmations if you enable verification and omit `fastcoin_bitcoin_required_confirmations`.

## Run a mainnet node

Use separate directories for mainnet. Start the Bitcoin mainnet verifier and Fastcoin mainnet node in separate terminals:

```sh
sh tools/run_fastcoin_electrum_verifier.sh --network mainnet --port 8760 \
  --data-dir build/fastcoin-mainnet/electrum
```

```sh
build/node/nano_node --daemon --network fastcoin \
  --data_path "$PWD/build/fastcoin-mainnet/node" --enable_rpc \
  --config node.enable_upnp=false
```

Mainnet RPC uses port `18076` on loopback. The mainnet profile requires Bitcoin mainnet and the reserved all-zero Fastcoin network ID. `fastcoin_bitcoin_required_confirmations` is a per-node claim-admission setting; ledgers bind only their Fastcoin network ID and Bitcoin chain. Operators should coordinate the value they want nodes to enforce. Running the node and verifier does not require depositing Bitcoin.

## Configure peers and ports

The standalone node and Qt wallet default to seed `198.44.11.15` on all three Fastcoin profiles. Each profile dials its own P2P port:

- `fastcoin` dials `198.44.11.15:18075`.
- `fastcoin-test` dials `198.44.11.15:28075`.
- `fastcoin-dev` dials `198.44.11.15:44100`.

An explicit `preconfigured_peers` list under `[node]` in `config-node.toml` replaces the default. To keep a fresh test instance from calling the default seed, set an empty list:

```toml
[node]
preconfigured_peers = []
```

To seed several nodes on one host, you can use `"::1"` if a matching node listens on the profile's default port. Use separate data directories and give each listener a distinct port. Set `peering_port` in `[node]` for P2P and `port` at the top of `config-rpc.toml` for RPC. A node's custom P2P listener port does not change the port it uses to dial configured seeds. Nodes can also reconnect to saved peers after restart.

For public peering, expose only the P2P port. Keep RPC and the verifier on loopback. RPC control, IPC, and WebSocket are optional. The port table lists their defaults for when they are enabled.

## Qt desktop wallet

The Qt wallet embeds a Fastcoin node. Build it with the Qt 5 development libraries:

```sh
cmake -S . -B build/qt-wallet -DCMAKE_BUILD_TYPE=Release -DNANO_GUI=ON -DNANO_TEST=OFF
cmake --build build/qt-wallet --target nano_wallet --parallel
build/qt-wallet/nano_wallet --network fastcoin-test \
  --data_path "$PWD/build/qt-testnet-data"
```

The desktop wallet defaults to `fastcoin-test` without a network argument. Give it its own data directory and keep the matching verifier running. The standalone Testnet4 verifier above can serve the wallet on port `8761`. If the GUI and a standalone node need the same local P2P listener port, pass a different `node.peering_port` to the GUI via `--config`.

On Testnet4 and regtest, **Bitcoin deposits…** shows the selected account's burn address, deposits, and confirmation counts. Unlock the wallet and choose **Claim transaction** on a mature deposit. The claim includes all matching outputs in that Bitcoin transaction that the ledger has yet to consume. For a new account, choose a representative in **Settings** before claiming. History shows the credited FAST and the Bitcoin transaction ID. Qt claiming is currently available on test chains.

For a local unsigned macOS app bundle, build `nano_wallet`, `nano_node`, and `nano_rpc` in the GUI build, then run `cmake --install build/qt-wallet --prefix "$PWD/build/qt-install"`. The app includes the Qt runtime. The verifier runs separately.

## Claim validation and upgrades

A new claim enters the ledger after the node independently verifies Bitcoin maturity. It then follows ordinary representative voting, cementing, and fork resolution. To test settlement on a private dev network, run a voting representative and delegate the claim's balance to it.

Upgrade peers together when admission rules change. A ledger from the previous maturity policy must have all its Bitcoin claims cemented before the current node can open it.

The node's `version` RPC reports the Fastcoin product version, build revision, RPC version, protocol version, and store version separately.

## Source and license

The [Fastcoin browser wallet](https://github.com/solve-coagulate/fastcoin-wallet) lives in its own repository. Fastcoin Node derives from [Nano Node](https://github.com/nanocurrency/nano-node). See [LICENSE](LICENSE) for copyright and license terms.
