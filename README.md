# Fastcoin Node

Fastcoin is a peer-to-peer currency built on Nano-style account chains and representative voting. A verified Bitcoin burn lets the account owner claim the corresponding amount of FAST. The [whitepaper](WHITEPAPER.md) explains issuance, finality, and bootstrap.

**Under development.** Start with Testnet4 and test coins. Bitcoin burns are irreversible, and settlement on a public Fastcoin network still needs validation.

## Bitcoin claim evidence

Fastcoin nodes can obtain Bitcoin headers, transactions, and Merkle proofs from optional Electrum SPV providers or from Fastcoin peers. Providers supply untrusted data; each node checks the header chain, proof of work, transaction ID, Merkle inclusion, maturity, burn outputs, and consumed outpoints locally. A node with SPV providers periodically scans a bounded batch of accounts already present in its signed ledger and retains matching Bitcoin transactions, including zero-confirmation candidates. A node can run without a direct Bitcoin provider and receive relevant evidence from peers.

Configure one or more Electrum TCP endpoints in `config-node.toml` when direct data access is useful:

```toml
[node]
fastcoin_bitcoin_spv_servers = ["electrum.example:50001"]
```

Leave the array empty for peer-only operation. See [Bitcoin SPV provider setup](docs/bitcoin-spv-providers.md) for details.

## Quick start: build and run Testnet4

These steps build and run the headless node in the foreground. Press **Ctrl+C** to stop it. Its data stays under `build/fastcoin-test/` between runs.

Install build tools. On Ubuntu 24.04:

```sh
sudo apt update
sudo apt install -y git cmake build-essential zlib1g-dev libbz2-dev curl python3 python3-venv libsecp256k1-dev
```

On macOS, install the Xcode Command Line Tools and Homebrew packages:

```sh
xcode-select --install
brew install cmake python@3.12 libsecp256k1
```

Clone the repository and build the headless node:

```sh
git clone --recurse-submodules https://github.com/solve-coagulate/fastcoin-node.git
cd fastcoin-node
cmake -S . -B build/node -DCMAKE_BUILD_TYPE=Release -DNANO_GUI=OFF -DNANO_TEST=OFF
cmake --build build/node --target nano_node --parallel
```

Configure an Electrum provider only if this node should fetch Bitcoin data directly. A peer-only node needs no extra software.

Start the Testnet4 node:

```sh
python3 tools/run_fastcoin_testnet.py build/node/nano_node
```

In another terminal, check node and peer status:

```sh
curl --noproxy '*' -fsS 'http://[::1]:28076/' \
  -H 'Content-Type: application/json' -d '{"action":"version"}'
curl --noproxy '*' -fsS 'http://[::1]:28076/' \
  -H 'Content-Type: application/json' -d '{"action":"peers"}'
```

`version` reports the selected Fastcoin network and Bitcoin claim settings. New claims wait until validated Bitcoin evidence arrives from a provider or a peer.

### macOS TCP coroutine workaround

A multi-I/O-thread crash has been observed on one local setup: an Intel iMac20,1 running macOS Sonoma 14.8.4 with Apple Clang 15.0.0. To build with the experimental workaround on that setup, configure with `-DNANO_MACOS_TCP_SEND_COROUTINE_OPTNONE_WORKAROUND=ON`. It is off by default and CMake limits it to Apple Clang on macOS. When enabled, it applies `optnone` to three TCP send coroutine functions. This Fastcoin build was tested with the option enabled and normal default I/O-thread settings, but still crashed after about 15 minutes in `nano::async::cancelled()` on an I/O worker. The root cause remains unknown and the option is not a confirmed fix. Do not assume this workaround is needed on other Mac hardware or software versions.

On this machine, build node binaries with the workaround enabled and run them with the normal runtime I/O-thread defaults: leave `NANO_IO_THREADS` unset and do not set `io_threads` in `config-node.toml`. Other machines should leave the workaround off unless they independently reproduce a similar crash.

## Choose a network

For wallet use, choose `fastcoin-test` for the public testnet or `fastcoin` for mainnet. `fastcoin-dev` is for development and automated tests.

The Fastcoin profile selects the **Fastcoin peer network**. Its Bitcoin setting selects the **Bitcoin chain checked by the node**. A `fastcoin-dev` node can verify Testnet4 deposits and still belongs to a separate Fastcoin network from `fastcoin-test`.

| Profile | Use it for | Bitcoin chain and maturity | Default ports (P2P / RPC / IPC / WebSocket) |
| --- | --- | --- | --- |
| `fastcoin-test` | Shared testnet and wallet trials with test coins | Bitcoin Testnet4, 6 confirmations | 28075 / 28076 / 28077 / 28078 |
| `fastcoin-dev` | Developer fixtures, unit and integration tests, and private development networks | Bitcoin claims are off by default. Configure regtest or Testnet4 and choose a threshold. | 44100 / 45100 / 46100 / 47100 |
| `fastcoin` | Fastcoin mainnet, including operating a node that tracks mainnet | Bitcoin mainnet; confirmation depth is a per-node setting (default 1,008) | 18075 / 18076 / 18077 / 18078 |

Mainnet and community Testnet enable Bitcoin claim rules by default. Dev requires explicit opt-in. Direct SPV providers are optional; without one, the node relies on peer evidence and defers claims until matching evidence arrives.

Testnet and dev use inexpensive proof of work. Mainnet uses production work thresholds. The profiles have separate peer networks, balances, and representative votes. Peers must use the same profile and Fastcoin network ID. Give each instance its own data directory. Pass `--network` explicitly because the headless node also supports inherited Nano profiles.

The Fastcoin Testnet identity is `0000000000000000000000000000000000000000000000000000000000000001`. This 32-byte chain identity is distinct from the `0x4654` P2P wire network ID (`FT`).

Switching profiles leaves balances and account history on the original Fastcoin ledger. Reusing an account on `fastcoin-test` lets its owner claim qualifying Testnet4 deposits that are still unclaimed on that ledger, including deposits previously claimed on a separate dev ledger.

## Run a development node

For private peering or RPC experiments, start a dev node with an empty seed list and no Bitcoin SPV provider:

```sh
build/node/nano_node --daemon --network fastcoin-dev \
  --data_path "$PWD/build/fastcoin-dev/node" --enable_rpc \
  --config node.enable_upnp=false 'node.preconfigured_peers=[]'
```

This starts with an empty ledger in a fresh directory. To test issuance on this profile, configure Bitcoin Testnet4, six confirmations, and an Electrum TCP provider in `config-node.toml`:

```toml
[node]
fastcoin_bitcoin_enabled = true
fastcoin_bitcoin_network = "testnet4"
fastcoin_bitcoin_required_confirmations = 6
fastcoin_bitcoin_spv_servers = ["electrum.example:50001"]
```

Then start the node:

```sh
build/node/nano_node --daemon --network fastcoin-dev \
  --data_path "$PWD/build/fastcoin-dev-testnet4/node" --enable_rpc \
  --config node.enable_upnp=false node.fastcoin_bitcoin_enabled=true \
    node.fastcoin_bitcoin_required_confirmations=6
```

Stop the first dev example before starting the second on the same host, or assign different P2P and RPC ports. For Bitcoin regtest issuance, configure a local Electrum-compatible regtest backend as a provider. Set the same confirmation threshold explicitly on both processes. A dev node inherits a fallback of 1,008 confirmations if you enable Bitcoin claims and omit `fastcoin_bitcoin_required_confirmations`.

## Run a mainnet node

Use separate directories for mainnet. A direct Bitcoin provider is optional on mainnet:

```sh
build/node/nano_node --daemon --network fastcoin \
  --data_path "$PWD/build/fastcoin-mainnet/node" --enable_rpc \
  --config node.enable_upnp=false
```

Mainnet RPC uses port `18076` on loopback. The mainnet profile requires Bitcoin mainnet and the reserved all-zero Fastcoin network ID. Configure an Electrum TCP provider in the node TOML if the node should fetch direct evidence. `fastcoin_bitcoin_required_confirmations` is a per-node claim-admission setting; ledgers bind only their Fastcoin network ID and Bitcoin chain. Operators should coordinate the value they want nodes to enforce. Running the node does not require depositing Bitcoin.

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

For public peering, expose only the P2P port. Keep RPC on loopback. RPC control, IPC, and WebSocket are optional. The port table lists their defaults for when they are enabled.

## Qt desktop wallet

The Qt wallet embeds a Fastcoin node. Build it with the Qt 5 development libraries:

On Ubuntu, install them with `sudo apt install qtbase5-dev`. If CMake cannot find a custom Qt installation, set `CMAKE_PREFIX_PATH` to its Qt 5 prefix.

```sh
cmake -S . -B build/qt-wallet -DCMAKE_BUILD_TYPE=Release -DNANO_GUI=ON -DNANO_TEST=OFF
cmake --build build/qt-wallet --target nano_wallet --parallel
build/qt-wallet/nano_wallet --network fastcoin-test \
  --data_path "$PWD/build/qt-testnet-data"
```

The desktop wallet defaults to `fastcoin-test` without a network argument. Give it its own data directory. Configure direct SPV providers in the node TOML if the wallet node should fetch Bitcoin data itself; otherwise it can use peer evidence. If the GUI and a standalone node need the same local P2P listener port, pass a different `node.peering_port` to the GUI via `--config`.

The wallet shows and copies the selected account’s Bitcoin burn address. Its Bitcoin deposits panel lists local claims and retained candidates, and can discover provider history on refresh. Nodes with Electrum SPV providers scan both supported burn scripts (`OP_0` and `OP_RETURN`) for accounts in their signed ledger, including while the wallet panel is closed. Matching zero-confirmation transactions are stored as candidates and are removed when successful provider scans no longer report them. A candidate is not a claim or verified evidence; the node promotes it to locally validated Merkle evidence after it reaches the configured confirmation threshold. Providers supply candidate address history and transaction bytes; they do not decide claim validity. Without a provider, a peer-only node does not discover deposits by scanning Bitcoin address history.

Wallet software can request the node's deposit view with `{"action":"fastcoin_deposits","account":"fast_..."}`. The RPC combines local data with one SPV lookup and returns both in the same response. The lookup runs off the RPC I/O thread, with at most four requests in flight and an SPV I/O deadline equal to the configured SPV timeout. The deadline includes waiting in the worker queue; local result assembly and serialization can add time after it expires. Local ledger traversal is capped at 100,000 account blocks and the result count is capped; `local_scan_complete` is false if either cap truncates the response. It returns output-level vout and amount details, claimed status, and locally verified proof/maturity status when available. Results for unannounced accounts are not persisted to the database or gossiped. Local results remain available when providers fail or the deadline expires. `provider_scan_complete` reports whether provider history and matching raw deposits were fully listed; individual `proof_verified` and `mature` fields report proof state. The node never signs or announces an account for the wallet.

For a local unsigned macOS app bundle, build `nano_wallet`, `nano_node`, and `nano_rpc` in the GUI build, then run `cmake --install build/qt-wallet --prefix "$PWD/build/qt-install"`. The app includes the Qt runtime.

## Claim validation and upgrades

A new claim enters the ledger after the node independently verifies Bitcoin maturity. It then follows ordinary representative voting, cementing, and fork resolution. To test settlement on a private dev network, run a voting representative and delegate the claim's balance to it.

Upgrade peers together when admission rules change. A ledger from the previous maturity policy must have all its Bitcoin claims cemented before the current node can open it.

The node's `version` RPC reports the Fastcoin product version, build revision, RPC version, protocol version, and store version separately.

## Source and license

The [Fastcoin browser wallet](https://github.com/solve-coagulate/fastcoin-wallet) lives in its own repository. Fastcoin Node derives from [Nano Node](https://github.com/nanocurrency/nano-node). See [LICENSE](LICENSE) for copyright and license terms.
