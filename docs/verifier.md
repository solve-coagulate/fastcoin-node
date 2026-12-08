# Bitcoin verifier setup

The node reads Bitcoin claim verdicts over loopback from `tools/fastcoin_electrum_verifier.py`. The adapter uses an unmodified Electrum 4.8.2 checkout for connections to Bitcoin Electrum servers, header tracking, and Merkle inclusion checks. Electrum SPV verifies inclusion against its locally validated header chain. Testnet4 uses Electrum's generic testnet header checks, which are weaker than its mainnet checks.

From a fresh node checkout, with Python 3.10 or newer:

```sh
git clone https://github.com/spesmilo/electrum.git upstream/electrum
git -C upstream/electrum checkout --detach 39cab571526b8304864c18e0e7d7fe034054a0ab
python3 -m venv build/dependencies/electrum-venv
PIP_CACHE_DIR="$PWD/build/dependencies/pip-cache" \
  build/dependencies/electrum-venv/bin/python -m pip install -e upstream/electrum pycryptodomex
```

Repeat the environment setup if you change Python versions. On macOS, the pinned Electrum checkout's `contrib/make_libsecp256k1.sh` can build its native secp256k1 library if Electrum cannot load one. See the pinned checkout for the platform build prerequisites.

The [Testnet4 launcher](../README.md#build-and-run-a-testnet4-node) starts both processes together. If you manage services separately, start the matching verifier using the documented defaults:

```sh
sh tools/run_fastcoin_electrum_verifier.sh --network testnet4 --port 8761 \
  --data-dir build/fastcoin-test/electrum
```

The `fastcoin-test` node profile connects to `127.0.0.1:8761` by default. The `fastcoin` mainnet profile uses `127.0.0.1:8760` and a verifier started with `--network mainnet`, using its own data directory. The verifier defaults to six confirmations on Testnet4 and 1,008 on mainnet; pass `--maturity` to match the node's configured `fastcoin_bitcoin_required_confirmations`. Check `http://127.0.0.1:8761/v1/status` for Testnet4 sync status. Keep the verifier on loopback and use separate data directories for different networks or instances.


## Node claim lookups and local regression test

The `/v1/deposit/{txid}/{account_public_key}` endpoint requires an Electrum
server that supports verbose transaction lookup, such as upstream `electrs`.
The verifier uses the returned block location as a hint and checks the Merkle
proof against Electrum's local headers. Node claims never query address history
and can be admitted with an empty wallet watch list. Address history and
persistent watches are used for wallet discovery through `/v1/watch` and
`/v1/account/{account_public_key}/deposits`.

The claim verifier does not require Bitcoin Core or a full Bitcoin node. For
each known transaction ID, it fetches and parses the raw transaction, checks
that its calculated txid matches, and verifies the transaction's Merkle proof
against its locally validated Electrum header chain. For exchange burns, it
accepts an output with a positive satoshi value and the exact script
`6a20<32 raw account-public-key bytes>`. This is `OP_RETURN` followed by a
minimal 32-byte push; a Bech32 address or alternate script encoding does not
match. The account can also use the existing positive-value P2WSH burn output.
Finding transactions by txid and broadcasting them are the exchange's
responsibility; claim verification does not depend on wallet discovery.

The integration harness uses Bitcoin Core 29.0 as its local regtest Bitcoin
backend to create, sign, broadcast, and mine transactions; electrs 0.10.10
provides the Electrum server. This is test infrastructure; production claim
verification uses the Electrum SPV verifier described above and does not
require Bitcoin Core. With the pinned Electrum environment and a headless node
build, run the integration test from the repository root. It exercises both
P2WSH and positive-value OP_RETURN claims without registering a wallet watch
for claim verification, including maturity, ledger credit, peer replay, and
restart. The test uses loopback connections and writes its data and logs under
`build/`.

```sh
build/dependencies/electrum-venv/bin/python systest/fastcoin_claim_regtest.py build/node/nano_node
```

On macOS the regtest runner sets `NANO_IO_THREADS=1` for its Fastcoin node
processes to work around an intermittent local crash. Use the same setting if
running those nodes manually on the affected environment.
