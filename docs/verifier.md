# Bitcoin verifier setup

The node reads Bitcoin claim verdicts over loopback from `tools/fastcoin_electrum_verifier.py`. The adapter uses an unmodified Electrum 4.8.2 checkout for connections to Bitcoin Electrum servers, header tracking, and Merkle inclusion checks. Electrum SPV verifies inclusion against its locally validated header chain. Testnet4 uses Electrum's generic testnet header checks, which are weaker than its mainnet checks.

From a fresh node checkout, with Python 3.10 or newer:

```sh
git clone https://github.com/spesmilo/electrum.git upstream/electrum
git -C upstream/electrum checkout --detach 39cab571526b8304864c18e0e7d7fe034054a0ab
python3 -m venv build/dependencies/electrum-venv
PIP_CACHE_DIR="$PWD/build/dependencies/pip-cache" \
  build/dependencies/electrum-venv/bin/python -m pip install -e upstream/electrum
```

Repeat the environment setup if you change Python versions. On macOS, the pinned Electrum checkout's `contrib/make_libsecp256k1.sh` can build its native secp256k1 library if Electrum cannot load one. See the pinned checkout for the platform build prerequisites.

The [Testnet4 launcher](../README.md#build-and-run-a-testnet4-node) starts both processes together. If you manage services separately, start the matching verifier using the documented defaults:

```sh
sh tools/run_fastcoin_electrum_verifier.sh --network testnet4 --port 8761 \
  --data-dir build/fastcoin-test/electrum
```

The `fastcoin-test` node profile connects to `127.0.0.1:8761` by default. The `fastcoin` mainnet profile uses `127.0.0.1:8760` and a verifier started with `--network mainnet`, using its own data directory. The verifier automatically selects six confirmations on Testnet4 and 1,008 on mainnet. Check `http://127.0.0.1:8761/v1/status` for Testnet4 sync status. Keep the verifier on loopback and use separate data directories for different networks or instances.
