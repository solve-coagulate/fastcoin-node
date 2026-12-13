#!/usr/bin/env python3
"""Exercise P2WSH and OP_RETURN Fastcoin claims using a local regtest chain."""

import argparse
from contextlib import ExitStack
from decimal import Decimal
import json
import os
from pathlib import Path
import select
from secrets import token_hex
import signal
import socket
import struct
import subprocess
import sys
from tempfile import mkdtemp
from threading import Event, Lock, Thread
from time import monotonic, sleep
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "upstream" / "electrum"))

from electrum import bitcoin, constants  # noqa: E402


HTTP = build_opener(ProxyHandler({}))
MATURITY = 6


def http_json(url, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    request = Request(url, data, {"Content-Type": "application/json"})
    with HTTP.open(request, timeout=10) as response:
        return json.load(response)


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class CountingElectrumProxy:
    def __init__(self, upstream_host, upstream_port):
        self.upstream = (upstream_host, upstream_port)
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.stopping = Event()
        self.lock = Lock()
        self.raw_transaction_gets = {}
        self.worker = Thread(target=self._accept, daemon=True)
        self.worker.start()

    def _accept(self):
        while not self.stopping.is_set():
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            Thread(target=self._relay, args=(client,), daemon=True).start()

    def _relay(self, client):
        try:
            with client, socket.create_connection(self.upstream, timeout=5) as server:
                pending = bytearray()
                while not self.stopping.is_set():
                    readable, _, _ = select.select([client, server], [], [], 0.2)
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        if source is client:
                            pending.extend(data)
                            while b"\n" in pending:
                                line, _, rest = pending.partition(b"\n")
                                pending = bytearray(rest)
                                self._record_request(line)
                        destination = server if source is client else client
                        destination.sendall(data)
        except OSError:
            return

    def _record_request(self, line):
        try:
            request = json.loads(line)
            if request.get("method") != "blockchain.transaction.get":
                return
            params = request.get("params", [])
            if len(params) > 1 and params[1]:
                return
            # Nano serializes links in uppercase while Bitcoin Core returns lowercase txids.
            txid = str(params[0]).lower()
            with self.lock:
                self.raw_transaction_gets[txid] = self.raw_transaction_gets.get(txid, 0) + 1
        except (ValueError, IndexError, TypeError):
            return

    def raw_transaction_get_count(self, txid):
        with self.lock:
            return self.raw_transaction_gets.get(str(txid).lower(), 0)

    def stop(self):
        self.stopping.set()
        self.listener.close()
        self.worker.join(timeout=2)


def wait_for(description, probe, services, timeout=120):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        for service in services:
            if service.poll() is not None:
                raise RuntimeError(f"Service stopped with status {service.returncode}: {service.args[0]}")
        try:
            result = probe()
            if result:
                return result
        except (URLError, FileNotFoundError, TimeoutError, json.JSONDecodeError):
            pass
        sleep(0.25)
    raise TimeoutError(description)


def stop(process):
    if process.poll() is None:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def start(stack, log, command, env=None):
    with log.open("ab") as stream:
        process = subprocess.Popen(command, stdout=stream, stderr=subprocess.STDOUT, env=env)
    stack.callback(stop, process)
    return process


def start_node(stack, run_dir, binary, name, provider_endpoint, network_id):
    data_dir = run_dir / name
    data_dir.mkdir(exist_ok=True)
    (data_dir / "config-node.toml").write_text(
        f'[node]\npreconfigured_peers = []\nfastcoin_bitcoin_network_id = "{network_id}"\nfastcoin_bitcoin_spv_servers = [{json.dumps(provider_endpoint) if provider_endpoint else ""}]\n'
    )
    runtime = data_dir / "runtime.json"
    env = os.environ.copy()
    if sys.platform == "darwin":
        env["NANO_IO_THREADS"] = "1"
    process = start(stack, run_dir / f"{name}.log", [
        binary, "--daemon", "--network", "fastcoin-dev", "--data_path", data_dir,
        "--runtime_info_file", runtime, "--enable_rpc",
        "--rpcconfig", "port=0", "--rpcconfig", "enable_control=true",
        "--config", "node.peering_port=0", "node.enable_upnp=false",
        "node.allow_local_peers=true", "node.enable_voting=true", "node.fastcoin_bitcoin_enabled=true",
        "node.bootstrap.topo_scan.consideration_count=1",
        "node.fastcoin_bitcoin_sync_interval_seconds=1",
        f"node.fastcoin_bitcoin_required_confirmations={MATURITY}",
    ], env=env)
    info = wait_for(f"{name} runtime info", lambda: json.loads(runtime.read_text()), [process])
    url = f'http://[::1]:{info["rpc_port"]}'
    wait_for(f"{name} RPC", lambda: http_json(url, {"action": "version"}).get("node_vendor"), [process])

    def rpc(action, **params):
        return http_json(url, {"action": action, **params})

    return process, rpc, info["peering_port"]


def checked(response, field):
    if field not in response:
        raise AssertionError(f"Missing {field}: {response}")
    return response[field]


def compact_size(value):
    if value < 0xfd:
        return bytes([value])
    if value <= 0xffff:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xffffffff:
        return b"\xfe" + value.to_bytes(4, "little")
    return b"\xff" + value.to_bytes(8, "little")


def raw_transaction(previous_txid, previous_vout, outputs):
    raw = bytearray(struct.pack("<i", 2))
    raw.extend(compact_size(1))
    raw.extend(bytes.fromhex(previous_txid)[::-1])
    raw.extend(struct.pack("<I", previous_vout))
    raw.extend(b"\x00\xff\xff\xff\xff")  # empty scriptSig, final sequence
    raw.extend(compact_size(len(outputs)))
    for value_sats, script in outputs:
        raw.extend(struct.pack("<Q", value_sats))
        raw.extend(compact_size(len(script)))
        raw.extend(script)
    raw.extend(struct.pack("<I", 0))  # locktime
    return raw.hex()


def create_op_return_burn(cli, miner, account_public_key):
    burn_sats = 75_000
    fee_sats = 1_000
    funding_address = cli("getnewaddress")
    funding_txid = cli("sendtoaddress", funding_address, "0.0011")
    cli("generatetoaddress", 1, miner)
    funding_utxo = next(
        item for item in json.loads(cli("listunspent"))
        if item["txid"] == funding_txid and item.get("address") == funding_address
    )
    input_sats = int(Decimal(str(funding_utxo["amount"])) * 100_000_000)
    change_sats = input_sats - burn_sats - fee_sats
    if change_sats <= 0:
        raise AssertionError("OP_RETURN test funding does not cover the burn and fee")

    op_return = b"\x6a\x20" + bytes.fromhex(account_public_key)
    change_script = bitcoin.address_to_script(cli("getnewaddress"), net=constants.BitcoinRegtest)
    unsigned = raw_transaction(funding_txid, funding_utxo["vout"], [
        (burn_sats, op_return),
        (change_sats, change_script),
    ])
    signed = json.loads(cli("signrawtransactionwithwallet", unsigned))
    if not signed.get("complete"):
        raise AssertionError(f"Bitcoin Core did not fully sign the OP_RETURN test transaction: {signed}")
    max_burn_btc = str(Decimal(burn_sats) / Decimal(100_000_000))
    txid = cli("sendrawtransaction", signed["hex"], "0.10", max_burn_btc)
    block_hash = json.loads(cli("generatetoaddress", 1, miner))[0]
    return txid, block_hash, burn_sats


def create_mixed_burn(cli, miner, account_public_key):
    op_return_sats = 75_000
    p2wsh_sats = 60_000
    fee_sats = 1_000
    funding_address = cli("getnewaddress")
    funding_txid = cli("sendtoaddress", funding_address, "0.002")
    cli("generatetoaddress", 1, miner)
    funding_utxo = next(
        item for item in json.loads(cli("listunspent"))
        if item["txid"] == funding_txid and item.get("address") == funding_address
    )
    input_sats = int(Decimal(str(funding_utxo["amount"])) * 100_000_000)
    change_sats = input_sats - op_return_sats - p2wsh_sats - fee_sats
    if change_sats <= 0:
        raise AssertionError("Mixed-script test funding does not cover both burns and fee")

    account_key = bytes.fromhex(account_public_key)
    op_return = b"\x6a\x20" + account_key
    p2wsh_address = bitcoin.hash_to_segwit_addr(account_key, 0, net=constants.BitcoinRegtest)
    p2wsh = bitcoin.address_to_script(p2wsh_address, net=constants.BitcoinRegtest)
    change_script = bitcoin.address_to_script(cli("getnewaddress"), net=constants.BitcoinRegtest)
    unsigned = raw_transaction(funding_txid, funding_utxo["vout"], [
        (op_return_sats, op_return),
        (p2wsh_sats, p2wsh),
        (change_sats, change_script),
    ])
    signed = json.loads(cli("signrawtransactionwithwallet", unsigned))
    if not signed.get("complete"):
        raise AssertionError(f"Bitcoin Core did not fully sign the mixed-script test transaction: {signed}")
    burn_btc = str(Decimal(op_return_sats + p2wsh_sats) / Decimal(100_000_000))
    txid = cli("sendrawtransaction", signed["hex"], "0.10", burn_btc)
    block_hash = json.loads(cli("generatetoaddress", 1, miner))[0]
    return txid, block_hash, op_return_sats, p2wsh_sats


def run(args, run_dir):
    network_id = token_hex(32)
    with ExitStack() as stack:
        bitcoin_dir = run_dir / "bitcoin"
        bitcoin_dir.mkdir()
        rpc_port, p2p_port = free_port(), free_port()
        bitcoin_options = ["-regtest", f"-datadir={bitcoin_dir}", f"-rpcport={rpc_port}"]
        core = start(stack, run_dir / "bitcoind.log", [
            args.bitcoind, *bitcoin_options, f"-port={p2p_port}", "-server", "-listen=1",
            "-bind=127.0.0.1", "-txindex=1", "-fallbackfee=0.0002",
        ])

        def cli(*command):
            return subprocess.check_output(
                [args.bitcoin_cli, *bitcoin_options, "-rpcclienttimeout=60", *map(str, command)],
                text=True, timeout=75,
            ).strip()

        cli("-rpcwait", "-rpcwaittimeout=20", "getblockchaininfo")
        cli("createwallet", "claims")
        miner = cli("getnewaddress")
        cli("generatetoaddress", 101, miner)

        electrs_port = free_port()
        electrs = start(stack, run_dir / "electrs.log", [
            args.electrs, "--network", "regtest", "--daemon-dir", bitcoin_dir,
            "--daemon-rpc-addr", f"127.0.0.1:{rpc_port}", "--daemon-p2p-addr", f"127.0.0.1:{p2p_port}",
            "--electrum-rpc-addr", f"127.0.0.1:{electrs_port}", "--db-dir", run_dir / "electrs",
            "--skip-block-download-wait",
        ])
        electrum_proxy = CountingElectrumProxy("127.0.0.1", electrs_port)
        stack.callback(electrum_proxy.stop)
        provider_endpoint = f"127.0.0.1:{electrum_proxy.port}"
        node, rpc, peering_port = start_node(stack, run_dir, args.node, "node", provider_endpoint, network_id)

        def assert_raw_transaction_fetched(txid):
            count = electrum_proxy.raw_transaction_get_count(txid)
            # Claim verification and account-history discovery can race and both
            # request the same raw transaction. The integration contract is that
            # the txid is fetched, not that those independent paths share a request.
            assert count >= 1, f"expected a raw Electrum fetch for {txid}, got {count}"

        account = rpc("key_create")
        wallet = checked(rpc("wallet_create"), "wallet")
        assert checked(rpc("wallet_add", wallet=wallet, key=account["private"], work=False), "account") == account["account"]
        address = bitcoin.hash_to_segwit_addr(bytes.fromhex(account["public"]), 0, net=constants.BitcoinRegtest)
        txid = cli("sendtoaddress", address, "0.001")
        burn_block = json.loads(cli("generatetoaddress", 1, miner))[0]

        amount = str(100_000 * 10**22)
        claim = rpc("block_create", type="state", key=account["private"], previous="0" * 64,
                    representative=account["account"], balance=amount, link=txid, json_block=True)
        block = checked(claim, "block")
        claim_hash = claim["hash"]
        services = [core, electrs, node]
        queued = rpc("process", json_block=True, block=block)
        assert queued.get("hash") == claim_hash and queued.get("status") == "fastcoin_deferred", queued
        assert "error" in rpc("block_info", hash=claim_hash)
        assert "error" in rpc("block_confirm", hash=claim_hash)
        cli("generatetoaddress", MATURITY - 1, miner)
        wait_for("admission after maturity", lambda: rpc("block_info", hash=claim_hash).get("balance") == amount, services)
        assert_raw_transaction_fetched(txid)
        checked(rpc("block_confirm", hash=claim_hash), "started")
        wait_for("representative cementing", lambda: rpc("block_info", hash=claim_hash).get("confirmed") == "true", services)

        op_return_txid, op_return_block, op_return_sats = create_op_return_burn(
            cli, miner, account["public"]
        )
        op_return_amount = str((100_000 + op_return_sats) * 10**22)
        op_return_claim = rpc(
            "block_create", type="state", key=account["private"], previous=claim_hash,
            representative=account["account"], balance=op_return_amount,
            link=op_return_txid, json_block=True,
        )
        op_return_block_data = checked(op_return_claim, "block")
        op_return_claim_hash = op_return_claim["hash"]
        queued = rpc("process", json_block=True, block=op_return_block_data)
        assert queued.get("hash") == op_return_claim_hash and queued.get("status") == "fastcoin_deferred", queued
        assert "error" in rpc("block_info", hash=op_return_claim_hash)
        cli("generatetoaddress", MATURITY - 1, miner)
        wait_for(
            "OP_RETURN claim credited",
            lambda: rpc("block_info", hash=op_return_claim_hash).get("balance") == op_return_amount,
            services,
        )
        assert_raw_transaction_fetched(op_return_txid)
        checked(rpc("block_confirm", hash=op_return_claim_hash), "started")
        wait_for(
            "OP_RETURN claim cemented",
            lambda: rpc("block_info", hash=op_return_claim_hash).get("confirmed") == "true",
            services,
        )

        mixed_txid, mixed_block, mixed_op_return_sats, mixed_p2wsh_sats = create_mixed_burn(
            cli, miner, account["public"]
        )
        mixed_sats = mixed_op_return_sats + mixed_p2wsh_sats
        mixed_amount = str((100_000 + op_return_sats + mixed_sats) * 10**22)
        mixed_claim = rpc(
            "block_create", type="state", key=account["private"], previous=op_return_claim_hash,
            representative=account["account"], balance=mixed_amount,
            link=mixed_txid, json_block=True,
        )
        mixed_claim_hash = mixed_claim["hash"]
        mixed_block_data = checked(mixed_claim, "block")
        mixed_queued = rpc("process", json_block=True, block=mixed_block_data)
        assert mixed_queued.get("hash") == mixed_claim_hash and mixed_queued.get("status") == "fastcoin_deferred", mixed_queued
        assert "error" in rpc("block_info", hash=mixed_claim_hash)
        cli("generatetoaddress", MATURITY - 1, miner)
        wait_for(
            "combined OP_RETURN and P2WSH value credited",
            lambda: rpc("block_info", hash=mixed_claim_hash).get("balance") == mixed_amount,
            services,
        )
        assert_raw_transaction_fetched(mixed_txid)
        checked(rpc("block_confirm", hash=mixed_claim_hash), "started")
        wait_for(
            "combined claim cemented",
            lambda: rpc("block_info", hash=mixed_claim_hash).get("confirmed") == "true",
            services,
        )

        wrong_account = rpc("key_create")
        unmatched_txid, _, unmatched_sats = create_op_return_burn(
            cli, miner, wrong_account["public"]
        )
        unmatched_claim = rpc(
            "block_create", type="state", key=account["private"], previous=mixed_claim_hash,
            representative=account["account"], balance=str((100_000 + op_return_sats + mixed_sats + unmatched_sats) * 10**22),
            link=unmatched_txid, json_block=True,
        )
        unmatched_result = rpc("process", json_block=True, block=checked(unmatched_claim, "block"))
        if unmatched_result.get("status") == "fastcoin_deferred":
            unmatched_result = wait_for(
                "reject claim for mismatched burn key",
                lambda: (result if (result := rpc("process", json_block=True, block=unmatched_claim["block"])).get("error") == "Unreceivable" else None),
                services,
            )
        assert unmatched_result.get("error") == "Unreceivable", unmatched_result
        assert_raw_transaction_fetched(unmatched_txid)
        assert "error" in rpc("block_info", hash=unmatched_claim["hash"])

        peer, peer_rpc, _ = start_node(stack, run_dir, args.node, "peer", None, network_id)
        checked(peer_rpc("keepalive", address="::1", port=str(peering_port)), "started")
        wait_for(
            "fresh peer replay of P2WSH, OP_RETURN, and mixed claims",
            lambda: peer_rpc("block_info", hash=mixed_claim_hash).get("balance") == mixed_amount,
            [node, peer, electrs, core],
        )
        stop(peer)

        stop(node)
        assert node.returncode == 0, node.returncode
        restarted, restarted_rpc, _ = start_node(stack, run_dir, args.node, "node", provider_endpoint, network_id)
        assert restarted.poll() is None
        assert checked(restarted_rpc("block_info", hash=claim_hash), "confirmed") == "true"
        assert checked(restarted_rpc("block_info", hash=op_return_claim_hash), "confirmed") == "true"
        assert checked(restarted_rpc("block_info", hash=mixed_claim_hash), "confirmed") == "true"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("node", type=lambda path: Path(path).resolve())
    parser.add_argument("--bitcoind", default="bitcoind")
    parser.add_argument("--bitcoin-cli", default="bitcoin-cli")
    parser.add_argument("--electrs", default="electrs")
    args = parser.parse_args()
    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    run_dir = Path(mkdtemp(prefix="claim-regtest-", dir=build))
    print(f"Regtest data and logs in {run_dir}", flush=True)
    run(args, run_dir)
    print("P2WSH, OP_RETURN, and mixed claims matured, credited, replayed, and retained after restart")


if __name__ == "__main__":
    main()
