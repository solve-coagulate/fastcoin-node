#!/usr/bin/env python3
"""Exercise a Fastcoin claim using Bitcoin Core, electrs, and pinned Electrum."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
from secrets import token_hex
import signal
import socket
import subprocess
import sys
from tempfile import mkdtemp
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


def start_verifier(stack, run_dir, name, electrs_port):
    port = free_port()
    process = start(stack, run_dir / f"{name}.log", [
        sys.executable, ROOT / "tools/fastcoin_electrum_verifier.py", "--network", "regtest",
        "--maturity", str(MATURITY), "--port", str(port), "--data-dir", run_dir / name,
        "--max-watched-addresses", "1",
    ], env={**os.environ, "FASTCOIN_ELECTRUM_SERVER": f"127.0.0.1:{electrs_port}:t"})
    return process, f"http://127.0.0.1:{port}"


def start_node(stack, run_dir, binary, name, verifier_url, network_id):
    data_dir = run_dir / name
    data_dir.mkdir(exist_ok=True)
    (data_dir / "config-node.toml").write_text(
        f'[node]\npreconfigured_peers = []\nfastcoin_bitcoin_network_id = "{network_id}"\n'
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
        f'node.fastcoin_bitcoin_verifier_port="{verifier_url.rsplit(":", 1)[1]}"',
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
        verifier, url = start_verifier(stack, run_dir, "verifier", electrs_port)

        def status(endpoint):
            result = http_json(endpoint + "/v1/status")
            assert result["watched_addresses"] == 0, result
            return result["bitcoin_view_available"]

        wait_for("Bitcoin headers", lambda: status(url), [core, electrs, verifier])
        node, rpc, peering_port = start_node(stack, run_dir, args.node, "node", url, network_id)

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
        deposit_path = f'/v1/deposit/{txid}/{account["public"]}'

        def confirmed_depth(endpoint, depth):
            verdict = http_json(endpoint + deposit_path)
            if verdict["confirmations"] != depth:
                return False
            assert verdict["verified_inclusion"] is True, verdict
            assert verdict["mature"] == (depth >= MATURITY), verdict
            assert verdict["total_sats"] == 100_000, verdict
            assert verdict["inclusion_block_hash"] == burn_block, verdict
            return status(endpoint)

        services = [core, electrs, verifier, node]
        wait_for("verified immature burn", lambda: confirmed_depth(url, 1), services)
        queued = rpc("process", json_block=True, block=block)
        assert queued.get("hash") == claim_hash and queued.get("status") == "fastcoin_deferred", queued
        assert "error" in rpc("block_info", hash=claim_hash)
        assert "error" in rpc("block_confirm", hash=claim_hash)
        cli("generatetoaddress", MATURITY - 1, miner)
        wait_for("verified mature burn", lambda: confirmed_depth(url, MATURITY), services)
        wait_for("admission after maturity", lambda: rpc("block_info", hash=claim_hash).get("balance") == amount, services)
        checked(rpc("block_confirm", hash=claim_hash), "started")
        wait_for("representative cementing", lambda: rpc("block_info", hash=claim_hash).get("confirmed") == "true", services)

        fresh_verifier, fresh_url = start_verifier(stack, run_dir, "fresh-verifier", electrs_port)
        wait_for("fresh Bitcoin verifier", lambda: status(fresh_url), [core, electrs, fresh_verifier])
        peer, peer_rpc, _ = start_node(stack, run_dir, args.node, "peer", fresh_url, network_id)
        checked(peer_rpc("keepalive", address="::1", port=str(peering_port)), "started")
        wait_for("fresh peer replay", lambda: peer_rpc("block_info", hash=claim_hash).get("balance") == amount,
                 [node, peer, fresh_verifier, electrs, core])
        assert status(fresh_url)
        wallet_path = f'/v1/account/{account["public"]}/deposits'

        def wallet_found_deposit():
            page = http_json(fresh_url + wallet_path)
            return any(deposit["txid"] == txid and deposit["mature"] for deposit in page["deposits"])

        wait_for("wallet deposit discovery", wallet_found_deposit, [fresh_verifier, electrs, core])
        assert http_json(fresh_url + "/v1/status")["watched_addresses"] == 1
        stop(peer)
        stop(fresh_verifier)

        stop(node)
        assert node.returncode == 0, node.returncode
        stop(verifier)
        restarted, restarted_rpc, _ = start_node(stack, run_dir, args.node, "node", url, network_id)
        assert restarted.poll() is None
        assert checked(restarted_rpc("block_info", hash=claim_hash), "confirmed") == "true"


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
    print("Watch-free claim admitted, cemented, replayed, and retained after restart")


if __name__ == "__main__":
    main()
