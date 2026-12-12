#!/usr/bin/env python3
"""Exercise both trader directions with real isolated Bitcoin and FAST transactions."""

import json
import os
from contextlib import ExitStack
from pathlib import Path
from secrets import token_hex
import subprocess
from tempfile import mkdtemp

from fastcoin_claim_regtest import (
    ROOT, bitcoin, checked, constants, free_port, http_json, start, start_node,
    stop, wait_for,
)

DEPS = ROOT / "build" / "dependencies"
WALLET = ROOT / "trading-wallet"
NODE = os.environ.get("FASTCOIN_TEST_NODE", str(ROOT / "build" / "claim-node" / "nano_node"))
RAW = 10 ** 22


def run(run_dir):
    with ExitStack() as stack:
        core_dir = run_dir / "bitcoin"
        core_dir.mkdir()
        rpc_port, p2p_port, electrum_port, bridge_port, witness_port, trader_port = [free_port() for _ in range(6)]
        core_options = ["-regtest", f"-datadir={core_dir}", f"-rpcport={rpc_port}"]
        core = start(stack, run_dir / "core.log", [
            DEPS / "bitcoin-29.0/bin/bitcoind", *core_options, f"-port={p2p_port}",
            "-fallbackfee=0.00001", "-txindex=1", "-bind=127.0.0.1",
        ])

        def cli(*args):
            return subprocess.check_output(
                [DEPS / "bitcoin-29.0/bin/bitcoin-cli", *core_options, *map(str, args)],
                text=True, timeout=45).strip()

        cli("-rpcwait", "-rpcwaittimeout=20", "getblockchaininfo")
        cli("createwallet", "regtest-user")
        miner = cli("getnewaddress")

        def mine(count=1):
            return json.loads(cli("generatetoaddress", count, miner))

        mine(101)
        electrs = start(stack, run_dir / "electrs.log", [
            DEPS / "electrs/bin/electrs", "--network", "regtest", "--daemon-dir", core_dir,
            "--daemon-rpc-addr", f"127.0.0.1:{rpc_port}", "--daemon-p2p-addr", f"127.0.0.1:{p2p_port}",
            "--electrum-rpc-addr", f"127.0.0.1:{electrum_port}", "--db-dir", run_dir / "electrs",
            "--skip-block-download-wait",
        ])
        provider_endpoint = f"127.0.0.1:{electrum_port}"
        node, fast, _ = start_node(stack, run_dir, NODE, "fast", provider_endpoint, token_hex(32))
        services = [core, electrs, node]
        fast_wallet = checked(fast("wallet_create"), "wallet")
        user_wallet = checked(fast("wallet_create"), "wallet")
        account = fast("key_create")
        user = checked(fast("wallet_add", wallet=user_wallet, key=account["private"], work=False), "account")
        treasury = checked(fast("account_create", wallet=fast_wallet, work=False), "account")
        recipient = checked(fast("account_create", wallet=user_wallet, work=False), "account")

        burn = bitcoin.hash_to_segwit_addr(bytes.fromhex(account["public"]), 0, net=constants.BitcoinRegtest)
        burn_tx = cli("sendtoaddress", burn, "0.02000000")
        mine(6)
        claim = fast("block_create", type="state", key=account["private"], previous="0" * 64,
                     representative=user, balance=str(2_000_000 * RAW), link=burn_tx, json_block=True)
        assert "hash" in fast("process", json_block=True, block=claim["block"])
        fast("block_confirm", hash=claim["hash"])

        def confirmed(hash):
            return fast("block_info", hash=hash).get("confirmed") == "true"

        wait_for("FAST claim cementing", lambda: confirmed(claim["hash"]), services)
        assert fast("wallet_representative_set", wallet=fast_wallet, representative=user, update_existing_accounts=False) == {"set": "1"}
        funding = checked(fast("send", wallet=user_wallet, source=user, destination=treasury, amount=str(500_000 * RAW)), "block")
        fast("block_confirm", hash=funding)
        wait_for("FAST treasury received", lambda: fast("account_info", account=treasury, include_confirmed=True).get("confirmed_balance") == str(500_000 * RAW), services)

        token = run_dir / "bridge.token"
        token.write_text(token_hex(32))
        token.chmod(0o600)
        bridge = start(stack, run_dir / "bridge.log", [
            DEPS / "electrum-venv/bin/python", WALLET / "service/electrum_bridge.py",
            "--network", "regtest", "--data-dir", run_dir / "electrum", "--port", str(bridge_port),
            "--token-file", token, "--wallet", run_dir / "bitcoin-trader.wallet", "--create-wallet",
        ], env={**os.environ, "FASTCOIN_ELECTRUM_SERVER": f"127.0.0.1:{electrum_port}:t"})
        services.append(bridge)
        bridge_url = f"http://127.0.0.1:{bridge_port}"
        wait_for("Electrum SPV header sync", lambda: http_json(bridge_url + "/v1/status")["bitcoin_view_available"], services)

        import urllib.request
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def bitcoin_call(method):
            request = urllib.request.Request(bridge_url + "/trade",
                data=json.dumps({"method": method}).encode(),
                headers={"Authorization": "Bearer " + token.read_text(), "Content-Type": "application/json"})
            try:
                with opener.open(request, timeout=35) as result:
                    return json.load(result)["result"]
            except urllib.error.HTTPError as error:
                if error.status == 503:
                    return None
                raise

        trader_address = bitcoin_call("new_address")
        assert trader_address
        cli("sendtoaddress", trader_address, "0.01000000")
        mine()
        wait_for("Electrum trader funded", lambda: bitcoin_call("balance") == "1000000", services)

        tool = ["node", WALLET / "service/trader.mjs"]
        key = run_dir / "trader.pem"
        observer_key = run_dir / "witness.pem"
        trader = subprocess.check_output([*tool, "keygen", key], text=True).strip()
        witness = subprocess.check_output([*tool, "keygen", observer_key], text=True).strip()
        # The helper binds the FAST RPC on IPv6 and records that selected port.
        node_rpc = json.loads((run_dir / "fast/runtime.json").read_text())["rpc_port"]
        witness_url = f"http://127.0.0.1:{witness_port}"
        trader_url = f"http://127.0.0.1:{trader_port}"
        base = {"network": "regtest", "bitcoin": {"url": bridge_url, "token": str(token), "confirmations": 1},
                "fastcoin": {"url": f"http://[::1]:{node_rpc}", "wallet": fast_wallet, "treasury": treasury}}
        configs = {
            "witness": {**base, "key": str(observer_key), "database": "witness.sqlite",
                        "trader": trader, "port": witness_port, "allowedOrigins": ["https://wallet.test"]},
            "trader": {**base, "key": str(key), "database": "trader.sqlite", "witness": witness,
                       "witnessUrl": witness_url, "port": trader_port, "pollMs": 500,
                       "allowedOrigins": ["https://wallet.test"], "maxClientActive": 1},
            "audit": {**base, "trader": trader, "witness": witness, "traderUrl": trader_url, "witnessUrl": witness_url},
        }
        for name, config in configs.items():
            (run_dir / f"{name}.json").write_text(json.dumps(config))
        service_by_role = {}
        for role, endpoint in [("witness", witness_url), ("trader", trader_url)]:
            service = start(stack, run_dir / f"{role}.log", [*tool, role, run_dir / f"{role}.json"])
            service_by_role[role] = service
            services.append(service)
            wait_for(f"{role} ready", lambda: http_json(endpoint + "/api/info"), services)

        page_request = urllib.request.Request(trader_url + "/live.mjs", headers={"Origin": "https://wallet.test"})
        with opener.open(page_request, timeout=10) as response:
            assert response.headers.get("Access-Control-Allow-Origin") == "https://wallet.test"
            assert "quoteResponseMatchesAudited" in response.read().decode()
        try:
            opener.open(urllib.request.Request(trader_url + "/live.mjs", headers={"Origin": "https://untrusted.test"}), timeout=10)
            raise AssertionError("Unlisted browser origin reached the wallet UI")
        except urllib.error.HTTPError as error:
            assert error.code == 403

        log_path = f"/api/traders/{trader}/log"

        def logged(id, event):
            return next((row["record"] for row in http_json(witness_url + log_path)["entries"]
                         if row["record"]["order"] == id and row["record"]["type"] == event), None)

        first = http_json(trader_url + "/api/quote", {"from": "BTC", "units": "25000", "payoutAddress": recipient})["record"]
        try:
            http_json(trader_url + "/api/quote", {"from": "BTC", "units": "25000", "payoutAddress": recipient})
            raise AssertionError("A client exceeded its unpaid-quote limit")
        except urllib.error.HTTPError as error:
            assert error.code == 400
        deposit = cli("sendtoaddress", first["data"][3], "0.00025000")
        mine()
        found = wait_for("BTC deposit witnessed", lambda: logged(first["order"], "deposit"), services)
        assert found["data"][0] == deposit
        paid = wait_for("FAST payout witnessed", lambda: logged(first["order"], "payout"), services)
        assert confirmed(paid["data"][0])
        print("BTC → FAST settled and witnessed", flush=True)

        payout_addr = cli("getnewaddress")
        second = http_json(trader_url + "/api/quote", {"from": "FAST", "units": "30000", "payoutAddress": payout_addr})["record"]
        incoming = checked(fast("send", wallet=user_wallet, source=user, destination=second["data"][3], amount=str(30_000 * RAW)), "block")
        fast("block_confirm", hash=incoming)
        assert wait_for("FAST deposit witnessed", lambda: logged(second["order"], "deposit"), services)["data"][0] == incoming.lower()
        pending_btc = wait_for("BTC payout broadcast", lambda: json.loads(cli("getrawmempool")), services)
        trader_service = service_by_role["trader"]
        stop(trader_service)
        services.remove(trader_service)
        trader_service = start(stack, run_dir / "trader.log", [*tool, "trader", run_dir / "trader.json"])
        services.append(trader_service)
        wait_for("restarted trader ready", lambda: http_json(trader_url + "/api/info"), services)
        assert json.loads(cli("getrawmempool")) == pending_btc
        mine()
        wait_for("BTC payout witnessed", lambda: logged(second["order"], "payout"), services)
        print("FAST → BTC settled and witnessed", flush=True)

        audit_path = run_dir / "audit.json"
        config = configs["audit"]
        config["checkpoint"] = {"seq": first["seq"], "hash": first["hash"]}
        audit_path.write_text(json.dumps(config))
        audit = json.loads(subprocess.check_output([*tool, "audit", audit_path], text=True, timeout=120))
        assert [row["status"] for row in audit["orders"]] == ["paid", "paid"], audit
        assert audit["bitcoinHistoryComplete"] is False
        assert audit["checkpoint"]["seq"] == 6
        assert audit["traderLogCompared"]
        stop(trader_service)
        offline = json.loads(subprocess.check_output([*tool, "audit", audit_path], text=True, timeout=120))
        assert not offline["traderLogCompared"]
        assert offline["orders"] == audit["orders"]
        print("Public-key audit replayed both chains and the saved checkpoint", flush=True)


if __name__ == "__main__":
    location = Path(mkdtemp(prefix="trader-regtest-", dir=ROOT / "build")).resolve()
    print(location, flush=True)
    run(location)
