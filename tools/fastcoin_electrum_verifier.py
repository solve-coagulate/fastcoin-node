#!/usr/bin/env python3
"""Loopback Bitcoin verifier backed by Electrum SPV.

Run with the repository-local Electrum environment via
``tools/run_fastcoin_electrum_verifier.sh``.  Electrum owns server connections,
address subscriptions, header validation, transaction download, and Merkle SPV.
Node claims use one-shot transaction and proof lookups. Wallet deposit discovery
uses a separate watch list.
"""

from __future__ import annotations

import argparse
import faulthandler
import signal
import asyncio
from collections import OrderedDict
from concurrent.futures import Future
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

from aiorpcx.jsonrpc import CodeMessageError


ROOT = Path(__file__).resolve().parents[1]
ELECTRUM_SOURCE = ROOT / "upstream" / "electrum"
if str(ELECTRUM_SOURCE) not in sys.path:
    sys.path.insert(0, str(ELECTRUM_SOURCE))

from electrum import bitcoin, constants, util  # noqa: E402
from electrum.address_synchronizer import TX_HEIGHT_LOCAL  # noqa: E402
from electrum.blockchain import hash_header  # noqa: E402
from electrum.interface import ServerAddr  # noqa: E402
from electrum.network import Network  # noqa: E402
from electrum.simple_config import SimpleConfig  # noqa: E402
from electrum.storage import WalletStorage  # noqa: E402
from electrum.transaction import Transaction  # noqa: E402
from electrum.verifier import MerkleVerificationFailure, verify_tx_is_in_block  # noqa: E402
from electrum.wallet import Imported_Wallet  # noqa: E402
from electrum.wallet_db import WalletDB  # noqa: E402


TXID_RE = re.compile(r"^[0-9a-fA-F]{64}$")
PUBKEY_RE = re.compile(r"^[0-9a-fA-F]{64}$")
REVISION_RE = re.compile(r"^[0-9a-f]{32}:[0-9]{1,20}$")
LOOPBACK_HOST_RE = re.compile(r"^(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?$", re.IGNORECASE)
# Bound persistent subscriptions used for wallet deposit discovery.
MAX_WATCHED_ADDRESSES = 10_000
# A serialized transaction cannot exceed Bitcoin's 4,000,000-weight-unit block bound.
MAX_BITCOIN_TX_HEX_CHARS = 2 * 4_000_000
# Operational availability bounds, never an invalid-claim verdict. Preflight
# before Electrum's whole-history accessor, which computes a height per tx.
MAX_ACCOUNT_HISTORY_ROWS = 10_000
MAX_HISTORY_SCANNED_PER_PAGE = 64
MAX_CACHED_CLAIMS = 1024
MAX_CACHED_CLAIM_OUTPUTS = 256


class WatchCapacityError(RuntimeError):
    """New subscriptions are unavailable; existing wallet history is preserved."""


class HistoryCapacityError(RuntimeError):
    """History exceeds this service's work bound; callers must defer/retry."""


class VerboseTransactionUnsupported(RuntimeError):
    """The selected Electrum server cannot provide verbose transactions."""


class ViewRevision:
    """Publish a restart-scoped cursor to independently polling clients."""

    def __init__(self):
        self._instance = uuid4().hex
        self._generation = 0
        self._view = None
        self._condition = threading.Condition()

    def _token(self) -> str:
        return f"{self._instance}:{self._generation}"

    def _advance(self):
        self._generation += 1
        self._condition.notify_all()

    def observe(self, view: tuple) -> str:
        with self._condition:
            if view != self._view:
                self._view = view
                self._advance()
            return self._token()

    def changed(self):
        with self._condition:
            self._advance()

    def wait(self, since: str, timeout: int) -> dict:
        with self._condition:
            changed = self._condition.wait_for(lambda: since != self._token(), timeout)
            return {"event": "wallet_changed" if changed else "timeout", "view_revision": self._token()}


class Verifier:
    max_watched_addresses = MAX_WATCHED_ADDRESSES

    def __init__(self, data_dir: Path, network_name: str, maturity: int,
                 max_watched_addresses: int = MAX_WATCHED_ADDRESSES):
        if network_name not in {"testnet4", "testnet", "regtest", "mainnet"}:
            raise ValueError("unsupported Bitcoin network")
        if not 1 <= maturity <= 100_000:
            raise ValueError("maturity must be between 1 and 100000 confirmations")
        if not 1 <= max_watched_addresses <= 100_000:
            raise ValueError("watch capacity must be between 1 and 100000 addresses")
        self.data_dir = data_dir.resolve()
        self.network_name = network_name
        self.maturity = maturity
        self.max_watched_addresses = max_watched_addresses
        self.revision = ViewRevision()
        self._claim_proofs: OrderedDict[tuple[str, bytes], tuple[int, str, list[dict]]] = OrderedDict()
        self._loop, self._loop_stop_future, self._loop_thread = util.create_and_start_event_loop()
        server = os.environ.get("FASTCOIN_ELECTRUM_SERVER", "")
        options = {
            "electrum_path": str(self.data_dir),
            # Use Electrum's normal multi-server mode: one server supplies
            # wallet history while other peers provide independent header
            # views for lag/fork detection. A configured server is only the
            # initial peer; Electrum still manages the peer connections.
            "auto_connect": True,
            "oneserver": False,
            # A saved Electrum config must not disable transaction inclusion
            # proofs for Fastcoin claims.
            "skipmerklecheck": False,
            # Empty means choose from Electrum's built-in server list. This
            # also prevents an old saved single-server setting being reused.
            "server": str(ServerAddr.from_str(server)) if server else "",
        }
        for chain in constants.NETS_LIST:
            options[chain.config_key()] = chain.NET_NAME == network_name
        self.config = SimpleConfig(options)
        self.config.get_selected_chain().set_as_network()
        if self.config.get_selected_chain().NET_NAME != network_name:
            raise ValueError("Electrum selected a different Bitcoin network")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        wallet_path = self.config.electrum_path() + "/fastcoin-watch-only"
        storage = WalletStorage(wallet_path, allow_partial_writes=False)
        if storage.file_exists():
            db = WalletDB(storage.read(), storage=storage, upgrade=True)
        else:
            db = WalletDB("", storage=storage, upgrade=True)
            db.put("wallet_type", "imported")
            db.put("genesis_blockhash", constants.net.GENESIS)
            db.set_keystore_encryption(False)
        self.wallet = Imported_Wallet(db, config=self.config)
        self.watched = set(self.wallet.get_addresses())
        self.network = Network(self.config)
        self.wallet.start_network(self.network)
        self.network.start()
        util.register_callback(self._on_wallet_update, [
            "adb_tx_height_changed", "adb_added_tx", "adb_removed_tx", "adb_set_up_to_date",
            "adb_added_verified_tx", "adb_removed_verified_tx",
        ])
        util.register_callback(self._on_chain_update, ["blockchain_updated", "network_updated"])
        self.wallet.save_db()

    def call(self, method: str, *args, timeout: float = 8, **kwargs):
        """Keep complete Electrum reads/writes on its owner loop, not HTTP threads.

        Header-chain swaps change parent relationships under locks. Reading
        those relationships concurrently from HTTP workers can invert the
        chain lock order. Queueing the whole operation also keeps wallet reads
        consistent with Electrum's callbacks. Events polling stays outside.
        """
        if method == "deposit":
            return self.deposit(*args, timeout=timeout, **kwargs)
        operation = getattr(self, method)
        if threading.current_thread() is self._loop_thread:
            return operation(*args, **kwargs)
        future = Future()

        def invoke():
            if not future.set_running_or_notify_cancel():
                return
            try:
                future.set_result(operation(*args, **kwargs))
            except BaseException as exc:
                future.set_exception(exc)

        self._loop.call_soon_threadsafe(invoke)
        try:
            return future.result(timeout=timeout)
        except TimeoutError:
            future.cancel()  # A queued callback should not run after its caller times out.
            raise

    def _on_wallet_update(self, *args) -> None:
        if args and args[0] is self.wallet.adb:
            self.revision.changed()

    def _on_chain_update(self, *args) -> None:
        self.view_revision()

    def derive_address(self, account_public_key: str) -> tuple[str, bytes]:
        if not isinstance(account_public_key, str) or not PUBKEY_RE.fullmatch(account_public_key):
            raise ValueError("account_public_key must be 32-byte hex")
        program = bytes.fromhex(account_public_key)
        address = bitcoin.hash_to_segwit_addr(program, 0, net=constants.net)
        script = bitcoin.address_to_script(address, net=constants.net)
        if script != b"\x00\x20" + program:
            raise ValueError("derived address did not produce the selected Fastcoin script")
        return address, script

    def _register_account(self, account_public_key: str) -> tuple[str, bytes]:
        address, script = self.derive_address(account_public_key)
        if address not in self.watched:
            if len(self.watched) >= self.max_watched_addresses:
                raise WatchCapacityError("Electrum watched-address capacity reached")
            self.wallet.import_address(address)
            self.watched.add(address)
        return address, script

    def watch(self, account_public_key: str) -> dict:
        address, script = self._register_account(account_public_key)
        return {
            "address": address,
            "script_pubkey": script.hex(),
            "script_hash": bitcoin.address_to_scripthash(address, net=constants.net),
            "status": "watching",
        }

    def _headers_caught_up(self) -> bool:
        interface = self.network.interface
        if not self.network.get_interfaces() or interface is None or interface.tip_header is None:
            return False
        local_height = self.network.get_local_height()
        server_height = self.network.get_server_height()
        if local_height < server_height or server_height < 0:
            return False
        local_hash = self.network.blockchain().get_hash(server_height)
        return local_hash == hash_header(interface.tip_header)

    def _is_mature(self, status: str, confirmations: int) -> bool:
        return status == "confirmed" and confirmations >= self.maturity and self._headers_caught_up()

    def _verified_in_current_chain(self, verified) -> bool:
        if verified is None:
            return False
        try:
            height = int(verified._height)
            header_hash = verified.header_hash
            return height > 0 and bool(header_hash) and self.network.blockchain().get_hash(height) == header_hash
        except Exception:
            return False

    def _observe_view(self) -> tuple:
        tip = self.network.get_local_height()
        server_tip = self.network.get_server_height()
        servers = tuple(self.network.get_interfaces())
        verified_height = max(0, tip) if tip >= 0 else None
        claimed_height = server_tip if servers else None
        verified_tip_hash = None
        if verified_height is not None:
            try:
                verified_tip_hash = self.network.blockchain().get_hash(verified_height)
            except Exception:
                pass
        available = bool(servers and verified_tip_hash and self._headers_caught_up())
        history_synced = self.wallet.adb.is_up_to_date()
        selected_server = getattr(self.network.interface, "server", None)
        revision = self.revision.observe((verified_height, verified_tip_hash, available, history_synced, selected_server))
        return verified_height, claimed_height, verified_tip_hash, available, history_synced, servers, revision

    def view_revision(self) -> str:
        return self._observe_view()[-1]

    def status(self) -> dict:
        verified_height, claimed_height, verified_tip_hash, available, history_synced, servers, revision = self._observe_view()
        headers_remaining = (
            max(0, claimed_height - verified_height)
            if claimed_height is not None and verified_height is not None else None
        )
        return {
            "bitcoin_network": self.network_name,
            "bitcoin_genesis": constants.net.GENESIS,
            "electrum": self.network.get_status(),
            "connected_servers": [str(server) for server in servers],
            "verified_header_height": verified_height,
            "verified_tip_hash": verified_tip_hash,
            "server_header_height": claimed_height,
            "headers_remaining": headers_remaining,
            "headers_caught_up": available,
            "bitcoin_view_available": available,
            "history_synced": history_synced,
            "watched_addresses": len(self.watched),
            "max_watched_addresses": self.max_watched_addresses,
            "maturity_confirmations": self.maturity,
            "view_revision": revision,
        }

    def _account_histories(self, address: str) -> tuple[dict, dict]:
        # Both accessors below build/return complete history. Check their sizes
        # first so a large address cannot monopolize the owner event loop.
        if self.wallet.adb.get_address_history_len(address) > MAX_ACCOUNT_HISTORY_ROWS:
            raise HistoryCapacityError("Electrum account history capacity exceeded")
        server_history = self.wallet.db.get_addr_history(address)
        if len(server_history) > MAX_ACCOUNT_HISTORY_ROWS:
            raise HistoryCapacityError("Electrum account history capacity exceeded")
        history = self.wallet.adb.get_address_history(address)
        if len(history) > MAX_ACCOUNT_HISTORY_ROWS:
            raise HistoryCapacityError("Electrum account history capacity exceeded")
        return dict(history), dict(server_history)

    def deposit(self, account_public_key: str, txid: str, *, timeout: float = 8) -> dict:
        if not isinstance(txid, str) or not TXID_RE.fullmatch(txid):
            raise ValueError("txid must be 32-byte hex")
        txid = txid.lower()
        address, script = self.derive_address(account_public_key)
        if threading.current_thread() is self._loop_thread:
            raise RuntimeError("deposit lookup must run outside the Electrum event loop")
        return self.network.run_from_another_thread(
            asyncio.wait_for(self._lookup_claim(account_public_key, txid, address, script), timeout),
            timeout=timeout,
        )

    async def _lookup_claim(self, account_public_key: str, txid: str, address: str, script: bytes) -> dict:
        interface = self.network.interface
        result = {"status": "unknown", "txid": txid, "address": address}
        if interface is None or not self._headers_caught_up():
            result["status"] = "syncing"
            return self._deposit_response(account_public_key, result)

        key = (txid, script)
        cached = self._claim_proofs.pop(key, None)
        if cached is not None:
            height, block_hash, outputs = cached
            chain = self.network.blockchain()
            if height <= chain.height() and chain.get_hash(height) == block_hash:
                self._claim_proofs[key] = cached
                return self._confirmed_claim(account_public_key, result, height, block_hash, outputs)

        try:
            # The server's transaction location is only a hint. Inclusion is
            # established against the local header by the Merkle proof below.
            try:
                verbose = await interface.session.send_request("blockchain.transaction.get", [txid, True])
            except CodeMessageError as exc:
                message = exc.message.lower()
                if exc.code in {-32601, -32602} or ("verbose" in message and ("unsupported" in message or "not supported" in message)):
                    raise VerboseTransactionUnsupported("Bitcoin claims require an Electrum server with verbose transaction lookup") from exc
                raise
            if not isinstance(verbose, dict):
                raise VerboseTransactionUnsupported("Bitcoin claims require an Electrum server with verbose transaction lookup")
            raw = verbose.get("hex")
            if not isinstance(raw, str) or not 0 < len(raw) <= MAX_BITCOIN_TX_HEX_CHARS:
                raise RuntimeError("invalid Electrum transaction response")
            tx = Transaction(raw)
            if tx.txid() != txid:
                raise RuntimeError("Electrum transaction did not match the requested txid")
            outputs = list(self._matching_outputs(tx, script))
            if not outputs:
                result["status"] = "nonmatching"
                return self._deposit_response(account_public_key, result)

            height = verbose.get("height")
            blockhash_hint = verbose.get("blockhash")
            confirmations = verbose.get("confirmations")
            tip_at_hint = None
            if type(height) is not int or height <= 0:
                if type(confirmations) is not int or confirmations <= 0:
                    if type(confirmations) is int and confirmations == 0:
                        result.update(status="mempool", matching_outputs=outputs,
                                      total_sats=sum(output["value_sats"] for output in outputs),
                                      inclusion_height=0, inclusion_block_hash=None)
                    return self._deposit_response(account_public_key, result)
                tip_at_hint = self.network.get_server_height()
                height = tip_at_hint - confirmations + 1

            async def verify_location(candidate_height):
                if candidate_height <= 0:
                    return None
                if candidate_height > self.network.get_local_height():
                    return None
                try:
                    proof = await interface.get_merkle_for_transaction(txid, candidate_height)
                except CodeMessageError:
                    return None
                height = proof.get("block_height")
                if not isinstance(height, int) or not 0 < height <= self.network.get_local_height():
                    return None
                chain = self.network.blockchain()
                if chain.read_header(height) is None and height <= constants.net.max_checkpoint():
                    await interface.request_chunk_below_max_checkpoint(height=height)
                async with self.network.bhi_lock:
                    if interface is not self.network.interface or not self._headers_caught_up():
                        return None
                    chain = self.network.blockchain()
                    if height > chain.height():
                        return None
                    header = chain.read_header(height)
                    if header is None:
                        return None
                    block_hash = hash_header(header)
                    if blockhash_hint and block_hash != blockhash_hint:
                        return None
                    try:
                        verify_tx_is_in_block(txid, proof["merkle"], proof["pos"], header, height)
                    except MerkleVerificationFailure:
                        return None
                    if len(outputs) <= MAX_CACHED_CLAIM_OUTPUTS:
                        self._claim_proofs[key] = (height, block_hash, outputs)
                        self._claim_proofs.move_to_end(key)
                        if len(self._claim_proofs) > MAX_CACHED_CLAIMS:
                            self._claim_proofs.popitem(last=False)
                    return self._confirmed_claim(account_public_key, result, height, block_hash, outputs)

            confirmed = await verify_location(height)
            if confirmed is None and tip_at_hint is not None:
                # The server may announce a new tip just after the transaction
                # reply. Retry the derived height once if that happens.
                new_tip = self.network.get_server_height()
                if new_tip > tip_at_hint:
                    confirmed = await verify_location(new_tip - confirmations + 1)
            return confirmed if confirmed is not None else self._deposit_response(account_public_key, result)
        except CodeMessageError:
            # An Electrum server error provides no definitive evidence about a claim.
            return self._deposit_response(account_public_key, result)

    def _confirmed_claim(self, account_public_key: str, result: dict, height: int,
                         block_hash: str, outputs: list) -> dict:
        confirmations = self.network.get_local_height() - height + 1
        return self._deposit_response(account_public_key, {
            **result,
            "status": "confirmed",
            "confirmations": confirmations,
            "mature": confirmations >= self.maturity,
            "verified_inclusion": True,
            "matching_outputs": outputs,
            "total_sats": sum(output["value_sats"] for output in outputs),
            "inclusion_height": height,
            "inclusion_block_hash": block_hash,
        })

    def _deposit_response(self, account_public_key: str, result: dict) -> dict:
        return {
            "confirmations": 0,
            "mature": False,
            "verified_inclusion": False,
            "matching_outputs": [],
            **result,
            "account_public_key": account_public_key.lower(),
            "bitcoin_network": self.network_name,
            "bitcoin_genesis": constants.net.GENESIS,
            "maturity_confirmations": self.maturity,
            "view_revision": self.view_revision(),
        }

    def _deposit_from_history(self, txid: str, address: str, script: bytes,
                              history: dict, server_history: dict) -> dict:
        return self._deposit_verdict(txid, address, script, history.get(txid), server_history.get(txid))

    @staticmethod
    def _matching_outputs(tx: Transaction, script: bytes):
        # The account public key is the 32-byte witness program in the
        # existing P2WSH burn output. An OP_RETURN with that same payload
        # burns its value without adding an unspendable output to the UTXO set.
        if len(script) == 34 and script[:2] == b"\x00\x20":
            op_return_script = b"\x6a\x20" + script[2:]
        else:
            op_return_script = None
        for index, output in enumerate(tx.outputs()):
            value = int(output.value)
            if value > 0 and (output.scriptpubkey == script or output.scriptpubkey == op_return_script):
                yield {"vout": index, "value_sats": value}

    def _deposit_verdict(self, txid: str, address: str, script: bytes,
                         mined_height: int | None, server_height: int | None) -> dict:
        if mined_height == TX_HEIGHT_LOCAL and server_height is None:
            if not self.wallet.adb.is_up_to_date() or not self._headers_caught_up():
                return {"status": "syncing", "txid": txid, "address": address}
            return {
                "status": "local",
                "txid": txid,
                "bitcoin_genesis": constants.net.GENESIS,
                "address": address,
                "confirmations": 0,
                "mature": False,
                "verified_inclusion": False,
                "maturity_confirmations": self.maturity,
            }
        tx = self.wallet.adb.get_transaction(txid) if mined_height is not None else None
        if tx is None or tx.txid().lower() != txid:
            return {
                "status": "pending_data" if mined_height is not None else
                          "unknown" if self.wallet.adb.is_up_to_date() else "syncing",
                "txid": txid,
                "address": address,
            }

        matching_outputs = list(self._matching_outputs(tx, script))
        if not matching_outputs:
            return {"status": "nonmatching", "txid": txid,
                    "bitcoin_genesis": constants.net.GENESIS, "address": address}

        verified = self.wallet.db.get_verified_tx(txid)
        if not self._verified_in_current_chain(verified):
            verified = None
        inclusion_height = int(verified._height) if verified else 0
        if verified:
            status = "confirmed"
            confirmations = max(0, self.network.get_local_height() - int(verified._height) + 1)
        elif (server_height or 0) <= 0 and mined_height in (-1, 0):
            status = "mempool"
            confirmations = 0
        else:
            # Electrum has the transaction, but has not established a
            # mempool status or completed its SPV inclusion check yet.
            status = "unverified_inclusion"
            confirmations = 0

        inclusion_block_hash = None
        if inclusion_height > 0:
            try:
                inclusion_block_hash = self.network.blockchain().get_hash(inclusion_height)
            except Exception:
                pass
        return {
            "status": status,
            "txid": txid,
            "bitcoin_genesis": constants.net.GENESIS,
            "address": address,
            "inclusion_height": inclusion_height,
            "inclusion_block_hash": inclusion_block_hash,
            "matching_outputs": matching_outputs,
            "total_sats": sum(o["value_sats"] for o in matching_outputs),
            "confirmations": confirmations,
            "mature": self._is_mature(status, confirmations),
            "maturity_confirmations": self.maturity,
            "verified_inclusion": inclusion_height > 0,
        }

    def deposits(self, account_public_key: str, limit: int = 16, history_offset: int = 0,
                 history_output_offset: int = 0) -> dict:
        if not 1 <= limit <= 64 or not 0 <= history_offset <= 1_000_000 or not 0 <= history_output_offset <= 100_000:
            raise ValueError("invalid deposit page bounds")
        address, script = self._register_account(account_public_key)
        page_view = {
            "status": "ready" if self.wallet.adb.is_up_to_date() and self._headers_caught_up() else "syncing",
            "bitcoin_network": self.network_name,
            "bitcoin_genesis": constants.net.GENESIS,
            "maturity_confirmations": self.maturity,
            "view_revision": self.view_revision(),
            "address": address,
            "history_offset": history_offset,
            "history_output_offset": history_output_offset,
        }
        history_by_txid, server_history = self._account_histories(address)
        history = sorted(history_by_txid.items(),
                         key=lambda item: (int(item[1]), item[0]), reverse=True)
        if history_offset > len(history):
            raise ValueError("history offset exceeds address history")
        candidates = []
        next_history_offset = history_offset
        next_history_output_offset = history_output_offset
        index = history_offset
        scan_end = min(len(history), history_offset + MAX_HISTORY_SCANNED_PER_PAGE)
        while index < scan_end:
            txid, _height = history[index]
            result = self._deposit_from_history(txid, address, script, history_by_txid, server_history)
            outputs = result.get("matching_outputs", [])
            if result["status"] in {"mempool", "confirmed", "unverified_inclusion"}:
                first_output = history_output_offset if index == history_offset else 0
                for output_index in range(first_output, len(outputs)):
                    output = outputs[output_index]
                    candidates.append({
                        "txid": result["txid"],
                        "bitcoin_genesis": result.get("bitcoin_genesis", constants.net.GENESIS),
                        "vout": output["vout"],
                        "output_value_satoshis": output["value_sats"],
                        "confirmations": result.get("confirmations", 0),
                        "bitcoin_height": result.get("inclusion_height", 0),
                        "unconfirmed": result.get("confirmations", 0) == 0,
                        "status": result["status"],
                        "mature": result.get("mature", False),
                        "verified_inclusion": result.get("verified_inclusion", False),
                    })
                    if len(candidates) == limit:
                        if output_index + 1 < len(outputs):
                            next_history_offset = index
                            next_history_output_offset = output_index + 1
                        else:
                            next_history_offset = index + 1
                            next_history_output_offset = 0
                        return {
                            **page_view,
                            "deposits": candidates,
                            "next_history_offset": next_history_offset,
                            "next_history_output_offset": next_history_output_offset,
                            "has_more": next_history_offset < len(history),
                        }
            index += 1
            next_history_offset = index
            next_history_output_offset = 0
        return {
            **page_view,
            "deposits": candidates,
            "next_history_offset": next_history_offset,
            "next_history_output_offset": next_history_output_offset,
            "has_more": next_history_offset < len(history),
        }


class Handler(BaseHTTPRequestHandler):
    # Bound idle connections, partial headers/bodies and blocked response writes.
    timeout = 10
    verifier: Verifier
    wallet_origins: frozenset[str] = frozenset()

    def _verifier_call(self, method, *args, **kwargs):
        return self.verifier.call(method, *args, **kwargs)

    def log_message(self, fmt, *args):
        sys.stderr.write("fastcoin-electrum: " + (fmt % args) + "\n")

    def _wallet_read(self) -> bool:
        path = urlparse(self.path).path
        parts = path.split("/")
        return path in {"/v1/status", "/v1/events"} or (
            len(parts) == 5 and parts[1:3] == ["v1", "account"]
            and bool(PUBKEY_RE.fullmatch(parts[3])) and parts[4] == "deposits"
        )

    def _wallet_origin(self) -> str | None:
        origin = self.headers.get("Origin")
        if origin in self.wallet_origins and self._wallet_read():
            return origin
        return None

    def _request_allowed(self) -> bool:
        host = self.headers.get("Host")
        if self.client_address[0] not in {"127.0.0.1", "::1"}:
            return False
        if host is not None and not LOOPBACK_HOST_RE.fullmatch(host):
            return False
        if self.headers.get("Origin") is not None:
            return self._wallet_origin() is not None
        return self.headers.get("Sec-Fetch-Site") in {None, "same-origin", "none"}

    def _reply(self, status: int, body: dict):
        encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        if self._wallet_read():
            self.send_header("Vary", "Origin")
            if origin := self._wallet_origin():
                self.send_header("Access-Control-Allow-Origin", origin)
                if self.command == "OPTIONS" and status == 200:
                    self.send_header("Access-Control-Allow-Methods", "GET")
                    if self.headers.get("Access-Control-Request-Private-Network") == "true":
                        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.end_headers()
        self.wfile.write(encoded)

    def do_OPTIONS(self):
        if (not self._request_allowed() or not self._wallet_origin()
                or self.headers.get("Access-Control-Request-Method") != "GET"):
            return self._reply(403, {"error": "wallet origin or method not allowed"})
        return self._reply(200, {})

    def do_GET(self):
        if not self._request_allowed():
            return self._reply(403, {"error": "loopback client or wallet origin not allowed"})
        url = urlparse(self.path)
        path = url.path
        if path == "/v1/status":
            try:
                return self._reply(200, self._verifier_call("status"))
            except Exception:
                return self._reply(503, {"error": "Electrum Bitcoin view unavailable"})
        if path == "/v1/events":
            try:
                query = parse_qs(url.query)
                wait_seconds = min(5, max(0, int(query.get("wait", ["5"])[0])))
                since = query.get("since", [""])[0]
                if since and not REVISION_RE.fullmatch(since):
                    raise ValueError("invalid verifier view revision")
                current = self._verifier_call("view_revision")
                return self._reply(200, self.verifier.revision.wait(since or current, wait_seconds))
            except ValueError as exc:
                return self._reply(400, {"error": str(exc)})
            except TimeoutError:
                return self._reply(503, {"error": "Electrum Bitcoin view unavailable"})
        if path.startswith("/v1/account/") and path.endswith("/deposits"):
            parts = path.split("/")
            if len(parts) != 5:
                return self._reply(400, {"error": "expected /v1/account/{account_public_key}/deposits"})
            try:
                query = parse_qs(url.query)
                return self._reply(200, self._verifier_call("deposits",
                    parts[3],
                    int(query.get("limit", ["16"])[0]),
                    int(query.get("history_offset", ["0"])[0]),
                    int(query.get("history_output_offset", ["0"])[0]),
                ))
            except ValueError as exc:
                return self._reply(400, {"error": str(exc)})
            except Exception:
                return self._reply(503, {"error": "Electrum Bitcoin view unavailable"})
        if path.startswith("/v1/deposit/"):
            parts = path.split("/")
            if len(parts) != 5:
                return self._reply(400, {"error": "expected /v1/deposit/{txid}/{account_public_key}"})
            try:
                return self._reply(200, self._verifier_call("deposit", parts[4], parts[3]))
            except ValueError as exc:
                return self._reply(400, {"error": str(exc)})
            except VerboseTransactionUnsupported as exc:
                return self._reply(503, {"error": str(exc)})
            except Exception:
                return self._reply(503, {"error": "Electrum Bitcoin view unavailable"})
        return self._reply(404, {"error": "not found"})

    def do_POST(self):
        if not self._request_allowed() or self.headers.get("Origin") is not None:
            return self._reply(403, {"error": "loopback non-browser clients only"})
        if urlparse(self.path).path != "/v1/watch":
            return self._reply(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 1 <= length <= 4096:
                raise ValueError("request body must be 1..4096 bytes")
            payload = json.loads(self.rfile.read(length))
            result = self._verifier_call("watch", payload.get("account_public_key"))
            return self._reply(200, result)
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            return self._reply(400, {"error": str(exc)})
        except WatchCapacityError as exc:
            return self._reply(503, {"error": str(exc)})
        except Exception:
            return self._reply(500, {"error": "internal verifier error"})


class LocalHTTPServer(ThreadingHTTPServer):
    # Electrum's JsonDB deliberately rejects writes from daemon threads.
    daemon_threads = False
    max_request_threads = 64

    def __init__(self, *args, **kwargs):
        self._request_slots = threading.BoundedSemaphore(self.max_request_threads)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._request_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._request_slots.release()
            self.shutdown_request(request)
            # ThreadingMixIn appends before start(); remove a failed start so
            # server_close does not attempt to join an unstarted thread.
            if isinstance(self._threads, list):
                self._threads[:] = [thread for thread in self._threads if thread.ident is not None]
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=ROOT / "build" / "fastcoin-electrum")
    parser.add_argument("--network", choices=("testnet4", "testnet", "regtest", "mainnet"), default="testnet4")
    parser.add_argument("--maturity", type=int, default=None)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8760)
    parser.add_argument("--max-watched-addresses", type=int, default=MAX_WATCHED_ADDRESSES,
                        help="Cap new persistent watches (1 to 100000, default 10000)")
    parser.add_argument("--wallet-origin", action="append", default=[], metavar="ORIGIN",
                        help="Allow browser GETs from this exact HTTP(S) origin (repeatable)")
    args = parser.parse_args()
    # Permit Python-level stack capture if a future Electrum lock stalls.
    if hasattr(signal, "SIGUSR1"):
        faulthandler.register(signal.SIGUSR1, all_threads=True)
    if args.host not in {"127.0.0.1", "::1", "localhost"}:
        parser.error("the verifier may only bind to a loopback address")
    for origin in args.wallet_origin:
        parsed = urlparse(origin)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or origin != f"{parsed.scheme}://{parsed.netloc}"):
            parser.error("--wallet-origin must be an exact HTTP(S) origin, without a path")
    maturity = args.maturity if args.maturity is not None else (1008 if args.network == "mainnet" else 6)
    verifier = Verifier(args.data_dir, args.network, maturity, args.max_watched_addresses)
    Handler.verifier = verifier
    Handler.wallet_origins = frozenset(args.wallet_origin)
    server = None
    try:
        server = LocalHTTPServer((args.host, args.port), Handler)
        print(json.dumps({"service": f"http://{args.host}:{args.port}", **verifier.call("status")}), flush=True)
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        if server is not None:
            # serve_forever has already exited here, or never started if the
            # initial status call failed. shutdown() in the latter case waits
            # forever for a serve loop that does not exist.
            server.server_close()
        asyncio.run_coroutine_threadsafe(verifier.wallet.stop(), verifier._loop).result(timeout=5)
        asyncio.run_coroutine_threadsafe(verifier.network.stop(full_shutdown=True), verifier._loop).result(timeout=5)
        util.unregister_callback(verifier._on_wallet_update)
        util.unregister_callback(verifier._on_chain_update)
        verifier._loop.call_soon_threadsafe(verifier._loop_stop_future.set_result, None)
        verifier._loop_thread.join(timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
