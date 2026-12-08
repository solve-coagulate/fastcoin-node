"""Focused claim lookup regression tests; run with the pinned Electrum venv."""

import asyncio
import unittest
from collections import OrderedDict
from unittest.mock import patch

from aiorpcx.jsonrpc import CodeMessageError

import fastcoin_electrum_verifier as verifier

TXID = "a" * 64


class _Session:
    def __init__(self, verbose):
        self.verbose = verbose
        self.calls = []

    async def send_request(self, method, params):
        self.calls.append((method, params))
        if params == [TXID, True]:
            if isinstance(self.verbose, BaseException):
                raise self.verbose
            return self.verbose
        raise AssertionError(f"unexpected request: {method} {params}")


class _Interface:
    def __init__(self, verbose, proof_error_at=None, bad_proof=False):
        self.session = _Session(verbose)
        self.proof_error_at = proof_error_at
        self.proof_heights = []
        self.bad_proof = bad_proof

    async def get_history_for_scripthash(self, _script_hash):
        raise AssertionError("node claims must not request address history")

    async def get_merkle_for_transaction(self, _txid, height):
        self.proof_heights.append(height)
        if height == self.proof_error_at:
            raise CodeMessageError(-32603, "missing hinted transaction")
        if self.bad_proof:
            return {"block_height": height, "merkle": ["b" * 64], "pos": 0}
        return {"block_height": height, "merkle": [], "pos": 0}


class _Chain:
    def height(self):
        return 20

    def get_hash(self, height):
        return "local-hash" if height == 19 else "other-hash"

    def read_header(self, height):
        return {"height": height, "merkle_root": TXID}


class _AsyncLock:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False


class _Network:
    def __init__(self, interface):
        self.interface = interface
        self._chain = _Chain()
        self.bhi_lock = _AsyncLock()
        self.server_tips = []

    def get_server_height(self):
        if self.server_tips:
            return self.server_tips.pop(0)
        return 20

    def get_local_height(self):
        return 20

    def blockchain(self):
        return self._chain


class _Tx:
    def __init__(self, _raw):
        pass

    def txid(self):
        return TXID


class ClaimLookupTest(unittest.TestCase):
    def _subject(self, interface):
        subject = verifier.Verifier.__new__(verifier.Verifier)
        subject.network = _Network(interface)
        subject.network_name = "regtest"
        subject.maturity = 1
        subject._claim_proofs = OrderedDict()
        subject._headers_caught_up = lambda: True
        subject._deposit_response = lambda _account, result: result
        subject._confirmed_claim = lambda _account, result, height, block_hash, outputs: {
            **result, "status": "confirmed", "inclusion_height": height,
            "inclusion_block_hash": block_hash, "matching_outputs": outputs,
        }
        subject._matching_outputs = lambda _tx, _script: [{"vout": 0, "value_sats": 1}]
        return subject

    def _lookup(self, interface):
        with patch.object(verifier, "Transaction", _Tx), \
                patch.object(verifier, "hash_header", return_value="local-hash"):
            return asyncio.run(self._subject(interface)._lookup_claim("b" * 64, TXID, "address", b"script"))

    def test_verbose_lookup_avoids_history_and_uses_real_merkle_verifier(self):
        interface = _Interface({"hex": "00", "confirmations": 2, "blockhash": "local-hash"})
        result = self._lookup(interface)
        self.assertEqual("confirmed", result["status"])
        self.assertEqual(19, result["inclusion_height"])
        self.assertEqual([19], interface.proof_heights)
        self.assertEqual([("blockchain.transaction.get", [TXID, True])], interface.session.calls)

    def test_raw_only_server_is_unsupported(self):
        for response in ("00", CodeMessageError(1, "verbose transactions are currently unsupported")):
            with self.subTest(response=response):
                interface = _Interface(response)
                with self.assertRaisesRegex(verifier.VerboseTransactionUnsupported, "verbose transaction lookup"):
                    self._lookup(interface)
                self.assertEqual([("blockchain.transaction.get", [TXID, True])], interface.session.calls)
                self.assertEqual([], interface.proof_heights)

    def test_stale_block_hash_defers_claim(self):
        interface = _Interface({"hex": "00", "confirmations": 16, "blockhash": "stale-hash"})
        result = self._lookup(interface)
        self.assertEqual("unknown", result["status"])
        self.assertEqual([5], interface.proof_heights)

    def test_invalid_merkle_proof_defers_claim(self):
        interface = _Interface({"hex": "00", "confirmations": 2, "blockhash": "local-hash"},
                               bad_proof=True)
        self.assertEqual("unknown", self._lookup(interface)["status"])
        self.assertEqual([19], interface.proof_heights)

    def test_unconfirmed_or_missing_location_never_uses_history(self):
        for response, status in (({"hex": "00", "confirmations": 0}, "mempool"),
                                 ({"hex": "00"}, "unknown"),
                                 (CodeMessageError(2, "transaction unavailable"), "unknown")):
            with self.subTest(response=response):
                interface = _Interface(response)
                self.assertEqual(status, self._lookup(interface)["status"])
                self.assertEqual([], interface.proof_heights)

    def test_confirmation_hint_retries_after_server_tip_advances(self):
        interface = _Interface({"hex": "00", "confirmations": 1, "blockhash": "local-hash"},
                               proof_error_at=19)
        subject = self._subject(interface)
        subject.network.server_tips = [19, 20]
        with patch.object(verifier, "Transaction", _Tx), \
                patch.object(verifier, "hash_header", return_value="local-hash"):
            result = asyncio.run(subject._lookup_claim("b" * 64, TXID, "address", b"script"))
        self.assertEqual("confirmed", result["status"])
        self.assertEqual([19, 20], interface.proof_heights)

    def test_unsupported_server_surfaces_diagnostic(self):
        handler = verifier.Handler.__new__(verifier.Handler)
        handler.path = f"/v1/deposit/{TXID}/{'b' * 64}"
        handler.headers = {}
        handler._request_allowed = lambda: True
        handler._verifier_call = lambda *_args: self._lookup(_Interface("00"))
        handler._reply = lambda status, body: (status, body)
        status, body = handler.do_GET()
        self.assertEqual(503, status)
        self.assertIn("verbose transaction lookup", body["error"])


class MatchingOutputsTest(unittest.TestCase):
    @staticmethod
    def _transaction(outputs):
        # Minimal legacy transaction serialization with a dummy input. The
        # matcher only needs Electrum's parsed output scripts and satoshi values.
        raw = bytearray.fromhex("0200000001" + "11" * 32 + "0000000000ffffffff")
        raw.append(len(outputs))
        for script, value in outputs:
            raw.extend(value.to_bytes(8, "little"))
            raw.append(len(script))
            raw.extend(script)
        raw.extend(b"\x00\x00\x00\x00")  # locktime
        return verifier.Transaction(raw.hex())

    def test_matches_positive_value_p2wsh_and_exact_op_return_for_account(self):
        account_key = bytes(range(32))
        p2wsh = b"\x00\x20" + account_key
        op_return = b"\x6a\x20" + account_key
        tx = self._transaction([(p2wsh, 1200), (op_return, 3400)])

        self.assertEqual(
            [
                {"vout": 0, "value_sats": 1200},
                {"vout": 1, "value_sats": 3400},
            ],
            list(verifier.Verifier._matching_outputs(tx, p2wsh)),
        )

    def test_rejects_zero_value_wrong_key_and_non_exact_op_return_scripts(self):
        account_key = bytes(range(32))
        other_key = bytes(reversed(range(32)))
        p2wsh = b"\x00\x20" + account_key
        op_return = b"\x6a\x20" + account_key
        tx = self._transaction([
            (b"\x6a\x20" + other_key, 100),
            (op_return, 0),
            (b"\x6a\x4c\x20" + account_key, 200),  # nonminimal push
            (op_return + b"\x00", 300),  # trailing opcode
        ])

        self.assertEqual([], list(verifier.Verifier._matching_outputs(tx, p2wsh)))


if __name__ == "__main__":
    unittest.main()
