# Bitcoin Deposit Review Follow-ups

Keep actionable findings from reviews of Bitcoin deposit and evidence changes here. Close an item only after the fix and its regression test are in place; record the validating test and review when it is addressed.

## Review findings

### P2: Filter requested evidence before queueing and promotion — fixed

Peer evidence requested for a waiting Fastcoin claim can enter the pending evidence store without any positive matching `OP_0` or `OP_RETURN` output. Promotion validates the Bitcoin inclusion proof, but does not check whether the transaction has a claimable output, so a zero-only transaction can become active evidence. The one-time cleanup is not a substitute: promotion can move a row from pending to active between cleanup's read and write transactions.

**Fix:** The reply handler only checks that a claim for the requested txid is still waiting, then queues the bounded proof record. Full transaction parsing, txid verification, positive-output aggregation, and exact account matching happen during pending-proof promotion. Invalid, zero-only, or account-mismatched pending evidence is deleted before it becomes active. The peer-only integration test requests a valid proof for a zero-only claim and verifies it is neither admitted nor retained.

**Code:** `nano/node/bootstrap/topo_strategy.cpp`, peer evidence response processing and `promote_pending_bitcoin_evidence`.

### P2: Avoid repeated transaction-output scans under the ledger writer — fixed

Candidate gossip currently checks all transaction outputs for each recognized burn script while holding the ledger write transaction. Transactions with many matching scripts can cause quadratic work and hold the writer for too long. Proof relevance and inventory filtering also repeat output scans.

**Fix:** `claimable_output_totals` aggregates positive, supported outputs by account in one pass. Candidate gossip builds this map before opening the writer; proof relevance and inventory filtering reuse it instead of rescanning every output for each account. Inventory snapshot construction also caches parsed candidate totals by txid. The validation test checks aggregation for two accounts and a mixed zero/positive transaction.

**Code:** `nano/node/bootstrap/topo_strategy.cpp`, candidate gossip, proof relevance, and inventory snapshot paths.

### P3: Verify mixed zero/positive outputs through the claim verifier — fixed

The current mixed-output regression checks the shared eligibility predicate and that cleanup retains the record. It does not invoke `stored_bitcoin_claim_verifier`, so it would not catch a regression that includes a zero-value output in the claim result.

**Fix:** The mined-proof verifier test now uses a transaction with a zero-value `OP_0` output and a positive `OP_RETURN` output. It verifies that only the positive output is returned, with the original `vout` and exact amount.

**Code:** `nano/core_test/fastcoin_bitcoin_validation.cpp`, `stored_bitcoin_claim_verifier` coverage.

## Findings from the latest rereview

### P2: Keep pending-evidence parsing off the reply hot path — fixed

Each accepted evidence reply currently scans and parses every existing pending transaction while the topology mutex and ledger write transaction are held. The pending table can contain up to 1,024 records, and each transaction can be large. Promotion also parses the proof again.

**Fix:** The reply path checks only whether a claim for the requested txid is still waiting, then puts the bounded record through FIFO capacity handling. It does not sweep/materialize existing pending evidence or candidate values. Full transaction parsing, txid verification, and account association happen during promotion, which removes invalid or irrelevant evidence before active persistence.

**Code:** `nano/node/bootstrap/topo_strategy.cpp`, pending evidence cleanup in peer response processing.

### P3: Synchronize the zero-only peer-evidence regression assertion — fixed

The integration test waits for the bootstrap reply counter, which increments before the response handler processes the reply and also counts empty replies. The subsequent empty-store assertion can pass before ingress, or after promotion removes a row, without proving that ingress rejected it. The source node starts before the test seeds its zero-only evidence; startup cleanup may remove that fixture before it is served.

**Fix:** Cleanup publishes a completion counter after the purge returns. The test waits for that counter on both nodes before seeding fixtures. It verifies promotion removes a preseeded zero-only proof, then submits a zero-only claim and waits for the post-commit evidence-staging counter before checking both evidence tables. The staging counter is published only after the write transaction closes, and the test no longer relies on shared topology-verification counters.

**Code:** `nano/core_test/fastcoin_spv_sources.cpp`, peer-only evidence integration test.

### P2: Enforce output eligibility before SPV proof reuse or persistence — fixed

The provider's verbose transaction lookup could reach proof persistence before the later raw transaction output check. The helper could also reuse already stored evidence without checking that its raw transaction pays the requested account. Separately, an ineligible local deposit candidate attempted to open a writer even when the store was read-only.

**Fix:** Both cached and fetched proof transactions are parsed and checked for a positive supported output to the requested account before a proof can be returned or saved. A txid-committed mismatch is reported as invalid. Deposit lookup now skips stale ineligible candidates and leaves cleanup to the writable startup purge, so read-only stores do not open a write transaction.

**Code:** `nano/node/fastcoin_bitcoin_service.cpp`, cached proof lookup, `persist_claim_evidence`, and local deposit output filtering.

## Validation recorded

- `cmake --build build/claim-node --target core_test -j 2` succeeded after the final code changes.
- The four focused cleanup, mixed-output claim-verifier, candidate-gossip, and peer-only evidence tests passed after the final synchronization changes.
- `fastcoin_spv_sources.rejects_zero_only_transaction_from_verbose_spv_proof` passed against a local Electrum fixture with a mined regtest header and valid Merkle proof. The fixture asserts the exact verbose lookup → Merkle proof request at the expected txid and height → raw transaction request sequence.
- `git diff --check` passed after the fixes.

The Sol 6.2 rereview scored the prior changes 9/10, with a dedicated verbose SPV test requested as optional coverage. That regression now directly checks the provider-backed path and its fixture shutdown is synchronized. The stored-proof verifier test also confirms that positive `OP_0` and `OP_RETURN` outputs to the same account are both returned with their original output indices and amounts.
