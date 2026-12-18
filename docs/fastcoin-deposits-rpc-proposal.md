# `fastcoin_deposits` RPC proposal

**Status:** Implemented on `codex/fastcoin-deposits-rpc-proposal`.

## Purpose

Provide wallets with one node RPC for Bitcoin deposits associated with a Fastcoin account. The response should combine locally retained Bitcoin data with claims already present in the local ledger. A wallet can use the RPC without its own SPV provider. The node does not sign or announce an account on the wallet's behalf.

## Request and response

The Fastcoin-only `fastcoin_deposits` action takes an account. It returns the node's currently stored deposits for that account, including claimed and unclaimed output details needed by a wallet to build a claim. Each transaction entry identifies its txid and matching `OP_0` or `OP_RETURN` outputs, including vout, satoshis, claim status, verified confirmation count, and maturity status.

Example request:

```json
{"action":"fastcoin_deposits","account":"fast_..."}
```

The response contains `deposits`, `providers_available`, `local_scan_complete`, and `provider_scan_complete`. Each deposit includes `txid`, satoshi totals, proof status, maturity, `claim_eligible`, and an `outputs` array with `vout`, `satoshis`, `claimed`, and `script_type`. `proof_verified` describes Bitcoin inclusion validation; `mature` describes confirmation depth; `claim_eligible` describes whether the returned matching outputs have positive, supported amounts. Zero-value matching outputs are omitted, and a transaction with no positive matching output is not returned as a deposit.

There is no `persist_candidates` request option. The RPC and the wallet-facing service always apply the node's existing persistence policy.

## Single-call SPV lookup

The RPC combines the local view with an SPV lookup in one request. The lookup runs on the node worker pool, with at most four deposit requests in flight and an absolute SPV I/O deadline equal to the configured timeout; time waiting in the worker queue consumes that budget. Local result assembly and JSON serialization can extend total response time beyond the SPV deadline. The local ledger walk is capped at 100,000 account blocks and results are bounded by the existing history/result limits; `local_scan_complete` is false if either cap truncates the local view. If a provider fails or the deadline expires, local deposits and provider results collected so far can still be returned. `provider_scan_complete` reports whether provider history and matching raw deposits were fully listed. Wallets should show partial results when either completeness flag is false rather than treating an empty result as definitive. It does not certify each proof; per-deposit `proof_verified`, `mature`, and `claim_eligible` fields report validation and claim-readiness state separately.

An account is eligible for retained Bitcoin data when it has either a standard ledger block or a valid signed zero-height account announcement. For these accounts, the refresh can search both supported burn scripts, validate matching transactions and proofs, update the local candidate/evidence stores, and use the existing Bitcoin evidence gossip path where applicable.

For an unannounced account, the same request can query configured SPV providers and return matching results directly. Merkle proofs are checked against the node's validated active header chain for the response; verified confirmation and maturity fields are returned. The raw transactions and proofs are not written to the database and are not gossiped. Once the account is announced or has a ledger block, the node can retain matching data under the normal policy.

## Storage and verification

Provider responses remain hints. Verify transaction IDs, matching account scripts, Bitcoin headers, Merkle inclusion, confirmation depth, and maturity locally before marking evidence verified or a deposit mature. Store candidates and proof evidence only when the account is authorized by a ledger block or valid announcement, using the existing bounded stores and reorg handling. The RPC does not create ledger claims or credit balances.

## Existing code to reuse

- `nano::fastcoin::bitcoin_service::wallet_deposits` already combines local claims/candidates with provider history and parses both burn scripts.
- `scan_signed_account_candidates` already performs bounded provider scans for ledger accounts and announced accounts.
- Bitcoin evidence validation and peer evidence gossip already run through the Bitcoin service.
- `nano::json_handler::fastcoin_claimed_outputs` is narrower and only reports whether requested outpoints have been claimed; it is not sufficient for a wallet deposit view.
- The wallet's signed account announcement and Bitcoin account discovery protocol already exist. The RPC must not manufacture a signature or announce an account.

## Implementation notes

The RPC handler reuses the existing `wallet_deposits` provider lookup with a request deadline and request-scope proof validation. Regression tests should cover ledger-block accounts, signed announcements, unannounced accounts, deadline expiry, unavailable providers, empty result arrays, and multiple matching outputs.

A wallet must announce an account through the existing signed discovery path before the node retains or gossips its Bitcoin history.

During first peer discovery, the SPV search can return a matching transaction before the signed announcement is stored. Its proof is checked for that response but is not retained at that point. The transaction candidate is stored with the signed announcement; the normal signed-account scan later persists and gossips its proof. The first transaction result can therefore arrive before its proof.
