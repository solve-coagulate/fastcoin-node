# Bitcoin candidate and proof gossip proposal

**Status:** Candidate/proof gossip, peer candidate leases, provider-history safety checks, and cement-time Bitcoin revalidation are implemented. Spend-alert gossip, persisted replay suppression, multiple retained inclusion proofs per txid, and the full adversarial/reorg test matrix remain follow-up work.

## Goal

Let a node that discovers a Bitcoin transaction for an account already present in its signed Fastcoin ledger share it with peers immediately. Nodes should retain relevant transactions and proofs before a Fastcoin claim exists. Bitcoin evidence must never create a Fastcoin claim by itself.

Most nodes should receive and relay relevant Bitcoin data without operating an Electrum server or Bitcoin Core. A subset may use untrusted SPV providers for discovery. Every receiving node validates any Bitcoin evidence it uses.

## Data flow

1. A provider-backed node scans the two burn scripts for known signed accounts: `OP_0 <32-byte account>` and `OP_RETURN <32-byte account>`.
2. When a provider reports a matching transaction, the node fetches its raw bytes, recomputes the txid, verifies the exact output script, and stores it as a bounded candidate. A zero-confirmation report is only an observation, not Bitcoin proof.
3. The node broadcasts the candidate as soon as it is stored. The message carries Bitcoin network identity, txid, and raw transaction bytes. It need not include an account id; the receiver checks outputs against its own signed ledger accounts.
4. A receiving node accepts and relays a candidate only after recomputing the txid and finding a matching output for an account in its own ledger. It deduplicates by network and txid and relays once, excluding the sending peer.
5. When a provider first reports a transaction with one or more confirmations, the source verifies its Merkle inclusion and active-chain membership locally, then broadcasts the proof. Peers independently validate it against their locally validated Bitcoin header chain and retain it as provisional evidence, even if it has not reached Fastcoin's required confirmation count.
6. A Fastcoin claim remains subject to the configured Bitcoin confirmation threshold, exact output matching, and outpoint accounting. Candidate or proof gossip never creates a claim or changes Fastcoin balances.

`OP_0` output spends are an emergency invariant violation: a confirmed spend of an exact tracked `(txid, vout)` should raise a prominent siren-level alert and be gossiped. This alert must not silently rewrite or reject Fastcoin accounting. `OP_RETURN` outputs are unspendable and do not have this UTXO-spend check.

## Peer message format

The existing `asc_pull` `blocks_random_evidence` payload uses tag `0x08` for explicitly length-framed Bitcoin records. Its decoder accepts a complete version-1 transaction plus Merkle proof and limits each record to 60 KiB. Reuse that outer Bitcoin record framing and version-1 proof representation, adding distinct inner variants for raw candidate transactions and spend alerts. The current response is request/reply and claim-oriented, so unsolicited candidate gossip needs a new capability-gated message path or a defined gossip extension; it cannot be treated as an ordinary claim-evidence reply.

For records that exceed one frame, use chunks with a transfer id, record type, txid, optional inclusion block hash, declared total length, offset, and chunk bytes. Completion is determined by exact coverage of `[0,total_length)`; do not use a zero-length terminator. Keep each frame within the existing 60 KiB record limit and protocol payload limit. Cap raw transaction size at the existing parser limit of 4,000,000 bytes and proof-record reassembly at 4 MiB. Also cap concurrent transfers and aggregate reassembly bytes per peer and globally. Reject inconsistent metadata, overlap, out-of-range chunks, and over-limit transfers. Expire incomplete transfers after a short fixed timeout and free their memory.

Advertise support through a new Bitcoin-candidate capability so old peers never receive new message types. Reuse the existing Bitcoin header exchange. Peers validate proofs against their locally validated selected best-work chain. If headers are missing or best-chain status is unresolved, queue the bounded proof candidate and retry after header synchronization; do not classify it permanently invalid solely because its headers are not available yet.

## Proof identity and reorg handling

Use `(Bitcoin genesis, txid, inclusion block hash)` as the identity of a validated inclusion proof. Keep untrusted received bytes in a separate pending-validation state: an invalid or unresolved payload must not occupy the validated-proof dedup key or suppress a later valid proof with the same tuple. Reject malformed records and definitive Merkle mismatches. If headers are missing or chain membership is unresolved, keep the payload in a bounded pending queue that may expire or evict entries without classifying them as invalid. Verify a proof before relaying it. A txid may have multiple proof candidates while competing chains or missing headers are unresolved. Keep Merkle-valid side-chain proofs in a bounded inactive cache; if that block later becomes active, reactivate and relay the proof even though its identity has not changed. Inactive entries may expire or be evicted under the cache policy without classifying them as invalid. A block that is established not to be on the selected best-work chain is inactive, not invalid.

If a reorg removes an inclusion, mark that proof inactive and prevent new claims from using it. Before cementing any Fastcoin claim that depends on Bitcoin evidence, recheck under synchronization with Bitcoin header-chain updates that its proof remains on the selected best-work chain and still meets the configured confirmation threshold. Apply this check to dependencies reached during cementing as well as the block initially being cemented. If the check fails or chain status is unresolved, return a distinct deferred result, release the ledger write transaction, and stop retrying that target in the active cementing loop. Register the deferred target against the observed Bitcoin evidence/header generation before releasing the transaction; after release, recheck that generation and enqueue immediately if it changed, so an update cannot be lost between the eligibility check and waiter registration. Later relevant proof or header-chain changes wake the target; unrelated cementing continues. Test a reorg between claim admission and cementing, including a claim reached through a dependency, and test an update that lands just before waiter registration. Verify deferral does not spin and resumes after reinclusion. A valid same-txid reinclusion has a different block hash and atomically becomes the active proof. Already cemented Fastcoin blocks remain irreversible; Bitcoin reorg handling does not roll them back under this proposal.

## Candidate lifecycle, provider completeness, and conflicts

- Retain an unconfirmed candidate while complete provider history continues to report it. A bounded or failed scan is not complete. For each exact account script matched by a candidate, a failed or capped response from a provider queried for that script makes the scan incomplete and may add observations but must not conclude that an absent candidate is gone. Remove a candidate due to absence only after successful complete history from providers capable of indexing every exact matched script. If there is no configured provider capable of indexing a matched script, absence for that script is unknown. An unsupported `OP_RETURN` index does not block absence checks for a candidate that matched only `OP_0`; it makes absence for an `OP_RETURN` match unknown.
- Electrum script history can include transactions that fund or spend the queried script. Provider history is a discovery and local-cleanup signal, never proof of Bitcoin validity or absence. Providers that do not index `OP_RETURN` cannot establish complete history for that script; mark it unavailable/incomplete rather than treating a missing transaction as grounds for local removal. If the source cannot establish complete history for a candidate, it may still discard it on its bounded local TTL, but not because provider history established absence.
- When a competing transaction spends an input of an unconfirmed candidate and wins confirmation, the original transaction should disappear from the destination script history. Remove it locally after a complete scan confirms its absence. The first protocol version has no withdrawal message, so peer copies remain until their fixed leases expire. The source does not need to independently monitor all candidate input outpoints. If the original later reappears in provider history, it can be rediscovered.
- A candidate's own inputs being consumed by that candidate after it confirms is normal. A reorg that removes its inclusion proof demotes it to an unconfirmed candidate if providers still report it. Otherwise, remove it locally only after the complete-history rule above is satisfied; if history is incomplete, retain it until the local candidate TTL expires. Peer copies expire on their leases because the first protocol version has no withdrawal message.
- For spend alerts, parse transaction inputs. A spender may have no burn outputs and still be relevant: accept it as an alert candidate only if an input exactly matches a locally tracked `OP_0` outpoint. For a confirmed spender, obtain and independently verify its inclusion proof before raising and gossiping the siren-level confirmed alert. A matching mempool spender may produce a provisional warning, clearly distinguished from a confirmed spend. Neither warning changes claim validity or ledger accounting.

See [Electrum protocol history](https://electrum-protocol.readthedocs.io/en/latest/protocol-basics.html) for script history behavior. Candidate gossip receivers filter deposit transactions by outputs matching accounts in their own signed ledger. Spend-alert transactions are separately accepted only when an input matches a locally tracked `OP_0` outpoint.

## Lease and recovery semantics

The first protocol version has no refresh or withdrawal wire records. Each peer announcement creates a fixed 24-hour candidate lease starting at first receipt; duplicates do not extend it. Persist a bounded recently-seen cache keyed by `(Bitcoin network, txid)` for at least 24 hours beyond candidate expiry so an immediate replay cannot renew the lease. Expire old cache entries under a documented capacity policy. A locally provider-discovered candidate may be retained or removed according to the complete-history rules above, independently of the peer lease. A lease or cache expiry removes only an unconfirmed raw candidate, never a validated or pending proof. Peer-only nodes may recover missing or expired data through an account/txid-scoped fetch from a provider-backed peer; this is recovery, not primary discovery. A later provider-backed rediscovery is a fresh local observation and may be announced again.

## Limits and relay behavior

- Deduplicate raw candidates by `(Bitcoin network, txid)` and inclusion proofs by `(Bitcoin network, txid, inclusion block hash)`.
- Recheck that at least one output matches a locally known signed account before storing or relaying a candidate. Drop unrelated transactions.
- Bound record size, per-peer queues, in-flight reassemblies, candidate count, raw-byte storage, proof storage, and gossip rate. Reuse the existing local limits of 1,000 candidate records and 64 MiB as initial cache ceilings; separately bound proof and alert caches.
- Keep candidate and proof data separate from the unchecked-claim evidence queue. Claim processing must not be required for transaction discovery or proof retention.

## Rollout steps

1. Add and test candidate, proof, spend-alert, and chunk framing, including exact-maximum-size, duplicate, overlap, malformed, timeout, and resource-limit cases.
2. Add capability-gated broadcast, receiver-side txid/script validation, deduplication, bounded relay, fixed lease expiry, and local provider-history cleanup.
3. Broadcast a proof immediately at one Bitcoin confirmation and accept provisional evidence without a pending Fastcoin claim.
4. Revalidate stored proofs after header-chain changes; defer claims on stale proof, then refresh or drop the candidate as provider history permits.
5. Parse input outpoints and send a siren-level alert only when a confirmed transaction spends an exact tracked `OP_0` outpoint. Keep mempool alerts provisional and do not reject Fastcoin accounting.
6. Add multi-node tests for unconfirmed candidate relay, locally validated one-confirmation proof relay, maturity-gated claims, proof-before-header, same-txid reinclusion/reactivation, reorg recovery before cementing, no-spin cementing deferral and event-driven retry, incomplete provider history by script capability, candidate eviction after conflicting confirmation, lease/replay behavior, and `OP_0` spend alerts. Test the maximum accepted transaction size and rejection of a transaction one byte over the limit.

## Explicit non-goals

- No false/open Fastcoin blocks or automatic claims.
- No claim rejection solely because an `OP_0` output spend is observed; it raises an alert.
- No Bitcoin Core or Electrum dependency for ordinary receiving peers.
- No claim that a transaction Merkle proof proves that its inputs were valid or that an output remains unspent. The current SPV model validates headers and inclusion proofs; full Bitcoin block/UTXO validation is outside this proposal.
