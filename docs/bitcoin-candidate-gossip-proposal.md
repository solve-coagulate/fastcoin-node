# Bitcoin candidate and proof gossip proposal

**Status:** Candidate/proof gossip, peer candidate leases, provider-history safety checks, cement-time Bitcoin revalidation, multiple retained inclusion proofs per txid, persistent replay suppression, and provisional OP_0 witness-preimage alert gossip are implemented. Full script execution and the remaining adversarial/reorg test matrix are follow-up work.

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
7. If a full SegWit transaction spends a locally known OP_0 output and its witness's final item hashes to that output's 32-byte program, the node logs a potential preimage warning and gossips the raw transaction. This check does not execute Bitcoin Script or establish block inclusion; the warning is provisional.

`OP_0` output spends are an emergency invariant violation: a confirmed spend of an exact tracked `(txid, vout)` should raise a prominent siren-level alert and be gossiped. This alert must not silently rewrite or reject Fastcoin accounting. `OP_RETURN` outputs are unspendable and do not have this UTXO-spend check.

## Peer message format

The existing unsolicited `asc_pull` `bitcoin_gossip` message uses type `0x08` and explicitly length-framed records capped at 60 KiB per chunk. Its inner record kinds carry raw candidate transactions, Merkle proofs, and raw OP_0 spend-alert transactions. Spend alerts include the full witness serialization and require no Merkle proof. Receivers only warn and relay when a local signed OP_0 output matches an input and the witness's final item hashes to its P2WSH program; script execution and confirmation are not checked.

For records that exceed one frame, use chunks with a transfer id, record type, txid, optional inclusion block hash, declared total length, offset, and chunk bytes. Completion is determined by exact coverage of `[0,total_length)`; do not use a zero-length terminator. Keep each frame within the existing 60 KiB record limit and protocol payload limit. Cap raw transaction size at the existing parser limit of 4,000,000 bytes and proof-record reassembly at 4 MiB. Also cap concurrent transfers and aggregate reassembly bytes per peer and globally. Reject inconsistent metadata, overlap, out-of-range chunks, and over-limit transfers. Expire incomplete transfers after a short fixed timeout and free their memory.

Advertise support through a new Bitcoin-candidate capability so old peers never receive new message types. Reuse the existing Bitcoin header exchange. Peers validate proofs against their locally validated selected best-work chain. If headers are missing or best-chain status is unresolved, queue the bounded proof candidate and retry after header synchronization; do not classify it permanently invalid solely because its headers are not available yet.

## Operator controls

`fastcoin_bitcoin_enabled` controls Bitcoin claim processing and local SPV integration. The master `fastcoin_bitcoin_p2p_enabled` switch disables all Bitcoin peer-to-peer features. Three subordinate switches independently control header synchronization (`fastcoin_bitcoin_headers_enabled`), proof/evidence exchange (`fastcoin_bitcoin_evidence_enabled`), and unsolicited candidate, proof, and spend-alert gossip (`fastcoin_bitcoin_gossip_enabled`, message type `0x08`). All switches default to `true` to preserve current behavior, and the P2P controls only take effect when Bitcoin support is enabled. A disabled capability is not advertised or used; incoming `0x08` messages are silently ignored when gossip is disabled.

Disabling Bitcoin P2P does not disable the node's configured SPV providers or local claim service. A provider-backed node continues to scan both `OP_0` and `OP_RETURN` histories for its signed accounts, retain discovered candidates and proofs locally, and serve the wallet deposit view. That view combines provider-discovered history, locally retained candidates/evidence, and claims already present in the account ledger, so available and claimed deposits remain visible in the GUI when Bitcoin support and an SPV provider are enabled. A node with no provider and Bitcoin P2P disabled will not discover headers, evidence, or transaction candidates from peers. Selective settings allow, for example, header and evidence exchange while disabling unsolicited `0x08` gossip.

## Proof identity and reorg handling

Use `(Bitcoin genesis, txid, inclusion block hash)` as the identity of an inclusion proof. Validated proofs for separate inclusions of the same transaction are retained independently, so an older proof does not overwrite a reinclusion after a reorg. Claim verification checks all retained inclusions against the locally selected best-work chain and uses an active, mature proof when one exists. Keep untrusted received bytes in a separate bounded pending-validation table: an invalid or unresolved payload must not overwrite validated evidence or suppress another inclusion. Pending proofs with missing headers or unresolved chain membership can expire or be evicted without being classified as invalid. A block established not to be on the selected best-work chain is inactive, not invalid. On reorg, old inclusion records remain available for later chain changes; a fresh inclusion has its own record and is independently validated and relayed.

If a reorg removes an inclusion, mark that proof inactive and prevent new claims from using it. Before cementing any Fastcoin claim that depends on Bitcoin evidence, recheck under synchronization with Bitcoin header-chain updates that its proof remains on the selected best-work chain and still meets the configured confirmation threshold. Apply this check to dependencies reached during cementing as well as the block initially being cemented. If the check fails or chain status is unresolved, return a distinct deferred result, release the ledger write transaction, and stop retrying that target in the active cementing loop. Register the deferred target against the observed Bitcoin evidence/header generation before releasing the transaction; after release, recheck that generation and enqueue immediately if it changed, so an update cannot be lost between the eligibility check and waiter registration. Later relevant proof or header-chain changes wake the target; unrelated cementing continues. Test a reorg between claim admission and cementing, including a claim reached through a dependency, and test an update that lands just before waiter registration. Verify deferral does not spin and resumes after reinclusion. A valid same-txid reinclusion has a different block hash and atomically becomes the active proof. Already cemented Fastcoin blocks remain irreversible; Bitcoin reorg handling does not roll them back under this proposal.

## Candidate lifecycle, provider completeness, and conflicts

- Retain an unconfirmed candidate while complete provider history continues to report it. A bounded or failed scan is not complete. For each exact account script matched by a candidate, a failed or capped response from a provider queried for that script makes the scan incomplete and may add observations but must not conclude that an absent candidate is gone. Remove a candidate due to absence only after successful complete history from providers capable of indexing every exact matched script. If there is no configured provider capable of indexing a matched script, absence for that script is unknown. An unsupported `OP_RETURN` index does not block absence checks for a candidate that matched only `OP_0`; it makes absence for an `OP_RETURN` match unknown.
- Electrum script history can include transactions that fund or spend the queried script. Provider history is a discovery and local-cleanup signal, never proof of Bitcoin validity or absence. Providers that do not index `OP_RETURN` cannot establish complete history for that script; mark it unavailable/incomplete rather than treating a missing transaction as grounds for local removal. If the source cannot establish complete history for a candidate, it may still discard it on its bounded local TTL, but not because provider history established absence.
- When a competing transaction spends an input of an unconfirmed candidate and wins confirmation, the original transaction should disappear from the destination script history. Remove it locally after a complete scan confirms its absence. The first protocol version has no withdrawal message, so peer copies remain until their fixed leases expire. The source does not need to independently monitor all candidate input outpoints. If the original later reappears in provider history, it can be rediscovered.
- A candidate's own inputs being consumed by that candidate after it confirms is normal. A reorg that removes its inclusion proof demotes it to an unconfirmed candidate if providers still report it. Otherwise, remove it locally only after the complete-history rule above is satisfied; if history is incomplete, retain it until the local candidate TTL expires. Peer copies expire on their leases because the first protocol version has no withdrawal message.
- For provisional spend alerts, parse transaction inputs and retain the full SegWit witness. A spender may have no burn outputs and still be relevant: match an input to a locally retained OP_0 output, then check that the final witness item hashes to the 32-byte P2WSH program. Log a potential preimage warning and gossip the raw transaction without waiting for a Merkle proof. This initial alert path does not execute the witness script, so operators must treat it as provisional. It never changes claim validity or ledger accounting.

See [Electrum protocol history](https://electrum-protocol.readthedocs.io/en/latest/protocol-basics.html) for script history behavior. Candidate gossip receivers filter deposit transactions by outputs matching accounts in their own signed ledger. Spend-alert transactions are separately accepted only when an input matches a locally tracked `OP_0` outpoint.

## Lease and recovery semantics

The first protocol version has no refresh or withdrawal wire records. Each peer announcement creates a fixed 24-hour candidate lease starting at first receipt; duplicates do not extend it. A persistent recently-seen cache suppresses candidate replays for 48 hours and separately deduplicates spend-alert messages by `(Bitcoin network, txid, purpose)`. The cache is capped at 10,000 records and evicts the earliest-expiring entry when full. A locally provider-discovered candidate may be retained or removed according to the complete-history rules above, independently of the peer lease. A lease or cache expiry removes only an unconfirmed raw candidate, never a validated or pending proof. Peer-only nodes may recover missing or expired data through an account/txid-scoped fetch from a provider-backed peer; this is recovery, not primary discovery. A later provider-backed rediscovery is a fresh local observation and may be announced again.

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
5. Parse SegWit inputs and gossip provisional OP_0 preimage alerts; later add full Bitcoin Script execution if alerts need to establish consensus-valid spendability. Alerts do not reject or alter Fastcoin accounting.
6. Add multi-node tests for unconfirmed candidate relay, locally validated one-confirmation proof relay, maturity-gated claims, proof-before-header, same-txid reinclusion/reactivation, reorg recovery before cementing, no-spin cementing deferral and event-driven retry, incomplete provider history by script capability, candidate eviction after conflicting confirmation, lease/replay behavior, and `OP_0` spend alerts. Test the maximum accepted transaction size and rejection of a transaction one byte over the limit.

## Explicit non-goals

- No false/open Fastcoin blocks or automatic claims.
- No claim rejection solely because an `OP_0` output spend is observed; it raises an alert.
- No Bitcoin Core or Electrum dependency for ordinary receiving peers.
- No claim that a transaction Merkle proof proves that its inputs were valid or that an output remains unspent. The current SPV model validates headers and inclusion proofs; full Bitcoin block/UTXO validation is outside this proposal.
