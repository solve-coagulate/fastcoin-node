# Bitcoin candidate and proof gossip proposal

**Status:** Proposal. Local provider-backed candidate retention is implemented; peer gossip, early proof exchange, and spend alerts are not.

## Goal

Let a node that discovers a Bitcoin transaction for an account already present in its signed Fastcoin ledger share it with peers immediately. Nodes should retain relevant transactions and proofs before a Fastcoin claim exists. Bitcoin evidence must never create a Fastcoin claim by itself.

Most nodes should be able to receive and relay relevant Bitcoin data without operating an Electrum server or Bitcoin Core. A subset of nodes may use untrusted SPV providers for discovery. Every receiving node validates the data it uses.

## Data flow

1. A provider-backed node scans the two burn scripts for known signed accounts: `OP_0 <32-byte account>` and `OP_RETURN <32-byte account>`.
2. When a provider reports a matching transaction, the node fetches its raw bytes, recomputes the txid, verifies the exact output script, and stores it as a bounded candidate. A zero-confirmation report is only an observation, not Bitcoin proof.
3. The node broadcasts the candidate as soon as it is stored. The message carries Bitcoin network identity, txid, and raw transaction bytes. It does not need to include an account id; the receiver checks outputs against its own signed ledger accounts.
4. A receiving node accepts and relays a candidate only after recomputing the txid and finding a matching output for an account in its own ledger. It deduplicates by txid and sends the announcement onward once, excluding the sending peer.
5. As soon as a provider supplies an inclusion proof for a transaction with one confirmation, the source broadcasts the proof. Peers validate it against their locally validated Bitcoin header chain and retain it as provisional evidence, even if it has not reached Fastcoin's required confirmation count.
6. A Fastcoin claim remains subject to the configured Bitcoin confirmation threshold, exact output matching, and outpoint accounting. Candidate or proof gossip never creates a claim or changes Fastcoin balances.

`OP_0` output spends are treated as an emergency invariant violation: a verified spend should raise a prominent siren-level alert and be gossiped to peers. It must not silently rewrite or reject Fastcoin accounting. `OP_RETURN` outputs are unspendable and do not have this UTXO-spend check.

## Peer message format

The existing `asc_pull` `blocks_random_evidence` payload uses tag `0x08` for explicitly length-framed Bitcoin records. Its record decoder currently accepts only a complete version-1 transaction plus Merkle proof, and limits each record to 60 KiB. Reuse that outer Bitcoin record framing, but add a capability-gated candidate record variant for raw transactions and a proof record variant for inclusion evidence. The current response is request/reply and claim-oriented, so unsolicited candidate gossip needs a new capability-gated message path or a defined gossip extension; it cannot be treated as an ordinary claim-evidence reply.

Each record is bounded. A transaction that does not fit in one record is sent in ordered chunks with a transfer id (txid), total length, offset, and chunk bytes. The receiver caps concurrent transfers and total reassembly bytes, rejects inconsistent or overlapping chunks, and recomputes the txid after reassembly. A zero-length end marker may terminate a transfer if the framing uses a continuation convention; it must be an explicitly typed marker associated with that transfer, not an untyped empty TCP frame. A full-sized final chunk must still be unambiguous.

Advertise support through a new Bitcoin-candidate capability so old peers never receive a new message type. Reuse the existing Bitcoin header exchange; peers validate inclusion evidence against their own selected best-work chain. If headers are missing, keep evidence in a bounded pending queue and retry validation after header sync.

## Candidate lifecycle and conflicts

- Keep an unconfirmed candidate while successful provider history continues to report it. The current node already drops a local candidate when all configured providers complete the account scan and omit its txid.
- A confirmed competing transaction that consumes an input of an unconfirmed candidate makes that candidate unable to confirm on the active chain. As providers update the destination script's history, the original unconfirmed transaction should disappear; the source then removes and retracts it. A peer that learned it only through gossip expires it unless the source refreshes it. If the original later reappears in provider history, it may be discovered and gossiped again.
- A candidate's own inputs being consumed by that candidate after it confirms is normal. A reorg that removes its inclusion proof demotes it to an unconfirmed candidate if providers still report it; otherwise it is dropped. A newly mined inclusion gets a fresh proof for the new block.
- Provider history is a discovery and withdrawal signal, not proof of absence. Receiving nodes validate any positive inclusion proof independently. For a spendable `OP_0` output, a detected spend is an alert condition under the current protocol assumption, not a claim rejection rule.

Electrum script history includes transactions funding or spending the queried script ([protocol details](https://electrum-protocol.readthedocs.io/en/latest/protocol-basics.html)). It can therefore surface a spend of a watched `OP_0` output. The parser currently exposes transaction outputs but skips input outpoints. Add input parsing so nodes can identify the spent outpoint and emit the alert. Detecting a competing spend of an unconfirmed candidate's unrelated funding input is separate from querying the destination account script; the simple eviction path is that the original candidate disappears from provider history after the conflict wins.

## Limits and relay behavior

- Deduplicate each transaction by `(Bitcoin network, txid)` and relay only on first accepted observation or meaningful state change (new proof, reorg, or withdrawal).
- Recheck that at least one output matches a locally known signed account before storing or relaying a candidate. Drop unrelated transactions.
- Bound record size, per-peer queues, in-flight reassemblies, candidate count, raw-byte storage, and gossip rate. Reuse the existing local limits of 1,000 candidate records and 64 MiB as initial cache ceilings.
- Use a short refresh lease for peer-only candidates. Provider-backed nodes can issue an explicit withdrawal when a candidate disappears from complete provider history. A withdrawal is advisory; a later provider observation can reintroduce the txid.
- Preserve candidate and proof data separately from the unchecked-claim evidence queue. Claim processing must not be required for transaction discovery or proof retention.

## Rollout steps

1. Add and test the candidate record and chunk framing, including exact-maximum-size and zero-length termination cases.
2. Add the capability-gated broadcast path, receiver-side txid/script validation, deduplication, and bounded relay.
3. Broadcast a proof immediately at first confirmation and accept provisional evidence without a pending Fastcoin claim.
4. Revalidate stored proofs after header-chain changes; invalidate proofs on reorg and refresh or drop the matching candidate.
5. Parse input outpoints and send a siren-level alert when an `OP_0` output spend is confirmed. Do not reject Fastcoin accounting on that signal.
6. Add multi-node tests for unconfirmed candidate relay, proof at one confirmation, maturity-gated claims, reorg recovery, candidate eviction after conflicting confirmation, and OP_0 spend alerts.

## Explicit non-goals

- No false/open Fastcoin blocks or automatic claims.
- No claim rejection solely because an `OP_0` output spend is observed; it raises an alert.
- No Bitcoin Core or Electrum dependency for ordinary receiving peers.
- No claim that a transaction Merkle proof proves its inputs were valid or that an output remains unspent. The current SPV model validates headers and inclusion proofs; full Bitcoin block/UTXO validation is outside this proposal.
