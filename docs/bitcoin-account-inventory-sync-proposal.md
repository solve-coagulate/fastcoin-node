# Bitcoin account inventory synchronization

## Goal

Let a node learn which Bitcoin candidate transactions and proofs another node has for an account, including data discovered before the new node connected. Live candidate gossip remains useful, but by itself it cannot fill this startup gap.

## Summary

Nodes that enable Bitcoin P2P inventory synchronization advertise a dedicated capability. After connecting to a capable peer, a node exchanges a bounded inventory of Bitcoin-aware accounts. Each entry identifies the Fastcoin account, its Nano height (zero for a signed pre-open announcement), the number of retained Bitcoin transactions, and an XOR digest of their txids. A separate count and XOR digest track retained evidence identities `(txid, inclusion block hash)`, so a reorged proof and its replacement are distinct inventory items.

Equal counts and digests mean the corresponding inventories are treated as equal. Candidate IDs and proof IDs are inventoried separately, so a retained proof remains discoverable even if its candidate-cache row was evicted. Proof identity is the hash of the concatenated `(txid, inclusion block hash)` pair; XOR is applied to those pair hashes, avoiding cancellation when different transactions share an inclusion block. For a mismatch, the requester supplies its exact candidate and proof ID lists, and the peer sends only missing records in the existing `0x08` Bitcoin data envelope. Responses carry a random request token and are accepted only from the requesting peer while the request is pending. Records are stored and validated using the existing Bitcoin candidate/evidence paths; inventory synchronization never creates a Nano ledger block or a claim by itself.

The count plus XOR digest is a compact practical comparison, not a cryptographic set commitment. A mismatch causes exact txid-list comparison before requesting data, so digest collisions cannot cause a peer to skip data once the detailed exchange starts. Peers and pages are bounded, and transfers are deduplicated and subject to existing record validation and storage limits.

## Inventory scope and data

- Include ledger accounts and signed pre-open announcements for which the node has retained Bitcoin candidate data.
- A summary contains account, Nano height, candidate count and XOR, plus evidence count and XOR over hashed `(txid, inclusion block hash)` identities, using the same byte order on both nodes.
- Each account summary is its own bounded record. Exact txid lists are bounded by the existing candidate storage limit.
- The current wire exchange supports at most 1,000 candidate IDs and 50,000 proof IDs per account in one exact-list request. Larger proof histories need paged inventory IDs before the node can reconcile the full history.
- Bitcoin evidence remains attached to its transaction and is transferred through the existing Bitcoin data framing. The receiver independently validates transaction/account matching and any proof before treating it as verified evidence.
- Synchronization is peer-to-peer and does not require a local Electrum or Bitcoin Core backend. SPV-backed nodes remain discovery sources; they are not trusted as proof validators.

## Protocol outline

1. Negotiate inventory support through the node capability bit.
2. Exchange per-account summary records in the existing `0x08` Bitcoin data envelope.
3. On a summary mismatch, request that account's bounded exact candidate and evidence txid lists.
4. Transfer only missing candidate/evidence records using existing `0x08` record kinds, with replay limits and bounded transfer state.
5. Validate, persist, and relay accepted records through the current candidate/evidence machinery.

Zero-height announcements are represented as inventory entries only when the node has accepted and retained the signed announcement under the existing account-discovery rules. They are not inserted into the Nano ledger.

## Limits and failure handling

- Inventory is an anti-entropy hint, not consensus or proof of completeness.
- Bound page size, in-flight accounts, outstanding data requests, per-peer inventory requests, per-response bytes, and total retained data. Responses carry at most 128 data records and 8 MiB per pass. If a response is interrupted or reaches its cap, the serving peer retains per-account candidate and proof cursors, alternates which record type goes first, and repeats the summary after six seconds; each exact inventory omits records already retained by the requester so later records can make progress. Only validated retained proofs are advertised or included in exact request lists; pending proofs are excluded until header validation promotes them.
- Ignore unknown optional inventory messages from peers without the capability; do not send inventory to legacy peers.
- Disconnect or discard malformed, oversized, mismatched, or invalid records according to existing P2P validation policy.
- Reorg handling remains governed by the existing header/evidence validator; inventory replay must not make stale proof active.

## Configuration

Inventory synchronization follows the existing Bitcoin P2P enablement and receives its own capability/config flag so nodes can keep local SPV, Bitcoin header/evidence exchange, candidate gossip, and account inventory synchronization independently enabled.

## Rollout

The initial implementation uses the existing generic Bitcoin record framing, with new inventory record kinds under the inventory capability. Exercise peers with different and equal inventories, zero-height announcements, repeated sync, unknown capabilities, bounds, and reorged evidence. Keep the inventory capability off when the Bitcoin P2P subsystem is disabled.
