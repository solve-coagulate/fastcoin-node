# Signed Bitcoin account discovery proposal

**Status:** Implemented on `codex/bitcoin-account-discovery`; focused build and tests pass, with a fresh independent rereview in progress.

## Goal

Let a wallet with no local SPV provider discover Bitcoin transactions for a new Fastcoin account through peers. A node may retain an account announcement only after it finds at least one matching Bitcoin transaction. That transaction can then be shown in the GUI before a Fastcoin claim exists. Bitcoin evidence remains subject to independent local validation, and discovery never creates a Fastcoin ledger block or balance change.

## Wallet behavior

The in-process Qt wallet reads its connected node's configuration directly:

1. If Bitcoin support and SPV providers are configured, the GUI checks local records and uses the node's SPV-backed history lookup for both `OP_0 <account>` and `OP_RETURN <account>` scripts. It does not make a P2P account announcement.
2. If no SPV providers are configured, the GUI checks local records and, when account discovery is enabled, asks the wallet to sign an account announcement for P2P discovery.
3. If neither SPV nor P2P discovery is available, the GUI can show locally retained candidates, evidence, and ledger claims only.

The choice is based on node configuration, not whether a particular provider responded to the latest query. A user can refresh and reannounce if the first request found no transaction or the Bitcoin transaction had not yet been sent. The wallet only announces when the local page has no deposits and no SPV endpoints are configured.

## Signed account announcement

The announcement reuses the normal serialized Nano `state_block` type as an ownership proof. Its canonical hashable fields are:

- `account`: the wallet account's public key;
- `previous`, `representative`, `balance`, and `link`: all zero;
- `signature`: signed by the private key for `account`;
- `work`: valid work for the account root.

This is not a ledger block. The node verifies the exact canonical field values, signature, and work, then routes it through the discovery handler without sending it to the ledger block processor. The signature proves control of the Fastcoin account; the work provides a basic spam cost. The signature and work are reusable proofs for that account: they do not authenticate a request ID, expiry, or each later search. Request IDs are random route-correlation values in the existing record envelope, while the in-memory replay cooldown is keyed by account (each node is already bound to one Bitcoin genesis) and lasts 30 seconds.

## Capabilities and configuration

Use two peer capability bits:

- `bitcoin_account_discovery`: the peer understands discovery announcements and can relay them or answer from local retained data.
- `bitcoin_account_search`: the peer has an SPV-backed Bitcoin history source and can search address history locally.

A search-capable peer advertises both. The search bit describes configured capability, not guaranteed provider availability for every request. Peers without search support may still relay requests toward a search-capable peer. Nodes only send discovery records to peers advertising `bitcoin_account_discovery`; existing peers that do not advertise it are never sent the new record kind.

Add `fastcoin_bitcoin_account_discovery_enabled`, defaulting to `true`, subordinate to both `fastcoin_bitcoin_enabled` and the master `fastcoin_bitcoin_p2p_enabled` switch. When disabled, do not advertise the discovery capability, initiate announcements, accept discovery records, or relay them. The `bitcoin_account_search` capability is advertised only when discovery and P2P are enabled and at least one SPV provider is configured. Provider endpoints themselves are not advertised.

Candidate/proof/spend-alert gossip remains controlled by `fastcoin_bitcoin_gossip_enabled`. Since account discovery is solicited, the discovery request and its correlated result use the discovery capability even when unsolicited candidate gossip is disabled. Bitcoin headers and `blocks_random` evidence keep their existing independent capabilities and controls.

## Wire format and routing

Reuse the existing `asc_pull_ack` `bitcoin_gossip` envelope (`0x08`), its length-framed `evidence_records`, chunking, and standard `state_block` serialization. Implemented inner kinds are signed account announcement (4), raw transaction result/watch update (5), and proof result/watch update (6). Kinds 5 and 6 carry the account in the body and request ID in the envelope block-hash field; later watch updates use a zero request ID. The ID is part of the chunk reassembly key. Discovery kinds are gated by `bitcoin_account_discovery`, independently of ordinary candidate gossip. The current `0x08` dispatch inspects the record kind before applying its capability gate; ordinary candidate/proof/spend-alert records keep their existing gate.

The relay keeps an in-memory route per account and request ID for two minutes. Each entry records the announcement, downstream peers, any upstream peer, and expiry. A result is accepted only when its account and request ID match a live route and it arrives from a peer on that route; a later update is accepted only for a retained watch. An exact request replay cannot replace a live route, and a request ID cannot bypass the account replay cooldown. Search-capable peers are tried first; if none returns a positive result within two seconds, the request falls back to discovery-only peers. Routes and per-route results/proofs are bounded. Only positive results are sent; there is no explicit negative/coverage response. Results and proofs are deduplicated by route and their candidate/evidence store keys.

After the initial route expires, a provider-backed node may publish subsequent matches as kind 5/6 watch updates with a zero request ID. A receiver accepts an update only for a retained matching watch, verifies the transaction id and exact positive-value output script, and independently validates any included proof. It then forwards newly accepted data to discovery peers, excluding the source. Pending proofs with missing headers are not marked verified; when headers arrive and validation succeeds, the proof is emitted as a kind 6 update even if ordinary candidate gossip is disabled. The account watch is stored in the bounded candidate row alongside the signed announcement (candidate table limits: 1,000 rows and 64 MiB of transaction bytes), so evicting/removing its last associated candidate also removes the watch. A valid account-open block clears the announcement from its candidate rows while preserving transaction/evidence data. Chunk reassembly state expires separately from retained evidence.

Old peers that predate top-level `0x08` may reject an unknown ASC type during deserialization. A peer that knows `0x08` but not the new discovery record kinds may skip those inner records. Capability negotiation is required in either case; do not rely on either behavior as a delivery mechanism.

## Search, validation, and retention

1. On admission, reject a discovery request if a ledger account already exists. Recheck that the account is still unopened in the write transaction used to store a matched candidate/watch association; this prevents a delayed result racing with a ledger open from restoring a watch.
2. Relays check their bounded candidate cache for matching data. A search-capable node also queries both burn-script histories through its configured SPV provider(s).
3. A matching output makes the request eligible for retention, including a zero-confirmation transaction. Fetch and parse the raw transaction, recompute its txid, and verify that at least one positive-value output exactly matches the account's `OP_0` or `OP_RETURN` script. A mempool candidate can be displayed with zero confirmations but cannot be claimed until a valid mature proof exists. If the transaction was already seen for another account, validate its raw bytes once but create a separate candidate association for each matching account.
4. For confirmed transactions, obtain the raw transaction and Merkle proof. Verify txid and inclusion against the node's locally validated Bitcoin header chain. Never treat the SPV provider's assertion alone as proof. If required headers are missing, keep only bounded pending evidence and retry after header synchronization; do not mark it verified.
5. After a match, persist the signed announcement alongside the candidate association and persist any validated proof, subject to bounded storage. Return positive results along the request route and relay them to peers participating in that discovery request. Subsequent Bitcoin transactions for the watched account can be discovered while the watch remains active.
6. If no matching transaction is found, do not persist the announcement. Expire the in-flight route state and request; the wallet can issue another announcement later.
7. Unconfirmed observations obey the existing candidate lease and provider-completeness/conflict rules. Complete provider history may remove a candidate early when it is absent; incomplete or unsupported script history cannot establish absence. Regardless of provider completeness, remove the watch once its last qualifying candidate or active evidence association expires, is evicted, or is invalidated. An inactive historical proof alone does not keep a watch alive. Independently validated evidence follows the existing multi-inclusion and reorg retention rules.
8. When a valid Fastcoin ledger block arrives for the account, delete the announcement/watch permanently on each peer. Keep transaction candidates and Bitcoin evidence in their existing stores, independent of the announcement. If an accepted-but-not-cemented block is later rolled back, the wallet may announce again; deleting the watch does not delete retained Bitcoin data. Apply the account-existence check again before accepting a late result or writing its watch association.

Candidate transactions do not create Fastcoin claims. Claim creation remains a normal signed Fastcoin state receive that references the Bitcoin txid, and it remains subject to existing output accounting, locally validated proof, maturity, and cementing rules.

## Resource controls and privacy

Verify signature and work before forwarding. Since the work/signature can be reused, rate-limit each account independently of request ID with a 30-second monotonic cooldown. Bound route entries to 1,000, route lifetime to two minutes, candidate storage through existing table limits, and response history to the wallet page size (16 transactions per search). Search runs on node workers, not the network message thread. The current implementation has no explicit negative response when no match is found; the wallet can refresh after cooldown.

An announcement reveals that its public account key is controlled by someone able to sign for it. It carries no private key material.

## Tests

- Candidate-store tests cover signed announcement persistence and clearing; capability tests cover the master and per-feature switches. The existing SPV suite covers both burn script forms and independent evidence validation. Legacy v1 candidate gossip remains covered by the original gossip tests.
- A two-node integration test signs an unopened-account announcement, routes it to a peer with a cached matching transaction, and verifies the wallet node retains the correlated result and signed watch.
- Remaining test work: direct malformed signature/work cases, request replay and relay-loop cases, search-first fallback timing, watch-update deduplication, pending-proof promotion after header sync, and account-open cleanup for both state and legacy open blocks.
- Add an end-to-end two-node GUI/SPV fixture to exercise an unconfirmed result, confirmed proof, claim readiness, and later watch update. Explicit negative/partial-history status remains a future improvement.
- Matching requests persist the signed announcement and all matching transactions, including several outputs and several transactions. Verify one Bitcoin transaction can be associated with several watched accounts. Later watch updates reach retained watches after the initial route expires across an SPV node → relay → wallet path, including when the relay initially lacks headers and ordinary candidate gossip is disabled; after header sync, it relays the newly validated proof as a watch update without recreating an expired watch.
- A valid Fastcoin ledger block removes a watch while preserving candidate/evidence records, including when a late reply arrives concurrently. Cover rollback of an uncemented block, watch expiry after its last qualifying candidate/evidence is removed, and reannouncement.
- Feature-disabled nodes ignore and do not relay discovery records. Existing peers without the capability are never sent the new record kind.
- Exercise per-peer/global bounds, provider failures, timeout, repeated wallet announcements, malformed chunking, response truncation, and missing Bitcoin headers.
