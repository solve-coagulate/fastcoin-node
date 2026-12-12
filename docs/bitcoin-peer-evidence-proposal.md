# Bitcoin evidence sharing proposal

**Status:** the node persists Bitcoin headers and claim proofs, exchanges them with capable peers, validates headers against network consensus rules, selects the best-work chain, verifies Merkle inclusion and maturity, and promotes matching pending claim evidence. Spend-proof exchange and discovery remain future work. Direct Electrum SPV providers are now optional, and every provider response is checked against the node’s own Bitcoin chain and claim rules.

## Goal

Let a Fastcoin node validate Bitcoin-backed claims from locally stored evidence and exchange that evidence with Fastcoin peers. Most nodes should eventually be able to run without operating Electrum or Bitcoin Core, while a subset of peers remains connected to Bitcoin data sources and supplies fresh headers and claim evidence.

The network needs only Bitcoin transactions relevant to Fastcoin claims, plus the Bitcoin headers needed to validate their inclusion and confirmation depth. It does not need to gossip every Bitcoin transaction or full Bitcoin blocks.

## Node roles

- **Bitcoin data-source nodes** connect directly to one or more Electrum SPV providers or another Bitcoin data source. They discover transaction proofs for known Fastcoin claims, follow fresh Bitcoin headers, and can detect relevant spend transactions. They publish evidence to Fastcoin peers, but their verdicts are not trusted by other nodes.
- **Ordinary Fastcoin nodes** do not need Electrum or Bitcoin Core. They request relevant claim evidence from peers, validate transactions and proofs against their own Bitcoin header chain, persist verified data, and serve it onward. They can also validate and relay spend proofs discovered by another node.
- **All nodes** independently validate the Bitcoin headers and evidence that affect their ledger decisions. A node that discovers data is a source, not an authority.

Discovery is separate from validation and relay. It is acceptable for only a subset of nodes to search Bitcoin data sources for new claim transactions or spent burn outputs, provided the resulting evidence is independently checked by every receiving node.

## Current behavior

An optional configured Bitcoin source can fetch a known transaction and proof, while Fastcoin nodes can also receive evidence and headers from peers. Source verdicts do not decide claims: the node uses the source only to retrieve candidate data, then independently validates its stored header chain, selects the valid chain with greatest cumulative work, checks transaction IDs and Merkle inclusion, and enforces confirmation depth. In the existing peer claim-evidence reply path, evidence is promoted only while a matching claim is waiting. The separate provider-backed account scanner can retain and promote mature candidates before any claim exists.

When a state receive's link is neither a known Nano block nor yet verifiable as a Bitcoin claim, the ledger reports `gap_source`. A recognized but immature Bitcoin claim reports `gap_bitcoin`. Both are held in Nano's local unchecked queue and retried when evidence or validated headers arrive.

Nano already has hash-addressed block requests, including `blocks_random`. A new response-only type, `blocks_random_evidence`, keeps the ordinary Nano block items and adds explicitly framed Bitcoin evidence items. Legacy peers still receive the original block-only response. Raw Bitcoin bytes are length-delimited and never parsed as Nano blocks.

## Proposed stages

### 1. Persist verified claim evidence in the node — implemented

The node persists raw transactions, network-scoped txids, inclusion heights and block hashes, Merkle branches, and transaction positions. It reparses transactions, recomputes txids, checks inclusion headers against its own best-work chain, and verifies each Merkle branch. Matching outputs are derived again for each account.

The node has a network-and-txid keyed ledger table for transaction/proof records. After an SPV provider or peer supplies a candidate claim proof, the node stores it only after local validation. The node now independently validates headers and evidence before treating a stored proof as trusted. Persist at least:

- Bitcoin network/genesis and transaction ID
- Raw Bitcoin transaction
- Inclusion height, transaction position, Merkle branch, and containing header reference
- Verification status/version as local cache metadata; derive matching output indexes, values, and scripts from the raw transaction when validating

Store transaction evidence once per `(Bitcoin network, txid)`, even if several outputs from it are claimed. Keep output consumption indexed by `(network, txid, vout)` so multiple matching outputs can be credited once and replay is rejected.

The node-owned database persists Bitcoin headers and cumulative chainwork. Evidence records received from peers stay pending until a matching claim exists and the proof validates against the locally selected best-work chain.

Before a claim is cemented, a Bitcoin reorganization that removes its inclusion from the node's active best-work chain makes that claim invalid locally; ordinary Fastcoin fork resolution may roll it back and release its outpoints. Once a claim is cemented, it is irreversible in that node's Fastcoin history and a later Bitcoin reorganization does not roll it back. This is local finality, not a guarantee that every node can reconstruct the same history: a new or rebuilding node must independently validate each Bitcoin-backed claim and may reject the affected block and dependent history if it cannot obtain a matching transaction proof on its current Bitcoin chain. Preserve and serve historical proofs for bootstrap where they remain valid; if a deep Bitcoin reorganization invalidates one, recovery may require operator action. The confirmation threshold limits exposure to this divergence but does not eliminate it. See the [whitepaper's maturity and finality policy](../WHITEPAPER.md#maturity-and-finality).

### 2. Exchange relevant evidence and spend proofs over Fastcoin peers — claim-evidence transport and validation implemented; spend proofs pending

When a Fastcoin node receives a state-block source gap, it can request that link's transaction evidence from a peer advertising the Bitcoin-evidence capability. For now, every missing state-block source link is eligible, including ordinary Nano hashes that turn out not to be Bitcoin txids; requests are deduplicated and capped at 256 queued/in-flight hashes. A peer may return evidence; Nano blocks keep precedence when the requested hash exists in the Nano ledger. Received records are parsed and retained only while a matching state claim remains in the unchecked dependency queue. The pending table is capped at 1,024 records, removes orphaned entries before insertion, and evicts the oldest record if still full. Pending evidence is rechecked after header updates and periodically: invalid or orphaned entries are removed, immature or header-incomplete entries remain, and valid mature proofs move to the trusted evidence table and trigger claim reprocessing. A pending copy is removed after its claim is cemented and matching trusted evidence is present. Peers without the record return an empty typed response.

The `blocks_random` request carries the transaction hash. Preserve Nano-block precedence when the requested hash is already present in the Nano ledger. Cap evidence records at 60 KiB and the whole response at the protocol's 16-bit payload limit. The record contains network genesis, txid, raw transaction, inclusion height, containing block hash, Merkle branch, and transaction position. Receivers bind returned records to a requested hash; only explicit state-claim evidence requests may place a record in the separate pending-evidence table. Header-chain and Merkle validation are required before promotion and are performed locally.

Advertise a Bitcoin-evidence capability in the existing node handshake and send the new response type only to peers that advertise support. Peers without the record return an empty typed response. Records over the size bound are omitted pending a chunking design.

The transaction ID in a Fastcoin state block's link can identify a Bitcoin transaction, while ordinary Nano receive links identify Nano send blocks. Preserve Nano-block precedence when the hash is present in the Nano ledger. A missing Nano source and an unavailable Bitcoin proof can look similar locally; the current broad lookup is best-effort and must not suppress ordinary Nano bootstrap recovery. A later refinement can recognize Fastcoin claim candidates before making peer requests.

Proof exchange is separate from Nano block propagation: peers still send and process the signed Nano state block normally. Bitcoin evidence supplies the external fact needed to verify its link and amount.

Spend discovery is a separate exercise from spend-proof validation and relay. A data-source node that finds a confirmed transaction spending a known burn outpoint can publish the spending transaction and its Merkle inclusion evidence, keyed by the spent `(txid, vout)`. Other nodes verify that an input references that outpoint and that the spending transaction is included in their active Bitcoin chain before raising a severe alert. This alert does not reject claims or alter Fastcoin accounting. A reorganization that removes the spending block must invalidate the spend proof and trigger re-evaluation.

### 3. Exchange and persist Bitcoin headers — transport, validation, and best-work selection implemented

Claim proofs alone are not enough for nodes with no Electrum or Core connection. Electrum providers supply bounded header ranges through `blockchain.block.headers(start, count)`. A node stores those headers and the active-height index in its ledger database. Fastcoin peers exchange ordered 80-byte headers through a capability-gated `asc_pull` request/ack. Requests carry up to 32 descending height/hash locator points and ask for at most 700 headers. Replies carry the start height, base hash, advertised tip, and the bounded header batch. Nodes without a direct provider use their current candidate tip as the next locator and can relay received headers.

Both locally sourced and peer-supplied batches are checked for header hash consistency, parent linkage, proof of work, network-specific difficulty transitions, median-time-past, future-time limits, applicable block-version minimums, and cumulative chainwork. The node maintains a validated best-work index separately from source/candidate indexes, and proof verification uses only that validated chain. A peer tip claim alone never selects the trusted chain. Header bootstrap begins from genesis when a node has no locator; checkpoints, peer diversity, and freshness policies remain open decisions before relying on peer headers for claim admission.

Header-sync support is advertised through the existing handshake capability flags. Batches fit within the message frame, and the sync loop is rate-limited. A node with no candidate locator starts from genesis; checkpoints and peer diversity/freshness policies remain open decisions before relying on peer headers for claim admission.

Some Fastcoin peers can continue to connect to Electrum or Bitcoin Core and discover new headers, claim transactions, and spend evidence. Most nodes obtain those objects from Fastcoin peers, verify them independently, and serve them onward. No Fastcoin peer should be trusted merely because it supplied a proof or header.

### 4. Remove the local verifier requirement and support general SPV sources — implemented for Electrum TCP

Nodes may configure multiple Electrum TCP endpoints using `fastcoin_bitcoin_spv_servers`; the list may be empty. Providers supply headers, script histories, raw transactions, and Merkle branches. The node ignores provider verdicts and locally validates Bitcoin consensus headers, cumulative work, txids, Merkle inclusion, maturity, account scripts, and output amounts before admitting a claim. Nodes without direct providers continue to use peer header and evidence exchange. Direct TLS endpoints and additional provider protocols are follow-up work. Spend evidence is not implemented yet; provider nodes can later discover spend proofs and distribute them without becoming authorities.

Nodes with Electrum providers scan accounts already present in their signed ledger for matching `OP_0` and `OP_RETURN` transactions. They retain matching transactions in a bounded candidate table before any Fastcoin claim exists, then promote mature transactions to locally validated Merkle evidence. Current cleanup removes a candidate when configured providers successfully finish an account scan and stop reporting it. The scanner's history cap and provider indexing differences mean that this absence check does not yet establish complete history for every exact account script. The candidate gossip proposal specifies a planned change: only treat absence as established when history is complete for the exact matched scripts; incomplete or unsupported indexes cannot establish it. Peer-only nodes still need a claim or a later explicit watch request to identify relevant Bitcoin activity. Candidate transaction gossip and early proof sharing are proposed in [the candidate gossip proposal](bitcoin-candidate-gossip-proposal.md).

## Validation rules to preserve

Every node must independently:

1. Parse the raw transaction and recompute its txid.
2. Match every exact positive-value burn output in the Bitcoin transaction whose 32-byte key belongs to the claiming Nano account. This includes P2WSH `OP_0 <32-byte key>` and exact `OP_RETURN <32-byte key>` outputs; a transaction may contain any number of either type for one or many Nano accounts. One Nano receive must claim the full sum of all still-unconsumed outputs in that transaction for its account, rather than selecting a subset. Different accounts may each claim their own outputs using the same Bitcoin txid, in separate Nano receives. A single Nano receive references one Bitcoin txid.
3. Verify the transaction's Merkle branch against the referenced header.
4. Verify that header belongs to the node's locally validated best-work chain and that the transaction meets the configured maturity threshold.
5. Reject already-consumed outpoints, duplicate output indexes, zero-value outputs, and amount mismatches.

The peer that served the data is never the source of truth. Only locally validated evidence may affect ledger admission.

## P2WSH spendability assumption

The existing `OP_0 <32-byte key>` output is a version-0 P2WSH output. It remains a Bitcoin UTXO; inclusion of its creating transaction does not prove that it has never been spent. Spending it requires a witness script whose SHA-256 hash equals the 32-byte witness program. Because the program is a randomly generated Nano public key, finding such a script is expected to be computationally infeasible, which is the practical burn assumption.

This is not a proof of unspentness. An SPV inclusion proof for the creating transaction cannot prove that no later transaction spent that output. The current protocol accepts practical P2WSH unspendability as the burn assumption. If a confirmed spend of an exact tracked `OP_0` outpoint is found, nodes should raise and gossip a prominent invariant alert; that alert does not reject a claim or rewrite Fastcoin ledger accounting. Consensus-level UTXO validation would require a fully validated Bitcoin chain/UTXO set or a separately authenticated UTXO commitment/proof scheme, and is outside this proposal. `OP_RETURN` outputs are provably unspendable and do not create UTXOs.

## Open decisions

- What header bootstrap checkpoints, peer diversity, and freshness rules are required for nodes with no direct Bitcoin connection?
- What retention and pruning policy keeps storage bounded while preserving bootstrap and replay validation?
