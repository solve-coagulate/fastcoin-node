# Fastcoin Whitepaper

*Version 1.0 · December 2026*

Fastcoin is a peer-to-peer currency issued against Bitcoin burns. A user sends BTC to an output derived from their Fastcoin account and signs a claim on the Fastcoin ledger. After the Bitcoin deposit reaches the required confirmation depth and the claim is confirmed by Fastcoin representatives, the balance can be transferred through Fastcoin account chains. Burning 1 BTC makes 1 FAST eligible for issuance. The burn is irreversible and creates no right to redeem FAST for BTC.

## Bitcoin burns and issuance

A funding address encodes the 32-byte Fastcoin account public key as a native SegWit version 0 witness program. The output is a P2WSH output: spending it would require a witness script whose SHA-256 hash equals the account public key. The construction relies on finding such a script being computationally infeasible. The Fastcoin account key signs the ledger claim; it does not unlock the Bitcoin output. Bitcoin retains the output in its UTXO set. See [BIP 141](https://bips.dev/141/).

A claim is an ordinary signed Fastcoin state block that references the Bitcoin transaction ID. A separate local Electrum SPV verifier checks Bitcoin headers and Merkle inclusion proofs against its selected chain and identifies outputs paying the account's exact funding script. The Fastcoin node independently checks the claim signature and ledger rules, then records consumed outputs and issued balance atomically. Each Bitcoin output can issue FAST only once on a given Fastcoin ledger. Amounts use integer units: one satoshi makes 0.00000001 FAST, and one BTC makes 1 FAST. There is no funded genesis account or premine.

SPV verification proves transaction inclusion against the verifier's locally validated header chain. It does not perform full Bitcoin node validation or guarantee that remote Electrum servers provide a complete view of Bitcoin history. The node relies on its configured local verifier for Bitcoin facts while enforcing Fastcoin's own account, identity, amount, and ledger rules.

## Maturity and finality

A node admits a Bitcoin-backed claim after its local verifier confirms the required Bitcoin depth. The deposit block counts as confirmation one. Once admitted, a claim supplies ordinary representative weight and follows the same voting, dependency, and cementing rules as other Fastcoin blocks.

A later Bitcoin reorganization does not change that local admission. Ordinary Fastcoin fork resolution can still remove an uncemented claim, in which case the outpoints are released and readmission requires a mature Bitcoin verdict. Once cemented, the Fastcoin history remains final under the usual representative rules.

A fresh node checks each claim against its current Bitcoin view. If a reorganization removes a burn after other nodes admit the claim, the fresh node may refuse to import the affected block and dependent history. Recovery may require operator action. The configured confirmation delay limits exposure to this divergence.

## Issuance cost and market price

The burn ratio sets a reference cost for issuing new FAST. If FAST trades below 1 BTC per FAST, before fees, someone who wants FAST can buy it more cheaply than minting it. That can redirect demand to existing holders and slow new issuance. The price can remain below the burn cost if buyers do not absorb available supply.

Above the burn cost, a buyer can pay a premium for immediately spendable FAST or burn BTC and wait. A shorter maturity period can bring new issuance to market sooner. A longer period can make immediate delivery more valuable while giving a Bitcoin deposit more time to settle. Any premium depends on demand, available inventory, fees, and the value buyers place on waiting. Neither the burn ratio nor the confirmation period sets a market price. Fastcoin makes no market or redemption offer.
