# Fastcoin Whitepaper

*Version 1.0 · December 2026*

Fastcoin is a peer-to-peer currency issued against Bitcoin burns. A user sends BTC to an output derived from their Fastcoin account and signs a claim on the Fastcoin ledger. After the Bitcoin deposit reaches the required confirmation depth and the claim is confirmed by Fastcoin representatives, the balance can be transferred through Fastcoin account chains. Burning 1 BTC makes 1 FAST eligible for issuance. The burn is irreversible and creates no right to redeem FAST for BTC.

## Bitcoin burns and issuance

A funding address encodes the 32-byte Fastcoin account public key as a native SegWit version 0 witness program. The output is a P2WSH output: spending it would require a witness script whose SHA-256 hash equals the account public key. The construction relies on finding such a script being computationally infeasible. The Fastcoin account key signs the ledger claim; it does not unlock the Bitcoin output. Bitcoin retains the output in its UTXO set. See [BIP 141](https://bips.dev/141/).

A claim is an ordinary signed Fastcoin state block that references the Bitcoin transaction ID. A separate local Electrum SPV verifier checks Bitcoin headers and Merkle inclusion proofs against its selected chain and identifies outputs paying the account's exact funding script. The Fastcoin node independently checks the claim signature and ledger rules, then records consumed outputs and issued balance atomically. Each Bitcoin output can issue FAST only once on a given Fastcoin ledger. Amounts use integer units: one satoshi makes 0.00000001 FAST, and one BTC makes 1 FAST. There is no funded genesis account or premine.

SPV verification proves transaction inclusion against the verifier's locally validated header chain. It does not perform full Bitcoin node validation or guarantee that remote Electrum servers provide a complete view of Bitcoin history. The node relies on its configured local verifier for Bitcoin facts while enforcing Fastcoin's own account, identity, amount, and ledger rules.

## Maturity and finality

A matching claim may enter the ledger provisionally before its Bitcoin deposit reaches maturity. The claim and its uncemented descendants cannot first cement without a current, locally mature Bitcoin verdict. Balances whose uncemented ancestry contains an immature or unverifiable claim do not contribute eligible voting weight. Once eligible, the claim uses ordinary Fastcoin representative voting. The network profile defines its Bitcoin confirmation threshold; the deposit block counts as confirmation one.

If synchronized Bitcoin history drops a deposit before its claim cements, Fastcoin can roll back the provisional claim and dependent blocks. A recorded final vote cannot be revoked, but first cementing still requires current local Bitcoin maturity. Once a claim cements, existing nodes preserve that Fastcoin history, including FAST transferred from it, even if Bitcoin later reorganizes and removes the deposit.

A node starting from an empty ledger validates claims against its current Bitcoin view. If that view no longer contains a burn, the node refuses to import the affected claim and dependent history. Existing nodes may retain that history, so recovery can require manual operator action. A peer's assertion that a claim previously cemented does not replace current Bitcoin evidence during bootstrap.

## Issuance cost and market price

The burn ratio sets a reference cost for issuing new FAST. If FAST trades below 1 BTC per FAST, before fees, someone who wants FAST can buy it more cheaply than minting it. That can redirect demand to existing holders and slow new issuance. The price can remain below the burn cost if buyers do not absorb available supply.

Above the burn cost, a buyer can pay a premium for immediately spendable FAST or burn BTC and wait. A shorter maturity period can bring new issuance to market sooner. A longer period can make immediate delivery more valuable while giving a Bitcoin deposit more time to settle. Any premium depends on demand, available inventory, fees, and the value buyers place on waiting. Neither the burn ratio nor the confirmation period sets a market price. Fastcoin makes no market or redemption offer.
