# Duplicate header decode experiment

`remove-duplicate-decode.patch` changes `BitcoinSpvVerifier::stage_header_record` and `accept_header_record` to take the hash from the already validated `HeaderCandidate`, avoiding a second deserialization and hash of each raw header.

The patch passed `cargo fmt --check`, all 8 SPV crate tests, and a Fastcoin node build. A clean sync against the standard public seed and configured Testnet4 SPV providers reached 104 cemented blocks with zero unchecked in 63.77 seconds. The current record is 63.07 seconds, so this run did not show an improvement. Benchmark data remains in `target/fastcoin-header-decode/`.
