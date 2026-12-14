# Mevent Core

Event reconciliation primitives for the proposed Mevent continuity infrastructure, initially targeting EVM-compatible Robinhood Chain.

## Status
Early development. This crate compares an observed event set against a supplied reference set. It does not authenticate block headers, reconstruct receipt tries, prove completeness of the reference, or connect to a live chain. Never treat its output alone as a cryptographic proof.

## Run
Requires stable Rust. Run `cargo test`.

Event identity is (chain ID, block hash, transaction hash, log index). A reference must be sourced from independently authenticated receipts in a production system. Reorganizations require replacing the reference with the canonical finalized block set. Duplicate and unexpected events remain visible in the reconciliation report.

No token contract or service is deployed by this repository.
