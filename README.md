# poi-core

The independent core of **Proof of Invariant (PoI)**.

`poi-core` is designed to remain independent of consensus engines, blockchain
runtimes, networking implementations, and storage backends.

## Workspace

- `poi-types` — foundational identifiers, invariant interface, evidence and
  verification-proof types.

## Initial design boundaries

- An object's existence is not created by recognition or verification.
- Verification is an operation over evidence and a defined invariant.
- Evidence is input to verification; a proof is the verifiable result produced
  by an invariant implementation.
- This initial crate defines interfaces and data structures only. It does not
  claim cryptographic soundness or implement a consensus or finality protocol.

## Development

Run the tests:

```sh
cargo test --workspace
```

Check formatting:

```sh
cargo fmt --all -- --check
```
