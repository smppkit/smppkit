# smppkit: rules for coding agents

smppkit is a simple, testable SMPP 3.4 client for Rust, with a built-in mock SMSC.

## Layout

- `crates/smppkit`: the library.
  - `src/codec/`: I/O-free PDU encoding and decoding. No tokio, no I/O here.
  - `client` feature (planned): async ESME client on tokio.
  - `testkit` feature (planned): mock SMSC for tests.
- `crates/smppkit-cli`: the `smppkit` binary (`mock`, `send`), not published.

## Rules

- SMPP 3.4 only. Cite the spec section in doc comments when implementing a PDU or field.
- Decoding never panics on untrusted bytes: no `unwrap`, indexing or slicing that can fail on input data. Return `DecodeError`.
- Every PDU gets a test with raw wire bytes (hex with one comment per field) and an encode/decode round trip.
- Every public item has a doc comment. `cargo doc` must build without warnings.
- Keep dependencies minimal. Ask before adding one.
- Before proposing a change, run:
  `cargo fmt --all && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-features`
- All changes go through a pull request. Never push to `main`.
