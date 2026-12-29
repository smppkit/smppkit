# smppkit: rules for coding agents

smppkit is a simple, testable SMPP client for Rust (3.4 and 5.0), with a built-in mock SMSC.

## Layout

- `crates/smppkit`: the library.
  - `src/codec/`: I/O-free PDU encoding and decoding. No tokio, no I/O here.
  - `src/receipt.rs`, `src/text.rs`: delivery receipts, text encoding and splitting. I/O-free too.
  - `src/session/`: what both ends of a session share (framing, window, keepalive). Private.
  - `client` feature: async ESME client on tokio.
  - `server` feature: async SMSC server on tokio (#49). Does not use the mock, nor the reverse.
  - `testkit` feature: mock SMSC for tests.
  - `tls` feature: rustls, for `client`, `server` and `testkit`. Turns none on.
- `crates/smppkit-cli`: the `smppkit` binary (`mock`, `send`), not published.
- `fuzz/`: the fuzz target of the decoder, outside the workspace. Run every week, see the README.
- `bench/`: the benchmark against smpp34, outside the workspace too. Run by hand, see the README.

## Crate and features

- One library crate, split by features. A new crate only when a feature cannot do the job: a binary, a proc macro, bindings for another language.
- Dependencies go one way: core (`codec`, `text`, `receipt`, `reassembly`, `privacy`) <- `session` <- `client`, `server`, `testkit`. `client` and `server` never depend on each other.
- The core has no dependency. CI checks it.
- A feature only adds things: it never turns another one on, nor changes its behavior.
- A new feature comes with working code, never empty, and joins the `features` job of the CI.

## Codec rules

- SMPP 3.4 and 5.0, plus a 3.3 compatibility mode (`SmppVersion`, §3.4 of the spec): one codec, not three. The version is negotiated at bind time, and a peer never receives anything that its version does not have (PDU, TLV, status). A section number alone is one of SMPP 3.4; write "SMPP 5.0 §4.4.1" for the other spec. Cite the spec section in doc comments when implementing a PDU or field, and check the number against the spec (`submit_sm` is §4.4, not §4.2).
- Decoding never panics on untrusted bytes: no `unwrap`, indexing or slicing that can fail on input data. Return `DecodeError`.
- A PDU body is fully consumed. For PDUs that accept optional parameters (see `.claude/smpp-pdu-reference.md`), bytes after the mandatory fields are TLV parameters (§3.2.4, §5.3) — parse them, never ignore them. For PDUs without optional parameters, trailing bytes must still be well-formed TLVs, which are ignored (§3.3: a receiver ignores optional parameters it does not expect); anything else is a decode error. Header-only PDUs are the one exception: whatever follows the header is ignored.
- Running out of bytes inside a body is a malformed PDU, not `Incomplete`. `Incomplete` is for framing only.
- Errors name the field that failed.
- Encoding validates input and returns `EncodeError`: spec max lengths, no NUL inside C-Octet Strings, `short_message` at most 254 bytes. Never use `as` to convert a length; use `try_from`.
- Responses with a non-zero `command_status` may come without a body (e.g. `submit_sm_resp`, §4.4.2). Decode that cleanly.
- Share code between PDUs with the same layout (`submit_sm` and `deliver_sm`) instead of copying it.

## Tests

- Every PDU gets a test with raw wire bytes (hex with one comment per field) and an encode/decode round trip.
- Every limit gets a test just under and just over it.
- Truncate a valid PDU at every offset: no panic, an error every time.

## Code quality

- Every public item has a doc comment. `cargo doc` must build without warnings.
- Keep dependencies minimal. Ask before adding one.
- Before proposing a change, run:
  `cargo fmt --all && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-features`

## Language

- Everything is in English: code, comments, messages, tests, sample texts, docs, commits, issues and pull requests.

## Workflow

- Work is tracked in GitHub issues, milestone `v0.1`. One issue = one branch = one pull request.
- Branch names: `fix/<issue>-short-name`, `feat/<issue>-short-name`, `docs/...`.
- The PR description says `Closes #<issue>` and what was tested.
- Add a line to `CHANGELOG.md` under `Unreleased`.
- All changes go through a pull request. Never push to `main`.
- Before merging, run the `/review-pr` skill (`.claude/skills/review-pr/`) and fix what it marks as blocking.
