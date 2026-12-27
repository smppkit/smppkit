# smppkit

Simple, testable SMPP 3.4 client for Rust, with a built-in mock SMSC.

> Early development. Not usable yet. Follow the roadmap below.

## Why smppkit

- **SMPP 3.4**, the version SMSCs and SMS aggregators actually expose.
- **Simple API**: bind, submit, receive delivery receipts with `async`/`await`.
- **Testable**: a mock SMSC runs inside `cargo test`, no real operator needed.
- **Robust**: the decoder never panics on malformed input and is fuzz-tested.

## Roadmap

Tracked in the [v0.1 milestone](https://github.com/smppkit/smppkit/milestone/1). v0.1:

- [ ] Codec for core PDUs: bind_transceiver, submit_sm, deliver_sm, enquire_link, unbind, generic_nack (and responses)
- [ ] Mock SMSC (`testkit` feature): accepts binds, acks submit_sm, sends delivery receipts
- [ ] ESME client on tokio: windowing, timeouts, automatic enquire_link, incoming deliver_sm as a `Stream`
- [ ] Delivery receipt parsing
- [ ] GSM 03.38 and UCS-2 encoding, long message splitting (UDH)
- [ ] `smppkit` CLI: `smppkit mock`, `smppkit send`

SMPP 3.3 SMSCs work through a compatibility mode, detected at bind time: TLVs
are refused with a clear error, and `bind_transceiver` is replaced by a
transmitter and a receiver session.

Out of scope for v0.1: SMPP 5.0, a production SMSC, automatic reconnection.

## Development

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
