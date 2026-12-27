# smppkit

Simple, testable SMPP 3.4 client for Rust, with a built-in mock SMSC.

## Why smppkit

- **SMPP 3.4**, the version SMSCs and SMS aggregators actually expose.
- **Simple API**: bind, submit, receive delivery receipts with `async`/`await`.
- **Text done right**: GSM 7-bit or UCS-2 picked automatically, long messages split.
- **Testable**: a mock SMSC runs inside `cargo test`, no real operator needed.
- **Robust**: the decoder is written to never panic on malformed input, and tested on truncated PDUs.

## Quick start

```toml
[dependencies]
smppkit = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }

[dev-dependencies]
smppkit = { version = "0.1", features = ["testkit"] }
```

```rust
use smppkit::client::Client;
use smppkit::codec::SubmitSm;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let session = Client::connect("127.0.0.1:2775")
        .await?
        .bind_transceiver("esme", "secret")
        .await?;
    let delivers = session.delivers();

    let message = SubmitSm::new("12345", "33600000000", "").registered_delivery(1);
    for part in message.split_text("Ça marche, même en français", 1)? {
        let response = session.submit(part).await?;
        println!("submitted: {}", response.message_id);
    }

    if let Some(sm) = delivers.recv().await {
        println!("{:?}", sm.delivery_receipt());
    }
    session.unbind().await?;
    Ok(())
}
```

If your SMSC asks for a `system_type`, a window or other timeouts, set them before
the bind: `.system_type("VMA").window(50)`.

No SMSC at hand? Run the mock with `cargo run -p smppkit-cli -- mock`, or start
one inside your tests:

```rust
let smsc = MockSmsc::start().await;
// ... point your application to smsc.addr() ...
assert_eq!(smsc.submitted().len(), 1);
```

More in [`examples/`](crates/smppkit/examples): `send`, `receive` and
`test_with_mock`.

For the codec alone, without tokio: `default-features = false`.

## Roadmap

Tracked in the [v0.1 milestone](https://github.com/smppkit/smppkit/milestone/1). v0.1:

- [x] Codec for core PDUs: bind_transceiver, submit_sm, deliver_sm, enquire_link, unbind, generic_nack (and responses)
- [x] Mock SMSC (`testkit` feature): accepts binds, acks submit_sm, sends delivery receipts
- [x] ESME client on tokio: windowing, timeouts, automatic enquire_link, incoming deliver_sm
- [x] Delivery receipt parsing
- [x] GSM 03.38 and UCS-2 encoding, long message splitting (UDH)
- [x] `smppkit` CLI: `smppkit mock`, `smppkit send`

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
