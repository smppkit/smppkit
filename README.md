# smppkit

[![crates.io](https://img.shields.io/crates/v/smppkit.svg)](https://crates.io/crates/smppkit)
[![docs.rs](https://img.shields.io/docsrs/smppkit)](https://docs.rs/smppkit)
[![CI](https://github.com/smppkit/smppkit/actions/workflows/ci.yml/badge.svg)](https://github.com/smppkit/smppkit/actions/workflows/ci.yml)

Simple, testable SMPP client and server for Rust, with a built-in mock SMSC. SMPP 3.3,
3.4 and 5.0 are supported. Send SMS through an operator or an aggregator, receive
delivery receipts, and test all of it without a real SMSC.

## Why smppkit

- **Simple**: bind, submit and receive with `async`/`await`. Window, timeouts and `enquire_link` are handled for you.
- **Text done right**: GSM 7-bit or UCS-2 picked automatically, long messages split and joined again, receipts parsed.
- **Testable**: a mock SMSC runs inside `cargo test`.
- **Compatible**: SMPP 3.3, 3.4 and 5.0, and the many variants of receipts.
- **Fast**: about 233,000 `submit_sm` per second on one connection, see [Performance](#performance).
- **IPv4 and IPv6**: for the client, the mock SMSC and the command-line tool.
- **Small**: tokio is the only dependency unless you need TLS, and the codec alone needs none. No `unsafe`.

## Supported SMPP versions and PDUs

SMPP 3.3, 3.4 and 5.0. The version is negotiated at bind time, and the other side never
receives anything that its version does not have.

| PDU | Use | SMPP versions |
|---|---|---|
| `bind_transmitter`, `bind_receiver` | Log in, to send or to receive | 3.3, 3.4, 5.0 |
| `bind_transceiver` | Log in, to send and receive | 3.4, 5.0 |
| `submit_sm` | Send a message | 3.3, 3.4, 5.0 |
| `submit_multi` | Send a message to several numbers | 3.3, 3.4, 5.0 |
| `deliver_sm` | Receive a message or a delivery receipt | 3.3, 3.4, 5.0 |
| `data_sm` | Send or receive a message, in a shorter form | 3.4, 5.0 |
| `query_sm`, `replace_sm`, `cancel_sm` | Follow, change or cancel a message | 3.3, 3.4, 5.0 |
| `broadcast_sm`, `query_broadcast_sm`, `cancel_broadcast_sm` | Cell broadcast to an area | 5.0 |
| `enquire_link`, `unbind`, `generic_nack` | Keep the connection alive, log out, reject a PDU | 3.3, 3.4, 5.0 |
| `outbind`, `alert_notification` | Codec only | 3.4, 5.0 |

The client, the server and the mock SMSC handle all of them, with their responses
(`submit_sm_resp`, `deliver_sm_resp`...), except the last line.

## Quick start

```toml
[dependencies]
smppkit = "0.3"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use smppkit::client::Client;
use smppkit::codec::{RegisteredDelivery, SubmitSm};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let session = Client::connect("127.0.0.1:2775")
        .await?
        .bind_transceiver("esme", "secret")
        .await?;
    let delivers = session.delivers();

    // One part per SMS, in the right encoding.
    let message = SubmitSm::new("12345", "33600000000", "")
        .registered_delivery(RegisteredDelivery::RECEIPT);
    for part in message.split_text("It works, even with emoji 🎉", 1)? {
        let response = session.submit(part).await?;
        println!("submitted: {}", response.message_id);
    }

    // Receipts and incoming messages arrive here.
    if let Some(sm) = delivers.recv().await {
        println!("{:?}", sm.delivery_receipt());
    }
    session.unbind().await?;
    Ok(())
}
```

If your SMSC asks for a `system_type`, a window or other timeouts, set them before
the bind: `.system_type("VMA").window(50)`.

A PDU is limited to 4096 bytes, far above the size of an SMS. To exchange large
`message_payload` TLVs, raise the limit: `.max_pdu_len(65_536)`.

## Follow, change or cancel a message

Keep the message and its `message_id`. While it is not delivered:

```rust
let id = session.submit(message.clone()).await?.message_id;

let status = session.query(QuerySm::for_message(&id, &message)).await?;
println!("{:?}", status.state());
session.replace(ReplaceSm::for_message(&id, &message, "See you at 9")).await?;
session.cancel(CancelSm::for_message(&id, &message)).await?;
```

Many operators refuse these requests. To know if a message was delivered, prefer
receipts.

## Reconnection and rate limit

`Client::reconnecting` connects and binds again when the connection is lost:

```rust
let session = Client::reconnecting(|| Client::connect("smsc.example.com:2775"))
    .await?
    .messages_per_second(50)
    .bind_transceiver("esme", "secret")
    .await?;
```

- A message is never sent twice on its own. If the connection is lost before the response, `submit` returns `ClientError::Closed`: the SMSC may have accepted the message, so sending it again is your choice.
- While the session reconnects, `submit` returns `ClientError::NotConnected`: nothing was sent. `session.wait_connected()` waits for the connection.
- `session.states()` follows the connection, with the error of the last attempt.
- The delay between two attempts goes from 1 to 60 seconds, see `reconnect_delay`.
- After an `ESME_RTHROTTLED`, the session stops sending for one second, see `throttle_pause`.

## SMPP 5.0

The client asks for SMPP 3.4 unless you say otherwise:

```rust
let session = Client::connect("127.0.0.1:2775")
    .await?
    .version(SmppVersion::V5_0)
    .bind_transceiver("esme", "secret")
    .await?;
```

If the SMSC is older, the session is in its version, see `session.version()`, and
nothing of SMPP 5.0 is sent to it. A 5.0 session adds:

- `session.broadcast()`, `query_broadcast()` and `cancel_broadcast()`: one message for all the phones of an area, given by a name that your operator knows.
- `session.congestion_state()`: the load of the SMSC, from 0 to 100. Above 90, the session slows down by itself, see `throttle_pause`.
- The TLVs and the error codes of SMPP 5.0.

```rust
let area = BroadcastArea::name("Paris");
let message = BroadcastSm::new("12345", area, BroadcastContentType::WEATHER, "")
    .text("Storm tonight 🌩") // the right encoding is picked
    .repeat(6, BroadcastInterval::minutes(10));
let response = session.broadcast(message).await?;
```

On the other side, `broadcast.areas()` and `broadcast.decode_text()` read it.

The server and the mock SMSC answer each ESME in its own version. In your tests,
`MockSmsc::broadcasts()` lists the broadcasts, `smsc.congestion_state(95)` simulates
a busy SMSC, and `MockSmsc::start_v34()` an older one.

## TLS

With the `tls` feature, on [rustls](https://github.com/rustls/rustls):

```toml
smppkit = { version = "0.3", features = ["tls"] }
```

```rust
use smppkit::client::{Client, TlsConfig};

let config = TlsConfig::new()
    .ca_pem(std::fs::read("ca.pem")?) // only for an SMSC with a private CA
    .client_cert_pem(std::fs::read("client.pem")?, std::fs::read("client.key")?) // only if the SMSC asks for one
    .build()?;
let client = Client::connect_tls("smsc.example.com:3550", "smsc.example.com", config).await?;
```

The certificate and the host name of the SMSC are always verified. Without
`ca_pem`, the CAs of the system are trusted.

## Test without an SMSC

In your tests, with the `testkit` feature:

```toml
[dev-dependencies]
smppkit = { version = "0.3", features = ["testkit"] }
```

```rust
let smsc = MockSmsc::start().await;
// ... point your application to smsc.addr() ...
assert_eq!(smsc.submitted().len(), 1);
smsc.deliver_receipt("1").await?;
```

A receipt goes to the `system_id` that submitted the message. If this account is
disconnected, or drops the connection before it answers, the receipt arrives after
its next bind.

The mock can also misbehave, to test how your application copes:

```rust
smsc.on_submit().nth(2).reply(CommandStatus::ESME_RTHROTTLED);
smsc.on_submit().nth(3).delay(Duration::from_secs(5)).reply(CommandStatus::ESME_ROK);
smsc.on_submit().nth(4).disconnect();
smsc.on_submit_data().reply(CommandStatus::ESME_RTHROTTLED); // data_sm
smsc.refuse_destination("33600000001", CommandStatus::ESME_RINVDSTADR);
smsc.on_enquire_link().no_reply();
```

The mock follows each message: `smsc.submitted()[0].state` is `Enroute`, then `Delivered`
after its receipt, or `Deleted` if your application cancelled it.

By hand, with the command-line tool, in two terminals:

```sh
cargo install --git https://github.com/smppkit/smppkit smppkit-cli
smppkit mock
smppkit send --host 127.0.0.1 --system-id esme --password secret --to 33600000000 --text "Hello"
```

Type `receipt 1` in the first one to send the delivery receipt.

Over IPv6, give both commands an IPv6 host: `smppkit mock --host ::1`, then
`smppkit send --host ::1 ...`. In your code: `Client::connect("[::1]:2775")` and
`MockSmsc::start_on("[::1]:0")`.

With `--data-sm`, `smppkit send` sends a `data_sm` instead of a `submit_sm`. The mock
then sends the receipt in another `data_sm`.

With `--broadcast-area Paris` instead of `--to`, it broadcasts to an area in SMPP
5.0, then prints the state. For a plain message in SMPP 5.0: `--smpp-version 5.0`.
Type `congestion 95` in the mock to simulate a busy SMSC.

To share its log without personal data, use `smppkit mock --mask-numbers --mask-text`:
`33612345678` becomes `336123XXXXX`, and texts become `XXXXX`, also in the `text:`
field of the receipts it sends. For your own logs, see `smppkit::privacy`.

To replay failures with an application in any language, give the mock a script:
`smppkit mock --script failures.json`.

```json
{
  "rules": [
    { "on": "bind", "nth": 1, "answer": "ESME_RBINDFAIL" },
    { "on": "submit_sm", "first": 3, "answer": "ESME_RTHROTTLED" },
    { "on": "submit_sm", "nth": 4, "delay_ms": 5000 },
    { "on": "submit_sm", "nth": 5, "answer": "disconnect" },
    { "on": "enquire_link", "answer": "none" }
  ]
}
```

- `on`: `bind`, `submit_sm`, `submit_multi`, `data_sm`, `query_sm`, `cancel_sm`, `replace_sm`, `broadcast_sm`, `enquire_link` or `unbind`.
- `nth` or `first`: only the nth request, or the first ones. Without them, all requests. When several rules match, the last one wins.
- `delay_ms`: how long to wait before the answer.
- `answer`: a status by name, or by value for the others (`"0x58"` or `88`), `"none"`, or `"disconnect"`. Without it, the normal answer.

In CI, start the mock from your tests and keep its standard input open: it stops when
this closes. With `--port 0`, it takes a free port and prints it. See the
[Python example](https://github.com/smppkit/smppkit/tree/main/crates/smppkit-cli/examples/python),
with its GitHub Actions workflow.

## Write an SMSC

With the `server` feature, implement `Handler` to accept binds and messages. The
server does the rest:

```rust
use smppkit::codec::{CommandStatus, SubmitSm};
use smppkit::server::{BindRequest, Handler, Limits, Server, Session};

struct MySmsc;

impl Handler for MySmsc {
    async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
        if request.system_id != "esme" || request.password != "secret" {
            return Err(CommandStatus::ESME_RBINDFAIL);
        }
        Ok(Limits::new().max_sessions(4).messages_per_second(50))
    }

    async fn submit(&self, session: &Session, message: SubmitSm) -> Result<String, CommandStatus> {
        println!("{} -> {}", session.system_id(), message.destination_addr);
        Ok("1".to_owned()) // a unique message_id
    }
}

let server = Server::new(MySmsc).start("0.0.0.0:2775").await?;
```

`max_sessions(4)` means that the same bind can connect 4 times. A bind is a type, a
`system_id` and a password. To identify it in another way, give your own key, with
one or several values:

```rust
// 4 sessions for each type of bind, IP address and SMPP version.
let key = (request.bind_type, request.peer_addr.ip(), request.version);
Limits::new().max_sessions(4).count_by(key)
```

With the `tls` feature too, `start_tls` takes a rustls `ServerConfig`. If it asks for
client certificates, `request.client_certificate` holds the one of the client.

A complete server, receipts included: the `smsc` example. Several customers, each
with its rate: `accounts`. To pass the messages on to another SMSC: `relay`, or to an HTTP
API: `http_api`.

## Performance

smppkit 0.3.0, on a cloud machine with 4 cores (Intel Xeon, 2.3 GHz):

| | Per second |
|---|---:|
| Decode a `submit_sm` | 9.4 million |
| Encode a `submit_sm` | 9.7 million |
| Send a `submit_sm` and receive its response, 1 connection | 233,000 |
| The same, 2 connections | 323,000 |
| The same, 4 connections | 378,000 |

The last three lines are over local TCP, with the smppkit client and server on the same
machine and a window of 64. With a real SMSC, the network and the rate limit of your
operator decide. To measure on your machine, see [Benchmark](#benchmark).

## Documentation

- [API documentation](https://docs.rs/smppkit)
- [Examples](https://github.com/smppkit/smppkit/tree/main/crates/smppkit/examples): `send`, `receive`, `reconnect`, `otp`, `campaign`, `smsc`, `accounts`, `relay`, `http_api`, `test_with_mock`
- [Test a Python application in CI](https://github.com/smppkit/smppkit/tree/main/crates/smppkit-cli/examples/python) with the mock SMSC of the command-line tool
- [Changelog](https://github.com/smppkit/smppkit/blob/main/CHANGELOG.md)

## Features

One crate, split by features:

| You need | In `Cargo.toml` | Dependencies |
|---|---|---|
| The client | nothing to add: `client` is on by default | tokio |
| The mock SMSC, for tests | `features = ["testkit"]` | tokio |
| An SMSC server | `features = ["server"]` | tokio |
| TLS for the client, the server or the mock | `tls`, next to `client`, `server` or `testkit` | tokio, rustls |
| Only the codec, text, receipts, reassembly and privacy | `default-features = false` | none |

A feature only adds things: it never turns another one on, nor changes its behavior.

## Status

Young project: the API can still change between 0.x versions. To update from 0.2.0,
see [the migration guide](https://github.com/smppkit/smppkit/blob/main/CHANGELOG.md#migrating-from-020).

Besides its own test suite, smppkit was tested in December 2026 against other SMPP
implementations:

- the client, against SMSCs built with [jSMPP](https://github.com/opentelecoms-org/jsmpp) and [Cloudhopper](https://github.com/fizzed/cloudhopper-smpp);
- the mock SMSC, with jSMPP, Cloudhopper, [smpplib](https://github.com/python-smpplib/python-smpplib) and the [Kannel](https://www.kannel.org/) gateway as clients;
- `submit_multi`, `query_sm`, `cancel_sm` and `replace_sm`: the client against a jSMPP server, and the mock SMSC and the server with jSMPP as client;
- SMPP 5.0 broadcasts: the client against a jSMPP server, and the mock SMSC with [node-smpp](https://github.com/farhadi/node-smpp) as client.

Reports from your SMSC are very welcome in the
[issues](https://github.com/smppkit/smppkit/issues).

Minimum Rust version: 1.85.

## Contributing

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

### Fuzzing

Fuzzing feeds the decoder with millions of damaged PDUs, to check that it never
panics nor allocates too much memory. It needs a nightly toolchain:

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --locked
mkdir -p fuzz/corpus/decode
cargo +nightly fuzz run decode fuzz/corpus/decode fuzz/seeds/decode -- -max_total_time=60 -max_len=65536 -malloc_limit_mb=16 -timeout=5
```

A failure leaves its input in `fuzz/artifacts/decode/`. Replay it with
`cargo +nightly fuzz run decode <file>`, then add its bytes to the tests with the fix.
It also runs every week on GitHub.

### Benchmark

`bench/` compares smppkit with [smpp34](https://crates.io/crates/smpp34): encoding,
decoding, and `submit_sm` round trips over local TCP. Run it on an idle machine, since
it uses all the cores:

```sh
./bench/run.sh
```

It takes about 3 minutes. Compare the two crates on the same machine, not the numbers
of two machines.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/smppkit/smppkit/blob/main/LICENSE-APACHE)
or [MIT license](https://github.com/smppkit/smppkit/blob/main/LICENSE-MIT) at your option.
