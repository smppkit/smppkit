# Changelog

## Unreleased

- Examples: `campaign` sends a CSV file at a limited rate, `accounts` serves several customers with their own limits, and `http_api` gives the received messages to an HTTP API (#134).
- Examples: `otp` sends a code that expires, `relay` passes messages on to another SMSC and brings the receipts back, and `crates/smppkit-cli/examples/python` tests a Python application in CI with the mock (#132).
- Mock SMSC: a request with an invalid body gets an error in its own response, and the session stays open. Before, the mock closed the connection. It still does when `command_length` is invalid (#40).
- API docs: the right SMPP 3.4 section for `bind_receiver` and the bind responses (#18).
- Dependabot updates the dependencies and the GitHub Actions once a month (#127).
- Tests: `time` 0.3.47 or later, for RUSTSEC-2026-0009. The library does not use it. Running the tests now needs Rust 1.88, using the library still 1.85 (#130).

## 0.3.0 - 2026-12-30

Follow, change or cancel a message, send one message to several numbers, and faster
encoding.

### Migrating from 0.2.0

Most applications have nothing to change.

- `testkit::SubmittedMessage` has new fields: `service_type`, `distribution_list`, `replaced`, `state` and `final_date`. Code that only reads it does not change. If you create one, add them; if you destructure one, add `..` (#119, #120).
- The mock SMSC answers `query_sm`, `cancel_sm`, `replace_sm` and `submit_multi`. Before, it refused them with a `generic_nack` and `ESME_RINVCMDID`. To test a refusal, script it: `smsc.on_query().reply(CommandStatus::ESME_RINVCMDID)` (#119, #120).
- Without the new methods of `Handler`, the server still refuses these requests with `ESME_RINVCMDID`, but in the response of the request, such as `query_sm_resp`, instead of a `generic_nack` (#119, #120).

### Client (feature `client`)

- `Session::query`, `Session::cancel` and `Session::replace`. `QuerySm::for_message`, `CancelSm::for_message` and `ReplaceSm::for_message` build the request from the message (#119).
- `Session::submit_multi`, with `SubmitMulti::from_message`. The destinations that the SMSC refused are in `SubmitMultiResp::unsuccessful`. It counts once per destination in `Client::messages_per_second` (#120).

### Server (feature `server`)

- `Handler::query`, `Handler::cancel` and `Handler::replace` (#119).
- `Handler::submit_multi`. `SubmitMulti::to_message` and `Destination::refused` help to answer. It counts once per destination in `Limits::messages_per_second` (#120).

### Codec and messages

- `QuerySmResp::new`, `ReplaceSm::content` and `receipt::format_absolute_time` (#119).

### Mock SMSC (feature `testkit`)

- It follows each message, in `SubmittedMessage::state`: `Enroute`, then `Delivered` after its receipt, or `Deleted` once cancelled. The receipt of a cancelled message says `DELETED` (#119).
- `on_query`, `on_cancel` and `on_replace` script the answers (#119).
- A `submit_multi` gives one `SubmittedMessage` per destination. `MockSmsc::refuse_destination` refuses a number, and `on_submit_multi` scripts the answer (#120).

### Command line (`smppkit-cli`, not on crates.io)

- `query_sm`, `cancel_sm`, `replace_sm` and `submit_multi` in the script of the mock (#119, #120).

### Performance

- Faster encoding of `submit_sm`, `deliver_sm` and message responses, and fewer system calls in the client and the server: PDUs that wait are written together, and the client reads through a buffer. No change of the API nor of the bytes on the wire. New benchmark in `bench/` (#118).

### Documentation

- README: the supported SMPP versions and PDUs, and the performance. `llms.txt`: examples to copy, the PDUs and the common mistakes (#125, #128).

## 0.2.0 - 2026-12-28

An SMSC server, SMPP 5.0, automatic reconnection, and typed fields. Some changes
break code written for 0.1.0.

### Migrating from 0.1.0

**Typed fields** (#45). `esm_class`, `registered_delivery` and `data_coding` are no
longer `u8`, in the PDUs, `TextPart`, `testkit::SubmittedMessage` and `Encoding`. The
number is still there, in `.0`. The bytes on the wire do not change.

| 0.1.0 | 0.2.0 |
|---|---|
| `esm_class: 0x40` | `esm_class: EsmClass::UDHI`, or `EsmClass(0x40)` |
| `sm.esm_class & 0x40 != 0` | `sm.esm_class.has_udh()` |
| `sm.data_coding == 8` | `sm.data_coding == DataCoding::UCS2`, or `sm.data_coding.0 == 8` |
| `Encoding::from_data_coding(8)` | `Encoding::from_data_coding(DataCoding::UCS2)` |
| `.registered_delivery(1)` | No change needed, or `RegisteredDelivery::RECEIPT` |

**Other compile errors**

- `SubmitSmResp`, `DeliverSmResp`, `SubmitMultiResp` and `ReplaceSm` have a new field `tlvs`: add `tlvs: vec![]` where you create one (#50).
- `ClientError` is `#[non_exhaustive]`: a `match` needs a `_` arm (#47).
- `Pdu` and `CommandId` have new variants, for the broadcast PDUs: a `match` without a `_` arm needs them (#50).
- The feature `tls` no longer turns `client` on. With `default-features = false, features = ["tls"]`, add `"client"` (#92).
- `Client`, before the bind, is no longer `Sync` nor `UnwindSafe`. `Session` does not change (#47).

**Changes when it runs**

- After `ESME_RTHROTTLED`, the client stops sending messages for one second. To get the behavior of 0.1.0: `Client::throttle_pause(Duration::ZERO)` (#47).
- A TLV that only exists in SMPP 5.0, such as `billing_identification`, is refused with `ClientError::TlvNotSupported` on a 3.4 session (#50).
- `MessageState` has `Scheduled` for 0 and `Skipped` for 9, which were `Other` (#50).
- An ESME that binds to the mock SMSC with `interface_version` `0x50` gets a 5.0 session. For an SMSC that stays in 3.4: `MockSmsc::start_v34` (#50).
- The mock SMSC reports a PDU with an invalid `command_length` as `MockEvent::DecodeFailed`. Before, it closed the connection without a word (#92).

### Client (feature `client`)

- `Client::reconnecting` connects and binds again when the connection is lost, with a delay that doubles after each failure (`Client::reconnect_delay`). A message in flight returns `ClientError::Closed` and is never sent again. While the session reconnects, requests return the new `ClientError::NotConnected`: nothing was sent (#47).
- `Session::state`, `Session::states` and `Session::wait_connected` tell if the session is connected, and why a reconnection failed (#47).
- `Client::messages_per_second` limits the rate of the client, without bursts. `Client::throttle_pause` sets the pause after `ESME_RTHROTTLED` (#47).

### Server (new feature `server`)

- `server::Server` is an SMSC server: implement `server::Handler` to authenticate ESMEs and to accept their messages. Many sessions at once, a window per session, SMPP 3.3, 3.4 and 5.0 (#100, #50).
- `ServerHandle::deliver` sends receipts and incoming messages to an account, on its RX or TRX sessions in turn (#101).
- `Handler::bind` returns the `Limits` of the account: sessions, window, messages per second. One bind too many is refused, or closes the oldest session. `Limits::count_by` changes what identifies a bind (#102).
- `Server::max_connections` limits the connections, and `Server::silent_refusals` closes a refused bind without a response (#102).
- `ServerHandle::shutdown` ends the messages in progress and sends `unbind` before it closes (#103).
- With the `tls` feature, `Server::start_tls` takes a rustls `ServerConfig`, and `BindRequest::client_certificate` gives the certificate of the ESME (#104).

### SMPP 5.0

- `Client::version(SmppVersion::V5_0)` asks for it. The session is in the lower version of both sides, and nothing of 5.0 is sent to an older peer. 3.4 stays the default (#50).
- Broadcast to an area: `Session::broadcast`, `query_broadcast` and `cancel_broadcast` in the client, the same methods in `server::Handler`. `BroadcastSm::text` sets the text in the right encoding, and `BroadcastSm::decode_text` reads it (#50).
- `Session::congestion_state` gives the load of the SMSC. Above 90, the client slows down, up to `Client::throttle_pause` per response. `server::Handler::congestion_state` sends it (#50).
- The error codes, TLV tags and message states of SMPP 5.0 have a named constant. `SmppVersion::supports_tlv` tells if a TLV can go to a peer (#50).

### Codec and messages

- `EsmClass`, `RegisteredDelivery` and `DataCoding` have a constant for each value of the spec. Any other value is kept: `DataCoding(0xF0)` (#45).
- Common TLVs are typed. `SubmitSm::sar`, `receipted_message_id` and `message_state`, and `BindResp::sc_interface_version` read them. `Sar::to_tlvs`, `Tlv::message_payload`, `receipted_message_id`, `message_state` and `sc_interface_version` create them. `SubmitSm::tlv_value` gives the raw value of any tag (#45).
- `DeliveryReceipt::new`, `to_text` and `to_deliver_sm` create a receipt, and `receipt::format_date` its dates (#101).
- `MessageState::from_code` and `MessageState::code` convert a state from and to its number (#45).
- `Encoding::encode` encodes a text without splitting it (#50).
- `Pdu::command_id` gives the `command_id` of any PDU (#100).

### Mock SMSC (feature `testkit`)

- Broadcasts: `MockSmsc::broadcasts` lists them, `on_broadcast` scripts the answers. A broadcast sent with `replace_if_present_flag` 1 replaces the one named by its `message_id` or its `user_message_reference`, and `SubmittedBroadcast::replaced` keeps the previous versions (#50).
- `congestion_state` simulates a busy SMSC, and `start_v34` one without SMPP 5.0 (#50).

### Command line (`smppkit-cli`, not on crates.io)

- `smppkit send --broadcast-area` and `--smpp-version`. In the mock, the `congestion` command, and `broadcast_sm` in its script (#50).
- `smppkit send --tls` accepts an IPv6 address in brackets: `--host [::1]` (#41).

### Documentation and tests

- IPv6 is documented and tested (#41).
- The README and the API docs say which feature to pick (#92).
- The decoder is fuzzed, every week in CI and by hand with `cargo fuzz` (#12).

## 0.1.0 - 2026-12-28

First release.

### Client (feature `client`)

- Bind as transmitter, receiver or transceiver over TCP, or over any `AsyncRead + AsyncWrite` stream (#14).
- `Session::submit` with a request window and timeouts. `Session::delivers` for receipts and incoming messages. Automatic answers to the SMSC and `enquire_link` keepalive (#14, #35).
- `data_sm`: `Session::submit_data` sends one, and `Session::delivers` gives the incoming ones like `deliver_sm`, receipts included (#88).
- A received message is acknowledged only when the application can read it; otherwise the SMSC is asked to send it again later. Requests fail at once when the connection is closed (#36).
- Settings: `system_type`, address range, window, `enquire_link` interval, timeouts (#37).
- PDUs of at most 4096 bytes by default, see `Client::max_pdu_len`. A longer request from the SMSC is refused and the session stays open (#82).
- SMPP 3.3 compatibility mode, detected at bind time (#38). `Client::assume_smsc_version` allows TLVs with an SMSC that supports them but does not announce its version (#68).
- TLS (feature `tls`, on rustls): `Client::connect_tls` and `TlsConfig`, with the system CAs or a private one, and client certificates (#43).

### Messages

- `SubmitSm::new` and builder methods for the common fields (#8).
- `SubmitSm::split_text`: GSM 03.38 or UCS-2, picked automatically, long messages split with a UDH (#16).
- `SubmitSm::content`: the content of a message, in `short_message` or in the `message_payload` TLV (#88).
- `SubmitSm::delivery_receipt`: typed receipts, from the text or the TLVs, lenient with SMSC variants (#15).
- `reassembly::Reassembler` joins the parts of long incoming messages, from a UDH (8 or 16-bit reference) or the `sar_*` TLVs, in any order, with a timeout and a memory limit (#46).
- `privacy::mask_number` and `privacy::mask_receipt_text` hide phone numbers and message texts in logs (#78).

### Codec

- I/O-free encoding and decoding of every SMPP 3.4 PDU, usable without tokio (#7, #10, #11, #20, #44).
- Optional parameters (TLVs). Errors name the field or the tag that failed (#21, #22, #39).
- Every SMPP 3.4 error code and TLV tag has a named constant. `CommandStatus::name`, `CommandStatus::from_name` and `Tlv::tag_name` convert between names and values (#45).
- `codec::ton` and `codec::npi` name the types and numbering plans of addresses (#86).
- No PDU over 64 KiB is encoded or decoded (#82).
- A text field that is not valid UTF-8, such as a sender with an accent in Latin-1, is read as Latin-1 (#77).

### Mock SMSC (feature `testkit`)

- `MockSmsc` accepts several sessions, records messages, and can act as a 3.3 SMSC (#13, #29, #38). It refuses a request with its own response type (#67).
- `MockSmsc::deliver_receipt` sends a receipt to the `system_id` that submitted the message, after its next bind if it is disconnected, and again until it is acknowledged (#75). The receipt keeps the TON and NPI of the message (#86). `MockSmsc::mask_receipt_text` hides its text (#78).
- `data_sm`: recorded like a `submit_sm`, with a receipt in another `data_sm` (#90).
- Scriptable: `on_submit`, `on_submit_data`, `on_bind`, `on_enquire_link` and `on_unbind` choose an error status, a delay, no answer or a disconnection, for example `smsc.on_submit().nth(2).reply(CommandStatus::ESME_RTHROTTLED)` (#40).
- `MockSmsc::events` reports everything that happens on the wire (#40).
- `MockSmsc::start_tls_on` and `MockEvent::TlsFailed` to test over TLS (#43).

### Command line (`smppkit-cli`, not on crates.io)

- `smppkit mock` runs the mock SMSC, `smppkit send` sends a message and waits for its receipts (#17, #40).
- `smppkit send --data-sm` sends a `data_sm`. Receipts are read from a `deliver_sm` or a `data_sm` (#90).
- `smppkit mock --script FILE` scripts the answers of the mock from a JSON file (#40).
- `smppkit mock --mask-numbers` and `--mask-text` hide personal data in its log (#78).
- `smppkit send` picks the TON and NPI of `--from`: sender name, short code or international number (#86).
- `smppkit send --tls`, with `--ca`, `--cert` and `--key`. `smppkit mock` accepts TLS with `--cert` and `--key` (#43).

### Documentation

- README, API docs and examples, all in English (#42, #62). The README lists the other SMPP implementations that smppkit was tested with.

### Repository

- `.gitignore` covers `.env.*` files and `*.pcap` network captures (#64).
