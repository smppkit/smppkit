# Changelog

## Unreleased

- IPv6 is documented and tested (#41).
- `smppkit send --tls` accepts an IPv6 address in brackets: `--host [::1]` (#41).
- Internal: the session code moves out of the client, so that a server can share it. No change in the API or the behavior (#92).
- **Breaking**: the `tls` feature no longer turns `client` on. Only matters with `default-features = false, features = ["tls"]`: add `"client"` (#92).
- The mock SMSC reports a PDU with an invalid `command_length` as `MockEvent::DecodeFailed`. Before, it closed the connection without a word (#92).
- Internal: CI checks each feature on its own, and that the core has no dependency (#92).
- The README and the API docs say which feature to pick (#92).
- New feature `server`: an SMSC server. Implement `server::Handler` to authenticate ESMEs and to accept their messages. Many sessions at once, window per session, SMPP 3.3 and 3.4 (#100). `ServerHandle::deliver` sends receipts and incoming messages to an account, on its RX or TRX sessions in turn (#101). `Handler::bind` returns the `Limits` of the account: sessions, window, messages per second. One bind too many is refused, or closes the oldest session; `Limits::count_by` changes what identifies a bind. `Server::max_connections` limits the connections, and `Server::silent_refusals` closes a refused bind without a response (#102). `ServerHandle::shutdown` ends the messages in progress and sends `unbind` before it closes (#103). With the `tls` feature, `Server::start_tls` takes a rustls `ServerConfig`, and `BindRequest::client_certificate` gives the certificate of the ESME (#104).
- `Client::reconnecting` connects and binds again when the connection is lost, with a delay that doubles after each failure (`Client::reconnect_delay`). A message in flight returns `ClientError::Closed` and is never sent again. While the session reconnects, requests return the new `ClientError::NotConnected`: nothing was sent (#47).
- `Session::state`, `Session::states` and `Session::wait_connected` tell if the session is connected, and why a reconnection failed (#47).
- `Client::messages_per_second` limits the rate of the client, without bursts (#47).
- After `ESME_RTHROTTLED`, the client stops sending messages for one second. `Client::throttle_pause` changes or removes this pause (#47).
- **Breaking**: `ClientError` is `#[non_exhaustive]`: a `match` needs a `_` arm (#47).
- **Breaking**: `esm_class`, `registered_delivery` and `data_coding` have a type instead of `u8`: `EsmClass`, `RegisteredDelivery` and `DataCoding`, with a constant for each value of the spec, such as `EsmClass::UDHI`. Any other value is kept: `DataCoding(0xF0)`. To update your code, wrap a number in the type, or read it with `.0`. `SubmitSm::registered_delivery(1)` still works. This also changes `TextPart`, `testkit::SubmittedMessage`, `Encoding::data_coding` and `Encoding::from_data_coding` (#45).
- Common TLVs are typed: `SubmitSm::sar`, `receipted_message_id` and `message_state`, and `BindResp::sc_interface_version` read them, `Sar::to_tlvs`, `Tlv::message_payload`, `receipted_message_id`, `message_state` and `sc_interface_version` create them. `SubmitSm::tlv_value` gives the raw value of any tag (#45).
- `MessageState::from_code` and `MessageState::code` convert a state from and to its number (#45).
- `DeliveryReceipt::new`, `to_text` and `to_deliver_sm` create a receipt, and `receipt::format_date` its dates (#101).
- `Pdu::command_id` gives the `command_id` of any PDU (#100).
- SMPP 5.0: `Client::version(SmppVersion::V5_0)` asks for it. The session is in the lower version of both sides, and nothing of 5.0 is sent to an older peer. 3.4 stays the default (#50).
- Broadcast to an area, in SMPP 5.0: `Session::broadcast`, `query_broadcast` and `cancel_broadcast` in the client, the same methods in `server::Handler`. In the codec: `BroadcastSm`, `QueryBroadcastSm`, `CancelBroadcastSm` and their responses (#50).
- `congestion_state`, in SMPP 5.0: `Session::congestion_state` gives the load of the SMSC, and above 90 the client slows down, up to `Client::throttle_pause` per response. `server::Handler::congestion_state` sends it (#50).
- The error codes, TLV tags and message states of SMPP 5.0 have a named constant. `SmppVersion::supports_tlv` tells if a TLV can go to a peer (#50).
- Mock SMSC: `broadcasts`, `on_broadcast`, `congestion_state`, and `start_v34` for an SMSC without SMPP 5.0 (#50).
- Command line: `smppkit send --broadcast-area` and `--smpp-version`, `congestion` in the mock, and `broadcast_sm` in its script (#50).
- `BroadcastSm::text` sets the text of a broadcast in the right encoding, and `BroadcastSm::decode_text` reads it (#50).
- The mock SMSC follows the SMPP 5.0 specification for broadcasts: a missing mandatory TLV is refused, a `user_message_reference` used twice names the latest one, and a cancellation without `message_id` nor reference is for all those of the source address (#50).
- The mock SMSC replaces a broadcast sent with `replace_if_present_flag` 1, found by its `message_id` or its `user_message_reference`. `SubmittedBroadcast::replaced` keeps the previous versions (#50).
- `Encoding::encode` encodes a text without splitting it (#50).
- **Breaking**: `SubmitSmResp`, `DeliverSmResp`, `SubmitMultiResp` and `ReplaceSm` have a new field `tlvs`, for the TLVs that SMPP 5.0 allows there. Before, they were ignored. To update your code, add `tlvs: vec![]` (#50).
- **Breaking**: `Pdu` and `CommandId` have new variants for the broadcast PDUs: a `match` without a `_` arm needs them (#50).
- **Breaking**: an ESME that binds to the mock SMSC with `interface_version` `0x50` now gets a 5.0 session instead of 3.4 (#50).
- **Breaking**: a TLV that only exists in SMPP 5.0, such as `billing_identification`, is refused with `TlvNotSupported` on a 3.4 session (#50).
- **Breaking**: `MessageState::from_code` gives `Scheduled` for 0 and `Skipped` for 9, instead of `Other` (#50).
- Internal: the decoder is fuzzed, every week in CI and by hand with `cargo fuzz` (#12).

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
