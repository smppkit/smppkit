# Changelog

## Unreleased

## 0.1.0 - 2026-12-27

First release.

- Client: `system_type`, `address_range`, `window`, `enquire_link_interval`, `request_timeout` and `bind_timeout` can be set on `Client` before the bind; the defaults do not change (#37).
- Client: a `deliver_sm` is acknowledged only when the application can read it, else the SMSC gets `ESME_RMSGQFUL` and retries. Requests fail with `Closed` at once when the connection is closed, `bind` has a timeout, a `generic_nack` gives `Rejected` with its status, a dropped `Session` closes its connection, and an SMSC that stops answering `enquire_link` closes the session. `Session::delivers` can be called several times (#36).
- Client: responses to `deliver_sm`, `enquire_link`, `unbind` and unknown requests carry the `sequence_number` of the request, instead of a new one that the SMSC could not match. `MockSmsc` rejects a `deliver_sm_resp` it does not expect and reports `MockEvent::UnexpectedResponse` (#35).
- Packaging: license files in the crate, examples `send`, `receive` and `test_with_mock`, quick start in the README, version `0.1.0` (#42).
- Codec: `SubmitSm::new` and builder methods for the common fields (#8).
- Text: `SubmitSm::split_text` and `text::split` encode to GSM 03.38 or UCS-2, picked automatically, and split long messages with a UDH; `Encoding::decode` reads both. The CLI uses them: `send` no longer sends accents as raw UTF-8 nor cuts at 254 bytes, and waits for one receipt per part (#16).
- Delivery receipts: `SubmitSm::delivery_receipt` and `DeliveryReceipt::parse_text`, lenient with SMSC variants; the `receipted_message_id` and `message_state` TLVs win over the text. `MockSmsc` receipts carry dates and text (#15).
- SMPP 3.3 compatibility mode: `SmppVersion`, `Client::version`, `Session::version`. On a 3.3 session, sending a TLV or binding as a transceiver is a clear error. `MockSmsc` sends `sc_interface_version`, treats ESMEs that bind below `0x34` as 3.3, and `MockSmsc::start_v33` acts as a 3.3 SMSC (#38).
- Codec: `BindBody` and `SubmitSmResp` no longer expose `tlvs`, which SMPP 3.4 does not allow there; TLVs received on these PDUs are ignored. `DecodeError::Tlv` and `EncodeError::TlvValueTooLong` name the failing tag (#39).
- Testkit: `MockSmsc::start_on` picks the listen address, `MockSmsc::events` reports connections and PDUs; receipts go to the oldest RX or TRX session. The CLI `mock` command now runs on `MockSmsc` instead of its own copy (#40).
- Client: `Client::connect` / `Client::new` → `bind_transceiver/transmitter/receiver` → `Session`; `Session::submit` with request window (10) and per-request timeout (30 s); `Session::delivers` → `DeliverReceiver`; `Session::unbind`; automatic `enquire_link` keepalive; generic over `AsyncRead + AsyncWrite` (#14).

- Testkit: `MockSmsc` supports multiple concurrent sessions (one per connection); closing a connection removes only its own session; `deliver_receipt` picks the first active RX or TRX session (#29).
- CLI: `smppkit mock [--port P]` runs a logging mock SMSC; `smppkit send --host … --to … --text …` binds, submits, and waits for the delivery receipt (#17).
- Docs: scope TLV consumption rule to PDUs that accept optional parameters; reference `.claude/smpp-pdu-reference.md` from `CLAUDE.md` and the `review-pr` skill (#30).
- Testkit: `MockSmsc` mock SMSC for integration tests; supports TX/RX/TRX bind sessions, records `submit_sm`, delivers receipts via `deliver_receipt` (#13).
- Codec: `unbind`, `unbind_resp`, `generic_nack`, `enquire_link`, `enquire_link_resp` header-only PDUs (#10).

- Tooling: `/review-pr` skill for reviewing changes against `CLAUDE.md`.
- Codec: `Pdu` enum with `decode` / `encode` dispatchers for all currently-supported PDU types (#7).
- Workspace skeleton, CI.
- Codec: PDU header, `CommandId`, `CommandStatus`.
- Codec: bind PDUs (#20); `EncodeError`, `Truncated`, bodyless error responses (#21).
- Codec: `Tlv::encode` validates length with `EncodeError::TlvValueTooLong`; TLV tests on real data (#22).
