# Changelog

## Unreleased

- The client delivers incoming `data_sm` like `deliver_sm`, and answers `data_sm_resp`. Before, it refused them with `generic_nack`. `SubmitSm::content` gives the content of a message wherever it is, in `short_message` or in the `message_payload` TLV (#88).
- The codec encodes and decodes the remaining SMPP 3.4 PDUs: `data_sm`, `query_sm`, `cancel_sm`, `replace_sm`, `submit_multi` and their responses, `outbind` and `alert_notification`. They are no longer `Pdu::Unknown`. `QuerySmResp::state` gives a `MessageState` (#44).
- The client ignores `alert_notification` and `outbind`, which have no response. Before, it sent `generic_nack` (#44).
- `privacy::mask_number` replaces the end of a phone number with `X`, for logs. `smppkit mock --mask-numbers` does it in its log (#78).
- `privacy::mask_receipt_text` replaces the `text:` field of a receipt with `XXXXX`. `MockSmsc::mask_receipt_text` does it in the receipts of the mock, and `smppkit mock --mask-text` in its log too (#78).
- Every SMPP 3.4 error code and TLV tag has a named constant, and `CommandStatus::name` and `Tlv::tag_name` give the name of a raw value. `CommandStatus::from_name` does the reverse, so `smppkit mock --script` accepts every name. Error messages and the `smppkit` logs show it: `command_status=0x00000058 (ESME_RTHROTTLED)` (#45).
- `smppkit mock --script FILE` scripts the answers of the mock from a JSON file (#40).
- `codec::ton` and `codec::npi` name the types and numbering plans of addresses, for example `ton::ALPHANUMERIC` for a sender name (#86).
- `smppkit send` picks the TON and NPI of `--from`: sender name, short code or international number. Before, it was always international (#86).
- Receipts of `MockSmsc` keep the TON and NPI of the message. Before, they were always 1 and 1 (#86).
- `reassembly::Reassembler` joins the parts of long incoming messages, from a UDH (8 or 16-bit reference) or the `sar_*` TLVs, in any order, with a timeout and a memory limit (#46).
- `Client::assume_smsc_version` allows TLVs with an SMSC that supports them but does not announce its version (#68).
- `MockSmsc` is scriptable: `on_submit`, `on_bind`, `on_enquire_link` and `on_unbind` choose an error status, a delay, no answer or a disconnection, for example `smsc.on_submit().nth(2).reply(CommandStatus::ESME_RTHROTTLED)` (#40).
- `MockSmsc` refuses a request with its own response type, for example `submit_sm_resp` on a receiver session. Before, it sent `generic_nack` (#67).
- `MockSmsc::deliver_receipt` sends the receipt to the `system_id` that submitted the message. It waits for the next bind if this ESME is disconnected (`MockEvent::ReceiptQueued`), and is sent again until acknowledged. `MockError::NoActiveSession` and `SendFailed` are gone, `SubmittedMessage` has a `system_id` (#75).
- A client session sends and accepts PDUs of at most 4096 bytes, instead of 64 KiB: `Client::max_pdu_len` changes the limit. A longer request from the SMSC is refused with `generic_nack` and the session stays open (#82).
- No PDU over 64 KiB can be encoded, for example with a huge `message_payload`. `EncodeError::PduTooLong` has a `max` field (#82).
- A text field that is not valid UTF-8, such as a sender with an accent in Latin-1, is read as Latin-1. Before, the message was refused and the client closed the session. `DecodeError::InvalidUtf8` is gone (#77).
- README: which other SMPP implementations smppkit was tested with.

## 0.1.0 - 2026-12-27

First release.

### Client (feature `client`)

- Bind as transmitter, receiver or transceiver over TCP, or over any `AsyncRead + AsyncWrite` stream (#14).
- `Session::submit` with a request window and timeouts. `Session::delivers` for receipts and incoming messages. Automatic answers to the SMSC and `enquire_link` keepalive (#14, #35).
- A received message is acknowledged only when the application can read it; otherwise the SMSC is asked to send it again later. Requests fail at once when the connection is closed (#36).
- Settings: `system_type`, address range, window, `enquire_link` interval, timeouts (#37).
- SMPP 3.3 compatibility mode, detected at bind time (#38).
- TLS (feature `tls`, on rustls): `Client::connect_tls` and `TlsConfig`, with the system CAs or a private one, and client certificates (#43).

### Messages

- `SubmitSm::new` and builder methods for the common fields (#8).
- `SubmitSm::split_text`: GSM 03.38 or UCS-2, picked automatically, long messages split with a UDH (#16).
- `SubmitSm::delivery_receipt`: typed receipts, from the text or the TLVs, lenient with SMSC variants (#15).

### Codec

- I/O-free encoding and decoding, usable without tokio: `bind_*`, `submit_sm`, `deliver_sm`, `enquire_link`, `unbind`, `generic_nack` and their responses (#7, #10, #11, #20).
- Optional parameters (TLVs). Errors name the field or the tag that failed (#21, #22, #39).

### Mock SMSC (feature `testkit`)

- `MockSmsc` accepts several sessions, records messages, sends receipts, and can act as a 3.3 SMSC (#13, #29, #38).
- `MockSmsc::events` reports everything that happens on the wire (#40).
- `MockSmsc::start_tls_on` and `MockEvent::TlsFailed` to test over TLS (#43).

### Command line (`smppkit-cli`, not on crates.io)

- `smppkit mock` runs the mock SMSC, `smppkit send` sends a message and waits for its receipts (#17, #40).
- `smppkit send --tls`, with `--ca`, `--cert` and `--key`. `smppkit mock` accepts TLS with `--cert` and `--key` (#43).

### Documentation

- README, API docs and examples, all in English (#42, #62).

### Repository

- `.gitignore` covers `.env.*` files and `*.pcap` network captures (#64).
