# Changelog

## Unreleased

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
