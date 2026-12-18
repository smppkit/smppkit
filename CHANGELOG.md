# Changelog

## Unreleased

- Tooling: `/review-pr` skill for reviewing changes against `CLAUDE.md`.
- Workspace skeleton, CI.
- Codec: PDU header, `CommandId`, `CommandStatus`.
- Codec: bind PDUs (#20); `EncodeError`, `Truncated`, bodyless error responses (#21).
- Codec: `Tlv::encode` validates length with `EncodeError::TlvValueTooLong`; TLV tests on real data (#22).
