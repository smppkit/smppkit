# SMPP PDU reference — TLV policy

Target specs: **SMPP v3.4** and **SMPP v5.0**. Sections are those of v3.4, except in
the v5.0 part at the end.

## Absolute rule

**Never add a TLV to a PDU without checking it in the spec.**
Check the exact section number before implementing anything, and cite it in the
doc comment.

## PDUs by body category

### Header only (command_length = 16, no body, no TLV)

| PDU | command_id | Section |
|---|---|---|
| `generic_nack` | 0x80000000 | §4.3 |
| `unbind` | 0x00000006 | §4.2.1 |
| `unbind_resp` | 0x80000006 | §4.2.2 |
| `enquire_link` | 0x00000015 | §4.11.1 |
| `enquire_link_resp` | 0x80000015 | §4.11.2 |

Encode → always 16 bytes. Decode → extra bytes are silently ignored (tolerance
for non-compliant implementations, a convention of this repository).

### Body without TLVs

Encode → never any TLV. Decode → well-formed TLVs are ignored (§3.3); any other
extra byte is an error.

| PDU | Section |
|---|---|
| `bind_transmitter` | §4.1.1 |
| `bind_receiver` | §4.1.2 |
| `bind_transceiver` | §4.1.5 |
| `outbind` | §4.1.7.1 |
| `query_sm` | §4.8.1 |
| `query_sm_resp` | §4.8.2 |
| `cancel_sm` | §4.9.1 |
| `cancel_sm_resp` | §4.9.2 (header only) |
| `replace_sm_resp` | §4.10.2 (header only) |

### Body with optional TLVs

| PDU | Allowed TLVs | Section |
|---|---|---|
| `bind_transmitter_resp` | `sc_interface_version` | §4.1.1.1 |
| `bind_receiver_resp` | `sc_interface_version` | §4.1.2.1 |
| `bind_transceiver_resp` | `sc_interface_version` | §4.1.5.1 |
| `submit_sm` | see §5.3 | §4.4.1 |
| `submit_multi` | see §5.3 | §4.5.1 |
| `deliver_sm` | see §5.3 | §4.6.1 |
| `data_sm` | see §5.3 | §4.7.1 |
| `data_sm_resp` | `delivery_failure_reason`, `network_error_code`, `additional_status_info_text`, `dpf_result` | §4.7.2 |
| `alert_notification` | `ms_availability_status` | §4.12.1 |

## SMPP v5.0

### Body with TLVs in v5.0 only

`submit_sm_resp`, `submit_multi_resp`, `deliver_sm_resp` and `replace_sm`. Decode →
TLVs are kept, whatever the version. Encode → they are written if the caller gives
some: leave them empty for a v3.4 peer.

### New PDUs

| PDU | command_id | Section | TLVs |
|---|---|---|---|
| `broadcast_sm` | 0x00000111 | §4.4.1.1 | area, content type, repetition, `message_payload` |
| `broadcast_sm_resp` | 0x80000111 | §4.4.1.2 | failed areas, `broadcast_error_status` |
| `query_broadcast_sm` | 0x00000112 | §4.6.1.1 | `user_message_reference` |
| `query_broadcast_sm_resp` | 0x80000112 | §4.6.1.3 | `message_state`, areas, `broadcast_area_success` |
| `cancel_broadcast_sm` | 0x00000113 | §4.6.2.1 | `user_message_reference` |
| `cancel_broadcast_sm_resp` | 0x80000113 | §4.6.2.3 | none (header only) |

Only on sessions where both sides announced v5.0 (`SmppVersion::supports_broadcast`).

`congestion_state` is allowed in the response to any message. "Header only" PDUs
still have no TLV in v5.0.

Mandatory TLVs of `broadcast_sm` (§4.4.1.1): `broadcast_area_identifier`,
`broadcast_content_type`, `broadcast_rep_num` (not with `priority_flag` 1, §4.8.4.13)
and `broadcast_frequency_interval`. The others are in §4.4.2.

`broadcast_rep_num` has 2 bytes (§4.8.4.13). Some implementations, Wireshark included,
take 1: we write 2 and read both.
