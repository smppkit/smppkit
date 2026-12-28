# SMPP PDU reference — TLV policy

Target spec: **SMPP v3.4**.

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

Encode → never any TLV. Decode → well-formed TLVs are ignored (§3.3, a v5.0 SMSC
may send some); any other extra byte is an error.

| PDU | Section |
|---|---|
| `bind_transmitter` | §4.1.1 |
| `bind_receiver` | §4.1.2 |
| `bind_transceiver` | §4.1.5 |
| `outbind` | §4.1.7.1 |
| `submit_sm_resp` | §4.4.2 |
| `submit_multi_resp` | §4.5.2 |
| `deliver_sm_resp` | §4.6.2 |
| `query_sm` | §4.8.1 |
| `query_sm_resp` | §4.8.2 |
| `cancel_sm` | §4.9.1 |
| `cancel_sm_resp` | §4.9.2 (header only) |
| `replace_sm` | §4.10.1 |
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

## Note on SMPP v5.0

SMPP v5.0 adds TLVs to `submit_sm_resp`, `submit_multi_resp`,
`deliver_sm_resp`, `replace_sm` and the `broadcast_*` PDUs. "Header only" PDUs
still have no TLV in v5.0. This library targets v3.4 only.
