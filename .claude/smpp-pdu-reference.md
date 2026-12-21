# SMPP PDU reference — TLV policy

Target spec: **SMPP v3.4**.

## Règle absolue

**Ne jamais ajouter de TLV à un PDU sans l'avoir vérifié dans la spec.**
Vérifier le numéro de section exact avant toute implémentation et le citer
dans le doc comment.

## Tableau des PDU par catégorie de corps

### Header seul (command_length = 16, aucun corps, aucun TLV)

| PDU | command_id | Section |
|---|---|---|
| `generic_nack` | 0x80000000 | §4.3 |
| `unbind` | 0x00000006 | §4.2.1 |
| `unbind_resp` | 0x80000006 | §4.2.2 |
| `enquire_link` | 0x00000015 | §4.11.1 |
| `enquire_link_resp` | 0x80000015 | §4.11.2 |

Encode → toujours 16 octets. Decode → octets en trop silencieusement ignorés
(tolérance vis-à-vis des implémentations non-conformes, convention du dépôt).

### Corps sans TLV

| PDU | Section |
|---|---|
| `bind_transmitter` | §4.1.1 |
| `bind_receiver` | §4.1.2 |
| `bind_transceiver` | §4.1.5 |
| `outbind` | §4.1.7 |
| `submit_sm_resp` | §4.4.2 |
| `submit_multi_resp` | §4.5.2 |
| `deliver_sm_resp` | §4.6.2 |
| `query_sm` | §4.8.1 |
| `query_sm_resp` | §4.8.2 |
| `cancel_sm` | §4.9.1 |
| `cancel_sm_resp` | §4.9.2 (header seul) |
| `replace_sm` | §4.10.1 |
| `replace_sm_resp` | §4.10.2 (header seul) |

### Corps avec TLV optionnels

| PDU | TLV autorisés | Section |
|---|---|---|
| `bind_transmitter_resp` | `sc_interface_version` | §4.1.1.1 |
| `bind_receiver_resp` | `sc_interface_version` | §4.1.2.1 |
| `bind_transceiver_resp` | `sc_interface_version` | §4.1.5.1 |
| `submit_sm` | voir §5.3 | §4.4.1 |
| `submit_multi` | voir §5.3 | §4.5.1 |
| `deliver_sm` | voir §5.3 | §4.6.1 |
| `data_sm` | voir §5.3 | §4.7.1 |
| `data_sm_resp` | `delivery_failure_reason`, `network_error_code`, `additional_status_info_text`, `dpf_result` | §4.7.2 |
| `alert_notification` | `ms_availability_status` | §4.12 |

## Note sur SMPP v5.0

SMPP v5.0 ajoute des TLV à `submit_sm_resp`, `submit_multi_resp`,
`deliver_sm_resp`, `replace_sm` et les PDU `broadcast_*`. Les PDU
"header seul" restent sans TLV en v5.0. Cette bibliothèque cible v3.4
uniquement.

## Écarts connus dans le code (à corriger)

- `bind.rs` — `BindBody` expose `pub tlvs: Vec<Tlv>` alors que les requêtes
  bind sont "corps sans TLV" en v3.4.
- `submit_sm.rs` — `SubmitSmResp` expose `pub tlvs: Vec<Tlv>` alors que
  `submit_sm_resp` est "corps sans TLV" en v3.4.
