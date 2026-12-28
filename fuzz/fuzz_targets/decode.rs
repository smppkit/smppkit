//! Feeds arbitrary bytes to the decoder, then does with each PDU what a client
//! does with it. Nothing here may panic. See "Fuzzing" in the README.

#![no_main]

use libfuzzer_sys::fuzz_target;
use smppkit::codec::{CommandStatus, DecodeError, Header, Pdu, SubmitSm};
use smppkit::privacy::{mask_number, mask_receipt_text};
use smppkit::reassembly::{Reassembled, Reassembler};
use smppkit::text::Encoding;

fuzz_target!(|data: &[u8]| {
    let mut reassembler = Reassembler::new();
    let mut buf = data;
    // Like a session: one PDU after the other, until the framing is lost.
    while let Ok(header) = Header::decode(buf) {
        let len = usize::try_from(header.command_length).unwrap();
        match Pdu::decode(buf) {
            Ok((pdu, sequence_number, status)) => {
                check_round_trip(&pdu, sequence_number, status);
                pdu.congestion_state();
                match pdu {
                    Pdu::SubmitSm(sm) | Pdu::DeliverSm(sm) => read_message(sm, &mut reassembler),
                    Pdu::DataSm(sm) => read_message(sm.into(), &mut reassembler),
                    Pdu::QuerySmResp(resp) => drop(resp.state()),
                    Pdu::BroadcastSm(sm) => {
                        drop(sm.areas());
                        let _ = (sm.content_type(), sm.rep_num(), sm.frequency_interval());
                    }
                    Pdu::BroadcastSmResp(resp) => drop(resp.failed_areas()),
                    Pdu::QueryBroadcastSmResp(resp) => drop((resp.state(), resp.areas())),
                    _ => {}
                }
            }
            Err(DecodeError::Incomplete { needed }) => {
                // For framing only: never when the whole PDU is there.
                assert_eq!(needed, len);
                assert!(buf.len() < len);
                break;
            }
            Err(error) => drop(error.to_string()),
        }
        buf = &buf[len..];
    }
    reassembler.drain();
});

/// A decoded PDU is either refused by the encoder, for example because a field
/// is too long, or it survives a round trip.
fn check_round_trip(pdu: &Pdu, sequence_number: u32, status: CommandStatus) {
    let mut out = Vec::new();
    match pdu.encode(sequence_number, status, &mut out) {
        Ok(()) => {
            let header = Header::decode(&out).unwrap();
            assert_eq!(usize::try_from(header.command_length).unwrap(), out.len());
            // A request is always encoded with ESME_ROK (§3.2).
            let request = !header.command_id.is_response() && !matches!(pdu, Pdu::Unknown { .. });
            let status = if request {
                CommandStatus::ESME_ROK
            } else {
                status
            };
            assert_eq!(
                Pdu::decode(&out).as_ref(),
                Ok(&(pdu.clone(), sequence_number, status))
            );
        }
        Err(error) => {
            assert!(out.is_empty(), "bytes written despite {error}");
        }
    }
}

/// Reads an incoming message in every way the library offers.
fn read_message(sm: SubmitSm, reassembler: &mut Reassembler) {
    sm.delivery_receipt();
    mask_number(&sm.source_addr, 5);
    mask_receipt_text(sm.content());
    for message in reassembler.push(sm) {
        if let Reassembled::Complete(sm) = message {
            for encoding in [Encoding::Gsm7, Encoding::Ucs2] {
                encoding.decode(sm.content());
            }
        }
    }
}
