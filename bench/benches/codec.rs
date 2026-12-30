//! Encode and decode of the same PDUs with smppkit and smpp34.
//!
//! Method of smpp34's own `benches/codec.rs`: same message, one core, criterion.
//! Both sides decode header + body, and encode an owned message to a new `Vec`.

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use smppkit::codec::{CommandStatus, Pdu, SubmitSm};

const TEXT: &[u8] = b"Hello, this is a test SMS of fairly typical length.";

fn wire(deliver: bool) -> Vec<u8> {
    let sm = SubmitSm::new("12345", "31600000000", TEXT)
        .source_ton_npi(1, 1)
        .dest_ton_npi(1, 1);
    let pdu = if deliver {
        Pdu::DeliverSm(sm)
    } else {
        Pdu::SubmitSm(sm)
    };
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    out
}

fn codec(c: &mut Criterion) {
    for (name, deliver) in [("submit_sm", false), ("deliver_sm", true)] {
        let bytes = wire(deliver);
        let kit = Pdu::decode(&bytes).unwrap().0;

        let mut g = c.benchmark_group(name);
        g.throughput(Throughput::Elements(1));
        g.bench_function("decode/smppkit", |b| {
            b.iter(|| Pdu::decode(&bytes).unwrap())
        });
        g.bench_function("encode/smppkit", |b| {
            b.iter_batched(
                || kit.clone(),
                |p| {
                    let mut out = Vec::new();
                    p.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
                    out
                },
                BatchSize::SmallInput,
            )
        });

        // `submit_sm` and `deliver_sm` are two types in smpp34.
        macro_rules! smpp34 {
            ($pdu:ty) => {{
                let decode = || {
                    let header = smpp34::CommandHeader::decode(&bytes).unwrap();
                    <$pdu>::decode(header, &bytes).unwrap()
                };
                let value = decode();
                // Both crates must write the same bytes.
                assert_eq!(value.clone().encode(), bytes);
                g.bench_function("decode/smpp34", |b| b.iter(decode));
                g.bench_function("encode/smpp34", |b| {
                    b.iter_batched(|| value.clone(), |p| p.encode(), BatchSize::SmallInput)
                });
            }};
        }
        if deliver {
            smpp34!(smpp34::deliver_sm)
        } else {
            smpp34!(smpp34::submit_sm)
        }
        g.finish();
    }
}

criterion_group!(benches, codec);
criterion_main!(benches);
