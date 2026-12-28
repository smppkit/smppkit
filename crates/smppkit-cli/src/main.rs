//! `smppkit` command-line tester.
//!
//! - `smppkit mock [--host H] [--port P]`: run a logging mock SMSC. With
//!   `--cert` and `--key`, over TLS. With `--script FILE`, some answers are
//!   errors, delays or disconnections.
//!   `--mask-numbers` and `--mask-text` hide phone numbers and message texts.
//! - `smppkit send --host H --system-id ID --password PW --to TO --text MSG`:
//!   bind, submit, and wait for the delivery receipt. With `--data-sm`, in a
//!   `data_sm`. With `--tls`, over TLS.

mod mock;
mod script;
mod send;
mod tls;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tokio::net::TcpStream;

/// SMPP 3.4 command-line tester.
#[derive(Parser)]
#[command(name = "smppkit")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a mock SMSC that logs every incoming PDU.
    Mock {
        /// Listen address.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Listen port.
        #[arg(long, default_value_t = 2775)]
        port: u16,
        /// Accept TLS only, with this certificate chain (PEM file).
        #[arg(long, requires = "key")]
        cert: Option<PathBuf>,
        /// Private key of --cert (PEM file).
        #[arg(long, requires = "cert")]
        key: Option<PathBuf>,
        /// Require a client certificate issued by this CA (PEM file).
        #[arg(long, requires = "cert")]
        ca: Option<PathBuf>,
        /// Hide the last N digits of phone numbers in the log (5 without N).
        #[arg(
            long,
            value_name = "N",
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "5"
        )]
        mask_numbers: Option<usize>,
        /// Hide message texts in the log, and in the receipts sent to the ESME.
        #[arg(long)]
        mask_text: bool,
        /// Script the answers with this JSON file: errors, delays, disconnections.
        #[arg(long)]
        script: Option<PathBuf>,
    },
    /// Bind to an SMSC, submit one message, and wait for the delivery receipt.
    Send {
        /// SMSC host.
        #[arg(long)]
        host: String,
        /// SMSC port.
        #[arg(long, default_value_t = 2775)]
        port: u16,
        /// ESME system-id.
        #[arg(long)]
        system_id: String,
        /// ESME password.
        #[arg(long)]
        password: String,
        /// Source address.
        #[arg(long, default_value = "")]
        from: String,
        /// Destination address.
        #[arg(long)]
        to: String,
        /// Message text. Sent as GSM 7-bit or UCS-2, in several parts if long.
        #[arg(long)]
        text: String,
        /// Send a data_sm instead of a submit_sm.
        #[arg(long)]
        data_sm: bool,
        /// Connect over TLS. The certificate must be valid for --host.
        #[arg(long)]
        tls: bool,
        /// Trust this CA instead of the system ones (PEM file).
        #[arg(long, requires = "tls")]
        ca: Option<PathBuf>,
        /// Client certificate chain (PEM file).
        #[arg(long, requires_all = ["tls", "key"])]
        cert: Option<PathBuf>,
        /// Private key of --cert (PEM file).
        #[arg(long, requires_all = ["tls", "cert"])]
        key: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() {
    if let Err(e) = run(Cli::parse().command).await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run(command: Cmd) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Cmd::Mock {
            host,
            port,
            cert,
            key,
            ca,
            mask_numbers,
            mask_text,
            script,
        } => {
            // Read the files first: the mock does not start if one of them is wrong.
            let script = script.as_deref().map(script::Script::load).transpose()?;
            let config = match cert.zip(key) {
                Some((cert, key)) => Some(tls::server_config(&cert, &key, ca.as_deref())?),
                None => None,
            };
            let mask = mock::Mask {
                digits: mask_numbers.unwrap_or(0),
                text: mask_text,
            };
            mock::run(&host, port, config, mask, script).await
        }
        Cmd::Send {
            host,
            port,
            system_id,
            password,
            from,
            to,
            text,
            data_sm,
            tls: use_tls,
            ca,
            cert,
            key,
        } => {
            // Read the files first: nothing is sent if one of them is wrong.
            let config = if use_tls {
                Some(tls::client_config(ca.as_deref(), cert.zip(key))?)
            } else {
                None
            };
            let message = send::Message {
                from,
                to,
                text,
                data_sm,
            };
            println!("connecting to {host}:{port}...");
            let stream = TcpStream::connect(format!("{host}:{port}")).await?;
            match config {
                Some(config) => {
                    let stream = tls::handshake(stream, host, config).await?;
                    send::run(stream, &system_id, &password, &message).await
                }
                None => send::run(stream, &system_id, &password, &message).await,
            }
        }
    }
}
