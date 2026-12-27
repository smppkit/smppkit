//! `smppkit` command-line tester.
//!
//! - `smppkit mock [--host H] [--port P]`: run a logging mock SMSC.
//! - `smppkit send --host H --system-id ID --password PW --to TO --text MSG`:
//!   bind, submit, and wait for the delivery receipt.

mod framing;
mod mock;
mod send;

use clap::{Parser, Subcommand};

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
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Cmd::Mock { host, port } => mock::run(&host, port).await,
        Cmd::Send {
            host,
            port,
            system_id,
            password,
            from,
            to,
            text,
        } => send::run(&host, port, &system_id, &password, &from, &to, &text).await,
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
