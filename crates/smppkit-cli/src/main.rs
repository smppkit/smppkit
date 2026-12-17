//! `smppkit` command-line tester.
//!
//! Planned commands:
//! - `smppkit mock`: run a mock SMSC on localhost.
//! - `smppkit send`: bind to an SMSC and submit one message.

fn main() {
    eprintln!("smppkit {}: not implemented yet", env!("CARGO_PKG_VERSION"));
    eprintln!("planned commands: mock, send");
    std::process::exit(2);
}
