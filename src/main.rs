//! ac.fvtvrc.com: a tiny Minecraft 1.8.9 server that tells each player, in chat, what a server can
//! see about them. Nothing about a player is written to disk or logged.
mod auth;
mod limits;
mod proxy;
mod report;
mod session;
mod wire;

use std::net::TcpListener;
use std::sync::{atomic::AtomicUsize, Arc};
use std::time::Duration;

pub struct Server {
    pub keys: auth::Keys,
    pub limits: limits::Limits,
    pub playing: AtomicUsize,
    pub favicon: String,
    /// Test mode: skip the Mojang login, so a development client can join.
    pub offline: bool,
}

fn main() {
    let address = std::env::var("AC_LISTEN").unwrap_or_else(|_| "127.0.0.1:25567".into());
    let listener = TcpListener::bind(&address).unwrap_or_else(|e| {
        eprintln!("cannot listen on {address}: {e}");
        std::process::exit(1);
    });
    let server = Arc::new(Server {
        keys: auth::Keys::generate(),
        limits: limits::Limits::default(),
        playing: AtomicUsize::new(0),
        favicon: session::favicon(),
        offline: std::env::var("AC_OFFLINE").is_ok_and(|v| v == "1"),
    });
    println!("ac-mirror {} listening on {address}{}", env!("CARGO_PKG_VERSION"), if server.offline { " (test mode, no login check)" } else { "" });
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            // Usually "too many open files": give the open connections a moment to close.
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let Some(slot) = limits::Limits::slot(&server) else { continue };
        let thread = std::thread::Builder::new().stack_size(256 * 1024);
        let _ = thread.spawn(move || {
            let _ = session::run(stream, &slot);
        });
    }
}
