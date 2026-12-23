//! One bounded inventory in, one aggregate record out. No paths or programs in the protocol.
use scorchkit_core::{exploration::review::Inventory, sha256_hex};
use serde_json::Value;
use std::io::{self, Read};
use std::{process::ExitCode, sync::mpsc, time::Duration};
use toml::from_str as parse_toml;

#[path = "../../../src/team/service/reviews/inventory.rs"]
mod inventory;

const LIMIT: u64 = 1 << 20;

mod measurement;
mod recon;
mod web;

fn scan() -> Option<Value> {
    let mut args = std::env::args().skip(1);
    let selected = args.next()?;
    if selected == "recon" {
        // recon <target> <ports> [--fingerprint]. No stdin is read: an offensive
        // request carries no inventory, and unused network fails closed.
        let target = args.next()?;
        let ports = args.next()?;
        let fingerprint = match args.next().as_deref() {
            None => false,
            Some("--fingerprint") => true,
            Some(_) => return None,
        };
        if args.next().is_some() {
            return None;
        }
        return recon::recon(&target, &ports, fingerprint);
    }
    if selected == "web" {
        // web — one HTTP request spec (JSON) on stdin, one response summary out.
        if args.next().is_some() {
            return None;
        }
        let mut bytes = Vec::new();
        if io::stdin().take(LIMIT + 1).read_to_end(&mut bytes).ok()? > LIMIT as usize {
            return None;
        }
        let spec: web::Request = serde_json::from_slice(&bytes).ok()?;
        return web::request(&spec);
    }
    let module = Inventory::ALL.into_iter().find(|x| x.id() == selected)?;
    let mut bytes = Vec::new();
    if args.next().is_some()
        || io::stdin().take(LIMIT + 1).read_to_end(&mut bytes).ok()? > LIMIT as usize
    {
        return None;
    }
    measurement::measure(module, &bytes)
}

fn main() -> ExitCode {
    // Bound the worker even if a Docker client disconnects mid-request.
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::spawn(move || drop(sender.send(scan())));
    match receiver.recv_timeout(Duration::from_secs(12)) {
        Ok(Some(summary)) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Ok(None) => {
            eprintln!("Inventory rejected");
            ExitCode::from(65)
        }
        Err(_) => ExitCode::FAILURE,
    }
}
