//! Lesson 8 · How do we know it is right, and how fast is it?
//!
//! Four kinds of evidence: our own tests, negative tests, NIST's
//! known-answer vectors, and measurements. Then the honest review:
//! what this crate has, and what stands between it and production.
//!
//!   cargo test            every test, including tests/known_answers.rs
//!   cargo bench           the real measurements (benches/kem.rs)
//!   cargo audit           known vulnerabilities in the dependencies
//!
//! Run it:  cargo run --release -- 8
use crate::kem;
use crate::session::{Responder, initiate};
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Done,
    Partial,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Item {
    pub question: &'static str,
    pub status: Status,
    pub evidence: &'static str,
}

/// The security review of this crate as it stands after lesson 8.
pub fn checklist() -> Vec<Item> {
    let item = |question, status, evidence| Item {
        question,
        status,
        evidence,
    };
    use Status::{Done, Missing, Partial};
    vec![
        item("standardized algorithm", Done, "ML-KEM-768, FIPS 203"),
        item("no home-made cryptography", Done, "RustCrypto crates"),
        item("known-answer tests", Done, "NIST ACVP, 70 cases"),
        item("negative tests", Done, "tests/security_tests.rs"),
        item("inputs validated", Done, "lengths, FIPS 203 key check"),
        item("secrets not printable", Done, "Secret, PrivateKey"),
        item("secrets wiped", Partial, "on drop; copies may remain"),
        item("nonces never repeat", Done, "counter, refuses to wrap"),
        item("replay refused", Done, "ordered counters"),
        item("dependencies pinned", Done, "exact versions, Cargo.lock"),
        item("dependencies audited", Partial, "cargo audit; no review"),
        item("peer authenticated", Partial, "pinned key, one side"),
        item("forward secrecy", Missing, "long-lived KEM key"),
        item("keys stored safely", Missing, "memory only; Video 2"),
        item("side channels measured", Missing, "trusting the library"),
        item(
            "library independently audited",
            Missing,
            "its README says no",
        ),
        item(
            "validated module (FIPS 140-3)",
            Missing,
            "not a validated module",
        ),
        item("independent review of this code", Missing, "none"),
    ]
}

pub fn count(items: &[Item], status: Status) -> usize {
    items.iter().filter(|item| item.status == status).count()
}

/// Production needs every line done. Passing tests are not that.
pub fn production_ready(items: &[Item]) -> bool {
    items.iter().all(|item| item.status == Status::Done)
}

/// A rough average time for one call. `cargo bench` is the real tool:
/// it warms up, repeats, and reports the spread.
pub fn rough_time<T>(calls: u32, mut f: impl FnMut() -> T) -> Duration {
    let start = Instant::now();
    for _ in 0..calls {
        std::hint::black_box(f());
    }
    start.elapsed() / calls
}

pub fn run() {
    println!("1. A rough timing on this machine (cargo bench is the real one)");
    if cfg!(debug_assertions) {
        println!("  debug build: run with --release for meaningful numbers");
    }
    let (private, public) = kem::generate();
    let (ciphertext, _) = kem::encapsulate(&public).expect("a valid key");
    let atlas = Responder::new();
    let calls = 2_000;
    let generate = rough_time(calls, kem::generate);
    let encapsulate = rough_time(calls, || kem::encapsulate(&public));
    let decapsulate =
        rough_time(calls, || kem::decapsulate(&private, &ciphertext));
    let handshake = rough_time(calls, || {
        let (ct, bank) = initiate(atlas.public_key()).expect("valid");
        (bank, atlas.accept(&ct))
    });
    println!("  generate      {generate:>10.1?}");
    println!("  encapsulate   {encapsulate:>10.1?}");
    println!("  decapsulate   {decapsulate:>10.1?}");
    println!("  whole exchange{handshake:>10.1?}");

    println!("\n2. The review");
    let items = checklist();
    for item in &items {
        let mark = match item.status {
            Status::Done => "done   ",
            Status::Partial => "partial",
            Status::Missing => "MISSING",
        };
        println!("  {mark}  {:<34} {}", item.question, item.evidence);
    }

    println!("\n3. The verdict");
    println!(
        "  done {}, partial {}, missing {}",
        count(&items, Status::Done),
        count(&items, Status::Partial),
        count(&items, Status::Missing)
    );
    println!("  ready for production: {}", production_ready(&items));
}
