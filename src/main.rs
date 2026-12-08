//! rust-pqc-enterprise-demo: every lesson is a module with a `run`.
//!
//!   cargo run -- 1      runs lesson 1
//!   cargo run           lists the lessons
use rust_pqc_enterprise_demo as lessons;

const LESSONS: &[(&str, &str, fn())] = &[
    (
        "1",
        "A message recorded today",
        lessons::lesson01_recorded::run,
    ),
    (
        "2",
        "What a quantum computer breaks",
        lessons::lesson02_quantum::run,
    ),
    (
        "3",
        "A secret hidden in noisy arithmetic",
        lessons::lesson03_lattice::run,
    ),
    (
        "4",
        "Three standards, and which to pick",
        lessons::lesson04_standards::run,
    ),
    (
        "5",
        "What a crypto crate must refuse",
        lessons::lesson05_foundations::run,
    ),
    (
        "6",
        "ML-KEM: what it gives, what it does not",
        lessons::lesson06_ml_kem::run,
    ),
    (
        "7",
        "From a shared secret to a sealed envelope",
        lessons::lesson07_session::run,
    ),
    (
        "8",
        "How do we know it is right, and how fast",
        lessons::lesson08_review::run,
    ),
];

fn main() {
    let wanted = std::env::args().nth(1);
    let found = LESSONS.iter().find(|(n, ..)| Some(*n) == wanted.as_deref());
    match found {
        Some((_, _, run)) => run(),
        None => {
            println!("usage: cargo run -- <lesson>\n");
            for (number, title, _) in LESSONS {
                println!("  {number:>2}  {title}");
            }
        }
    }
}
