// INTENTIONALLY INVALID. This file is not part of the build.
// Check it yourself:  rustc --edition 2024 invalid/lesson05_secret_misuse.rs
//
// A stand-in for `Secret` in src/secrets.rs: no Display, no Clone, no
// Copy. The compiler then refuses printing it. (lesson05_secret_twice.rs is the other
// refusal: using one key in two places.)
struct Secret([u8; 32]);

fn store(_key: Secret) {}

fn main() {
    let key = Secret([0x5a; 32]);
    println!("starting with key {key}");
    store(key);
}
