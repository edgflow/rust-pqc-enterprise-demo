// INTENTIONALLY INVALID. This file is not part of the build.
// Check it yourself:  rustc --edition 2024 invalid/lesson05_secret_twice.rs
//
// `Secret` is neither Clone nor Copy, so a key lives in exactly one
// place. Handing it to two owners does not compile.
struct Secret([u8; 32]);

fn store(_key: Secret) {}

fn main() {
    let key = Secret([0x5a; 32]);
    store(key);
    store(key);
}
