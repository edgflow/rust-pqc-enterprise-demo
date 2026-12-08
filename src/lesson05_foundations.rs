//! Lesson 5 · What a cryptography crate must refuse to do.
//!
//! Before any post-quantum code, the ground it stands on: where random
//! bytes come from, how a secret is held, how two secrets are compared,
//! and what an error is allowed to say. `errors.rs` and `secrets.rs`
//! are used by every lesson after this one.
//!
//! Run it:  cargo run -- 5
use crate::errors::Error;
use crate::secrets::Secret;
use zeroize::Zeroize;

#[cfg(test)]
mod tests;

/// The comparison everyone writes first: stop at the first difference.
/// Returns the answer and how many bytes it looked at.
pub fn early_exit_eq(a: &[u8], b: &[u8]) -> (bool, usize) {
    for i in 0..a.len() {
        if a[i] != b[i] {
            return (false, i + 1);
        }
    }
    (true, a.len())
}

/// A guess that agrees with `key` in its first `matching` bytes.
pub fn guess_matching(key: &[u8; 32], matching: usize) -> [u8; 32] {
    std::array::from_fn(|i| if i < matching { key[i] } else { !key[i] })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn run() {
    println!("1. Random bytes come from the operating system, or not at all");
    let first = Secret::<32>::random();
    let second = Secret::<32>::random();
    match (&first, &second) {
        (Ok(a), Ok(b)) => println!("  two secrets, equal: {}", a == b),
        _ => println!("  {}", Error::Randomness),
    }

    println!("\n2. A secret cannot be printed");
    let key = Secret::<32>::from_bytes([0x5a; 32]);
    println!("  {key:?}");
    println!("  first byte, asked for by name: {:02x}", key.expose()[0]);

    println!("\n3. A comparison that stops early tells the attacker where");
    let real = [0x5a; 32];
    println!("  bytes right   bytes the comparison looked at");
    for matching in [0, 1, 8, 31] {
        let guess = guess_matching(&real, matching);
        let (_, looked) = early_exit_eq(&real, &guess);
        println!("  {matching:>11}   {looked}");
    }
    let guess = Secret::<32>::from_bytes(guess_matching(&real, 31));
    println!(
        "  Secret == Secret looks at all 32, always: {}",
        key == guess
    );

    println!("\n4. Wrong input is an error, not a panic");
    let short = Secret::<32>::from_slice(&[1, 2, 3]);
    match short {
        Ok(_) => println!("  accepted"),
        Err(error) => println!("  Err: {error}"),
    }
    println!("  a failed check says only: {}", Error::Rejected);

    println!("\n5. Wiping bytes we no longer need");
    let mut buffer = [0x5a_u8; 8];
    println!("  before  {}", hex(&buffer));
    buffer.zeroize();
    println!("  after   {}", hex(&buffer));
    println!("  Secret does this in Drop; copies made elsewhere are not wiped");
}
