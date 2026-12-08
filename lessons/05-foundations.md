# Lesson 5 · What a cryptography crate must refuse to do

Video 1, lesson 5. Code: `src/errors.rs`, `src/secrets.rs`, `src/lesson05_foundations.rs`; invalid code in
`invalid/lesson05_*.rs`.

```console
$ cargo run -- 5
$ cargo test lesson05
$ rustc --edition 2024 invalid/lesson05_secret_misuse.rs     # must fail
$ rustc --edition 2024 invalid/lesson05_secret_twice.rs      # must fail
```

Lesson 4 chose the algorithms. Most real failures are not in the algorithms: they are a key in a log file, a
weak random number, an error message that says too much. This lesson builds the two files every later lesson
stands on.

## A · The problem

A correct ML-KEM is useless if the program around it prints the shared secret when debugging, falls back to a
predictable number when the random source fails, or tells an attacker which byte of a guess was wrong. None of
that is cryptography. All of it is Rust, and Rust's type system can refuse most of it at compile time.

## B · The naive implementation

A key as `[u8; 32]` or `Vec<u8>`. It can be printed with `{:?}`, copied anywhere, compared with `==`, and it stays
in memory after it is dropped. The comparison everyone writes first:

```rust
pub fn early_exit_eq(a: &[u8], b: &[u8]) -> (bool, usize) {
    for i in 0..a.len() {
        if a[i] != b[i] {
            return (false, i + 1);
        }
    }
    (true, a.len())
}
```

Real output (step 1 uses real randomness; nothing random is printed):

```text
1. Random bytes come from the operating system, or not at all
  two secrets, equal: false

2. A secret cannot be printed
  Secret(32 bytes, redacted)
  first byte, asked for by name: 5a

3. A comparison that stops early tells the attacker where
  bytes right   bytes the comparison looked at
            0   1
            1   2
            8   9
           31   32
  Secret == Secret looks at all 32, always: false

4. Wrong input is an error, not a panic
  Err: expected 32 bytes, got 3
  a failed check says only: rejected

5. Wiping bytes we no longer need
  before  5a5a5a5a5a5a5a5a
  after   0000000000000000
  Secret does this in Drop; copies made elsewhere are not wiped
```

## C · The picture: what the attacker can see

```text
guess        5a 5a 5a 5a 5a 5a 5a 5a | a5 a5 ...      8 bytes right
comparison   ok ok ok ok ok ok ok ok | stop           looked at 9 bytes

the work done depends on the secret  ->  the time taken depends on the secret
an attacker who can measure time learns one byte at a time: 32 x 256 guesses, not 2^256
```

Step 3 counts instead of timing, so the leak is exact and repeatable: the number of bytes examined is always one
more than the number of bytes guessed right. `Secret`'s `==` uses the `subtle` crate and examines all 32 every
time.

## D · The compiler's perspective

`Secret` implements neither `Display`, `Clone` nor `Copy`. Printing it does not compile:

```text
error[E0277]: `Secret` doesn't implement `std::fmt::Display`
  --> invalid/lesson05_secret_misuse.rs:13:33
   |
13 |     println!("starting with key {key}");
   |                                 ^^^^^ `Secret` cannot be formatted with the default formatter
   |
help: the trait `std::fmt::Display` is not implemented for `Secret`
  --> invalid/lesson05_secret_misuse.rs:7:1
   |
 7 | struct Secret([u8; 32]);
   | ^^^^^^^^^^^^^
   = note: in format strings you may be able to use `{:?}` (or `{:#?}` for pretty-print) instead

error: aborting due to 1 previous error

For more information about this error, try `rustc --explain E0277`.
```

And a key cannot be in two places:

```text
error[E0382]: use of moved value: `key`
  --> invalid/lesson05_secret_twice.rs:13:11
   |
11 |     let key = Secret([0x5a; 32]);
   |         --- move occurs because `key` has type `Secret`, which does not implement the `Copy` trait
12 |     store(key);
   |           --- value moved here
13 |     store(key);
   |           ^^^ value used here after move
   |
note: consider changing this parameter type in function `store` to borrow instead if owning the value isn't necessary
  --> invalid/lesson05_secret_twice.rs:8:16
   |
 8 | fn store(_key: Secret) {}
   |    -----       ^^^^^^ this parameter takes ownership of the value
   |    |
   |    in this function
note: if `Secret` implemented `Clone`, you could clone the value
  --> invalid/lesson05_secret_twice.rs:6:1
   |
 6 | struct Secret([u8; 32]);
   | ^^^^^^^^^^^^^ consider implementing `Clone` for this type
...
12 |     store(key);
   |           --- you could clone this value

error: aborting due to 1 previous error

For more information about this error, try `rustc --explain E0382`.
```

The compiler suggests `{:?}` and `Clone`. For a secret both suggestions are the wrong fix: `Debug` is implemented,
but prints `Secret(32 bytes, redacted)`, and `Clone` stays absent on purpose.

## E · The solution

```rust
pub struct Secret<const N: usize>([u8; N]);
```

- `random()` asks the operating system and returns `Err(Error::Randomness)` if it cannot answer. No fallback.
- `expose()` is the single door to the bytes; a text search for `expose` lists every use of every secret.
- `Debug` is redacted, `PartialEq` is constant-time, `Drop` wipes the bytes.

And one error type, `errors::Error`: `Randomness`, `InvalidLength { expected, got }`, `Rejected`. A length is
public and may be reported; why a check failed may not.

The project's direct dependencies, each pinned to an exact version in `Cargo.toml`:

```text
rust-pqc-enterprise-demo v0.1.0 (/Volumes/Works/RustTutorial/p33_pqc/code/rust-pqc-enterprise-demo)
├── chacha20poly1305 v0.11.0
├── getrandom v0.4.4
├── hkdf v0.13.0
├── ml-dsa v0.1.2
├── ml-kem v0.3.4
├── rand_core v0.10.1
├── sha2 v0.11.3
├── slh-dsa v0.2.0
├── subtle v2.6.1
├── x25519-dalek v3.0.0
└── zeroize v1.9.2
```

With their own dependencies that is 70 crates in `Cargo.lock`. Each one runs in the same process as the keys.

## F · Every important line

- `SysRng.try_fill_bytes(&mut bytes).map_err(|_| Error::Randomness)?`: `SysRng` is the operating system's
  generator and it can fail, so its methods return `Result`. Libraries that want an infallible generator wrap it:
  `UnwrapErr(SysRng)` (lesson 4) panics instead of continuing with bad randomness.
- `self.0.ct_eq(&other.0).into()`: `subtle` returns a `Choice`, not a `bool`, to keep the compiler from turning
  it back into a branch.
- `self.0.zeroize()` in `Drop`: written so the optimizer cannot remove it as a "dead store".
- `write!(f, "Secret({N} bytes, redacted)")`: logging a struct that contains a secret stays safe.
- `[profile.dev.package."*"] opt-level = 3` in `Cargo.toml`: debug builds of our code, optimized dependencies.
- `rust-toolchain.toml`: the compiler version is part of the build, like the dependency versions.

## G · Experiment

Prediction first: the guess has 31 of 32 bytes right. How many bytes does `early_exit_eq` look at, and how many
does `Secret == Secret` look at?

32 and 32: at the last byte the two are indistinguishable. The leak is in every earlier row of the table, where
the early exit stops at 1, 2 and 9.

## H · Common mistakes and limits

- **Zeroization is best effort.** `Drop` wipes this copy. A move may leave the old bytes on the stack, and the
  operating system may have written the page to swap. It reduces exposure; it does not guarantee absence.
- `#[derive(Debug)]` on a struct holding a raw key array. Use a wrapper type.
- A fallback when randomness fails (time, a counter, a fixed seed). Fail instead.
- Error messages such as "padding wrong at byte 14". One `Rejected`.
- Constant-time source code is not a guarantee about the compiled program or the processor. Reviewed libraries and
  measurement are still needed (lesson 8).
- Loose version ranges for cryptographic dependencies. Pin, and review updates.

## I · Challenge

Add `#[derive(Clone)]` to `Secret`. What stops compiling, and what silently starts compiling?
Expected: nothing stops; `invalid/lesson05_secret_twice.rs`-style code now works with `.clone()`, and each clone is
another copy to wipe. Remove the derive again.

## References

- `zeroize`: https://docs.rs/zeroize — `subtle`: https://docs.rs/subtle — `getrandom`: https://docs.rs/getrandom
- Rust Secure Code Working Group, RustSec advisory database: https://rustsec.org
