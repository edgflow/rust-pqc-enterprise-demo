# Lesson 8 · How do we know it is right, and how fast is it?

Video 1, lesson 8. Code: `tests/known_answers.rs`, `tests/integration_tests.rs`, `tests/security_tests.rs`,
`benches/kem.rs`, `src/lesson08_review.rs`; NIST's vectors in `tests/vectors/`.

```console
$ cargo test                      # 81 tests
$ cargo test --test known_answers
$ cargo bench
$ cargo audit                     # cargo install cargo-audit
$ cargo run --release -- 8
```

Lesson 7's channel works and refuses what it should. "It works on my machine" is where a cryptography review
starts, not where it ends.

## A · The problem

A wrong cipher still encrypts and decrypts its own output perfectly. Every round-trip test in lessons 1 to 7 would
pass if our ML-KEM were subtly not ML-KEM. We need evidence of four kinds: it does what we meant, it refuses what
it must, it matches the standard, and we know what it costs. And then an honest list of what none of that proves.

## B · The naive implementation

Round-trip tests only: seal, open, compare. They prove the code agrees with itself.

## C · The picture: four kinds of evidence

```text
unit tests            src/lessonNN/tests.rs      each function does what we meant           69
integration tests     tests/integration_tests.rs the crate through its public interface      3
negative tests        tests/security_tests.rs    garbage and tampering fail, quietly         5
known-answer tests    tests/known_answers.rs     NIST's inputs give NIST's exact outputs     4 (70 cases)
benchmarks            benches/kem.rs             what each operation costs here
cargo audit           Cargo.lock                 no dependency has a published vulnerability
```

## D · What each kind enforces

- **Known-answer tests** use NIST's ACVP vectors for FIPS 203, unmodified, pinned to a commit and checksummed in
  `tests/vectors/README.md`. For ML-KEM-768: 25 key generations from a seed, 25 encapsulations with a fixed `m`,
  10 decapsulations, 10 public-key checks. The decapsulation group includes modified ciphertexts with the exact
  secret implicit rejection must return, so lesson 6's behaviour is checked against the standard, byte for byte.
  The last test goes through our own `kem::encapsulate`: it accepts exactly the keys NIST marks valid.
- **Negative tests** feed 2,000 junk messages, 300 junk public keys and 50 junk KEM ciphertexts: never a panic,
  never an accepted message, and every failure to open is the same `Rejected`.
- **Deterministic encapsulation exists for these tests only.** Outside a known-answer test, fixed randomness is a
  catastrophic bug.
- **Benchmarks** (criterion; warm-up, 100 samples, the middle number is the estimate):

```text
ml-kem-768 generate     time:   [36.515 µs 36.997 µs 37.553 µs]
ml-kem-768 encapsulate  time:   [38.166 µs 38.656 µs 39.268 µs]
ml-kem-768 decapsulate  time:   [47.370 µs 47.881 µs 48.556 µs]
x25519 generate         time:   [11.607 µs 11.742 µs 11.909 µs]
x25519 sender side      time:   [43.484 µs 43.734 µs 44.012 µs]
x25519 receiver side    time:   [31.553 µs 31.739 µs 31.969 µs]
session: initiate + accept
                        time:   [89.091 µs 89.829 µs 90.689 µs]
seal 1 KiB              time:   [1.6924 µs 1.7032 µs 1.7146 µs]
```

  Measured on one machine: Apple M2 Pro, macOS 26.6, Rust 1.100.1, release build, the pure-Rust implementations.
  They say nothing about other processors, about servers under load, or about memory.
- **cargo audit** compares `Cargo.lock` with the RustSec advisory database:

```text
    Fetching advisory database from `https://github.com/RustSec/advisory-db.git`
      Loaded 1629 security advisories (from ~/.cargo/advisory-db)
    Updating crates.io index
    Scanning Cargo.lock for vulnerabilities (118 crate dependencies)
```

  No advisory matched. That means no *published* vulnerability; it is not a review of the code.

## E · The solution: an honest review

```text
1. A rough timing on this machine (cargo bench is the real one)
  generate          40.1µs
  encapsulate       37.9µs
  decapsulate       48.0µs
  whole exchange    88.2µs

2. The review
  done     standardized algorithm             ML-KEM-768, FIPS 203
  done     no home-made cryptography          RustCrypto crates
  done     known-answer tests                 NIST ACVP, 70 cases
  done     negative tests                     tests/security_tests.rs
  done     inputs validated                   lengths, FIPS 203 key check
  done     secrets not printable              Secret, PrivateKey
  partial  secrets wiped                      on drop; copies may remain
  done     nonces never repeat                counter, refuses to wrap
  done     replay refused                     ordered counters
  done     dependencies pinned                exact versions, Cargo.lock
  partial  dependencies audited               cargo audit; no review
  partial  peer authenticated                 pinned key, one side
  MISSING  forward secrecy                    long-lived KEM key
  MISSING  keys stored safely                 memory only; Video 2
  MISSING  side channels measured             trusting the library
  MISSING  library independently audited      its README says no
  MISSING  validated module (FIPS 140-3)      not a validated module
  MISSING  independent review of this code    none

3. The verdict
  done 9, partial 3, missing 6
  ready for production: false
```

The timings in step 1 come from a simple loop; they agree with criterion to within a few microseconds.

**Standardized is not validated.** FIPS 203 standardizes the algorithm. A *validated cryptographic module* is a
specific implementation, tested by an accredited lab under FIPS 140-3 and listed by NIST's CMVP. The library used
here is neither validated nor independently audited, and says so. Regulated deployments need a validated module.

## F · Every important line

- `#![allow(deprecated)]` in `known_answers.rs`: NIST's vectors carry the expanded 2,400-byte private key; the
  library prefers the 64-byte seed and marks the expanded form deprecated.
- `MlKem768::from_seed(&seed)` with `d` then `z`: the seed order of FIPS 203.
- `public.encapsulate_deterministic(m)`: hidden from the library's documentation on purpose.
- `assert!(modified > 0)`: a test that silently checks nothing is worse than no test.
- `junk(seed, length)`: a fixed sequence, so a failing input can be reproduced.
- `black_box` in the benchmarks: stops the compiler from removing the work being timed.
- `production_ready`: true only if every line is `Done`. It prints `false`.

## G · Experiment

Prediction first: a lattice key exchange with 1,184-byte keys against a 32-byte elliptic-curve one. How much
slower?

On this machine it is not slower. Encapsulation takes about 39 µs against 44 µs for the X25519 sender; a whole
ML-KEM exchange is under 90 µs. The cost of post-quantum key establishment is bytes on the wire (lesson 4), not
processor time.

## H · Common mistakes

- Round-trip tests as the only evidence.
- Known-answer vectors copied from a blog post or generated by the code under test.
- Benchmarks from a debug build, or quoted without the machine and the build.
- Reading a clean `cargo audit` as "the dependencies are safe".
- Treating a passing test suite as a security evaluation. Tests show the presence of the behaviour we thought of.
- Calling a library "FIPS compliant" because it implements a FIPS algorithm.

## I · Challenge

Add the ML-KEM-1024 groups to `known_answers.rs`.
Expected: the same four tests pass with `MlKem1024` (keys 1,568 bytes, ciphertexts 1,568 bytes, expanded private
key 3,168 bytes); our `kem` module stays 768-only, so the key-check test keeps using the library directly.

## References

- NIST ACVP server, test vectors: https://github.com/usnistgov/ACVP-Server
- NIST Cryptographic Module Validation Program (FIPS 140-3): https://csrc.nist.gov/projects/cryptographic-module-validation-program
- RustSec advisory database and cargo-audit: https://rustsec.org
- criterion: https://docs.rs/criterion
