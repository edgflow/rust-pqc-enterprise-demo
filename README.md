# rust-pqc-enterprise-demo

Post-quantum cryptography in Rust, as engineering. Two organizations, Harbor
Bank and Atlas Freight, exchange one sealed `Envelope`. The course follows
that envelope: first protected the way most systems are today, then with
ML-KEM (FIPS 203), HKDF and an authenticated cipher, then signed with ML-DSA
(FIPS 204) and SLH-DSA (FIPS 205).

Every lesson is a module with a `run` function, a write-up in `lessons/`, and
tests.

```console
$ cargo run            # lists the lessons
$ cargo run -- 1       # runs lesson 1
$ cargo test           # every lesson's tests
```

| # | Lesson | Write-up |
|---|---|---|
| 1 | A message recorded today | [lessons/01-recorded.md](lessons/01-recorded.md) |
| 2 | What a quantum computer breaks | [lessons/02-quantum.md](lessons/02-quantum.md) |
| 3 | A secret hidden in noisy arithmetic | [lessons/03-lattice.md](lessons/03-lattice.md) |
| 4 | Three standards, and which to pick | [lessons/04-standards.md](lessons/04-standards.md) |
| 5 | What a crypto crate must refuse | [lessons/05-foundations.md](lessons/05-foundations.md) |
| 6 | ML-KEM: what it gives, what it does not | [lessons/06-ml-kem.md](lessons/06-ml-kem.md) |
| 7 | From a shared secret to a sealed envelope | [lessons/07-session.md](lessons/07-session.md) |
| 8 | How do we know it is right, and how fast | [lessons/08-review.md](lessons/08-review.md) |

More lessons are added one at a time.

Rust 1.100.1 (pinned in `rust-toolchain.toml`). Dependency versions are
pinned exactly in `Cargo.toml`.

**This is a teaching project.** It uses maintained cryptographic crates and
writes no cipher of its own, but it has had no independent security review
and is not production-ready.
