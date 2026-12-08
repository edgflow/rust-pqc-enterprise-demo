# Lesson 2 · What a quantum computer breaks

Video 1, lesson 2. Code: `src/lesson02_quantum.rs`, tests in `src/lesson02_quantum/tests.rs`.

```console
$ cargo run -- 2
$ cargo test lesson02
```

Lesson 1 ended on a supposition: suppose the private key can be computed from the public key. This lesson shows
the computation, on numbers small enough for an ordinary computer, and then sorts an organization's cryptography
into what breaks, what weakens and what stays.

**Every key in this lesson is a toy.** The arithmetic is real; the sizes are not.

## A · The problem

RSA, ECDH (and X25519) and ECDSA all rest on one kind of assumption: a certain calculation is easy in one direction
and infeasible in the other. Multiplying two primes is easy, finding them again is not. A quantum computer running
Shor's algorithm removes that difficulty for all of them. A second algorithm, Grover's, speeds up key search and
touches symmetric ciphers. They are very different threats, and confusing them leads to the wrong migration plan.

## B · The naive implementation

A toy RSA key. The public key is `n = p * q` and an exponent `e`; anyone can encrypt with it. The private exponent
`d` can be computed only from `p` and `q`:

```rust
pub fn private_exponent(p: u64, q: u64, e: u64) -> u64 { /* extended Euclid */ }
```

The recorder has `n`, `e` and a ciphertext. The security of the key is the claim that the recorder cannot get from
`n` back to `p` and `q`.

The real output of a run (nothing here is random, so every run prints the same):

```text
1. A toy RSA key: the recorder sees n, e and a ciphertext
  n = 1211809   e = 17
  ciphertext of 7741: 341854

2. Powers of 2 modulo n repeat. The period is the key
  a = 2   period r = 12600
  gcd(a^(r/2) - 1, n) gives 1009 x 1201
  private exponent d = 71153
  recorded ciphertext opens: 7741

3. Finding the period the ordinary way, as n grows
  bits         n         steps
    12        2419         580
    16       35011        1924
    20      541109       67452
    24     8584369    19301445
    28   136983523    34239940

4. Grover: searching 1,024 keys for the right one
  iterations  chance of the right key
           0  0.0010
           1  0.0088
           5  0.1136
          10  0.3724
          25  0.9995
          50  0.0002
  trying keys one by one: up to 1024 tries

5. Harbor Bank's inventory (migration 8 years)
  asset              algorithm  years  in 15 years
  partner envelopes  X25519        10  MigrateFirst
  web sessions       EcdhP256       1  Migrate
  archive key wrap   Rsa2048       25  MigrateFirst
  release signing    EcdsaP256      5  MigrateBeforeQuantum
  disk encryption    Aes128        10  UseLongerKeys
  envelope cipher    ChaCha20      10  Keep
  backup encryption  Aes256        25  Keep
```

## C · The picture: a sequence that repeats

```text
powers of 2 modulo 15:     2   4   8   1   2   4   8   1   2 ...
                           └── period r = 4 ──┘

r is even, 2^(r/2) = 4
gcd(4 - 1, 15) = 3        gcd(4 + 1, 15) = 5        15 = 3 x 5
```

The powers of any number modulo `n` repeat. The length of the repeat, the period, depends on `p` and `q`, so it
leaks them: with an even period `r`, `gcd(a^(r/2) - 1, n)` is a factor of `n`. For our key the period of 2 is
12,600 and the factors fall out at once.

So factoring is as hard as finding a period. Step 3 finds periods the ordinary way, one multiplication at a time:
580 steps for a 12-bit modulus, 34 million for a 28-bit one. The count is uneven, because the period depends on
the primes, but it follows the size of `n` itself, not the number of its digits. A 2048-bit modulus is out of reach.

## D · What each algorithm really does

- **Shor's algorithm finds the period directly.** A quantum computer puts all the powers into one state and a
  quantum Fourier transform reads off the period. The work grows with the number of *digits* of `n`, not with `n`.
  The rest (our `factor_by_period` after the period is known) is ordinary arithmetic.
- **The same method solves discrete logarithms**, the problem behind ECDH, X25519 and ECDSA. Elliptic-curve keys
  are smaller than RSA keys, so they need a smaller quantum computer, not a larger one.
- **Grover's algorithm searches.** Among `N` candidate keys it finds the right one in about `(π/4)·√N` iterations
  instead of up to `N` tries. Step 4 simulates it: 25 iterations for 1,024 keys, success chance 0.9995.
  The square root halves the security level in bits: a 128-bit key leaves 64 bits of quantum search, a 256-bit key
  leaves 128.
- **What exists today.** Shor's algorithm has been run on real quantum hardware only for tiny numbers such as 15
  and 21. Published estimates for RSA-2048 need error-corrected machines far beyond current ones: about 20 million
  noisy qubits in a 2019 estimate (Gidney and Ekerå), under one million in a 2025 estimate (Gidney). The estimates
  have been falling; nobody can give the date.

## E · The solution: sort the inventory

Scenario B, Harbor Bank's inventory. `threat` says what each algorithm faces; `assess` adds lesson 1's
inequality:

```rust
pub fn assess(asset: &Asset, migration: u32, until_quantum: u32) -> Action {
    match (asset.algorithm.threat(), asset.algorithm.purpose()) {
        (Threat::Shor, Purpose::Signature) => Action::MigrateBeforeQuantum,
        (Threat::Shor, _) => {
            if exposed(asset.shelf_life, migration, until_quantum) {
                Action::MigrateFirst
            } else {
                Action::Migrate
            }
        }
        (Threat::Grover { bits_left }, _) if bits_left < 128 => {
            Action::UseLongerKeys
        }
        (Threat::Grover { .. }, _) => Action::Keep,
    }
}
```

- **Key exchange protecting long-lived data comes first**: it can be recorded today.
- **Signatures come second**: a forged signature needs the quantum computer to exist when the forgery is made;
  nothing recorded today helps. (Signatures that must be trusted for decades, such as firmware roots, are the
  exception. Video 2.)
- **Symmetric ciphers and hashes stay**, with 256-bit keys as the conservative choice.

## F · Every important line

- `mod_pow`: square-and-multiply in `u128`, so products of two 64-bit numbers cannot overflow.
- `period`: the loop Shor's algorithm replaces. It returns the number of steps so step 3 can print it.
- `if r % 2 == 1 { continue; }` and `if half == n - 1 { continue; }`: the two cases where a period gives no
  factor. Another `a` is tried; in practice the first or second works.
- `Grover::iterate`: flip the sign of the right key's amplitude, then reflect all amplitudes around their mean.
  That is the whole algorithm; the simulation costs memory for all `2^bits` candidates.
- `Threat::Grover { bits_left: 64 }` for AES-128: the figure on paper. Grover's iterations must run one after
  another and do not parallelize well, and NIST still uses AES-128 as its lowest security category. Moving to
  256-bit keys is cheap and removes the question.

## G · Experiment

Prediction first: 25 Grover iterations give 0.9995. What do 50 give?

0.0002 (test `grover_run_too_long_loses_the_answer`). Each iteration rotates the state by a fixed angle towards
the answer, and then past it. Grover's algorithm must stop at the right count; more work is not more certainty.

## H · Common mistakes

- "Quantum computers break all encryption." They break the public-key algorithms in use today. Symmetric ciphers
  and hashes lose at most half their bits.
- "Use bigger RSA keys." Shor's cost grows with the number of digits; doubling the key size barely slows it.
- "Elliptic curves are newer, so they last longer." They fall to the same algorithm, with fewer qubits.
- "A quantum computer tries all keys at once." It does not; Grover is a square-root speedup, and the experiment
  shows how delicate it is.
- Planning signatures and key exchange on the same schedule. Only key exchange is exposed to recording today.

## I · Challenge

Add `asset("customer TLS archive", Algorithm::EcdhP256, 7)` to the inventory. With a migration of 8 years, for
which values of `until_quantum` is it `MigrateFirst`?
Expected: for every value below 15 (7 + 8 > until_quantum).

## References

- P. Shor, "Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer"
  (1994/1997): https://arxiv.org/abs/quant-ph/9508027
- L. Grover, "A fast quantum mechanical algorithm for database search" (1996): https://arxiv.org/abs/quant-ph/9605043
- C. Gidney, M. Ekerå, "How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits" (2019):
  https://arxiv.org/abs/1905.09749
- C. Gidney, "How to factor 2048 bit RSA integers with less than a million noisy qubits" (2025):
  https://arxiv.org/abs/2505.15917
- NIST, Post-Quantum Cryptography: security (evaluation criteria) categories:
  https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/evaluation-criteria/security-(evaluation-criteria)
