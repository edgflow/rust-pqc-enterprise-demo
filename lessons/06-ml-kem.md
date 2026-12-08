# Lesson 6 · ML-KEM: what it gives, and what it does not

Video 1, lesson 6. Code: `src/kem.rs`, `src/lesson06_ml_kem.rs`, tests in `src/lesson06_ml_kem/tests.rs`.

```console
$ cargo run -- 6
$ cargo test lesson06
```

Lesson 3 hid one bit in noisy equations; lesson 5 built a safe place for secrets. Now the real algorithm, from a
reviewed library, behind a boundary of our own.

## A · The problem

Harbor Bank and Atlas Freight need the same 32 secret bytes without ever sending them. X25519 did that in lesson 1
and falls to Shor. ML-KEM-768 does the same job on Module-LWE. It has a different shape from Diffie-Hellman,
different failure behaviour, and the same blind spot.

## B · The naive implementation

Calling the library directly everywhere works, and spreads its types through the whole program. Instead
`src/kem.rs` exposes three functions over plain bytes:

```rust
pub fn generate() -> (PrivateKey, Vec<u8>)
pub fn encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, SharedSecret)>
pub fn decapsulate(private: &PrivateKey, ciphertext: &[u8]) -> Result<SharedSecret>
```

Real output of one run (bytes differ every run; sizes and verdicts do not):

```text
1. Atlas Freight generates a key pair
  public key   466725554417d371… (1184 bytes)
  private key  kem::PrivateKey(redacted)

2. Harbor Bank encapsulates to the public key
  ciphertext   9071e519a5b69995… (1088 bytes)
  bank secret  052450ba…

3. Atlas Freight decapsulates the ciphertext
  atlas secret 052450ba…
  the two secrets are equal: true

4. Encapsulating again gives a new ciphertext and secret
  same ciphertext: false
  same secret:     false

5. One bit of the ciphertext is changed on the way
  decapsulate returns Ok, secret 8fc0461c…
  equal to the bank's: false

6. Malformed input is refused before any secret exists
  100-byte ciphertext:  Err(InvalidLength { expected: 1088, got: 100 })
  1184 bytes of 0xff as a key: Err(InvalidKey)
  an X25519-sized key:  Err(InvalidLength { expected: 1184, got: 32 })

7. A stranger encapsulates to the same public key
  Atlas Freight and the stranger share a secret: true
  nothing in ML-KEM says who the sender was
```

## C · The picture

```text
Atlas Freight                                         Harbor Bank
generate()
  private key (kept)
  public key, 1184 bytes  ───────────────────────▶   encapsulate(public key)
                                                        picks 32 random bytes m
                                                        encrypts m to the public key (lesson 3, 256 bits at once)
                                                        shared secret = hash of m and the public key
decapsulate(private, ciphertext)  ◀── 1088 bytes ──    ciphertext
  decrypts to m'
  re-encrypts m' and compares with the ciphertext
  equal:     shared secret from m'
  different: a secret made from a hidden value z and the ciphertext
```

Unlike Diffie-Hellman, only the receiver has a key pair, and the sender does not choose the secret: it falls out
of the encapsulation. One message each way.

## D · What the algorithm enforces

- **Agreement.** Step 3: both sides hold the same 32 bytes, for every parameter set.
- **Freshness.** Step 4: every encapsulation uses new randomness, so a new ciphertext and a new secret.
- **Implicit rejection.** Step 5: a changed ciphertext does not produce an error. `decapsulate` returns `Ok` with
  a different secret, the same wrong one every time for that ciphertext. An error would tell an attacker whether a
  modified ciphertext was "almost valid", and that leak broke earlier lattice schemes. The receiver finds out
  later, when nothing decrypts under the wrong key (lesson 7).
- **Input checks.** Step 6: FIPS 203 requires checking an encapsulation key before use (right length, every
  coefficient below q). 1,184 bytes of 0xff fail that check: `InvalidKey`.
- **The assumption.** Security against an attacker who can submit ciphertexts of their choice (IND-CCA2) rests on
  Module-LWE being hard and on the hash functions inside the construction.

## E · What ML-KEM does not give

Step 7. Anyone who has the public key can encapsulate, and Atlas Freight cannot tell the bank's ciphertext from a
stranger's. ML-KEM provides **confidentiality of the shared secret against someone who only watches**. It does not
provide:

- **authentication** of either side;
- **encryption of messages**: it yields a key, not a cipher;
- **protection against an active attacker** who replaces the public key in transit (lesson 7 does it).

## F · Every important line

- `EncapsulationKey::<MlKem768>::new_from_slice(public_key).map_err(|_| Error::InvalidKey)?`: parsing is the
  validation; an unchecked key never reaches `encapsulate`.
- `let secret = Secret::from_slice(&shared)?; shared.zeroize();`: the library's array is copied into our `Secret`
  and the original wiped at once.
- `private.0.decapsulate_slice(ciphertext)`: fails only on length. Everything else is implicit rejection.
- `pub struct PrivateKey(DecapsulationKey<MlKem768>)`: the field is private and there is no method returning
  bytes; storage comes in Video 2.
- `features = ["getrandom", "zeroize"]` on `ml-kem`: system randomness, and the library wipes its own key
  material on drop.
- `fingerprint`: prints four bytes of a secret so the lesson can show two secrets agree. Not for real code.

## G · Experiment

Prediction first: flip one bit of the 1,088-byte ciphertext. Does `decapsulate` return an error, the right secret,
or something else?

`Ok`, with a different secret (step 5, and test `a_changed_ciphertext_gives_a_different_secret_not_an_error` for
three positions). Decapsulating the same changed ciphertext twice gives the same wrong secret.

## H · Common mistakes

- Treating `Ok` from `decapsulate` as "the ciphertext was genuine". It never means that.
- Using the shared secret directly as a cipher key (lesson 7 derives keys from it).
- Skipping key validation because "the bytes came from our own system".
- Assuming a KEM authenticates because only the key owner can decapsulate. The owner learns nothing about the
  sender.
- Reusing code or test vectors from Kyber round 3. ML-KEM is a different function.

## I · Challenge

Write a test that decapsulates one ciphertext with two different private keys.
Expected: both return `Ok`, with different secrets, neither equal to the sender's unless it is the right key
(see `another_private_key_gets_another_secret`).

## References

- FIPS 203, sections 6 and 7 (key generation, encapsulation, decapsulation, input checking):
  https://csrc.nist.gov/pubs/fips/203/final
- RustCrypto `ml-kem` 0.3.4: https://docs.rs/ml-kem/0.3.4 (its README: never independently audited)
