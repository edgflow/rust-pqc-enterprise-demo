# Lesson 4 · Three standards, and which one to pick

Video 1, lesson 4. Code: `src/lesson04_standards.rs`, tests in `src/lesson04_standards/tests.rs`.

```console
$ cargo run -- 4
$ cargo test lesson04
```

Lesson 3 built a toy on noisy equations. The real algorithms are standardized, and an engineer's first job is to
choose among them. This lesson measures them.

## A · The problem

"Use post-quantum cryptography" is not a decision. There are three standards and twenty-one parameter sets; two
standards do the same job in different ways; and all of them are much larger than what they replace. Picking
means knowing what each one is for and what it costs.

## B · The naive implementation

The naive choice is "the strongest one everywhere". Before judging it, measure. Each macro generates a real key
pair with the library, uses it once and reports the encoded sizes:

```rust
let (private, public) = <$params>::generate_keypair();
let (ciphertext, _shared_secret) = public.encapsulate();
Measured {
    public_key: public.to_bytes().len(),
    private_key: private.to_bytes().len(),
    on_the_wire: ciphertext.len(),
    /* name, standard, kind, category */
}
```

Real output (sizes are fixed by the standards, so every run prints the same):

```text
1. Key establishment, FIPS 203 (bytes, measured)
                     cat  public  private     wire  packets
  X25519               -      32       32       32  1
  ML-KEM-512           1     800       64      768  1
  ML-KEM-768           3    1184       64     1088  1
  ML-KEM-1024          5    1568       64     1568  2

2. Signatures, FIPS 204
  ML-DSA-44            2    1312       32     2420  2
  ML-DSA-65            3    1952       32     3309  3
  ML-DSA-87            5    2592       32     4627  4

3. Signatures from hash functions only, FIPS 205
  SLH-DSA-SHA2-128s    1      32       64     7856  6
  SLH-DSA-SHA2-128f    1      32       64    17088  12

4. Against today's key exchange
  an ML-KEM-768 public key is 37 times an X25519 public key
  one exchange sends 2272 bytes instead of 64

5. Which one for which need
  SharedSecret
    ML-KEM-768: the KEM of FIPS 203; category 3 is the common default
  ProofOfOrigin
    ML-DSA-65: the general-purpose signature; category 3, fast to verify
  LongLivedRootSignature
    SLH-DSA-SHA2-128s: rests on hash functions only, if lattices are ever broken
```

## C · The picture: two different jobs

```text
KEM (FIPS 203)                              Signature (FIPS 204, FIPS 205)

receiver: key pair                          signer: key pair
sender:   encapsulate(public)               signer:   sign(private, message)
            -> ciphertext + shared secret                -> signature
receiver: decapsulate(private, ciphertext)  anyone:   verify(public, message, signature)
            -> the same shared secret                    -> yes or no

gives: a secret both sides share            gives: proof of who wrote it
does NOT say who the other side is          does NOT hide the message
```

A complete system needs both: lesson 1's envelope replaces X25519 with a KEM (lessons 6 and 7) and gains a
signature in Video 2.

## D · What the standards fix

- **FIPS 203, ML-KEM** (from CRYSTALS-Kyber): key establishment on Module-LWE. Sets 512, 768, 1024.
- **FIPS 204, ML-DSA** (from CRYSTALS-Dilithium): signatures on module lattices. Sets 44, 65, 87.
- **FIPS 205, SLH-DSA** (from SPHINCS+): signatures whose security rests only on a hash function. Twelve sets:
  SHA2 or SHAKE, three strengths, "s" (small) or "f" (fast).
- **Security categories.** Category 1, 3, 5: at least as hard to break as AES-128, AES-192, AES-256 by key search.
  Category 2: as hard as finding a SHA-256 collision. They are comparisons, not bit counts.
- **Private keys are seeds here.** This library stores an ML-KEM private key as 64 bytes and an ML-DSA private key
  as 32 bytes, the seed formats of the standards, and expands them when used. The expanded forms in the standards'
  tables are much larger (2,400 bytes for ML-KEM-768); the test file notes the difference.
- **Standardized is not validated.** A FIPS number describes the algorithm. Whether a particular library
  implements it correctly, and is approved for regulated use, is a separate process (lesson 8).

## E · The solution: choose by need

```rust
pub fn choose(need: Need) -> (&'static str, &'static str) { /* ... */ }
```

- **A shared secret: ML-KEM-768.** Category 3 costs 384 more bytes of public key than category 1 and still fits
  one packet each way.
- **Proof of origin: ML-DSA-65.** 3,309-byte signatures, three packets, fast to sign and verify.
- **A root signature that must outlive surprises: SLH-DSA.** If lattice problems turn out weaker than believed,
  hash-based signatures are unaffected. The price is 7,856 bytes per signature, or 17,088 for the fast variant.

## F · Every important line

- `measure_kem!`, `measure_ml_dsa!`, `measure_slh_dsa!`: macros because each parameter set is a different type;
  the body is the same four calls.
- `public.to_bytes().len()`: the size of the real encoding, not a constant copied from a table. The tests then
  compare these with the tables of FIPS 203, 204 and 205.
- `UnwrapErr(SysRng)`: the operating system's random source. Lesson 5 explains the wrapper.
- `on_the_wire.div_ceil(ONE_PACKET)`: how many 1,500-byte packets one ciphertext or signature needs. Above one,
  a protocol must handle fragmentation.
- `category: 0` for X25519: it has no post-quantum category at all.

## G · Experiment

Prediction first: which is larger, an SLH-DSA public key or an ML-KEM public key?

The SLH-DSA public key is 32 bytes, the same as X25519; ML-KEM-768's is 1,184. Hash-based signatures have tiny
keys and huge signatures; lattice schemes are in between on both. There is no single "size" to compare.

## H · Common mistakes

- Using a KEM to authenticate, or a signature to keep something secret. Different jobs.
- Category 5 everywhere "to be safe". ML-KEM-1024's ciphertext no longer fits one packet, and ML-DSA-87 signatures
  are 4,627 bytes; size has real costs in handshakes and certificates.
- Calling the old names. Kyber and Dilithium differ from ML-KEM and ML-DSA in details; they do not interoperate.
- Reading "category 1" as "128 bits". It is a comparison with breaking AES-128.
- Assuming a library is approved because the algorithm is standardized.

## I · Challenge

Add `Sha2_256s` to `measure_slh_dsa`. Predict the signature size first.
Expected: public key 64, private key 128, signature 29,792 bytes, 20 packets. Signing takes noticeably longer.

## References

- FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
- RustCrypto `ml-kem`, `ml-dsa`, `slh-dsa`: https://github.com/RustCrypto
