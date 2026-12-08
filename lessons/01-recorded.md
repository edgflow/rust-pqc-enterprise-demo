# Lesson 1 · A message recorded today

Video 1, lesson 1. Code: `src/lesson01_recorded.rs`, tests in `src/lesson01_recorded/tests.rs`.

```console
$ cargo run -- 1
$ cargo test lesson01
```

Post-quantum cryptography is not about a computer that exists today. It is about messages that exist today. This
lesson sends one message with today's cryptography, lets someone record it, and asks what that recording is worth
later.

## A · The problem

Harbor Bank sends Atlas Freight a payment instruction over a network neither of them owns. They protect it the way
most connections are protected now: an elliptic-curve key exchange, then a symmetric cipher. Anyone on the path
can copy the bytes. Today the copy is useless. The question is whether it stays useless for as long as the
message must stay secret.

Our subject is the type this whole course is built around:

```rust
pub struct Envelope {
    pub from: String,
    pub to: String,
    pub body: String,
}
```

## B · The naive implementation

It is not naive by today's standards: it is three well-reviewed building blocks used correctly.

1. **X25519** (elliptic-curve Diffie-Hellman). Atlas Freight has a private key and publishes the public key.
   For each envelope Harbor Bank makes a one-time key pair. Each side combines its own private key with the
   other's public key and both arrive at the same 32-byte shared secret.
2. **HKDF-SHA256** turns that shared secret into a cipher key, labelled with its purpose.
3. **ChaCha20-Poly1305** encrypts the body and authenticates the body and the addresses together.

```rust
pub fn seal(envelope: &Envelope, receiver_public: &PublicKey) -> Wire {
    let one_time = EphemeralSecret::random();
    let sender_public = PublicKey::from(&one_time);
    let shared = one_time.diffie_hellman(receiver_public);
    let sealed_body = cipher_for(shared.as_bytes())
        .encrypt(
            &only_nonce(),
            Payload {
                msg: envelope.body.as_bytes(),
                aad: &header(&envelope.from, &envelope.to),
            },
        )
        .expect("a short message always fits");
    Wire { /* from, to, sender_public, sealed_body */ }
}
```

The real output of one run (keys and ciphertext differ on every run; the sizes and the verdicts do not):

```text
1. Atlas Freight publishes a public key
  public key   f7052853c3ef3317482c941bf29c88508a673f2c08f0fa994e793305fd6d215c

2. Harbor Bank seals an envelope and sends it
  from         harbor-bank
  to           atlas-freight
  one-time key 7b0c0aca9d0fff49be64a394a9dd9276149573d44bda8aaf2bc07c205fa2f11f
  sealed body  14d5c5a4dc349cfc219e8f894969bda44f6ca8a99e3fe1504bfca9ac5f1e42e9
               6f11ac50c1e6389bc7514ce470b9f2bf7d8f278367bda69e3bd3538ab0ec34
  47 bytes of body became 63 sealed bytes

3. Atlas Freight opens it with its private key
  body         pay 48,200.00 EUR to account 7741, ref INV-2093

4. The recorder kept a copy of everything on the network
  public keys  1
  messages     1
  bytes kept   151
  opened today with a guessed key: Err(Rejected)

5. Years later: suppose the private key can be computed
  (we hand it over ourselves; lesson 2 shows who could)
  the old recording opens: pay 48,200.00 EUR to account 7741, ref INV-2093

6. Is our data exposed? shelf life + migration > years left
  records kept 10 years, migration 8 years
  quantum computer in 10 years: EXPOSED
  quantum computer in 15 years: EXPOSED
  quantum computer in 20 years: in time
  quantum computer in 30 years: in time
```

## C · What is on the wire

```text
   Harbor Bank                      the network                    Atlas Freight
   one-time private (kept)                                         private key (kept)
        │                                                               │
        │   from, to                       (readable)                   │
        │   one-time public key, 32 bytes  (readable)                   │
        └── sealed body, body + 16 bytes   (unreadable) ───────────────▶│
                                   │
                              the recorder
                    keeps: Atlas Freight's public key
                           the one-time public key
                           the sealed body
```

The recorder holds both public keys and the ciphertext: 151 bytes in this run. The only thing between the
recorder and the body is one number: a private key that belongs to one of the two public keys it already has.

## D · What the cryptography enforces

- **Without a private key the envelope does not open.** Step 4 tries a random private key and gets
  `Err(Rejected)`: the authentication tag does not match, so the cipher returns nothing at all.
- **Nothing can be changed.** Flip one bit of the sealed body, or change the `to` address, and `open` rejects it
  (tests `a_changed_body_is_rejected`, `a_changed_address_is_rejected`).
- **The whole protection rests on one assumption:** that nobody can compute an X25519 private key from its public
  key. For today's computers that assumption has held. Lesson 2 looks at who could break it.
- **It does not say who sent it.** Anyone can seal an envelope for Atlas Freight's public key. Authentication is a
  separate problem, and it comes back in lesson 7.

## E · What changes when the assumption fails

Step 5 opens the old recording with Atlas Freight's private key. We hand the key over ourselves: that stands in
for an attacker who has learned to compute it. Nothing else is needed, not the sender, not a new message, not
access to either organization. This is **harvest now, decrypt later**: record today, wait, decrypt.

Whether that matters depends on three numbers (Mosca's inequality):

```rust
pub fn exposed(shelf_life: u32, migration: u32, until_quantum: u32) -> bool {
    shelf_life + migration > until_quantum
}
```

- `shelf_life`: how many years the data must stay secret.
- `migration`: how many years it takes the organization to replace its cryptography.
- `until_quantum`: years until a quantum computer that breaks today's public keys. Nobody knows this number.

Step 6 uses records kept 10 years and a migration of 8 years. The first two numbers are ours to measure; only the
third is a guess, so the table shows several guesses instead of choosing one.

## F · Every important line

- `EphemeralSecret::random()`: a fresh private key per envelope, from the operating system's random source. The
  type cannot be copied or saved, and `diffie_hellman` consumes it, so it can be used exactly once.
- `PURPOSE`: the HKDF label. The same shared secret with another label gives an unrelated key.
- `only_nonce()`: a fixed nonce is safe here only because each key encrypts one message. A key that encrypts two
  messages with one nonce is broken; lesson 7 handles nonces properly.
- `aad: &header(..)`: the addresses travel in the clear but are covered by the tag.
- `.map_err(|_| Rejected)`: one error for every failure. The caller learns that it failed, not why.
- `Recorder`: only `Vec::push` and `clone`. Recording needs no cryptography at all.

## G · Experiment

Prediction first: seal the same envelope twice for the same receiver. Are the two wire messages equal?

They are not: each seal makes a new one-time key, so the public key and every byte of the sealed body differ
(test `sealing_twice_gives_two_different_wires`). A recorder cannot even tell that the same message was sent
twice. It still does not help against step 5: each recording carries its own one-time public key, and the
receiver's private key opens them all.

## H · Common mistakes

- "We use TLS, so we are safe." TLS with a classical key exchange is exactly this lesson's envelope.
- "Quantum computers are years away, so this can wait." The recording happens now; `exposed` is about the data's
  shelf life, not about today.
- "Encryption is the problem, so double the key size." The symmetric cipher is not what fails here. The key
  exchange is (lesson 2 makes this precise).
- Treating migration time as zero. For most organizations it is the largest of the three numbers they control.

## I · Challenge

Change `run` so the recorder sees three envelopes for Atlas Freight, then open all three in step 5.
Expected: `messages 3`, and one private key opens every recording, because Atlas Freight's key is long-lived.
Then ask: which key would the attacker want most, a one-time key or the long-lived one?

## References

- NIST FIPS 203, 204, 205 (August 13, 2024): https://csrc.nist.gov/pubs/fips/203/final
- NIST IR 8547 (initial public draft), Transition to Post-Quantum Cryptography Standards:
  https://csrc.nist.gov/pubs/ir/8547/ipd
- M. Mosca, "Cybersecurity in an era with quantum computers: will we be ready?" (2015):
  https://eprint.iacr.org/2015/1075
- RFC 7748 (X25519), RFC 5869 (HKDF), RFC 8439 (ChaCha20-Poly1305).
