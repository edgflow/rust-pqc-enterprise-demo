# Lesson 7 · From a shared secret to a sealed envelope

Video 1, lesson 7. Code: `src/encryption.rs`, `src/session.rs`, `src/lesson07_session.rs`, tests in
`src/lesson07_session/tests.rs`.

```console
$ cargo run -- 7
$ cargo test lesson07
```

Lesson 6 ended with 32 shared bytes and a warning: ML-KEM gives a key, not a cipher, and says nothing about who
is on the other side. This lesson builds the rest of the channel, and then breaks it from the middle.

## A · The problem

The two organizations hold the same secret. Between that and "the bank's payment instruction arrives unread and
unchanged" there are four decisions: which key encrypts what, which cipher, how nonces are chosen, and what the
receiver refuses. Each has a well-known way to go wrong.

## B · The naive implementation

Use the shared secret itself as the cipher key, in both directions, with a random nonce. It runs. It also lets a
message be reflected back to its sender, lets an old message be replayed, ties the cipher key to nothing about
the exchange, and with random 96-bit nonces risks a repeat after enough messages.

Real output of one run (the fingerprint differs every run):

```text
1. Three messages set up the channel
  atlas -> bank   public key   1184 bytes
  bank  -> atlas  ciphertext   1088 bytes

2. One shared secret, one key per direction
  (a throwaway secret, to show the derivation)
  the two direction keys are equal: false

3. The bank seals the envelope, Atlas Freight opens it
  body 47 bytes, sealed 71 bytes (+24)
  counter 0000000000000000  then ciphertext and tag
  atlas reads: pay 48,200.00 EUR to account 7741, ref INV-2093

4. A second envelope: the nonce moves on
  counter 0000000000000001
  same body, same sealed bytes: false

5. What the receiver refuses
  the first envelope again:    Err: rejected
  one bit of the body changed: Err: rejected
  another address:             Err: rejected
  sent back to the bank:       Err: rejected
  the genuine second envelope: accepted

6. A changed KEM ciphertext shows up here, not earlier
  accept returned a session (implicit rejection)
  first envelope: Err: rejected

7. Someone in the middle swaps the public key
  mallory reads: pay 48,200.00 EUR to account 7741, ref INV-2093
  atlas reads:   pay 48,200.00 EUR to account 6666, ref INV-2093
  every check passed on both sides

8. The bank knows which key to expect
  agreed fingerprint 6053df593eb59887…
  Atlas Freight's key: accepted
  Mallory's key:       Err: not the expected key
```

## C · The picture

```text
Atlas Freight (responder)                              Harbor Bank (initiator)
  1. public key, 1184 bytes  ───────────────────────▶
                             ◀───────────────────────  2. KEM ciphertext, 1088 bytes
  shared secret ─┐                                     ┌─ shared secret
                 ▼                                     ▼
        HKDF-SHA256( salt = SHA-256(public key, ciphertext), secret )
                 ├─ label ".../initiator-to-responder" ─▶ key A   bank seals, atlas opens
                 └─ label ".../responder-to-initiator" ─▶ key B   atlas seals, bank opens

  3. sealed message = counter (8 bytes) | ChaCha20-Poly1305( key, nonce = counter, header as AAD, body ) | tag (16)
```

## D · What each part enforces

- **HKDF, with labels (domain separation).** The raw KEM output is never a cipher key. Each direction gets its own
  key from its own label, so a message sealed by the bank cannot be opened as a message *to* the bank (step 5,
  "sent back to the bank").
- **The transcript in the salt.** Both keys depend on the exact public key and ciphertext of this exchange.
- **AEAD.** ChaCha20-Poly1305 encrypts the body and authenticates body and header together. One changed bit
  anywhere, or another address, is `rejected`; test `any_changed_bit_is_rejected` flips every bit position.
- **The nonce is a counter.** A nonce must never repeat under one key: with a repeat, ChaCha20-Poly1305 loses both
  confidentiality and integrity for those messages. A counter cannot repeat, and `checked_add` refuses to wrap
  (`KeyExhausted`).
- **The receiver expects each counter once, in order.** That is replay protection: the first envelope sent again
  is `rejected`.
- **Implicit rejection pays off here.** Step 6: a damaged KEM ciphertext still gave a session; its keys are wrong,
  so the first envelope fails. That is where a KEM failure surfaces.

## E · The attack, and a first answer

Step 7. Mallory answers the bank's request for Atlas Freight's key with her own key, and opens a second channel to
the real Atlas Freight. Each side completes a perfectly valid exchange, with her. She reads the payment, changes
the account number, and re-seals it. **Every check in this lesson passes on both sides.** Encryption without
authentication protects against listeners, not against someone in the path.

Step 8 is the smallest fix: the bank already knows which key to expect.

```rust
pub fn initiate_pinned(public_key: &[u8], expected: &[u8; 32]) -> Result<(Vec<u8>, Session)> {
    if fingerprint(public_key) != *expected {
        return Err(Error::UntrustedKey);
    }
    initiate(public_key)
}
```

A fingerprint agreed out of band authenticates Atlas Freight's key to the bank. It does not authenticate the bank
to Atlas Freight, it does not scale to many partners, and it makes replacing a key a manual job. Signatures solve
those, and they are Video 2.

## F · Every important line

- `Hkdf::<Sha256>::new(Some(transcript), shared.expose()).expand(direction.label(), &mut key)`: extract with the
  transcript as salt, expand with the purpose as info.
- `b"pqc-envelope/v1/key/initiator-to-responder"`: protocol, version, purpose. A new version changes every key.
- `nonce[4..].copy_from_slice(&counter.to_be_bytes())`: 12-byte nonce, the counter in the last 8.
- `self.next = counter.checked_add(1).ok_or(Error::KeyExhausted)?`: advance before encrypting, so a counter
  value is never handed out twice even if encryption fails.
- `if counter != self.expected { return Err(Error::Rejected) }` and `self.expected += 1` only after the tag was
  accepted: a forged message cannot move the receiver's position (test
  `out_of_order_is_rejected_and_does_not_lose_the_place`).
- `if message.len() < OVERHEAD`: short input is an error, never a panic.
- All failures are the same `Error::Rejected`.

## G · Experiment

Prediction first: the bank seals the same body twice. Are the sealed bytes after the counter equal?

No (step 4): the nonce differs, so the whole keystream differs. Had the nonce been reused, the two ciphertexts
XORed together would equal the two plaintexts XORed together.

## H · Common mistakes and limits

- Using the shared secret directly, or one key for both directions.
- Random nonces with a long-lived key, or a counter that restarts from zero after a restart with the same key.
  Here every session has fresh keys, so starting at zero is safe.
- Strict ordering assumes a reliable, ordered transport. Over a lossy one, use a sliding window instead.
- The header is authenticated, not hidden. Who talks to whom remains visible.
- Believing that "encrypted" implies "authenticated peer". Step 7.
- No forward secrecy here: Atlas Freight's key is long-lived, so stealing it later opens recorded sessions.
  Production protocols use an ephemeral KEM key per session (Video 2, lesson on hybrid design).

## I · Challenge

Make the bank's side verify a reply: have Atlas Freight seal "received INV-2093" and the bank open it, then replay
that reply to the bank.
Expected: the first open succeeds, the replay returns `Err(Rejected)`.

## References

- RFC 5869 (HKDF), RFC 8439 (ChaCha20-Poly1305), FIPS 203.
- NIST SP 800-227, Recommendations for Key-Encapsulation Mechanisms:
  https://csrc.nist.gov/pubs/sp/800/227/final
