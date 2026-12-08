# Lesson 3 · A secret hidden in noisy arithmetic

Video 1, lesson 3. Code: `src/lesson03_lattice.rs`, tests in `src/lesson03_lattice/tests.rs`.

```console
$ cargo run -- 3
$ cargo test lesson03
```

Lesson 2 showed that factoring and discrete logarithms fall to period finding. A replacement needs a hard problem
with no period to find. ML-KEM's problem is this lesson: solve linear equations that are each slightly wrong.

**Everything here is a toy with four coefficients.** ML-KEM uses the same modulus and the same structure with 256.

## A · The problem

We need a calculation that is easy with a secret and infeasible without it, for quantum computers too. Linear
algebra looks like a bad place to search: equations are what computers solve best. The surprise is that one small
change, noise, turns the easiest problem in mathematics into one nobody knows how to solve efficiently.

## B · The naive implementation

Four building blocks, each a few lines:

- **Numbers modulo q = 3329.** `add`, `sub`, `mul` wrap around. Because 3329 is prime, every number except 0 has
  an `inverse`, so we can divide: a *finite field*.
- **Polynomials that wrap.** `Poly` holds four coefficients; multiplying two of them folds every power from
  `X^4` up back to the start with a minus sign (`X^4 = -1`). A *polynomial ring*.
- **Vectors and matrices** of those numbers, and `dot`.
- **Equations about a secret.** `samples` publishes rows `a` and results `b = a . s + e`.

With `e = 0` the naive scheme publishes exact equations, and `solve` (Gaussian elimination, the school method)
recovers the secret from four of them.

Real output (the lesson uses a fixed number sequence, so every run prints the same; it is not randomness):

```text
1. Numbers modulo q = 3329: a circle, and every one divides
  3000 + 500 = 171
  1/7 = 2378   check: 7 x 2378 = 1
  3327 is 2 steps from zero

2. Polynomials that wrap around: X^4 = -1
  X^3 * X    [3328,    0,    0,    0]
  f          [   1,    2,    0,    3]
  g          [   5,    0,    1,    0]
  f + g      [   6,    2,    1,    3]
  f * g      [   5,    7,    1,   17]

3. A secret and exact equations about it
  secret     [3328,    1,    0,    2]
  a          [3299, 2816,  490,  150]
  a . s =    3146
  a          [ 435, 2518, 1540, 2390]
  a . s =    205
  a          [2157, 3225,  895, 3307]
  a . s =    1024
  solved     [3328,    1,    0,    2]
  elimination recovers the secret: true

4. The same equations, each off by -1, 0 or +1
  solved     [2133,  319, 2949, 1759]
  elimination recovers the secret: false

5. The noisy equations are a public key
  bit 0: v - u.s = 3328  decrypts to 0
  bit 1: v - u.s = 1663  decrypts to 1

6. Too much noise and the owner cannot read it either
  noise up to   1: 0 of 2 bits wrong
  noise up to  50: 0 of 2 bits wrong
  noise up to 200: 0 of 2 bits wrong
  noise up to 400: 2 of 2 bits wrong

7. ML-KEM: the same, with 256-coefficient polynomials
  ML-KEM-512   2 x 2 matrix  public key 800 bytes
  ML-KEM-768   3 x 3 matrix  public key 1184 bytes
  ML-KEM-1024  4 x 4 matrix  public key 1568 bytes
```

## C · The picture

```text
exact:   a1 . s          = b1        four equations, four unknowns:
         a2 . s          = b2        elimination gives s
         ...

noisy:   a1 . s + e1     = b1        e is -1, 0 or +1
         a2 . s + e2     = b2        elimination divides by numbers mod q, and
         ...                         dividing turns a tiny error into any number

a lattice: every whole-number combination of the rows of A (mod q).
           b is a lattice point moved a tiny distance. Which point?
```

Step 4 changes each result by at most one and elimination returns `[2133, 319, 2949, 1759]`: not close, not
partly right, simply unrelated. Modular division has no notion of "small", so the error spreads everywhere.
Finding the secret now means finding the lattice point nearest to `b`, and in hundreds of dimensions no efficient
method is known, classical or quantum. This is **Learning With Errors (LWE)**.

## D · What the mathematics enforces

- **With the secret, noise is harmless.** `decrypt` computes `v - u . s`. The equations cancel exactly and leave
  the bit (0 or q/2 = 1664) plus the sum of a few small errors. Step 5: 3328, which is -1, reads as 0; 1663 reads
  as 1.
- **Without the secret, the public key looks random.** That is the LWE assumption: nobody can tell noisy equations
  from random numbers. It is an assumption, studied since 2005, not a proof.
- **Noise is a budget.** Step 6: with errors up to 400 the sums pass q/4 = 832 and the owner decrypts wrongly.
  Real parameters keep failures negligible: FIPS 203 gives a decryption failure rate of 2^-164.8 for ML-KEM-768.
- **Module-LWE** replaces each number with a polynomial from step 2. One polynomial multiplication mixes 256
  coefficients, so a 3 x 3 matrix of polynomials does the work of a 768 x 768 matrix of numbers, with far smaller
  keys. Step 7: 3 polynomials x 256 coefficients x 12 bits, plus a 32-byte seed, is 1,184 bytes.

## E · The solution

A public key is noisy equations about a secret. Encrypting adds some of them together and hides the message in
the result; decrypting needs the secret to cancel them:

```rust
pub fn decrypt(s: &[u32; N], c: &Ciphertext) -> bool {
    let left = sub(c.v, dot(&c.u, s));
    distance_from_zero(left) > Q / 4
}
```

ML-KEM is this idea with polynomials, more careful noise, compression, and a construction around it that survives
active attackers (lesson 6).

## F · Every important line

- `pub const Q: u32 = 3329`: ML-KEM's real modulus; 12 bits per coefficient.
- `inverse`: `a^(Q-2)`, Fermat's little theorem. It exists because Q is prime.
- `impl Mul for Poly`: the `else` branch is the wrap, `out[i + j - N] -= term`.
- `ToySequence`: a fixed sequence so the screen and this page agree. Real keys need real randomness (lesson 5).
- `seq.small(noise)`: the error; stored as `Q - 1` for -1.
- `if bit { c.v = add(c.v, Q / 2) }`: the message sits as far from zero as the circle allows, leaving q/4 of room
  for noise on each side.

## G · Experiment

Prediction first: more noise makes the secret harder to find. Is more noise always better?

No: step 6. Up to 200 everything decrypts; at 400 both bits come out wrong. Security wants more noise,
correctness wants less; choosing parameters is choosing a point between them.

## H · Common mistakes

- "Lattice cryptography is new and untested." LWE dates from 2005 and its lattice problems have been studied for
  decades; what is new is the standard.
- "It is proven secure." It rests on an assumption, like RSA did. The difference is that no quantum algorithm is
  known against it.
- Treating a toy as a small version of the real thing. Four coefficients fall to brute force; nothing here should
  be reused.
- Forgetting the failure probability exists. It is tiny by design, and protocols must still handle a failed
  decapsulation.

## I · Challenge

Encrypt with `noise = 0` and show that an eavesdropper who solves for `s` reads both bits.
Expected: `solve` returns the secret and `decrypt` with it gives 0 and 1. Then set `noise = 1` and run it again.

## References

- O. Regev, "On Lattices, Learning with Errors, Random Linear Codes, and Cryptography" (2005):
  https://cims.nyu.edu/~regev/papers/qcrypto.pdf
- NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard:
  https://csrc.nist.gov/pubs/fips/203/final
