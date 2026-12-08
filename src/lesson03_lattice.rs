//! Lesson 3 · A secret hidden in noisy arithmetic.
//!
//! The mathematics under ML-KEM, built up in five steps: numbers modulo
//! q, polynomials that wrap around, vectors and matrices of them, and
//! then the one idea that carries the security: linear equations are
//! easy to solve, and linear equations with a little noise are not.
//!
//! Everything here is a toy with four coefficients. It is for seeing the
//! structure, never for protecting anything.
//!
//! Run it:  cargo run -- 3

#[cfg(test)]
mod tests;

/// ML-KEM's modulus. Every number in this lesson is in `0..Q`.
pub const Q: u32 = 3329;

/// Coefficients per polynomial. ML-KEM uses 256; four fit on a screen.
pub const N: usize = 4;

pub fn add(a: u32, b: u32) -> u32 {
    (a + b) % Q
}

pub fn sub(a: u32, b: u32) -> u32 {
    (a + Q - b) % Q
}

pub fn mul(a: u32, b: u32) -> u32 {
    a * b % Q
}

/// `1 / a` modulo Q. Q is prime, so every number except 0 has one:
/// that is what makes the numbers modulo Q a field.
pub fn inverse(a: u32) -> u32 {
    assert!(!a.is_multiple_of(Q), "0 has no inverse");
    // Fermat: a^(Q-2) is the inverse of a
    let (mut base, mut exp, mut result) = (a % Q, Q - 2, 1);
    while exp > 0 {
        if exp & 1 == 1 {
            result = mul(result, base);
        }
        base = mul(base, base);
        exp >>= 1;
    }
    result
}

/// How far `a` is from zero, going around the circle the short way.
pub fn distance_from_zero(a: u32) -> u32 {
    a.min(Q - a)
}

/// A polynomial with N coefficients modulo Q, lowest power first, in
/// the ring where `X^N = -1`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Poly(pub [u32; N]);

impl std::ops::Add for Poly {
    type Output = Poly;

    fn add(self, other: Poly) -> Poly {
        Poly(std::array::from_fn(|i| add(self.0[i], other.0[i])))
    }
}

impl std::ops::Mul for Poly {
    type Output = Poly;

    /// Multiply, then fold every power from `X^N` up back to the start,
    /// with a minus sign: `X^N = -1`.
    fn mul(self, other: Poly) -> Poly {
        let mut out = [0; N];
        for i in 0..N {
            for j in 0..N {
                let term = mul(self.0[i], other.0[j]);
                if i + j < N {
                    out[i + j] = add(out[i + j], term);
                } else {
                    out[i + j - N] = sub(out[i + j - N], term);
                }
            }
        }
        Poly(out)
    }
}

/// A small, fixed sequence of numbers so that every run of this lesson
/// prints the same thing. NOT randomness: lesson 5 is about the real one.
pub struct ToySequence(u64);

impl ToySequence {
    pub fn new(seed: u64) -> ToySequence {
        ToySequence(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    /// A number in `0..Q`.
    pub fn uniform(&mut self) -> u32 {
        (self.next() % u64::from(Q)) as u32
    }

    /// A small number: -bound..=bound, stored modulo Q.
    pub fn small(&mut self, bound: u32) -> u32 {
        let value = (self.next() % u64::from(2 * bound + 1)) as u32;
        sub(value, bound)
    }
}

/// `rows` equations in N unknowns: `a[i] . s + e[i] = b[i]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Samples {
    pub a: Vec<[u32; N]>,
    pub b: Vec<u32>,
}

pub fn dot(row: &[u32; N], s: &[u32; N]) -> u32 {
    (0..N).fold(0, |sum, i| add(sum, mul(row[i], s[i])))
}

/// Publishes `rows` equations about the secret `s`, each off by a small
/// error of at most `noise`. With `noise = 0` they are exact.
pub fn samples(
    s: &[u32; N],
    rows: usize,
    noise: u32,
    seq: &mut ToySequence,
) -> Samples {
    let mut out = Samples {
        a: vec![],
        b: vec![],
    };
    for _ in 0..rows {
        let row: [u32; N] = std::array::from_fn(|_| seq.uniform());
        let error = seq.small(noise);
        out.b.push(add(dot(&row, s), error));
        out.a.push(row);
    }
    out
}

/// Gaussian elimination modulo Q on the first N equations: the method
/// from school, with division replaced by `inverse`.
pub fn solve(samples: &Samples) -> Option<[u32; N]> {
    let mut m: Vec<[u32; N + 1]> = (0..N)
        .map(|i| {
            std::array::from_fn(|j| {
                *samples.a[i].get(j).unwrap_or(&samples.b[i])
            })
        })
        .collect();
    for col in 0..N {
        let pivot = (col..N).find(|&r| m[r][col] != 0)?;
        m.swap(col, pivot);
        let inv = inverse(m[col][col]);
        m[col] = m[col].map(|x| mul(x, inv));
        for r in 0..N {
            if r != col {
                let factor = m[r][col];
                for j in 0..=N {
                    m[r][j] = sub(m[r][j], mul(factor, m[col][j]));
                }
            }
        }
    }
    Some(std::array::from_fn(|i| m[i][N]))
}

/// One encrypted bit: a combination of published equations, with the
/// bit added as "nothing" or "half of Q".
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ciphertext {
    pub u: [u32; N],
    pub v: u32,
}

/// Encrypts one bit with the public samples only. `pick` chooses which
/// equations are added together.
pub fn encrypt(public: &Samples, bit: bool, pick: &[bool]) -> Ciphertext {
    let mut c = Ciphertext { u: [0; N], v: 0 };
    for (i, _) in pick.iter().enumerate().filter(|(_, picked)| **picked) {
        c.u = std::array::from_fn(|j| add(c.u[j], public.a[i][j]));
        c.v = add(c.v, public.b[i]);
    }
    if bit {
        c.v = add(c.v, Q / 2);
    }
    c
}

/// With the secret, the equations cancel and leave the bit plus the
/// summed errors: near 0 means 0, near Q/2 means 1.
pub fn decrypt(s: &[u32; N], c: &Ciphertext) -> bool {
    let left = sub(c.v, dot(&c.u, s));
    distance_from_zero(left) > Q / 4
}

/// Bytes of an ML-KEM encapsulation key: `k` polynomials of 256
/// coefficients at 12 bits each, plus a 32-byte seed for the matrix.
pub fn ml_kem_public_key_bytes(k: usize) -> usize {
    k * 256 * 12 / 8 + 32
}

fn show(label: &str, values: &[u32]) {
    let cells: Vec<String> = values.iter().map(|v| format!("{v:>4}")).collect();
    println!("  {label:<10} [{}]", cells.join(", "));
}

pub fn run() {
    println!("1. Numbers modulo q = {Q}: a circle, and every one divides");
    println!("  3000 + 500 = {}", add(3000, 500));
    println!(
        "  1/7 = {}   check: 7 x {} = {}",
        inverse(7),
        inverse(7),
        mul(7, inverse(7))
    );
    println!(
        "  {} is {} steps from zero",
        Q - 2,
        distance_from_zero(Q - 2)
    );

    println!("\n2. Polynomials that wrap around: X^4 = -1");
    let x = Poly([0, 1, 0, 0]);
    let x3 = Poly([0, 0, 0, 1]);
    show("X^3 * X", &(x3 * x).0);
    let (f, g) = (Poly([1, 2, 0, 3]), Poly([5, 0, 1, 0]));
    show("f", &f.0);
    show("g", &g.0);
    show("f + g", &(f + g).0);
    show("f * g", &(f * g).0);

    println!("\n3. A secret and exact equations about it");
    let secret = [3328, 1, 0, 2];
    let mut seq = ToySequence::new(2026);
    let exact = samples(&secret, 8, 0, &mut seq);
    show("secret", &secret);
    for i in 0..3 {
        show("a", &exact.a[i]);
        println!("  {:<10} {}", "a . s =", exact.b[i]);
    }
    let solved = solve(&exact).expect("four independent equations");
    show("solved", &solved);
    println!("  elimination recovers the secret: {}", solved == secret);

    println!("\n4. The same equations, each off by -1, 0 or +1");
    let mut seq = ToySequence::new(2026);
    let noisy = samples(&secret, 8, 1, &mut seq);
    let solved = solve(&noisy).expect("four independent equations");
    show("solved", &solved);
    println!("  elimination recovers the secret: {}", solved == secret);

    println!("\n5. The noisy equations are a public key");
    let pick = [true, true, false, true, false, true, true, false];
    for bit in [false, true] {
        let c = encrypt(&noisy, bit, &pick);
        let left = sub(c.v, dot(&c.u, &secret));
        println!(
            "  bit {}: v - u.s = {left:>4}  decrypts to {}",
            u8::from(bit),
            u8::from(decrypt(&secret, &c))
        );
    }

    println!("\n6. Too much noise and the owner cannot read it either");
    for noise in [1, 50, 200, 400] {
        let mut seq = ToySequence::new(7);
        let public = samples(&secret, 8, noise, &mut seq);
        let all = [true; 8];
        let wrong = [false, true]
            .iter()
            .filter(|&&bit| {
                decrypt(&secret, &encrypt(&public, bit, &all)) != bit
            })
            .count();
        println!("  noise up to {noise:>3}: {wrong} of 2 bits wrong");
    }

    println!("\n7. ML-KEM: the same, with 256-coefficient polynomials");
    for (name, k) in [("ML-KEM-512", 2), ("ML-KEM-768", 3), ("ML-KEM-1024", 4)]
    {
        println!(
            "  {name:<12} {k} x {k} matrix  public key {} bytes",
            ml_kem_public_key_bytes(k)
        );
    }
}
