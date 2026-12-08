//! Lesson 2 · What a quantum computer breaks.
//!
//! Two quantum algorithms matter for cryptography. Shor's finds the
//! period of a repeating sequence, and that is enough to compute a
//! private key from a public one. Grover's searches faster, and only
//! weakens symmetric keys. Both are run here on numbers small enough
//! for an ordinary computer, so we can see what each one does.
//!
//! Every key in this file is a toy. Never use numbers this small.
//!
//! Run it:  cargo run -- 2
use crate::lesson01_recorded::exposed;

#[cfg(test)]
mod tests;

/// `base` to the power `exp`, modulo `m`.
pub fn mod_pow(base: u64, mut exp: u64, m: u64) -> u64 {
    let m = u128::from(m);
    let mut base = u128::from(base) % m;
    let mut result = 1u128 % m;
    while exp > 0 {
        if exp & 1 == 1 {
            result = result * base % m;
        }
        base = base * base % m;
        exp >>= 1;
    }
    result as u64
}

pub fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// A toy RSA public key: the modulus `n = p * q` and the exponent `e`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ToyRsaPublic {
    pub n: u64,
    pub e: u64,
}

impl ToyRsaPublic {
    pub fn encrypt(&self, message: u64) -> u64 {
        mod_pow(message, self.e, self.n)
    }
}

/// The private exponent `d` that undoes `e`, from the two primes.
/// Whoever knows `p` and `q` can compute it; that is the whole secret.
pub fn private_exponent(p: u64, q: u64, e: u64) -> u64 {
    let phi = i128::from((p - 1) * (q - 1));
    // extended Euclid: find d with e * d = 1 (mod phi)
    let (mut r0, mut r1) = (phi, i128::from(e));
    let (mut t0, mut t1) = (0i128, 1i128);
    while r1 != 0 {
        let quotient = r0 / r1;
        (r0, r1) = (r1, r0 - quotient * r1);
        (t0, t1) = (t1, t0 - quotient * t1);
    }
    assert_eq!(r0, 1, "e must share no factor with (p-1)(q-1)");
    t0.rem_euclid(phi) as u64
}

/// The period of `a`: the smallest `r > 0` with `a^r = 1 (mod n)`.
/// Also returns how many multiplications it took to find.
///
/// This loop is the step Shor's algorithm replaces. Here it walks the
/// sequence one element at a time; a quantum computer finds `r` in a
/// number of steps that grows with the number of digits of `n`.
pub fn period(a: u64, n: u64) -> (u64, u64) {
    let (a, n) = (u128::from(a), u128::from(n));
    let mut value = a % n;
    let mut r = 1;
    while value != 1 {
        value = value * a % n;
        r += 1;
    }
    (r, r)
}

/// What the period of one `a` gave us.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Factoring {
    pub a: u64,
    pub period: u64,
    pub p: u64,
    pub q: u64,
    /// Multiplications spent finding periods, over every `a` tried.
    pub steps: u64,
}

/// Factors `n` from a period. This part is ordinary arithmetic and is
/// fast on any computer: if `r` is even and `a^(r/2)` is not `-1`, then
/// `gcd(a^(r/2) - 1, n)` is a factor of `n`.
pub fn factor_by_period(n: u64) -> Option<Factoring> {
    let mut steps = 0;
    for a in 2..n {
        if gcd(a, n) != 1 {
            continue; // a lucky guess, not what we are showing
        }
        let (r, spent) = period(a, n);
        steps += spent;
        if r % 2 == 1 {
            continue;
        }
        let half = mod_pow(a, r / 2, n);
        if half == n - 1 {
            continue;
        }
        let p = gcd(half - 1, n);
        if p != 1 && p != n {
            let q = n / p;
            return Some(Factoring {
                a,
                period: r,
                p: p.min(q),
                q: p.max(q),
                steps,
            });
        }
    }
    None
}

pub fn is_prime(n: u64) -> bool {
    n >= 2
        && (2..)
            .take_while(|d| d * d <= n)
            .all(|d| !n.is_multiple_of(d))
}

pub fn next_prime(mut n: u64) -> u64 {
    while !is_prime(n) {
        n += 1;
    }
    n
}

/// A product of two primes with about `bits` bits.
pub fn toy_modulus(bits: u32) -> u64 {
    let half = 1u64 << (bits / 2 - 1);
    next_prime(half + half / 5) * next_prime(half + half * 7 / 10)
}

/// Grover's search, simulated: one amplitude per candidate key.
/// The simulation needs memory for all `2^bits` candidates, which is
/// exactly what a quantum computer would not need.
pub struct Grover {
    amplitudes: Vec<f64>,
    marked: usize,
}

impl Grover {
    /// Every candidate equally likely.
    pub fn new(bits: u32, marked: usize) -> Grover {
        let size = 1usize << bits;
        assert!(marked < size);
        Grover {
            amplitudes: vec![1.0 / (size as f64).sqrt(); size],
            marked,
        }
    }

    /// One Grover iteration: mark the right key by flipping its sign,
    /// then reflect every amplitude around the average.
    pub fn iterate(&mut self) {
        self.amplitudes[self.marked] = -self.amplitudes[self.marked];
        let size = self.amplitudes.len() as f64;
        let mean = self.amplitudes.iter().sum::<f64>() / size;
        for amplitude in &mut self.amplitudes {
            *amplitude = 2.0 * mean - *amplitude;
        }
    }

    /// The chance that a measurement gives the right key.
    pub fn success(&self) -> f64 {
        self.amplitudes[self.marked].powi(2)
    }
}

/// The best number of Grover iterations for `2^bits` candidates.
pub fn grover_iterations(bits: u32) -> u64 {
    let size = (1u64 << bits) as f64;
    (std::f64::consts::FRAC_PI_4 * size.sqrt()).floor() as u64
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Algorithm {
    Rsa2048,
    EcdhP256,
    X25519,
    EcdsaP256,
    Aes128,
    Aes256,
    ChaCha20,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Purpose {
    KeyExchange,
    Signature,
    Encryption,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Threat {
    /// The private key can be computed from the public key.
    Shor,
    /// A key search takes the square root of the tries: the security
    /// level in bits is halved.
    Grover { bits_left: u32 },
}

impl Algorithm {
    pub fn purpose(self) -> Purpose {
        match self {
            Algorithm::Rsa2048 | Algorithm::EcdhP256 | Algorithm::X25519 => {
                Purpose::KeyExchange
            }
            Algorithm::EcdsaP256 => Purpose::Signature,
            Algorithm::Aes128 | Algorithm::Aes256 | Algorithm::ChaCha20 => {
                Purpose::Encryption
            }
        }
    }

    pub fn threat(self) -> Threat {
        match self {
            Algorithm::Rsa2048
            | Algorithm::EcdhP256
            | Algorithm::X25519
            | Algorithm::EcdsaP256 => Threat::Shor,
            Algorithm::Aes128 => Threat::Grover { bits_left: 64 },
            Algorithm::Aes256 | Algorithm::ChaCha20 => {
                Threat::Grover { bits_left: 128 }
            }
        }
    }
}

/// One place where an organization uses cryptography.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Asset {
    pub name: &'static str,
    pub algorithm: Algorithm,
    /// Years the protected data must stay secret (or the signature
    /// must stay trusted).
    pub shelf_life: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Action {
    /// Recordable today and still secret when it can be opened.
    MigrateFirst,
    /// Broken by Shor, but nothing recorded today is exposed in time.
    Migrate,
    /// A forgery needs the quantum computer to exist when it is made.
    MigrateBeforeQuantum,
    /// Weakened by Grover below 128 bits.
    UseLongerKeys,
    Keep,
}

/// What to do about one asset. `migration` and `until_quantum` are the
/// same two numbers as in lesson 1.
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

/// Harbor Bank's inventory for scenario B.
pub fn harbor_bank_inventory() -> Vec<Asset> {
    let asset = |name, algorithm, shelf_life| Asset {
        name,
        algorithm,
        shelf_life,
    };
    vec![
        asset("partner envelopes", Algorithm::X25519, 10),
        asset("web sessions", Algorithm::EcdhP256, 1),
        asset("archive key wrap", Algorithm::Rsa2048, 25),
        asset("release signing", Algorithm::EcdsaP256, 5),
        asset("disk encryption", Algorithm::Aes128, 10),
        asset("envelope cipher", Algorithm::ChaCha20, 10),
        asset("backup encryption", Algorithm::Aes256, 25),
    ]
}

pub fn run() {
    println!("1. A toy RSA key: the recorder sees n, e and a ciphertext");
    let (p, q, e) = (1009, 1201, 17);
    let public = ToyRsaPublic { n: p * q, e };
    let account = 7741;
    let ciphertext = public.encrypt(account);
    println!("  n = {}   e = {}", public.n, public.e);
    println!("  ciphertext of {account}: {ciphertext}");

    println!("\n2. Powers of 2 modulo n repeat. The period is the key");
    let found = factor_by_period(public.n).expect("n is p times q");
    println!("  a = {}   period r = {}", found.a, found.period);
    println!("  gcd(a^(r/2) - 1, n) gives {} x {}", found.p, found.q);
    let d = private_exponent(found.p, found.q, public.e);
    println!("  private exponent d = {d}");
    println!(
        "  recorded ciphertext opens: {}",
        mod_pow(ciphertext, d, public.n)
    );

    println!("\n3. Finding the period the ordinary way, as n grows");
    println!("  bits         n         steps");
    for bits in [12, 16, 20, 24, 28] {
        let n = toy_modulus(bits);
        let found = factor_by_period(n).expect("a product of two primes");
        println!("  {bits:>4} {n:>11} {:>11}", found.steps);
    }

    println!("\n4. Grover: searching 1,024 keys for the right one");
    let bits = 10;
    let best = grover_iterations(bits);
    let mut search = Grover::new(bits, 0x2a7);
    println!("  iterations  chance of the right key");
    for done in 0..=2 * best {
        if [0, 1, 5, 10, best, 2 * best].contains(&done) {
            println!("  {done:>10}  {:.4}", search.success());
        }
        search.iterate();
    }
    println!("  trying keys one by one: up to {} tries", 1 << bits);

    println!("\n5. Harbor Bank's inventory (migration 8 years)");
    let inventory = harbor_bank_inventory();
    println!(
        "  {:<18} {:<10} {:>5}  in 15 years",
        "asset", "algorithm", "years"
    );
    for asset in &inventory {
        let algorithm = format!("{:?}", asset.algorithm);
        println!(
            "  {:<18} {:<10} {:>5}  {:?}",
            asset.name,
            algorithm,
            asset.shelf_life,
            assess(asset, 8, 15)
        );
    }
}
