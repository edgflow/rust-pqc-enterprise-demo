use super::*;

#[test]
fn every_number_but_zero_has_an_inverse() {
    for a in 1..Q {
        assert_eq!(mul(a, inverse(a)), 1);
    }
}

#[test]
fn arithmetic_wraps_around() {
    assert_eq!(add(3000, 500), 171);
    assert_eq!(sub(1, 2), Q - 1);
    assert_eq!(distance_from_zero(Q - 2), 2);
}

#[test]
fn x_to_the_n_is_minus_one() {
    let x = Poly([0, 1, 0, 0]);
    let x3 = Poly([0, 0, 0, 1]);
    assert_eq!(x3 * x, Poly([Q - 1, 0, 0, 0]));
}

#[test]
fn polynomial_multiplication_commutes_and_distributes() {
    let (f, g, h) =
        (Poly([1, 2, 0, 3]), Poly([5, 0, 1, 0]), Poly([9, 8, 7, 6]));
    assert_eq!(f * g, g * f);
    assert_eq!(f * (g + h), f * g + f * h);
    assert_eq!(f * g, Poly([5, 7, 1, 17]));
}

#[test]
fn exact_equations_give_the_secret_away() {
    let secret = [3328, 1, 0, 2];
    let exact = samples(&secret, 8, 0, &mut ToySequence::new(2026));
    assert_eq!(solve(&exact), Some(secret));
}

#[test]
fn noise_of_one_defeats_elimination() {
    let secret = [3328, 1, 0, 2];
    let noisy = samples(&secret, 8, 1, &mut ToySequence::new(2026));
    assert_ne!(solve(&noisy), Some(secret));
}

#[test]
fn every_subset_of_noisy_equations_decrypts() {
    let secret = [3328, 1, 0, 2];
    let public = samples(&secret, 8, 1, &mut ToySequence::new(2026));
    for subset in 0u32..256 {
        let pick: Vec<bool> = (0..8).map(|i| subset >> i & 1 == 1).collect();
        for bit in [false, true] {
            assert_eq!(decrypt(&secret, &encrypt(&public, bit, &pick)), bit);
        }
    }
}

#[test]
fn another_secret_reads_noise() {
    let secret = [3328, 1, 0, 2];
    let public = samples(&secret, 8, 1, &mut ToySequence::new(2026));
    let pick = [true; 8];
    let guess = [1, 1, 1, 1];
    let zero = encrypt(&public, false, &pick);
    let one = encrypt(&public, true, &pick);
    // the two results differ by exactly Q/2 whatever the guess is, so a
    // wrong secret can never read both bits as the same value; what it
    // loses is knowing which is which
    let left = |c: &Ciphertext| sub(c.v, dot(&c.u, &guess));
    assert_eq!(sub(left(&one), left(&zero)), Q / 2);
    assert_ne!(left(&zero), sub(zero.v, dot(&zero.u, &secret)));
}

#[test]
fn ml_kem_public_key_sizes_match_fips_203() {
    assert_eq!(ml_kem_public_key_bytes(2), 800);
    assert_eq!(ml_kem_public_key_bytes(3), 1184);
    assert_eq!(ml_kem_public_key_bytes(4), 1568);
}
