use super::*;

#[test]
fn toy_rsa_round_trip() {
    let (p, q, e) = (1009, 1201, 17);
    let public = ToyRsaPublic { n: p * q, e };
    let d = private_exponent(p, q, e);
    for message in [0, 1, 2, 7741, p * q - 1] {
        assert_eq!(mod_pow(public.encrypt(message), d, public.n), message);
    }
}

#[test]
fn the_period_is_the_first_return_to_one() {
    // 2, 4, 8, 1 (mod 15): four steps
    assert_eq!(period(2, 15), (4, 4));
    let (r, _) = period(2, 1009 * 1201);
    assert_eq!(mod_pow(2, r, 1009 * 1201), 1);
    assert!((1..r).all(|k| mod_pow(2, k, 1009 * 1201) != 1));
}

#[test]
fn a_period_factors_the_modulus() {
    let found = factor_by_period(15).unwrap();
    assert_eq!((found.p, found.q), (3, 5));
    let found = factor_by_period(1009 * 1201).unwrap();
    assert_eq!((found.p, found.q), (1009, 1201));
}

#[test]
fn the_public_key_alone_opens_a_recorded_ciphertext() {
    let public = ToyRsaPublic {
        n: 1009 * 1201,
        e: 17,
    };
    let recorded = public.encrypt(7741);
    // from here on: only what the recorder has
    let found = factor_by_period(public.n).unwrap();
    let d = private_exponent(found.p, found.q, public.e);
    assert_eq!(mod_pow(recorded, d, public.n), 7741);
}

#[test]
fn the_ordinary_search_grows_with_the_modulus() {
    let small = factor_by_period(toy_modulus(12)).unwrap().steps;
    let large = factor_by_period(toy_modulus(24)).unwrap().steps;
    assert!(large > 100 * small);
}

#[test]
fn toy_moduli_are_products_of_two_primes() {
    for bits in [12, 16, 20, 24, 28] {
        let found = factor_by_period(toy_modulus(bits)).unwrap();
        assert!(is_prime(found.p) && is_prime(found.q));
        assert_eq!(found.p * found.q, toy_modulus(bits));
    }
}

#[test]
fn grover_finds_one_key_in_1024_in_25_iterations() {
    assert_eq!(grover_iterations(10), 25);
    let mut search = Grover::new(10, 679);
    assert!((search.success() - 1.0 / 1024.0).abs() < 1e-12);
    for _ in 0..25 {
        search.iterate();
    }
    assert!(search.success() > 0.999);
}

#[test]
fn grover_run_too_long_loses_the_answer() {
    let mut search = Grover::new(10, 679);
    for _ in 0..50 {
        search.iterate();
    }
    assert!(search.success() < 0.01);
}

#[test]
fn the_amplitudes_stay_a_probability_distribution() {
    let mut search = Grover::new(8, 3);
    for _ in 0..7 {
        search.iterate();
        let total: f64 = search.amplitudes.iter().map(|a| a * a).sum();
        assert!((total - 1.0).abs() < 1e-9);
    }
}

#[test]
fn key_exchange_with_a_long_shelf_life_comes_first() {
    let envelopes = Asset {
        name: "partner envelopes",
        algorithm: Algorithm::X25519,
        shelf_life: 10,
    };
    assert_eq!(assess(&envelopes, 8, 15), Action::MigrateFirst);
    assert_eq!(assess(&envelopes, 8, 30), Action::Migrate);
}

#[test]
fn the_inventory_verdicts() {
    let actions: Vec<Action> = harbor_bank_inventory()
        .iter()
        .map(|asset| assess(asset, 8, 15))
        .collect();
    assert_eq!(
        actions,
        [
            Action::MigrateFirst,
            Action::Migrate,
            Action::MigrateFirst,
            Action::MigrateBeforeQuantum,
            Action::UseLongerKeys,
            Action::Keep,
            Action::Keep,
        ]
    );
}
