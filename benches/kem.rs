//! cargo bench
//!
//! Times the three ML-KEM-768 operations, the X25519 exchange they
//! replace, and sealing one message.
use criterion::{Criterion, criterion_group, criterion_main};
use rust_pqc_enterprise_demo::kem;
use rust_pqc_enterprise_demo::session::{Responder, initiate};
use std::hint::black_box;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

fn ml_kem(c: &mut Criterion) {
    let (private, public) = kem::generate();
    let (ciphertext, _) = kem::encapsulate(&public).unwrap();
    c.bench_function("ml-kem-768 generate", |b| b.iter(kem::generate));
    c.bench_function("ml-kem-768 encapsulate", |b| {
        b.iter(|| kem::encapsulate(black_box(&public)))
    });
    c.bench_function("ml-kem-768 decapsulate", |b| {
        b.iter(|| kem::decapsulate(&private, black_box(&ciphertext)))
    });
}

fn x25519(c: &mut Criterion) {
    let private = StaticSecret::random();
    let public = PublicKey::from(&private);
    c.bench_function("x25519 generate", |b| {
        b.iter(|| PublicKey::from(&StaticSecret::random()))
    });
    c.bench_function("x25519 sender side", |b| {
        b.iter(|| {
            let one_time = EphemeralSecret::random();
            let sent = PublicKey::from(&one_time);
            (sent, one_time.diffie_hellman(black_box(&public)))
        })
    });
    let sent = PublicKey::from(&EphemeralSecret::random());
    c.bench_function("x25519 receiver side", |b| {
        b.iter(|| private.diffie_hellman(black_box(&sent)))
    });
}

fn channel(c: &mut Criterion) {
    let atlas = Responder::new();
    c.bench_function("session: initiate + accept", |b| {
        b.iter(|| {
            let (ciphertext, bank) = initiate(atlas.public_key()).unwrap();
            (bank, atlas.accept(&ciphertext).unwrap())
        })
    });
    let (_, mut bank) = initiate(atlas.public_key()).unwrap();
    let body = vec![0u8; 1024];
    c.bench_function("seal 1 KiB", |b| {
        b.iter(|| bank.seal(b"header", black_box(&body)))
    });
}

criterion_group!(benches, ml_kem, x25519, channel);
criterion_main!(benches);
