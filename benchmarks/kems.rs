use {
    criterion::Criterion,
    std::hint::black_box,
    stedy::{
        csprngs::ChaCha20Rng,
        kems::{MlKem512, MlKem768, MlKem1024, XWing},
    },
};

#[allow(clippy::too_many_lines)]
pub fn bench(c: &mut Criterion) {
    let mut rng = ChaCha20Rng::from(&[0u8; 96]);
    let seed = [90u8; 64];
    let mut private_key = [0u8; 1632];
    let mut public_key = [0u8; 800];
    MlKem512::key_pair(&seed, &mut private_key, &mut public_key);
    let mut shared_secret = [0u8; 32];
    let mut ciphertext = [0u8; 768];
    MlKem512::encapsulate(&public_key, &mut rng, &mut shared_secret, &mut ciphertext)
        .expect("valid public key");

    c.bench_function("ml_kem_512_key_pair", |b| {
        b.iter(|| {
            let mut private_key = [0u8; 1632];
            let mut public_key = [0u8; 800];
            MlKem512::key_pair(black_box(&seed), &mut private_key, &mut public_key);
            (private_key, public_key)
        });
    });

    c.bench_function("ml_kem_512_encapsulate", |b| {
        b.iter(|| {
            let mut shared_secret = [0u8; 32];
            let mut ciphertext = [0u8; 768];
            MlKem512::encapsulate(
                black_box(&public_key),
                black_box(&mut rng),
                &mut shared_secret,
                &mut ciphertext,
            )
            .map(|()| (shared_secret, ciphertext))
        });
    });

    c.bench_function("ml_kem_512_decapsulate", |b| {
        b.iter(|| {
            let mut shared_secret = [0u8; 32];
            MlKem512::decapsulate(
                black_box(&private_key),
                black_box(&ciphertext),
                &mut shared_secret,
            )
            .map(|()| shared_secret)
        });
    });
    let mut private_key = [0u8; 2400];
    let mut public_key = [0u8; 1184];
    MlKem768::key_pair(&seed, &mut private_key, &mut public_key);
    let mut shared_secret = [0u8; 32];
    let mut ciphertext = [0u8; 1088];
    MlKem768::encapsulate(&public_key, &mut rng, &mut shared_secret, &mut ciphertext)
        .expect("valid public key");

    c.bench_function("ml_kem_768_key_pair", |b| {
        b.iter(|| {
            let mut private_key = [0u8; 2400];
            let mut public_key = [0u8; 1184];
            MlKem768::key_pair(black_box(&seed), &mut private_key, &mut public_key);
            (private_key, public_key)
        });
    });

    c.bench_function("ml_kem_768_encapsulate", |b| {
        b.iter(|| {
            let mut shared_secret = [0u8; 32];
            let mut ciphertext = [0u8; 1088];
            MlKem768::encapsulate(
                black_box(&public_key),
                black_box(&mut rng),
                &mut shared_secret,
                &mut ciphertext,
            )
            .map(|()| (shared_secret, ciphertext))
        });
    });

    c.bench_function("ml_kem_768_decapsulate", |b| {
        b.iter(|| {
            let mut shared_secret = [0u8; 32];
            MlKem768::decapsulate(
                black_box(&private_key),
                black_box(&ciphertext),
                &mut shared_secret,
            )
            .map(|()| shared_secret)
        });
    });
    let mut private_key = [0u8; 3168];
    let mut public_key = [0u8; 1568];
    MlKem1024::key_pair(&seed, &mut private_key, &mut public_key);
    let mut shared_secret = [0u8; 32];
    let mut ciphertext = [0u8; 1568];
    MlKem1024::encapsulate(&public_key, &mut rng, &mut shared_secret, &mut ciphertext)
        .expect("valid public key");

    c.bench_function("ml_kem_1024_key_pair", |b| {
        b.iter(|| {
            let mut private_key = [0u8; 3168];
            let mut public_key = [0u8; 1568];
            MlKem1024::key_pair(black_box(&seed), &mut private_key, &mut public_key);
            (private_key, public_key)
        });
    });

    c.bench_function("ml_kem_1024_encapsulate", |b| {
        b.iter(|| {
            let mut shared_secret = [0u8; 32];
            let mut ciphertext = [0u8; 1568];
            MlKem1024::encapsulate(
                black_box(&public_key),
                black_box(&mut rng),
                &mut shared_secret,
                &mut ciphertext,
            )
            .map(|()| (shared_secret, ciphertext))
        });
    });

    c.bench_function("ml_kem_1024_decapsulate", |b| {
        b.iter(|| {
            let mut shared_secret = [0u8; 32];
            MlKem1024::decapsulate(
                black_box(&private_key),
                black_box(&ciphertext),
                &mut shared_secret,
            )
            .map(|()| shared_secret)
        });
    });

    let seed = [90u8; 32];
    let mut private_key = [0u8; 32];
    let mut public_key = [0u8; 1216];
    XWing::key_pair(&seed, &mut private_key, &mut public_key);
    let mut shared_secret = [0u8; 32];
    let mut ciphertext = [0u8; 1120];
    XWing::encapsulate(&public_key, &mut rng, &mut shared_secret, &mut ciphertext)
        .expect("valid public key");

    c.bench_function("x_wing_key_pair", |b| {
        b.iter(|| {
            let mut private_key = [0u8; 32];
            let mut public_key = [0u8; 1216];
            XWing::key_pair(black_box(&seed), &mut private_key, &mut public_key);
            (private_key, public_key)
        });
    });

    c.bench_function("x_wing_encapsulate", |b| {
        b.iter(|| {
            let mut shared_secret = [0u8; 32];
            let mut ciphertext = [0u8; 1120];
            XWing::encapsulate(
                black_box(&public_key),
                black_box(&mut rng),
                &mut shared_secret,
                &mut ciphertext,
            )
            .map(|()| (shared_secret, ciphertext))
        });
    });

    c.bench_function("x_wing_decapsulate", |b| {
        b.iter(|| {
            let mut shared_secret = [0u8; 32];
            XWing::decapsulate(
                black_box(&private_key),
                black_box(&ciphertext),
                &mut shared_secret,
            );
            shared_secret
        });
    });
}
