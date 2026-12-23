use {
    criterion::Criterion,
    std::hint::black_box,
    stedy::hashes::{
        Blake2b, Blake2b160, Blake2b256, Blake2b384, Blake2b512, Blake2s, Blake2s128, Blake2s160,
        Blake2s224, Blake2s256, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha256, Sha384, Sha512,
        Shake128, Shake256,
    },
};

#[cfg(feature = "hazmat")]
use stedy::hashes::Sha1;

#[allow(clippy::too_many_lines)]
pub fn bench(c: &mut Criterion) {
    let key = [
        11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11,
    ];
    let message = [72, 105, 32, 84, 104, 101, 114, 101];

    c.bench_function("blake2b_keyed", |b| {
        b.iter(|| {
            let mut hasher = Blake2b::<64>::new(Some(black_box(&key))).unwrap();
            hasher.update(black_box(&message));
            let mut digest = [0u8; 64];
            hasher.finalize_into(&mut digest);
            digest
        });
    });

    c.bench_function("blake2s_keyed", |b| {
        b.iter(|| {
            let mut hasher = Blake2s::<32>::new(Some(black_box(&key))).unwrap();
            hasher.update(black_box(&message));
            let mut digest = [0u8; 32];
            hasher.finalize_into(&mut digest);
            digest
        });
    });

    #[cfg(feature = "hazmat")]
    c.bench_function("sha1", |b| {
        b.iter(|| {
            let mut digest = [0u8; 20];
            Sha1::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("sha3_224", |b| {
        b.iter(|| {
            let mut digest = [0u8; 28];
            Sha3_224::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("sha3_256", |b| {
        b.iter(|| {
            let mut digest = [0u8; 32];
            Sha3_256::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("sha3_384", |b| {
        b.iter(|| {
            let mut digest = [0u8; 48];
            Sha3_384::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("sha3_512", |b| {
        b.iter(|| {
            let mut digest = [0u8; 64];
            Sha3_512::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function(&crate::sha256_id("sha256"), |b| {
        b.iter(|| {
            let mut digest = [0u8; 32];
            Sha256::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function(&crate::sha512_id("sha384"), |b| {
        b.iter(|| {
            let mut digest = [0u8; 48];
            Sha384::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function(&crate::sha512_id("sha512"), |b| {
        b.iter(|| {
            let mut digest = [0u8; 64];
            Sha512::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("shake128", |b| {
        let mut output = [0u8; 32];
        b.iter(|| Shake128::digest(black_box(&message), black_box(&mut output)));
    });

    c.bench_function("shake256", |b| {
        let mut output = [0u8; 64];
        b.iter(|| Shake256::digest(black_box(&message), black_box(&mut output)));
    });

    c.bench_function("shake128_reader", |b| {
        let mut hasher = Shake128::new();
        hasher.update(&message);
        let mut reader = hasher.finalize_xof();
        let mut output = [0u8; 168];
        b.iter(|| reader.read(black_box(&mut output)));
    });

    c.bench_function("shake256_reader", |b| {
        let mut hasher = Shake256::new();
        hasher.update(&message);
        let mut reader = hasher.finalize_xof();
        let mut output = [0u8; 136];
        b.iter(|| reader.read(black_box(&mut output)));
    });

    c.bench_function("blake2b160", |b| {
        b.iter(|| {
            let mut digest = [0u8; 20];
            Blake2b160::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("blake2b256", |b| {
        b.iter(|| {
            let mut digest = [0u8; 32];
            Blake2b256::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("blake2b384", |b| {
        b.iter(|| {
            let mut digest = [0u8; 48];
            Blake2b384::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("blake2b512", |b| {
        b.iter(|| {
            let mut digest = [0u8; 64];
            Blake2b512::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("blake2s128", |b| {
        b.iter(|| {
            let mut digest = [0u8; 16];
            Blake2s128::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("blake2s160", |b| {
        b.iter(|| {
            let mut digest = [0u8; 20];
            Blake2s160::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("blake2s224", |b| {
        b.iter(|| {
            let mut digest = [0u8; 28];
            Blake2s224::digest(black_box(&message), &mut digest);
            digest
        });
    });

    c.bench_function("blake2s256", |b| {
        b.iter(|| {
            let mut digest = [0u8; 32];
            Blake2s256::digest(black_box(&message), &mut digest);
            digest
        });
    });
}
