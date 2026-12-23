use {
    criterion::Criterion,
    std::hint::black_box,
    stedy::{
        hashes::{Sha256, Sha512},
        macs::Hmac,
    },
};

pub fn bench(c: &mut Criterion) {
    let key = [
        11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11,
    ];
    let message = [72, 105, 32, 84, 104, 101, 114, 101];

    c.bench_function(&crate::sha256_id("hmac_sha256"), |b| {
        b.iter(|| {
            let mut mac = Hmac::<Sha256>::new(black_box(&key));
            mac.update(black_box(&message));
            let mut code = [0u8; 32];
            mac.finalize_into(&mut code);
            code
        });
    });

    c.bench_function(&crate::sha256_id("hmac_sha256_verify"), |b| {
        let code = [
            176, 52, 76, 97, 216, 219, 56, 83, 92, 168, 175, 206, 175, 11, 241, 43, 136, 29, 194,
            0, 201, 131, 61, 167, 38, 233, 55, 108, 46, 50, 207, 247,
        ];
        b.iter(|| {
            let mut mac = Hmac::<Sha256>::new(black_box(&key));
            mac.update(black_box(&message));
            mac.verify(black_box(&code))
        });
    });

    c.bench_function(&crate::sha512_id("hmac_sha512"), |b| {
        b.iter(|| {
            let mut mac = Hmac::<Sha512>::new(black_box(&key));
            mac.update(black_box(&message));
            let mut code = [0u8; 64];
            mac.finalize_into(&mut code);
            code
        });
    });

    c.bench_function(&crate::sha512_id("hmac_sha512_verify"), |b| {
        let code = [
            135, 170, 124, 222, 165, 239, 97, 157, 79, 240, 180, 36, 26, 29, 108, 176, 35, 121,
            244, 226, 206, 78, 194, 120, 122, 208, 179, 5, 69, 225, 124, 222, 218, 168, 51, 183,
            214, 184, 167, 2, 3, 139, 39, 78, 174, 163, 244, 228, 190, 157, 145, 78, 235, 97, 241,
            112, 46, 105, 108, 32, 58, 18, 104, 84,
        ];
        b.iter(|| {
            let mut mac = Hmac::<Sha512>::new(black_box(&key));
            mac.update(black_box(&message));
            mac.verify(black_box(&code))
        });
    });
}
