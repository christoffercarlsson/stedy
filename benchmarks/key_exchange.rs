use {
    criterion::Criterion,
    std::hint::black_box,
    stedy::key_exchange::{P256, P384, P521, X448, X25519},
};

#[allow(clippy::too_many_lines)]
pub fn bench(c: &mut Criterion) {
    let p256_private_key = [
        1, 8, 15, 22, 29, 36, 43, 50, 57, 64, 71, 78, 85, 92, 99, 106, 113, 120, 127, 134, 141,
        148, 155, 162, 169, 176, 183, 190, 197, 204, 211, 218,
    ];
    let p256_peer_public_key = [
        2, 43, 63, 184, 25, 80, 184, 115, 27, 22, 252, 116, 136, 38, 89, 32, 81, 14, 136, 57, 81,
        40, 1, 55, 65, 241, 129, 217, 2, 124, 83, 221, 41,
    ];

    c.bench_function("ecdh_p256_public_key", |b| {
        b.iter(|| {
            let mut public_key = [0u8; 33];
            P256::public_key(black_box(&p256_private_key), &mut public_key).map(|()| public_key)
        });
    });

    c.bench_function("ecdh_p256_key_exchange", |b| {
        b.iter(|| {
            let mut computed = [0u8; 32];
            P256::key_exchange(
                black_box(&p256_private_key),
                black_box(&p256_peer_public_key),
                &mut computed,
            )
        });
    });

    let p384_private_key = [
        1, 8, 15, 22, 29, 36, 43, 50, 57, 64, 71, 78, 85, 92, 99, 106, 113, 120, 127, 134, 141,
        148, 155, 162, 169, 176, 183, 190, 197, 204, 211, 218, 225, 232, 239, 246, 253, 4, 11, 18,
        25, 32, 39, 46, 53, 60, 67, 74,
    ];
    let p384_peer_public_key = [
        3, 59, 199, 196, 169, 116, 224, 239, 124, 81, 149, 179, 149, 241, 36, 68, 45, 78, 86, 172,
        139, 77, 146, 132, 76, 252, 185, 201, 72, 34, 59, 50, 26, 171, 166, 170, 186, 207, 52, 150,
        76, 212, 102, 232, 56, 104, 89, 167, 0,
    ];

    c.bench_function("ecdh_p384_public_key", |b| {
        b.iter(|| {
            let mut public_key = [0u8; 49];
            P384::public_key(black_box(&p384_private_key), &mut public_key).map(|()| public_key)
        });
    });

    c.bench_function("ecdh_p384_key_exchange", |b| {
        b.iter(|| {
            let mut computed = [0u8; 48];
            P384::key_exchange(
                black_box(&p384_private_key),
                black_box(&p384_peer_public_key),
                &mut computed,
            )
        });
    });

    let p521_private_key = [
        1, 8, 15, 22, 29, 36, 43, 50, 57, 64, 71, 78, 85, 92, 99, 106, 113, 120, 127, 134, 141,
        148, 155, 162, 169, 176, 183, 190, 197, 204, 211, 218, 225, 232, 239, 246, 253, 4, 11, 18,
        25, 32, 39, 46, 53, 60, 67, 74, 81, 88, 95, 102, 109, 116, 123, 130, 137, 144, 151, 158,
        165, 172, 179, 186, 193, 200,
    ];
    let p521_peer_public_key = [
        2, 0, 98, 233, 93, 172, 157, 163, 15, 37, 122, 17, 160, 81, 119, 61, 20, 210, 170, 191,
        242, 219, 203, 152, 203, 166, 4, 165, 150, 161, 216, 31, 153, 18, 62, 15, 100, 141, 84, 47,
        32, 246, 39, 66, 229, 19, 199, 143, 26, 62, 78, 135, 190, 167, 198, 240, 76, 125, 210, 49,
        71, 84, 145, 103, 62, 111, 222,
    ];

    c.bench_function("ecdh_p521_public_key", |b| {
        b.iter(|| {
            let mut public_key = [0u8; 67];
            P521::public_key(black_box(&p521_private_key), &mut public_key).map(|()| public_key)
        });
    });

    c.bench_function("ecdh_p521_key_exchange", |b| {
        b.iter(|| {
            let mut computed = [0u8; 66];
            P521::key_exchange(
                black_box(&p521_private_key),
                black_box(&p521_peer_public_key),
                &mut computed,
            )
        });
    });

    let alice_private_key = [
        119, 7, 109, 10, 115, 24, 165, 125, 60, 22, 193, 114, 81, 178, 102, 69, 223, 76, 47, 135,
        235, 192, 153, 42, 177, 119, 251, 165, 29, 185, 44, 42,
    ];
    let bob_public_key = [
        222, 158, 219, 125, 123, 125, 193, 180, 211, 91, 97, 194, 236, 228, 53, 55, 63, 131, 67,
        200, 91, 120, 103, 77, 173, 252, 126, 20, 111, 136, 43, 79,
    ];

    c.bench_function("x25519_public_key", |b| {
        b.iter(|| {
            let mut public_key = [0u8; 32];
            X25519::public_key(black_box(&alice_private_key), &mut public_key).map(|()| public_key)
        });
    });

    c.bench_function("x25519_key_exchange", |b| {
        b.iter(|| {
            let mut shared_secret = [0u8; 32];
            X25519::key_exchange(
                black_box(&alice_private_key),
                black_box(&bob_public_key),
                &mut shared_secret,
            )
            .map(|()| shared_secret)
        });
    });

    let x448_private_key = [
        154, 143, 73, 37, 209, 81, 159, 87, 117, 207, 70, 176, 75, 88, 0, 212, 238, 158, 232, 186,
        232, 188, 85, 101, 212, 152, 194, 141, 217, 201, 186, 245, 116, 169, 65, 151, 68, 137, 115,
        145, 0, 99, 130, 166, 241, 39, 171, 29, 154, 194, 216, 192, 165, 152, 114, 107,
    ];
    let x448_peer_public_key = [
        62, 183, 168, 41, 176, 205, 32, 245, 188, 252, 11, 89, 155, 111, 236, 207, 109, 164, 98,
        113, 7, 189, 176, 212, 243, 69, 180, 48, 39, 216, 185, 114, 252, 62, 52, 251, 66, 50, 161,
        60, 167, 6, 220, 181, 122, 236, 61, 174, 7, 189, 193, 198, 123, 243, 54, 9,
    ];

    c.bench_function("x448_public_key", |b| {
        b.iter(|| {
            let mut public_key = [0u8; 56];
            X448::public_key(black_box(&x448_private_key), &mut public_key).map(|()| public_key)
        });
    });

    c.bench_function("x448_key_exchange", |b| {
        b.iter(|| {
            let mut computed = [0u8; 56];
            X448::key_exchange(
                black_box(&x448_private_key),
                black_box(&x448_peer_public_key),
                &mut computed,
            )
        });
    });
}
