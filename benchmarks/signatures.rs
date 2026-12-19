use {
    criterion::Criterion,
    std::hint::black_box,
    stedy::{
        csprngs::ChaCha20Rng,
        signatures::{
            Ed448, Ed448ph, Ed25519, Ed25519ph, MlDsa44, MlDsa65, MlDsa87, P256, P384, P521, Signer,
        },
    },
};

#[allow(clippy::too_many_lines)]
pub fn bench(c: &mut Criterion) {
    let seed = [
        157, 97, 177, 157, 239, 253, 90, 96, 186, 132, 74, 244, 146, 236, 44, 196, 68, 73, 197,
        105, 123, 50, 105, 25, 112, 59, 172, 3, 28, 174, 127, 96,
    ];
    let message = [];
    let signature = [
        229, 86, 67, 0, 195, 96, 172, 114, 144, 134, 226, 204, 128, 110, 130, 138, 132, 135, 127,
        30, 184, 229, 217, 116, 216, 115, 224, 101, 34, 73, 1, 85, 95, 184, 130, 21, 144, 163, 59,
        172, 198, 30, 57, 112, 28, 249, 180, 107, 210, 91, 245, 240, 89, 91, 190, 36, 101, 81, 65,
        67, 142, 122, 16, 11,
    ];
    let mut private_key = [0u8; 64];
    let mut public_key = [0u8; 32];
    Ed25519::key_pair(&seed, &mut private_key, &mut public_key);

    c.bench_function("ed25519_key_pair", |b| {
        b.iter(|| {
            let mut private_key = [0u8; 64];
            let mut public_key = [0u8; 32];
            Ed25519::key_pair(black_box(&seed), &mut private_key, &mut public_key);
            (private_key, public_key)
        });
    });

    c.bench_function("ed25519_sign", |b| {
        b.iter(|| {
            let mut signature = [0u8; 64];
            Ed25519::sign(black_box(&private_key), black_box(&message), &mut signature);
            signature
        });
    });

    c.bench_function("ed25519_verify", |b| {
        b.iter(|| {
            Ed25519::verify(
                black_box(&public_key),
                black_box(&message),
                black_box(&signature),
            )
        });
    });

    c.bench_function("ed25519ph_sign", |b| {
        b.iter(|| {
            let mut signer = Ed25519ph::new();
            signer.update(black_box(&message));
            let mut signature = [0u8; 64];
            signer
                .sign(black_box(&private_key), &[], &mut signature)
                .map(|()| signature)
        });
    });

    c.bench_function("ed25519ph_verify", |b| {
        let mut signer = Ed25519ph::new();
        signer.update(&message);
        let mut signature = [0u8; 64];
        signer
            .sign(&private_key, &[], &mut signature)
            .expect("empty context");
        b.iter(|| {
            let mut verifier = Ed25519ph::new();
            verifier.update(black_box(&message));
            verifier.verify(black_box(&public_key), &[], black_box(&signature))
        });
    });

    let ed448_seed = [
        108, 130, 165, 98, 203, 128, 141, 16, 214, 50, 190, 137, 200, 81, 62, 191, 108, 146, 159,
        52, 221, 250, 140, 159, 99, 201, 150, 14, 246, 227, 72, 163, 82, 140, 138, 63, 204, 47, 4,
        78, 57, 163, 252, 91, 148, 73, 47, 143, 3, 46, 117, 73, 162, 0, 152, 249, 91,
    ];
    let ed448_public_key = [
        95, 215, 68, 155, 89, 180, 97, 253, 44, 231, 135, 236, 97, 106, 212, 106, 29, 161, 52, 36,
        133, 167, 14, 31, 138, 14, 167, 93, 128, 233, 103, 120, 237, 241, 36, 118, 155, 70, 199, 6,
        27, 214, 120, 61, 241, 229, 15, 108, 209, 250, 26, 190, 175, 232, 37, 97, 128,
    ];
    let ed448_signature = [
        83, 58, 55, 246, 187, 228, 87, 37, 31, 2, 60, 13, 136, 249, 118, 174, 45, 251, 80, 74, 132,
        62, 52, 210, 7, 79, 216, 35, 212, 26, 89, 31, 43, 35, 63, 3, 79, 98, 130, 129, 242, 253,
        122, 34, 221, 212, 125, 120, 40, 197, 155, 208, 162, 27, 253, 57, 128, 255, 13, 32, 40,
        212, 177, 138, 157, 246, 62, 0, 108, 93, 28, 45, 52, 91, 146, 93, 141, 192, 11, 65, 4, 133,
        45, 185, 154, 197, 199, 205, 218, 133, 48, 161, 19, 160, 244, 219, 182, 17, 73, 240, 90,
        115, 99, 38, 140, 113, 217, 88, 8, 255, 46, 101, 38, 0,
    ];
    let mut ed448_private_key = [0u8; 114];
    let mut public_key = [0u8; 57];
    Ed448::key_pair(&ed448_seed, &mut ed448_private_key, &mut public_key);

    c.bench_function("ed448_key_pair", |b| {
        b.iter(|| {
            let mut private_key = [0u8; 114];
            let mut public_key = [0u8; 57];
            Ed448::key_pair(black_box(&ed448_seed), &mut private_key, &mut public_key);
            (private_key, public_key)
        });
    });

    c.bench_function("ed448_sign", |b| {
        b.iter(|| {
            let mut signature = [0u8; 114];
            Ed448::sign(
                black_box(&ed448_private_key),
                black_box(&message),
                &mut signature,
            );
            signature
        });
    });

    c.bench_function("ed448_verify", |b| {
        b.iter(|| {
            Ed448::verify(
                black_box(&ed448_public_key),
                black_box(&message),
                black_box(&ed448_signature),
            )
        });
    });

    c.bench_function("ed448ph_sign", |b| {
        b.iter(|| {
            let mut signer = Ed448ph::new();
            signer.update(black_box(&message));
            let mut signature = [0u8; 114];
            signer
                .sign(black_box(&ed448_private_key), &[], &mut signature)
                .map(|()| signature)
        });
    });

    c.bench_function("ed448ph_verify", |b| {
        let mut signer = Ed448ph::new();
        signer.update(&message);
        let mut signature = [0u8; 114];
        signer
            .sign(&ed448_private_key, &[], &mut signature)
            .expect("empty context");
        b.iter(|| {
            let mut verifier = Ed448ph::new();
            verifier.update(black_box(&message));
            verifier.verify(black_box(&ed448_public_key), &[], black_box(&signature))
        });
    });

    let message = b"sample";

    let mut rng = ChaCha20Rng::from(&[0u8; 96]);
    let seed = [90u8; 32];
    let mut private_key = [0u8; 2560];
    let mut public_key = [0u8; 1312];
    MlDsa44::key_pair(&seed, &mut private_key, &mut public_key);
    let mut signature = [0u8; 2420];
    MlDsa44::sign(&private_key, message, &mut rng, &mut signature).unwrap();

    c.bench_function("ml_dsa_44_key_pair", |b| {
        b.iter(|| {
            let mut private_key = [0u8; 2560];
            let mut public_key = [0u8; 1312];
            MlDsa44::key_pair(black_box(&seed), &mut private_key, &mut public_key);
            (private_key, public_key)
        });
    });

    c.bench_function("ml_dsa_44_sign", |b| {
        b.iter(|| {
            let mut computed = [0u8; 2420];
            MlDsa44::sign(
                black_box(&private_key),
                black_box(message),
                black_box(&mut rng),
                &mut computed,
            )
            .unwrap();
            computed
        });
    });

    c.bench_function("ml_dsa_44_verify", |b| {
        b.iter(|| {
            MlDsa44::verify(
                black_box(&public_key),
                black_box(message),
                black_box(&signature),
            )
        });
    });
    let mut private_key = [0u8; 4032];
    let mut public_key = [0u8; 1952];
    MlDsa65::key_pair(&seed, &mut private_key, &mut public_key);
    let mut signature = [0u8; 3309];
    MlDsa65::sign(&private_key, message, &mut rng, &mut signature).unwrap();

    c.bench_function("ml_dsa_65_key_pair", |b| {
        b.iter(|| {
            let mut private_key = [0u8; 4032];
            let mut public_key = [0u8; 1952];
            MlDsa65::key_pair(black_box(&seed), &mut private_key, &mut public_key);
            (private_key, public_key)
        });
    });

    c.bench_function("ml_dsa_65_sign", |b| {
        b.iter(|| {
            let mut computed = [0u8; 3309];
            MlDsa65::sign(
                black_box(&private_key),
                black_box(message),
                black_box(&mut rng),
                &mut computed,
            )
            .unwrap();
            computed
        });
    });

    c.bench_function("ml_dsa_65_verify", |b| {
        b.iter(|| {
            MlDsa65::verify(
                black_box(&public_key),
                black_box(message),
                black_box(&signature),
            )
        });
    });
    let mut private_key = [0u8; 4896];
    let mut public_key = [0u8; 2592];
    MlDsa87::key_pair(&seed, &mut private_key, &mut public_key);
    let mut signature = [0u8; 4627];
    MlDsa87::sign(&private_key, message, &mut rng, &mut signature).unwrap();

    c.bench_function("ml_dsa_87_key_pair", |b| {
        b.iter(|| {
            let mut private_key = [0u8; 4896];
            let mut public_key = [0u8; 2592];
            MlDsa87::key_pair(black_box(&seed), &mut private_key, &mut public_key);
            (private_key, public_key)
        });
    });

    c.bench_function("ml_dsa_87_sign", |b| {
        b.iter(|| {
            let mut computed = [0u8; 4627];
            MlDsa87::sign(
                black_box(&private_key),
                black_box(message),
                black_box(&mut rng),
                &mut computed,
            )
            .unwrap();
            computed
        });
    });

    c.bench_function("ml_dsa_87_verify", |b| {
        b.iter(|| {
            MlDsa87::verify(
                black_box(&public_key),
                black_box(message),
                black_box(&signature),
            )
        });
    });

    let p256_private_key = [
        201, 175, 169, 216, 69, 186, 117, 22, 107, 92, 33, 87, 103, 177, 214, 147, 78, 80, 195,
        219, 54, 232, 155, 18, 123, 138, 98, 43, 18, 15, 103, 33,
    ];
    let p256_public_key = [
        3, 96, 254, 212, 186, 37, 90, 157, 49, 201, 97, 235, 116, 198, 53, 109, 104, 192, 73, 184,
        146, 59, 97, 250, 108, 230, 105, 98, 46, 96, 242, 159, 182,
    ];
    let p256_signature = [
        239, 212, 139, 42, 172, 182, 168, 253, 17, 64, 221, 156, 212, 94, 129, 214, 157, 44, 135,
        123, 86, 170, 249, 145, 195, 77, 14, 168, 78, 175, 55, 22, 247, 203, 28, 148, 45, 101, 124,
        65, 212, 54, 199, 161, 182, 226, 159, 101, 243, 233, 0, 219, 185, 175, 244, 6, 77, 196,
        171, 47, 132, 58, 205, 168,
    ];

    c.bench_function("ecdsa_p256_public_key", |b| {
        b.iter(|| {
            let mut public_key = [0u8; 33];
            P256::public_key(black_box(&p256_private_key), &mut public_key).map(|()| public_key)
        });
    });

    c.bench_function("ecdsa_p256_sign", |b| {
        b.iter(|| {
            let mut signature = [0u8; 64];
            P256::sign(
                black_box(&p256_private_key),
                black_box(message),
                &mut signature,
            )
            .map(|()| signature)
        });
    });

    c.bench_function("ecdsa_p256_verify", |b| {
        b.iter(|| {
            P256::verify(
                black_box(&p256_public_key),
                black_box(message),
                black_box(&p256_signature),
            )
        });
    });

    let p384_private_key = [
        107, 157, 61, 173, 46, 27, 140, 28, 5, 177, 152, 117, 182, 101, 159, 77, 226, 60, 59, 102,
        123, 242, 151, 186, 154, 164, 119, 64, 120, 113, 55, 216, 150, 213, 114, 78, 76, 112, 168,
        37, 248, 114, 201, 234, 96, 210, 237, 245,
    ];
    let p384_public_key = [
        2, 236, 58, 78, 65, 91, 78, 25, 164, 86, 134, 24, 2, 159, 66, 127, 165, 218, 154, 139, 196,
        174, 146, 224, 46, 6, 170, 229, 40, 107, 48, 12, 100, 222, 248, 240, 234, 144, 85, 134, 96,
        100, 162, 84, 81, 84, 128, 188, 19,
    ];
    let p384_signature = [
        148, 237, 187, 146, 165, 236, 184, 170, 212, 115, 110, 86, 198, 145, 145, 107, 63, 136, 20,
        6, 102, 206, 159, 167, 61, 100, 196, 234, 149, 173, 19, 60, 129, 166, 72, 21, 46, 68, 172,
        249, 110, 54, 221, 30, 128, 250, 190, 70, 153, 239, 74, 235, 21, 241, 120, 206, 161, 254,
        64, 219, 38, 3, 19, 143, 19, 14, 116, 10, 25, 98, 69, 38, 32, 59, 99, 81, 208, 163, 169,
        79, 163, 41, 193, 69, 120, 110, 103, 158, 123, 130, 199, 26, 56, 98, 138, 200,
    ];

    c.bench_function("ecdsa_p384_public_key", |b| {
        b.iter(|| {
            let mut public_key = [0u8; 49];
            P384::public_key(black_box(&p384_private_key), &mut public_key).map(|()| public_key)
        });
    });

    c.bench_function("ecdsa_p384_sign", |b| {
        b.iter(|| {
            let mut signature = [0u8; 96];
            P384::sign(
                black_box(&p384_private_key),
                black_box(message),
                &mut signature,
            )
            .map(|()| signature)
        });
    });

    c.bench_function("ecdsa_p384_verify", |b| {
        b.iter(|| {
            P384::verify(
                black_box(&p384_public_key),
                black_box(message),
                black_box(&p384_signature),
            )
        });
    });

    let p521_private_key = [
        0, 250, 208, 109, 170, 98, 186, 59, 37, 210, 251, 64, 19, 61, 167, 87, 32, 93, 230, 127,
        91, 176, 1, 143, 238, 140, 134, 225, 182, 140, 126, 117, 202, 168, 150, 235, 50, 241, 244,
        124, 112, 133, 88, 54, 166, 209, 111, 204, 20, 102, 246, 216, 251, 236, 103, 219, 137, 236,
        12, 8, 176, 233, 150, 184, 53, 56,
    ];
    let p521_public_key = [
        3, 1, 137, 69, 80, 208, 120, 89, 50, 224, 14, 170, 35, 182, 148, 242, 19, 248, 195, 18, 31,
        134, 220, 151, 160, 78, 90, 113, 103, 219, 78, 91, 205, 55, 17, 35, 212, 110, 69, 219, 107,
        93, 83, 112, 167, 242, 15, 182, 51, 21, 93, 56, 255, 161, 109, 43, 215, 97, 220, 172, 71,
        75, 154, 47, 80, 35, 164,
    ];
    let p521_signature = [
        0, 195, 40, 250, 252, 189, 121, 221, 119, 133, 3, 112, 196, 99, 37, 217, 135, 203, 82, 85,
        105, 251, 99, 197, 211, 188, 83, 149, 14, 109, 76, 95, 23, 78, 37, 161, 238, 144, 23, 181,
        212, 80, 96, 106, 221, 21, 43, 83, 73, 49, 215, 212, 232, 69, 92, 201, 31, 155, 21, 191, 5,
        236, 54, 227, 119, 250, 0, 97, 124, 206, 124, 245, 6, 72, 6, 196, 103, 246, 120, 211, 180,
        8, 13, 111, 28, 197, 10, 242, 108, 162, 9, 65, 115, 8, 40, 27, 104, 175, 40, 38, 35, 234,
        166, 62, 91, 92, 7, 35, 216, 184, 195, 127, 240, 119, 123, 26, 32, 248, 204, 177, 220, 204,
        67, 153, 127, 30, 224, 228, 77, 164, 166, 122,
    ];

    c.bench_function("ecdsa_p521_public_key", |b| {
        b.iter(|| {
            let mut public_key = [0u8; 67];
            P521::public_key(black_box(&p521_private_key), &mut public_key).map(|()| public_key)
        });
    });

    c.bench_function("ecdsa_p521_sign", |b| {
        b.iter(|| {
            let mut signature = [0u8; 132];
            P521::sign(
                black_box(&p521_private_key),
                black_box(message),
                &mut signature,
            )
            .map(|()| signature)
        });
    });

    c.bench_function("ecdsa_p521_verify", |b| {
        b.iter(|| {
            P521::verify(
                black_box(&p521_public_key),
                black_box(message),
                black_box(&p521_signature),
            )
        });
    });
    c.bench_function("signer_ed25519_sign", |b| {
        let mut private_key = [0u8; 64];
        let mut public_key = [0u8; 32];
        Ed25519::key_pair(&[7u8; 32], &mut private_key, &mut public_key);
        let signer = Signer::<Ed25519>::new(&private_key);
        b.iter(|| {
            let mut signature = [0u8; 64];
            signer
                .sign(black_box(message), &mut signature)
                .map(|()| signature)
        });
    });
}
