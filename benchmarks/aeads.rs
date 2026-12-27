use {
    criterion::Criterion,
    std::hint::black_box,
    stedy::aeads::{ChaCha20Poly1305, XChaCha20Poly1305, XSalsa20Poly1305},
};

#[cfg(feature = "aes")]
use stedy::aeads::{Aes128Gcm, Aes256Gcm};

#[allow(clippy::too_many_lines)]
pub fn bench(c: &mut Criterion) {
    #[cfg(feature = "aes")]
    {
        let key = [
            254, 255, 233, 146, 134, 101, 115, 28, 109, 106, 143, 148, 103, 48, 131, 8,
        ];
        let nonce = [202, 254, 186, 190, 250, 206, 219, 173, 222, 202, 248, 136];
        let aad = [
            254, 237, 250, 206, 222, 173, 190, 239, 254, 237, 250, 206, 222, 173, 190, 239, 171,
            173, 218, 210,
        ];

        c.bench_function(&crate::aes_id("aes128gcm_encrypt"), |b| {
            let mut message = [
                217, 49, 50, 37, 248, 132, 6, 229, 165, 89, 9, 197, 175, 245, 38, 154, 134, 167,
                169, 83, 21, 52, 247, 218, 46, 76, 48, 61, 138, 49, 138, 114, 28, 60, 12, 149, 149,
                104, 9, 83, 47, 207, 14, 36, 73, 166, 181, 37, 177, 106, 237, 245, 170, 13, 230,
                87, 186, 99, 123, 57,
            ];
            let cipher = Aes128Gcm::new(&key);
            b.iter(|| {
                let mut computed = [0u8; 16];
                cipher.encrypt(
                    black_box(&nonce),
                    Some(black_box(&aad)),
                    black_box(&mut message),
                    &mut computed,
                )
            });
        });

        c.bench_function(&crate::aes_id("aes128gcm_decrypt"), |b| {
            let ciphertext = [
                66, 131, 30, 194, 33, 119, 116, 36, 75, 114, 33, 183, 132, 208, 212, 156, 227, 170,
                33, 47, 44, 2, 164, 224, 53, 193, 126, 35, 41, 172, 161, 46, 33, 213, 20, 178, 84,
                102, 147, 28, 125, 143, 106, 90, 172, 132, 170, 5, 27, 163, 11, 57, 106, 10, 172,
                151, 61, 88, 224, 145,
            ];
            let tag = [
                91, 201, 79, 188, 50, 33, 165, 219, 148, 250, 233, 90, 231, 18, 26, 71,
            ];
            let cipher = Aes128Gcm::new(&key);
            b.iter(|| {
                let mut ciphertext = ciphertext;
                cipher.decrypt(
                    black_box(&nonce),
                    Some(black_box(&aad)),
                    black_box(&mut ciphertext),
                    black_box(&tag),
                )
            });
        });
    }

    #[cfg(feature = "aes")]
    {
        let key = [
            254, 255, 233, 146, 134, 101, 115, 28, 109, 106, 143, 148, 103, 48, 131, 8, 254, 255,
            233, 146, 134, 101, 115, 28, 109, 106, 143, 148, 103, 48, 131, 8,
        ];
        let nonce = [202, 254, 186, 190, 250, 206, 219, 173, 222, 202, 248, 136];
        let aad = [
            254, 237, 250, 206, 222, 173, 190, 239, 254, 237, 250, 206, 222, 173, 190, 239, 171,
            173, 218, 210,
        ];

        c.bench_function(&crate::aes_id("aes256gcm_encrypt"), |b| {
            let mut message = [
                217, 49, 50, 37, 248, 132, 6, 229, 165, 89, 9, 197, 175, 245, 38, 154, 134, 167,
                169, 83, 21, 52, 247, 218, 46, 76, 48, 61, 138, 49, 138, 114, 28, 60, 12, 149, 149,
                104, 9, 83, 47, 207, 14, 36, 73, 166, 181, 37, 177, 106, 237, 245, 170, 13, 230,
                87, 186, 99, 123, 57,
            ];
            let cipher = Aes256Gcm::new(&key);
            b.iter(|| {
                let mut computed = [0u8; 16];
                cipher.encrypt(
                    black_box(&nonce),
                    Some(black_box(&aad)),
                    black_box(&mut message),
                    &mut computed,
                )
            });
        });

        c.bench_function(&crate::aes_id("aes256gcm_decrypt"), |b| {
            let ciphertext = [
                82, 45, 193, 240, 153, 86, 125, 7, 244, 127, 55, 163, 42, 132, 66, 125, 100, 58,
                140, 220, 191, 229, 192, 201, 117, 152, 162, 189, 37, 85, 209, 170, 140, 176, 142,
                72, 89, 13, 187, 61, 167, 176, 139, 16, 86, 130, 136, 56, 197, 246, 30, 99, 147,
                186, 122, 10, 188, 201, 246, 98,
            ];
            let tag = [
                118, 252, 110, 206, 15, 78, 23, 104, 205, 223, 136, 83, 187, 45, 85, 27,
            ];
            let cipher = Aes256Gcm::new(&key);
            b.iter(|| {
                let mut ciphertext = ciphertext;
                cipher.decrypt(
                    black_box(&nonce),
                    Some(black_box(&aad)),
                    black_box(&mut ciphertext),
                    black_box(&tag),
                )
            });
        });
    }

    let key = [
        128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145,
        146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159,
    ];
    let nonce = [7, 0, 0, 0, 64, 65, 66, 67, 68, 69, 70, 71];
    let aad = [80, 81, 82, 83, 192, 193, 194, 195, 196, 197, 198, 199];
    let message = [
        76, 97, 100, 105, 101, 115, 32, 97, 110, 100, 32, 71, 101, 110, 116, 108, 101, 109, 101,
        110, 32, 111, 102, 32, 116, 104, 101, 32, 99, 108, 97, 115, 115, 32, 111, 102, 32, 39, 57,
        57, 58, 32, 73, 102, 32, 73, 32, 99, 111, 117, 108, 100, 32, 111, 102, 102, 101, 114, 32,
        121, 111, 117, 32, 111, 110, 108, 121, 32, 111, 110, 101, 32, 116, 105, 112, 32, 102, 111,
        114, 32, 116, 104, 101, 32, 102, 117, 116, 117, 114, 101, 44, 32, 115, 117, 110, 115, 99,
        114, 101, 101, 110, 32, 119, 111, 117, 108, 100, 32, 98, 101, 32, 105, 116, 46,
    ];

    c.bench_function("chacha20poly1305_encrypt", |b| {
        let mut message = message;
        let cipher = ChaCha20Poly1305::new(&key);
        b.iter(|| {
            let mut computed = [0u8; 16];
            cipher.encrypt(
                black_box(&nonce),
                Some(black_box(&aad)),
                black_box(&mut message),
                &mut computed,
            )
        });
    });

    c.bench_function("chacha20poly1305_decrypt", |b| {
        let ciphertext = [
            211, 26, 141, 52, 100, 142, 96, 219, 123, 134, 175, 188, 83, 239, 126, 194, 164, 173,
            237, 81, 41, 110, 8, 254, 169, 226, 181, 167, 54, 238, 98, 214, 61, 190, 164, 94, 140,
            169, 103, 18, 130, 250, 251, 105, 218, 146, 114, 139, 26, 113, 222, 10, 158, 6, 11, 41,
            5, 214, 165, 182, 126, 205, 59, 54, 146, 221, 189, 127, 45, 119, 139, 140, 152, 3, 174,
            227, 40, 9, 27, 88, 250, 179, 36, 228, 250, 214, 117, 148, 85, 133, 128, 139, 72, 49,
            215, 188, 63, 244, 222, 240, 142, 75, 122, 157, 229, 118, 210, 101, 134, 206, 198, 75,
            97, 22,
        ];
        let tag = [
            26, 225, 11, 89, 79, 9, 226, 106, 126, 144, 46, 203, 208, 96, 6, 145,
        ];
        let cipher = ChaCha20Poly1305::new(&key);
        b.iter(|| {
            let mut ciphertext = ciphertext;
            cipher.decrypt(
                black_box(&nonce),
                Some(black_box(&aad)),
                black_box(&mut ciphertext),
                black_box(&tag),
            )
        });
    });

    let nonce = [
        7, 0, 0, 0, 64, 65, 66, 67, 68, 69, 70, 71, 7, 0, 0, 0, 64, 65, 66, 67, 68, 69, 70, 71,
    ];

    c.bench_function("xchacha20poly1305_encrypt", |b| {
        let mut message = message;
        let cipher = XChaCha20Poly1305::new(&key);
        b.iter(|| {
            let mut computed = [0u8; 16];
            cipher.encrypt(
                black_box(&nonce),
                Some(black_box(&aad)),
                black_box(&mut message),
                &mut computed,
            )
        });
    });

    c.bench_function("xchacha20poly1305_decrypt", |b| {
        let mut ciphertext = message;
        let mut tag = [0u8; 16];
        XChaCha20Poly1305::new(&key)
            .encrypt(&nonce, Some(&aad), &mut ciphertext, &mut tag)
            .unwrap();
        let cipher = XChaCha20Poly1305::new(&key);
        b.iter(|| {
            let mut ciphertext = ciphertext;
            cipher.decrypt(
                black_box(&nonce),
                Some(black_box(&aad)),
                black_box(&mut ciphertext),
                black_box(&tag),
            )
        });
    });

    c.bench_function("xsalsa20poly1305_encrypt", |b| {
        let mut message = message;
        let cipher = XSalsa20Poly1305::new(&key);
        b.iter(|| {
            let mut computed = [0u8; 16];
            cipher.encrypt(black_box(&nonce), black_box(&mut message), &mut computed)
        });
    });

    c.bench_function("xsalsa20poly1305_decrypt", |b| {
        let ciphertext = [
            35, 133, 125, 63, 145, 63, 243, 214, 2, 189, 239, 33, 80, 95, 91, 75, 161, 212, 139,
            153, 130, 30, 16, 43, 191, 200, 186, 253, 26, 185, 92, 91, 45, 1, 213, 161, 227, 4, 93,
            164, 32, 163, 213, 157, 118, 71, 163, 130, 137, 223, 33, 172, 181, 86, 19, 161, 118,
            243, 238, 199, 93, 192, 74, 47, 0, 77, 151, 235, 204, 179, 89, 254, 4, 64, 100, 26, 61,
            169, 107, 48, 142, 97, 222, 15, 17, 9, 254, 124, 223, 232, 154, 85, 77, 235, 251, 113,
            126, 122, 199, 59, 219, 205, 93, 60, 86, 42, 246, 17, 51, 230, 40, 198, 134, 24,
        ];
        let tag = [
            173, 94, 91, 8, 194, 245, 139, 103, 96, 166, 177, 11, 245, 74, 251, 98,
        ];
        let cipher = XSalsa20Poly1305::new(&key);
        b.iter(|| {
            let mut ciphertext = ciphertext;
            cipher.decrypt(
                black_box(&nonce),
                black_box(&mut ciphertext),
                black_box(&tag),
            )
        });
    });
}
