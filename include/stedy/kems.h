#ifndef STEDY_KEMS_H
#define STEDY_KEMS_H

#include <stddef.h>
#include <stdint.h>

#include "csprngs.h"

#ifdef __cplusplus
extern "C" {
#endif

#define STEDY_ML_KEM_512_SEED_SIZE 64
#define STEDY_ML_KEM_512_PRIVATE_KEY_SIZE 1632
#define STEDY_ML_KEM_512_PUBLIC_KEY_SIZE 800
#define STEDY_ML_KEM_512_CIPHERTEXT_SIZE 768
#define STEDY_ML_KEM_512_SHARED_SECRET_SIZE 32

int stedy_ml_kem_512_generate_key_pair(
    stedy_csprng *csprng,
    uint8_t private_key[STEDY_ML_KEM_512_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_KEM_512_PUBLIC_KEY_SIZE]);

int stedy_ml_kem_512_key_pair(
    const uint8_t seed[STEDY_ML_KEM_512_SEED_SIZE],
    uint8_t private_key[STEDY_ML_KEM_512_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_KEM_512_PUBLIC_KEY_SIZE]);

int stedy_ml_kem_512_public_key(
    const uint8_t private_key[STEDY_ML_KEM_512_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_KEM_512_PUBLIC_KEY_SIZE]);

int stedy_ml_kem_512_encapsulate(
    const uint8_t public_key[STEDY_ML_KEM_512_PUBLIC_KEY_SIZE],
    stedy_csprng *csprng,
    uint8_t shared_secret[STEDY_ML_KEM_512_SHARED_SECRET_SIZE],
    uint8_t ciphertext[STEDY_ML_KEM_512_CIPHERTEXT_SIZE]);

int stedy_ml_kem_512_decapsulate(
    const uint8_t private_key[STEDY_ML_KEM_512_PRIVATE_KEY_SIZE],
    const uint8_t ciphertext[STEDY_ML_KEM_512_CIPHERTEXT_SIZE],
    uint8_t shared_secret[STEDY_ML_KEM_512_SHARED_SECRET_SIZE]);

#define STEDY_ML_KEM_768_SEED_SIZE 64
#define STEDY_ML_KEM_768_PRIVATE_KEY_SIZE 2400
#define STEDY_ML_KEM_768_PUBLIC_KEY_SIZE 1184
#define STEDY_ML_KEM_768_CIPHERTEXT_SIZE 1088
#define STEDY_ML_KEM_768_SHARED_SECRET_SIZE 32

int stedy_ml_kem_768_generate_key_pair(
    stedy_csprng *csprng,
    uint8_t private_key[STEDY_ML_KEM_768_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_KEM_768_PUBLIC_KEY_SIZE]);

int stedy_ml_kem_768_key_pair(
    const uint8_t seed[STEDY_ML_KEM_768_SEED_SIZE],
    uint8_t private_key[STEDY_ML_KEM_768_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_KEM_768_PUBLIC_KEY_SIZE]);

int stedy_ml_kem_768_public_key(
    const uint8_t private_key[STEDY_ML_KEM_768_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_KEM_768_PUBLIC_KEY_SIZE]);

int stedy_ml_kem_768_encapsulate(
    const uint8_t public_key[STEDY_ML_KEM_768_PUBLIC_KEY_SIZE],
    stedy_csprng *csprng,
    uint8_t shared_secret[STEDY_ML_KEM_768_SHARED_SECRET_SIZE],
    uint8_t ciphertext[STEDY_ML_KEM_768_CIPHERTEXT_SIZE]);

int stedy_ml_kem_768_decapsulate(
    const uint8_t private_key[STEDY_ML_KEM_768_PRIVATE_KEY_SIZE],
    const uint8_t ciphertext[STEDY_ML_KEM_768_CIPHERTEXT_SIZE],
    uint8_t shared_secret[STEDY_ML_KEM_768_SHARED_SECRET_SIZE]);

#define STEDY_ML_KEM_1024_SEED_SIZE 64
#define STEDY_ML_KEM_1024_PRIVATE_KEY_SIZE 3168
#define STEDY_ML_KEM_1024_PUBLIC_KEY_SIZE 1568
#define STEDY_ML_KEM_1024_CIPHERTEXT_SIZE 1568
#define STEDY_ML_KEM_1024_SHARED_SECRET_SIZE 32

int stedy_ml_kem_1024_generate_key_pair(
    stedy_csprng *csprng,
    uint8_t private_key[STEDY_ML_KEM_1024_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_KEM_1024_PUBLIC_KEY_SIZE]);

int stedy_ml_kem_1024_key_pair(
    const uint8_t seed[STEDY_ML_KEM_1024_SEED_SIZE],
    uint8_t private_key[STEDY_ML_KEM_1024_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_KEM_1024_PUBLIC_KEY_SIZE]);

int stedy_ml_kem_1024_public_key(
    const uint8_t private_key[STEDY_ML_KEM_1024_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_KEM_1024_PUBLIC_KEY_SIZE]);

int stedy_ml_kem_1024_encapsulate(
    const uint8_t public_key[STEDY_ML_KEM_1024_PUBLIC_KEY_SIZE],
    stedy_csprng *csprng,
    uint8_t shared_secret[STEDY_ML_KEM_1024_SHARED_SECRET_SIZE],
    uint8_t ciphertext[STEDY_ML_KEM_1024_CIPHERTEXT_SIZE]);

int stedy_ml_kem_1024_decapsulate(
    const uint8_t private_key[STEDY_ML_KEM_1024_PRIVATE_KEY_SIZE],
    const uint8_t ciphertext[STEDY_ML_KEM_1024_CIPHERTEXT_SIZE],
    uint8_t shared_secret[STEDY_ML_KEM_1024_SHARED_SECRET_SIZE]);

#define STEDY_X_WING_SEED_SIZE 32
#define STEDY_X_WING_PRIVATE_KEY_SIZE 32
#define STEDY_X_WING_PUBLIC_KEY_SIZE 1216
#define STEDY_X_WING_CIPHERTEXT_SIZE 1120
#define STEDY_X_WING_SHARED_SECRET_SIZE 32

int stedy_x_wing_generate_key_pair(
    stedy_csprng *csprng, uint8_t private_key[STEDY_X_WING_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_X_WING_PUBLIC_KEY_SIZE]);

int stedy_x_wing_key_pair(const uint8_t seed[STEDY_X_WING_SEED_SIZE],
                          uint8_t private_key[STEDY_X_WING_PRIVATE_KEY_SIZE],
                          uint8_t public_key[STEDY_X_WING_PUBLIC_KEY_SIZE]);

int stedy_x_wing_public_key(
    const uint8_t private_key[STEDY_X_WING_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_X_WING_PUBLIC_KEY_SIZE]);

int stedy_x_wing_encapsulate(
    const uint8_t public_key[STEDY_X_WING_PUBLIC_KEY_SIZE],
    stedy_csprng *csprng,
    uint8_t shared_secret[STEDY_X_WING_SHARED_SECRET_SIZE],
    uint8_t ciphertext[STEDY_X_WING_CIPHERTEXT_SIZE]);

int stedy_x_wing_decapsulate(
    const uint8_t private_key[STEDY_X_WING_PRIVATE_KEY_SIZE],
    const uint8_t ciphertext[STEDY_X_WING_CIPHERTEXT_SIZE],
    uint8_t shared_secret[STEDY_X_WING_SHARED_SECRET_SIZE]);

#ifdef __cplusplus
}
#endif

#endif
