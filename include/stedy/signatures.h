#ifndef STEDY_SIGNATURES_H
#define STEDY_SIGNATURES_H

#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "csprngs.h"

#ifdef __cplusplus
extern "C" {
#endif

#define STEDY_ED25519_SEED_SIZE 32
#define STEDY_ED25519_PRIVATE_KEY_SIZE 64
#define STEDY_ED25519_PUBLIC_KEY_SIZE 32
#define STEDY_ED25519_SIGNATURE_SIZE 64

int stedy_ed25519_generate_key_pair(
    stedy_csprng *csprng, uint8_t private_key[STEDY_ED25519_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ED25519_PUBLIC_KEY_SIZE]);

int stedy_ed25519_key_pair(const uint8_t seed[STEDY_ED25519_SEED_SIZE],
                           uint8_t private_key[STEDY_ED25519_PRIVATE_KEY_SIZE],
                           uint8_t public_key[STEDY_ED25519_PUBLIC_KEY_SIZE]);

int stedy_ed25519_public_key(
    const uint8_t private_key[STEDY_ED25519_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ED25519_PUBLIC_KEY_SIZE]);

int stedy_ed25519_sign(
    const uint8_t private_key[STEDY_ED25519_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    uint8_t signature[STEDY_ED25519_SIGNATURE_SIZE]);

int stedy_ed25519_verify(
    const uint8_t public_key[STEDY_ED25519_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    const uint8_t signature[STEDY_ED25519_SIGNATURE_SIZE]);

typedef struct stedy_ed25519ph_state {
  uint64_t opaque[STEDY_ED25519PH_STATE_WORDS];
} stedy_ed25519ph_state;

int stedy_ed25519ph_init(stedy_ed25519ph_state *state);

int stedy_ed25519ph_update(stedy_ed25519ph_state *state, const uint8_t *message,
                           size_t message_size);

int stedy_ed25519ph_sign(
    stedy_ed25519ph_state *state,
    const uint8_t private_key[STEDY_ED25519_PRIVATE_KEY_SIZE],
    const uint8_t *context, size_t context_size,
    uint8_t signature[STEDY_ED25519_SIGNATURE_SIZE]);

int stedy_ed25519ph_verify(
    stedy_ed25519ph_state *state,
    const uint8_t public_key[STEDY_ED25519_PUBLIC_KEY_SIZE],
    const uint8_t *context, size_t context_size,
    const uint8_t signature[STEDY_ED25519_SIGNATURE_SIZE]);

#define STEDY_ED448_SEED_SIZE 57
#define STEDY_ED448_PRIVATE_KEY_SIZE 114
#define STEDY_ED448_PUBLIC_KEY_SIZE 57
#define STEDY_ED448_SIGNATURE_SIZE 114

int stedy_ed448_generate_key_pair(
    stedy_csprng *csprng, uint8_t private_key[STEDY_ED448_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ED448_PUBLIC_KEY_SIZE]);

int stedy_ed448_key_pair(const uint8_t seed[STEDY_ED448_SEED_SIZE],
                         uint8_t private_key[STEDY_ED448_PRIVATE_KEY_SIZE],
                         uint8_t public_key[STEDY_ED448_PUBLIC_KEY_SIZE]);

int stedy_ed448_public_key(
    const uint8_t private_key[STEDY_ED448_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ED448_PUBLIC_KEY_SIZE]);

int stedy_ed448_sign(const uint8_t private_key[STEDY_ED448_PRIVATE_KEY_SIZE],
                     const uint8_t *message, size_t message_size,
                     uint8_t signature[STEDY_ED448_SIGNATURE_SIZE]);

int stedy_ed448_verify(const uint8_t public_key[STEDY_ED448_PUBLIC_KEY_SIZE],
                       const uint8_t *message, size_t message_size,
                       const uint8_t signature[STEDY_ED448_SIGNATURE_SIZE]);

typedef struct stedy_ed448ph_state {
  uint64_t opaque[STEDY_ED448PH_STATE_WORDS];
} stedy_ed448ph_state;

int stedy_ed448ph_init(stedy_ed448ph_state *state);

int stedy_ed448ph_update(stedy_ed448ph_state *state, const uint8_t *message,
                         size_t message_size);

int stedy_ed448ph_sign(stedy_ed448ph_state *state,
                       const uint8_t private_key[STEDY_ED448_PRIVATE_KEY_SIZE],
                       const uint8_t *context, size_t context_size,
                       uint8_t signature[STEDY_ED448_SIGNATURE_SIZE]);

int stedy_ed448ph_verify(stedy_ed448ph_state *state,
                         const uint8_t public_key[STEDY_ED448_PUBLIC_KEY_SIZE],
                         const uint8_t *context, size_t context_size,
                         const uint8_t signature[STEDY_ED448_SIGNATURE_SIZE]);

#define STEDY_ECDSA_P256_PRIVATE_KEY_SIZE 32
#define STEDY_ECDSA_P256_PUBLIC_KEY_SIZE 33
#define STEDY_ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_SIZE 65
#define STEDY_ECDSA_P256_SIGNATURE_SIZE 64

int stedy_ecdsa_p256_generate_key_pair(
    stedy_csprng *csprng,
    uint8_t private_key[STEDY_ECDSA_P256_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDSA_P256_PUBLIC_KEY_SIZE]);

int stedy_ecdsa_p256_public_key(
    const uint8_t private_key[STEDY_ECDSA_P256_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDSA_P256_PUBLIC_KEY_SIZE]);

int stedy_ecdsa_p256_sign(
    const uint8_t private_key[STEDY_ECDSA_P256_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    uint8_t signature[STEDY_ECDSA_P256_SIGNATURE_SIZE]);

int stedy_ecdsa_p256_verify(
    const uint8_t public_key[STEDY_ECDSA_P256_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    const uint8_t signature[STEDY_ECDSA_P256_SIGNATURE_SIZE]);

int stedy_ecdsa_p256_compress_public_key(
    const uint8_t uncompressed[STEDY_ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_SIZE],
    uint8_t public_key[STEDY_ECDSA_P256_PUBLIC_KEY_SIZE]);

int stedy_ecdsa_p256_decompress_public_key(
    const uint8_t public_key[STEDY_ECDSA_P256_PUBLIC_KEY_SIZE],
    uint8_t uncompressed[STEDY_ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_SIZE]);

#define STEDY_ECDSA_P384_PRIVATE_KEY_SIZE 48
#define STEDY_ECDSA_P384_PUBLIC_KEY_SIZE 49
#define STEDY_ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_SIZE 97
#define STEDY_ECDSA_P384_SIGNATURE_SIZE 96

int stedy_ecdsa_p384_generate_key_pair(
    stedy_csprng *csprng,
    uint8_t private_key[STEDY_ECDSA_P384_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDSA_P384_PUBLIC_KEY_SIZE]);

int stedy_ecdsa_p384_public_key(
    const uint8_t private_key[STEDY_ECDSA_P384_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDSA_P384_PUBLIC_KEY_SIZE]);

int stedy_ecdsa_p384_sign(
    const uint8_t private_key[STEDY_ECDSA_P384_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    uint8_t signature[STEDY_ECDSA_P384_SIGNATURE_SIZE]);

int stedy_ecdsa_p384_verify(
    const uint8_t public_key[STEDY_ECDSA_P384_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    const uint8_t signature[STEDY_ECDSA_P384_SIGNATURE_SIZE]);

int stedy_ecdsa_p384_compress_public_key(
    const uint8_t uncompressed[STEDY_ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_SIZE],
    uint8_t public_key[STEDY_ECDSA_P384_PUBLIC_KEY_SIZE]);

int stedy_ecdsa_p384_decompress_public_key(
    const uint8_t public_key[STEDY_ECDSA_P384_PUBLIC_KEY_SIZE],
    uint8_t uncompressed[STEDY_ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_SIZE]);

#define STEDY_ECDSA_P521_PRIVATE_KEY_SIZE 66
#define STEDY_ECDSA_P521_PUBLIC_KEY_SIZE 67
#define STEDY_ECDSA_P521_UNCOMPRESSED_PUBLIC_KEY_SIZE 133
#define STEDY_ECDSA_P521_SIGNATURE_SIZE 132

int stedy_ecdsa_p521_generate_key_pair(
    stedy_csprng *csprng,
    uint8_t private_key[STEDY_ECDSA_P521_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDSA_P521_PUBLIC_KEY_SIZE]);

int stedy_ecdsa_p521_public_key(
    const uint8_t private_key[STEDY_ECDSA_P521_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDSA_P521_PUBLIC_KEY_SIZE]);

int stedy_ecdsa_p521_sign(
    const uint8_t private_key[STEDY_ECDSA_P521_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    uint8_t signature[STEDY_ECDSA_P521_SIGNATURE_SIZE]);

int stedy_ecdsa_p521_verify(
    const uint8_t public_key[STEDY_ECDSA_P521_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    const uint8_t signature[STEDY_ECDSA_P521_SIGNATURE_SIZE]);

int stedy_ecdsa_p521_compress_public_key(
    const uint8_t uncompressed[STEDY_ECDSA_P521_UNCOMPRESSED_PUBLIC_KEY_SIZE],
    uint8_t public_key[STEDY_ECDSA_P521_PUBLIC_KEY_SIZE]);

int stedy_ecdsa_p521_decompress_public_key(
    const uint8_t public_key[STEDY_ECDSA_P521_PUBLIC_KEY_SIZE],
    uint8_t uncompressed[STEDY_ECDSA_P521_UNCOMPRESSED_PUBLIC_KEY_SIZE]);

#define STEDY_ML_DSA_44_SEED_SIZE 32
#define STEDY_ML_DSA_44_PRIVATE_KEY_SIZE 2560
#define STEDY_ML_DSA_44_PUBLIC_KEY_SIZE 1312
#define STEDY_ML_DSA_44_SIGNATURE_SIZE 2420

int stedy_ml_dsa_44_generate_key_pair(
    stedy_csprng *csprng, uint8_t private_key[STEDY_ML_DSA_44_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_DSA_44_PUBLIC_KEY_SIZE]);

int stedy_ml_dsa_44_key_pair(
    const uint8_t seed[STEDY_ML_DSA_44_SEED_SIZE],
    uint8_t private_key[STEDY_ML_DSA_44_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_DSA_44_PUBLIC_KEY_SIZE]);

int stedy_ml_dsa_44_public_key(
    const uint8_t private_key[STEDY_ML_DSA_44_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_DSA_44_PUBLIC_KEY_SIZE]);

int stedy_ml_dsa_44_sign(
    const uint8_t private_key[STEDY_ML_DSA_44_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size, stedy_csprng *csprng,
    uint8_t signature[STEDY_ML_DSA_44_SIGNATURE_SIZE]);

int stedy_ml_dsa_44_sign_deterministic(
    const uint8_t private_key[STEDY_ML_DSA_44_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    uint8_t signature[STEDY_ML_DSA_44_SIGNATURE_SIZE]);

int stedy_ml_dsa_44_sign_with_context(
    const uint8_t private_key[STEDY_ML_DSA_44_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size, const uint8_t *context,
    size_t context_size, stedy_csprng *csprng,
    uint8_t signature[STEDY_ML_DSA_44_SIGNATURE_SIZE]);

int stedy_ml_dsa_44_sign_deterministic_with_context(
    const uint8_t private_key[STEDY_ML_DSA_44_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size, const uint8_t *context,
    size_t context_size, uint8_t signature[STEDY_ML_DSA_44_SIGNATURE_SIZE]);

int stedy_ml_dsa_44_verify(
    const uint8_t public_key[STEDY_ML_DSA_44_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    const uint8_t signature[STEDY_ML_DSA_44_SIGNATURE_SIZE]);

int stedy_ml_dsa_44_verify_with_context(
    const uint8_t public_key[STEDY_ML_DSA_44_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size, const uint8_t *context,
    size_t context_size,
    const uint8_t signature[STEDY_ML_DSA_44_SIGNATURE_SIZE]);

#define STEDY_ML_DSA_65_SEED_SIZE 32
#define STEDY_ML_DSA_65_PRIVATE_KEY_SIZE 4032
#define STEDY_ML_DSA_65_PUBLIC_KEY_SIZE 1952
#define STEDY_ML_DSA_65_SIGNATURE_SIZE 3309

int stedy_ml_dsa_65_generate_key_pair(
    stedy_csprng *csprng, uint8_t private_key[STEDY_ML_DSA_65_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_DSA_65_PUBLIC_KEY_SIZE]);

int stedy_ml_dsa_65_key_pair(
    const uint8_t seed[STEDY_ML_DSA_65_SEED_SIZE],
    uint8_t private_key[STEDY_ML_DSA_65_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_DSA_65_PUBLIC_KEY_SIZE]);

int stedy_ml_dsa_65_public_key(
    const uint8_t private_key[STEDY_ML_DSA_65_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_DSA_65_PUBLIC_KEY_SIZE]);

int stedy_ml_dsa_65_sign(
    const uint8_t private_key[STEDY_ML_DSA_65_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size, stedy_csprng *csprng,
    uint8_t signature[STEDY_ML_DSA_65_SIGNATURE_SIZE]);

int stedy_ml_dsa_65_sign_deterministic(
    const uint8_t private_key[STEDY_ML_DSA_65_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    uint8_t signature[STEDY_ML_DSA_65_SIGNATURE_SIZE]);

int stedy_ml_dsa_65_sign_with_context(
    const uint8_t private_key[STEDY_ML_DSA_65_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size, const uint8_t *context,
    size_t context_size, stedy_csprng *csprng,
    uint8_t signature[STEDY_ML_DSA_65_SIGNATURE_SIZE]);

int stedy_ml_dsa_65_sign_deterministic_with_context(
    const uint8_t private_key[STEDY_ML_DSA_65_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size, const uint8_t *context,
    size_t context_size, uint8_t signature[STEDY_ML_DSA_65_SIGNATURE_SIZE]);

int stedy_ml_dsa_65_verify(
    const uint8_t public_key[STEDY_ML_DSA_65_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    const uint8_t signature[STEDY_ML_DSA_65_SIGNATURE_SIZE]);

int stedy_ml_dsa_65_verify_with_context(
    const uint8_t public_key[STEDY_ML_DSA_65_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size, const uint8_t *context,
    size_t context_size,
    const uint8_t signature[STEDY_ML_DSA_65_SIGNATURE_SIZE]);

#define STEDY_ML_DSA_87_SEED_SIZE 32
#define STEDY_ML_DSA_87_PRIVATE_KEY_SIZE 4896
#define STEDY_ML_DSA_87_PUBLIC_KEY_SIZE 2592
#define STEDY_ML_DSA_87_SIGNATURE_SIZE 4627

int stedy_ml_dsa_87_generate_key_pair(
    stedy_csprng *csprng, uint8_t private_key[STEDY_ML_DSA_87_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_DSA_87_PUBLIC_KEY_SIZE]);

int stedy_ml_dsa_87_key_pair(
    const uint8_t seed[STEDY_ML_DSA_87_SEED_SIZE],
    uint8_t private_key[STEDY_ML_DSA_87_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_DSA_87_PUBLIC_KEY_SIZE]);

int stedy_ml_dsa_87_public_key(
    const uint8_t private_key[STEDY_ML_DSA_87_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ML_DSA_87_PUBLIC_KEY_SIZE]);

int stedy_ml_dsa_87_sign(
    const uint8_t private_key[STEDY_ML_DSA_87_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size, stedy_csprng *csprng,
    uint8_t signature[STEDY_ML_DSA_87_SIGNATURE_SIZE]);

int stedy_ml_dsa_87_sign_deterministic(
    const uint8_t private_key[STEDY_ML_DSA_87_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    uint8_t signature[STEDY_ML_DSA_87_SIGNATURE_SIZE]);

int stedy_ml_dsa_87_sign_with_context(
    const uint8_t private_key[STEDY_ML_DSA_87_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size, const uint8_t *context,
    size_t context_size, stedy_csprng *csprng,
    uint8_t signature[STEDY_ML_DSA_87_SIGNATURE_SIZE]);

int stedy_ml_dsa_87_sign_deterministic_with_context(
    const uint8_t private_key[STEDY_ML_DSA_87_PRIVATE_KEY_SIZE],
    const uint8_t *message, size_t message_size, const uint8_t *context,
    size_t context_size, uint8_t signature[STEDY_ML_DSA_87_SIGNATURE_SIZE]);

int stedy_ml_dsa_87_verify(
    const uint8_t public_key[STEDY_ML_DSA_87_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size,
    const uint8_t signature[STEDY_ML_DSA_87_SIGNATURE_SIZE]);

int stedy_ml_dsa_87_verify_with_context(
    const uint8_t public_key[STEDY_ML_DSA_87_PUBLIC_KEY_SIZE],
    const uint8_t *message, size_t message_size, const uint8_t *context,
    size_t context_size,
    const uint8_t signature[STEDY_ML_DSA_87_SIGNATURE_SIZE]);

#ifdef STEDY_HAZMAT

#define STEDY_ML_DSA_44_MU_SIZE 64

int stedy_ml_dsa_44_sign_external_mu(
    const uint8_t private_key[STEDY_ML_DSA_44_PRIVATE_KEY_SIZE],
    const uint8_t mu[STEDY_ML_DSA_44_MU_SIZE], stedy_csprng *csprng,
    uint8_t signature[STEDY_ML_DSA_44_SIGNATURE_SIZE]);

int stedy_ml_dsa_44_sign_deterministic_external_mu(
    const uint8_t private_key[STEDY_ML_DSA_44_PRIVATE_KEY_SIZE],
    const uint8_t mu[STEDY_ML_DSA_44_MU_SIZE],
    uint8_t signature[STEDY_ML_DSA_44_SIGNATURE_SIZE]);

#define STEDY_ML_DSA_65_MU_SIZE 64

int stedy_ml_dsa_65_sign_external_mu(
    const uint8_t private_key[STEDY_ML_DSA_65_PRIVATE_KEY_SIZE],
    const uint8_t mu[STEDY_ML_DSA_65_MU_SIZE], stedy_csprng *csprng,
    uint8_t signature[STEDY_ML_DSA_65_SIGNATURE_SIZE]);

int stedy_ml_dsa_65_sign_deterministic_external_mu(
    const uint8_t private_key[STEDY_ML_DSA_65_PRIVATE_KEY_SIZE],
    const uint8_t mu[STEDY_ML_DSA_65_MU_SIZE],
    uint8_t signature[STEDY_ML_DSA_65_SIGNATURE_SIZE]);

#define STEDY_ML_DSA_87_MU_SIZE 64

int stedy_ml_dsa_87_sign_external_mu(
    const uint8_t private_key[STEDY_ML_DSA_87_PRIVATE_KEY_SIZE],
    const uint8_t mu[STEDY_ML_DSA_87_MU_SIZE], stedy_csprng *csprng,
    uint8_t signature[STEDY_ML_DSA_87_SIGNATURE_SIZE]);

int stedy_ml_dsa_87_sign_deterministic_external_mu(
    const uint8_t private_key[STEDY_ML_DSA_87_PRIVATE_KEY_SIZE],
    const uint8_t mu[STEDY_ML_DSA_87_MU_SIZE],
    uint8_t signature[STEDY_ML_DSA_87_SIGNATURE_SIZE]);

#endif

#ifdef __cplusplus
}
#endif

#endif
