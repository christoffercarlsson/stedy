#undef NDEBUG

#include "secret.h"

#include <stedy/csprngs.h>
#include <stedy/error.h>
#include <stedy/hashes.h>
#include <stedy/memory.h>
#include <stedy/signatures.h>

#include <assert.h>
#include <stdint.h>
#include <string.h>

static const uint8_t message[3] = {0x61, 0x62, 0x63};

static const uint8_t context[3] = {0x63, 0x74, 0x78};

static stedy_csprng csprng;

static void test_ed25519(void) {
  uint8_t seed[STEDY_ED25519_SEED_SIZE];
  uint8_t private_key[STEDY_ED25519_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_ED25519_PUBLIC_KEY_SIZE];
  uint8_t other_public_key[STEDY_ED25519_PUBLIC_KEY_SIZE];
  uint8_t signature[STEDY_ED25519_SIGNATURE_SIZE];
  stedy_ed25519ph_state state;
  assert(stedy_ed25519_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ed25519_public_key(private_key, other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ed25519_sign(private_key, message, sizeof message, signature) ==
         STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ed25519_verify(public_key, message, sizeof message, signature) ==
         STEDY_OK);
  memset(seed, 7, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_ed25519_key_pair(seed, private_key, public_key) == STEDY_OK);
  assert(stedy_ed25519ph_init(&state) == STEDY_OK);
  assert(stedy_ed25519ph_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_ed25519ph_sign(&state, private_key, context, sizeof context,
                              signature) == STEDY_OK);
  assert(stedy_ed25519ph_init(&state) == STEDY_OK);
  assert(stedy_ed25519ph_update(&state, message, sizeof message) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ed25519ph_verify(&state, public_key, context, sizeof context,
                                signature) == STEDY_OK);
}

static void test_ed448(void) {
  uint8_t seed[STEDY_ED448_SEED_SIZE];
  uint8_t private_key[STEDY_ED448_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_ED448_PUBLIC_KEY_SIZE];
  uint8_t other_public_key[STEDY_ED448_PUBLIC_KEY_SIZE];
  uint8_t signature[STEDY_ED448_SIGNATURE_SIZE];
  stedy_ed448ph_state state;
  assert(stedy_ed448_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ed448_public_key(private_key, other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ed448_sign(private_key, message, sizeof message, signature) ==
         STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ed448_verify(public_key, message, sizeof message, signature) ==
         STEDY_OK);
  memset(seed, 7, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_ed448_key_pair(seed, private_key, public_key) == STEDY_OK);
  assert(stedy_ed448ph_init(&state) == STEDY_OK);
  assert(stedy_ed448ph_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_ed448ph_sign(&state, private_key, context, sizeof context,
                            signature) == STEDY_OK);
  assert(stedy_ed448ph_init(&state) == STEDY_OK);
  assert(stedy_ed448ph_update(&state, message, sizeof message) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ed448ph_verify(&state, public_key, context, sizeof context,
                              signature) == STEDY_OK);
}

static void test_ecdsa_p256(void) {
  uint8_t private_key[STEDY_ECDSA_P256_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_ECDSA_P256_PUBLIC_KEY_SIZE];
  uint8_t other_public_key[STEDY_ECDSA_P256_PUBLIC_KEY_SIZE];
  uint8_t uncompressed[STEDY_ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_SIZE];
  uint8_t signature[STEDY_ECDSA_P256_SIGNATURE_SIZE];
  assert(stedy_ecdsa_p256_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ecdsa_p256_public_key(private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ecdsa_p256_sign(private_key, message, sizeof message,
                               signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ecdsa_p256_verify(public_key, message, sizeof message,
                                 signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  assert(stedy_ecdsa_p256_decompress_public_key(public_key, uncompressed) ==
         STEDY_OK);
  assert(uncompressed[0] == 4);
  memset(other_public_key, 0, sizeof other_public_key);
  assert(stedy_ecdsa_p256_compress_public_key(uncompressed, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
}

static void test_ecdsa_p384(void) {
  uint8_t private_key[STEDY_ECDSA_P384_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_ECDSA_P384_PUBLIC_KEY_SIZE];
  uint8_t other_public_key[STEDY_ECDSA_P384_PUBLIC_KEY_SIZE];
  uint8_t uncompressed[STEDY_ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_SIZE];
  uint8_t signature[STEDY_ECDSA_P384_SIGNATURE_SIZE];
  assert(stedy_ecdsa_p384_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ecdsa_p384_public_key(private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ecdsa_p384_sign(private_key, message, sizeof message,
                               signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ecdsa_p384_verify(public_key, message, sizeof message,
                                 signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  assert(stedy_ecdsa_p384_decompress_public_key(public_key, uncompressed) ==
         STEDY_OK);
  assert(uncompressed[0] == 4);
  memset(other_public_key, 0, sizeof other_public_key);
  assert(stedy_ecdsa_p384_compress_public_key(uncompressed, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
}

static void test_ecdsa_p521(void) {
  uint8_t private_key[STEDY_ECDSA_P521_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_ECDSA_P521_PUBLIC_KEY_SIZE];
  uint8_t other_public_key[STEDY_ECDSA_P521_PUBLIC_KEY_SIZE];
  uint8_t uncompressed[STEDY_ECDSA_P521_UNCOMPRESSED_PUBLIC_KEY_SIZE];
  uint8_t signature[STEDY_ECDSA_P521_SIGNATURE_SIZE];
  assert(stedy_ecdsa_p521_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ecdsa_p521_public_key(private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ecdsa_p521_sign(private_key, message, sizeof message,
                               signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ecdsa_p521_verify(public_key, message, sizeof message,
                                 signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  assert(stedy_ecdsa_p521_decompress_public_key(public_key, uncompressed) ==
         STEDY_OK);
  assert(uncompressed[0] == 4);
  memset(other_public_key, 0, sizeof other_public_key);
  assert(stedy_ecdsa_p521_compress_public_key(uncompressed, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
}

static void test_ml_dsa_44(void) {
  static uint8_t seed[STEDY_ML_DSA_44_SEED_SIZE];
  static uint8_t private_key[STEDY_ML_DSA_44_PRIVATE_KEY_SIZE];
  static uint8_t public_key[STEDY_ML_DSA_44_PUBLIC_KEY_SIZE];
  static uint8_t other_private_key[STEDY_ML_DSA_44_PRIVATE_KEY_SIZE];
  static uint8_t other_public_key[STEDY_ML_DSA_44_PUBLIC_KEY_SIZE];
  static uint8_t signature[STEDY_ML_DSA_44_SIGNATURE_SIZE];
  static uint8_t other_signature[STEDY_ML_DSA_44_SIGNATURE_SIZE];
  assert(stedy_ml_dsa_44_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ml_dsa_44_public_key(private_key, other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ml_dsa_44_sign(private_key, message, sizeof message, &csprng,
                              signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_44_verify(public_key, message, sizeof message,
                                signature) == STEDY_OK);
  assert(stedy_ml_dsa_44_sign_with_context(private_key, message, sizeof message,
                                           context, sizeof context, &csprng,
                                           signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_44_verify_with_context(
             public_key, message, sizeof message, context, sizeof context,
             signature) == STEDY_OK);
  assert(stedy_ml_dsa_44_sign_deterministic(
             private_key, message, sizeof message, signature) == STEDY_OK);
  assert(stedy_ml_dsa_44_sign_deterministic(private_key, message,
                                            sizeof message,
                                            other_signature) == STEDY_OK);
  assert(stedy_ct_eq(signature, sizeof signature, other_signature,
                     sizeof signature));
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_44_verify(public_key, message, sizeof message,
                                signature) == STEDY_OK);
  assert(stedy_ml_dsa_44_sign_deterministic_with_context(
             private_key, message, sizeof message, context, sizeof context,
             signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_44_verify_with_context(
             public_key, message, sizeof message, context, sizeof context,
             signature) == STEDY_OK);
  memset(seed, 7, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_ml_dsa_44_key_pair(seed, private_key, public_key) == STEDY_OK);
  assert(stedy_ml_dsa_44_key_pair(seed, other_private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(private_key, sizeof private_key, other_private_key,
                     sizeof private_key));
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
#ifdef STEDY_HAZMAT
  {
    static const uint8_t prefix[2] = {0, 0};
    uint8_t tr[64];
    uint8_t mu[STEDY_ML_DSA_44_MU_SIZE];
    stedy_shake256_state state;
    assert(stedy_shake256(public_key, sizeof public_key, tr, sizeof tr) ==
           STEDY_OK);
    assert(stedy_shake256_init(&state) == STEDY_OK);
    assert(stedy_shake256_update(&state, tr, sizeof tr) == STEDY_OK);
    assert(stedy_shake256_update(&state, prefix, sizeof prefix) == STEDY_OK);
    assert(stedy_shake256_update(&state, message, sizeof message) == STEDY_OK);
    assert(stedy_shake256_finalize(&state, mu, sizeof mu) == STEDY_OK);
    assert(stedy_ml_dsa_44_sign_deterministic(
               private_key, message, sizeof message, signature) == STEDY_OK);
    assert(stedy_ml_dsa_44_sign_deterministic_external_mu(
               private_key, mu, other_signature) == STEDY_OK);
    assert(stedy_ct_eq(signature, sizeof signature, other_signature,
                       sizeof signature));
    assert(stedy_ml_dsa_44_sign_external_mu(private_key, mu, &csprng,
                                            signature) == STEDY_OK);
    assert(!stedy_ct_eq(signature, sizeof signature, other_signature,
                        sizeof signature));
    PUBLIC(public_key, sizeof public_key);
    PUBLIC(signature, sizeof signature);
    assert(stedy_ml_dsa_44_verify(public_key, message, sizeof message,
                                  signature) == STEDY_OK);
  }
#endif
}

static void test_ml_dsa_65(void) {
  static uint8_t seed[STEDY_ML_DSA_65_SEED_SIZE];
  static uint8_t private_key[STEDY_ML_DSA_65_PRIVATE_KEY_SIZE];
  static uint8_t public_key[STEDY_ML_DSA_65_PUBLIC_KEY_SIZE];
  static uint8_t other_private_key[STEDY_ML_DSA_65_PRIVATE_KEY_SIZE];
  static uint8_t other_public_key[STEDY_ML_DSA_65_PUBLIC_KEY_SIZE];
  static uint8_t signature[STEDY_ML_DSA_65_SIGNATURE_SIZE];
  static uint8_t other_signature[STEDY_ML_DSA_65_SIGNATURE_SIZE];
  assert(stedy_ml_dsa_65_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ml_dsa_65_public_key(private_key, other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ml_dsa_65_sign(private_key, message, sizeof message, &csprng,
                              signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_65_verify(public_key, message, sizeof message,
                                signature) == STEDY_OK);
  assert(stedy_ml_dsa_65_sign_with_context(private_key, message, sizeof message,
                                           context, sizeof context, &csprng,
                                           signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_65_verify_with_context(
             public_key, message, sizeof message, context, sizeof context,
             signature) == STEDY_OK);
  assert(stedy_ml_dsa_65_sign_deterministic(
             private_key, message, sizeof message, signature) == STEDY_OK);
  assert(stedy_ml_dsa_65_sign_deterministic(private_key, message,
                                            sizeof message,
                                            other_signature) == STEDY_OK);
  assert(stedy_ct_eq(signature, sizeof signature, other_signature,
                     sizeof signature));
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_65_verify(public_key, message, sizeof message,
                                signature) == STEDY_OK);
  assert(stedy_ml_dsa_65_sign_deterministic_with_context(
             private_key, message, sizeof message, context, sizeof context,
             signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_65_verify_with_context(
             public_key, message, sizeof message, context, sizeof context,
             signature) == STEDY_OK);
  memset(seed, 7, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_ml_dsa_65_key_pair(seed, private_key, public_key) == STEDY_OK);
  assert(stedy_ml_dsa_65_key_pair(seed, other_private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(private_key, sizeof private_key, other_private_key,
                     sizeof private_key));
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
#ifdef STEDY_HAZMAT
  {
    static const uint8_t prefix[2] = {0, 0};
    uint8_t tr[64];
    uint8_t mu[STEDY_ML_DSA_65_MU_SIZE];
    stedy_shake256_state state;
    assert(stedy_shake256(public_key, sizeof public_key, tr, sizeof tr) ==
           STEDY_OK);
    assert(stedy_shake256_init(&state) == STEDY_OK);
    assert(stedy_shake256_update(&state, tr, sizeof tr) == STEDY_OK);
    assert(stedy_shake256_update(&state, prefix, sizeof prefix) == STEDY_OK);
    assert(stedy_shake256_update(&state, message, sizeof message) == STEDY_OK);
    assert(stedy_shake256_finalize(&state, mu, sizeof mu) == STEDY_OK);
    assert(stedy_ml_dsa_65_sign_deterministic(
               private_key, message, sizeof message, signature) == STEDY_OK);
    assert(stedy_ml_dsa_65_sign_deterministic_external_mu(
               private_key, mu, other_signature) == STEDY_OK);
    assert(stedy_ct_eq(signature, sizeof signature, other_signature,
                       sizeof signature));
    assert(stedy_ml_dsa_65_sign_external_mu(private_key, mu, &csprng,
                                            signature) == STEDY_OK);
    assert(!stedy_ct_eq(signature, sizeof signature, other_signature,
                        sizeof signature));
    PUBLIC(public_key, sizeof public_key);
    PUBLIC(signature, sizeof signature);
    assert(stedy_ml_dsa_65_verify(public_key, message, sizeof message,
                                  signature) == STEDY_OK);
  }
#endif
}

static void test_ml_dsa_87(void) {
  static uint8_t seed[STEDY_ML_DSA_87_SEED_SIZE];
  static uint8_t private_key[STEDY_ML_DSA_87_PRIVATE_KEY_SIZE];
  static uint8_t public_key[STEDY_ML_DSA_87_PUBLIC_KEY_SIZE];
  static uint8_t other_private_key[STEDY_ML_DSA_87_PRIVATE_KEY_SIZE];
  static uint8_t other_public_key[STEDY_ML_DSA_87_PUBLIC_KEY_SIZE];
  static uint8_t signature[STEDY_ML_DSA_87_SIGNATURE_SIZE];
  static uint8_t other_signature[STEDY_ML_DSA_87_SIGNATURE_SIZE];
  assert(stedy_ml_dsa_87_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ml_dsa_87_public_key(private_key, other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ml_dsa_87_sign(private_key, message, sizeof message, &csprng,
                              signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_87_verify(public_key, message, sizeof message,
                                signature) == STEDY_OK);
  assert(stedy_ml_dsa_87_sign_with_context(private_key, message, sizeof message,
                                           context, sizeof context, &csprng,
                                           signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_87_verify_with_context(
             public_key, message, sizeof message, context, sizeof context,
             signature) == STEDY_OK);
  assert(stedy_ml_dsa_87_sign_deterministic(
             private_key, message, sizeof message, signature) == STEDY_OK);
  assert(stedy_ml_dsa_87_sign_deterministic(private_key, message,
                                            sizeof message,
                                            other_signature) == STEDY_OK);
  assert(stedy_ct_eq(signature, sizeof signature, other_signature,
                     sizeof signature));
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_87_verify(public_key, message, sizeof message,
                                signature) == STEDY_OK);
  assert(stedy_ml_dsa_87_sign_deterministic_with_context(
             private_key, message, sizeof message, context, sizeof context,
             signature) == STEDY_OK);
  PUBLIC(public_key, sizeof public_key);
  PUBLIC(signature, sizeof signature);
  assert(stedy_ml_dsa_87_verify_with_context(
             public_key, message, sizeof message, context, sizeof context,
             signature) == STEDY_OK);
  memset(seed, 7, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_ml_dsa_87_key_pair(seed, private_key, public_key) == STEDY_OK);
  assert(stedy_ml_dsa_87_key_pair(seed, other_private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(private_key, sizeof private_key, other_private_key,
                     sizeof private_key));
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
#ifdef STEDY_HAZMAT
  {
    static const uint8_t prefix[2] = {0, 0};
    uint8_t tr[64];
    uint8_t mu[STEDY_ML_DSA_87_MU_SIZE];
    stedy_shake256_state state;
    assert(stedy_shake256(public_key, sizeof public_key, tr, sizeof tr) ==
           STEDY_OK);
    assert(stedy_shake256_init(&state) == STEDY_OK);
    assert(stedy_shake256_update(&state, tr, sizeof tr) == STEDY_OK);
    assert(stedy_shake256_update(&state, prefix, sizeof prefix) == STEDY_OK);
    assert(stedy_shake256_update(&state, message, sizeof message) == STEDY_OK);
    assert(stedy_shake256_finalize(&state, mu, sizeof mu) == STEDY_OK);
    assert(stedy_ml_dsa_87_sign_deterministic(
               private_key, message, sizeof message, signature) == STEDY_OK);
    assert(stedy_ml_dsa_87_sign_deterministic_external_mu(
               private_key, mu, other_signature) == STEDY_OK);
    assert(stedy_ct_eq(signature, sizeof signature, other_signature,
                       sizeof signature));
    assert(stedy_ml_dsa_87_sign_external_mu(private_key, mu, &csprng,
                                            signature) == STEDY_OK);
    assert(!stedy_ct_eq(signature, sizeof signature, other_signature,
                        sizeof signature));
    PUBLIC(public_key, sizeof public_key);
    PUBLIC(signature, sizeof signature);
    assert(stedy_ml_dsa_87_verify(public_key, message, sizeof message,
                                  signature) == STEDY_OK);
  }
#endif
}

int main(void) {
  uint8_t seed[STEDY_CSPRNG_SEED_SIZE];
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_csprng_from(seed, &csprng) == STEDY_OK);
  test_ed25519();
  test_ed448();
  test_ecdsa_p256();
  test_ecdsa_p384();
  test_ecdsa_p521();
  test_ml_dsa_44();
  test_ml_dsa_65();
  test_ml_dsa_87();
  stedy_wipe(&csprng, sizeof csprng);
  return 0;
}
