#undef NDEBUG

#include "secret.h"

#include <stedy/csprngs.h>
#include <stedy/error.h>
#include <stedy/kems.h>
#include <stedy/memory.h>

#include <assert.h>
#include <stdint.h>
#include <string.h>

static stedy_csprng csprng;

static void test_ml_kem_512(void) {
  static uint8_t seed[STEDY_ML_KEM_512_SEED_SIZE];
  static uint8_t private_key[STEDY_ML_KEM_512_PRIVATE_KEY_SIZE];
  static uint8_t public_key[STEDY_ML_KEM_512_PUBLIC_KEY_SIZE];
  static uint8_t other_private_key[STEDY_ML_KEM_512_PRIVATE_KEY_SIZE];
  static uint8_t other_public_key[STEDY_ML_KEM_512_PUBLIC_KEY_SIZE];
  static uint8_t ciphertext[STEDY_ML_KEM_512_CIPHERTEXT_SIZE];
  uint8_t shared_secret[STEDY_ML_KEM_512_SHARED_SECRET_SIZE];
  uint8_t other_shared_secret[STEDY_ML_KEM_512_SHARED_SECRET_SIZE];
  assert(stedy_ml_kem_512_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ml_kem_512_public_key(private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ml_kem_512_encapsulate(public_key, &csprng, shared_secret,
                                      ciphertext) == STEDY_OK);
  assert(stedy_ml_kem_512_decapsulate(private_key, ciphertext,
                                      other_shared_secret) == STEDY_OK);
  assert(stedy_ct_eq(shared_secret, sizeof shared_secret, other_shared_secret,
                     sizeof shared_secret));
  memset(seed, 7, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_ml_kem_512_key_pair(seed, private_key, public_key) == STEDY_OK);
  assert(stedy_ml_kem_512_key_pair(seed, other_private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(private_key, sizeof private_key, other_private_key,
                     sizeof private_key));
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
}

static void test_ml_kem_768(void) {
  static uint8_t seed[STEDY_ML_KEM_768_SEED_SIZE];
  static uint8_t private_key[STEDY_ML_KEM_768_PRIVATE_KEY_SIZE];
  static uint8_t public_key[STEDY_ML_KEM_768_PUBLIC_KEY_SIZE];
  static uint8_t other_private_key[STEDY_ML_KEM_768_PRIVATE_KEY_SIZE];
  static uint8_t other_public_key[STEDY_ML_KEM_768_PUBLIC_KEY_SIZE];
  static uint8_t ciphertext[STEDY_ML_KEM_768_CIPHERTEXT_SIZE];
  uint8_t shared_secret[STEDY_ML_KEM_768_SHARED_SECRET_SIZE];
  uint8_t other_shared_secret[STEDY_ML_KEM_768_SHARED_SECRET_SIZE];
  assert(stedy_ml_kem_768_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ml_kem_768_public_key(private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ml_kem_768_encapsulate(public_key, &csprng, shared_secret,
                                      ciphertext) == STEDY_OK);
  assert(stedy_ml_kem_768_decapsulate(private_key, ciphertext,
                                      other_shared_secret) == STEDY_OK);
  assert(stedy_ct_eq(shared_secret, sizeof shared_secret, other_shared_secret,
                     sizeof shared_secret));
  memset(seed, 7, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_ml_kem_768_key_pair(seed, private_key, public_key) == STEDY_OK);
  assert(stedy_ml_kem_768_key_pair(seed, other_private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(private_key, sizeof private_key, other_private_key,
                     sizeof private_key));
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
}

static void test_ml_kem_1024(void) {
  static uint8_t seed[STEDY_ML_KEM_1024_SEED_SIZE];
  static uint8_t private_key[STEDY_ML_KEM_1024_PRIVATE_KEY_SIZE];
  static uint8_t public_key[STEDY_ML_KEM_1024_PUBLIC_KEY_SIZE];
  static uint8_t other_private_key[STEDY_ML_KEM_1024_PRIVATE_KEY_SIZE];
  static uint8_t other_public_key[STEDY_ML_KEM_1024_PUBLIC_KEY_SIZE];
  static uint8_t ciphertext[STEDY_ML_KEM_1024_CIPHERTEXT_SIZE];
  uint8_t shared_secret[STEDY_ML_KEM_1024_SHARED_SECRET_SIZE];
  uint8_t other_shared_secret[STEDY_ML_KEM_1024_SHARED_SECRET_SIZE];
  assert(stedy_ml_kem_1024_generate_key_pair(&csprng, private_key,
                                             public_key) == STEDY_OK);
  assert(stedy_ml_kem_1024_public_key(private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ml_kem_1024_encapsulate(public_key, &csprng, shared_secret,
                                       ciphertext) == STEDY_OK);
  assert(stedy_ml_kem_1024_decapsulate(private_key, ciphertext,
                                       other_shared_secret) == STEDY_OK);
  assert(stedy_ct_eq(shared_secret, sizeof shared_secret, other_shared_secret,
                     sizeof shared_secret));
  memset(seed, 7, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_ml_kem_1024_key_pair(seed, private_key, public_key) == STEDY_OK);
  assert(stedy_ml_kem_1024_key_pair(seed, other_private_key,
                                    other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(private_key, sizeof private_key, other_private_key,
                     sizeof private_key));
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
}

static void test_x_wing(void) {
  static uint8_t seed[STEDY_X_WING_SEED_SIZE];
  static uint8_t private_key[STEDY_X_WING_PRIVATE_KEY_SIZE];
  static uint8_t public_key[STEDY_X_WING_PUBLIC_KEY_SIZE];
  static uint8_t other_private_key[STEDY_X_WING_PRIVATE_KEY_SIZE];
  static uint8_t other_public_key[STEDY_X_WING_PUBLIC_KEY_SIZE];
  static uint8_t ciphertext[STEDY_X_WING_CIPHERTEXT_SIZE];
  uint8_t shared_secret[STEDY_X_WING_SHARED_SECRET_SIZE];
  uint8_t other_shared_secret[STEDY_X_WING_SHARED_SECRET_SIZE];
  assert(stedy_x_wing_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_x_wing_public_key(private_key, other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_x_wing_encapsulate(public_key, &csprng, shared_secret,
                                  ciphertext) == STEDY_OK);
  assert(stedy_x_wing_decapsulate(private_key, ciphertext,
                                  other_shared_secret) == STEDY_OK);
  assert(stedy_ct_eq(shared_secret, sizeof shared_secret, other_shared_secret,
                     sizeof shared_secret));
  memset(seed, 7, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_x_wing_key_pair(seed, private_key, public_key) == STEDY_OK);
  assert(stedy_x_wing_key_pair(seed, other_private_key, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(private_key, sizeof private_key, other_private_key,
                     sizeof private_key));
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
}

int main(void) {
  uint8_t seed[STEDY_CSPRNG_SEED_SIZE];
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_csprng_from(seed, &csprng) == STEDY_OK);
  test_ml_kem_512();
  test_ml_kem_768();
  test_ml_kem_1024();
  test_x_wing();
  stedy_wipe(&csprng, sizeof csprng);
  return 0;
}
