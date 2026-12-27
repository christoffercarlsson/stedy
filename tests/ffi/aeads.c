#undef NDEBUG

#include "secret.h"

#include <stedy/aeads.h>
#include <stedy/csprngs.h>
#include <stedy/error.h>
#include <stedy/memory.h>

#include <assert.h>
#include <stdint.h>
#include <string.h>

static const uint8_t plaintext[] =
    "The quick brown fox jumps over the lazy dog";

static const uint8_t aad[4] = {0x61, 0x61, 0x64, 0x21};

static stedy_csprng csprng;

static void test_chacha20poly1305(void) {
  uint8_t key[STEDY_CHACHA20POLY1305_KEY_SIZE];
  stedy_chacha20poly1305_state state;
  uint8_t nonce[STEDY_CHACHA20POLY1305_NONCE_SIZE];
  uint8_t message[sizeof plaintext];
  uint8_t tag[STEDY_CHACHA20POLY1305_TAG_SIZE];
  memset(nonce, 0, sizeof nonce);
  memcpy(message, plaintext, sizeof message);
  SECRET(message, sizeof message);
  assert(stedy_chacha20poly1305_generate_key(&csprng, key) == STEDY_OK);
  assert(stedy_chacha20poly1305_init(&state, key) == STEDY_OK);
  assert(stedy_chacha20poly1305_increment_nonce(nonce) == STEDY_OK);
  assert(stedy_chacha20poly1305_encrypt(&state, nonce, aad, sizeof aad, message,
                                        sizeof message, tag) == STEDY_OK);
  assert(!stedy_ct_eq(message, sizeof message, plaintext, sizeof message));
  assert(stedy_chacha20poly1305_decrypt(&state, nonce, aad, sizeof aad, message,
                                        sizeof message, tag) == STEDY_OK);
  assert(stedy_ct_eq(message, sizeof message, plaintext, sizeof message));
  stedy_wipe(&state, sizeof state);
}

static void test_xchacha20poly1305(void) {
  uint8_t key[STEDY_XCHACHA20POLY1305_KEY_SIZE];
  stedy_xchacha20poly1305_state state;
  uint8_t nonce[STEDY_XCHACHA20POLY1305_NONCE_SIZE];
  uint8_t message[sizeof plaintext];
  uint8_t tag[STEDY_XCHACHA20POLY1305_TAG_SIZE];
  memset(nonce, 0, sizeof nonce);
  memcpy(message, plaintext, sizeof message);
  SECRET(message, sizeof message);
  assert(stedy_xchacha20poly1305_generate_key(&csprng, key) == STEDY_OK);
  assert(stedy_xchacha20poly1305_init(&state, key) == STEDY_OK);
  assert(stedy_xchacha20poly1305_generate_nonce(&csprng, nonce) == STEDY_OK);
  PUBLIC(nonce, sizeof nonce);
  assert(stedy_xchacha20poly1305_increment_nonce(nonce) == STEDY_OK);
  assert(stedy_xchacha20poly1305_encrypt(&state, nonce, aad, sizeof aad,
                                         message, sizeof message,
                                         tag) == STEDY_OK);
  assert(!stedy_ct_eq(message, sizeof message, plaintext, sizeof message));
  assert(stedy_xchacha20poly1305_decrypt(&state, nonce, aad, sizeof aad,
                                         message, sizeof message,
                                         tag) == STEDY_OK);
  assert(stedy_ct_eq(message, sizeof message, plaintext, sizeof message));
  stedy_wipe(&state, sizeof state);
}

static void test_xsalsa20poly1305(void) {
  uint8_t key[STEDY_XSALSA20POLY1305_KEY_SIZE];
  stedy_xsalsa20poly1305_state state;
  uint8_t nonce[STEDY_XSALSA20POLY1305_NONCE_SIZE];
  uint8_t message[sizeof plaintext];
  uint8_t tag[STEDY_XSALSA20POLY1305_TAG_SIZE];
  memset(nonce, 0, sizeof nonce);
  memcpy(message, plaintext, sizeof message);
  SECRET(message, sizeof message);
  assert(stedy_xsalsa20poly1305_generate_key(&csprng, key) == STEDY_OK);
  assert(stedy_xsalsa20poly1305_init(&state, key) == STEDY_OK);
  assert(stedy_xsalsa20poly1305_generate_nonce(&csprng, nonce) == STEDY_OK);
  PUBLIC(nonce, sizeof nonce);
  assert(stedy_xsalsa20poly1305_increment_nonce(nonce) == STEDY_OK);
  assert(stedy_xsalsa20poly1305_encrypt(&state, nonce, message, sizeof message,
                                        tag) == STEDY_OK);
  assert(!stedy_ct_eq(message, sizeof message, plaintext, sizeof message));
  assert(stedy_xsalsa20poly1305_decrypt(&state, nonce, message, sizeof message,
                                        tag) == STEDY_OK);
  assert(stedy_ct_eq(message, sizeof message, plaintext, sizeof message));
  stedy_wipe(&state, sizeof state);
}

#ifdef STEDY_AES
static void test_aes128_gcm(void) {
  uint8_t key[STEDY_AES128_GCM_KEY_SIZE];
  stedy_aes128_gcm_state state;
  uint8_t nonce[STEDY_AES128_GCM_NONCE_SIZE];
  uint8_t message[sizeof plaintext];
  uint8_t tag[STEDY_AES128_GCM_TAG_SIZE];
  memset(nonce, 0, sizeof nonce);
  memcpy(message, plaintext, sizeof message);
  SECRET(message, sizeof message);
  assert(stedy_aes128_gcm_generate_key(&csprng, key) == STEDY_OK);
  assert(stedy_aes128_gcm_init(&state, key) == STEDY_OK);
  assert(stedy_aes128_gcm_increment_nonce(nonce) == STEDY_OK);
  assert(stedy_aes128_gcm_encrypt(&state, nonce, aad, sizeof aad, message,
                                  sizeof message, tag) == STEDY_OK);
  assert(!stedy_ct_eq(message, sizeof message, plaintext, sizeof message));
  assert(stedy_aes128_gcm_decrypt(&state, nonce, aad, sizeof aad, message,
                                  sizeof message, tag) == STEDY_OK);
  assert(stedy_ct_eq(message, sizeof message, plaintext, sizeof message));
  stedy_wipe(&state, sizeof state);
}

static void test_aes256_gcm(void) {
  uint8_t key[STEDY_AES256_GCM_KEY_SIZE];
  stedy_aes256_gcm_state state;
  uint8_t nonce[STEDY_AES256_GCM_NONCE_SIZE];
  uint8_t message[sizeof plaintext];
  uint8_t tag[STEDY_AES256_GCM_TAG_SIZE];
  memset(nonce, 0, sizeof nonce);
  memcpy(message, plaintext, sizeof message);
  SECRET(message, sizeof message);
  assert(stedy_aes256_gcm_generate_key(&csprng, key) == STEDY_OK);
  assert(stedy_aes256_gcm_init(&state, key) == STEDY_OK);
  assert(stedy_aes256_gcm_increment_nonce(nonce) == STEDY_OK);
  assert(stedy_aes256_gcm_encrypt(&state, nonce, aad, sizeof aad, message,
                                  sizeof message, tag) == STEDY_OK);
  assert(!stedy_ct_eq(message, sizeof message, plaintext, sizeof message));
  assert(stedy_aes256_gcm_decrypt(&state, nonce, aad, sizeof aad, message,
                                  sizeof message, tag) == STEDY_OK);
  assert(stedy_ct_eq(message, sizeof message, plaintext, sizeof message));
  stedy_wipe(&state, sizeof state);
}

static void test_aes_gcm_is_accelerated(void) {
#if (defined(__aarch64__) && defined(STEDY_TARGET_FEATURE_AES)) ||              \
    ((defined(__x86_64__) || defined(__i386__)) &&                             \
     defined(STEDY_TARGET_FEATURE_AES) &&                                      \
     defined(STEDY_TARGET_FEATURE_PCLMULQDQ))
  assert(stedy_aes128_gcm_is_accelerated());
  assert(stedy_aes256_gcm_is_accelerated());
#else
  assert(!stedy_aes128_gcm_is_accelerated());
  assert(!stedy_aes256_gcm_is_accelerated());
#endif
}
#endif

int main(void) {
  uint8_t seed[STEDY_CSPRNG_SEED_SIZE];
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_csprng_from(seed, &csprng) == STEDY_OK);
  test_chacha20poly1305();
  test_xchacha20poly1305();
  test_xsalsa20poly1305();
#ifdef STEDY_AES
  test_aes128_gcm();
  test_aes256_gcm();
  test_aes_gcm_is_accelerated();
#endif
  stedy_wipe(&csprng, sizeof csprng);
  return 0;
}
