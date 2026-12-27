#undef NDEBUG

#include "../ffi/secret.h"

#include <stedy/aeads.h>
#include <stedy/csprngs.h>
#include <stedy/error.h>
#include <stedy/hashes.h>
#include <stedy/kems.h>
#include <stedy/key_exchange.h>
#include <stedy/macs.h>
#include <stedy/memory.h>

#include <assert.h>
#include <stdint.h>
#include <string.h>

static const uint8_t plaintext[] =
    "The quick brown fox jumps over the lazy dog";

static const uint8_t aad[4] = {0x61, 0x61, 0x64, 0x21};

static const uint8_t key[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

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
  assert(stedy_chacha20poly1305_encrypt(&state, nonce, aad, sizeof aad, message,
                                        sizeof message, tag) == STEDY_OK);
  tag[0] ^= 1;
  assert(stedy_chacha20poly1305_decrypt(&state, nonce, aad, sizeof aad, message,
                                        sizeof message,
                                        tag) == STEDY_ERROR_DECRYPTION);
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
  assert(stedy_xchacha20poly1305_encrypt(&state, nonce, aad, sizeof aad,
                                         message, sizeof message,
                                         tag) == STEDY_OK);
  tag[0] ^= 1;
  assert(stedy_xchacha20poly1305_decrypt(&state, nonce, aad, sizeof aad,
                                         message, sizeof message,
                                         tag) == STEDY_ERROR_DECRYPTION);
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
  assert(stedy_xsalsa20poly1305_encrypt(&state, nonce, message, sizeof message,
                                        tag) == STEDY_OK);
  tag[0] ^= 1;
  assert(stedy_xsalsa20poly1305_decrypt(&state, nonce, message, sizeof message,
                                        tag) == STEDY_ERROR_DECRYPTION);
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
  assert(stedy_aes128_gcm_encrypt(&state, nonce, aad, sizeof aad, message,
                                  sizeof message, tag) == STEDY_OK);
  tag[0] ^= 1;
  assert(stedy_aes128_gcm_decrypt(&state, nonce, aad, sizeof aad, message,
                                  sizeof message,
                                  tag) == STEDY_ERROR_DECRYPTION);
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
  assert(stedy_aes256_gcm_encrypt(&state, nonce, aad, sizeof aad, message,
                                  sizeof message, tag) == STEDY_OK);
  tag[0] ^= 1;
  assert(stedy_aes256_gcm_decrypt(&state, nonce, aad, sizeof aad, message,
                                  sizeof message,
                                  tag) == STEDY_ERROR_DECRYPTION);
  stedy_wipe(&state, sizeof state);
}
#endif

static void test_hmac_sha256(void) {
  uint8_t code[STEDY_HMAC_SHA256_CODE_SIZE];
  stedy_hmac_sha256_state state;
  assert(stedy_hmac_sha256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha256_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha256_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_hmac_sha256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha256_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha256_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha384(void) {
  uint8_t code[STEDY_HMAC_SHA384_CODE_SIZE];
  stedy_hmac_sha384_state state;
  assert(stedy_hmac_sha384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha384_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha384_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_hmac_sha384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha384_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha384_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha512(void) {
  uint8_t code[STEDY_HMAC_SHA512_CODE_SIZE];
  stedy_hmac_sha512_state state;
  assert(stedy_hmac_sha512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha512_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha512_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_hmac_sha512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha512_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha512_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha3_224(void) {
  uint8_t code[STEDY_HMAC_SHA3_224_CODE_SIZE];
  stedy_hmac_sha3_224_state state;
  assert(stedy_hmac_sha3_224_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_224_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_224_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_hmac_sha3_224_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_224_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_224_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha3_256(void) {
  uint8_t code[STEDY_HMAC_SHA3_256_CODE_SIZE];
  stedy_hmac_sha3_256_state state;
  assert(stedy_hmac_sha3_256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_256_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_256_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_hmac_sha3_256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_256_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_256_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha3_384(void) {
  uint8_t code[STEDY_HMAC_SHA3_384_CODE_SIZE];
  stedy_hmac_sha3_384_state state;
  assert(stedy_hmac_sha3_384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_384_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_384_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_hmac_sha3_384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_384_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_384_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha3_512(void) {
  uint8_t code[STEDY_HMAC_SHA3_512_CODE_SIZE];
  stedy_hmac_sha3_512_state state;
  assert(stedy_hmac_sha3_512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_512_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_512_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_hmac_sha3_512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_512_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_512_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

#ifdef STEDY_HAZMAT
static void test_hmac_sha1(void) {
  uint8_t code[STEDY_HMAC_SHA1_CODE_SIZE];
  stedy_hmac_sha1_state state;
  assert(stedy_hmac_sha1_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha1_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha1_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_hmac_sha1_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha1_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_hmac_sha1_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}
#endif

static void test_blake2b160(void) {
  uint8_t code[STEDY_BLAKE2B160_DIGEST_SIZE];
  stedy_blake2b160_state state;
  assert(stedy_blake2b160_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b160_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2b160_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_blake2b160_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b160_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2b160_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2b256(void) {
  uint8_t code[STEDY_BLAKE2B256_DIGEST_SIZE];
  stedy_blake2b256_state state;
  assert(stedy_blake2b256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b256_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2b256_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_blake2b256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b256_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2b256_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2b384(void) {
  uint8_t code[STEDY_BLAKE2B384_DIGEST_SIZE];
  stedy_blake2b384_state state;
  assert(stedy_blake2b384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b384_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2b384_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_blake2b384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b384_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2b384_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2b512(void) {
  uint8_t code[STEDY_BLAKE2B512_DIGEST_SIZE];
  stedy_blake2b512_state state;
  assert(stedy_blake2b512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b512_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2b512_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_blake2b512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b512_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2b512_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2s128(void) {
  uint8_t code[STEDY_BLAKE2S128_DIGEST_SIZE];
  stedy_blake2s128_state state;
  assert(stedy_blake2s128_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s128_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2s128_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_blake2s128_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s128_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2s128_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2s160(void) {
  uint8_t code[STEDY_BLAKE2S160_DIGEST_SIZE];
  stedy_blake2s160_state state;
  assert(stedy_blake2s160_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s160_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2s160_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_blake2s160_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s160_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2s160_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2s224(void) {
  uint8_t code[STEDY_BLAKE2S224_DIGEST_SIZE];
  stedy_blake2s224_state state;
  assert(stedy_blake2s224_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s224_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2s224_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_blake2s224_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s224_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2s224_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2s256(void) {
  uint8_t code[STEDY_BLAKE2S256_DIGEST_SIZE];
  stedy_blake2s256_state state;
  assert(stedy_blake2s256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s256_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2s256_finalize(&state, code) == STEDY_OK);
  code[0] ^= 1;
  assert(stedy_blake2s256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s256_update(&state, plaintext, sizeof plaintext) ==
         STEDY_OK);
  assert(stedy_blake2s256_verify(&state, code) == STEDY_ERROR_VERIFICATION);
  stedy_wipe(&state, sizeof state);
}

static void test_x25519(void) {
  uint8_t private_key[STEDY_X25519_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_X25519_PUBLIC_KEY_SIZE];
  uint8_t shared_secret[STEDY_X25519_SHARED_SECRET_SIZE];
  assert(stedy_x25519_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  memset(public_key, 0, sizeof public_key);
  assert(stedy_x25519(private_key, public_key, shared_secret) ==
         STEDY_ERROR_INVALID_KEY);
}

static void test_x448(void) {
  uint8_t private_key[STEDY_X448_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_X448_PUBLIC_KEY_SIZE];
  uint8_t shared_secret[STEDY_X448_SHARED_SECRET_SIZE];
  assert(stedy_x448_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  memset(public_key, 0, sizeof public_key);
  assert(stedy_x448(private_key, public_key, shared_secret) ==
         STEDY_ERROR_INVALID_KEY);
}

static void test_ml_kem_512(void) {
  static uint8_t private_key[STEDY_ML_KEM_512_PRIVATE_KEY_SIZE];
  static uint8_t public_key[STEDY_ML_KEM_512_PUBLIC_KEY_SIZE];
  static uint8_t ciphertext[STEDY_ML_KEM_512_CIPHERTEXT_SIZE];
  uint8_t shared_secret[STEDY_ML_KEM_512_SHARED_SECRET_SIZE];
  uint8_t other_shared_secret[STEDY_ML_KEM_512_SHARED_SECRET_SIZE];
  assert(stedy_ml_kem_512_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ml_kem_512_encapsulate(public_key, &csprng, shared_secret,
                                      ciphertext) == STEDY_OK);
  ciphertext[0] ^= 1;
  assert(stedy_ml_kem_512_decapsulate(private_key, ciphertext,
                                      other_shared_secret) == STEDY_OK);
  assert(!stedy_ct_eq(shared_secret, sizeof shared_secret, other_shared_secret,
                      sizeof shared_secret));
}

static void test_ml_kem_768(void) {
  static uint8_t private_key[STEDY_ML_KEM_768_PRIVATE_KEY_SIZE];
  static uint8_t public_key[STEDY_ML_KEM_768_PUBLIC_KEY_SIZE];
  static uint8_t ciphertext[STEDY_ML_KEM_768_CIPHERTEXT_SIZE];
  uint8_t shared_secret[STEDY_ML_KEM_768_SHARED_SECRET_SIZE];
  uint8_t other_shared_secret[STEDY_ML_KEM_768_SHARED_SECRET_SIZE];
  assert(stedy_ml_kem_768_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ml_kem_768_encapsulate(public_key, &csprng, shared_secret,
                                      ciphertext) == STEDY_OK);
  ciphertext[0] ^= 1;
  assert(stedy_ml_kem_768_decapsulate(private_key, ciphertext,
                                      other_shared_secret) == STEDY_OK);
  assert(!stedy_ct_eq(shared_secret, sizeof shared_secret, other_shared_secret,
                      sizeof shared_secret));
}

static void test_ml_kem_1024(void) {
  static uint8_t private_key[STEDY_ML_KEM_1024_PRIVATE_KEY_SIZE];
  static uint8_t public_key[STEDY_ML_KEM_1024_PUBLIC_KEY_SIZE];
  static uint8_t ciphertext[STEDY_ML_KEM_1024_CIPHERTEXT_SIZE];
  uint8_t shared_secret[STEDY_ML_KEM_1024_SHARED_SECRET_SIZE];
  uint8_t other_shared_secret[STEDY_ML_KEM_1024_SHARED_SECRET_SIZE];
  assert(stedy_ml_kem_1024_generate_key_pair(&csprng, private_key,
                                             public_key) == STEDY_OK);
  assert(stedy_ml_kem_1024_encapsulate(public_key, &csprng, shared_secret,
                                       ciphertext) == STEDY_OK);
  ciphertext[0] ^= 1;
  assert(stedy_ml_kem_1024_decapsulate(private_key, ciphertext,
                                       other_shared_secret) == STEDY_OK);
  assert(!stedy_ct_eq(shared_secret, sizeof shared_secret, other_shared_secret,
                      sizeof shared_secret));
}

static void test_x_wing(void) {
  static uint8_t private_key[STEDY_X_WING_PRIVATE_KEY_SIZE];
  static uint8_t public_key[STEDY_X_WING_PUBLIC_KEY_SIZE];
  static uint8_t ciphertext[STEDY_X_WING_CIPHERTEXT_SIZE];
  uint8_t shared_secret[STEDY_X_WING_SHARED_SECRET_SIZE];
  uint8_t other_shared_secret[STEDY_X_WING_SHARED_SECRET_SIZE];
  assert(stedy_x_wing_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_x_wing_encapsulate(public_key, &csprng, shared_secret,
                                  ciphertext) == STEDY_OK);
  ciphertext[0] ^= 1;
  assert(stedy_x_wing_decapsulate(private_key, ciphertext,
                                  other_shared_secret) == STEDY_OK);
  assert(!stedy_ct_eq(shared_secret, sizeof shared_secret, other_shared_secret,
                      sizeof shared_secret));
}

int main(void) {
  uint8_t seed[STEDY_CSPRNG_SEED_SIZE];
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  SECRET(key, sizeof key);
  assert(stedy_csprng_from(seed, &csprng) == STEDY_OK);
  test_chacha20poly1305();
  test_xchacha20poly1305();
  test_xsalsa20poly1305();
#ifdef STEDY_AES
  test_aes128_gcm();
  test_aes256_gcm();
#endif
  test_hmac_sha256();
  test_hmac_sha384();
  test_hmac_sha512();
  test_hmac_sha3_224();
  test_hmac_sha3_256();
  test_hmac_sha3_384();
  test_hmac_sha3_512();
#ifdef STEDY_HAZMAT
  test_hmac_sha1();
#endif
  test_blake2b160();
  test_blake2b256();
  test_blake2b384();
  test_blake2b512();
  test_blake2s128();
  test_blake2s160();
  test_blake2s224();
  test_blake2s256();
  test_x25519();
  test_x448();
  test_ml_kem_512();
  test_ml_kem_768();
  test_ml_kem_1024();
  test_x_wing();
  stedy_wipe(&csprng, sizeof csprng);
  return 0;
}
