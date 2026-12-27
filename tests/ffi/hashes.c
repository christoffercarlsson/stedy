#undef NDEBUG

#include "secret.h"

#include <stedy/error.h>
#include <stedy/hashes.h>
#include <stedy/memory.h>

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const uint8_t message[3] = {0x61, 0x62, 0x63};

static const uint8_t key[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

static void test_sha256(void) {
  uint8_t expected[STEDY_SHA256_DIGEST_SIZE];
  uint8_t digest[STEDY_SHA256_DIGEST_SIZE];
  stedy_sha256_state state;
  assert(stedy_sha256(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_sha256_init(&state) == STEDY_OK);
  assert(stedy_sha256_update(&state, message, 1) == STEDY_OK);
  assert(stedy_sha256_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_sha256_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  stedy_wipe(&state, sizeof state);
}

static void test_sha384(void) {
  uint8_t expected[STEDY_SHA384_DIGEST_SIZE];
  uint8_t digest[STEDY_SHA384_DIGEST_SIZE];
  stedy_sha384_state state;
  assert(stedy_sha384(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_sha384_init(&state) == STEDY_OK);
  assert(stedy_sha384_update(&state, message, 1) == STEDY_OK);
  assert(stedy_sha384_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_sha384_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  stedy_wipe(&state, sizeof state);
}

static void test_sha512(void) {
  uint8_t expected[STEDY_SHA512_DIGEST_SIZE];
  uint8_t digest[STEDY_SHA512_DIGEST_SIZE];
  stedy_sha512_state state;
  assert(stedy_sha512(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_sha512_init(&state) == STEDY_OK);
  assert(stedy_sha512_update(&state, message, 1) == STEDY_OK);
  assert(stedy_sha512_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_sha512_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  stedy_wipe(&state, sizeof state);
}

static void test_sha3_224(void) {
  uint8_t expected[STEDY_SHA3_224_DIGEST_SIZE];
  uint8_t digest[STEDY_SHA3_224_DIGEST_SIZE];
  stedy_sha3_224_state state;
  assert(stedy_sha3_224(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_sha3_224_init(&state) == STEDY_OK);
  assert(stedy_sha3_224_update(&state, message, 1) == STEDY_OK);
  assert(stedy_sha3_224_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_sha3_224_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  stedy_wipe(&state, sizeof state);
}

static void test_sha3_256(void) {
  uint8_t expected[STEDY_SHA3_256_DIGEST_SIZE];
  uint8_t digest[STEDY_SHA3_256_DIGEST_SIZE];
  stedy_sha3_256_state state;
  assert(stedy_sha3_256(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_sha3_256_init(&state) == STEDY_OK);
  assert(stedy_sha3_256_update(&state, message, 1) == STEDY_OK);
  assert(stedy_sha3_256_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_sha3_256_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  stedy_wipe(&state, sizeof state);
}

static void test_sha3_384(void) {
  uint8_t expected[STEDY_SHA3_384_DIGEST_SIZE];
  uint8_t digest[STEDY_SHA3_384_DIGEST_SIZE];
  stedy_sha3_384_state state;
  assert(stedy_sha3_384(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_sha3_384_init(&state) == STEDY_OK);
  assert(stedy_sha3_384_update(&state, message, 1) == STEDY_OK);
  assert(stedy_sha3_384_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_sha3_384_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  stedy_wipe(&state, sizeof state);
}

static void test_sha3_512(void) {
  uint8_t expected[STEDY_SHA3_512_DIGEST_SIZE];
  uint8_t digest[STEDY_SHA3_512_DIGEST_SIZE];
  stedy_sha3_512_state state;
  assert(stedy_sha3_512(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_sha3_512_init(&state) == STEDY_OK);
  assert(stedy_sha3_512_update(&state, message, 1) == STEDY_OK);
  assert(stedy_sha3_512_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_sha3_512_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  stedy_wipe(&state, sizeof state);
}

static void test_blake2b160(void) {
  uint8_t expected[STEDY_BLAKE2B160_DIGEST_SIZE];
  uint8_t expected_keyed[STEDY_BLAKE2B160_DIGEST_SIZE];
  uint8_t digest[STEDY_BLAKE2B160_DIGEST_SIZE];
  stedy_blake2b160_state state;
  assert(stedy_blake2b160(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_blake2b160_init(&state, NULL, 0) == STEDY_OK);
  assert(stedy_blake2b160_update(&state, message, 1) == STEDY_OK);
  assert(stedy_blake2b160_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_blake2b160_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  assert(stedy_blake2b160_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b160_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2b160_finalize(&state, expected_keyed) == STEDY_OK);
  assert(
      !stedy_ct_eq(expected_keyed, sizeof expected, expected, sizeof expected));
  assert(stedy_blake2b160_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b160_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2b160_verify(&state, expected_keyed) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2b256(void) {
  uint8_t expected[STEDY_BLAKE2B256_DIGEST_SIZE];
  uint8_t expected_keyed[STEDY_BLAKE2B256_DIGEST_SIZE];
  uint8_t digest[STEDY_BLAKE2B256_DIGEST_SIZE];
  stedy_blake2b256_state state;
  assert(stedy_blake2b256(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_blake2b256_init(&state, NULL, 0) == STEDY_OK);
  assert(stedy_blake2b256_update(&state, message, 1) == STEDY_OK);
  assert(stedy_blake2b256_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_blake2b256_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  assert(stedy_blake2b256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b256_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2b256_finalize(&state, expected_keyed) == STEDY_OK);
  assert(
      !stedy_ct_eq(expected_keyed, sizeof expected, expected, sizeof expected));
  assert(stedy_blake2b256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b256_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2b256_verify(&state, expected_keyed) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2b384(void) {
  uint8_t expected[STEDY_BLAKE2B384_DIGEST_SIZE];
  uint8_t expected_keyed[STEDY_BLAKE2B384_DIGEST_SIZE];
  uint8_t digest[STEDY_BLAKE2B384_DIGEST_SIZE];
  stedy_blake2b384_state state;
  assert(stedy_blake2b384(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_blake2b384_init(&state, NULL, 0) == STEDY_OK);
  assert(stedy_blake2b384_update(&state, message, 1) == STEDY_OK);
  assert(stedy_blake2b384_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_blake2b384_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  assert(stedy_blake2b384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b384_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2b384_finalize(&state, expected_keyed) == STEDY_OK);
  assert(
      !stedy_ct_eq(expected_keyed, sizeof expected, expected, sizeof expected));
  assert(stedy_blake2b384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b384_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2b384_verify(&state, expected_keyed) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2b512(void) {
  uint8_t expected[STEDY_BLAKE2B512_DIGEST_SIZE];
  uint8_t expected_keyed[STEDY_BLAKE2B512_DIGEST_SIZE];
  uint8_t digest[STEDY_BLAKE2B512_DIGEST_SIZE];
  stedy_blake2b512_state state;
  assert(stedy_blake2b512(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_blake2b512_init(&state, NULL, 0) == STEDY_OK);
  assert(stedy_blake2b512_update(&state, message, 1) == STEDY_OK);
  assert(stedy_blake2b512_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_blake2b512_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  assert(stedy_blake2b512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b512_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2b512_finalize(&state, expected_keyed) == STEDY_OK);
  assert(
      !stedy_ct_eq(expected_keyed, sizeof expected, expected, sizeof expected));
  assert(stedy_blake2b512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2b512_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2b512_verify(&state, expected_keyed) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2s128(void) {
  uint8_t expected[STEDY_BLAKE2S128_DIGEST_SIZE];
  uint8_t expected_keyed[STEDY_BLAKE2S128_DIGEST_SIZE];
  uint8_t digest[STEDY_BLAKE2S128_DIGEST_SIZE];
  stedy_blake2s128_state state;
  assert(stedy_blake2s128(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_blake2s128_init(&state, NULL, 0) == STEDY_OK);
  assert(stedy_blake2s128_update(&state, message, 1) == STEDY_OK);
  assert(stedy_blake2s128_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_blake2s128_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  assert(stedy_blake2s128_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s128_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2s128_finalize(&state, expected_keyed) == STEDY_OK);
  assert(
      !stedy_ct_eq(expected_keyed, sizeof expected, expected, sizeof expected));
  assert(stedy_blake2s128_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s128_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2s128_verify(&state, expected_keyed) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2s160(void) {
  uint8_t expected[STEDY_BLAKE2S160_DIGEST_SIZE];
  uint8_t expected_keyed[STEDY_BLAKE2S160_DIGEST_SIZE];
  uint8_t digest[STEDY_BLAKE2S160_DIGEST_SIZE];
  stedy_blake2s160_state state;
  assert(stedy_blake2s160(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_blake2s160_init(&state, NULL, 0) == STEDY_OK);
  assert(stedy_blake2s160_update(&state, message, 1) == STEDY_OK);
  assert(stedy_blake2s160_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_blake2s160_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  assert(stedy_blake2s160_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s160_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2s160_finalize(&state, expected_keyed) == STEDY_OK);
  assert(
      !stedy_ct_eq(expected_keyed, sizeof expected, expected, sizeof expected));
  assert(stedy_blake2s160_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s160_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2s160_verify(&state, expected_keyed) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2s224(void) {
  uint8_t expected[STEDY_BLAKE2S224_DIGEST_SIZE];
  uint8_t expected_keyed[STEDY_BLAKE2S224_DIGEST_SIZE];
  uint8_t digest[STEDY_BLAKE2S224_DIGEST_SIZE];
  stedy_blake2s224_state state;
  assert(stedy_blake2s224(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_blake2s224_init(&state, NULL, 0) == STEDY_OK);
  assert(stedy_blake2s224_update(&state, message, 1) == STEDY_OK);
  assert(stedy_blake2s224_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_blake2s224_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  assert(stedy_blake2s224_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s224_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2s224_finalize(&state, expected_keyed) == STEDY_OK);
  assert(
      !stedy_ct_eq(expected_keyed, sizeof expected, expected, sizeof expected));
  assert(stedy_blake2s224_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s224_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2s224_verify(&state, expected_keyed) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_blake2s256(void) {
  uint8_t expected[STEDY_BLAKE2S256_DIGEST_SIZE];
  uint8_t expected_keyed[STEDY_BLAKE2S256_DIGEST_SIZE];
  uint8_t digest[STEDY_BLAKE2S256_DIGEST_SIZE];
  stedy_blake2s256_state state;
  assert(stedy_blake2s256(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_blake2s256_init(&state, NULL, 0) == STEDY_OK);
  assert(stedy_blake2s256_update(&state, message, 1) == STEDY_OK);
  assert(stedy_blake2s256_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_blake2s256_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  assert(stedy_blake2s256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s256_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2s256_finalize(&state, expected_keyed) == STEDY_OK);
  assert(
      !stedy_ct_eq(expected_keyed, sizeof expected, expected, sizeof expected));
  assert(stedy_blake2s256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_blake2s256_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_blake2s256_verify(&state, expected_keyed) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_shake128(void) {
  uint8_t expected[40];
  uint8_t output[40];
  stedy_shake128_state state;
  assert(stedy_shake128(message, sizeof message, expected, sizeof expected) ==
         STEDY_OK);
  assert(stedy_shake128_init(&state) == STEDY_OK);
  assert(stedy_shake128_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_shake128_finalize(&state, output, sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  memset(output, 0, sizeof output);
  assert(stedy_shake128_init(&state) == STEDY_OK);
  assert(stedy_shake128_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_shake128_squeeze(&state, output, 15) == STEDY_OK);
  assert(stedy_shake128_squeeze(&state, output + 15, 25) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  stedy_wipe(&state, sizeof state);
}

static void test_shake256(void) {
  uint8_t expected[40];
  uint8_t output[40];
  stedy_shake256_state state;
  assert(stedy_shake256(message, sizeof message, expected, sizeof expected) ==
         STEDY_OK);
  assert(stedy_shake256_init(&state) == STEDY_OK);
  assert(stedy_shake256_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_shake256_finalize(&state, output, sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  memset(output, 0, sizeof output);
  assert(stedy_shake256_init(&state) == STEDY_OK);
  assert(stedy_shake256_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_shake256_squeeze(&state, output, 15) == STEDY_OK);
  assert(stedy_shake256_squeeze(&state, output + 15, 25) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  stedy_wipe(&state, sizeof state);
}

#ifdef STEDY_HAZMAT
static void test_sha1(void) {
  uint8_t expected[STEDY_SHA1_DIGEST_SIZE];
  uint8_t digest[STEDY_SHA1_DIGEST_SIZE];
  stedy_sha1_state state;
  assert(stedy_sha1(message, sizeof message, expected) == STEDY_OK);
  assert(stedy_sha1_init(&state) == STEDY_OK);
  assert(stedy_sha1_update(&state, message, 1) == STEDY_OK);
  assert(stedy_sha1_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_sha1_finalize(&state, digest) == STEDY_OK);
  assert(stedy_ct_eq(digest, sizeof digest, expected, sizeof digest));
  stedy_wipe(&state, sizeof state);
}
#endif

static void test_sha256_is_accelerated(void) {
#if (defined(__AARCH64EL__) && defined(STEDY_TARGET_FEATURE_SHA2)) ||           \
    ((defined(__x86_64__) || defined(__i386__)) &&                             \
     defined(STEDY_TARGET_FEATURE_SHA) &&                                      \
     defined(STEDY_TARGET_FEATURE_SSSE3) &&                                    \
     defined(STEDY_TARGET_FEATURE_SSE4_1))
  assert(stedy_sha256_is_accelerated());
#else
  assert(!stedy_sha256_is_accelerated());
#endif
}

static void test_sha512_is_accelerated(void) {
#if defined(__AARCH64EL__) && defined(STEDY_TARGET_FEATURE_SHA3)
  assert(stedy_sha384_is_accelerated());
  assert(stedy_sha512_is_accelerated());
#else
  assert(!stedy_sha384_is_accelerated());
  assert(!stedy_sha512_is_accelerated());
#endif
}

int main(void) {
  SECRET(key, sizeof key);
  SECRET(message, sizeof message);
  test_sha256();
  test_sha256_is_accelerated();
  test_sha384();
  test_sha512_is_accelerated();
  test_sha512();
  test_sha3_224();
  test_sha3_256();
  test_sha3_384();
  test_sha3_512();
  test_blake2b160();
  test_blake2b256();
  test_blake2b384();
  test_blake2b512();
  test_blake2s128();
  test_blake2s160();
  test_blake2s224();
  test_blake2s256();
  test_shake128();
  test_shake256();
#ifdef STEDY_HAZMAT
  test_sha1();
#endif
  return 0;
}
