#undef NDEBUG

#include "secret.h"

#include <stedy/error.h>
#include <stedy/macs.h>
#include <stedy/memory.h>

#include <assert.h>
#include <stdint.h>

static const uint8_t key[20] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13};

static const uint8_t message[3] = {0x61, 0x62, 0x63};

static void test_hmac_sha256(void) {
  uint8_t code[STEDY_HMAC_SHA256_CODE_SIZE];
  stedy_hmac_sha256_state state;
  assert(stedy_hmac_sha256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha256_update(&state, message, 1) == STEDY_OK);
  assert(stedy_hmac_sha256_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_hmac_sha256_finalize(&state, code) == STEDY_OK);
  assert(stedy_hmac_sha256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha256_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_hmac_sha256_verify(&state, code) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha384(void) {
  uint8_t code[STEDY_HMAC_SHA384_CODE_SIZE];
  stedy_hmac_sha384_state state;
  assert(stedy_hmac_sha384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha384_update(&state, message, 1) == STEDY_OK);
  assert(stedy_hmac_sha384_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_hmac_sha384_finalize(&state, code) == STEDY_OK);
  assert(stedy_hmac_sha384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha384_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_hmac_sha384_verify(&state, code) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha512(void) {
  uint8_t code[STEDY_HMAC_SHA512_CODE_SIZE];
  stedy_hmac_sha512_state state;
  assert(stedy_hmac_sha512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha512_update(&state, message, 1) == STEDY_OK);
  assert(stedy_hmac_sha512_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_hmac_sha512_finalize(&state, code) == STEDY_OK);
  assert(stedy_hmac_sha512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha512_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_hmac_sha512_verify(&state, code) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha3_224(void) {
  uint8_t code[STEDY_HMAC_SHA3_224_CODE_SIZE];
  stedy_hmac_sha3_224_state state;
  assert(stedy_hmac_sha3_224_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_224_update(&state, message, 1) == STEDY_OK);
  assert(stedy_hmac_sha3_224_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_hmac_sha3_224_finalize(&state, code) == STEDY_OK);
  assert(stedy_hmac_sha3_224_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_224_update(&state, message, sizeof message) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_224_verify(&state, code) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha3_256(void) {
  uint8_t code[STEDY_HMAC_SHA3_256_CODE_SIZE];
  stedy_hmac_sha3_256_state state;
  assert(stedy_hmac_sha3_256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_256_update(&state, message, 1) == STEDY_OK);
  assert(stedy_hmac_sha3_256_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_hmac_sha3_256_finalize(&state, code) == STEDY_OK);
  assert(stedy_hmac_sha3_256_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_256_update(&state, message, sizeof message) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_256_verify(&state, code) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha3_384(void) {
  uint8_t code[STEDY_HMAC_SHA3_384_CODE_SIZE];
  stedy_hmac_sha3_384_state state;
  assert(stedy_hmac_sha3_384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_384_update(&state, message, 1) == STEDY_OK);
  assert(stedy_hmac_sha3_384_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_hmac_sha3_384_finalize(&state, code) == STEDY_OK);
  assert(stedy_hmac_sha3_384_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_384_update(&state, message, sizeof message) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_384_verify(&state, code) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

static void test_hmac_sha3_512(void) {
  uint8_t code[STEDY_HMAC_SHA3_512_CODE_SIZE];
  stedy_hmac_sha3_512_state state;
  assert(stedy_hmac_sha3_512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_512_update(&state, message, 1) == STEDY_OK);
  assert(stedy_hmac_sha3_512_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_hmac_sha3_512_finalize(&state, code) == STEDY_OK);
  assert(stedy_hmac_sha3_512_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha3_512_update(&state, message, sizeof message) ==
         STEDY_OK);
  assert(stedy_hmac_sha3_512_verify(&state, code) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}

#ifdef STEDY_HAZMAT
static void test_hmac_sha1(void) {
  uint8_t code[STEDY_HMAC_SHA1_CODE_SIZE];
  stedy_hmac_sha1_state state;
  assert(stedy_hmac_sha1_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha1_update(&state, message, 1) == STEDY_OK);
  assert(stedy_hmac_sha1_update(&state, message + 1, 2) == STEDY_OK);
  assert(stedy_hmac_sha1_finalize(&state, code) == STEDY_OK);
  assert(stedy_hmac_sha1_init(&state, key, sizeof key) == STEDY_OK);
  assert(stedy_hmac_sha1_update(&state, message, sizeof message) == STEDY_OK);
  assert(stedy_hmac_sha1_verify(&state, code) == STEDY_OK);
  stedy_wipe(&state, sizeof state);
}
#endif

int main(void) {
  SECRET(key, sizeof key);
  SECRET(message, sizeof message);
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
  return 0;
}
