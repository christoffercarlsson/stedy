#undef NDEBUG

#include "secret.h"

#include <stedy/error.h>
#include <stedy/kdfs.h>
#include <stedy/memory.h>

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const uint8_t ikm[22] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                                0x10, 0x11, 0x12, 0x13, 0x14, 0x15};

static const uint8_t salt[13] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
                                 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c};

static const uint8_t info[10] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4,
                                 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};

static void test_hkdf_sha256(void) {
  uint8_t expected[42];
  uint8_t output[42];
  assert(stedy_hkdf_sha256(ikm, sizeof ikm, salt, sizeof salt, info,
                           sizeof info, expected, sizeof expected) == STEDY_OK);
  assert(stedy_hkdf_sha256(ikm, sizeof ikm, salt, sizeof salt, info,
                           sizeof info, output, sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  assert(stedy_hkdf_sha256(ikm, sizeof ikm, NULL, 0, NULL, 0, output,
                           sizeof output) == STEDY_OK);
  assert(!stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_hkdf_sha384(void) {
  uint8_t expected[42];
  uint8_t output[42];
  assert(stedy_hkdf_sha384(ikm, sizeof ikm, salt, sizeof salt, info,
                           sizeof info, expected, sizeof expected) == STEDY_OK);
  assert(stedy_hkdf_sha384(ikm, sizeof ikm, salt, sizeof salt, info,
                           sizeof info, output, sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  assert(stedy_hkdf_sha384(ikm, sizeof ikm, NULL, 0, NULL, 0, output,
                           sizeof output) == STEDY_OK);
  assert(!stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_hkdf_sha512(void) {
  uint8_t expected[42];
  uint8_t output[42];
  assert(stedy_hkdf_sha512(ikm, sizeof ikm, salt, sizeof salt, info,
                           sizeof info, expected, sizeof expected) == STEDY_OK);
  assert(stedy_hkdf_sha512(ikm, sizeof ikm, salt, sizeof salt, info,
                           sizeof info, output, sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  assert(stedy_hkdf_sha512(ikm, sizeof ikm, NULL, 0, NULL, 0, output,
                           sizeof output) == STEDY_OK);
  assert(!stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_hkdf_sha3_224(void) {
  uint8_t expected[42];
  uint8_t output[42];
  assert(stedy_hkdf_sha3_224(ikm, sizeof ikm, salt, sizeof salt, info,
                             sizeof info, expected,
                             sizeof expected) == STEDY_OK);
  assert(stedy_hkdf_sha3_224(ikm, sizeof ikm, salt, sizeof salt, info,
                             sizeof info, output, sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  assert(stedy_hkdf_sha3_224(ikm, sizeof ikm, NULL, 0, NULL, 0, output,
                             sizeof output) == STEDY_OK);
  assert(!stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_hkdf_sha3_256(void) {
  uint8_t expected[42];
  uint8_t output[42];
  assert(stedy_hkdf_sha3_256(ikm, sizeof ikm, salt, sizeof salt, info,
                             sizeof info, expected,
                             sizeof expected) == STEDY_OK);
  assert(stedy_hkdf_sha3_256(ikm, sizeof ikm, salt, sizeof salt, info,
                             sizeof info, output, sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  assert(stedy_hkdf_sha3_256(ikm, sizeof ikm, NULL, 0, NULL, 0, output,
                             sizeof output) == STEDY_OK);
  assert(!stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_hkdf_sha3_384(void) {
  uint8_t expected[42];
  uint8_t output[42];
  assert(stedy_hkdf_sha3_384(ikm, sizeof ikm, salt, sizeof salt, info,
                             sizeof info, expected,
                             sizeof expected) == STEDY_OK);
  assert(stedy_hkdf_sha3_384(ikm, sizeof ikm, salt, sizeof salt, info,
                             sizeof info, output, sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  assert(stedy_hkdf_sha3_384(ikm, sizeof ikm, NULL, 0, NULL, 0, output,
                             sizeof output) == STEDY_OK);
  assert(!stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_hkdf_sha3_512(void) {
  uint8_t expected[42];
  uint8_t output[42];
  assert(stedy_hkdf_sha3_512(ikm, sizeof ikm, salt, sizeof salt, info,
                             sizeof info, expected,
                             sizeof expected) == STEDY_OK);
  assert(stedy_hkdf_sha3_512(ikm, sizeof ikm, salt, sizeof salt, info,
                             sizeof info, output, sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  assert(stedy_hkdf_sha3_512(ikm, sizeof ikm, NULL, 0, NULL, 0, output,
                             sizeof output) == STEDY_OK);
  assert(!stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_pbkdf2_sha256(void) {
  uint8_t expected[40];
  uint8_t output[40];
  assert(stedy_pbkdf2_sha256(ikm, sizeof ikm, salt, sizeof salt, 5, expected,
                             sizeof expected) == STEDY_OK);
  assert(stedy_pbkdf2_sha256(ikm, sizeof ikm, salt, sizeof salt, 5, output,
                             sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_pbkdf2_sha384(void) {
  uint8_t expected[40];
  uint8_t output[40];
  assert(stedy_pbkdf2_sha384(ikm, sizeof ikm, salt, sizeof salt, 5, expected,
                             sizeof expected) == STEDY_OK);
  assert(stedy_pbkdf2_sha384(ikm, sizeof ikm, salt, sizeof salt, 5, output,
                             sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_pbkdf2_sha512(void) {
  uint8_t expected[40];
  uint8_t output[40];
  assert(stedy_pbkdf2_sha512(ikm, sizeof ikm, salt, sizeof salt, 5, expected,
                             sizeof expected) == STEDY_OK);
  assert(stedy_pbkdf2_sha512(ikm, sizeof ikm, salt, sizeof salt, 5, output,
                             sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_pbkdf2_sha3_224(void) {
  uint8_t expected[40];
  uint8_t output[40];
  assert(stedy_pbkdf2_sha3_224(ikm, sizeof ikm, salt, sizeof salt, 5, expected,
                               sizeof expected) == STEDY_OK);
  assert(stedy_pbkdf2_sha3_224(ikm, sizeof ikm, salt, sizeof salt, 5, output,
                               sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_pbkdf2_sha3_256(void) {
  uint8_t expected[40];
  uint8_t output[40];
  assert(stedy_pbkdf2_sha3_256(ikm, sizeof ikm, salt, sizeof salt, 5, expected,
                               sizeof expected) == STEDY_OK);
  assert(stedy_pbkdf2_sha3_256(ikm, sizeof ikm, salt, sizeof salt, 5, output,
                               sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_pbkdf2_sha3_384(void) {
  uint8_t expected[40];
  uint8_t output[40];
  assert(stedy_pbkdf2_sha3_384(ikm, sizeof ikm, salt, sizeof salt, 5, expected,
                               sizeof expected) == STEDY_OK);
  assert(stedy_pbkdf2_sha3_384(ikm, sizeof ikm, salt, sizeof salt, 5, output,
                               sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_pbkdf2_sha3_512(void) {
  uint8_t expected[40];
  uint8_t output[40];
  assert(stedy_pbkdf2_sha3_512(ikm, sizeof ikm, salt, sizeof salt, 5, expected,
                               sizeof expected) == STEDY_OK);
  assert(stedy_pbkdf2_sha3_512(ikm, sizeof ikm, salt, sizeof salt, 5, output,
                               sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

#ifdef STEDY_ARGON2
static void test_argon2(void) {
  uint8_t expected[3][32];
  static stedy_argon2_block memory[32];
  stedy_argon2_params params;
  uint8_t password[32];
  uint8_t argon2_salt[16];
  uint8_t secret[8];
  uint8_t associated_data[12];
#ifdef STEDY_STD
  uint8_t output[32];
#endif
  uint32_t variant;
  memset(password, 1, sizeof password);
  memset(argon2_salt, 2, sizeof argon2_salt);
  memset(secret, 3, sizeof secret);
  memset(associated_data, 4, sizeof associated_data);
  params.memory = 32;
  params.passes = 3;
  params.lanes = 4;
  params.threads = 4;
  for (variant = STEDY_ARGON2D; variant <= STEDY_ARGON2ID; variant++) {
    params.variant = variant;
    PUBLIC(password, sizeof password);
    PUBLIC(secret, sizeof secret);
    if (variant == STEDY_ARGON2I) {
      SECRET(password, sizeof password);
      SECRET(secret, sizeof secret);
    }
    assert(stedy_argon2_blocks(&params) == 32);
    assert(stedy_argon2_with_memory(
               &params, password, sizeof password, argon2_salt,
               sizeof argon2_salt, secret, sizeof secret, associated_data,
               sizeof associated_data, memory, 32, expected[variant],
               sizeof expected[variant]) == STEDY_OK);
#ifdef STEDY_STD
    assert(stedy_argon2(&params, password, sizeof password, argon2_salt,
                        sizeof argon2_salt, secret, sizeof secret,
                        associated_data, sizeof associated_data, output,
                        sizeof output) == STEDY_OK);
    assert(
        stedy_ct_eq(output, sizeof output, expected[variant], sizeof output));
#endif
  }
  assert(!stedy_ct_eq(expected[STEDY_ARGON2D], sizeof expected[0],
                      expected[STEDY_ARGON2I], sizeof expected[0]));
  assert(!stedy_ct_eq(expected[STEDY_ARGON2I], sizeof expected[0],
                      expected[STEDY_ARGON2ID], sizeof expected[0]));
}
#endif

#ifdef STEDY_HAZMAT
static void test_hkdf_sha1(void) {
  uint8_t expected[42];
  uint8_t output[42];
  assert(stedy_hkdf_sha1(ikm, sizeof ikm, salt, sizeof salt, info, sizeof info,
                         expected, sizeof expected) == STEDY_OK);
  assert(stedy_hkdf_sha1(ikm, sizeof ikm, salt, sizeof salt, info, sizeof info,
                         output, sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
  assert(stedy_hkdf_sha1(ikm, sizeof ikm, NULL, 0, NULL, 0, output,
                         sizeof output) == STEDY_OK);
  assert(!stedy_ct_eq(output, sizeof output, expected, sizeof output));
}

static void test_pbkdf2_sha1(void) {
  uint8_t expected[40];
  uint8_t output[40];
  assert(stedy_pbkdf2_sha1(ikm, sizeof ikm, salt, sizeof salt, 5, expected,
                           sizeof expected) == STEDY_OK);
  assert(stedy_pbkdf2_sha1(ikm, sizeof ikm, salt, sizeof salt, 5, output,
                           sizeof output) == STEDY_OK);
  assert(stedy_ct_eq(output, sizeof output, expected, sizeof output));
}
#endif

int main(void) {
  SECRET(ikm, sizeof ikm);
  test_hkdf_sha256();
  test_hkdf_sha384();
  test_hkdf_sha512();
  test_hkdf_sha3_224();
  test_hkdf_sha3_256();
  test_hkdf_sha3_384();
  test_hkdf_sha3_512();
  test_pbkdf2_sha256();
  test_pbkdf2_sha384();
  test_pbkdf2_sha512();
  test_pbkdf2_sha3_224();
  test_pbkdf2_sha3_256();
  test_pbkdf2_sha3_384();
  test_pbkdf2_sha3_512();
#ifdef STEDY_ARGON2
  test_argon2();
#endif
#ifdef STEDY_HAZMAT
  test_hkdf_sha1();
  test_pbkdf2_sha1();
#endif
  return 0;
}
