#undef NDEBUG

#include "secret.h"

#include <stedy/ciphers.h>
#include <stedy/error.h>
#include <stedy/memory.h>

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef STEDY_HAZMAT

static const uint8_t key[32] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};

static const uint8_t nonce[24] = {
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
    0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57};

static void fill(uint8_t *data, size_t size) {
  size_t i;
  for (i = 0; i < size; i++) {
    data[i] = (uint8_t)((i * 7U) + 3U);
  }
}

static void test_chacha20(void) {
  uint8_t expected[150];
  uint8_t data[150];
  uint8_t plain[150];
  stedy_chacha20_state state;
  fill(plain, sizeof plain);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_chacha20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_chacha20_apply_keystream(&state, data, sizeof data) == STEDY_OK);
  assert(!stedy_ct_eq(data, sizeof data, plain, sizeof data));
  memcpy(expected, data, sizeof expected);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_chacha20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_chacha20_apply_keystream(&state, data, 17) == STEDY_OK);
  assert(stedy_chacha20_apply_keystream(&state, data + 17, 0) == STEDY_OK);
  assert(stedy_chacha20_apply_keystream(&state, data + 17, sizeof data - 17) ==
         STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, expected, sizeof data));
  assert(stedy_chacha20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_chacha20_apply_keystream(&state, data, sizeof data) == STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, plain, sizeof data));
  assert(stedy_chacha20_seek(&state, 5) == STEDY_OK);
  assert(stedy_chacha20_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(!stedy_ct_eq(data, 70, plain, 70));
  assert(stedy_chacha20_seek(&state, 5) == STEDY_OK);
  assert(stedy_chacha20_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(stedy_ct_eq(data, 70, plain, 70));
  stedy_wipe(&state, sizeof state);
}

static void test_xchacha20(void) {
  uint8_t expected[150];
  uint8_t data[150];
  uint8_t plain[150];
  stedy_xchacha20_state state;
  fill(plain, sizeof plain);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_xchacha20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_xchacha20_apply_keystream(&state, data, sizeof data) ==
         STEDY_OK);
  assert(!stedy_ct_eq(data, sizeof data, plain, sizeof data));
  memcpy(expected, data, sizeof expected);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_xchacha20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_xchacha20_apply_keystream(&state, data, 17) == STEDY_OK);
  assert(stedy_xchacha20_apply_keystream(&state, data + 17, 0) == STEDY_OK);
  assert(stedy_xchacha20_apply_keystream(&state, data + 17, sizeof data - 17) ==
         STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, expected, sizeof data));
  assert(stedy_xchacha20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_xchacha20_apply_keystream(&state, data, sizeof data) ==
         STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, plain, sizeof data));
  assert(stedy_xchacha20_seek(&state, 5) == STEDY_OK);
  assert(stedy_xchacha20_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(!stedy_ct_eq(data, 70, plain, 70));
  assert(stedy_xchacha20_seek(&state, 5) == STEDY_OK);
  assert(stedy_xchacha20_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(stedy_ct_eq(data, 70, plain, 70));
  stedy_wipe(&state, sizeof state);
}

static void test_salsa20(void) {
  uint8_t expected[150];
  uint8_t data[150];
  uint8_t plain[150];
  stedy_salsa20_state state;
  fill(plain, sizeof plain);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_salsa20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_salsa20_apply_keystream(&state, data, sizeof data) == STEDY_OK);
  assert(!stedy_ct_eq(data, sizeof data, plain, sizeof data));
  memcpy(expected, data, sizeof expected);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_salsa20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_salsa20_apply_keystream(&state, data, 17) == STEDY_OK);
  assert(stedy_salsa20_apply_keystream(&state, data + 17, 0) == STEDY_OK);
  assert(stedy_salsa20_apply_keystream(&state, data + 17, sizeof data - 17) ==
         STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, expected, sizeof data));
  assert(stedy_salsa20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_salsa20_apply_keystream(&state, data, sizeof data) == STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, plain, sizeof data));
  assert(stedy_salsa20_seek(&state, 5) == STEDY_OK);
  assert(stedy_salsa20_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(!stedy_ct_eq(data, 70, plain, 70));
  assert(stedy_salsa20_seek(&state, 5) == STEDY_OK);
  assert(stedy_salsa20_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(stedy_ct_eq(data, 70, plain, 70));
  stedy_wipe(&state, sizeof state);
}

static void test_xsalsa20(void) {
  uint8_t expected[150];
  uint8_t data[150];
  uint8_t plain[150];
  stedy_xsalsa20_state state;
  fill(plain, sizeof plain);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_xsalsa20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_xsalsa20_apply_keystream(&state, data, sizeof data) == STEDY_OK);
  assert(!stedy_ct_eq(data, sizeof data, plain, sizeof data));
  memcpy(expected, data, sizeof expected);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_xsalsa20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_xsalsa20_apply_keystream(&state, data, 17) == STEDY_OK);
  assert(stedy_xsalsa20_apply_keystream(&state, data + 17, 0) == STEDY_OK);
  assert(stedy_xsalsa20_apply_keystream(&state, data + 17, sizeof data - 17) ==
         STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, expected, sizeof data));
  assert(stedy_xsalsa20_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_xsalsa20_apply_keystream(&state, data, sizeof data) == STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, plain, sizeof data));
  assert(stedy_xsalsa20_seek(&state, 5) == STEDY_OK);
  assert(stedy_xsalsa20_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(!stedy_ct_eq(data, 70, plain, 70));
  assert(stedy_xsalsa20_seek(&state, 5) == STEDY_OK);
  assert(stedy_xsalsa20_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(stedy_ct_eq(data, 70, plain, 70));
  stedy_wipe(&state, sizeof state);
}

#ifdef STEDY_AES
static void test_aes128_ctr(void) {
  uint8_t expected[150];
  uint8_t data[150];
  uint8_t plain[150];
  stedy_aes128_ctr_state state;
  fill(plain, sizeof plain);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_aes128_ctr_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_aes128_ctr_apply_keystream(&state, data, sizeof data) ==
         STEDY_OK);
  assert(!stedy_ct_eq(data, sizeof data, plain, sizeof data));
  memcpy(expected, data, sizeof expected);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_aes128_ctr_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_aes128_ctr_apply_keystream(&state, data, 17) == STEDY_OK);
  assert(stedy_aes128_ctr_apply_keystream(&state, data + 17, 0) == STEDY_OK);
  assert(stedy_aes128_ctr_apply_keystream(&state, data + 17,
                                          sizeof data - 17) == STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, expected, sizeof data));
  assert(stedy_aes128_ctr_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_aes128_ctr_apply_keystream(&state, data, sizeof data) ==
         STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, plain, sizeof data));
  assert(stedy_aes128_ctr_seek(&state, 5) == STEDY_OK);
  assert(stedy_aes128_ctr_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(!stedy_ct_eq(data, 70, plain, 70));
  assert(stedy_aes128_ctr_seek(&state, 5) == STEDY_OK);
  assert(stedy_aes128_ctr_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(stedy_ct_eq(data, 70, plain, 70));
  stedy_wipe(&state, sizeof state);
}

static void test_aes256_ctr(void) {
  uint8_t expected[150];
  uint8_t data[150];
  uint8_t plain[150];
  stedy_aes256_ctr_state state;
  fill(plain, sizeof plain);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_aes256_ctr_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_aes256_ctr_apply_keystream(&state, data, sizeof data) ==
         STEDY_OK);
  assert(!stedy_ct_eq(data, sizeof data, plain, sizeof data));
  memcpy(expected, data, sizeof expected);
  fill(data, sizeof data);
  SECRET(data, sizeof data);
  assert(stedy_aes256_ctr_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_aes256_ctr_apply_keystream(&state, data, 17) == STEDY_OK);
  assert(stedy_aes256_ctr_apply_keystream(&state, data + 17, 0) == STEDY_OK);
  assert(stedy_aes256_ctr_apply_keystream(&state, data + 17,
                                          sizeof data - 17) == STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, expected, sizeof data));
  assert(stedy_aes256_ctr_init(&state, key, nonce) == STEDY_OK);
  assert(stedy_aes256_ctr_apply_keystream(&state, data, sizeof data) ==
         STEDY_OK);
  assert(stedy_ct_eq(data, sizeof data, plain, sizeof data));
  assert(stedy_aes256_ctr_seek(&state, 5) == STEDY_OK);
  assert(stedy_aes256_ctr_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(!stedy_ct_eq(data, 70, plain, 70));
  assert(stedy_aes256_ctr_seek(&state, 5) == STEDY_OK);
  assert(stedy_aes256_ctr_apply_keystream(&state, data, 70) == STEDY_OK);
  assert(stedy_ct_eq(data, 70, plain, 70));
  stedy_wipe(&state, sizeof state);
}

static void test_aes_ctr_is_accelerated(void) {
#if (defined(__aarch64__) && defined(STEDY_TARGET_FEATURE_AES)) ||              \
    ((defined(__x86_64__) || defined(__i386__)) &&                             \
     defined(STEDY_TARGET_FEATURE_AES) &&                                      \
     defined(STEDY_TARGET_FEATURE_PCLMULQDQ))
  assert(stedy_aes128_ctr_is_accelerated());
  assert(stedy_aes256_ctr_is_accelerated());
#else
  assert(!stedy_aes128_ctr_is_accelerated());
  assert(!stedy_aes256_ctr_is_accelerated());
#endif
}
#endif

#endif

int main(void) {
#ifdef STEDY_HAZMAT
  SECRET(key, sizeof key);
  test_chacha20();
  test_xchacha20();
  test_salsa20();
  test_xsalsa20();
#ifdef STEDY_AES
  test_aes128_ctr();
  test_aes256_ctr();
  test_aes_ctr_is_accelerated();
#endif
#endif
  return 0;
}
