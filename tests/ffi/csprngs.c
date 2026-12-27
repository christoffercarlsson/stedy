#undef NDEBUG

#include "secret.h"

#include <stedy/csprngs.h>
#include <stedy/error.h>
#include <stedy/memory.h>

#include <assert.h>
#include <stdint.h>
#include <string.h>

static void test_csprng(void) {
  uint8_t expected[32];
  uint8_t seed[STEDY_CSPRNG_SEED_SIZE];
  uint8_t bytes[32];
  uint32_t a = 0;
  uint64_t b = 0;
  stedy_csprng csprng;
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_csprng_from(seed, &csprng) == STEDY_OK);
  assert(stedy_csprng_fill(&csprng, expected, sizeof expected) == STEDY_OK);
  assert(stedy_csprng_from(seed, &csprng) == STEDY_OK);
  assert(stedy_csprng_fill(&csprng, bytes, sizeof bytes) == STEDY_OK);
  assert(stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_csprng_fill(&csprng, bytes, sizeof bytes) == STEDY_OK);
  assert(!stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_csprng_next_u32(&csprng, &a) == STEDY_OK);
  assert(stedy_csprng_next_u64(&csprng, &b) == STEDY_OK);
  stedy_wipe(&csprng, sizeof csprng);
}

#ifdef STEDY_AES
static void test_aes128_ctr_csprng(void) {
  uint8_t expected[32];
  uint8_t seed[STEDY_AES128_CTR_CSPRNG_SEED_SIZE];
  uint8_t bytes[32];
  uint32_t a = 0;
  uint64_t b = 0;
  stedy_aes128_ctr_csprng csprng;
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_aes128_ctr_csprng_from(seed, &csprng) == STEDY_OK);
  assert(stedy_aes128_ctr_csprng_fill(&csprng, expected, sizeof expected) ==
         STEDY_OK);
  assert(stedy_aes128_ctr_csprng_from(seed, &csprng) == STEDY_OK);
  assert(stedy_aes128_ctr_csprng_fill(&csprng, bytes, sizeof bytes) ==
         STEDY_OK);
  assert(stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_aes128_ctr_csprng_fill(&csprng, bytes, sizeof bytes) ==
         STEDY_OK);
  assert(!stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_aes128_ctr_csprng_next_u32(&csprng, &a) == STEDY_OK);
  assert(stedy_aes128_ctr_csprng_next_u64(&csprng, &b) == STEDY_OK);
  stedy_wipe(&csprng, sizeof csprng);
}

static void test_aes256_ctr_csprng(void) {
  uint8_t expected[32];
  uint8_t seed[STEDY_AES256_CTR_CSPRNG_SEED_SIZE];
  uint8_t bytes[32];
  uint32_t a = 0;
  uint64_t b = 0;
  stedy_aes256_ctr_csprng csprng;
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_aes256_ctr_csprng_from(seed, &csprng) == STEDY_OK);
  assert(stedy_aes256_ctr_csprng_fill(&csprng, expected, sizeof expected) ==
         STEDY_OK);
  assert(stedy_aes256_ctr_csprng_from(seed, &csprng) == STEDY_OK);
  assert(stedy_aes256_ctr_csprng_fill(&csprng, bytes, sizeof bytes) ==
         STEDY_OK);
  assert(stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_aes256_ctr_csprng_fill(&csprng, bytes, sizeof bytes) ==
         STEDY_OK);
  assert(!stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_aes256_ctr_csprng_next_u32(&csprng, &a) == STEDY_OK);
  assert(stedy_aes256_ctr_csprng_next_u64(&csprng, &b) == STEDY_OK);
  stedy_wipe(&csprng, sizeof csprng);
}
#endif

static void test_hmac_drbg_sha256(void) {
  uint8_t expected[32];
  uint8_t entropy[40];
  uint8_t nonce[16];
  uint8_t seed[STEDY_HMAC_DRBG_SHA256_SEED_SIZE];
  uint8_t bytes[32];
  uint32_t a = 0;
  uint64_t b = 0;
  stedy_hmac_drbg_sha256 csprng;
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_hmac_drbg_sha256_from(seed, &csprng) == STEDY_OK);
  assert(stedy_hmac_drbg_sha256_fill(&csprng, expected, sizeof expected) ==
         STEDY_OK);
  assert(stedy_hmac_drbg_sha256_from(seed, &csprng) == STEDY_OK);
  assert(stedy_hmac_drbg_sha256_fill(&csprng, bytes, sizeof bytes) == STEDY_OK);
  assert(stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_hmac_drbg_sha256_fill(&csprng, bytes, sizeof bytes) == STEDY_OK);
  assert(!stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_hmac_drbg_sha256_next_u32(&csprng, &a) == STEDY_OK);
  assert(stedy_hmac_drbg_sha256_next_u64(&csprng, &b) == STEDY_OK);
  memset(entropy, 2, sizeof entropy);
  SECRET(entropy, sizeof entropy);
  memset(nonce, 3, sizeof nonce);
  assert(stedy_hmac_drbg_sha256_instantiate(entropy, sizeof entropy, nonce,
                                            sizeof nonce, &csprng) == STEDY_OK);
  assert(stedy_hmac_drbg_sha256_fill(&csprng, bytes, sizeof bytes) == STEDY_OK);
  assert(!stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  stedy_wipe(&csprng, sizeof csprng);
}

static void test_hmac_drbg_sha384(void) {
  uint8_t expected[32];
  uint8_t entropy[40];
  uint8_t nonce[16];
  uint8_t seed[STEDY_HMAC_DRBG_SHA384_SEED_SIZE];
  uint8_t bytes[32];
  uint32_t a = 0;
  uint64_t b = 0;
  stedy_hmac_drbg_sha384 csprng;
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_hmac_drbg_sha384_from(seed, &csprng) == STEDY_OK);
  assert(stedy_hmac_drbg_sha384_fill(&csprng, expected, sizeof expected) ==
         STEDY_OK);
  assert(stedy_hmac_drbg_sha384_from(seed, &csprng) == STEDY_OK);
  assert(stedy_hmac_drbg_sha384_fill(&csprng, bytes, sizeof bytes) == STEDY_OK);
  assert(stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_hmac_drbg_sha384_fill(&csprng, bytes, sizeof bytes) == STEDY_OK);
  assert(!stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_hmac_drbg_sha384_next_u32(&csprng, &a) == STEDY_OK);
  assert(stedy_hmac_drbg_sha384_next_u64(&csprng, &b) == STEDY_OK);
  memset(entropy, 2, sizeof entropy);
  SECRET(entropy, sizeof entropy);
  memset(nonce, 3, sizeof nonce);
  assert(stedy_hmac_drbg_sha384_instantiate(entropy, sizeof entropy, nonce,
                                            sizeof nonce, &csprng) == STEDY_OK);
  assert(stedy_hmac_drbg_sha384_fill(&csprng, bytes, sizeof bytes) == STEDY_OK);
  assert(!stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  stedy_wipe(&csprng, sizeof csprng);
}

static void test_hmac_drbg_sha512(void) {
  uint8_t expected[32];
  uint8_t entropy[40];
  uint8_t nonce[16];
  uint8_t seed[STEDY_HMAC_DRBG_SHA512_SEED_SIZE];
  uint8_t bytes[32];
  uint32_t a = 0;
  uint64_t b = 0;
  stedy_hmac_drbg_sha512 csprng;
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_hmac_drbg_sha512_from(seed, &csprng) == STEDY_OK);
  assert(stedy_hmac_drbg_sha512_fill(&csprng, expected, sizeof expected) ==
         STEDY_OK);
  assert(stedy_hmac_drbg_sha512_from(seed, &csprng) == STEDY_OK);
  assert(stedy_hmac_drbg_sha512_fill(&csprng, bytes, sizeof bytes) == STEDY_OK);
  assert(stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_hmac_drbg_sha512_fill(&csprng, bytes, sizeof bytes) == STEDY_OK);
  assert(!stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  assert(stedy_hmac_drbg_sha512_next_u32(&csprng, &a) == STEDY_OK);
  assert(stedy_hmac_drbg_sha512_next_u64(&csprng, &b) == STEDY_OK);
  memset(entropy, 2, sizeof entropy);
  SECRET(entropy, sizeof entropy);
  memset(nonce, 3, sizeof nonce);
  assert(stedy_hmac_drbg_sha512_instantiate(entropy, sizeof entropy, nonce,
                                            sizeof nonce, &csprng) == STEDY_OK);
  assert(stedy_hmac_drbg_sha512_fill(&csprng, bytes, sizeof bytes) == STEDY_OK);
  assert(!stedy_ct_eq(bytes, sizeof bytes, expected, sizeof bytes));
  stedy_wipe(&csprng, sizeof csprng);
}

int main(void) {
  test_csprng();
#ifdef STEDY_AES
  test_aes128_ctr_csprng();
  test_aes256_ctr_csprng();
#endif
  test_hmac_drbg_sha256();
  test_hmac_drbg_sha384();
  test_hmac_drbg_sha512();
  return 0;
}
