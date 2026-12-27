#ifndef STEDY_CSPRNGS_H
#define STEDY_CSPRNGS_H

#include <stddef.h>
#include <stdint.h>

#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

#define STEDY_CSPRNG_SEED_SIZE 96

typedef struct stedy_csprng {
  uint64_t opaque[STEDY_CSPRNG_WORDS];
} stedy_csprng;

int stedy_csprng_from(const uint8_t seed[STEDY_CSPRNG_SEED_SIZE],
                      stedy_csprng *csprng);

int stedy_csprng_fill(stedy_csprng *csprng, uint8_t *bytes, size_t bytes_size);

int stedy_csprng_next_u32(stedy_csprng *csprng, uint32_t *value);

int stedy_csprng_next_u64(stedy_csprng *csprng, uint64_t *value);

#ifdef STEDY_AES

#define STEDY_AES128_CTR_CSPRNG_SEED_SIZE 64

typedef struct stedy_aes128_ctr_csprng {
  uint64_t opaque[STEDY_AES128_CTR_CSPRNG_WORDS];
} stedy_aes128_ctr_csprng;

int stedy_aes128_ctr_csprng_from(
    const uint8_t seed[STEDY_AES128_CTR_CSPRNG_SEED_SIZE],
    stedy_aes128_ctr_csprng *csprng);

int stedy_aes128_ctr_csprng_fill(stedy_aes128_ctr_csprng *csprng,
                                 uint8_t *bytes, size_t bytes_size);

int stedy_aes128_ctr_csprng_next_u32(stedy_aes128_ctr_csprng *csprng,
                                     uint32_t *value);

int stedy_aes128_ctr_csprng_next_u64(stedy_aes128_ctr_csprng *csprng,
                                     uint64_t *value);

#define STEDY_AES256_CTR_CSPRNG_SEED_SIZE 96

typedef struct stedy_aes256_ctr_csprng {
  uint64_t opaque[STEDY_AES256_CTR_CSPRNG_WORDS];
} stedy_aes256_ctr_csprng;

int stedy_aes256_ctr_csprng_from(
    const uint8_t seed[STEDY_AES256_CTR_CSPRNG_SEED_SIZE],
    stedy_aes256_ctr_csprng *csprng);

int stedy_aes256_ctr_csprng_fill(stedy_aes256_ctr_csprng *csprng,
                                 uint8_t *bytes, size_t bytes_size);

int stedy_aes256_ctr_csprng_next_u32(stedy_aes256_ctr_csprng *csprng,
                                     uint32_t *value);

int stedy_aes256_ctr_csprng_next_u64(stedy_aes256_ctr_csprng *csprng,
                                     uint64_t *value);

#endif

#define STEDY_HMAC_DRBG_SHA256_SEED_SIZE 32
#define STEDY_HMAC_DRBG_SHA256_MIN_ENTROPY_SIZE 32

typedef struct stedy_hmac_drbg_sha256 {
  uint64_t opaque[STEDY_HMAC_DRBG_SHA256_WORDS];
} stedy_hmac_drbg_sha256;

int stedy_hmac_drbg_sha256_from(
    const uint8_t seed[STEDY_HMAC_DRBG_SHA256_SEED_SIZE],
    stedy_hmac_drbg_sha256 *csprng);

int stedy_hmac_drbg_sha256_instantiate(const uint8_t *entropy,
                                       size_t entropy_size,
                                       const uint8_t *nonce, size_t nonce_size,
                                       stedy_hmac_drbg_sha256 *csprng);

int stedy_hmac_drbg_sha256_fill(stedy_hmac_drbg_sha256 *csprng, uint8_t *bytes,
                                size_t bytes_size);

int stedy_hmac_drbg_sha256_next_u32(stedy_hmac_drbg_sha256 *csprng,
                                    uint32_t *value);

int stedy_hmac_drbg_sha256_next_u64(stedy_hmac_drbg_sha256 *csprng,
                                    uint64_t *value);

#define STEDY_HMAC_DRBG_SHA384_SEED_SIZE 48
#define STEDY_HMAC_DRBG_SHA384_MIN_ENTROPY_SIZE 32

typedef struct stedy_hmac_drbg_sha384 {
  uint64_t opaque[STEDY_HMAC_DRBG_SHA384_WORDS];
} stedy_hmac_drbg_sha384;

int stedy_hmac_drbg_sha384_from(
    const uint8_t seed[STEDY_HMAC_DRBG_SHA384_SEED_SIZE],
    stedy_hmac_drbg_sha384 *csprng);

int stedy_hmac_drbg_sha384_instantiate(const uint8_t *entropy,
                                       size_t entropy_size,
                                       const uint8_t *nonce, size_t nonce_size,
                                       stedy_hmac_drbg_sha384 *csprng);

int stedy_hmac_drbg_sha384_fill(stedy_hmac_drbg_sha384 *csprng, uint8_t *bytes,
                                size_t bytes_size);

int stedy_hmac_drbg_sha384_next_u32(stedy_hmac_drbg_sha384 *csprng,
                                    uint32_t *value);

int stedy_hmac_drbg_sha384_next_u64(stedy_hmac_drbg_sha384 *csprng,
                                    uint64_t *value);

#define STEDY_HMAC_DRBG_SHA512_SEED_SIZE 64
#define STEDY_HMAC_DRBG_SHA512_MIN_ENTROPY_SIZE 32

typedef struct stedy_hmac_drbg_sha512 {
  uint64_t opaque[STEDY_HMAC_DRBG_SHA512_WORDS];
} stedy_hmac_drbg_sha512;

int stedy_hmac_drbg_sha512_from(
    const uint8_t seed[STEDY_HMAC_DRBG_SHA512_SEED_SIZE],
    stedy_hmac_drbg_sha512 *csprng);

int stedy_hmac_drbg_sha512_instantiate(const uint8_t *entropy,
                                       size_t entropy_size,
                                       const uint8_t *nonce, size_t nonce_size,
                                       stedy_hmac_drbg_sha512 *csprng);

int stedy_hmac_drbg_sha512_fill(stedy_hmac_drbg_sha512 *csprng, uint8_t *bytes,
                                size_t bytes_size);

int stedy_hmac_drbg_sha512_next_u32(stedy_hmac_drbg_sha512 *csprng,
                                    uint32_t *value);

int stedy_hmac_drbg_sha512_next_u64(stedy_hmac_drbg_sha512 *csprng,
                                    uint64_t *value);

#ifdef __cplusplus
}
#endif

#endif
