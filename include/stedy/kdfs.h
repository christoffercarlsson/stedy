#ifndef STEDY_KDFS_H
#define STEDY_KDFS_H

#include <stddef.h>
#include <stdint.h>

#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

int stedy_hkdf_sha256(const uint8_t *ikm, size_t ikm_size, const uint8_t *salt,
                      size_t salt_size, const uint8_t *info, size_t info_size,
                      uint8_t *output, size_t output_size);

int stedy_hkdf_sha384(const uint8_t *ikm, size_t ikm_size, const uint8_t *salt,
                      size_t salt_size, const uint8_t *info, size_t info_size,
                      uint8_t *output, size_t output_size);

int stedy_hkdf_sha512(const uint8_t *ikm, size_t ikm_size, const uint8_t *salt,
                      size_t salt_size, const uint8_t *info, size_t info_size,
                      uint8_t *output, size_t output_size);

int stedy_hkdf_sha3_224(const uint8_t *ikm, size_t ikm_size,
                        const uint8_t *salt, size_t salt_size,
                        const uint8_t *info, size_t info_size, uint8_t *output,
                        size_t output_size);

int stedy_hkdf_sha3_256(const uint8_t *ikm, size_t ikm_size,
                        const uint8_t *salt, size_t salt_size,
                        const uint8_t *info, size_t info_size, uint8_t *output,
                        size_t output_size);

int stedy_hkdf_sha3_384(const uint8_t *ikm, size_t ikm_size,
                        const uint8_t *salt, size_t salt_size,
                        const uint8_t *info, size_t info_size, uint8_t *output,
                        size_t output_size);

int stedy_hkdf_sha3_512(const uint8_t *ikm, size_t ikm_size,
                        const uint8_t *salt, size_t salt_size,
                        const uint8_t *info, size_t info_size, uint8_t *output,
                        size_t output_size);

int stedy_pbkdf2_sha256(const uint8_t *password, size_t password_size,
                        const uint8_t *salt, size_t salt_size,
                        uint32_t iterations, uint8_t *output,
                        size_t output_size);

int stedy_pbkdf2_sha384(const uint8_t *password, size_t password_size,
                        const uint8_t *salt, size_t salt_size,
                        uint32_t iterations, uint8_t *output,
                        size_t output_size);

int stedy_pbkdf2_sha512(const uint8_t *password, size_t password_size,
                        const uint8_t *salt, size_t salt_size,
                        uint32_t iterations, uint8_t *output,
                        size_t output_size);

int stedy_pbkdf2_sha3_224(const uint8_t *password, size_t password_size,
                          const uint8_t *salt, size_t salt_size,
                          uint32_t iterations, uint8_t *output,
                          size_t output_size);

int stedy_pbkdf2_sha3_256(const uint8_t *password, size_t password_size,
                          const uint8_t *salt, size_t salt_size,
                          uint32_t iterations, uint8_t *output,
                          size_t output_size);

int stedy_pbkdf2_sha3_384(const uint8_t *password, size_t password_size,
                          const uint8_t *salt, size_t salt_size,
                          uint32_t iterations, uint8_t *output,
                          size_t output_size);

int stedy_pbkdf2_sha3_512(const uint8_t *password, size_t password_size,
                          const uint8_t *salt, size_t salt_size,
                          uint32_t iterations, uint8_t *output,
                          size_t output_size);

#ifdef STEDY_ARGON2

#define STEDY_ARGON2D 0
#define STEDY_ARGON2I 1
#define STEDY_ARGON2ID 2

typedef struct stedy_argon2_params {
  uint32_t variant;
  uint32_t memory;
  uint32_t passes;
  uint32_t lanes;
  uint32_t threads;
} stedy_argon2_params;

typedef struct stedy_argon2_block {
  uint64_t words[128];
} stedy_argon2_block;

size_t stedy_argon2_blocks(const stedy_argon2_params *params);

int stedy_argon2_with_memory(const stedy_argon2_params *params,
                             const uint8_t *password, size_t password_size,
                             const uint8_t *salt, size_t salt_size,
                             const uint8_t *secret, size_t secret_size,
                             const uint8_t *associated_data,
                             size_t associated_data_size,
                             stedy_argon2_block *memory, size_t memory_blocks,
                             uint8_t *output, size_t output_size);

#ifdef STEDY_STD
int stedy_argon2(const stedy_argon2_params *params, const uint8_t *password,
                 size_t password_size, const uint8_t *salt, size_t salt_size,
                 const uint8_t *secret, size_t secret_size,
                 const uint8_t *associated_data, size_t associated_data_size,
                 uint8_t *output, size_t output_size);
#endif

#endif

#ifdef STEDY_HAZMAT

int stedy_hkdf_sha1(const uint8_t *ikm, size_t ikm_size, const uint8_t *salt,
                    size_t salt_size, const uint8_t *info, size_t info_size,
                    uint8_t *output, size_t output_size);

int stedy_pbkdf2_sha1(const uint8_t *password, size_t password_size,
                      const uint8_t *salt, size_t salt_size,
                      uint32_t iterations, uint8_t *output, size_t output_size);

#endif

#ifdef __cplusplus
}
#endif

#endif
