#ifndef STEDY_MACS_H
#define STEDY_MACS_H

#include <stddef.h>
#include <stdint.h>

#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

#define STEDY_HMAC_SHA256_CODE_SIZE 32

typedef struct stedy_hmac_sha256_state {
  uint64_t opaque[STEDY_HMAC_SHA256_STATE_WORDS];
} stedy_hmac_sha256_state;

int stedy_hmac_sha256_init(stedy_hmac_sha256_state *state, const uint8_t *key,
                           size_t key_size);

int stedy_hmac_sha256_update(stedy_hmac_sha256_state *state,
                             const uint8_t *message, size_t message_size);

int stedy_hmac_sha256_finalize(stedy_hmac_sha256_state *state,
                               uint8_t code[STEDY_HMAC_SHA256_CODE_SIZE]);

int stedy_hmac_sha256_verify(stedy_hmac_sha256_state *state,
                             const uint8_t code[STEDY_HMAC_SHA256_CODE_SIZE]);

#define STEDY_HMAC_SHA384_CODE_SIZE 48

typedef struct stedy_hmac_sha384_state {
  uint64_t opaque[STEDY_HMAC_SHA384_STATE_WORDS];
} stedy_hmac_sha384_state;

int stedy_hmac_sha384_init(stedy_hmac_sha384_state *state, const uint8_t *key,
                           size_t key_size);

int stedy_hmac_sha384_update(stedy_hmac_sha384_state *state,
                             const uint8_t *message, size_t message_size);

int stedy_hmac_sha384_finalize(stedy_hmac_sha384_state *state,
                               uint8_t code[STEDY_HMAC_SHA384_CODE_SIZE]);

int stedy_hmac_sha384_verify(stedy_hmac_sha384_state *state,
                             const uint8_t code[STEDY_HMAC_SHA384_CODE_SIZE]);

#define STEDY_HMAC_SHA512_CODE_SIZE 64

typedef struct stedy_hmac_sha512_state {
  uint64_t opaque[STEDY_HMAC_SHA512_STATE_WORDS];
} stedy_hmac_sha512_state;

int stedy_hmac_sha512_init(stedy_hmac_sha512_state *state, const uint8_t *key,
                           size_t key_size);

int stedy_hmac_sha512_update(stedy_hmac_sha512_state *state,
                             const uint8_t *message, size_t message_size);

int stedy_hmac_sha512_finalize(stedy_hmac_sha512_state *state,
                               uint8_t code[STEDY_HMAC_SHA512_CODE_SIZE]);

int stedy_hmac_sha512_verify(stedy_hmac_sha512_state *state,
                             const uint8_t code[STEDY_HMAC_SHA512_CODE_SIZE]);

#define STEDY_HMAC_SHA3_224_CODE_SIZE 28

typedef struct stedy_hmac_sha3_224_state {
  uint64_t opaque[STEDY_HMAC_SHA3_224_STATE_WORDS];
} stedy_hmac_sha3_224_state;

int stedy_hmac_sha3_224_init(stedy_hmac_sha3_224_state *state,
                             const uint8_t *key, size_t key_size);

int stedy_hmac_sha3_224_update(stedy_hmac_sha3_224_state *state,
                               const uint8_t *message, size_t message_size);

int stedy_hmac_sha3_224_finalize(stedy_hmac_sha3_224_state *state,
                                 uint8_t code[STEDY_HMAC_SHA3_224_CODE_SIZE]);

int stedy_hmac_sha3_224_verify(
    stedy_hmac_sha3_224_state *state,
    const uint8_t code[STEDY_HMAC_SHA3_224_CODE_SIZE]);

#define STEDY_HMAC_SHA3_256_CODE_SIZE 32

typedef struct stedy_hmac_sha3_256_state {
  uint64_t opaque[STEDY_HMAC_SHA3_256_STATE_WORDS];
} stedy_hmac_sha3_256_state;

int stedy_hmac_sha3_256_init(stedy_hmac_sha3_256_state *state,
                             const uint8_t *key, size_t key_size);

int stedy_hmac_sha3_256_update(stedy_hmac_sha3_256_state *state,
                               const uint8_t *message, size_t message_size);

int stedy_hmac_sha3_256_finalize(stedy_hmac_sha3_256_state *state,
                                 uint8_t code[STEDY_HMAC_SHA3_256_CODE_SIZE]);

int stedy_hmac_sha3_256_verify(
    stedy_hmac_sha3_256_state *state,
    const uint8_t code[STEDY_HMAC_SHA3_256_CODE_SIZE]);

#define STEDY_HMAC_SHA3_384_CODE_SIZE 48

typedef struct stedy_hmac_sha3_384_state {
  uint64_t opaque[STEDY_HMAC_SHA3_384_STATE_WORDS];
} stedy_hmac_sha3_384_state;

int stedy_hmac_sha3_384_init(stedy_hmac_sha3_384_state *state,
                             const uint8_t *key, size_t key_size);

int stedy_hmac_sha3_384_update(stedy_hmac_sha3_384_state *state,
                               const uint8_t *message, size_t message_size);

int stedy_hmac_sha3_384_finalize(stedy_hmac_sha3_384_state *state,
                                 uint8_t code[STEDY_HMAC_SHA3_384_CODE_SIZE]);

int stedy_hmac_sha3_384_verify(
    stedy_hmac_sha3_384_state *state,
    const uint8_t code[STEDY_HMAC_SHA3_384_CODE_SIZE]);

#define STEDY_HMAC_SHA3_512_CODE_SIZE 64

typedef struct stedy_hmac_sha3_512_state {
  uint64_t opaque[STEDY_HMAC_SHA3_512_STATE_WORDS];
} stedy_hmac_sha3_512_state;

int stedy_hmac_sha3_512_init(stedy_hmac_sha3_512_state *state,
                             const uint8_t *key, size_t key_size);

int stedy_hmac_sha3_512_update(stedy_hmac_sha3_512_state *state,
                               const uint8_t *message, size_t message_size);

int stedy_hmac_sha3_512_finalize(stedy_hmac_sha3_512_state *state,
                                 uint8_t code[STEDY_HMAC_SHA3_512_CODE_SIZE]);

int stedy_hmac_sha3_512_verify(
    stedy_hmac_sha3_512_state *state,
    const uint8_t code[STEDY_HMAC_SHA3_512_CODE_SIZE]);

#ifdef STEDY_HAZMAT

#define STEDY_HMAC_SHA1_CODE_SIZE 20

typedef struct stedy_hmac_sha1_state {
  uint64_t opaque[STEDY_HMAC_SHA1_STATE_WORDS];
} stedy_hmac_sha1_state;

int stedy_hmac_sha1_init(stedy_hmac_sha1_state *state, const uint8_t *key,
                         size_t key_size);

int stedy_hmac_sha1_update(stedy_hmac_sha1_state *state, const uint8_t *message,
                           size_t message_size);

int stedy_hmac_sha1_finalize(stedy_hmac_sha1_state *state,
                             uint8_t code[STEDY_HMAC_SHA1_CODE_SIZE]);

int stedy_hmac_sha1_verify(stedy_hmac_sha1_state *state,
                           const uint8_t code[STEDY_HMAC_SHA1_CODE_SIZE]);

#endif

#ifdef __cplusplus
}
#endif

#endif
