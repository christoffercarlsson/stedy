#ifndef STEDY_HASHES_H
#define STEDY_HASHES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

#define STEDY_BLAKE2B_MAX_KEY_SIZE 64
#define STEDY_BLAKE2S_MAX_KEY_SIZE 32

#define STEDY_SHA256_DIGEST_SIZE 32

typedef struct stedy_sha256_state {
  uint64_t opaque[STEDY_SHA256_STATE_WORDS];
} stedy_sha256_state;

bool stedy_sha256_is_accelerated(void);

int stedy_sha256(const uint8_t *message, size_t message_size,
                 uint8_t digest[STEDY_SHA256_DIGEST_SIZE]);

int stedy_sha256_init(stedy_sha256_state *state);

int stedy_sha256_update(stedy_sha256_state *state, const uint8_t *message,
                        size_t message_size);

int stedy_sha256_finalize(stedy_sha256_state *state,
                          uint8_t digest[STEDY_SHA256_DIGEST_SIZE]);

#define STEDY_SHA384_DIGEST_SIZE 48

typedef struct stedy_sha384_state {
  uint64_t opaque[STEDY_SHA384_STATE_WORDS];
} stedy_sha384_state;

bool stedy_sha384_is_accelerated(void);

int stedy_sha384(const uint8_t *message, size_t message_size,
                 uint8_t digest[STEDY_SHA384_DIGEST_SIZE]);

int stedy_sha384_init(stedy_sha384_state *state);

int stedy_sha384_update(stedy_sha384_state *state, const uint8_t *message,
                        size_t message_size);

int stedy_sha384_finalize(stedy_sha384_state *state,
                          uint8_t digest[STEDY_SHA384_DIGEST_SIZE]);

#define STEDY_SHA512_DIGEST_SIZE 64

typedef struct stedy_sha512_state {
  uint64_t opaque[STEDY_SHA512_STATE_WORDS];
} stedy_sha512_state;

bool stedy_sha512_is_accelerated(void);

int stedy_sha512(const uint8_t *message, size_t message_size,
                 uint8_t digest[STEDY_SHA512_DIGEST_SIZE]);

int stedy_sha512_init(stedy_sha512_state *state);

int stedy_sha512_update(stedy_sha512_state *state, const uint8_t *message,
                        size_t message_size);

int stedy_sha512_finalize(stedy_sha512_state *state,
                          uint8_t digest[STEDY_SHA512_DIGEST_SIZE]);

#define STEDY_SHA3_224_DIGEST_SIZE 28

typedef struct stedy_sha3_224_state {
  uint64_t opaque[STEDY_SHA3_224_STATE_WORDS];
} stedy_sha3_224_state;

int stedy_sha3_224(const uint8_t *message, size_t message_size,
                   uint8_t digest[STEDY_SHA3_224_DIGEST_SIZE]);

int stedy_sha3_224_init(stedy_sha3_224_state *state);

int stedy_sha3_224_update(stedy_sha3_224_state *state, const uint8_t *message,
                          size_t message_size);

int stedy_sha3_224_finalize(stedy_sha3_224_state *state,
                            uint8_t digest[STEDY_SHA3_224_DIGEST_SIZE]);

#define STEDY_SHA3_256_DIGEST_SIZE 32

typedef struct stedy_sha3_256_state {
  uint64_t opaque[STEDY_SHA3_256_STATE_WORDS];
} stedy_sha3_256_state;

int stedy_sha3_256(const uint8_t *message, size_t message_size,
                   uint8_t digest[STEDY_SHA3_256_DIGEST_SIZE]);

int stedy_sha3_256_init(stedy_sha3_256_state *state);

int stedy_sha3_256_update(stedy_sha3_256_state *state, const uint8_t *message,
                          size_t message_size);

int stedy_sha3_256_finalize(stedy_sha3_256_state *state,
                            uint8_t digest[STEDY_SHA3_256_DIGEST_SIZE]);

#define STEDY_SHA3_384_DIGEST_SIZE 48

typedef struct stedy_sha3_384_state {
  uint64_t opaque[STEDY_SHA3_384_STATE_WORDS];
} stedy_sha3_384_state;

int stedy_sha3_384(const uint8_t *message, size_t message_size,
                   uint8_t digest[STEDY_SHA3_384_DIGEST_SIZE]);

int stedy_sha3_384_init(stedy_sha3_384_state *state);

int stedy_sha3_384_update(stedy_sha3_384_state *state, const uint8_t *message,
                          size_t message_size);

int stedy_sha3_384_finalize(stedy_sha3_384_state *state,
                            uint8_t digest[STEDY_SHA3_384_DIGEST_SIZE]);

#define STEDY_SHA3_512_DIGEST_SIZE 64

typedef struct stedy_sha3_512_state {
  uint64_t opaque[STEDY_SHA3_512_STATE_WORDS];
} stedy_sha3_512_state;

int stedy_sha3_512(const uint8_t *message, size_t message_size,
                   uint8_t digest[STEDY_SHA3_512_DIGEST_SIZE]);

int stedy_sha3_512_init(stedy_sha3_512_state *state);

int stedy_sha3_512_update(stedy_sha3_512_state *state, const uint8_t *message,
                          size_t message_size);

int stedy_sha3_512_finalize(stedy_sha3_512_state *state,
                            uint8_t digest[STEDY_SHA3_512_DIGEST_SIZE]);

#define STEDY_BLAKE2B160_DIGEST_SIZE 20

typedef struct stedy_blake2b160_state {
  uint64_t opaque[STEDY_BLAKE2B160_STATE_WORDS];
} stedy_blake2b160_state;

int stedy_blake2b160(const uint8_t *message, size_t message_size,
                     uint8_t digest[STEDY_BLAKE2B160_DIGEST_SIZE]);

int stedy_blake2b160_init(stedy_blake2b160_state *state, const uint8_t *key,
                          size_t key_size);

int stedy_blake2b160_update(stedy_blake2b160_state *state,
                            const uint8_t *message, size_t message_size);

int stedy_blake2b160_finalize(stedy_blake2b160_state *state,
                              uint8_t digest[STEDY_BLAKE2B160_DIGEST_SIZE]);

int stedy_blake2b160_verify(stedy_blake2b160_state *state,
                            const uint8_t code[STEDY_BLAKE2B160_DIGEST_SIZE]);

#define STEDY_BLAKE2B256_DIGEST_SIZE 32

typedef struct stedy_blake2b256_state {
  uint64_t opaque[STEDY_BLAKE2B256_STATE_WORDS];
} stedy_blake2b256_state;

int stedy_blake2b256(const uint8_t *message, size_t message_size,
                     uint8_t digest[STEDY_BLAKE2B256_DIGEST_SIZE]);

int stedy_blake2b256_init(stedy_blake2b256_state *state, const uint8_t *key,
                          size_t key_size);

int stedy_blake2b256_update(stedy_blake2b256_state *state,
                            const uint8_t *message, size_t message_size);

int stedy_blake2b256_finalize(stedy_blake2b256_state *state,
                              uint8_t digest[STEDY_BLAKE2B256_DIGEST_SIZE]);

int stedy_blake2b256_verify(stedy_blake2b256_state *state,
                            const uint8_t code[STEDY_BLAKE2B256_DIGEST_SIZE]);

#define STEDY_BLAKE2B384_DIGEST_SIZE 48

typedef struct stedy_blake2b384_state {
  uint64_t opaque[STEDY_BLAKE2B384_STATE_WORDS];
} stedy_blake2b384_state;

int stedy_blake2b384(const uint8_t *message, size_t message_size,
                     uint8_t digest[STEDY_BLAKE2B384_DIGEST_SIZE]);

int stedy_blake2b384_init(stedy_blake2b384_state *state, const uint8_t *key,
                          size_t key_size);

int stedy_blake2b384_update(stedy_blake2b384_state *state,
                            const uint8_t *message, size_t message_size);

int stedy_blake2b384_finalize(stedy_blake2b384_state *state,
                              uint8_t digest[STEDY_BLAKE2B384_DIGEST_SIZE]);

int stedy_blake2b384_verify(stedy_blake2b384_state *state,
                            const uint8_t code[STEDY_BLAKE2B384_DIGEST_SIZE]);

#define STEDY_BLAKE2B512_DIGEST_SIZE 64

typedef struct stedy_blake2b512_state {
  uint64_t opaque[STEDY_BLAKE2B512_STATE_WORDS];
} stedy_blake2b512_state;

int stedy_blake2b512(const uint8_t *message, size_t message_size,
                     uint8_t digest[STEDY_BLAKE2B512_DIGEST_SIZE]);

int stedy_blake2b512_init(stedy_blake2b512_state *state, const uint8_t *key,
                          size_t key_size);

int stedy_blake2b512_update(stedy_blake2b512_state *state,
                            const uint8_t *message, size_t message_size);

int stedy_blake2b512_finalize(stedy_blake2b512_state *state,
                              uint8_t digest[STEDY_BLAKE2B512_DIGEST_SIZE]);

int stedy_blake2b512_verify(stedy_blake2b512_state *state,
                            const uint8_t code[STEDY_BLAKE2B512_DIGEST_SIZE]);

#define STEDY_BLAKE2S128_DIGEST_SIZE 16

typedef struct stedy_blake2s128_state {
  uint64_t opaque[STEDY_BLAKE2S128_STATE_WORDS];
} stedy_blake2s128_state;

int stedy_blake2s128(const uint8_t *message, size_t message_size,
                     uint8_t digest[STEDY_BLAKE2S128_DIGEST_SIZE]);

int stedy_blake2s128_init(stedy_blake2s128_state *state, const uint8_t *key,
                          size_t key_size);

int stedy_blake2s128_update(stedy_blake2s128_state *state,
                            const uint8_t *message, size_t message_size);

int stedy_blake2s128_finalize(stedy_blake2s128_state *state,
                              uint8_t digest[STEDY_BLAKE2S128_DIGEST_SIZE]);

int stedy_blake2s128_verify(stedy_blake2s128_state *state,
                            const uint8_t code[STEDY_BLAKE2S128_DIGEST_SIZE]);

#define STEDY_BLAKE2S160_DIGEST_SIZE 20

typedef struct stedy_blake2s160_state {
  uint64_t opaque[STEDY_BLAKE2S160_STATE_WORDS];
} stedy_blake2s160_state;

int stedy_blake2s160(const uint8_t *message, size_t message_size,
                     uint8_t digest[STEDY_BLAKE2S160_DIGEST_SIZE]);

int stedy_blake2s160_init(stedy_blake2s160_state *state, const uint8_t *key,
                          size_t key_size);

int stedy_blake2s160_update(stedy_blake2s160_state *state,
                            const uint8_t *message, size_t message_size);

int stedy_blake2s160_finalize(stedy_blake2s160_state *state,
                              uint8_t digest[STEDY_BLAKE2S160_DIGEST_SIZE]);

int stedy_blake2s160_verify(stedy_blake2s160_state *state,
                            const uint8_t code[STEDY_BLAKE2S160_DIGEST_SIZE]);

#define STEDY_BLAKE2S224_DIGEST_SIZE 28

typedef struct stedy_blake2s224_state {
  uint64_t opaque[STEDY_BLAKE2S224_STATE_WORDS];
} stedy_blake2s224_state;

int stedy_blake2s224(const uint8_t *message, size_t message_size,
                     uint8_t digest[STEDY_BLAKE2S224_DIGEST_SIZE]);

int stedy_blake2s224_init(stedy_blake2s224_state *state, const uint8_t *key,
                          size_t key_size);

int stedy_blake2s224_update(stedy_blake2s224_state *state,
                            const uint8_t *message, size_t message_size);

int stedy_blake2s224_finalize(stedy_blake2s224_state *state,
                              uint8_t digest[STEDY_BLAKE2S224_DIGEST_SIZE]);

int stedy_blake2s224_verify(stedy_blake2s224_state *state,
                            const uint8_t code[STEDY_BLAKE2S224_DIGEST_SIZE]);

#define STEDY_BLAKE2S256_DIGEST_SIZE 32

typedef struct stedy_blake2s256_state {
  uint64_t opaque[STEDY_BLAKE2S256_STATE_WORDS];
} stedy_blake2s256_state;

int stedy_blake2s256(const uint8_t *message, size_t message_size,
                     uint8_t digest[STEDY_BLAKE2S256_DIGEST_SIZE]);

int stedy_blake2s256_init(stedy_blake2s256_state *state, const uint8_t *key,
                          size_t key_size);

int stedy_blake2s256_update(stedy_blake2s256_state *state,
                            const uint8_t *message, size_t message_size);

int stedy_blake2s256_finalize(stedy_blake2s256_state *state,
                              uint8_t digest[STEDY_BLAKE2S256_DIGEST_SIZE]);

int stedy_blake2s256_verify(stedy_blake2s256_state *state,
                            const uint8_t code[STEDY_BLAKE2S256_DIGEST_SIZE]);

typedef struct stedy_shake128_state {
  uint64_t opaque[STEDY_SHAKE128_STATE_WORDS];
} stedy_shake128_state;

typedef struct stedy_shake128_reader_state {
  uint64_t opaque[STEDY_SHAKE128_READER_STATE_WORDS];
} stedy_shake128_reader_state;

int stedy_shake128(const uint8_t *message, size_t message_size, uint8_t *output,
                   size_t output_size);

int stedy_shake128_init(stedy_shake128_state *state);

int stedy_shake128_update(stedy_shake128_state *state, const uint8_t *message,
                          size_t message_size);

int stedy_shake128_finalize(stedy_shake128_state *state, uint8_t *output,
                            size_t output_size);

int stedy_shake128_finalize_xof(stedy_shake128_state *state,
                                stedy_shake128_reader_state *reader);

int stedy_shake128_read(stedy_shake128_reader_state *reader, uint8_t *output,
                        size_t output_size);

typedef struct stedy_shake256_state {
  uint64_t opaque[STEDY_SHAKE256_STATE_WORDS];
} stedy_shake256_state;

typedef struct stedy_shake256_reader_state {
  uint64_t opaque[STEDY_SHAKE256_READER_STATE_WORDS];
} stedy_shake256_reader_state;

int stedy_shake256(const uint8_t *message, size_t message_size, uint8_t *output,
                   size_t output_size);

int stedy_shake256_init(stedy_shake256_state *state);

int stedy_shake256_update(stedy_shake256_state *state, const uint8_t *message,
                          size_t message_size);

int stedy_shake256_finalize(stedy_shake256_state *state, uint8_t *output,
                            size_t output_size);

int stedy_shake256_finalize_xof(stedy_shake256_state *state,
                                stedy_shake256_reader_state *reader);

int stedy_shake256_read(stedy_shake256_reader_state *reader, uint8_t *output,
                        size_t output_size);

#ifdef STEDY_HAZMAT

#define STEDY_SHA1_DIGEST_SIZE 20

typedef struct stedy_sha1_state {
  uint64_t opaque[STEDY_SHA1_STATE_WORDS];
} stedy_sha1_state;

int stedy_sha1(const uint8_t *message, size_t message_size,
               uint8_t digest[STEDY_SHA1_DIGEST_SIZE]);

int stedy_sha1_init(stedy_sha1_state *state);

int stedy_sha1_update(stedy_sha1_state *state, const uint8_t *message,
                      size_t message_size);

int stedy_sha1_finalize(stedy_sha1_state *state,
                        uint8_t digest[STEDY_SHA1_DIGEST_SIZE]);

#endif

#ifdef __cplusplus
}
#endif

#endif
