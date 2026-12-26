#ifndef STEDY_CIPHERS_H
#define STEDY_CIPHERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef STEDY_HAZMAT

#define STEDY_CHACHA20_KEY_SIZE 32
#define STEDY_CHACHA20_NONCE_SIZE 12

typedef struct stedy_chacha20_state {
  uint64_t opaque[STEDY_CHACHA20_STATE_WORDS];
} stedy_chacha20_state;

int stedy_chacha20_init(stedy_chacha20_state *state,
                        const uint8_t key[STEDY_CHACHA20_KEY_SIZE],
                        const uint8_t nonce[STEDY_CHACHA20_NONCE_SIZE]);

int stedy_chacha20_apply_keystream(stedy_chacha20_state *state, uint8_t *data,
                                   size_t data_size);

int stedy_chacha20_seek(stedy_chacha20_state *state, uint32_t counter);

#define STEDY_XCHACHA20_KEY_SIZE 32
#define STEDY_XCHACHA20_NONCE_SIZE 24

typedef struct stedy_xchacha20_state {
  uint64_t opaque[STEDY_XCHACHA20_STATE_WORDS];
} stedy_xchacha20_state;

int stedy_xchacha20_init(stedy_xchacha20_state *state,
                         const uint8_t key[STEDY_XCHACHA20_KEY_SIZE],
                         const uint8_t nonce[STEDY_XCHACHA20_NONCE_SIZE]);

int stedy_xchacha20_apply_keystream(stedy_xchacha20_state *state, uint8_t *data,
                                    size_t data_size);

int stedy_xchacha20_seek(stedy_xchacha20_state *state, uint32_t counter);

#define STEDY_SALSA20_KEY_SIZE 32
#define STEDY_SALSA20_NONCE_SIZE 8

typedef struct stedy_salsa20_state {
  uint64_t opaque[STEDY_SALSA20_STATE_WORDS];
} stedy_salsa20_state;

int stedy_salsa20_init(stedy_salsa20_state *state,
                       const uint8_t key[STEDY_SALSA20_KEY_SIZE],
                       const uint8_t nonce[STEDY_SALSA20_NONCE_SIZE]);

int stedy_salsa20_apply_keystream(stedy_salsa20_state *state, uint8_t *data,
                                  size_t data_size);

int stedy_salsa20_seek(stedy_salsa20_state *state, uint32_t counter);

#define STEDY_XSALSA20_KEY_SIZE 32
#define STEDY_XSALSA20_NONCE_SIZE 24

typedef struct stedy_xsalsa20_state {
  uint64_t opaque[STEDY_XSALSA20_STATE_WORDS];
} stedy_xsalsa20_state;

int stedy_xsalsa20_init(stedy_xsalsa20_state *state,
                        const uint8_t key[STEDY_XSALSA20_KEY_SIZE],
                        const uint8_t nonce[STEDY_XSALSA20_NONCE_SIZE]);

int stedy_xsalsa20_apply_keystream(stedy_xsalsa20_state *state, uint8_t *data,
                                   size_t data_size);

int stedy_xsalsa20_seek(stedy_xsalsa20_state *state, uint32_t counter);

#ifdef STEDY_AES

#define STEDY_AES128_CTR_KEY_SIZE 16
#define STEDY_AES128_CTR_NONCE_SIZE 12

typedef struct stedy_aes128_ctr_state {
  uint64_t opaque[STEDY_AES128_CTR_STATE_WORDS];
} stedy_aes128_ctr_state;

bool stedy_aes128_ctr_is_accelerated(void);

int stedy_aes128_ctr_init(stedy_aes128_ctr_state *state,
                          const uint8_t key[STEDY_AES128_CTR_KEY_SIZE],
                          const uint8_t nonce[STEDY_AES128_CTR_NONCE_SIZE]);

int stedy_aes128_ctr_apply_keystream(stedy_aes128_ctr_state *state,
                                     uint8_t *data, size_t data_size);

int stedy_aes128_ctr_seek(stedy_aes128_ctr_state *state, uint32_t counter);

#define STEDY_AES256_CTR_KEY_SIZE 32
#define STEDY_AES256_CTR_NONCE_SIZE 12

typedef struct stedy_aes256_ctr_state {
  uint64_t opaque[STEDY_AES256_CTR_STATE_WORDS];
} stedy_aes256_ctr_state;

bool stedy_aes256_ctr_is_accelerated(void);

int stedy_aes256_ctr_init(stedy_aes256_ctr_state *state,
                          const uint8_t key[STEDY_AES256_CTR_KEY_SIZE],
                          const uint8_t nonce[STEDY_AES256_CTR_NONCE_SIZE]);

int stedy_aes256_ctr_apply_keystream(stedy_aes256_ctr_state *state,
                                     uint8_t *data, size_t data_size);

int stedy_aes256_ctr_seek(stedy_aes256_ctr_state *state, uint32_t counter);

#endif

#endif

#ifdef __cplusplus
}
#endif

#endif
