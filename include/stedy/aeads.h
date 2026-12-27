#ifndef STEDY_AEADS_H
#define STEDY_AEADS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "csprngs.h"

#ifdef __cplusplus
extern "C" {
#endif

#define STEDY_CHACHA20POLY1305_KEY_SIZE 32
#define STEDY_CHACHA20POLY1305_NONCE_SIZE 12
#define STEDY_CHACHA20POLY1305_TAG_SIZE 16

typedef struct stedy_chacha20poly1305_state {
  uint64_t opaque[STEDY_CHACHA20POLY1305_STATE_WORDS];
} stedy_chacha20poly1305_state;

int stedy_chacha20poly1305_init(
    stedy_chacha20poly1305_state *state,
    const uint8_t key[STEDY_CHACHA20POLY1305_KEY_SIZE]);

int stedy_chacha20poly1305_encrypt(
    const stedy_chacha20poly1305_state *state,
    const uint8_t nonce[STEDY_CHACHA20POLY1305_NONCE_SIZE], const uint8_t *aad,
    size_t aad_size, uint8_t *message, size_t message_size,
    uint8_t tag[STEDY_CHACHA20POLY1305_TAG_SIZE]);

int stedy_chacha20poly1305_decrypt(
    const stedy_chacha20poly1305_state *state,
    const uint8_t nonce[STEDY_CHACHA20POLY1305_NONCE_SIZE], const uint8_t *aad,
    size_t aad_size, uint8_t *message, size_t message_size,
    const uint8_t tag[STEDY_CHACHA20POLY1305_TAG_SIZE]);

int stedy_chacha20poly1305_generate_key(
    stedy_csprng *csprng, uint8_t key[STEDY_CHACHA20POLY1305_KEY_SIZE]);

int stedy_chacha20poly1305_increment_nonce(
    uint8_t nonce[STEDY_CHACHA20POLY1305_NONCE_SIZE]);

#define STEDY_XCHACHA20POLY1305_KEY_SIZE 32
#define STEDY_XCHACHA20POLY1305_NONCE_SIZE 24
#define STEDY_XCHACHA20POLY1305_TAG_SIZE 16

typedef struct stedy_xchacha20poly1305_state {
  uint64_t opaque[STEDY_XCHACHA20POLY1305_STATE_WORDS];
} stedy_xchacha20poly1305_state;

int stedy_xchacha20poly1305_init(
    stedy_xchacha20poly1305_state *state,
    const uint8_t key[STEDY_XCHACHA20POLY1305_KEY_SIZE]);

int stedy_xchacha20poly1305_encrypt(
    const stedy_xchacha20poly1305_state *state,
    const uint8_t nonce[STEDY_XCHACHA20POLY1305_NONCE_SIZE], const uint8_t *aad,
    size_t aad_size, uint8_t *message, size_t message_size,
    uint8_t tag[STEDY_XCHACHA20POLY1305_TAG_SIZE]);

int stedy_xchacha20poly1305_decrypt(
    const stedy_xchacha20poly1305_state *state,
    const uint8_t nonce[STEDY_XCHACHA20POLY1305_NONCE_SIZE], const uint8_t *aad,
    size_t aad_size, uint8_t *message, size_t message_size,
    const uint8_t tag[STEDY_XCHACHA20POLY1305_TAG_SIZE]);

int stedy_xchacha20poly1305_generate_key(
    stedy_csprng *csprng, uint8_t key[STEDY_XCHACHA20POLY1305_KEY_SIZE]);

int stedy_xchacha20poly1305_generate_nonce(
    stedy_csprng *csprng, uint8_t nonce[STEDY_XCHACHA20POLY1305_NONCE_SIZE]);

int stedy_xchacha20poly1305_increment_nonce(
    uint8_t nonce[STEDY_XCHACHA20POLY1305_NONCE_SIZE]);

#define STEDY_XSALSA20POLY1305_KEY_SIZE 32
#define STEDY_XSALSA20POLY1305_NONCE_SIZE 24
#define STEDY_XSALSA20POLY1305_TAG_SIZE 16

typedef struct stedy_xsalsa20poly1305_state {
  uint64_t opaque[STEDY_XSALSA20POLY1305_STATE_WORDS];
} stedy_xsalsa20poly1305_state;

int stedy_xsalsa20poly1305_init(
    stedy_xsalsa20poly1305_state *state,
    const uint8_t key[STEDY_XSALSA20POLY1305_KEY_SIZE]);

int stedy_xsalsa20poly1305_encrypt(
    const stedy_xsalsa20poly1305_state *state,
    const uint8_t nonce[STEDY_XSALSA20POLY1305_NONCE_SIZE], uint8_t *message,
    size_t message_size, uint8_t tag[STEDY_XSALSA20POLY1305_TAG_SIZE]);

int stedy_xsalsa20poly1305_decrypt(
    const stedy_xsalsa20poly1305_state *state,
    const uint8_t nonce[STEDY_XSALSA20POLY1305_NONCE_SIZE], uint8_t *message,
    size_t message_size, const uint8_t tag[STEDY_XSALSA20POLY1305_TAG_SIZE]);

int stedy_xsalsa20poly1305_generate_key(
    stedy_csprng *csprng, uint8_t key[STEDY_XSALSA20POLY1305_KEY_SIZE]);

int stedy_xsalsa20poly1305_generate_nonce(
    stedy_csprng *csprng, uint8_t nonce[STEDY_XSALSA20POLY1305_NONCE_SIZE]);

int stedy_xsalsa20poly1305_increment_nonce(
    uint8_t nonce[STEDY_XSALSA20POLY1305_NONCE_SIZE]);

#ifdef STEDY_AES

#define STEDY_AES128_GCM_KEY_SIZE 16
#define STEDY_AES128_GCM_NONCE_SIZE 12
#define STEDY_AES128_GCM_TAG_SIZE 16

bool stedy_aes128_gcm_is_accelerated(void);

typedef struct stedy_aes128_gcm_state {
  uint64_t opaque[STEDY_AES128_GCM_STATE_WORDS];
} stedy_aes128_gcm_state;

int stedy_aes128_gcm_init(stedy_aes128_gcm_state *state,
                          const uint8_t key[STEDY_AES128_GCM_KEY_SIZE]);

int stedy_aes128_gcm_encrypt(const stedy_aes128_gcm_state *state,
                             const uint8_t nonce[STEDY_AES128_GCM_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_size,
                             uint8_t *message, size_t message_size,
                             uint8_t tag[STEDY_AES128_GCM_TAG_SIZE]);

int stedy_aes128_gcm_decrypt(const stedy_aes128_gcm_state *state,
                             const uint8_t nonce[STEDY_AES128_GCM_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_size,
                             uint8_t *message, size_t message_size,
                             const uint8_t tag[STEDY_AES128_GCM_TAG_SIZE]);

int stedy_aes128_gcm_generate_key(stedy_csprng *csprng,
                                  uint8_t key[STEDY_AES128_GCM_KEY_SIZE]);

int stedy_aes128_gcm_increment_nonce(
    uint8_t nonce[STEDY_AES128_GCM_NONCE_SIZE]);

#define STEDY_AES256_GCM_KEY_SIZE 32
#define STEDY_AES256_GCM_NONCE_SIZE 12
#define STEDY_AES256_GCM_TAG_SIZE 16

bool stedy_aes256_gcm_is_accelerated(void);

typedef struct stedy_aes256_gcm_state {
  uint64_t opaque[STEDY_AES256_GCM_STATE_WORDS];
} stedy_aes256_gcm_state;

int stedy_aes256_gcm_init(stedy_aes256_gcm_state *state,
                          const uint8_t key[STEDY_AES256_GCM_KEY_SIZE]);

int stedy_aes256_gcm_encrypt(const stedy_aes256_gcm_state *state,
                             const uint8_t nonce[STEDY_AES256_GCM_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_size,
                             uint8_t *message, size_t message_size,
                             uint8_t tag[STEDY_AES256_GCM_TAG_SIZE]);

int stedy_aes256_gcm_decrypt(const stedy_aes256_gcm_state *state,
                             const uint8_t nonce[STEDY_AES256_GCM_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_size,
                             uint8_t *message, size_t message_size,
                             const uint8_t tag[STEDY_AES256_GCM_TAG_SIZE]);

int stedy_aes256_gcm_generate_key(stedy_csprng *csprng,
                                  uint8_t key[STEDY_AES256_GCM_KEY_SIZE]);

int stedy_aes256_gcm_increment_nonce(
    uint8_t nonce[STEDY_AES256_GCM_NONCE_SIZE]);

#endif

#ifdef __cplusplus
}
#endif

#endif
