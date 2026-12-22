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

int stedy_chacha20poly1305_encrypt(
    const uint8_t key[STEDY_CHACHA20POLY1305_KEY_SIZE],
    const uint8_t nonce[STEDY_CHACHA20POLY1305_NONCE_SIZE], const uint8_t *aad,
    size_t aad_size, uint8_t *message, size_t message_size,
    uint8_t tag[STEDY_CHACHA20POLY1305_TAG_SIZE]);

int stedy_chacha20poly1305_decrypt(
    const uint8_t key[STEDY_CHACHA20POLY1305_KEY_SIZE],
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

int stedy_xchacha20poly1305_encrypt(
    const uint8_t key[STEDY_XCHACHA20POLY1305_KEY_SIZE],
    const uint8_t nonce[STEDY_XCHACHA20POLY1305_NONCE_SIZE], const uint8_t *aad,
    size_t aad_size, uint8_t *message, size_t message_size,
    uint8_t tag[STEDY_XCHACHA20POLY1305_TAG_SIZE]);

int stedy_xchacha20poly1305_decrypt(
    const uint8_t key[STEDY_XCHACHA20POLY1305_KEY_SIZE],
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

int stedy_xsalsa20poly1305_encrypt(
    const uint8_t key[STEDY_XSALSA20POLY1305_KEY_SIZE],
    const uint8_t nonce[STEDY_XSALSA20POLY1305_NONCE_SIZE], uint8_t *message,
    size_t message_size, uint8_t tag[STEDY_XSALSA20POLY1305_TAG_SIZE]);

int stedy_xsalsa20poly1305_decrypt(
    const uint8_t key[STEDY_XSALSA20POLY1305_KEY_SIZE],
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

int stedy_aes128_gcm_encrypt(const uint8_t key[STEDY_AES128_GCM_KEY_SIZE],
                             const uint8_t nonce[STEDY_AES128_GCM_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_size,
                             uint8_t *message, size_t message_size,
                             uint8_t tag[STEDY_AES128_GCM_TAG_SIZE]);

int stedy_aes128_gcm_decrypt(const uint8_t key[STEDY_AES128_GCM_KEY_SIZE],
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

int stedy_aes256_gcm_encrypt(const uint8_t key[STEDY_AES256_GCM_KEY_SIZE],
                             const uint8_t nonce[STEDY_AES256_GCM_NONCE_SIZE],
                             const uint8_t *aad, size_t aad_size,
                             uint8_t *message, size_t message_size,
                             uint8_t tag[STEDY_AES256_GCM_TAG_SIZE]);

int stedy_aes256_gcm_decrypt(const uint8_t key[STEDY_AES256_GCM_KEY_SIZE],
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
