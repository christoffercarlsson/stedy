#ifndef STEDY_KEY_EXCHANGE_H
#define STEDY_KEY_EXCHANGE_H

#include <stddef.h>
#include <stdint.h>

#include "csprngs.h"

#ifdef __cplusplus
extern "C" {
#endif

#define STEDY_X25519_PRIVATE_KEY_SIZE 32
#define STEDY_X25519_PUBLIC_KEY_SIZE 32
#define STEDY_X25519_SHARED_SECRET_SIZE 32

int stedy_x25519_generate_key_pair(
    stedy_csprng *csprng, uint8_t private_key[STEDY_X25519_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_X25519_PUBLIC_KEY_SIZE]);

int stedy_x25519_public_key(
    const uint8_t private_key[STEDY_X25519_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_X25519_PUBLIC_KEY_SIZE]);

int stedy_x25519(const uint8_t private_key[STEDY_X25519_PRIVATE_KEY_SIZE],
                 const uint8_t public_key[STEDY_X25519_PUBLIC_KEY_SIZE],
                 uint8_t shared_secret[STEDY_X25519_SHARED_SECRET_SIZE]);

#define STEDY_X448_PRIVATE_KEY_SIZE 56
#define STEDY_X448_PUBLIC_KEY_SIZE 56
#define STEDY_X448_SHARED_SECRET_SIZE 56

int stedy_x448_generate_key_pair(
    stedy_csprng *csprng, uint8_t private_key[STEDY_X448_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_X448_PUBLIC_KEY_SIZE]);

int stedy_x448_public_key(
    const uint8_t private_key[STEDY_X448_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_X448_PUBLIC_KEY_SIZE]);

int stedy_x448(const uint8_t private_key[STEDY_X448_PRIVATE_KEY_SIZE],
               const uint8_t public_key[STEDY_X448_PUBLIC_KEY_SIZE],
               uint8_t shared_secret[STEDY_X448_SHARED_SECRET_SIZE]);

#define STEDY_ECDH_P256_PRIVATE_KEY_SIZE 32
#define STEDY_ECDH_P256_PUBLIC_KEY_SIZE 33
#define STEDY_ECDH_P256_UNCOMPRESSED_PUBLIC_KEY_SIZE 65
#define STEDY_ECDH_P256_SHARED_SECRET_SIZE 32

int stedy_ecdh_p256_generate_key_pair(
    stedy_csprng *csprng, uint8_t private_key[STEDY_ECDH_P256_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDH_P256_PUBLIC_KEY_SIZE]);

int stedy_ecdh_p256_public_key(
    const uint8_t private_key[STEDY_ECDH_P256_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDH_P256_PUBLIC_KEY_SIZE]);

int stedy_ecdh_p256(const uint8_t private_key[STEDY_ECDH_P256_PRIVATE_KEY_SIZE],
                    const uint8_t public_key[STEDY_ECDH_P256_PUBLIC_KEY_SIZE],
                    uint8_t shared_secret[STEDY_ECDH_P256_SHARED_SECRET_SIZE]);

int stedy_ecdh_p256_compress_public_key(
    const uint8_t uncompressed[STEDY_ECDH_P256_UNCOMPRESSED_PUBLIC_KEY_SIZE],
    uint8_t public_key[STEDY_ECDH_P256_PUBLIC_KEY_SIZE]);

int stedy_ecdh_p256_decompress_public_key(
    const uint8_t public_key[STEDY_ECDH_P256_PUBLIC_KEY_SIZE],
    uint8_t uncompressed[STEDY_ECDH_P256_UNCOMPRESSED_PUBLIC_KEY_SIZE]);

#define STEDY_ECDH_P384_PRIVATE_KEY_SIZE 48
#define STEDY_ECDH_P384_PUBLIC_KEY_SIZE 49
#define STEDY_ECDH_P384_UNCOMPRESSED_PUBLIC_KEY_SIZE 97
#define STEDY_ECDH_P384_SHARED_SECRET_SIZE 48

int stedy_ecdh_p384_generate_key_pair(
    stedy_csprng *csprng, uint8_t private_key[STEDY_ECDH_P384_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDH_P384_PUBLIC_KEY_SIZE]);

int stedy_ecdh_p384_public_key(
    const uint8_t private_key[STEDY_ECDH_P384_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDH_P384_PUBLIC_KEY_SIZE]);

int stedy_ecdh_p384(const uint8_t private_key[STEDY_ECDH_P384_PRIVATE_KEY_SIZE],
                    const uint8_t public_key[STEDY_ECDH_P384_PUBLIC_KEY_SIZE],
                    uint8_t shared_secret[STEDY_ECDH_P384_SHARED_SECRET_SIZE]);

int stedy_ecdh_p384_compress_public_key(
    const uint8_t uncompressed[STEDY_ECDH_P384_UNCOMPRESSED_PUBLIC_KEY_SIZE],
    uint8_t public_key[STEDY_ECDH_P384_PUBLIC_KEY_SIZE]);

int stedy_ecdh_p384_decompress_public_key(
    const uint8_t public_key[STEDY_ECDH_P384_PUBLIC_KEY_SIZE],
    uint8_t uncompressed[STEDY_ECDH_P384_UNCOMPRESSED_PUBLIC_KEY_SIZE]);

#define STEDY_ECDH_P521_PRIVATE_KEY_SIZE 66
#define STEDY_ECDH_P521_PUBLIC_KEY_SIZE 67
#define STEDY_ECDH_P521_UNCOMPRESSED_PUBLIC_KEY_SIZE 133
#define STEDY_ECDH_P521_SHARED_SECRET_SIZE 66

int stedy_ecdh_p521_generate_key_pair(
    stedy_csprng *csprng, uint8_t private_key[STEDY_ECDH_P521_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDH_P521_PUBLIC_KEY_SIZE]);

int stedy_ecdh_p521_public_key(
    const uint8_t private_key[STEDY_ECDH_P521_PRIVATE_KEY_SIZE],
    uint8_t public_key[STEDY_ECDH_P521_PUBLIC_KEY_SIZE]);

int stedy_ecdh_p521(const uint8_t private_key[STEDY_ECDH_P521_PRIVATE_KEY_SIZE],
                    const uint8_t public_key[STEDY_ECDH_P521_PUBLIC_KEY_SIZE],
                    uint8_t shared_secret[STEDY_ECDH_P521_SHARED_SECRET_SIZE]);

int stedy_ecdh_p521_compress_public_key(
    const uint8_t uncompressed[STEDY_ECDH_P521_UNCOMPRESSED_PUBLIC_KEY_SIZE],
    uint8_t public_key[STEDY_ECDH_P521_PUBLIC_KEY_SIZE]);

int stedy_ecdh_p521_decompress_public_key(
    const uint8_t public_key[STEDY_ECDH_P521_PUBLIC_KEY_SIZE],
    uint8_t uncompressed[STEDY_ECDH_P521_UNCOMPRESSED_PUBLIC_KEY_SIZE]);

#ifdef __cplusplus
}
#endif

#endif
