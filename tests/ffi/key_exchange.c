#undef NDEBUG

#include "secret.h"

#include <stedy/csprngs.h>
#include <stedy/error.h>
#include <stedy/key_exchange.h>
#include <stedy/memory.h>

#include <assert.h>
#include <stdint.h>
#include <string.h>

static stedy_csprng csprng;

static void test_x25519(void) {
  uint8_t private_key[STEDY_X25519_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_X25519_PUBLIC_KEY_SIZE];
  uint8_t peer_private_key[STEDY_X25519_PRIVATE_KEY_SIZE];
  uint8_t peer_public_key[STEDY_X25519_PUBLIC_KEY_SIZE];
  uint8_t other_public_key[STEDY_X25519_PUBLIC_KEY_SIZE];
  uint8_t shared_secret[STEDY_X25519_SHARED_SECRET_SIZE];
  uint8_t peer_shared_secret[STEDY_X25519_SHARED_SECRET_SIZE];
  assert(stedy_x25519_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_x25519_generate_key_pair(&csprng, peer_private_key,
                                        peer_public_key) == STEDY_OK);
  assert(stedy_x25519_public_key(private_key, other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_x25519(private_key, peer_public_key, shared_secret) == STEDY_OK);
  assert(stedy_x25519(peer_private_key, public_key, peer_shared_secret) ==
         STEDY_OK);
  assert(stedy_ct_eq(shared_secret, sizeof shared_secret, peer_shared_secret,
                     sizeof shared_secret));
}

static void test_x448(void) {
  uint8_t private_key[STEDY_X448_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_X448_PUBLIC_KEY_SIZE];
  uint8_t peer_private_key[STEDY_X448_PRIVATE_KEY_SIZE];
  uint8_t peer_public_key[STEDY_X448_PUBLIC_KEY_SIZE];
  uint8_t other_public_key[STEDY_X448_PUBLIC_KEY_SIZE];
  uint8_t shared_secret[STEDY_X448_SHARED_SECRET_SIZE];
  uint8_t peer_shared_secret[STEDY_X448_SHARED_SECRET_SIZE];
  assert(stedy_x448_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_x448_generate_key_pair(&csprng, peer_private_key,
                                      peer_public_key) == STEDY_OK);
  assert(stedy_x448_public_key(private_key, other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_x448(private_key, peer_public_key, shared_secret) == STEDY_OK);
  assert(stedy_x448(peer_private_key, public_key, peer_shared_secret) ==
         STEDY_OK);
  assert(stedy_ct_eq(shared_secret, sizeof shared_secret, peer_shared_secret,
                     sizeof shared_secret));
}

static void test_ecdh_p256(void) {
  uint8_t private_key[STEDY_ECDH_P256_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_ECDH_P256_PUBLIC_KEY_SIZE];
  uint8_t peer_private_key[STEDY_ECDH_P256_PRIVATE_KEY_SIZE];
  uint8_t peer_public_key[STEDY_ECDH_P256_PUBLIC_KEY_SIZE];
  uint8_t other_public_key[STEDY_ECDH_P256_PUBLIC_KEY_SIZE];
  uint8_t shared_secret[STEDY_ECDH_P256_SHARED_SECRET_SIZE];
  uint8_t peer_shared_secret[STEDY_ECDH_P256_SHARED_SECRET_SIZE];
  uint8_t uncompressed[STEDY_ECDH_P256_UNCOMPRESSED_PUBLIC_KEY_SIZE];
  assert(stedy_ecdh_p256_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ecdh_p256_generate_key_pair(&csprng, peer_private_key,
                                           peer_public_key) == STEDY_OK);
  assert(stedy_ecdh_p256_public_key(private_key, other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ecdh_p256(private_key, peer_public_key, shared_secret) ==
         STEDY_OK);
  assert(stedy_ecdh_p256(peer_private_key, public_key, peer_shared_secret) ==
         STEDY_OK);
  assert(stedy_ct_eq(shared_secret, sizeof shared_secret, peer_shared_secret,
                     sizeof shared_secret));
  assert(stedy_ecdh_p256_decompress_public_key(public_key, uncompressed) ==
         STEDY_OK);
  assert(uncompressed[0] == 4);
  memset(other_public_key, 0, sizeof other_public_key);
  assert(stedy_ecdh_p256_compress_public_key(uncompressed, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
}

static void test_ecdh_p384(void) {
  uint8_t private_key[STEDY_ECDH_P384_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_ECDH_P384_PUBLIC_KEY_SIZE];
  uint8_t peer_private_key[STEDY_ECDH_P384_PRIVATE_KEY_SIZE];
  uint8_t peer_public_key[STEDY_ECDH_P384_PUBLIC_KEY_SIZE];
  uint8_t other_public_key[STEDY_ECDH_P384_PUBLIC_KEY_SIZE];
  uint8_t shared_secret[STEDY_ECDH_P384_SHARED_SECRET_SIZE];
  uint8_t peer_shared_secret[STEDY_ECDH_P384_SHARED_SECRET_SIZE];
  uint8_t uncompressed[STEDY_ECDH_P384_UNCOMPRESSED_PUBLIC_KEY_SIZE];
  assert(stedy_ecdh_p384_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ecdh_p384_generate_key_pair(&csprng, peer_private_key,
                                           peer_public_key) == STEDY_OK);
  assert(stedy_ecdh_p384_public_key(private_key, other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ecdh_p384(private_key, peer_public_key, shared_secret) ==
         STEDY_OK);
  assert(stedy_ecdh_p384(peer_private_key, public_key, peer_shared_secret) ==
         STEDY_OK);
  assert(stedy_ct_eq(shared_secret, sizeof shared_secret, peer_shared_secret,
                     sizeof shared_secret));
  assert(stedy_ecdh_p384_decompress_public_key(public_key, uncompressed) ==
         STEDY_OK);
  assert(uncompressed[0] == 4);
  memset(other_public_key, 0, sizeof other_public_key);
  assert(stedy_ecdh_p384_compress_public_key(uncompressed, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
}

static void test_ecdh_p521(void) {
  uint8_t private_key[STEDY_ECDH_P521_PRIVATE_KEY_SIZE];
  uint8_t public_key[STEDY_ECDH_P521_PUBLIC_KEY_SIZE];
  uint8_t peer_private_key[STEDY_ECDH_P521_PRIVATE_KEY_SIZE];
  uint8_t peer_public_key[STEDY_ECDH_P521_PUBLIC_KEY_SIZE];
  uint8_t other_public_key[STEDY_ECDH_P521_PUBLIC_KEY_SIZE];
  uint8_t shared_secret[STEDY_ECDH_P521_SHARED_SECRET_SIZE];
  uint8_t peer_shared_secret[STEDY_ECDH_P521_SHARED_SECRET_SIZE];
  uint8_t uncompressed[STEDY_ECDH_P521_UNCOMPRESSED_PUBLIC_KEY_SIZE];
  assert(stedy_ecdh_p521_generate_key_pair(&csprng, private_key, public_key) ==
         STEDY_OK);
  assert(stedy_ecdh_p521_generate_key_pair(&csprng, peer_private_key,
                                           peer_public_key) == STEDY_OK);
  assert(stedy_ecdh_p521_public_key(private_key, other_public_key) == STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
  assert(stedy_ecdh_p521(private_key, peer_public_key, shared_secret) ==
         STEDY_OK);
  assert(stedy_ecdh_p521(peer_private_key, public_key, peer_shared_secret) ==
         STEDY_OK);
  assert(stedy_ct_eq(shared_secret, sizeof shared_secret, peer_shared_secret,
                     sizeof shared_secret));
  assert(stedy_ecdh_p521_decompress_public_key(public_key, uncompressed) ==
         STEDY_OK);
  assert(uncompressed[0] == 4);
  memset(other_public_key, 0, sizeof other_public_key);
  assert(stedy_ecdh_p521_compress_public_key(uncompressed, other_public_key) ==
         STEDY_OK);
  assert(stedy_ct_eq(public_key, sizeof public_key, other_public_key,
                     sizeof public_key));
}

int main(void) {
  uint8_t seed[STEDY_CSPRNG_SEED_SIZE];
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_csprng_from(seed, &csprng) == STEDY_OK);
  test_x25519();
  test_x448();
  test_ecdh_p256();
  test_ecdh_p384();
  test_ecdh_p521();
  stedy_wipe(&csprng, sizeof csprng);
  return 0;
}
