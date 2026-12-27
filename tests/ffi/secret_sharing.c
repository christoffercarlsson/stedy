#undef NDEBUG

#include "secret.h"

#include <stedy/csprngs.h>
#include <stedy/error.h>
#include <stedy/memory.h>
#include <stedy/secret_sharing.h>

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef STEDY_SECRET_SHARING

#define SECRET_SIZE 32
#define SHARE_SIZE STEDY_SHAMIR_SHARE_SIZE(SECRET_SIZE)

static stedy_csprng csprng;

static void test_shamir(void) {
  uint8_t secret[SECRET_SIZE];
  uint8_t recovered[SECRET_SIZE];
  uint8_t output[5 * SHARE_SIZE];
  static uint8_t large[STEDY_SHAMIR_MAX_SHARES * SHARE_SIZE];
  const uint8_t *chosen[3];
  const uint8_t *all[STEDY_SHAMIR_MAX_SHARES];
  size_t i;
  assert(stedy_csprng_fill(&csprng, secret, sizeof secret) == STEDY_OK);
  assert(stedy_shamir_split(3, 5, secret, sizeof secret, &csprng, output,
                            sizeof output) == STEDY_OK);
  chosen[0] = output;
  chosen[1] = output + ((size_t)2 * SHARE_SIZE);
  chosen[2] = output + ((size_t)4 * SHARE_SIZE);
  assert(stedy_shamir_combine(chosen, SHARE_SIZE, 3, recovered,
                              sizeof recovered) == STEDY_OK);
  assert(stedy_ct_eq(recovered, sizeof secret, secret, sizeof secret));
  assert(stedy_shamir_split(STEDY_SHAMIR_MAX_SHARES, STEDY_SHAMIR_MAX_SHARES,
                            secret, sizeof secret, &csprng, large,
                            sizeof large) == STEDY_OK);
  for (i = 0; i < STEDY_SHAMIR_MAX_SHARES; i++) {
    all[i] = large + (i * SHARE_SIZE);
  }
  assert(stedy_shamir_combine(all, SHARE_SIZE, STEDY_SHAMIR_MAX_SHARES,
                              recovered, sizeof recovered) == STEDY_OK);
  assert(stedy_ct_eq(recovered, sizeof secret, secret, sizeof secret));
}

#endif

int main(void) {
#ifdef STEDY_SECRET_SHARING
  uint8_t seed[STEDY_CSPRNG_SEED_SIZE];
  memset(seed, 1, sizeof seed);
  SECRET(seed, sizeof seed);
  assert(stedy_csprng_from(seed, &csprng) == STEDY_OK);
  test_shamir();
  stedy_wipe(&csprng, sizeof csprng);
#endif
  return 0;
}
