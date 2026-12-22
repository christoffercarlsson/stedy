#ifndef STEDY_SECRET_SHARING_H
#define STEDY_SECRET_SHARING_H

#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "csprngs.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef STEDY_SECRET_SHARING

#define STEDY_SHAMIR_MAX_SHARES 255
#define STEDY_SHAMIR_SHARE_SIZE(secret_size) (4 + (secret_size))

int stedy_shamir_split(size_t threshold, size_t count, const uint8_t *secret,
                       size_t secret_size, stedy_csprng *csprng,
                       uint8_t *output, size_t output_size);

int stedy_shamir_combine(const uint8_t *const *shares, size_t share_size,
                         size_t threshold, uint8_t *secret, size_t secret_size);

#endif

#ifdef __cplusplus
}
#endif

#endif
