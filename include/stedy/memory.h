#ifndef STEDY_MEMORY_H
#define STEDY_MEMORY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

bool stedy_constant_time_eq(const uint8_t *a, size_t a_size, const uint8_t *b,
                            size_t b_size);

void stedy_wipe(void *data, size_t size);

void stedy_wipe_stack(size_t size);

#ifdef __cplusplus
}
#endif

#endif
