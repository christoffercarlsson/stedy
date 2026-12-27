#undef NDEBUG

#include "secret.h"

#include <stedy/memory.h>

#include <assert.h>
#include <stddef.h>
#include <stdint.h>

int main(void) {
  uint8_t a[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  uint8_t b[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  uint8_t c[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17};
  size_t i;
  SECRET(a, sizeof a);
  SECRET(b, sizeof b);
  SECRET(c, sizeof c);
  assert(stedy_ct_eq(a, sizeof a, b, sizeof b));
  assert(!stedy_ct_eq(a, sizeof a, c, sizeof c));
  assert(stedy_ct_eq(NULL, 0, NULL, 0));
  PUBLIC(a, sizeof a);
  PUBLIC(b, sizeof b);
  stedy_wipe(a, 8);
  for (i = 0; i < 8; i++) {
    assert(a[i] == 0);
  }
  for (i = 8; i < 16; i++) {
    assert(a[i] == b[i]);
  }
  stedy_wipe_stack(4096);
  return 0;
}
