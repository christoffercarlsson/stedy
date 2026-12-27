#include "../ffi/secret.h"

#include <stdint.h>

int main(void) {
  volatile uint8_t secret = 1;
  volatile uint8_t result = 0;
  SECRET(&secret, sizeof secret);
  if (secret != 0) {
    result = 1;
  }
  (void)result;
  return 0;
}
