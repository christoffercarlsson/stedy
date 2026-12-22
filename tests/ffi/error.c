#undef NDEBUG

#include <stedy/error.h>

#include <assert.h>

int main(void) {
  assert(STEDY_OK == 0);
  assert(STEDY_ERROR_DECRYPTION == 1);
  assert(STEDY_ERROR_ENCODING == 2);
  assert(STEDY_ERROR_INVALID_KEY == 3);
  assert(STEDY_ERROR_LIMIT_EXCEEDED == 4);
  assert(STEDY_ERROR_MISUSE == 5);
  assert(STEDY_ERROR_VERIFICATION == 6);
  assert(STEDY_ERROR_UNKNOWN == 255);
  return 0;
}
