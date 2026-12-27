#ifndef STEDY_TESTS_FFI_SECRET_H
#define STEDY_TESTS_FFI_SECRET_H

#ifdef STEDY_CT

#include <stddef.h>

#include <valgrind/memcheck.h>

#define SECRET(data, size) ((void)VALGRIND_MAKE_MEM_UNDEFINED((data), (size)))
#define PUBLIC(data, size) ((void)VALGRIND_MAKE_MEM_DEFINED((data), (size)))

void stedy_declassify(const void *data, size_t size);

void stedy_declassify(const void *data, size_t size) { PUBLIC(data, size); }

#else

#define SECRET(data, size) ((void)0)
#define PUBLIC(data, size) ((void)0)

#endif

#endif
