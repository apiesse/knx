#pragma once
// Forced into memory.cpp by the behavioral test. The standard headers come first: renaming
// malloc on the command line breaks the ones of libstdc++, which undefine and re-export it.
#include <cstdlib>
#include <stdlib.h>
extern "C" void *memory_test_malloc(size_t size);
#define malloc memory_test_malloc
