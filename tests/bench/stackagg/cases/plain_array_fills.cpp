// Case: plain arrays filled three different ways.
//
//   fill_loop   : int32_t a[16] written by an index loop
//   fill_memset : int32_t b[32] written by memset
//   fill_memcpy : int32_t c[16] written by memcpy from another stack array
//
// Ground truth of interest (MSVC x64): each local is a plain int32_t[N] with a known element
// size and count; the copy source is a second, independent array on the stack.
//
// The loop and the memset both touch the array as a whole, so an analysis that only tracks
// individual field accesses must still recover the element count.

#include <cstdint>
#include <cstring>

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_fill_loop(int32_t seed)
{
  int32_t a[16];
  for ( int32_t i = 0; i < 16; ++i )
    a[i] = seed + i;
  g_sink = a[5];
  return a[0] + a[15];
}

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_fill_memset(int32_t seed)
{
  int32_t b[32];
  std::memset(b, 0, sizeof(b));
  b[7] = seed;
  g_sink = b[7];
  return b[0] + b[31] + seed;
}

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_fill_memcpy(int32_t seed)
{
  int32_t src[16];
  for ( int32_t i = 0; i < 16; ++i )
    src[i] = seed * i;
  int32_t dst[16];
  std::memcpy(dst, src, sizeof(dst));
  dst[2] += 1;
  g_sink = dst[2];
  return dst[0] + src[0];
}

int main()
{
  return case_fill_loop(1) + case_fill_memset(2) + case_fill_memcpy(3);
}
