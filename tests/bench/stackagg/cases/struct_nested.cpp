// Case: struct with a nested by-value struct (two levels of nesting).
//
// Ground truth of interest (MSVC x64):
//   struct Inner  { int32_t a; double b; }              a @0, b @8, size 16, align 8
//   struct Nested { Inner inner; Inner* ptr; int32_t values[4]; }
//     inner @0 (16), ptr @16 (8), values @24 (16), size 40, align 8
//   struct Outer  { Nested n; char tag; double tail; }
//     n @0 (40), tag @40 (1), pad, tail @48 (8), size 56, align 8
// The pointer member points at the nested member itself, so the analysis must not merge the
// pointer with the by-value aggregate.

#include <cstdint>

struct Inner
{
  int32_t a;
  double b;
};

struct Nested
{
  Inner inner;
  Inner *ptr;
  int32_t values[4];
};

struct Outer
{
  Nested n;
  char tag;
  double tail;
};

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_nested(int32_t seed)
{
  Inner in{};
  in.a = seed;
  in.b = seed * 1.5;
  Nested n{};
  n.inner = in;
  n.ptr = &n.inner;
  for ( int32_t i = 0; i < 4; ++i )
    n.values[i] = seed + i;
  Outer o{};
  o.n = n;
  o.tag = 'n';
  o.tail = seed * 2.5;
  g_sink = o.n.values[2];
  return o.n.inner.a + (int32_t)o.tail + o.tag + n.values[0];
}

int main()
{
  return case_nested(4);
}
