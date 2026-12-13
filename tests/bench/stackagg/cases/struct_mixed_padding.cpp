// Case: struct with mixed field sizes and alignment padding.
//
// Ground truth of interest (MSVC x64):
//   struct Mixed  { char c; int32_t i; double d; char e; int16_t s; }
//     c @0 (1), pad, i @4 (4), d @8 (8), e @16 (1), s @18 (2), size 24, align 8
//   struct Mixed2 { double d; char c; int32_t i; }
//     d @0 (8), c @8 (1), pad, i @12 (4), size 16, align 8
// The two structs exercise padding in both directions: a scalar after a double and a
// double after a small scalar.
//
// The second function keeps two adjacent locals of *different* types so the analysis has
// to decide whether they belong to one aggregate.

#include <cstdint>

struct Mixed
{
  char c;
  int32_t i;
  double d;
  char e;
  int16_t s;
};

struct Mixed2
{
  double d;
  char c;
  int32_t i;
};

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_mixed_padding(int32_t seed)
{
  Mixed m{};
  Mixed2 n{};
  m.c = (char)seed;
  m.i = seed + 1;
  m.d = seed * 1.5;
  m.e = (char)(seed + 2);
  m.s = (int16_t)(seed + 3);
  n.d = seed * 2.5;
  n.c = (char)(seed + 4);
  n.i = seed + 5;
  g_sink = m.i + n.i;
  return m.i + (int32_t)m.d + m.s + m.c + m.e + (int32_t)n.d + n.c + n.i;
}

int main()
{
  return case_mixed_padding(3);
}
