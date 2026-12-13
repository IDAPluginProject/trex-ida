// Case: union with overlapping members of different sizes, all at offset 0.
//
// Ground truth of interest (MSVC x64):
//   union Overlap { int32_t i; double d; char buf[16]; }
//     i @0 (4), d @0 (8), buf @0 (16), size 16, align 8
//   struct Holder { Overlap u; int32_t tag; }
//     u @0 (16), tag @16 (4), size 24, align 8
//
// The members alias one another, so an analysis that treats the union as a sequence of
// independent fields would infer the wrong total size.

#include <cstdint>

union Overlap
{
  int32_t i;
  double d;
  char buf[16];
};

struct Holder
{
  Overlap u;
  int32_t tag;
};

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_union_overlap(int32_t seed)
{
  Overlap u;
  u.i = seed;
  u.d = seed * 1.5;
  u.buf[0] = 'u';
  u.buf[15] = 'z';
  Holder h{};
  h.u.i = seed + 1;
  h.u.d = 2.5;
  h.tag = seed + 2;
  g_sink = h.u.i;
  return u.i + (int32_t)u.d + u.buf[0] + h.tag;
}

int main()
{
  return case_union_overlap(8);
}
