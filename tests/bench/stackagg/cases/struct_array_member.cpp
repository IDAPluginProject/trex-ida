// Case: struct with an array member (and an array of structs inside a struct).
//
// Ground truth of interest (MSVC x64):
//   struct WithArray { int32_t values[8]; double d; char c; }
//     values @0 (32), d @32 (8), c @40 (1), size 48, align 8
//   struct WithPointers { Point pts[4]; int32_t count; }
//     pts @0 (32), count @32 (4), size 40, align 8
// The array member must be recognised as an array of 8 elements, not as one opaque blob, and
// the trailing scalar must not be absorbed into it.

#include <cstdint>

struct Point
{
  int32_t x;
  int32_t y;
};

struct WithArray
{
  int32_t values[8];
  double d;
  char c;
};

struct WithPointers
{
  Point pts[4];
  int32_t count;
};

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_struct_array_member(int32_t seed)
{
  WithArray w{};
  for ( int32_t i = 0; i < 8; ++i )
    w.values[i] = seed + i;
  w.d = seed * 1.25;
  w.c = 'w';
  WithPointers p{};
  for ( int32_t i = 0; i < 4; ++i )
  {
    p.pts[i].x = seed + i;
    p.pts[i].y = seed - i;
  }
  p.count = 4;
  g_sink = w.values[3] + p.pts[1].x;
  return w.values[0] + (int32_t)w.d + w.c + p.count + p.pts[0].y;
}

int main()
{
  return case_struct_array_member(5);
}
