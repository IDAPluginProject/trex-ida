// Case: packed struct (#pragma pack(1)) and a pack(2) struct.
//
// Ground truth of interest (MSVC x64):
//   struct Packed1 { char c; int32_t i; double d; }   c @0, i @1, d @5, size 13, align 1
//   struct Packed2 { int16_t s; int32_t i; }           s @0, i @2, size 6, align 2
//   struct Packed3 { char c; uint16_t h; }             c @0, h @1, size 3, align 1
//
// The members are unaligned, so a natural-alignment layout model produces the wrong offsets
// for every field after the first.

#include <cstdint>

#pragma pack(push, 1)
struct Packed1
{
  char c;
  int32_t i;
  double d;
};

struct Packed3
{
  char c;
  uint16_t h;
};
#pragma pack(pop)

#pragma pack(push, 2)
struct Packed2
{
  int16_t s;
  int32_t i;
};
#pragma pack(pop)

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_packed_struct(int32_t seed)
{
  Packed1 p1{};
  p1.c = (char)seed;
  p1.i = seed + 1;
  p1.d = seed * 1.5;
  Packed2 p2{};
  p2.s = (int16_t)seed;
  p2.i = seed + 2;
  Packed3 p3{};
  p3.c = (char)seed;
  p3.h = (uint16_t)(seed + 3);
  g_sink = p1.i + p2.i + (int32_t)p3.h;
  return p1.c + p1.i + (int32_t)p1.d + p2.s + p2.i + p3.c + p3.h;
}

int main()
{
  return case_packed_struct(10);
}
