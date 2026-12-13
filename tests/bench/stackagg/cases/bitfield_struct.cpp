// Case: bitfield struct, MSVC allocation order.
//
// Ground truth of interest (MSVC x64, little-endian, LSB-first allocation):
//   struct Flags { uint32_t a:1; uint32_t b:3; uint32_t c:12; uint32_t d:16; }
//     a @0 bits 0..0, b @0 bits 1..3, c @0 bits 4..15, d @0 bits 16..31, size 4
//   struct Mixed { uint32_t flag:1; uint32_t rest:31; int32_t value; double d; }
//     flag @0 bits 0..0, rest @0 bits 1..31, value @4, d @8, size 16
//
// The bitfields share one 4-byte allocation unit; a plain member after them starts a new
// unit. Reading a bitfield must not be mistaken for a byte-sized field.

#include <cstdint>

struct Flags
{
  uint32_t a : 1;
  uint32_t b : 3;
  uint32_t c : 12;
  uint32_t d : 16;
};

struct Mixed
{
  uint32_t flag : 1;
  uint32_t rest : 31;
  int32_t value;
  double d;
};

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_bitfields(int32_t seed)
{
  Flags f{};
  f.a = seed & 1;
  f.b = seed & 7;
  f.c = seed & 0xFFF;
  f.d = (uint32_t)seed;
  Mixed m{};
  m.flag = seed & 1;
  m.rest = (uint32_t)seed << 1;
  m.value = seed + 1;
  m.d = seed * 0.5;
  g_sink = (int32_t)f.c + m.value;
  return (int32_t)f.a + (int32_t)f.b + (int32_t)f.c + (int32_t)f.d + m.value + (int32_t)m.d;
}

int main()
{
  return case_bitfields(9);
}
