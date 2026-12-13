// Case: a stack object initialised in bulk instead of field by field.
//
// Three shapes, all of which hide the per-field access evidence:
//   bulk_fill : the whole object is filled with memset, so no individual member is ever
//               written through the stack slot;
//   bulk_copy : the whole object is copied with memcpy from another stack object, so the
//               only observed access is a block move;
//   pattern_fill : the frame is pre-filled with the 0xCC debug pattern MSVC uses for
//               uninitialised locals, then filled field by field.
//
// Ground truth of interest (MSVC x64):
//   struct Payload { int32_t a; double b; char tag; }   a @0, b @8, tag @16, size 24, align 8
//   Payload src, dst;                                  two 24-byte objects
//
// The analysis has to decide whether a bulk-filled object is an aggregate at all; the
// expected answer is "one 24-byte object", not "24 independent scalars" and not "two
// merged objects".

#include <cstdint>
#include <cstring>

struct Payload
{
  int32_t a;
  double b;
  char tag;
};

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_bulk_fill(int32_t seed)
{
  Payload p;
  std::memset(&p, 0, sizeof(p));
  p.a = seed;
  p.b = seed * 1.5;
  p.tag = 'p';
  g_sink = p.a;
  return p.a + (int32_t)p.b + p.tag;
}

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_bulk_copy(int32_t seed)
{
  Payload src{};
  src.a = seed;
  src.b = seed * 2.0;
  src.tag = 's';
  Payload dst;
  std::memcpy(&dst, &src, sizeof(dst));
  g_sink = dst.a;
  return dst.a + (int32_t)dst.b + dst.tag + src.a;
}

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_pattern_fill(int32_t seed)
{
  Payload p;
  std::memset(&p, 0xCC, sizeof(p));
  p.a = seed + 1;
  p.b = seed * 0.25;
  p.tag = 'f';
  g_sink = p.a;
  return p.a + (int32_t)p.b + p.tag;
}

int main()
{
  return case_bulk_fill(19) + case_bulk_copy(20) + case_pattern_fill(21);
}
