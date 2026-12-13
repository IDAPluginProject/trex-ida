// Case: array of structs, addressed by a loop index and by a constant index.
//
// Ground truth of interest (MSVC x64):
//   struct Rec { int32_t id; double weight; char tag; }   size 24, align 8
//   Rec recs[5];                                          size 120, align 8
// The loop-indexed access (recs[i]) and the constant-indexed access (recs[2]) must both be
// attributed to the same aggregate: a constant index proves the element size, the loop index
// only proves a range.

#include <cstdint>

struct Rec
{
  int32_t id;
  double weight;
  char tag;
};

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_array_of_structs(int32_t seed)
{
  Rec recs[5]{};
  for ( int32_t i = 0; i < 5; ++i )
  {
    recs[i].id = seed + i;
    recs[i].weight = (seed + i) * 0.5;
    recs[i].tag = (char)('a' + i);
  }
  recs[2].id += 7;
  g_sink = recs[2].id;
  int32_t total = 0;
  for ( int32_t i = 0; i < 5; ++i )
    total += recs[i].id + (int32_t)recs[i].weight;
  return total + recs[2].id;
}

int main()
{
  return case_array_of_structs(6);
}
