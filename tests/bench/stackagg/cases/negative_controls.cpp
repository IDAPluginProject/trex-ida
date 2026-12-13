// Case: negative controls. Both functions must NOT be merged into one aggregate.
//
// case_adjacent_same_size
//   Two independent locals of exactly the same size and element type sit next to each
//   other in the frame:
//     int32_t left[8];   int32_t right[8];
//   They are written by separate loops with different values. A recovery that joins
//   adjacent same-sized slots into one 16-element array is wrong here: `left` and `right`
//   are distinct objects. This is the TIE impossibility result in miniature - the layout
//   alone cannot tell two adjacent equal-size locals from one array.
//
// case_slot_reuse
//   One stack slot is used by two different objects whose lifetimes do not overlap:
//     { int32_t first[8];  ... }   // dead before the second block
//     { double second[4]; ... }    // reuses the same slot
//   The slot must not be reported as one aggregate holding both, and must not be merged
//   across the two lifetimes. This is the precision loss TIARA names.
//
// Both functions are written so that Hex-Rays keeps the locals: the values reach a
// volatile sink and the arrays are indexed.

#include <cstdint>

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_adjacent_same_size(int32_t seed)
{
  int32_t left[8];
  int32_t right[8];
  for ( int32_t i = 0; i < 8; ++i )
    left[i] = seed + i;
  for ( int32_t i = 0; i < 8; ++i )
    right[i] = seed * 2 + i;
  g_sink = left[0] + right[0];
  return left[3] + right[5];
}

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_slot_reuse(int32_t seed)
{
  int32_t first_sum = 0;
  {
    int32_t first[8];
    for ( int32_t i = 0; i < 8; ++i )
      first[i] = seed + i;
    first_sum = first[7];
  }
  double second_sum = 0.0;
  {
    double second[4];
    for ( int32_t i = 0; i < 4; ++i )
      second[i] = seed * 1.5 + i;
    second_sum = second[3];
  }
  g_sink = first_sum + (int32_t)second_sum;
  return first_sum + (int32_t)second_sum;
}

int main()
{
  return case_adjacent_same_size(17) + case_slot_reuse(18);
}
