// Case: array of arrays (2-D), plus a struct that contains a 2-D array.
//
// Ground truth of interest (MSVC x64):
//   int32_t grid[3][4];       size 48, align 4, element size 16, count 3
//   int32_t cube[2][3][2];    size 48, element size 24, count 2
//   struct Board { int32_t cells[4][4]; double score; }
//     cells @0 (64), score @64 (8), size 72, align 8
//
// A 2-D array must not be flattened into 12 independent scalars, and the outer stride
// (16 bytes) must be recoverable.

#include <cstdint>

struct Board
{
  int32_t cells[4][4];
  double score;
};

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_array_of_arrays(int32_t seed)
{
  int32_t grid[3][4];
  for ( int32_t r = 0; r < 3; ++r )
    for ( int32_t c = 0; c < 4; ++c )
      grid[r][c] = seed + r * 4 + c;
  int32_t cube[2][3][2];
  for ( int32_t i = 0; i < 2; ++i )
    for ( int32_t j = 0; j < 3; ++j )
      for ( int32_t k = 0; k < 2; ++k )
        cube[i][j][k] = seed + i + j + k;
  Board b{};
  for ( int32_t r = 0; r < 4; ++r )
    for ( int32_t c = 0; c < 4; ++c )
      b.cells[r][c] = seed * r + c;
  b.score = seed * 1.5;
  g_sink = grid[2][3];
  return grid[0][0] + cube[1][2][1] + b.cells[3][3] + (int32_t)b.score;
}

int main()
{
  return case_array_of_arrays(7);
}
