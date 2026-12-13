// Case: MSVC STL locals - std::array<int,8> and std::function<int(int)>.
//
//   std::array<int,8>       -> 32 bytes on x64 (plain data, no pointer chasing)
//   std::function<int(int)> -> 32 bytes on x64 (MSVC _Func_impl / callable buffer)
// Both are followed by a scalar so the aggregate boundary is observable.
//
// std::array is the one STL type whose payload really is in the frame, so it must be
// recovered as an array of 8 ints rather than as an opaque blob.

#include <array>
#include <cstdint>
#include <functional>

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_array_function(int32_t seed)
{
  std::array<int32_t, 8> a{};
  for ( size_t i = 0; i < a.size(); ++i )
    a[i] = seed + (int32_t)i;
  std::function<int32_t(int32_t)> fn = [seed]( int32_t x ) { return x + seed; };
  int32_t tail = seed + 1;
  g_sink = tail + a[3];
  return a[0] + fn(2) + tail;
}

int main()
{
  return case_array_function(16);
}
