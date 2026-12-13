// Case: MSVC STL locals - std::map<int,int> and std::shared_ptr<int>.
//
//   std::map<int,int>    -> 48 bytes on x64 (MSVC _Tree header)
//   std::shared_ptr<int> -> 16 bytes on x64 (two pointers)
// Both are followed by a scalar so the aggregate boundary is observable.
//
// The map and the shared_ptr both keep their payload on the heap; only the headers are in
// the frame, so a recovery that only looks at the frame sees pointer-sized members.

#include <cstdint>
#include <map>
#include <memory>

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_map_shared(int32_t seed)
{
  std::map<int32_t, int32_t> m;
  m[seed] = seed + 1;
  m[seed + 1] = seed + 2;
  std::shared_ptr<int32_t> p = std::make_shared<int32_t>(seed + 3);
  int32_t tail = seed + 4;
  g_sink = tail + *p;
  return m.begin()->second + *p + tail;
}

int main()
{
  return case_map_shared(14);
}
