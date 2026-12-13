// Case: MSVC STL locals - std::vector<int> and std::string (SSO).
//
// The stack objects are the MSVC container headers, not their heap payloads:
//   std::vector<int>   -> 24 bytes on x64 (three pointers)
//   std::string (SSO)  -> 32 bytes on x64 (16-byte inline buffer + size + capacity)
// Both are followed by a scalar so that the aggregate boundary is observable.
//
// The string is short enough to stay in the SSO buffer, so no heap allocation happens and
// the whole object lives in the frame.

#include <cstdint>
#include <string>
#include <vector>

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_vector_string(int32_t seed)
{
  std::vector<int> v;
  v.reserve(4);
  for ( int32_t i = 0; i < 4; ++i )
    v.push_back(seed + i);
  std::string s = "abc";
  s.push_back('d');
  int32_t tail = seed + 1;
  g_sink = tail + (int32_t)s.size();
  return v[0] + (int32_t)v.size() + (int32_t)s.size() + tail;
}

int main()
{
  return case_vector_string(13);
}
