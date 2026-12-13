// Case: MSVC STL locals - std::optional<int> and std::variant<int,double>.
//
//   std::optional<int>    -> 8 bytes on x64 (value + bool flag)
//   std::variant<int,double> -> 16 bytes on x64 (largest alternative + discriminant)
// Both are followed by a scalar so the aggregate boundary is observable.

#include <cstdint>
#include <optional>
#include <variant>

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_optional_variant(int32_t seed)
{
  std::optional<int32_t> opt = seed;
  std::variant<int32_t, double> var = seed * 1.5;
  int32_t tail = seed + 1;
  g_sink = tail + opt.value_or(0);
  return opt.value_or(0) + (int32_t)std::get<double>(var) + tail;
}

int main()
{
  return case_optional_variant(15);
}
