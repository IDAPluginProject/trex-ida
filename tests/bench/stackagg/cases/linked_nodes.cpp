// Case: pointer-linked nodes living on the stack.
//
// Ground truth of interest (MSVC x64):
//   struct Node { int32_t value; Node* next; }   value @0, next @8, size 16, align 8
//
// Two shapes are exercised:
//   case_two_nodes    : a.next = &b, a and b are independent stack objects
//   case_list_of_three: a -> b -> c -> null, all three on the stack
//
// The interesting difficulty: the pointer target is a *stack* object, so the aggregate
// layout of the pointee must be recovered from the struct type rather than from any
// dereference, while the pointer itself must stay a pointer.

#include <cstdint>

struct Node
{
  int32_t value;
  Node *next;
};

static volatile int32_t g_sink = 0;

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_two_nodes(int32_t seed)
{
  Node a{};
  Node b{};
  a.value = seed;
  b.value = seed + 1;
  a.next = &b;
  b.next = nullptr;
  g_sink = a.next->value;
  return a.value + a.next->value;
}

extern "C" __declspec(dllexport) __declspec(noinline) int32_t case_list_of_three(int32_t seed)
{
  Node a{};
  Node b{};
  Node c{};
  a.value = seed;
  b.value = seed + 1;
  c.value = seed + 2;
  a.next = &b;
  b.next = &c;
  c.next = nullptr;
  int32_t total = 0;
  for ( Node *n = &a; n != nullptr; n = n->next )
    total += n->value;
  g_sink = total;
  return total;
}

int main()
{
  return case_two_nodes(11) + case_list_of_three(12);
}
