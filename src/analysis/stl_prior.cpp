#include "stl_prior.hpp"

#include <algorithm>
#include <cstring>

namespace trex::interproc {

namespace {

StlField field(uint32_t offset, uint32_t size, StlFieldKind kind, const char *name)
{
  StlField f;
  f.offset = offset;
  f.size = size;
  f.kind = kind;
  f.name = name;
  return f;
}

/// The layouts below were read out of the PDB ground truth of MSVC 14.44 x64 objects
/// (`tests/bench/stl_probe/results/od.groundtruth.json` and the corpus' STL cases), so the offsets
/// and sizes are what the compiler emitted. Names are the MSVC member names where they are known;
/// for `unordered_*` the field names are not verified and are left neutral - the layout is what
/// matters, and the planner generates its own member names.
std::vector<StlLayout> build_layouts()
{
  std::vector<StlLayout> out;

  {
    StlLayout l;
    l.container = "vector";
    l.size = 24;
    l.fields = { field(0, 8, StlFieldKind::ElementPointer, "_Myfirst"),
                 field(8, 8, StlFieldKind::ElementPointer, "_Mylast"),
                 field(16, 8, StlFieldKind::ElementPointer, "_Myend") };
    out.push_back(std::move(l));
  }
  {
    StlLayout l;
    l.container = "basic_string";
    l.size = 32;
    l.fields = { field(0, 16, StlFieldKind::Buffer, "_Bx"),
                 field(16, 8, StlFieldKind::Size, "_Mysize"),
                 field(24, 8, StlFieldKind::Size, "_Myres") };
    out.push_back(std::move(l));
  }
  {
    StlLayout l;
    l.container = "map";
    l.size = 16;
    l.fields = { field(0, 8, StlFieldKind::NodePointer, "_Myhead"),
                 field(8, 8, StlFieldKind::Size, "_Mysize") };
    out.push_back(std::move(l));
  }
  {
    StlLayout l;
    l.container = "set";
    l.size = 16;
    l.fields = { field(0, 8, StlFieldKind::NodePointer, "_Myhead"),
                 field(8, 8, StlFieldKind::Size, "_Mysize") };
    out.push_back(std::move(l));
  }
  {
    StlLayout l;
    l.container = "list";
    l.size = 16;
    l.fields = { field(0, 8, StlFieldKind::NodePointer, "_Myhead"),
                 field(8, 8, StlFieldKind::Size, "_Mysize") };
    out.push_back(std::move(l));
  }
  {
    StlLayout l;
    l.container = "deque";
    l.size = 40;
    l.fields = { field(0, 8, StlFieldKind::Value, "_Myproxy"),
                 field(8, 8, StlFieldKind::ElementPointer, "_Map"),
                 field(16, 8, StlFieldKind::Size, "_Mapsize"),
                 field(24, 8, StlFieldKind::Size, "_Myoff"),
                 field(32, 8, StlFieldKind::Size, "_Mysize") };
    out.push_back(std::move(l));
  }
  {
    StlLayout l;
    l.container = "shared_ptr";
    l.size = 16;
    l.fields = { field(0, 8, StlFieldKind::ElementPointer, "_Ptr"),
                 field(8, 8, StlFieldKind::NodePointer, "_Rep") };
    out.push_back(std::move(l));
  }
  {
    StlLayout l;
    l.container = "unique_ptr";
    l.size = 8;
    l.fields = { field(0, 8, StlFieldKind::ElementPointer, "_Ptr") };
    out.push_back(std::move(l));
  }
  {
    // `_Hash`: the trait object first (4 bytes after padding for the empty `std::hash<int>`), then
    // the bucket list and the counters. Field names are not verified; offsets and sizes are.
    StlLayout l;
    l.container = "unordered_map";
    l.size = 64;
    l.fields = { field(0, 4, StlFieldKind::Value, "field_0"),
                 field(4, 4, StlFieldKind::Padding, "pad_4"),
                 field(8, 8, StlFieldKind::NodePointer, "field_8"),
                 field(16, 8, StlFieldKind::Size, "field_16"),
                 field(24, 8, StlFieldKind::Size, "field_24"),
                 field(32, 8, StlFieldKind::Size, "field_32"),
                 field(40, 8, StlFieldKind::Size, "field_40"),
                 field(48, 8, StlFieldKind::Size, "field_48"),
                 field(56, 8, StlFieldKind::Size, "field_56") };
    out.push_back(std::move(l));
  }
  return out;
}

const std::vector<StlLayout> &layouts()
{
  static const std::vector<StlLayout> table = build_layouts();
  return table;
}

/// Container name -> layout. The multi- variants share the layout of their singular form.
const StlLayout *layout_for(const std::string &container)
{
  static const struct
  {
    const char *name;
    const char *layout;
  } aliases[] = {
    { "vector", "vector" },
    { "basic_string", "basic_string" },
    { "map", "map" },
    { "multimap", "map" },
    { "set", "set" },
    { "multiset", "set" },
    { "list", "list" },
    { "deque", "deque" },
    { "shared_ptr", "shared_ptr" },
    { "unique_ptr", "unique_ptr" },
    { "unordered_map", "unordered_map" },
    { "unordered_multimap", "unordered_map" },
    { "unordered_set", "unordered_map" },
    { "unordered_multiset", "unordered_map" },
  };
  for (const auto &alias : aliases)
  {
    if (container != alias.name)
      continue;
    for (const StlLayout &l : layouts())
      if (std::strcmp(l.container, alias.layout) == 0)
        return &l;
  }
  return nullptr;
}

/// Size of a primitive MSVC mangled type code, or 0 when it is not a known primitive.
uint32_t primitive_size(const std::string &code)
{
  if (code == "D" || code == "C" || code == "E" || code == "_N")
    return 1;
  if (code == "F" || code == "G" || code == "W")
    return 2;
  if (code == "H" || code == "I" || code == "J" || code == "K" || code == "M")
    return 4;
  if (code == "N" || code == "O" || code == "_J" || code == "_K")
    return 8;
  return 0;
}

/// The first template argument of `?$<container>@<args>...`, or an empty string.
std::string first_mangled_argument(const std::string &name, size_t after)
{
  int depth = 0;
  for (size_t i = after; i < name.size(); ++i)
  {
    if (name[i] == '?' && i + 1 < name.size() && name[i + 1] == '$')
    {
      ++depth;
      ++i;
      continue;
    }
    if (name[i] == '@')
    {
      if (depth > 0)
      {
        --depth;
        continue;
      }
      return name.substr(after, i - after);
    }
  }
  return std::string();
}

/// The first template argument of a demangled `std::container<args>`, or an empty string.
std::string first_demangled_argument(const std::string &name, size_t after)
{
  int depth = 0;
  for (size_t i = after; i < name.size(); ++i)
  {
    const char c = name[i];
    if (c == '<')
    {
      ++depth;
      continue;
    }
    if (c == '>')
    {
      if (depth == 0)
        return std::string();
      --depth;
      continue;
    }
    if ((c == ',' || c == '>') && depth == 0)
      return name.substr(after, i - after);
  }
  return std::string();
}

/// The identifier of the class token starting at `i`. `is_template` says whether it was spelled
/// `?$name`; `args_begin` is where its template arguments start.
bool class_token_at(const std::string &s, size_t i, std::string &identifier, bool &is_template,
                    size_t &args_begin)
{
  if (i >= s.size())
    return false;
  if (s[i] == '?' && i + 1 < s.size() && s[i + 1] == '$')
  {
    is_template = true;
    i += 2;
  }
  else
  {
    is_template = false;
    if (s[i] == '?' || s[i] == '@')
      return false;
  }
  const size_t at = s.find('@', i);
  if (at == std::string::npos || at == i)
    return false;
  identifier = s.substr(i, at - i);
  args_begin = at + 1;
  return true;
}

/// The class whose `this` pointer a mangled member function receives.
///
/// MSVC spells it two ways: an ordinary member puts the class in the scope that follows the member
/// name (`?size@?$vector@H@std@@...`), while a constructor or destructor names the class right
/// after `??0`/`??1` (`??1?$vector@HV?$allocator@H@std@@@std@@...`). Everything else - function
/// templates (`??$`), operators (`??R`), and nested helper classes such as `_Tidy_guard`,
/// `_Simple_reallocation_guard` or `_Range_eraser` - is rejected: their argument 0 is not the
/// container even though a container appears somewhere in the name.
bool this_class_of(const std::string &raw, std::string &identifier, bool &is_template,
                   size_t &args_begin)
{
  std::string s = raw;
  if (s.size() > 2 && s.compare(0, 2, "j_") == 0)
    s = s.substr(2); // import thunk
  if (s.size() < 3 || s[0] != '?')
    return false;
  const size_t i = 1;
  if (s[i] == '?')
  {
    if (i + 1 < s.size() && (s[i + 1] == '0' || s[i + 1] == '1'))
      return class_token_at(s, i + 2, identifier, is_template, args_begin);
    return false;
  }
  if (s[i] == '$')
    return false; // a template entity, not a member function
  const size_t at = s.find('@', i);
  if (at == std::string::npos)
    return false;
  return class_token_at(s, at + 1, identifier, is_template, args_begin);
}

} // namespace

const std::vector<StlLayout> &stl_layouts()
{
  return layouts();
}

const StlLayout *stl_layout(const std::string &container)
{
  return layout_for(container);
}

StlRecognition recognise_stl_callee(const std::string &callee_name)
{
  StlRecognition out;
  if (callee_name.empty())
    return out;

  // Mangled form: only the class of `this` counts. A container that merely appears somewhere in
  // the name is not enough - MSVC's own helpers (`_Tidy_guard<std::vector<...>>`,
  // `_Range_eraser<_Hash<...>>`, lambdas inside `basic_string::append`) take a *different* object
  // as argument 0, and the prior would type it as the container.
  std::string identifier;
  bool is_template = false;
  size_t args_begin = 0;
  if (this_class_of(callee_name, identifier, is_template, args_begin) && is_template)
  {
    const StlLayout *layout = layout_for(identifier);
    // The enclosing namespace has to be `std`: the *last* `@std@@` of the name has to be followed
    // by the signature, so a container in a user namespace whose arguments merely mention `std`
    // (`?$vector@HV?$allocator@H@std@@@mylib@@`) does not qualify.
    const size_t std_at = callee_name.rfind("@std@@");
    const bool in_std = layout != nullptr && std_at != std::string::npos
                        && std_at + 6 < callee_name.size()
                        && callee_name[std_at + 6] != '@' && callee_name[std_at + 6] != '?';
    if (in_std)
    {
      out.matched = true;
      out.container = identifier;
      out.layout = layout;
      out.element = first_mangled_argument(callee_name, args_begin);
      if (!out.element.empty() && out.element[0] == 'P')
      {
        out.element_is_pointer = true;
        out.element_size = 8;
      }
      else
      {
        out.element_size = primitive_size(out.element);
      }
      return out;
    }
  }

  // Demangled form: `std::container<args>::member`, and the container has to be the immediate
  // scope of the member - the first `std::` in the name, not one nested inside a helper's
  // template arguments.
  const std::string scope = "std::";
  const size_t scope_pos = callee_name.find(scope);
  if (scope_pos != std::string::npos)
  {
    const size_t name_begin = scope_pos + scope.size();
    const size_t lt = callee_name.find('<', name_begin);
    const size_t colons = callee_name.find("::", name_begin);
    const size_t end = lt != std::string::npos && (colons == std::string::npos || lt < colons)
                           ? lt
                           : colons;
    if (end != std::string::npos && end > name_begin)
    {
      const std::string container = callee_name.substr(name_begin, end - name_begin);
      const StlLayout *layout = layout_for(container);
      if (layout != nullptr)
      {
        // The container must be the scope the member is called on: either `std::vector::size` or
        // `std::vector<int>::size`, never `std::vector<int>` inside something else.
        size_t after = end;
        if (lt != std::string::npos && end == lt)
        {
          int depth = 0;
          for (size_t i = lt; i < callee_name.size(); ++i)
          {
            if (callee_name[i] == '<')
              ++depth;
            else if (callee_name[i] == '>')
            {
              --depth;
              if (depth == 0)
              {
                after = i + 1;
                break;
              }
            }
          }
        }
        if (callee_name.compare(after, 2, "::") == 0)
        {
          out.matched = true;
          out.container = container;
          out.layout = layout;
          if (lt != std::string::npos && end == lt)
            out.element = first_demangled_argument(callee_name, lt + 1);
          if (!out.element.empty() && out.element.find('*') != std::string::npos)
          {
            out.element_is_pointer = true;
            out.element_size = 8;
          }
          return out;
        }
      }
    }
  }

  return out;
}

} // namespace trex::interproc
