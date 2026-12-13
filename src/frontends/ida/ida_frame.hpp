#pragma once

// Frame observation for the stack-aggregate analysis.
//
// A standalone pass over one function's microcode: it records every access to the local area of the
// frame (reads, writes, address-taking, bulk copies) together with the IL variable of the value
// that was read or written, so `src/analysis/stack_aggregates.cpp` can rebuild the layout and type
// the fields. It deliberately does **not** touch the lifted IL: the golden lift
// (`tests/e2e/golden/trex_lift_140001000.il`) stays byte-identical.

#include <ida.hpp>
#include <hexrays.hpp>

#include <memory>
#include <string>
#include <vector>

#include <analysis/stack_frame.hpp>
#include <trex/il.hpp>

namespace trex::ida {

/// Incremental frame observer.
///
/// `prepare` collects the frame geometry, the stack lvars and the loop bounds; `observe` records
/// the accesses of one microinstruction; `attach` fills in the IL variable of the value each access
/// read or wrote, using the IL the lifter emitted for that same instruction. The last step is what
/// makes field typing possible: a value that reaches memory through a nested instruction has a
/// fresh temporary as its IL variable, and only the lifter knows its id.
class FrameObserver
{
public:
  FrameObserver(mba_t *mba, trex::interproc::StackFrame &out);
  ~FrameObserver();

  void prepare();
  void observe(const minsn_t &ins);
  void attach(const std::vector<trex::Instruction> &emitted);

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

/// Everything the analysis needs about one function's stack frame, collected in one pass.
///
/// Must be called while `mba` is alive (`lift_microcode` deletes it once the IL is built).
/// `func_index` is the index the lifter assigned to this function inside `Program::functions`.
trex::interproc::StackFrame collect_stack_frame(mba_t *mba, size_t func_index,
                                                const std::string &func_name);

} // namespace trex::ida
