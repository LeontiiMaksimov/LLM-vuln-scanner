"""
scanner.fuzz - the fuzzing lane.

CPU-bound libFuzzer jobs that run alongside the GPU-bound LLM passes and
exchange work with them:

    LLM lane  --(harnesses, seeds, hypotheses)-->  fuzz lane
    LLM lane  <--(reproduced crashes to root-cause)--  fuzz lane

Modules:
    toolchain   is clang + libFuzzer + sanitizers usable here?
    sandbox     run builds and fuzzers with limits, no network, not as root
    harness     find existing harnesses, parse model-written ones, seeds
    build       compile and link a harness against the target
    runner      run fuzz slices, reproduce and minimise crashes
    sanitizer   parse ASan/UBSan/libFuzzer reports, dedup, classify
    lane        the scheduler that ties it together

This is a find-and-report tool. The lane's output for a bug is a crashing
input and a sanitizer report; nothing here builds on a crash further.
"""
