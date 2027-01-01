# Daily Reverse Engineering — Day 011

**Framework:** AVFoundation / CoreMedia
**Theme:** Media time is a fraction, not a float
**Time:** 30–60 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at the time type underneath AVFoundation and determine, from evidence, how a media timestamp is represented. AVFoundation does not store times as floating-point seconds; it uses CoreMedia's `CMTime`, a rational number. Pay attention to what happens when a 24-byte struct crosses a function boundary on arm64 — it does not travel the way an integer or a pointer does. Prove it dynamically, not just by reading docs.

## Setup

Save this as `day011.c`:

```c
#include <CoreMedia/CoreMedia.h>
#include <stdio.h>

int main(void) {
    CMTime t = CMTimeMake(45, 30);
    CMTime two = CMTimeMake(2, 1);
    double seconds = CMTimeGetSeconds(t);
    int32_t cmp = CMTimeCompare(t, two);
    printf("value=%lld timescale=%d flags=%u epoch=%lld\n",
           (long long)t.value, t.timescale, (unsigned)t.flags,
           (long long)t.epoch);
    printf("seconds=%.3f compare_to_two=%d\n", seconds, cmp);
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 day011.c -o day011 -framework CoreMedia
./day011
```

## Determine these things

1. **Predict first.** Before running, write down: how many seconds you expect 45 at a timescale of 30 to be, what sign you expect the comparison against 2 seconds to return, and which registers you expect the two `CMTimeMake` arguments and its return value to use. (Your prediction is graded on honesty, not correctness.)
2. **Static:** In your static tool, which function creates a `CMTime` from a value and a timescale, which framework provides the `CMTime*` symbols, and which flag constant marks a time as valid? Look at the imports and note how many `CMTime*` functions the harness actually calls.
3. **Dynamic:** In LLDB, breakpoint `CMTimeMake` and run. Record the backtrace, then read `x0`, `w1`, and `x8` at entry: which argument is in each of the first two, and what is `x8` for? Read the first instructions of the function and note where the fields are stored. Use `finish`, then `breakpoint delete 1` (the harness calls `CMTimeMake` again and you do not want the second hit). Breakpoint `CMTimeGetSeconds`, continue, and at entry read the 24 bytes at `$x0` with `memory read --size 8 --format x --count 3 $x0` — map the three words onto the struct fields. `finish` and immediately read `d0`. Delete that breakpoint, breakpoint `CMTimeCompare`, continue, `finish`, and immediately read `w0`.
4. **Explain the contract.** Why is a rational value/timescale pair a better representation for frame-accurate media time than a `double` of seconds? Why does the `CMTime` return value go through `x8` instead of coming back in `x0`, and why is the struct passed by pointer (`x0` at `CMTimeGetSeconds` entry) rather than by value in registers? In the memory dump, the second 64-bit word packs two 32-bit fields — which is in the low half and which in the high half? What does the flags value mean, and what would a timescale of 0 or a missing valid flag signify?
5. **Security angle:** Media containers declare durations, frame rates, and timestamps that a player must convert between timescales, often by multiplying a value by another timescale. If a crafted file declares extreme values and that conversion is done in fixed-width integer arithmetic without checks before sizing a buffer or a seek, what bug class results, and what should the conversion code do instead? Defensive description only.
6. **Stretch (optional):** Add a `CMTimeAdd` of 15/30 to the original time. Predict the resulting value, timescale, and seconds first — does CoreMedia reduce the fraction? — then verify in LLDB, including which register carries the result pointer this time.

## Submit

Send back: prediction vs observed; LLDB transcript with backtrace, entry registers, memory dump, and return values; static screenshot/export; explanation and security answers.

Grading is on evidence: observed register values beat assertions. Exact pointer addresses vary between runs and machines and are never graded; stable values (counts, sizes, return codes, enum values) are. If LLDB and the docs disagree, believe LLDB and say so.
