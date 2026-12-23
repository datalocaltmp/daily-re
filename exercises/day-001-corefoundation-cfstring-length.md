# Daily Reverse Engineering — Day 001

**Framework:** CoreFoundation
**Theme:** What does "length" actually mean?
**Time:** 30–45 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at CoreFoundation's string length API and determine, from evidence, what unit it counts in — and prove it dynamically, not just by reading docs.

## Setup

Save this as `day001.c`:

```c
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    const char *inputs[] = {"hello", "caf\xc3\xa9", "\xf0\x9f\x90\xbb\xf0\x9f\x8d\x93"};
    for (int i = 0; i < 3; i++) {
        CFStringRef s = CFStringCreateWithCString(NULL, inputs[i], kCFStringEncodingUTF8);
        CFIndex len = CFStringGetLength(s);
        CFIndex bytes = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8);
        printf("input=%s utf8_bytes=%zu cf_length=%ld max_utf8=%ld\n",
               inputs[i], strlen(inputs[i]), (long)len, (long)bytes);
        CFRelease(s);
    }
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 -framework CoreFoundation day001.c -o day001
./day001
```

## Determine these things

1. **Predict first.** Before running, write down what you expect `cf_length` to be for each input, and why. (Your prediction is graded on honesty, not correctness.)
2. **Static:** In Binary Ninja / Ghidra / IDA, open the harness binary. Which function does `main` call to get the length, which framework does it come from, and what is the argument/return register convention on arm64? Note the imported symbol name exactly.
3. **Dynamic:** In LLDB, set a breakpoint on that function, run, and for each of the three calls record: the breakpoint hit, the backtrace showing your harness as caller, the first argument register at entry, and the return register after `finish`.
4. **Explain the unit.** Using your observed values: is `CFStringGetLength` counting UTF-8 bytes, Unicode code points, UTF-16 code units, or grapheme clusters? Your answer must explain all three inputs, especially why the bear+strawberry string returns what it does.
5. **Security angle:** `CFStringGetMaximumSizeForEncoding` returns a number larger than the actual UTF-8 byte count. Why is that the safe direction for a buffer-size API, and what class of bug appears if a caller instead allocates `cf_length` bytes for UTF-8 output? Name the bug class and which input above demonstrates it.
6. **Stretch (optional):** The first `x0` you saw at the breakpoint probably didn't look like a normal heap pointer. What is a tagged pointer, and why can CoreFoundation use one for a short ASCII string?

## Submit

Send back:
- Your prediction vs observed table (3 rows)
- LLDB transcript excerpt showing breakpoint hits, backtrace, argument and return registers for all three calls
- One screenshot or export from your static tool showing the call site / imported symbol
- Your answers to 4 and 5 in 3–5 sentences each

Grading is on evidence: observed register values beat assertions. If LLDB and the docs disagree, believe LLDB and say so.
