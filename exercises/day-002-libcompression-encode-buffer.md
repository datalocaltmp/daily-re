# Daily Reverse Engineering — Day 002

**Framework:** libcompression
**Theme:** Where does the size go?
**Time:** 30–60 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at Apple's compression buffer API and determine, from evidence, what its arguments and return value actually mean — and prove it dynamically, not just by reading docs.

## Setup

Save this as `day002.c`:

```c
#include <compression.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    const char *src = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    size_t src_size = strlen(src);
    uint8_t dst[256]; uint8_t back[256];
    size_t enc = compression_encode_buffer(dst, sizeof dst, (const uint8_t*)src, src_size, NULL, COMPRESSION_ZLIB);
    size_t dec = compression_decode_buffer(back, sizeof back, dst, enc, NULL, COMPRESSION_ZLIB);
    printf("src=%zu encoded=%zu decoded=%zu roundtrip=%d alg=0x%x\n", src_size, enc, dec, (dec==src_size && memcmp(src,back,src_size)==0), COMPRESSION_ZLIB);
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 day002.c -o day002 -lcompression
./day002
```

## Determine these things

1. **Predict first.** Before running, write down what you expect `encoded` to be for 64 identical bytes, and whether it will be smaller or larger than the input. Why? (Your prediction is graded on honesty, not correctness.)
2. **Static:** In Binary Ninja / Ghidra / IDA, open the harness binary. Which two compression functions does `main` call, which library do they come from, and what is the exact imported symbol name for the encoder? Note the arm64 argument/return register convention as you go.
3. **Dynamic:** In LLDB, set a breakpoint on `compression_encode_buffer`, run, and record: the backtrace showing your harness as caller, registers x1 (destination capacity), x3 (source size) and w5 (algorithm) at entry, and x0 after `finish`.
4. **Explain the contract.** Using your observed values: what does the return value count, what does a return of 0 mean for this API family, and why can 64 bytes become the size you observed? Map each register you recorded to the C argument it carries.
5. **Security angle:** A decoder is handed attacker-controlled compressed data and a fixed destination buffer. Why must the caller check the decode return value and cap the destination size, and what is a decompression bomb? Which argument in this harness is the cap?
6. **Stretch (optional):** Change the algorithm constant to COMPRESSION_LZFSE (look up its value in the header first, predict the w5 value, then verify in LLDB). Does the encoded size change?

## Submit

Send back: prediction vs observed; LLDB transcript with backtrace, x1/x3/w5 at entry and x0 return; static screenshot/export of the call site; answers to the explanation and security questions in 3-5 sentences each.

Grading is on evidence: observed register values beat assertions. Exact pointer addresses vary between runs and machines and are never graded; stable values (counts, sizes, return codes, enum values) are. If LLDB and the docs disagree, believe LLDB and say so.
