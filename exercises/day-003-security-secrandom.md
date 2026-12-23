# Daily Reverse Engineering — Day 003

**Framework:** Security (SecRandom)
**Theme:** Where do random bytes come from?
**Time:** 30–60 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at Security.framework's random-byte API and determine, from evidence, how a caller asks for entropy and how success is reported — and prove it dynamically, not just by reading docs.

## Setup

Save this as `day003.c`:

```c
#include <Security/Security.h>
#include <stdio.h>
int main(void) {
    for (int i = 0; i < 2; i++) {
        uint8_t buf[16] = {0};
        int rc = SecRandomCopyBytes(kSecRandomDefault, sizeof buf, buf);
        printf("call=%d rc=%d bytes=", i, rc);
        for (int j = 0; j < 16; j++) printf("%02x", buf[j]);
        printf("\n");
    }
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 day003.c -o day003 -framework Security
./day003
```

## Determine these things

1. **Predict first.** Before running, write down: will the two 16-byte outputs match, will either be all zeros, and what return value do you expect? (Your prediction is graded on honesty, not correctness.)
2. **Static:** In your static tool, open the harness. Which function does `main` call twice, which framework provides it, and what imported data symbol is passed as the first argument? Note the arm64 argument/return register convention as you go.
3. **Dynamic:** In LLDB, breakpoint `SecRandomCopyBytes`, run, and for both hits record the backtrace, x0/x1/x2 at entry, and x0 after `finish`. Note which register holds the byte count.
4. **Explain the contract.** What do x0, x1 and x2 each carry, what does kSecRandomDefault turn out to be at runtime, and what does the return value mean? Why are the exact byte values the one thing in this exercise that must NOT match between runs or machines?
5. **Security angle:** Why must security-sensitive code use an API like this instead of rand()/arc4random-style shortcuts or time-seeded PRNGs, and what must the caller do if the return value is non-zero? What bug class is a predictable token/nonce?
6. **Stretch (optional):** Breakpoint a lower layer: use `image lookup -n SecRandomCopyBytes` and step in (si) a few instructions. Which library does it call into first? Report the symbol, not addresses.

## Submit

Send back: prediction vs observed; LLDB transcript with both hits, backtrace, entry registers and returns; static screenshot/export; explanation and security answers.

Grading is on evidence: observed register values beat assertions. Exact pointer addresses vary between runs and machines and are never graded; stable values (counts, sizes, return codes, enum values) are. If LLDB and the docs disagree, believe LLDB and say so.
