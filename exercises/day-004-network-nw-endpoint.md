# Daily Reverse Engineering — Day 004

**Framework:** Network (nw_endpoint)
**Theme:** What is an endpoint, really?
**Time:** 30–60 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at Network.framework's endpoint object and determine, from evidence, how a hostname+port pair is represented and read back — and prove it dynamically, not just by reading docs.

## Setup

Save this as `day004.c`:

```c
#include <Network/Network.h>
#include <stdio.h>
int main(void) {
    nw_endpoint_t ep = nw_endpoint_create_host("example.com", "443");
    printf("type=%d hostname=%s port=%u\n", (int)nw_endpoint_get_type(ep),
           nw_endpoint_get_hostname(ep), nw_endpoint_get_port(ep));
    nw_release(ep);
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 day004.c -o day004 -framework Network
./day004
```

## Determine these things

1. **Predict first.** Before running, write down what you expect type, hostname and port to print, including what numeric value you guess the type will have. (Your prediction is graded on honesty, not correctness.)
2. **Static:** In your static tool, which four nw_endpoint_* functions does `main` call, which framework provides them, and which one creates the object vs reads fields from it? Note the arm64 argument/return register convention as you go.
3. **Dynamic:** In LLDB, breakpoint `nw_endpoint_get_port`, run, record the backtrace and x0 after `finish` (convert from hex). Note: no network traffic happens in this harness — confirm from the backtrace/output that creating an endpoint is not connecting.
4. **Explain the object.** What does type=2 mean (find the enum in the SDK header), why is the port passed as the string "443" but returned as a number, and who owns the endpoint object (what does nw_release do)?
5. **Security angle:** An app builds endpoints from untrusted host/port strings. What validation questions should it ask before connecting (allowlist, port range, name resolution/SSRF-style concerns), and why is 'the endpoint object was created successfully' not proof the destination is safe or reachable?
6. **Stretch (optional):** Create a second endpoint with nw_endpoint_create_address using a sockaddr_in for 127.0.0.1:8080. Predict its type value first, then verify.

## Submit

Send back: prediction vs observed; LLDB transcript with backtrace and port return register; static screenshot/export; explanation and security answers.

Grading is on evidence: observed register values beat assertions. Exact pointer addresses vary between runs and machines and are never graded; stable values (counts, sizes, return codes, enum values) are. If LLDB and the docs disagree, believe LLDB and say so.
