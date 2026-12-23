# Daily Reverse Engineering — Day 006

**Framework:** libxml2
**Theme:** Parsing XML you do not trust
**Time:** 30–60 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at libxml2's in-memory parser and determine, from evidence, how options and document structure cross the API boundary — and prove it dynamically, not just by reading docs.

## Setup

Save this as `day006.c`:

```c
#include <libxml/parser.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    const char *xml = "<catalog><book id=\"1\"><title>RE</title></book><book id=\"2\"/></catalog>";
    xmlDocPtr doc = xmlReadMemory(xml, (int)strlen(xml), "inline.xml", NULL, XML_PARSE_NONET);
    xmlNodePtr root = xmlDocGetRootElement(doc);
    int children = 0;
    for (xmlNodePtr n = root->children; n; n = n->next) if (n->type == XML_ELEMENT_NODE) children++;
    printf("root=%s element_children=%d xml_bytes=%zu nonet=0x%x\n", root->name, children, strlen(xml), XML_PARSE_NONET);
    xmlFreeDoc(doc); xmlCleanupParser();
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 day006.c -o day006 -I$(xcrun --show-sdk-path)/usr/include/libxml2 -lxml2
./day006
```

## Determine these things

1. **Predict first.** Before running, write down what you expect root name and element_children to be, and whether the whitespace-free markup matters. (Your prediction is graded on honesty, not correctness.)
2. **Static:** In your static tool, which xml* functions does `main` call, which dylib provides them, and which call creates the document tree vs walks it? Note the arm64 argument/return register convention as you go.
3. **Dynamic:** In LLDB, breakpoint `xmlReadMemory`, run, record the backtrace, x1 (byte count) and w4 (options) at entry, read the first bytes at x0 (`memory read --size 1 --format c --count 9 $x0`), and x0 after `finish` (non-null document pointer; exact address varies and is not graded).
4. **Explain the contract.** Map x0/x1/w4 to the C arguments, decode w4's value against the parser options enum in the header, and explain how root/element_children were derived from the tree. Who frees the document, and what happens if you forget?
5. **Security angle:** Why does this harness pass XML_PARSE_NONET, what are XXE and entity-expansion (billion laughs) attacks at a high level, and which parser options/defaults must a developer verify before parsing untrusted XML? Defensive description only.
6. **Stretch (optional):** Add a comment node and a text node inside <catalog>. Predict element_children first — does it change? Verify and explain node types.

## Submit

Send back: prediction vs observed; LLDB transcript with backtrace, x1/w4, memory read and return; static screenshot/export; explanation and security answers.

Grading is on evidence: observed register values beat assertions. Exact pointer addresses vary between runs and machines and are never graded; stable values (counts, sizes, return codes, enum values) are. If LLDB and the docs disagree, believe LLDB and say so.
