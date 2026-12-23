# Daily Reverse Engineering — Day 005

**Framework:** CoreGraphics / ImageIO (CGImageSource)
**Theme:** Parsing an image without decoding it
**Time:** 30–60 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at ImageIO's image-source API (the CoreGraphics image pipeline entry point) and determine, from evidence, what the parser learns about an image before any pixels are decoded — and prove it dynamically, not just by reading docs.

## Setup

Save this as `day005.c`:

```c
#include <ImageIO/ImageIO.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
static const uint8_t png[] = {
0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,
0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x01,0x08,0x06,0x00,0x00,0x00,0x1f,0x15,0xc4,
0x89,0x00,0x00,0x00,0x0a,0x49,0x44,0x41,0x54,0x78,0x9c,0x63,0x00,0x01,0x00,0x00,
0x05,0x00,0x01,0x0d,0x0a,0x2d,0xb4,0x00,0x00,0x00,0x00,0x49,0x45,0x4e,0x44,0xae,
0x42,0x60,0x82};
int main(void) {
    CFDataRef data = CFDataCreate(NULL, png, sizeof png);
    CGImageSourceRef src = CGImageSourceCreateWithData(data, NULL);
    size_t count = CGImageSourceGetCount(src);
    CFStringRef type = CGImageSourceGetType(src);
    CFDictionaryRef props = CGImageSourceCopyPropertiesAtIndex(src, 0, NULL);
    int w = 0, h = 0;
    CFNumberGetValue(CFDictionaryGetValue(props, kCGImagePropertyPixelWidth), kCFNumberIntType, &w);
    CFNumberGetValue(CFDictionaryGetValue(props, kCGImagePropertyPixelHeight), kCFNumberIntType, &h);
    char tbuf[128]; CFStringGetCString(type, tbuf, sizeof tbuf, kCFStringEncodingUTF8);
    printf("count=%zu type=%s width=%d height=%d png_bytes=%zu\n", count, tbuf, w, h, sizeof png);
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 day005.c -o day005 -framework ImageIO -framework CoreFoundation
./day005
```

## Determine these things

1. **Predict first.** Before running, write down what you expect count, type, width and height to be for the embedded 67-byte PNG, and how the parser knows the format without a filename. (Your prediction is graded on honesty, not correctness.)
2. **Static:** In your static tool, which CGImageSource* functions does `main` call, and which framework actually provides them (check the linked libraries — the answer surprises people)? Note the arm64 argument/return register convention as you go.
3. **Dynamic:** In LLDB, breakpoint `CGImageSourceGetCount`, run, record the backtrace and x0 after `finish`. Then breakpoint `CGImageSourceGetType` and note that its return is a string object, not a number.
4. **Explain the pipeline.** What do count, type (public.png — what kind of identifier is that?), width and height each tell you, and at what point in this harness have pixels actually been decoded? Why does the API separate source/properties from image creation?
5. **Security angle:** Image parsers are a classic memory-corruption surface. Why should an app check count and dimensions from properties before decoding untrusted images, and what resource-exhaustion bug does a tiny file claiming huge dimensions enable? Name it and the check that prevents it.
6. **Stretch (optional):** Feed the same bytes truncated to 30 bytes (change the CFDataCreate length). Predict count/type behaviour first, then observe. Benign truncation only — describe the error handling, do not hunt for crashes.

## Submit

Send back: prediction vs observed; LLDB transcript with backtrace and count return; static screenshot/export; explanation and security answers.

Grading is on evidence: observed register values beat assertions. Exact pointer addresses vary between runs and machines and are never graded; stable values (counts, sizes, return codes, enum values) are. If LLDB and the docs disagree, believe LLDB and say so.
