# Daily Reverse Engineering — Day 008

**Framework:** ImageIO
**Theme:** Thumbnail creation from an image source
**Time:** 30–60 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at ImageIO's thumbnail path and determine, from evidence, how an options dictionary controls the size of the image you get back — and which framework owns each half of the job. Prove it dynamically, not just by reading docs.

## Setup

Save this as `day008.c`. The byte array is a small valid PNG; part of the exercise is reading its header yourself.

```c
#include <CoreFoundation/CoreFoundation.h>
#include <ImageIO/ImageIO.h>
#include <stdio.h>
static const unsigned char png[] = {
0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a,0x00,0x00,0x00,0x0d,0x49,0x48,0x44,0x52,
0x00,0x00,0x00,0x10,0x00,0x00,0x00,0x10,0x08,0x02,0x00,0x00,0x00,0x90,0x91,0x68,
0x36,0x00,0x00,0x00,0x16,0x49,0x44,0x41,0x54,0x78,0x9c,0x63,0x38,0x21,0x27,0x47,
0x12,0x62,0x18,0xd5,0x30,0xaa,0x61,0xf8,0x6a,0x00,0x00,0xe4,0x62,0x04,0x10,0xeb,
0x47,0xc8,0xc6,0x00,0x00,0x00,0x00,0x49,0x45,0x4e,0x44,0xae,0x42,0x60,0x82};
int main(void) {
    CFDataRef data = CFDataCreate(NULL, png, sizeof(png));
    CGImageSourceRef src = CGImageSourceCreateWithData(data, NULL);
    printf("count=%zu type=%s\n", CGImageSourceGetCount(src),
           CFStringGetCStringPtr(CGImageSourceGetType(src), kCFStringEncodingUTF8));
    int maxpix = 4;
    CFNumberRef maxnum = CFNumberCreate(NULL, kCFNumberIntType, &maxpix);
    const void *keys[] = {kCGImageSourceCreateThumbnailFromImageAlways,
                          kCGImageSourceThumbnailMaxPixelSize};
    const void *vals[] = {kCFBooleanTrue, maxnum};
    CFDictionaryRef opts = CFDictionaryCreate(NULL, keys, vals, 2,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CGImageRef thumb = CGImageSourceCreateThumbnailAtIndex(src, 0, opts);
    printf("thumb=%p width=%zu height=%zu bits_per_pixel=%zu\n", (void *)thumb,
           CGImageGetWidth(thumb), CGImageGetHeight(thumb),
           CGImageGetBitsPerPixel(thumb));
    CGImageRelease(thumb);
    CFRelease(opts); CFRelease(maxnum); CFRelease(src); CFRelease(data);
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 day008.c -o day008 -framework CoreFoundation -framework ImageIO -framework CoreGraphics
./day008
```

## Determine these things

1. **Predict first.** Before running, read the PNG IHDR chunk in the byte array (width and height are big-endian 32-bit values after the `IHDR` tag) and write down the source dimensions. Then predict the thumbnail's width and height given the options dictionary. (Your prediction is graded on honesty, not correctness.)
2. **Static:** In your static tool, which function creates the thumbnail, which framework provides it, and which option key limits its size? Which framework provides `CGImageGetWidth` — is it the same one? Note the arm64 argument/return register convention as you go.
3. **Dynamic:** In LLDB, breakpoint the thumbnail-creation function and run. Record the backtrace and x0/x1/x2 at entry: which argument is the image index, and what is its value? Use `finish`, confirm x0 is a non-NULL image pointer, then breakpoint `CGImageGetWidth`, continue, `finish`, and record its return value.
4. **Explain the contract.** Map x0/x1/x2 at entry to the C arguments. What does the max-pixel-size option bound — width, height, or the larger of the two? The source PNG stores 3 bytes per pixel (RGB); why does the decoded thumbnail report the bits-per-pixel it does?
5. **Security angle:** Thumbnailing is often used on untrusted images precisely to bound memory. Why does a small max-pixel-size not by itself guarantee the decoder never allocates for the full-size image, and what should you check in the source properties before asking for a thumbnail? Defensive description only.
6. **Stretch (optional):** Remove the max-pixel-size entry from the options (keep the create-always flag). Predict the thumbnail dimensions first, then verify in LLDB.

## Submit

Send back: prediction vs observed; LLDB transcript with backtrace, entry registers, and the width return; static screenshot/export; explanation and security answers.

Grading is on evidence: observed register values beat assertions. Exact pointer addresses vary between runs and machines and are never graded; stable values (counts, sizes, return codes, enum values) are. If LLDB and the docs disagree, believe LLDB and say so.
