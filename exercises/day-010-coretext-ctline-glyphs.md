# Daily Reverse Engineering — Day 010

**Framework:** CoreText
**Theme:** From a named font and a string to a shaped line of glyphs
**Time:** 30–60 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at Apple's text-layout layer and determine, from evidence, how a font name and point size become a font object, and how a short string becomes a line of glyphs. Pay attention to how a floating-point argument travels differently from pointer arguments on arm64. Prove it dynamically, not just by reading docs.

## Setup

Save this as `day010.c`:

```c
#include <CoreFoundation/CoreFoundation.h>
#include <CoreText/CoreText.h>
#include <stdio.h>

int main(void) {
    CTFontRef font = CTFontCreateWithName(CFSTR("Helvetica"), 24.0, NULL);
    if (!font) return 1;
    printf("font_size=%.1f units_per_em=%u\n",
           CTFontGetSize(font), (unsigned)CTFontGetUnitsPerEm(font));

    const void *keys[] = { kCTFontAttributeName };
    const void *values[] = { font };
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, values, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFAttributedStringRef text = CFAttributedStringCreate(
        NULL, CFSTR("Hello"), attrs);
    CTLineRef line = CTLineCreateWithAttributedString(text);

    CGFloat ascent = 0, descent = 0, leading = 0;
    double width = CTLineGetTypographicBounds(line, &ascent, &descent, &leading);
    printf("glyph_count=%ld run_count=%ld width=%.2f ascent=%.2f descent=%.2f\n",
           (long)CTLineGetGlyphCount(line),
           (long)CFArrayGetCount(CTLineGetGlyphRuns(line)),
           width, ascent, descent);

    CFRelease(line);
    CFRelease(text);
    CFRelease(attrs);
    CFRelease(font);
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 day010.c -o day010 -framework CoreText -framework CoreFoundation
./day010
```

## Determine these things

1. **Predict first.** Before running, write down: the font size you expect back, how many glyphs you expect for the string, and how many glyph runs you expect when the whole string shares one font. Also predict which register carries the point size and which carries the third argument. (Your prediction is graded on honesty, not correctness.)
2. **Static:** In your static tool, which function creates the line from the attributed string, which framework provides the `CT*` symbols, and which attribute key attaches the font to the string? Find the call that creates the font and note how its three arguments are set up.
3. **Dynamic:** In LLDB, breakpoint the font-creation function and run. Record the backtrace, then read `x0`, `x1`, and `d0` at entry: which argument is in each, and what are their values? Use `finish`. Then breakpoint `CTFontGetUnitsPerEm`, continue, `finish`, and immediately read `x0` for the return value. Finally breakpoint `CTLineGetGlyphCount`, continue, `finish`, and immediately read `x0` again. Setting each breakpoint only after the previous step returns keeps the sequence unambiguous.
4. **Explain the contract.** Why is the point size not in the same register sequence as the two pointers? What does units-per-em mean for scaling glyph coordinates to the requested point size? Why can glyph count differ from character count in general (think ligatures, combining marks, and emoji), even if it happens to match here? What is a glyph run, and why does this string produce the run count it does?
5. **Security angle:** Text layout is a parser and a shaping engine, and what you see is not always the logical order of the underlying characters. Unicode bidirectional control characters can make source code display in a different order than a compiler reads it. What is that attack class called, and what should code-review tooling do about bidi controls in source files? Defensive description only.
6. **Stretch (optional):** Change the string to one containing a ligature-prone pair or an emoji with a skin-tone modifier. Predict glyph count vs character count first, then verify in LLDB and explain any difference.

## Submit

Send back: prediction vs observed; LLDB transcript with backtrace, entry registers, and return values; static screenshot/export; explanation and security answers.

Grading is on evidence: observed register values beat assertions. Exact pointer addresses vary between runs and machines and are never graded; stable values (counts, sizes, return codes, enum values) are. If LLDB and the docs disagree, believe LLDB and say so.
