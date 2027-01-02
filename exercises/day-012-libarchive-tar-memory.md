# Daily Reverse Engineering — Day 012

**Framework:** libarchive
**Theme:** An archive is a stream of headers
**Time:** 30–60 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at the library underneath `bsdtar` and determine, from evidence, how an archive is written and read back. You will build a one-file ustar archive entirely in memory, then parse it back entry by entry. Pay attention to the shape of the reading loop: there is no "list all files" call — you ask for the next header, read its data, and ask again until the library tells you there are no more. Prove it dynamically, not just by reading docs.

One macOS quirk up front: the SDK ships the libarchive linker stub (so `-larchive` works) but no public `archive.h`, so the harness declares the small slice of the API it uses. Those declarations are part of the exercise — check them against what the binary actually imports.

## Setup

Save this as `day012.c`:

```c
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* macOS ships libarchive for bsdtar but no public archive.h in the SDK,
   so declare the small slice of the API used here. */
struct archive;
struct archive_entry;
typedef int64_t la_ssize_t;
#define AE_IFREG 0100000

struct archive *archive_write_new(void);
int archive_write_set_format_ustar(struct archive *);
int archive_write_open_memory(struct archive *, void *, size_t, size_t *);
int archive_write_header(struct archive *, struct archive_entry *);
la_ssize_t archive_write_data(struct archive *, const void *, size_t);
int archive_write_close(struct archive *);
int archive_write_free(struct archive *);
struct archive_entry *archive_entry_new(void);
void archive_entry_set_pathname(struct archive_entry *, const char *);
void archive_entry_set_size(struct archive_entry *, int64_t);
void archive_entry_set_filetype(struct archive_entry *, unsigned int);
void archive_entry_set_perm(struct archive_entry *, int);
void archive_entry_free(struct archive_entry *);
struct archive *archive_read_new(void);
int archive_read_support_format_tar(struct archive *);
int archive_read_support_filter_none(struct archive *);
int archive_read_open_memory(struct archive *, const void *, size_t);
int archive_read_next_header(struct archive *, struct archive_entry **);
la_ssize_t archive_read_data(struct archive *, void *, size_t);
int archive_read_close(struct archive *);
int archive_read_free(struct archive *);
const char *archive_entry_pathname(struct archive_entry *);
int64_t archive_entry_size(struct archive_entry *);
unsigned int archive_entry_filetype(struct archive_entry *);

int main(void) {
    char buf[8192];
    size_t used = 0;
    struct archive *w = archive_write_new();
    archive_write_set_format_ustar(w);
    archive_write_open_memory(w, buf, sizeof(buf), &used);
    struct archive_entry *e = archive_entry_new();
    archive_entry_set_pathname(e, "hello.txt");
    archive_entry_set_size(e, 5);
    archive_entry_set_filetype(e, AE_IFREG);
    archive_entry_set_perm(e, 0644);
    int write_header = archive_write_header(w, e);
    archive_write_data(w, "hello", 5);
    archive_entry_free(e);
    archive_write_close(w);
    archive_write_free(w);
    printf("archive_bytes=%zu write_header=%d\n", used, write_header);

    struct archive *r = archive_read_new();
    archive_read_support_format_tar(r);
    archive_read_support_filter_none(r);
    int open_rc = archive_read_open_memory(r, buf, used);
    struct archive_entry *re = NULL;
    int next = archive_read_next_header(r, &re);
    printf("open=%d next=%d pathname=%s size=%lld filetype=%o\n",
           open_rc, next, archive_entry_pathname(re),
           (long long)archive_entry_size(re),
           archive_entry_filetype(re));
    char data[16];
    la_ssize_t n = archive_read_data(r, data, sizeof(data) - 1);
    data[n] = '\0';
    int next2 = archive_read_next_header(r, &re);
    printf("data=%s next2=%d\n", data, next2);
    archive_read_close(r);
    archive_read_free(r);
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 day012.c -o day012 -larchive
./day012
```

## Determine these things

1. **Predict first.** Before running, write down: how many bytes you expect the finished archive to occupy for a 5-byte file (tar works in fixed-size blocks — guess the block size and how many blocks you need), what return value you expect from the first `archive_read_next_header` and from the second, and which register you expect the size argument of `archive_entry_set_size` to travel in. (Your prediction is graded on honesty, not correctness.)
2. **Static:** In your static tool, which function advances the reader to the next entry, which library provides the `archive_*` symbols (check the linked libraries, not just the imports), and what is the name of the return-code constant that means "no more entries"? Count the `archive_*` imports and note how the write-side and read-side names pair up.
3. **Dynamic:** In LLDB, breakpoint `archive_entry_set_size` and run. Record the backtrace, then read `x1` at entry. `breakpoint delete 1`, breakpoint `archive_write_header`, continue, `finish`, and immediately read `w0`. Delete that breakpoint, breakpoint `archive_read_open_memory`, continue, and read `x2` at entry — relate it to the printed `archive_bytes`. Delete that breakpoint, breakpoint `archive_read_next_header`, continue, `finish`, read `w0`; then continue to the second hit, `finish`, and read `w0` again. Note the printed `filetype` value and decode its octal digits.
4. **Explain the contract.** Why is the finished archive so much larger than the 5 bytes of file data — account for every block. Why does the reader hand you entries one header at a time instead of a directory listing, and what must you do with each entry's data before asking for the next header? The entry pointer is filled in through a `struct archive_entry **` — who owns that entry, and when does it stop being valid? What do the two different `archive_read_next_header` return values mean, and why is the second one not an error?
5. **Security angle:** An extractor that trusts each header's pathname and writes it under a destination directory can be made to write outside that directory by a crafted archive. What is this attack class called, what pathname shapes trigger it, and what checks should extraction code apply to every entry (including link entries) before writing? Defensive description only.
6. **Stretch (optional):** Add a second file to the archive and predict the new `archive_bytes` before running. Then verify in LLDB how many `archive_read_next_header` hits you get before the end-of-archive return, and check whether `archive_read_support_filter_none` is what lets the plain tar through — what would you swap in for a gzip-compressed archive?

## Submit

Send back: prediction vs observed; LLDB transcript with backtrace, entry registers, and return values; static screenshot/export; explanation and security answers.

Grading is on evidence: observed register values beat assertions. Exact pointer addresses vary between runs and machines and are never graded; stable values (counts, sizes, return codes, enum values) are. If LLDB and the docs disagree, believe LLDB and say so.
