# Daily Reverse Engineering — Day 009

**Framework:** CoreAudio / AudioToolbox
**Theme:** Opening a WAV in memory with AudioFile callbacks
**Time:** 30–60 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at Apple's audio-file layer and determine, from evidence, how a WAV header you build by hand becomes a format description, a packet count, and a duration — and how FourCC constants travel through arm64 registers. Prove it dynamically, not just by reading docs.

## Setup

Save this as `day009.c`. It builds a small valid WAV in memory (no file on disk) and hands it to AudioFile through read/size callbacks.

```c
#include <AudioToolbox/AudioToolbox.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char wav[44 + 800 * 2];
static void put16(size_t off, uint16_t v) { memcpy(wav + off, &v, 2); }
static void put32(size_t off, uint32_t v) { memcpy(wav + off, &v, 4); }

static OSStatus read_proc(void *client, SInt64 pos, UInt32 count,
                          void *buffer, UInt32 *actual) {
    (void)client;
    if (pos < 0 || (size_t)pos >= sizeof(wav)) { *actual = 0; return noErr; }
    size_t avail = sizeof(wav) - (size_t)pos;
    if (count > avail) count = (UInt32)avail;
    memcpy(buffer, wav + pos, count);
    *actual = count;
    return noErr;
}
static SInt64 get_size_proc(void *client) { (void)client; return sizeof(wav); }

int main(void) {
    /* Build a minimal WAV: 8000 Hz, mono, 16-bit PCM, 800 frames. */
    memcpy(wav, "RIFF", 4); put32(4, sizeof(wav) - 8);
    memcpy(wav + 8, "WAVEfmt ", 8); put32(16, 16);
    put16(20, 1);          /* PCM */
    put16(22, 1);          /* channels */
    put32(24, 8000);       /* sample rate */
    put32(28, 16000);      /* byte rate */
    put16(32, 2);          /* block align */
    put16(34, 16);         /* bits per sample */
    memcpy(wav + 36, "data", 4); put32(40, 800 * 2);
    for (int i = 0; i < 800; i++) put16(44 + i * 2, (uint16_t)(i * 10));

    AudioFileID file = NULL;
    OSStatus err = AudioFileOpenWithCallbacks(wav, read_proc, NULL,
        get_size_proc, NULL, kAudioFileWAVEType, &file);
    printf("open_err=%d file=%p\n", (int)err, (void *)file);
    if (err != noErr) return 1;

    AudioStreamBasicDescription asbd;
    UInt32 size = sizeof(asbd);
    err = AudioFileGetProperty(file, kAudioFilePropertyDataFormat, &size, &asbd);
    printf("format_err=%d sample_rate=%.0f format_id=0x%08x channels=%u "
           "bits_per_channel=%u bytes_per_packet=%u frames_per_packet=%u\n",
           (int)err, asbd.mSampleRate, (unsigned)asbd.mFormatID,
           (unsigned)asbd.mChannelsPerFrame, (unsigned)asbd.mBitsPerChannel,
           (unsigned)asbd.mBytesPerPacket, (unsigned)asbd.mFramesPerPacket);

    UInt64 packets = 0;
    size = sizeof(packets);
    err = AudioFileGetProperty(file, kAudioFilePropertyAudioDataPacketCount,
                               &size, &packets);
    printf("packet_err=%d packet_count=%llu\n", (int)err,
           (unsigned long long)packets);

    Float64 duration = 0;
    size = sizeof(duration);
    err = AudioFileGetProperty(file, kAudioFilePropertyEstimatedDuration,
                               &size, &duration);
    printf("duration_err=%d estimated_duration=%.3f\n", (int)err, duration);

    AudioFileClose(file);
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 day009.c -o day009 -framework AudioToolbox -framework CoreAudio
./day009
```

## Determine these things

1. **Predict first.** Before running, work out from the header fields: the sample rate, channel count, and bits per sample AudioFile should report; how many packets 800 frames of this PCM should be (think about frames-per-packet for uncompressed audio); and the estimated duration in seconds. (Your prediction is graded on honesty, not correctness.)
2. **Static:** In your static tool, which function opens the in-memory WAV, which framework provides it, and which property constant asks for the format description? Find the two callback function pointers in `main` and note which argument slots they occupy. Note the arm64 argument/return register convention as you go.
3. **Dynamic:** In LLDB, breakpoint the open function and run. Record the backtrace and x0–x6 at entry: which register carries the file-type hint, and what is its value as hex and as four ASCII characters? Use `finish` and record the return value. Only then breakpoint `AudioFileGetProperty`, continue, and record w1 at entry for the first property query (hex and ASCII). Setting the second breakpoint after the open returns keeps the sequence unambiguous.
4. **Explain the contract.** Map x0–x6 at open entry to the C arguments. Why does the parser need both a read callback and a get-size callback? The printed `format_id` is also a FourCC — decode it to ASCII and say what it means. How do packet count, frames-per-packet, and sample rate combine to give the estimated duration?
5. **Security angle:** The header declares sizes and rates, and properties like packet count are derived from them. If your code allocated `packet_count * bytes_per_packet` bytes from an untrusted file without checking, what bug class are you risking, and what should you validate against the actual file size first? Defensive description only.
6. **Stretch (optional):** Change the header to stereo (channels, byte rate, and block align must stay consistent, and the data chunk needs twice the bytes per frame). Predict the new packet count and duration first, then verify in LLDB.

## Submit

Send back: prediction vs observed; LLDB transcript with backtrace, entry registers, and return values; static screenshot/export; explanation and security answers.

Grading is on evidence: observed register values beat assertions. Exact pointer addresses vary between runs and machines and are never graded; stable values (counts, sizes, return codes, enum/FourCC values) are. If LLDB and the docs disagree, believe LLDB and say so.
