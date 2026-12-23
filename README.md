# Daily Reverse Engineering

One macOS framework a day. Static analysis first (Binary Ninja, Ghidra, or IDA), then dynamic analysis in LLDB. Submit your observed values on the site and get graded on the spot.

**Site:** https://datalocaltmp.github.io/daily-re/

## How it works

- Each day adds one exercise: a benign harness, a mission, a static section, and a dynamic LLDB section.
- Every exercise is verified on the latest macOS available to the author before it is committed; the verified version is listed on the exercise.
- Answers are checked in your browser against salted hashes (`exercises.json`), so the repo does not spoil them. Nothing is sent anywhere; progress is stored locally.
- Pass is 70/100. Exact pointer addresses and random bytes are never graded; stable values are: counts, sizes, return codes, enum values, register values.
- Defensive identification only. No trigger inputs, no PoCs, no exploit work.

## Layout

- `index.html` — the site (list, exercise view, grading)
- `exercises.json` — exercise data with hashed answers
- `exercises/day-NNN-*.md` — full sheet per day: harness code, build commands, questions
