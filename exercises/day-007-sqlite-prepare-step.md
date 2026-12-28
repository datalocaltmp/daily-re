# Daily Reverse Engineering — Day 007

**Framework:** SQLite
**Theme:** Prepare, step, read a row
**Time:** 30–60 minutes
**Tools:** LLDB + one static tool of your choice (Binary Ninja, Ghidra, or IDA)
**Difficulty:** Junior

Today your goal is to look at SQLite's prepared-statement lifecycle and determine, from evidence, how a SQL string becomes rows — and what the return codes crossing that boundary actually are. Prove it dynamically, not just by reading docs.

## Setup

Save this as `day007.c`:

```c
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    sqlite3 *db = NULL;
    int rc = sqlite3_open(":memory:", &db);
    printf("open_rc=%d version=%s\n", rc, sqlite3_libversion());
    char *err = NULL;
    rc = sqlite3_exec(db, "CREATE TABLE notes(id INTEGER PRIMARY KEY, title TEXT);"
                           "INSERT INTO notes VALUES(1,'alpha'),(2,'beta');",
                      NULL, NULL, &err);
    printf("exec_rc=%d changes=%d\n", rc, sqlite3_changes(db));
    const char *sql = "SELECT id,title FROM notes ORDER BY id;";
    sqlite3_stmt *stmt = NULL;
    rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    printf("prepare_rc=%d sql_len=%zu\n", rc, strlen(sql));
    int rows = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rows++;
        printf("row id=%d title=%s title_bytes=%d\n",
               sqlite3_column_int(stmt, 0),
               sqlite3_column_text(stmt, 1),
               sqlite3_column_bytes(stmt, 1));
    }
    printf("rows=%d final_rc=%d\n", rows, rc);
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return 0;
}
```

Build and run it:

```sh
clang -g -O0 day007.c -o day007 -lsqlite3
./day007
```

## Determine these things

1. **Predict first.** Before running, write down what you expect the printed row count and the final return code to be, and how many times you expect the loop body to run versus how many times the stepping call runs. (Your prediction is graded on honesty, not correctness.)
2. **Static:** In your static tool, which sqlite3_* functions does `main` call, which dylib provides them, and which call compiles the SQL text into a statement object versus which call advances it? Note the arm64 argument/return register convention as you go.
3. **Dynamic:** In LLDB, breakpoint `sqlite3_prepare_v2` first and run. Record the backtrace, x1 and w2 at entry, and read the SQL text at x1 (`memory read --size 1 --format c --count 39 $x1`). Only then set a breakpoint on `sqlite3_step` — setting it earlier also catches SQLite's own internal stepping during `sqlite3_exec`, which is a fine observation to note but will confuse your counts. Continue, and for each `sqlite3_step` hit use `finish` and record w0. How many hits are there, and what does each return value mean?
4. **Explain the contract.** Map x0/x1/w2/x3/x4 at prepare entry to the C arguments. What does the length argument's value tell SQLite to do, and why is that safe here but worth a second look when the SQL buffer is not NUL-terminated? Who owns the statement object, and which call releases it?
5. **Security angle:** This harness uses fixed SQL text. What attack class appears the moment a developer builds that string by concatenating user input, and what is the SQLite API mechanism that prevents it? Defensive description only.
6. **Stretch (optional):** Change the length argument from its current value to the explicit byte length of the SQL string. Predict w2 at prepare entry first, then verify in LLDB. Does the output change?

## Submit

Send back: prediction vs observed; LLDB transcript with backtrace, entry registers, memory read, and every step return; static screenshot/export; explanation and security answers.

Grading is on evidence: observed register values beat assertions. Exact pointer addresses vary between runs and machines and are never graded; stable values (counts, sizes, return codes, enum values) are. If LLDB and the docs disagree, believe LLDB and say so.
