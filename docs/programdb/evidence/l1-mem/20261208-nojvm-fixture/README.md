# 2026-12-08 no-JVM fixture

Two databases written by the same deterministic workload (§11.4 item 3 test), one per engine:

- db-xread-java.bin   — saved by the Java storage engine
- db-xread-native.bin — saved by the native engine

Plus the oracle text `db-xread-java.dump.txt`: exactly what the Java engine reads back out of
`db-xread-java.bin` (one line per row, `table<TAB>key<TAB>column|column|…|`).

All four files are regenerable captures, so they are not tracked (`.gitignore`:
`docs/programdb/evidence/**/*.bin`). They are the input of the no-JVM reader
(`native/ghidra-native/tests/mem_rows_no_jvm.rs`, §11.9), which needs them on disk.
Regenerate with:

    ./gradlew :SoftwareModeling:test --tests 'ghidra.program.database.mem.MemoryBlockRecordDiffTest.testEitherEngineReadsTheOthersFile' \
        -I docs/programdb/tools/native-mem.init.gradle -PmemrowsFixture=<this dir>\db

The test only writes the copies when `ghidra.memrows.fixture` is set (the init script passes
`-PmemrowsFixture` through). The workload includes one FileBytes block, so `File Bytes` carries a
row of its own — without it every File Bytes comparison would be empty on both sides.

Then read them with no JVM at all:

    cd native/ghidra-native
    MEMROWS_FIXTURE=<this dir>\db cargo test --release --offline --test mem_rows_no_jvm -- --nocapture
