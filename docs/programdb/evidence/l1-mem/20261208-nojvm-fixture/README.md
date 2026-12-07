# 2026-12-08 no-JVM fixture

Two databases written by the same deterministic workload (§11.4 item 3 test), one per engine:

- db-xread-java.bin   — saved by the Java storage engine
- db-xread-native.bin — saved by the native engine

They are regenerable, so they are not tracked. Regenerate with:

    ./gradlew :SoftwareModeling:test --tests 'ghidra.program.database.mem.MemoryBlockRecordDiffTest.testEitherEngineReadsTheOthersFile' -I docs/programdb/tools/native-mem.init.gradle -PmemrowsFixture=<this dir>\db

The test only writes the copies when `ghidra.memrows.fixture` is set (the init script passes `-PmemrowsFixture` through). Purpose: input for the no-JVM reader of §11.4 item 4.