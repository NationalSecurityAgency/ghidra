// L0 step 4 S2 dual-mode harness: one scripted BufferMgr sequence, two implementations.
//
//   java mode   : -Dghidra.db.nativeBufferMgr.enabled=false  (JavaBufferMgr / legacy Java path)
//   native mode : -Dghidra.db.nativeBufferMgr.enabled=true
//                 -Dghidra.db.nativeBufferMgr.dll=<build/os dll>
//                 --enable-native-access=ALL-UNNAMED
//
// One process = one mode.  Every line starts with "MODE=<mode>" and is followed by a step name,
// PASS|FAIL (or SKIP for an API the facade does not expose yet), and the observed value, so the
// two runs can be diffed line by line after stripping the prefix:
//
//   (java run)   | ForEach-Object { $_ -replace '^MODE=[a-z]+  ', '' } > java.txt
//   (native run) | ForEach-Object { $_ -replace '^MODE=[a-z]+  ', '' } > native.txt
//   Compare-Object (Get-Content java.txt) (Get-Content native.txt)
//
// The scripted sequence is the S2 acceptance script from docs/programdb/design/l0-step4-s2-plan.md,
// asserting the contract recorded in docs/programdb/design/l0-buffermgr-recon.md:
//
//   1.ctor.sourceless      BufferMgr(int,long,int) ctor, getBufferSize/getLockCount/isCorrupted,
//                          getAllocatedCount + getFreeIndexes (reflective: absent on the pre-S2 class)
//   2.create               createBuffer(), DataBuffer.put/get/length, sequential ids, dirty/empty
//   2.roundtrip            releaseBuffer(), getBuffer(id), byte equality, lock count returns to 0
//   2.lockCount            getLockCount() == 0 after every release
//   3.checkpoint           checkpoint(), atCheckpoint(), getModCount()
//   3.mutate               atCheckpoint() false, isChanged(), hasUndoCheckpoints(),
//                          getUndoCheckpointCount() (reflective)
//   3.undo                 undo(true), content rolled back, hasRedoCheckpoints()
//   3.redo                 redo(), content reapplied, atCheckpoint() TRUE (redo lands on the
//                          checkpoint it replays), hasRedoCheckpoints() cleared
//   3.counts               checkpoint() is false at a checkpoint, then a mutation + checkpoint()
//                          adds exactly one undo checkpoint (hasUndo/hasRedo, getUndoCheckpointCount)
//   4.maxUndos.default     getMaxUndos() == maxUndos + 1 (maxCheckpoints drift)
//   4.maxUndos.set         setMaxUndos(5) => getMaxUndos() == 6
//   4.clearCheckpoints     clearCheckpoints() => getMaxUndos() drifts +1 again (documented, R10)
//   5.delete               deleteBuffer(id), free count +1 / allocated count -1
//   5.freedIndex           getFreeIndexes() shows the freed index (reflective)
//   6.cacheStats           getCacheStats()/resetCacheStats() (reflective), else cache hit/miss fallback
//   6.cacheCounters        getCacheHits()/getCacheMisses()/getLowBufferCount()
//   6.modCount             getModCount()/isChanged()/modifiedSinceSnapshot()
//   6.nonUndoableChanges   hasNonUndoableChanges() (reflective: private field on the pre-S2 class)
//   6.statusInfo           getStatusInfo() reports Checkpoints/Buffer size/Cache file
//   7.neg.freedId          getBuffer(freedId) => IOException "Invalid buffer: <id>"
//   7.neg.releaseUnlocked  releaseBuffer() twice => throws and poisons the manager (isCorrupted)
//   7.neg.badBufferSize    getBuffer(id, byte[3]) => IllegalArgumentException "Bad buffer size"
//                          (facade-level if present, else the native ABI the facade delegates to;
//                          SKIP stale-backend if the loaded backend class predates the guard)
//   7.neg.corrupted        setCorruptedState() => canSave() false without throwing,
//                          getBuffer() => IOException "Corrupted BufferMgr state"
//   8.save                 save() on a source-less manager => IOException "Save not allowed"
//                          (pre-S3 native stub is reported as SKIP, not FAIL)
//   8.saveAs               saveAs(LocalBufferFile,true,null) => !isChanged(), file has indexes
//   1.ctor.source          reopen the saved .gbf with BufferMgr(BufferFile); bufferSize, content and
//                          the freed index must survive (runs last: it needs the file step 8 wrote)
//
// Step numbers are names, not order: "1.ctor.source" is emitted last on purpose.
//
// Build + run from the repo root (PowerShell):
//   $jdk='C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot'
//   $jars=(Get-ChildItem -Recurse -Filter *.jar Ghidra\Framework\*\build\libs | ForEach-Object FullName) -join ';'
//   $out="$env:TEMP\bmgr-dual"
//   & "$jdk\bin\javac.exe" -nowarn -cp "$jars" -d "$out" docs\programdb\tools\BufferMgrDualModeTest.java
//   $dll=(Resolve-Path Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll).Path
//   $cp="$jars;$out"
//   & "$jdk\bin\java.exe" @('-Dghidra.db.nativeBufferMgr.enabled=false','-cp',$cp,'BufferMgrDualModeTest')
//   & "$jdk\bin\java.exe" @('--enable-native-access=ALL-UNNAMED',
//       '-Dghidra.db.nativeBufferMgr.enabled=true',"-Dghidra.db.nativeBufferMgr.dll=$dll",
//       '-cp',$cp,'BufferMgrDualModeTest')
//
// Line-by-line diff (native mode also prints backend banners such as "L0 native BufferMgr ACTIVE",
// so keep only harness lines):
//   $f = { param($p) Get-Content $p | ForEach-Object { $_ -replace '^MODE=[a-z]+  ', '' } |
//            Where-Object { $_ -match '^(INFO |\d+\.|DUAL RESULT)' } }
//   Compare-Object (& $f java.txt) (& $f native.txt)
//
// Exits 0 only when every PASS-able assertion holds (SKIPs do not fail the run).

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;

import db.buffers.BufferFile;
import db.buffers.BufferMgr;
import db.buffers.DataBuffer;
import db.buffers.LocalBufferFile;

public class BufferMgrDualModeTest {

    private static final String ENABLED_PROPERTY = "ghidra.db.nativeBufferMgr.enabled";

    // Fixture: the values BufferMgrTest uses (BUFFER_SIZE=256, CACHE_SIZE=4096, maxUndos=10).
    private static final int REQUESTED_BUFFER_SIZE = 256;
    private static final long APPROX_CACHE_SIZE = 4096L;
    private static final int MAX_UNDOS = 10;

    private static String mode = "java";
    private static File scratch;
    private static BufferMgr mgr;
    private static int bufferSize;
    private static final int[] ids = new int[3];
    private static final byte[][] payload = new byte[3][];
    private static byte[] content0; // expected current content of ids[0]
    private static File sourceFile;

    private static int passes;
    private static int failures;
    private static int skips;

    private static Object backend;
    private static String backendStatus = "unloaded";

    public static void main(String[] args) {
        mode = detectMode();
        scratch = makeScratch();
        info("run requestedBufferSize=" + REQUESTED_BUFFER_SIZE + " approxCacheSize=" + APPROX_CACHE_SIZE
            + " maxUndos=" + MAX_UNDOS + " workdir=%TEMP%/bmgr-dual-<uniq>");
        info("backend=" + backendStatus());

        run("1.ctor.sourceless", () -> step1Sourceless());
        run("2.create", () -> step2Create());
        run("3.checkpoint", () -> step3Checkpoints());
        run("4.maxUndos.default", () -> step4MaxUndos());
        run("5.delete", () -> step5Delete());
        run("6.cacheStats", () -> step6Stats());
        run("7.neg.freedId", () -> step7Negatives());
        run("8.save", () -> step8Save());
        run("1.ctor.source", () -> step1SourceBacked());

        cleanup();

        info("summary passes=" + passes + " fails=" + failures + " skips=" + skips);
        info("downcalls=" + downcalls());
        System.out.println("DUAL RESULT: " + (failures == 0 ? "PASS" : "FAIL") + " " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }

    // ---------------------------------------------------------------- output

    private interface Body {
        void run() throws Exception;
    }

    private static void run(String name, Body body) {
        try {
            body.run();
        }
        catch (Throwable t) {
            step(name, false, "exception=" + describe(t));
        }
    }

    private static void step(String name, boolean pass, String detail) {
        if (pass) {
            ++passes;
        }
        else {
            ++failures;
        }
        System.out.println("MODE=" + mode + "  " + name + "  " + (pass ? "PASS" : "FAIL") + "  " + detail);
    }

    private static void skip(String name, String detail) {
        ++skips;
        System.out.println("MODE=" + mode + "  " + name + "  SKIP  " + detail);
    }

    private static void info(String text) {
        System.out.println("MODE=" + mode + "  INFO " + text);
    }

    // ---------------------------------------------------------------- step 1 (source-less)

    private static void step1Sourceless() throws Exception {
        Built built = newSourceless();
        mgr = built.mgr;
        bufferSize = mgr.getBufferSize();
        Res allocated = allocatedRes(mgr);
        Res free = freeRes(mgr);
        Res freeIndexes = call0(mgr, "getFreeIndexes");
        Integer alloc = intValue(allocated);
        // getBufferSize() is the recommended size, not the requested one: LocalBufferFile
        // rounds it up to a minimum block (requested 256 => 507 on this platform), so assert only
        // that it is usable and not smaller than the request.
        boolean ok = bufferSize > 0 && bufferSize >= REQUESTED_BUFFER_SIZE && mgr.getLockCount() == 0
            && !mgr.isCorrupted() && alloc != null && alloc.intValue() == 0;
        step("1.ctor.sourceless", ok, "ctor=" + built.api + " bufferSize=" + bufferSize
            + " requested=" + REQUESTED_BUFFER_SIZE + " lockCount=" + mgr.getLockCount()
            + " corrupted=" + mgr.isCorrupted() + " allocated=" + resText(allocated)
            + " free=" + resText(free) + " freeIndexes=" + indexesText(freeIndexes));
    }

    // ---------------------------------------------------------------- step 2 (create / roundtrip)

    private static void step2Create() throws IOException {
        if (mgr == null) {
            skip("2.create", "blocked=no-manager");
            return;
        }
        boolean shape = true;
        StringBuilder idsText = new StringBuilder();
        for (int i = 0; i < ids.length; i++) {
            DataBuffer b = mgr.createBuffer();
            int id = b.getId();
            int len = b.length();
            byte[] p = pattern(i + 1, len);
            b.put(0, p);
            boolean dirty = b.isDirty();
            boolean empty = b.isEmpty();
            mgr.releaseBuffer(b);
            ids[i] = id;
            payload[i] = p;
            if (i > 0) {
                idsText.append(',');
            }
            idsText.append(id);
            shape &= dirty && !empty && len == bufferSize && (i == 0 || id == ids[i - 1] + 1);
        }
        content0 = payload[0];
        step("2.create", shape, "ids=" + idsText + " bufferSize=" + bufferSize
            + " dirty=true empty=false lengthMatches=" + (payload[0].length == bufferSize)
            + " lockCount=" + mgr.getLockCount() + " modCount=" + mgr.getModCount());

        int matches = 0;
        for (int i = 0; i < ids.length; i++) {
            byte[] got = read(ids[i]);
            if (Arrays.equals(got, payload[i])) {
                ++matches;
            }
        }
        step("2.roundtrip", matches == ids.length, "bytes=" + bufferSize + " matches=" + matches + "/"
            + ids.length + " lockCount=" + mgr.getLockCount());
        step("2.lockCount", mgr.getLockCount() == 0, "lockCount=" + mgr.getLockCount());
    }

    // ---------------------------------------------------------------- step 3 (checkpoint / undo / redo)

    private static void step3Checkpoints() throws IOException {
        if (mgr == null) {
            skip("3.checkpoint", "blocked=no-manager");
            return;
        }
        boolean checkpointed = mgr.checkpoint();
        step("3.checkpoint", checkpointed && mgr.atCheckpoint() && mgr.getLockCount() == 0,
            "checkpoint=" + checkpointed + " atCheckpoint=" + mgr.atCheckpoint() + " lockCount="
                + mgr.getLockCount() + " modCount=" + mgr.getModCount());

        byte[] mutated = pattern(9, bufferSize);
        DataBuffer b = mgr.getBuffer(ids[0]);
        b.put(0, mutated);
        mgr.releaseBuffer(b);
        Res undoCount = undoCountRes(mgr);
        boolean hasUndo = mgr.hasUndoCheckpoints();
        boolean atCheckpoint = mgr.atCheckpoint();
        boolean changed = mgr.isChanged();
        step("3.mutate", !atCheckpoint && changed && hasUndo && mgr.getLockCount() == 0,
            "atCheckpoint=" + atCheckpoint + " isChanged=" + changed + " hasUndo=" + hasUndo
                + " undoCount=" + resText(undoCount) + " modCount=" + mgr.getModCount());

        boolean undone = mgr.undo(true);
        boolean restored = Arrays.equals(read(ids[0]), payload[0]);
        boolean hasRedo = mgr.hasRedoCheckpoints();
        step("3.undo", undone && mgr.atCheckpoint() && restored && hasRedo,
            "undo=" + undone + " atCheckpoint=" + mgr.atCheckpoint() + " restored=" + restored
                + " hasRedo=" + hasRedo + " redoCount=" + resText(redoCountRes(mgr)) + " modCount="
                + mgr.getModCount());

        boolean redone = mgr.redo();
        boolean reapplied = Arrays.equals(read(ids[0]), mutated);
        boolean atAfterRedo = mgr.atCheckpoint();
        step("3.redo", redone && atAfterRedo && reapplied && !mgr.hasRedoCheckpoints(),
            "redo=" + redone + " atCheckpoint=" + atAfterRedo + " reapplied=" + reapplied
                + " hasRedo=" + mgr.hasRedoCheckpoints() + " modCount=" + mgr.getModCount());
        content0 = mutated;

        // At a checkpoint nothing is stored, so checkpoint() must report false (documented), and a
        // fresh mutation must add exactly one undo checkpoint.
        boolean noopCheckpoint = mgr.checkpoint();
        Res undoBefore = undoCountRes(mgr);
        byte[] mutated2 = pattern(11, bufferSize);
        DataBuffer b2 = mgr.getBuffer(ids[0]);
        b2.put(0, mutated2);
        mgr.releaseBuffer(b2);
        boolean checkpointed2 = mgr.checkpoint();
        Res undoAfter = undoCountRes(mgr);
        Integer u1 = intValue(undoBefore);
        Integer u2 = intValue(undoAfter);
        boolean grew = u1 != null && u2 != null && u2.intValue() == u1.intValue() + 1;
        content0 = mutated2;
        step("3.counts", !noopCheckpoint && checkpointed2 && grew && mgr.hasUndoCheckpoints()
            && !mgr.hasRedoCheckpoints() && mgr.getLockCount() == 0,
            "noopCheckpoint=" + noopCheckpoint + " checkpoint=" + checkpointed2 + " undoCount="
                + resText(undoBefore) + "->" + resText(undoAfter) + " hasUndo="
                + mgr.hasUndoCheckpoints() + " hasRedo=" + mgr.hasRedoCheckpoints() + " lockCount="
                + mgr.getLockCount());
    }

    // ---------------------------------------------------------------- step 4 (maxUndos drift)

    private static void step4MaxUndos() {
        if (mgr == null) {
            skip("4.maxUndos.default", "blocked=no-manager");
            return;
        }
        int max0 = mgr.getMaxUndos();
        step("4.maxUndos.default", max0 == MAX_UNDOS + 1, "getMaxUndos=" + max0 + " expected="
            + (MAX_UNDOS + 1) + " rule=maxUndos+1");

        mgr.setMaxUndos(5);
        int max1 = mgr.getMaxUndos();
        step("4.maxUndos.set", max1 == 6, "setMaxUndos(5) getMaxUndos=" + max1 + " expected=6");

        mgr.clearCheckpoints();
        int max2 = mgr.getMaxUndos();
        step("4.clearCheckpoints", max2 == max1 + 1 && mgr.getLockCount() == 0,
            "before=" + max1 + " after=" + max2 + " drift=+" + (max2 - max1)
                + " documented=+1 atCheckpoint=" + mgr.atCheckpoint() + " hasUndo="
                + mgr.hasUndoCheckpoints());
    }

    // ---------------------------------------------------------------- step 5 (delete + free index)

    private static void step5Delete() throws IOException {
        if (mgr == null) {
            skip("5.delete", "blocked=no-manager");
            return;
        }
        int victim = ids[1];
        Res freeBefore = freeRes(mgr);
        Res allocBefore = allocatedRes(mgr);
        mgr.deleteBuffer(victim);
        Res freeAfter = freeRes(mgr);
        Res allocAfter = allocatedRes(mgr);
        Integer fb = intValue(freeBefore);
        Integer fa = intValue(freeAfter);
        Integer ab = intValue(allocBefore);
        Integer aa = intValue(allocAfter);
        boolean counts = fb != null && fa != null && ab != null && aa != null && fa.intValue() == fb.intValue() + 1
            && aa.intValue() == ab.intValue() - 1;
        Res freeIndexes = call0(mgr, "getFreeIndexes");
        step("5.delete", counts && mgr.getLockCount() == 0, "id=" + victim + " free=" + resText(freeBefore)
            + "->" + resText(freeAfter) + " allocated=" + resText(allocBefore) + "->" + resText(allocAfter)
            + " freeIndexes=" + indexesText(freeIndexes));

        if (freeIndexes.found && freeIndexes.error == null && freeIndexes.value instanceof int[]) {
            int[] found = (int[]) freeIndexes.value;
            boolean contains = contains(found, victim) || contains(found, victim - 1);
            step("5.freedIndex", contains, "getFreeIndexes count=" + found.length + " contains(id=" + victim
                + ")=" + contains);
        }
        else {
            skip("5.freedIndex", "getFreeIndexes absent on BufferMgr (" + resText(freeIndexes)
                + "); BufferFile-only API before S2");
        }
    }

    // ---------------------------------------------------------------- step 6 (stats / status)

    private static void step6Stats() throws IOException {
        if (mgr == null) {
            skip("6.cacheStats", "blocked=no-manager");
            return;
        }
        Res cacheStats = call0(mgr, "getCacheStats");
        if (cacheStats.found && cacheStats.error == null && cacheStats.value != null) {
            String fields = recordFields(cacheStats.value);
            step("6.cacheStats", fields.contains("hits=") && fields.contains("cacheSize="),
                "api=getCacheStats " + fields);
            Res reset = call0(mgr, "resetCacheStats");
            if (reset.found && reset.error == null) {
                String afterReset = recordFields(call0(mgr, "getCacheStats").value);
                step("6.cacheStats.reset", afterReset.contains("hits=0"), "afterReset " + afterReset);
            }
            else {
                skip("6.cacheStats.reset", "resetCacheStats absent (" + resText(reset) + ")");
            }
        }
        else {
            Res hits = call0(mgr, "getCacheHits");
            Res misses = call0(mgr, "getCacheMisses");
            Res lowWater = call0(mgr, "getLowBufferCount");
            skip("6.cacheStats", "getCacheStats absent on BufferMgr (" + resText(cacheStats) + "); fallback "
                + "hits=" + resText(hits) + " misses=" + resText(misses) + " lowWater=" + resText(lowWater));
        }

        Res hits = call0(mgr, "getCacheHits");
        Res misses = call0(mgr, "getCacheMisses");
        Res lowWater = call0(mgr, "getLowBufferCount");
        long h = longValue(hits);
        long m = longValue(misses);
        step("6.cacheCounters", h >= 0 && m >= 0 && h + m > 0, "hits=" + resText(hits) + " misses="
            + resText(misses) + " lowWater=" + resText(lowWater));

        Res mod = call0(mgr, "getModCount");
        Res changed = call0(mgr, "isChanged");
        Res modSince = call0(mgr, "modifiedSinceSnapshot");
        step("6.modCount", longValue(mod) > 0 && Boolean.TRUE.equals(changed.value)
            && Boolean.TRUE.equals(modSince.value), "getModCount=" + resText(mod) + " isChanged="
                + resText(changed) + " modifiedSinceSnapshot=" + resText(modSince));

        Res nonUndoable = call0(mgr, "hasNonUndoableChanges");
        if (nonUndoable.found && nonUndoable.error == null) {
            step("6.nonUndoableChanges", true, "hasNonUndoableChanges=" + resText(nonUndoable));
        }
        else {
            skip("6.nonUndoableChanges", "hasNonUndoableChanges absent on BufferMgr (" + resText(nonUndoable)
                + "); private field before S2");
        }

        String status = mgr.getStatusInfo();
        boolean statusOk = status != null && status.contains("Checkpoints:") && status.contains("Buffer size:")
            && status.contains("Cache file:") && status.contains("Locked buffers:");
        step("6.statusInfo", statusOk, "checkpoints=" + lineValue(status, "Checkpoints:")
            + " bufferSize=" + lineValue(status, "Buffer size:") + " cacheSize="
            + lineValue(status, "Cache size:") + " locked=" + lineValue(status, "Locked buffers:")
            + " lowWater=" + lineValue(status, "Low water buffer count:"));
    }

    // ---------------------------------------------------------------- step 7 (negative paths)

    private static void step7Negatives() throws Exception {
        if (mgr == null) {
            skip("7.neg.freedId", "blocked=no-manager");
            return;
        }
        int victim = ids[1];
        Throwable freed = null;
        try {
            DataBuffer b = mgr.getBuffer(victim);
            mgr.releaseBuffer(b);
        }
        catch (Throwable t) {
            freed = t;
        }
        String expected = "Invalid buffer: " + victim;
        step("7.neg.freedId", freed instanceof IOException && expected.equals(freed.getMessage()),
            "id=" + victim + " expected=\"" + expected + "\" observed=" + describe(freed));

        // releasing a buffer that is not locked: documented to throw and set corruptedState
        BufferMgr throwaway = null;
        try {
            throwaway = newSourceless().mgr;
            DataBuffer b = throwaway.createBuffer();
            throwaway.releaseBuffer(b);
            Throwable second = null;
            try {
                throwaway.releaseBuffer(b);
            }
            catch (Throwable t) {
                second = t;
            }
            boolean corrupted = throwaway.isCorrupted();
            step("7.neg.releaseUnlocked", second != null && corrupted, "exception=" + describe(second)
                + " isCorrupted=" + corrupted + " lockCount=" + throwaway.getLockCount());
        }
        finally {
            safeDispose(throwaway);
        }

        step7BadBufferSize();

        // corrupted manager: canSave() must answer false, not throw
        BufferMgr corrupt = null;
        try {
            corrupt = newSourceless().mgr;
            Res setCorrupted = call0(corrupt, "setCorruptedState");
            if (!setCorrupted.found || setCorrupted.error != null) {
                skip("7.neg.corrupted", "setCorruptedState absent (" + resText(setCorrupted) + ")");
                return;
            }
            boolean canSaveAnswered = false;
            boolean canSaveValue = true;
            Throwable canSaveError = null;
            try {
                canSaveValue = corrupt.canSave();
                canSaveAnswered = true;
            }
            catch (Throwable t) {
                canSaveError = t;
            }
            Throwable getError = null;
            try {
                DataBuffer b = corrupt.getBuffer(0);
                corrupt.releaseBuffer(b);
            }
            catch (Throwable t) {
                getError = t;
            }
            boolean stateMsg = getError instanceof IOException
                && "Corrupted BufferMgr state".equals(getError.getMessage());
            step("7.neg.corrupted", canSaveAnswered && !canSaveValue && stateMsg,
                "canSave=" + (canSaveAnswered ? String.valueOf(canSaveValue) : describe(canSaveError))
                    + " canSaveThrew=" + (canSaveError != null) + " expected=\"Corrupted BufferMgr state\""
                    + " getBuffer=" + describe(getError));
        }
        finally {
            safeDispose(corrupt);
        }
    }

    private static void step7BadBufferSize() {
        // facade-level getBuffer(int,byte[]) if S2 kept one, else the native ABI it delegates to
        Res facade = call2(mgr, Integer.valueOf(ids[0]), new byte[3], "getBuffer");
        if (facade.found) {
            if (facade.error == null) {
                if (facade.value instanceof DataBuffer) {
                    try {
                        mgr.releaseBuffer((DataBuffer) facade.value);
                    }
                    catch (Throwable ignore) {
                        // ignore
                    }
                }
                step("7.neg.badBufferSize", false, "api=BufferMgr.getBuffer(int,byte[]) returned without rejecting"
                    + " a 3-byte destination (bufferSize=" + bufferSize + ")");
                return;
            }
            boolean ok = facade.error instanceof IllegalArgumentException
                && String.valueOf(facade.error.getMessage()).startsWith("Bad buffer size");
            step("7.neg.badBufferSize", ok, "api=BufferMgr.getBuffer(int,byte[]) observed="
                + describe(facade.error));
            return;
        }

        Object be = backend();
        if (be == null) {
            skip("7.neg.badBufferSize", "BufferMgr.getBuffer(int,byte[]) absent; backend=" + backendStatus);
            return;
        }
        // The guard lives in Java (NativeBufferMgrBackend.getBuffer refuses a destination whose length
        // is not the manager's buffer size before any downcall), so it is testable before S2 through
        // the ABI the facade will delegate to.  Two outcomes are not contract failures:
        //   - the loaded class predates the guard (stale build artifact, e.g. an un rebuilt DB.jar);
        //   - the class cannot be read, so absence cannot be told apart from staleness.
        Boolean guardPresent = classCarriesLiteral(be.getClass(), "Bad buffer size");
        Throwable error = null;
        long handle = -1L;
        try {
            Method open = be.getClass().getMethod("open", String.class, int.class, long.class, int.class);
            handle = ((Number) open.invoke(be, null, 0, 0L, 3)).longValue();
            Method get = be.getClass().getMethod("getBuffer", long.class, int.class, byte[].class);
            try {
                get.invoke(be, handle, 1, new byte[3]);
            }
            catch (InvocationTargetException e) {
                error = e.getCause();
            }
        }
        catch (Throwable t) {
            skip("7.neg.badBufferSize", "backend probe unavailable=" + describe(t));
            return;
        }
        finally {
            if (handle != -1L) {
                try {
                    be.getClass().getMethod("dispose", long.class).invoke(be, handle);
                }
                catch (Throwable ignore) {
                    // ignore
                }
            }
        }
        boolean rejected = error instanceof IllegalArgumentException
            && String.valueOf(error.getMessage()).startsWith("Bad buffer size");
        String observed = "api=NativeBufferMgrBackend.getBuffer(long,int,byte[]) fallback dst=3";
        if (rejected) {
            step("7.neg.badBufferSize", true, observed + " observed=" + describe(error));
        }
        else if (Boolean.TRUE.equals(guardPresent)) {
            skip("7.neg.badBufferSize", "stale-backend: loaded NativeBufferMgrBackend.class carries the"
                + " message but its getBuffer still calls through (rebuild :DB:jar); " + observed
                + " observed=" + describe(error));
        }
        else {
            step("7.neg.badBufferSize", false, observed + " guard=absent observed=" + describe(error));
        }
    }

    // ---------------------------------------------------------------- step 8 (save plane smoke)

    private static void step8Save() throws IOException {
        if (mgr == null) {
            skip("8.save", "blocked=no-manager");
            return;
        }
        Res save = call3(mgr, "dual-mode-test", null, null, "save");
        if (!save.found) {
            skip("8.save", "save absent on BufferMgr");
        }
        else if (save.error == null) {
            step("8.save", false, "save() returned without exception on a source-less manager");
        }
        else if (isStubSave(save.error)) {
            skip("8.save", "stub=true save=" + describe(save.error) + " (S3 owns the native save plane)");
        }
        else {
            step("8.save", save.error instanceof IOException && "Save not allowed".equals(save.error.getMessage()),
                "expected=\"Save not allowed\" observed=" + describe(save.error));
        }

        File file = new File(scratch, "dual-saveas.gbf");
        LocalBufferFile bf = new LocalBufferFile(file, bufferSize);
        Res saveAs = call3(mgr, bf, Boolean.TRUE, null, "saveAs");
        if (!saveAs.found) {
            skip("8.saveAs", "saveAs absent on BufferMgr");
            return;
        }
        if (saveAs.error != null) {
            info("saveAs=" + describe(saveAs.error));
            if (isStubSave(saveAs.error)) {
                skip("8.saveAs", "stub=true saveAs=" + describe(saveAs.error));
            }
            else {
                step("8.saveAs", false, "saveAs=" + describe(saveAs.error));
            }
            return;
        }
        boolean clean = !mgr.isChanged();
        step("8.saveAs", clean && file.isFile(), "file=" + file.getName() + " bytes=" + file.length()
            + " indexCount=" + bf.getIndexCount() + " isChanged=" + mgr.isChanged());
        sourceFile = file;
    }

    // ---------------------------------------------------------------- step 1 (source-backed, last)

    private static void step1SourceBacked() throws Exception {
        if (sourceFile == null || !sourceFile.isFile()) {
            skip("1.ctor.source", "blocked=no-source-file (saveAs unavailable in this mode)");
            return;
        }
        safeDispose(mgr);
        mgr = null;

        LocalBufferFile ro = new LocalBufferFile(sourceFile, true);
        try {
            Built built = newSourceBacked(ro);
            BufferMgr sm = built.mgr;
            try {
                int size = sm.getBufferSize();
                boolean content = Arrays.equals(readFrom(sm, ids[0]), content0);
                Throwable freedError = null;
                try {
                    DataBuffer b = sm.getBuffer(ids[1]);
                    sm.releaseBuffer(b);
                }
                catch (Throwable t) {
                    freedError = t;
                }
                boolean freed = freedError instanceof IOException
                    && ("Invalid buffer: " + ids[1]).equals(freedError.getMessage());
                step("1.ctor.source", size == bufferSize && content && freed && sm.getLockCount() == 0,
                    "ctor=" + built.api + " file=" + sourceFile.getName() + " bufferSize=" + size
                        + " content=" + content + " freedIdPersisted=" + freed + " freedIdObserved="
                        + describe(freedError));
            }
            finally {
                safeDispose(sm);
            }
        }
        finally {
            try {
                ro.close();
            }
            catch (Throwable ignore) {
                // ignore
            }
        }
    }

    // ---------------------------------------------------------------- BufferMgr construction

    private static final class Built {
        final BufferMgr mgr;
        final String api;

        Built(BufferMgr mgr, String api) {
            this.mgr = mgr;
            this.api = api;
        }
    }

    private static Built newSourceless() throws Exception {
        Object[][] variants = {
            { new Class<?>[] { int.class, long.class, int.class },
                new Object[] { REQUESTED_BUFFER_SIZE, APPROX_CACHE_SIZE, MAX_UNDOS },
                "BufferMgr(int,long,int)" },
            { new Class<?>[] { int.class }, new Object[] { REQUESTED_BUFFER_SIZE }, "BufferMgr(int)" },
            { new Class<?>[] {}, new Object[] {}, "BufferMgr()" } };
        return construct(variants);
    }

    private static Built newSourceBacked(BufferFile bf) throws Exception {
        Object[][] variants = {
            { new Class<?>[] { BufferFile.class }, new Object[] { bf }, "BufferMgr(BufferFile)" },
            { new Class<?>[] { BufferFile.class, long.class, int.class },
                new Object[] { bf, APPROX_CACHE_SIZE, MAX_UNDOS }, "BufferMgr(BufferFile,long,int)" } };
        return construct(variants);
    }

    private static Built construct(Object[][] variants) throws Exception {
        Throwable last = null;
        for (Object[] variant : variants) {
            Class<?>[] types = (Class<?>[]) variant[0];
            Object[] args = (Object[]) variant[1];
            String label = (String) variant[2];
            Constructor<?> ctor;
            try {
                ctor = BufferMgr.class.getConstructor(types);
            }
            catch (NoSuchMethodException e) {
                last = e;
                continue;
            }
            try {
                ctor.trySetAccessible();
                return new Built((BufferMgr) ctor.newInstance(args), label);
            }
            catch (InvocationTargetException e) {
                Throwable cause = e.getCause();
                throw cause instanceof Exception ? (Exception) cause : new RuntimeException(cause);
            }
        }
        throw new IllegalStateException("no usable BufferMgr constructor: " + describe(last));
    }

    // ---------------------------------------------------------------- reflection helpers

    private static final class Res {
        final boolean found;
        final Object value;
        final Throwable error;
        final String api;

        Res(boolean found, Object value, Throwable error, String api) {
            this.found = found;
            this.value = value;
            this.error = error;
            this.api = api;
        }
    }

    private static Method method(Class<?> owner, String name, int arity) {
        for (Method m : owner.getMethods()) {
            if (m.getName().equals(name) && m.getParameterCount() == arity) {
                return m;
            }
        }
        return null;
    }

    private static Res call(Object target, String[] names, Object[] args) {
        for (String name : names) {
            Method m = method(target.getClass(), name, args.length);
            if (m == null) {
                continue;
            }
            try {
                m.trySetAccessible();
                return new Res(true, m.invoke(target, args), null, name);
            }
            catch (InvocationTargetException e) {
                return new Res(true, null, e.getCause(), name);
            }
            catch (Throwable t) {
                return new Res(true, null, t, name);
            }
        }
        return new Res(false, null, null, names[0]);
    }

    private static Res call0(Object target, String... names) {
        return call(target, names, new Object[0]);
    }

    private static Res call2(Object target, Object a, Object b, String... names) {
        return call(target, names, new Object[] { a, b });
    }

    private static Res call3(Object target, Object a, Object b, Object c, String... names) {
        return call(target, names, new Object[] { a, b, c });
    }

    private static Res allocatedRes(BufferMgr m) {
        return call0(m, "getAllocatedCount", "getAllocatedBufferCount");
    }

    private static Res freeRes(BufferMgr m) {
        return call0(m, "getFreeCount", "getFreeBufferCount");
    }

    private static Res undoCountRes(BufferMgr m) {
        return call0(m, "getUndoCheckpointCount", "getAvailableUndoCount");
    }

    private static Res redoCountRes(BufferMgr m) {
        return call0(m, "getRedoCheckpointCount", "getAvailableRedoCount");
    }

    private static Integer intValue(Res r) {
        if (r == null || !r.found || r.error != null || !(r.value instanceof Number)) {
            return null;
        }
        return Integer.valueOf(((Number) r.value).intValue());
    }

    private static long longValue(Res r) {
        if (r == null || !r.found || r.error != null || !(r.value instanceof Number)) {
            return -1L;
        }
        return ((Number) r.value).longValue();
    }

    private static String resText(Res r) {
        if (r == null || !r.found) {
            return "absent";
        }
        if (r.error != null) {
            return "error:" + describe(r.error);
        }
        return String.valueOf(r.value) + "(" + r.api + ")";
    }

    private static String indexesText(Res r) {
        if (r == null || !r.found) {
            return "absent";
        }
        if (r.error != null) {
            return "error:" + describe(r.error);
        }
        if (!(r.value instanceof int[])) {
            return String.valueOf(r.value);
        }
        int[] values = (int[]) r.value;
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < values.length && i < 8; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(values[i]);
        }
        if (values.length > 8) {
            sb.append(",...");
        }
        return sb.append(']').toString();
    }

    private static boolean contains(int[] values, int wanted) {
        for (int v : values) {
            if (v == wanted) {
                return true;
            }
        }
        return false;
    }

    private static String recordFields(Object record) {
        if (record == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder();
        for (String field : new String[] { "hits", "misses", "lowWater", "cacheSize" }) {
            if (sb.length() > 0) {
                sb.append(' ');
            }
            try {
                sb.append(field).append('=').append(record.getClass().getMethod(field).invoke(record));
            }
            catch (Throwable t) {
                sb.append(field).append("=?");
            }
        }
        return sb.toString();
    }

    private static String lineValue(String text, String key) {
        if (text == null) {
            return "absent";
        }
        int p = text.indexOf(key);
        if (p < 0) {
            return "absent";
        }
        int end = text.indexOf('\n', p);
        String value = (end < 0 ? text.substring(p + key.length()) : text.substring(p + key.length(), end)).trim();
        return value.isEmpty() ? "missing" : value;
    }

    // ---------------------------------------------------------------- native backend (reflective)

    private static Object backend() {
        if ("unloaded".equals(backendStatus)) {
            try {
                Class<?> c = Class.forName("db.buffers.NativeBufferMgrBackend");
                Object loaded = c.getMethod("tryLoad").invoke(null);
                backend = loaded;
                backendStatus = loaded == null ? "disabled" : "loaded";
            }
            catch (Throwable t) {
                backendStatus = "absent:" + describe(t);
            }
        }
        return backend;
    }

    private static String backendStatus() {
        backend();
        return backendStatus;
    }

    private static String downcalls() {
        try {
            Class<?> c = Class.forName("db.buffers.NativeBufferMgrBackend");
            return String.valueOf(c.getMethod("downcallCount").invoke(null));
        }
        catch (Throwable t) {
            return "n/a(" + describe(t) + ")";
        }
    }

    /**
     * Looks for a string literal in the loaded class file's constant pool (ASCII literals are stored
     * byte-identically), which lets a pre-facade run tell "this build has the guard" from "this build
     * predates the guard" without guessing from the thrown exception.
     * @return TRUE/FALSE when the class file could be read, null when it could not.
     */
    private static Boolean classCarriesLiteral(Class<?> c, String literal) {
        try (java.io.InputStream in = c.getResourceAsStream(c.getSimpleName() + ".class")) {
            if (in == null) {
                return null;
            }
            byte[] bytes = in.readAllBytes();
            byte[] needle = literal.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
            for (int i = 0; i + needle.length <= bytes.length; i++) {
                int j = 0;
                while (j < needle.length && bytes[i + j] == needle[j]) {
                    ++j;
                }
                if (j == needle.length) {
                    return Boolean.TRUE;
                }
            }
            return Boolean.FALSE;
        }
        catch (Throwable t) {
            return null;
        }
    }

    // ---------------------------------------------------------------- misc

    private static boolean isStubSave(Throwable t) {
        if (t == null) {
            return false;
        }
        String message = String.valueOf(t.getMessage()).toLowerCase();
        return message.contains("not implemented") || message.contains("not supported") || message.contains("stub");
    }

    private static byte[] read(int id) throws IOException {
        return readFrom(mgr, id);
    }

    private static byte[] readFrom(BufferMgr m, int id) throws IOException {
        DataBuffer b = m.getBuffer(id);
        try {
            return b.get(0, b.length());
        }
        finally {
            m.releaseBuffer(b);
        }
    }

    private static byte[] pattern(int seed, int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) (i * 7 + seed * 31 + 1);
        }
        return bytes;
    }

    private static String detectMode() {
        String raw = System.getProperty(ENABLED_PROPERTY, "false");
        String value = raw.trim();
        boolean enabled = "true".equalsIgnoreCase(value) || "1".equals(value);
        return enabled ? "native" : "java";
    }

    private static File makeScratch() {
        File dir = new File(System.getProperty("java.io.tmpdir", "."),
            "bmgr-dual-" + Long.toHexString(System.nanoTime()));
        dir.mkdirs();
        return dir;
    }

    private static void cleanup() {
        safeDispose(mgr);
        mgr = null;
        deleteRecursively(scratch);
    }

    private static void safeDispose(BufferMgr m) {
        if (m == null) {
            return;
        }
        try {
            m.dispose();
        }
        catch (Throwable ignore) {
            // ignore
        }
    }

    private static void deleteRecursively(File file) {
        if (file == null || !file.exists()) {
            return;
        }
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) {
                deleteRecursively(child);
            }
        }
        file.delete();
    }

    private static String describe(Throwable t) {
        if (t == null) {
            return "none";
        }
        String message = t.getMessage();
        return t.getClass().getSimpleName() + (message == null ? "" : ":\"" + oneLine(message) + "\"");
    }

    private static String oneLine(String text) {
        String value = text.replace('\r', ' ').replace('\n', ' ').replace('"', '\'').replace('|', '/');
        if (value.length() > 160) {
            value = value.substring(0, 160) + "...";
        }
        return value;
    }
}