// L0 step 4 S1 ABI smoke: exercises gn_bmgr_* through the Java FFM facade.
// Run outside Ghidra with:
//   java --enable-native-access=ALL-UNNAMED
//        -Dghidra.db.nativeBufferMgr.enabled=true
//        -Dghidra.db.nativeBufferMgr.dll=<build/os dll>
//        -cp <DB.jar;Generic.jar;Utility.jar;...> BmgrSmoke [source.gbf]
// With no argument the manager is opened source-less (synthetic cache only); with a .gbf path
// the source-backed path is exercised too (BufferMgr(File) semantics: source buffer size and
// index layout win, see l0-buffermgr-recon.md §5).
// Exits 0 only when every assertion holds.

import db.buffers.NativeBufferMgrBackend;
import db.buffers.NativeBufferMgrBackend.BufferResult;
import db.buffers.NativeBufferMgrBackend.CacheStats;

public class BmgrSmoke {

    private static int failures = 0;

    private static void check(String what, Object actual, Object expected) {
        boolean ok = expected == null ? actual == null : expected.equals(actual);
        if (!ok) {
            failures++;
        }
        System.out.println((ok ? "PASS " : "FAIL ") + what + " = " + actual
            + (ok ? "" : " (expected " + expected + ")"));
    }

    private static void sourceBacked(NativeBufferMgrBackend be, String path) throws Exception {
        System.out.println("=== source-backed manager: " + path);
        long bms = be.open(path, 0, 0L, 3);
        try {
            int sz = be.getBufferSize(bms);
            int alloc = be.getAllocatedCount(bms);
            int free = be.getFreeCount(bms);
            System.out.println("INFO source bufferSize=" + sz + " allocated=" + alloc + " free=" + free);
            check("source.bufferSize>0", sz > 0, Boolean.TRUE);
            check("source.allocated>0", alloc > 0, Boolean.TRUE);
            check("source.sizesAgree", alloc + free > 0, Boolean.TRUE);
            check("source.atCheckpoint", be.atCheckpoint(bms), Boolean.TRUE);
            byte[] plane = new byte[sz];
            BufferResult r = be.getBuffer(bms, 0, plane);
            check("source.get0.id", r.id(), 0);
            check("source.get0.empty", r.empty(), Boolean.FALSE);
            be.releaseBuffer(bms, 0, plane, false, r.empty());
            check("source.lockAfterRelease", be.getLockCount(bms), 0);
        }
        finally {
            be.dispose(bms);
        }
    }

    public static void main(String[] args) throws Exception {
        NativeBufferMgrBackend be = NativeBufferMgrBackend.tryLoad();
        if (be == null) {
            System.out.println("FAIL tryLoad returned null (backend disabled)");
            System.exit(1);
        }
        System.out.println("INFO abi=0x" + Integer.toHexString(be.abiVersion()));

        long bm = be.open(null, 0, 0L, 3);
        try {
            int sz = be.getBufferSize(bm);
            System.out.println("INFO bufferSize=" + sz);
            check("lockCount", be.getLockCount(bm), 0);
            check("isCorrupted", be.isCorrupted(bm), Boolean.FALSE);
            check("atCheckpoint", be.atCheckpoint(bm), Boolean.TRUE);
            check("maxUndos", be.getMaxUndos(bm), 4);
            check("allocatedCount", be.getAllocatedCount(bm), 0);
            check("hasUndo", be.hasUndo(bm), Boolean.FALSE);

            byte[] data = new byte[sz];
            for (int i = 0; i < sz; i++) {
                data[i] = (byte) (i * 7);
            }
            int id = be.createBuffer(bm, data);
            System.out.println("INFO created id=" + id);
            check("allocatedAfterCreate", be.getAllocatedCount(bm), 1);
            check("isChanged", be.isChanged(bm), Boolean.TRUE);
            check("modCount>0", be.getModCount(bm) > 0, Boolean.TRUE);

            byte[] round = new byte[sz];
            BufferResult r = be.getBuffer(bm, id, round);
            check("getBuffer.id", r.id(), id);
            check("getBuffer.empty", r.empty(), Boolean.FALSE);
            check("getBuffer.dirty", r.dirty(), Boolean.FALSE);
            check("getBuffer.bytes", java.util.Arrays.equals(round, data), Boolean.TRUE);
            check("lockAfterGet", be.getLockCount(bm), 1);

            be.releaseBuffer(bm, id, round, true, false);
            check("lockAfterRelease", be.getLockCount(bm), 0);

            check("checkpoint", be.checkpoint(bm), Boolean.TRUE);
            check("atCheckpointAfter", be.atCheckpoint(bm), Boolean.TRUE);
            check("hasUndoAfterCheckpoint", be.hasUndo(bm), Boolean.TRUE);

            check("undo", be.undo(bm, true), Boolean.TRUE);
            check("allocatedAfterUndo", be.getAllocatedCount(bm), 0);
            check("hasRedoAfterUndo", be.hasRedo(bm), Boolean.TRUE);
            check("redo", be.redo(bm), Boolean.TRUE);
            check("allocatedAfterRedo", be.getAllocatedCount(bm), 1);

            be.clearCheckpoints(bm);
            check("hasUndoAfterClear", be.hasUndo(bm), Boolean.FALSE);

            CacheStats st = be.getCacheStats(bm);
            System.out.println("INFO cacheStats hits=" + st.hits() + " misses=" + st.misses()
                + " lowWater=" + st.lowWater() + " cacheSize=" + st.cacheSize());
            check("cacheStats.nonNull", st != null, Boolean.TRUE);
            be.resetCacheStats(bm);
            check("statsReset", be.getCacheStats(bm).hits(), 0L);

            System.out.println("INFO statusInfo=" + be.getStatusInfo(bm).replace('\n', '|'));

            // save plane is a documented S1 stub: must fail cleanly, not crash.
            boolean saveStubbed;
            try {
                be.save(bm, "smoke", null);
                saveStubbed = false;
            }
            catch (java.io.IOException e) {
                saveStubbed = true;
                System.out.println("INFO save stub -> " + e.getMessage());
            }
            check("saveIsStub", saveStubbed, Boolean.TRUE);
        }
        finally {
            be.dispose(bm);
        }

        check("downcalls>0", NativeBufferMgrBackend.downcallCount() > 0, Boolean.TRUE);

        if (args.length > 0) {
            sourceBacked(be, args[0]);
        }

        System.out.println("INFO downcalls=" + NativeBufferMgrBackend.downcallCount());
        be.close();

        System.out.println(failures == 0 ? "SMOKE RESULT: PASS" : "SMOKE RESULT: FAIL " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }
}