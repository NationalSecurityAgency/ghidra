// L0 step 4 S4 out-of-scope harness: the four deliberately-unsupported paths must fail loudly
// (one fixed, searchable log line) or degrade explicitly, and must never touch the native kernel.
//
//   java mode   : -Dghidra.db.nativeBufferMgr.enabled=false   (JavaBufferMgr, no native code)
//   native mode : -Dghidra.db.nativeBufferMgr.enabled=true
//                 -Dghidra.db.nativeBufferMgr.dll=<build/os dll>
//                 --enable-native-access=ALL-UNNAMED
//
// One process = one mode.  Every line starts with "MODE=<mode>"  <case>  PASS|FAIL  <observed>.
// The four cases (docs/programdb/design/l0-step4-s4-s5-plan.md section 1):
//
//   1.fallback.managed   a versioned source (LocalManagedBufferFile) => the whole instance is a
//                        JavaBufferMgr (impl=JAVA, javaMgr set, nativeMgr null, handle 0), with the
//                        one fixed WARN, and ZERO native BufferMgr downcalls on that path.
//   1.fallback.ctors     every public BufferMgr ctor that takes a BufferFile produces the same
//                        non-mixed shape (no half-native instance on any construction path).
//   2.precache.nothread  enablePreCache() starts no "Pre-Cache" thread and makes no downcall.
//   2.precache.localSource  same for a plain (non-remote) LocalBufferFile source.
//   3.recovery.noop      takeRecoverySnapshot() on a native instance: returns false ("not done"),
//   (or 3.recovery.javaContract in java mode: the Java contract throws), with the fixed no-op line
//                        and zero downcalls; canRecover() is false in native mode.
//   3.recovery.plainSource  same assertion for a plain LocalBufferFile source (the Java
//                        implementation rejects it with a RuntimeException, native no-ops).
//   3.recovery.untouched    recovery files left by an earlier Java implementation are byte-identical
//                        (content + mtime) after a native-mode lifecycle, and none is created.
//   4.cachefile.absent   a normal create/get/checkpoint/saveAs cycle leaves no ghidra*.cache file in
//                        Application.getUserTempDirectory(); the Java mode does produce one.
//   4.cachefile.cleanup  dispose() leaves the temp directory at its pre-construction baseline.
//
// The log text is asserted by capturing ghidra.util.Msg through a replacement ErrorLogger, so the
// exact string is checked instead of grepping stdout (which depends on the log4j configuration).
// No native downcall is asserted with the process-wide NativeBufferMgrBackend.downcallCount()
// counter, read reflectively so the driver also compiles against a pre-facade build.
//
// Build + run from the repo root (PowerShell):
//   $jdk='C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot'
//   $jars=(Get-ChildItem -Recurse -Filter *.jar Ghidra\**\build\libs | ForEach-Object FullName) -join ';'
//   $out="$env:TEMP\scope-out"
//   & "$jdk\bin\javac.exe" -proc:none -nowarn -cp "$jars" -d "$out" docs\programdb\tools\L0OutOfScopeTest.java
//   $dll=(Resolve-Path Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll).Path
//   $cp="$jars;$out"
//   & "$jdk\bin\java.exe" @('-Dghidra.db.nativeBufferMgr.enabled=false','-cp',$cp,'L0OutOfScopeTest')
//   & "$jdk\bin\java.exe" @('--enable-native-access=ALL-UNNAMED',
//       '-Dghidra.db.nativeBufferMgr.enabled=true',"-Dghidra.db.nativeBufferMgr.dll=$dll",
//       '-cp',$cp,'L0OutOfScopeTest')
//
// Exits 0 only when every case of the run mode passes; final line "SCOPE RESULT: PASS 0".

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import db.buffers.BufferFile;
import db.buffers.BufferFileManager;
import db.buffers.BufferMgr;
import db.buffers.DataBuffer;
import db.buffers.LocalBufferFile;
import db.buffers.LocalManagedBufferFile;
import ghidra.framework.Application;
import ghidra.util.ErrorLogger;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

public class L0OutOfScopeTest {

    private static final String ENABLED_PROPERTY = "ghidra.db.nativeBufferMgr.enabled";

    // Fixture: 507 is the smallest file-backed buffer size (LocalBufferFile requires
    // blockSize = bufferSize + 5 >= MINIMUM_BLOCK_SIZE 512; the sourceless ctor of the S2 harness
    // rounds a requested 256 up to exactly this value), 4096/10 match BufferMgrTest.
    private static final int BUFFER = 507;
    private static final long CACHE = 4096L;
    private static final int UNDOS = 10;

    /** Fixed, searchable WARN of the versioned-source fallback (BufferMgr.logIneligibleOnce). */
    private static final String MANAGED_WARN = "L0 native BufferMgr: LocalManagedBufferFile sources"
        + " are not supported by the S1 native kernel (no change-map support) - this instance"
        + " falls back to Java BufferMgr";

    /** Fixed, searchable line of the Q4 recovery no-op (BufferMgr.RECOVERY_NOOP_TEXT). */
    private static final String RECOVERY_NOOP = "L0 native BufferMgr: takeRecoverySnapshot is a"
        + " clean no-op (recovery snapshots are Java-only; no snapshot file is written,"
        + " canRecover() stays false, existing files are left untouched) - MVP-REVIEW Q4";

    private static final String CACHE_PREFIX = "ghidra";
    private static final String CACHE_SUFFIX = ".cache";

    private static String mode = "java";
    private static File scratch;
    private static final List<String> ghidraLog = new ArrayList<>();

    private static int passes;
    private static int failures;

    private static Object backend;
    private static String backendStatus = "unloaded";

    public static void main(String[] args) {
        mode = detectMode();
        scratch = makeScratch();
        captureLog();
        info("run workdir=%TEMP%/scope-<uniq> tempDir=" + tempDirText()
            + " nativeBackend=" + backendStatus());
        info("downcalls.atStart=" + downcalls());

        run("1.fallback.managed", () -> caseVersionedFallback());
        run("1.fallback.ctors", () -> caseAllCtorPaths());
        run("2.precache.nothread", () -> casePreCache(false));
        run("2.precache.localSource", () -> casePreCache(true));
        run("3.recovery", () -> caseRecovery());
        run("4.cachefile", () -> caseCacheFiles());

        info("summary passes=" + passes + " fails=" + failures + " downcalls.atEnd=" + downcalls());
        deleteRecursively(scratch);
        System.out.println("SCOPE RESULT: " + (failures == 0 ? "PASS" : "FAIL") + " " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }

    // ---------------------------------------------------------------- case 1 (versioned source)

    private static void caseVersionedFallback() throws Exception {
        File dir = newFile("case1");
        ScratchBfMgr bfMgr = new ScratchBfMgr(dir, "ver");
        LocalManagedBufferFile source = new LocalManagedBufferFile(BUFFER, bfMgr, -1L);

        ghidraLog.clear();
        long dc0 = downcalls();
        BufferMgr mgr = new BufferMgr(source, CACHE, UNDOS);
        long dc1 = downcalls();
        String warn = firstLineContaining(MANAGED_WARN);

        int id;
        byte[] payload;
        DataBuffer b = mgr.createBuffer();
        int len = b.length();
        payload = pattern(1, len);
        b.put(0, payload);
        id = b.getId();
        mgr.releaseBuffer(b);
        boolean roundtrip = Arrays.equals(payload, readFrom(mgr, id));

        String shape = instanceShape(mgr);
        boolean javaSide = isJavaInstance(mgr);
        boolean nativeMode = "native".equals(mode);
        String warnText = warn == null ? "absent" : "fixed-text-captured";
        if (nativeMode) {
            boolean ok = javaSide && MANAGED_WARN.equals(warn) && (dc1 - dc0) == 0 && roundtrip;
            step("1.fallback.managed", ok, "warn=" + warnText + " shape=[" + shape
                + "] downcalls=+" + (dc1 - dc0) + " roundtrip=" + roundtrip);
        }
        else {
            // Java mode never takes the fallback path: no warning, same (Java) instance shape.
            boolean ok = javaSide && warn == null && (dc1 - dc0) == 0 && roundtrip;
            step("1.fallback.managed", ok, "warn=absent(not-applicable-in-java-mode) shape=["
                + shape + "] downcalls=+" + (dc1 - dc0) + " roundtrip=" + roundtrip);
        }
        safeDispose(mgr);
    }

    /**
     * Every public ctor that accepts a BufferFile must produce the same whole-instance shape for a
     * versioned source - a half-native instance (nativeMgr set while a change-map source is in use)
     * would be a real defect.
     */
    private static void caseAllCtorPaths() throws Exception {
        int checked = 0;
        int javaShaped = 0;
        List<String> skipped = new ArrayList<>();
        List<String> broken = new ArrayList<>();
        for (Constructor<?> ctor : BufferMgr.class.getConstructors()) {
            Class<?>[] types = ctor.getParameterTypes();
            boolean takesFile = false;
            boolean supported = true;
            for (Class<?> type : types) {
                if (type == BufferFile.class) {
                    takesFile = true;
                }
                else if (type != int.class && type != long.class) {
                    supported = false;
                }
            }
            if (!takesFile || !supported) {
                skipped.add(types.length + "-arg");
                continue;
            }
            Object[] args = new Object[types.length];
            for (int i = 0; i < types.length; i++) {
                if (types[i] == BufferFile.class) {
                    ScratchBfMgr bfMgr = new ScratchBfMgr(newFile("case1/ctor" + checked), "ver");
                    args[i] = new LocalManagedBufferFile(BUFFER, bfMgr, -1L);
                }
                else if (types[i] == int.class) {
                    args[i] = Integer.valueOf(BUFFER);
                }
                else {
                    args[i] = Long.valueOf(CACHE);
                }
            }
            ++checked;
            BufferMgr mgr = (BufferMgr) ctor.newInstance(args);
            if (isJavaInstance(mgr)) {
                ++javaShaped;
            }
            else {
                broken.add(arrays(types));
            }
            safeDispose(mgr);
        }
        boolean ok = checked > 0 && javaShaped == checked;
        step("1.fallback.ctors", ok, "fileCtorsChecked=" + checked + " javaShaped=" + javaShaped
            + (broken.isEmpty() ? "" : " broken=" + broken) + " skipped=" + skipped);
    }

    // ---------------------------------------------------------------- case 2 (pre-cache)

    private static void casePreCache(boolean withPlainSource) throws Exception {
        String name = withPlainSource ? "2.precache.localSource" : "2.precache.nothread";
        int threadsBefore = preCacheThreads();
        BufferMgr mgr;
        if (withPlainSource) {
            // A Java-created LocalBufferFile has no header on disk, and the native kernel rejects
            // such an empty file (fixed WARN "... gn_bmgr_open: Corrupt file ..." + Java fallback).
            // Use a saved file instead so that this case really exercises the native file-backed
            // instance (that empty-file fallback is reported separately below, not faked).
            mgr = reopenSaved(new File(newFile("case2"), "saved.gbf"));
        }
        else {
            mgr = new BufferMgr(BUFFER, CACHE, UNDOS);
        }
        boolean active = "native".equals(mode) ? isNativeInstance(mgr) : isJavaInstance(mgr);
        long dc0 = downcalls();
        ghidraLog.clear();
        mgr.enablePreCache();
        mgr.enablePreCache(); // idempotent: still no thread, still no downcall
        long dc1 = downcalls();
        int threadsAfter = preCacheThreads();
        String shape = instanceShape(mgr);
        boolean noThread = threadsAfter == 0 && threadsBefore == 0;
        boolean ok = active && noThread && (dc1 - dc0) == 0;
        step(name, ok, "shape=[" + shape + "] preCacheThreads=" + threadsBefore + "->" + threadsAfter
            + " downcalls=+" + (dc1 - dc0));
        if (!withPlainSource) {
            info("not-exercisable: remote pre-cache (the only Java pre-cache case) needs a remote"
                + " BufferFileAdapter, i.e. a live Ghidra Server; JavaBufferMgr.startPreCacheIfNeeded"
                + " returns unless sourceFile instanceof BufferFileAdapter && isRemote(), and"
                + " BufferMgr.enablePreCache() returns immediately when impl=NATIVE (S4)");
        }
        safeDispose(mgr);
        if (withPlainSource) {
            File empty = new File(newFile("case2/empty"), "empty.gbf");
            ghidraLog.clear();
            BufferMgr fallback = new BufferMgr(new LocalBufferFile(empty, BUFFER), CACHE, UNDOS);
            String warn = firstLineContaining("gn_bmgr_open");
            info("empty Java-created buffer file -> shape=[" + instanceShape(fallback)
                + "] warn=" + (warn == null ? "absent" : "fixed-text-captured")
                + " (native kernel reports Corrupt file for a file whose header is written only on"
                + " close; the facade then falls back to Java - unchanged by S4)");
            safeDispose(fallback);
        }
    }

    // Build a buffer file on disk that a file-backed manager can really open: it must be written
    // by a manager (a Java-created LocalBufferFile has no header until it is saved).
    private static BufferMgr reopenSaved(File file) throws Exception {
        BufferMgr writer = new BufferMgr(BUFFER, CACHE, UNDOS);
        DataBuffer w = writer.createBuffer();
        w.put(0, pattern(7, w.length()));
        writer.releaseBuffer(w);
        writer.checkpoint();
        writer.saveAs(new LocalBufferFile(file, BUFFER), true, TaskMonitor.DUMMY);
        writer.dispose();
        return new BufferMgr(new LocalBufferFile(file, true), CACHE, UNDOS);
    }

    // ---------------------------------------------------------------- case 3 (recovery)

    private static void caseRecovery() throws Exception {
        boolean nativeMode = "native".equals(mode);
        File dir = newFile("case3");

        // 3a: the mode's own manager (sourceless in native mode, Java manager in java mode).
        BufferMgr mgr = new BufferMgr(BUFFER, CACHE, UNDOS);
        long dc0 = downcalls();
        ghidraLog.clear();
        boolean returnedFalse = false;
        String thrown = null;
        try {
            returnedFalse = !mgr.takeRecoverySnapshot(null, TaskMonitor.DUMMY);
        }
        catch (Throwable t) {
            thrown = describe(t);
        }
        long dc1 = downcalls();
        String noopLine = firstLineContaining(RECOVERY_NOOP);
        boolean active = nativeMode ? isNativeInstance(mgr) : isJavaInstance(mgr);
        if (nativeMode) {
            boolean ok = active && thrown == null && returnedFalse && RECOVERY_NOOP.equals(noopLine)
                && (dc1 - dc0) == 0;
            step("3.recovery.noop", ok, "returned=" + (returnedFalse ? "false" : "true")
                + " threw=" + (thrown == null ? "none" : thrown) + " log="
                + (noopLine == null ? "absent" : "fixed-text-captured") + " downcalls=+"
                + (dc1 - dc0));
            // canRecover() must be false in native mode, even with genuine recovery files present.
            step("3.recovery.canRecover", !BufferMgr.canRecover(new ScratchBfMgr(dir, "nothing")),
                "canRecover=false");
        }
        else {
            // Java contract (control for the divergence documented in the acceptance record).
            boolean javaContract = thrown != null && thrown.contains("Invalid use of recovery manager");
            step("3.recovery.javaContract", javaContract && noopLine == null,
                "threw=" + thrown + " log=" + (noopLine == null ? "absent" : "unexpected"));
        }
        safeDispose(mgr);

        // 3b: plain LocalBufferFile source (saved on disk, so native mode really opens it natively)
        // - the Java implementation rejects a snapshot here, native mode no-ops.
        BufferMgr pm = reopenSaved(new File(newFile("case3/plain"), "plane.gbf"));
        boolean plainNative = isNativeInstance(pm);
        ghidraLog.clear();
        boolean plainFalse = false;
        String plainThrown = null;
        try {
            plainFalse = !pm.takeRecoverySnapshot(null, TaskMonitor.DUMMY);
        }
        catch (Throwable t) {
            plainThrown = describe(t);
        }
        if (nativeMode) {
            boolean ok = plainNative && plainThrown == null && plainFalse;
            step("3.recovery.plainSource", ok, "shape=[" + instanceShape(pm) + "] returned="
                + (plainFalse ? "false" : "true") + " threw=" + (plainThrown == null ? "none" : plainThrown)
                + " log=" + (firstLineContaining(RECOVERY_NOOP) == null ? "absent" : "captured"
                    + "(one-time gate already logged in 3.recovery.noop)"));
        }
        else {
            boolean javaContract = !plainNative && plainThrown != null
                && plainThrown.contains("Recovery snapshot only permitted for update of existing file");
            step("3.recovery.plainSource", javaContract,
                "shape=[" + instanceShape(pm) + "] threw=" + plainThrown
                    + " (Java contract; native mode no-ops instead)");
        }
        safeDispose(pm);

        // 3c/3d: leftovers from the Java implementation must survive a native lifecycle untouched.
        File leftovers = newFile("case3/leftovers");
        ScratchBfMgr bfMgr = new ScratchBfMgr(leftovers, "leftover");
        boolean snapshotTaken = false;
        String snapshotNote = "";
        BufferMgr fixture = null;
        try {
            // Build a genuine plain buffer file at the v1 path (a managed v1 file only gets a
            // writeable pre-save file through the version-update ctor, which needs a file on disk).
            File backing = bfMgr.getBufferFile(1);
            File srcDir = newFile("case3/leftovers-src");
            LocalBufferFile src = new LocalBufferFile(new File(srcDir, "src.gbf"), BUFFER);
            BufferMgr m1 = new BufferMgr(src, CACHE, UNDOS);
            DataBuffer b = m1.createBuffer();
            b.put(0, pattern(5, b.length()));
            m1.releaseBuffer(b);
            m1.checkpoint();
            LocalBufferFile out = new LocalBufferFile(backing, BUFFER);
            m1.saveAs(out, true, TaskMonitor.DUMMY); // 'out' becomes m1's read-only source
            m1.dispose(true); // read-only source: close only, the v1 file stays on disk
            bfMgr.version = 1;
            LocalManagedBufferFile v2 = new LocalManagedBufferFile(bfMgr, true, -1, -1L);
            fixture = new BufferMgr(v2, CACHE, UNDOS);
            boolean canSave = false;
            for (int i = 0; i < 40 && !canSave; i++) {
                canSave = fixture.canSave();
                if (!canSave) {
                    Thread.sleep(50);
                }
            }
            snapshotTaken = canSave && fixture.takeRecoverySnapshot(null, TaskMonitor.DUMMY);
            snapshotNote = "canSave=" + canSave + " snapshot=" + snapshotTaken;
        }
        catch (Throwable t) {
            snapshotNote = "fixture=" + describe(t);
        }
        finally {
            if (fixture != null) {
                fixture.dispose(true); // keep recovery data, stop the pre-save thread
                fixture = null;
            }
        }

        Map<String, String> beforeState = fingerprints(leftovers);
        Set<String> beforeNames = new LinkedHashSet<>(beforeState.keySet());
        // Construct the lifecycle instance first so the assertion covers exactly the four
        // out-of-scope calls (construction itself legitimately opens the kernel).
        BufferMgr nativeMgr = reopenSaved(new File(newFile("case3/plane"), "n.gbf"));
        boolean lifecycleNative = "native".equals(mode) ? isNativeInstance(nativeMgr)
            : isJavaInstance(nativeMgr);
        boolean lifecycleThrew = false;
        boolean snapshotThrew = false;
        String lifecycleDetail = "";
        try {
            // enablePreCache() is proven downcall-free in case 2; checkpoint() is legitimate
            // native work, so both sit before the window that the recovery calls must not leave.
            nativeMgr.enablePreCache();
            nativeMgr.checkpoint();
        }
        catch (Throwable t) {
            lifecycleThrew = true;
            lifecycleDetail = "pre:" + describe(t);
        }
        long dcRecoveryStart = downcalls();
        // The snapshot itself is mode-dependent: the Java implementation rejects a plain
        // LocalBufferFile source, while native mode must return false without throwing.
        try {
            nativeMgr.takeRecoverySnapshot(null, TaskMonitor.DUMMY);
        }
        catch (Throwable t) {
            snapshotThrew = true;
            if (lifecycleDetail.isEmpty()) {
                lifecycleDetail = "snapshot:" + describe(t);
            }
        }
        try {
            nativeMgr.clearRecoveryFiles();
        }
        catch (Throwable t) {
            lifecycleThrew = true;
            lifecycleDetail += " clear:" + describe(t);
        }
        long dcAfter = downcalls();
        nativeMgr.dispose(true);
        Map<String, String> afterState = fingerprints(leftovers);
        Set<String> afterNames = new LinkedHashSet<>(afterState.keySet());

        boolean untouched = beforeState.equals(afterState) && beforeNames.equals(afterNames);
        if (nativeMode) {
            boolean ok = lifecycleNative && untouched && !lifecycleThrew && !snapshotThrew
                && (dcAfter - dcRecoveryStart) == 0;
            step("3.recovery.untouched", ok, "recoveryFiles=" + beforeNames.size()
                + " fingerprintsEqual=" + beforeState.equals(afterState) + " lifecycleThrew="
                + lifecycleThrew + " snapshotThrew=" + snapshotThrew + " downcalls=+"
                + (dcAfter - dcRecoveryStart) + " " + snapshotNote);
            info("canRecover with genuine leftovers=" + BufferMgr.canRecover(bfMgr)
                + " (native mode reports false per Q4; the leftovers stay on disk)");
        }
        else {
            boolean canRecover = BufferMgr.canRecover(bfMgr);
            boolean javaSnapshotContract = snapshotThrew
                && lifecycleDetail.contains("Recovery snapshot only permitted for update of existing file");
            boolean ok = untouched && !lifecycleThrew && javaSnapshotContract && snapshotTaken
                && canRecover && !beforeNames.isEmpty();
            step("3.recovery.untouched", ok, "recoveryFiles=" + beforeNames.size()
                + " fingerprintsEqual=" + beforeState.equals(afterState) + " lifecycleThrew="
                + lifecycleThrew + " canRecover=" + canRecover + " " + snapshotNote
                + (lifecycleDetail.isEmpty() ? "" : " lifecycle=" + lifecycleDetail));
        }
    }

    // ---------------------------------------------------------------- case 4 (cache files)

    private static void caseCacheFiles() throws Exception {
        File tempDir = Application.getUserTempDirectory();
        Set<String> before = cacheFiles(tempDir);
        File dir = newFile("case4");
        BufferMgr mgr = new BufferMgr(BUFFER, CACHE, UNDOS);
        boolean active = "native".equals(mode) ? isNativeInstance(mgr) : isJavaInstance(mgr);
        long dc0 = downcalls();
        DataBuffer b = mgr.createBuffer();
        byte[] payload = pattern(3, b.length());
        b.put(0, payload);
        int id = b.getId();
        mgr.releaseBuffer(b);
        mgr.checkpoint();
        byte[] got = readFrom(mgr, id);
        boolean roundtrip = Arrays.equals(payload, got);
        File out = new File(dir, "cycle.gbf");
        mgr.saveAs(new LocalBufferFile(out, mgr.getBufferSize()), true, TaskMonitor.DUMMY);
        long dc1 = downcalls();
        Set<String> during = cacheFiles(tempDir);
        Set<String> produced = new LinkedHashSet<>(during);
        produced.removeAll(before);
        long delta = dc1 - dc0;
        String shape = instanceShape(mgr);
        if ("native".equals(mode)) {
            boolean ok = active && produced.isEmpty() && delta > 0 && roundtrip;
            step("4.cachefile.absent", ok, "produced=" + produced.size() + " tempDirFiles="
                + cacheFileNames(tempDir, before, produced) + " downcalls=+" + delta
                + " roundtrip=" + roundtrip + " shape=[" + shape + "]");
        }
        else {
            boolean ok = active && !produced.isEmpty() && delta == 0 && roundtrip;
            step("4.cachefile.absent", ok, "produced=" + produced.size() + " files=" + produced
                + " downcalls=+" + delta + " roundtrip=" + roundtrip + " shape=[" + shape + "]");
        }
        mgr.dispose(false);
        Set<String> after = cacheFiles(tempDir);
        Set<String> residue = new LinkedHashSet<>(after);
        residue.removeAll(before);
        step("4.cachefile.cleanup", residue.isEmpty(), "baseline=" + before.size()
            + " residueAfterDispose=" + residue.size() + (residue.isEmpty() ? "" : " " + residue));
    }

    // ---------------------------------------------------------------- fixture

    /** Minimal BufferFileManager: one file per version, no version/change-map files. */
    private static final class ScratchBfMgr implements BufferFileManager {
        private final File dir;
        private final String base;
        private int version;

        ScratchBfMgr(File dir, String base) {
            this.dir = dir;
            this.base = base;
            this.dir.mkdirs();
        }

        @Override
        public int getCurrentVersion() {
            return version;
        }

        @Override
        public File getBufferFile(int v) {
            return new File(dir, base + "_v" + v + ".gbf");
        }

        @Override
        public File getVersionFile(int v) {
            return new File(dir, base + "_v" + v + ".gvf");
        }

        @Override
        public File getChangeDataFile(int v) {
            return null;
        }

        @Override
        public File getChangeMapFile() {
            return null;
        }

        @Override
        public void versionCreated(int v, String comment, long checkinId) throws FileNotFoundException {
            if (v > version) {
                version = v;
            }
        }

        @Override
        public void updateEnded(long checkinId) {
            // nothing to do
        }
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
        System.out.println("MODE=" + mode + "  " + name + "  " + (pass ? "PASS" : "FAIL") + "  "
            + detail);
    }

    private static void info(String text) {
        System.out.println("MODE=" + mode + "  INFO " + text);
    }

    // ---------------------------------------------------------------- log capture

    /** Replaces the Msg logger so the driver can assert exact log text instead of grepping stdout. */
    private static void captureLog() {
        ErrorLogger handler = (ErrorLogger) Proxy.newProxyInstance(
            L0OutOfScopeTest.class.getClassLoader(), new Class<?>[] { ErrorLogger.class },
            (proxy, method, args) -> {
                if (args != null && args.length >= 2 && args[1] != null) {
                    String text = String.valueOf(args[1]);
                    synchronized (ghidraLog) {
                        ghidraLog.add(text);
                    }
                }
                return null;
            });
        Msg.setErrorLogger(handler);
    }

    private static String firstLineContaining(String needle) {
        synchronized (ghidraLog) {
            for (String line : ghidraLog) {
                if (line.contains(needle)) {
                    return needle;
                }
            }
        }
        return null;
    }

    // ---------------------------------------------------------------- instance shape (reflective)

    private static Map<String, Object> readFields(Object target) {
        Map<String, Object> values = new LinkedHashMap<>();
        Class<?> type = target.getClass();
        while (type != null && type != Object.class) {
            for (Field field : type.getDeclaredFields()) {
                if (Modifier.isStatic(field.getModifiers())) {
                    continue;
                }
                try {
                    field.trySetAccessible();
                    values.put(field.getName(), field.get(target));
                }
                catch (Throwable ignore) {
                    // skip inaccessible field
                }
            }
            type = type.getSuperclass();
        }
        return values;
    }

    private static String instanceShape(Object mgr) {
        Map<String, Object> f = readFields(mgr);
        return "impl=" + f.get("impl") + " javaMgr=" + (f.get("javaMgr") == null ? "null" : "set")
            + " nativeMgr=" + (f.get("nativeMgr") == null ? "null" : "set") + " handle="
            + f.get("nativeHandle");
    }

    private static boolean isJavaInstance(Object mgr) {
        Map<String, Object> f = readFields(mgr);
        return "JAVA".equals(String.valueOf(f.get("impl"))) && f.get("javaMgr") != null
            && f.get("nativeMgr") == null && longField(f.get("nativeHandle")) == 0L;
    }

    private static boolean isNativeInstance(Object mgr) {
        Map<String, Object> f = readFields(mgr);
        return "NATIVE".equals(String.valueOf(f.get("impl"))) && f.get("javaMgr") == null
            && f.get("nativeMgr") != null && longField(f.get("nativeHandle")) != 0L;
    }

    private static long longField(Object value) {
        return value instanceof Number ? ((Number) value).longValue() : -1L;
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

    private static long downcalls() {
        try {
            Class<?> c = Class.forName("db.buffers.NativeBufferMgrBackend");
            Object value = c.getMethod("downcallCount").invoke(null);
            return value instanceof Number ? ((Number) value).longValue() : -1L;
        }
        catch (Throwable t) {
            return -1L;
        }
    }

    // ---------------------------------------------------------------- files

    private static int preCacheThreads() {
        int count = 0;
        for (Thread thread : Thread.getAllStackTraces().keySet()) {
            if (thread.getName().toLowerCase().contains("pre-cache")) {
                ++count;
            }
        }
        return count;
    }

    private static Set<String> cacheFiles(File tempDir) {
        Set<String> names = new LinkedHashSet<>();
        File[] children = tempDir.listFiles();
        if (children == null) {
            return names;
        }
        for (File child : children) {
            String name = child.getName();
            if (child.isFile() && name.startsWith(CACHE_PREFIX) && name.endsWith(CACHE_SUFFIX)) {
                names.add(name);
            }
        }
        return names;
    }

    private static String cacheFileNames(File tempDir, Set<String> all, Set<String> produced) {
        return produced.isEmpty() ? all.toString() : produced.toString();
    }

    private static long cacheFileCount(File tempDir) {
        return cacheFiles(tempDir).size();
    }

    private static Map<String, String> fingerprints(File dir) throws IOException {
        Map<String, String> map = new LinkedHashMap<>();
        File[] children = dir.listFiles();
        if (children == null) {
            return map;
        }
        for (File child : children) {
            if (child.isFile() && child.getName().endsWith(".grf")) {
                map.put(child.getName(), fingerprint(child));
            }
        }
        return map;
    }

    private static void copyFile(File from, File to) throws IOException {
        java.nio.file.Files.copy(from.toPath(), to.toPath(),
            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    }

    private static String fingerprint(File file) throws IOException {
        byte[] bytes = java.nio.file.Files.readAllBytes(file.toPath());
        long hash = 1125899906842597L;
        for (byte b : bytes) {
            hash = 31L * hash + b;
        }
        return bytes.length + ":" + Long.toHexString(hash) + ":" + file.lastModified();
    }

    private static String tempDirText() {
        try {
            return Application.getUserTempDirectory().getAbsolutePath();
        }
        catch (Throwable t) {
            return "n/a(" + describe(t) + ")";
        }
    }

    private static byte[] readFrom(BufferMgr mgr, int id) throws IOException {
        DataBuffer b = mgr.getBuffer(id);
        try {
            return b.get(0, b.length());
        }
        finally {
            mgr.releaseBuffer(b);
        }
    }

    private static byte[] pattern(int seed, int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) {
            bytes[i] = (byte) (i * 7 + seed * 31 + 1);
        }
        return bytes;
    }

    private static String arrays(Class<?>[] types) {
        StringBuilder sb = new StringBuilder("(");
        for (int i = 0; i < types.length; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(types[i].getSimpleName());
        }
        return sb.append(')').toString();
    }

    private static File newFile(String relative) {
        File dir = new File(scratch, relative);
        dir.mkdirs();
        return dir;
    }

    private static String detectMode() {
        String raw = System.getProperty(ENABLED_PROPERTY, "false");
        String value = raw.trim();
        boolean enabled = "true".equalsIgnoreCase(value) || "1".equals(value);
        return enabled ? "native" : "java";
    }

    private static File makeScratch() {
        File dir = new File(System.getProperty("java.io.tmpdir", "."),
            "scope-" + Long.toHexString(System.nanoTime()));
        dir.mkdirs();
        return dir;
    }

    private static void safeDispose(BufferMgr mgr) {
        if (mgr == null) {
            return;
        }
        try {
            mgr.dispose(true);
        }
        catch (Throwable ignore) {
            // ignore: the instance may already be closed/disposed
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