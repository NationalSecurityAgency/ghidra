/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package db.buffers;

import ghidra.framework.Application;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemoryLayout.PathElement;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Properties;

/**
 * FFM (java.lang.foreign, JEP 454) downcall client for the {@code BufferMgr} ABI drafted in
 * {@code docs/programdb/design/l0-buffermgr-recon.md} §6.1 and declared as {@code gn_bmgr_*}
 * in {@code native/ghidra-native/include/ghidra_native_db.h}.
 * <p>
 * <b>Status: L0 stage S1 scaffolding.</b> Not wired into {@link BufferMgr} yet; nothing in the
 * product calls this class. Gated by the system property
 * {@code ghidra.db.nativeBufferMgr.enabled} (default {@code false}), so {@link #tryLoad()}
 * normally returns {@code null}.
 * <p>
 * Structure mirrors {@link NativeBufferBackend} (the {@code .gbf} file-layer client) on
 * purpose: the same DLL resolution chain, the same build-id resource guard, the same ABI
 * major check, the same eager binding of required exports, the same exception discipline,
 * and the same per-call confined {@link Arena} so that no {@link MemorySegment} escapes.
 * <p>
 * Rules taken from the ABI draft:
 * <ul>
 * <li>Handles are opaque native {@code uint64_t} values and are <b>not</b> thread-safe;
 * callers keep their existing {@code synchronized} blocks. {@code GN_NULL_HANDLE} is
 * invalid, and {@link #open} rejects a zero handle instead of returning it.</li>
 * <li>Every buffer is caller-allocated; the native side never allocates and never retains
 * a pointer across the call.</li>
 * <li>Byte surfaces travel through {@code gn_buf} with two-phase length negotiation: the
 * first call passes {@code data == NULL}/{@code data_len == 0} purely to learn the required
 * length, the second call passes a buffer of that length. See the comment above
 * {@link #getBuffer} and the {@link #GN_BUF} layout.</li>
 * <li>Any status other than {@code GN_OK} becomes an {@link IOException} carrying the
 * thread-local {@code gn_last_error()} text, prefixed with the export name.</li>
 * </ul>
 */
public final class NativeBufferMgrBackend {

    private static final String DLL_NAME = "ghidra_native.dll";
    /** Feature gate; {@code true}/{@code TRUE}/{@code 1} enable (default off). */
    private static final String ENABLED_PROP = "ghidra.db.nativeBufferMgr.enabled";
    /** Path override for this feature's DLL. */
    private static final String DLL_PROP = "ghidra.db.nativeBufferMgr.dll";
    /** Path override shared with the L0 file-layer client ({@link NativeBufferBackend}). */
    private static final String DLL_PROP_LEGACY = "ghidra.db.native.buffers.dll";
    private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
    private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
    private static final int EXPECTED_MAJOR = 1;
    /** Upper bound for the two-phase string negotiation of {@link #getStatusInfo}. */
    private static final int MAX_TEXT_BYTES = 1 << 20;

    /* L0 observability: process-wide count of native downcalls, and the loaded singleton. */
    private static final java.util.concurrent.atomic.AtomicLong DOWNCALLS =
        new java.util.concurrent.atomic.AtomicLong();
    private static volatile NativeBufferMgrBackend current;
    private static boolean shutdownHookRegistered;

    /* Error codes, mirroring ghidra_native_db.h §2 (GN_OK is the only success status). */
    private static final int GN_OK = 0;
    private static final int GN_E_IO = -1, GN_E_EOF = -2, GN_E_CLOSED = -3,
            GN_E_ILLEGAL_ARG = -4, GN_E_NO_SUCH_ELEMENT = -5, GN_E_CANCELLED = -6,
            GN_E_ILLEGAL_STATE = -7, GN_E_FILE_NOT_FOUND = -8, GN_E_BAD_HANDLE = -100,
            GN_E_INTERNAL = -101, GN_E_ABI = -102;

    /*
     * struct gn_buf (ghidra_native_db.h:135): LP64, id / empty / dirty / 2 pad bytes, then
     * the pointer, then the length.
     *
     * Two-phase length negotiation for the byte surface, exactly as for gn_bfile_get
     * (header :180, recon §6.1): phase 1 calls the export with data == NULL and
     * data_len == 0, and the native side writes the required length into data_len without
     * touching any state; phase 2 allocates that many bytes, sets the pointer and length,
     * and calls again. getBuffer uses the probe to size the caller's array, createBuffer
     * uses it to learn the manager's buffer size before the real create. A length of 0 with
     * empty == 1 means "no bytes to read". The probe pass must be side-effect free; in
     * particular gn_bmgr_create_buffer must allocate nothing while data == NULL.
     */
    private static final MemoryLayout GN_BUF = MemoryLayout.structLayout(
        ValueLayout.JAVA_INT.withName("id"),
        ValueLayout.JAVA_BYTE.withName("empty"),
        ValueLayout.JAVA_BYTE.withName("dirty"),
        MemoryLayout.paddingLayout(2),
        ValueLayout.ADDRESS.withName("data"),
        ValueLayout.JAVA_INT.withName("data_len"));
    private static final long O_ID = GN_BUF.byteOffset(PathElement.groupElement("id"));
    private static final long O_EMPTY = GN_BUF.byteOffset(PathElement.groupElement("empty"));
    private static final long O_DIRTY = GN_BUF.byteOffset(PathElement.groupElement("dirty"));
    private static final long O_DATA = GN_BUF.byteOffset(PathElement.groupElement("data"));
    private static final long O_LEN = GN_BUF.byteOffset(PathElement.groupElement("data_len"));

    /** {@code struct gn_monitor}: a cancel callback pointer plus its opaque context. */
    private static final MemoryLayout GN_MONITOR = MemoryLayout.structLayout(
        ValueLayout.ADDRESS.withName("is_cancelled"),
        ValueLayout.ADDRESS.withName("ctx"));
    private static final long O_MON_FN = GN_MONITOR.byteOffset(PathElement.groupElement("is_cancelled"));
    private static final long O_MON_CTX = GN_MONITOR.byteOffset(PathElement.groupElement("ctx"));

    /**
     * Native result of one block round-trip: the {@link DataBuffer}-visible identity and flags
     * plus, for the probe pass, the number of bytes the native side requires. The block bytes
     * themselves land in the caller's array (see {@link #getBuffer}).
     */
    public record BufferResult(int id, boolean empty, boolean dirty, byte[] data) {
    }

    /** {@code BufferMgr} cache counters, one call, no aggregation in Java. */
    public record CacheStats(long hits, long misses, int lowWater, int cacheSize,
            int buffersOnHand) {
    }

    /** Internal per-pass view of a {@code gn_buf} call. */
    private record BufPass(int id, boolean empty, boolean dirty, int len) {
    }

    /*
     * The monitor bridge. An FFM upcall stub cannot capture a Java object, and the ABI
     * guarantees the callback runs on the calling thread (header :113-121), so the monitor
     * for the current call is parked in a ThreadLocal instead of being passed as ctx.
     */
    private static final ThreadLocal<TaskMonitor> CALL_MONITOR = new ThreadLocal<>();
    private static final FunctionDescriptor CANCEL_DESC =
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS);
    private static final MethodHandle CANCEL_STUB = findCancelStub();

    private final Arena libArena;
    private final int abi;
    private volatile boolean closed;

    /* Required exports: all of recon §6.1. A missing one fails tryLoad, never a silent no-op. */
    private final MethodHandle abiH, lastErrorH;
    private final MethodHandle openH, closeH, disposeH;
    private final MethodHandle bufferSizeH, lockCountH, isCorruptedH, setCorruptedStateH;
    private final MethodHandle getBufferH, createBufferH, releaseBufferH, deleteBufferH;
    private final MethodHandle allocatedCountH, freeCountH;
    private final MethodHandle atCheckpointH, checkpointH, undoH, redoH, clearCheckpointsH;
    private final MethodHandle setMaxUndosH, getMaxUndosH, hasUndoH, hasRedoH;
    private final MethodHandle undoCountH, redoCountH, modCountH, isChangedH;
    private final MethodHandle modifiedSinceSnapshotH;
    private final MethodHandle cacheStatsH, statusInfoH, resetCacheStatsH, cleanupOldCacheFilesH;
    private final MethodHandle canSaveH, saveH, saveAsH;
    /** Optional binding: {@code gn_last_error_kind}, diagnostics only (see {@link #lastErrorKind()}). */
    private final MethodHandle lastErrorKindH;

    private NativeBufferMgrBackend(Arena libArena, int abi, SymbolLookup lib) {
        this.libArena = libArena;
        this.abi = abi;
        Linker linker = Linker.nativeLinker();
        ValueLayout.OfInt i32 = ValueLayout.JAVA_INT;
        ValueLayout.OfLong i64 = ValueLayout.JAVA_LONG;
        ValueLayout.OfByte u8 = ValueLayout.JAVA_BYTE;
        var ptr = ValueLayout.ADDRESS;

        /* Diagnostics, same two exports the file layer uses. */
        this.abiH = bind(linker, lib, "gn_abi_version", FunctionDescriptor.of(i32));
        this.lastErrorH = bind(linker, lib, "gn_last_error", FunctionDescriptor.of(ptr));

        /* Lifecycle (recon §6.1). */
        this.openH = bind(linker, lib, "gn_bmgr_open",
            FunctionDescriptor.of(i32, ptr, i32, i64, i32, ptr));
        this.closeH = bind(linker, lib, "gn_bmgr_close", FunctionDescriptor.of(i32, i64));
        this.disposeH = bind(linker, lib, "gn_bmgr_dispose", FunctionDescriptor.of(i32, i64));
        this.bufferSizeH = bind(linker, lib, "gn_bmgr_get_buffer_size",
            FunctionDescriptor.of(i32, i64, ptr));
        this.lockCountH = bind(linker, lib, "gn_bmgr_get_lock_count",
            FunctionDescriptor.of(i32, i64, ptr));
        this.isCorruptedH = bind(linker, lib, "gn_bmgr_is_corrupted",
            FunctionDescriptor.of(i32, i64, ptr));
        this.setCorruptedStateH = bind(linker, lib, "gn_bmgr_set_corrupted_state",
            FunctionDescriptor.of(i32, i64));

        /* Buffers (gn_buf in/out plus explicit flags for release). */
        this.getBufferH = bind(linker, lib, "gn_bmgr_get_buffer",
            FunctionDescriptor.of(i32, i64, i32, ptr, ptr, ptr, ptr));
        this.createBufferH = bind(linker, lib, "gn_bmgr_create_buffer",
            FunctionDescriptor.of(i32, i64, ptr, ptr));
        this.releaseBufferH = bind(linker, lib, "gn_bmgr_release_buffer",
            FunctionDescriptor.of(i32, i64, i32, ptr, u8, u8));
        this.deleteBufferH = bind(linker, lib, "gn_bmgr_delete_buffer",
            FunctionDescriptor.of(i32, i64, i32));
        this.allocatedCountH = bind(linker, lib, "gn_bmgr_get_allocated_count",
            FunctionDescriptor.of(i32, i64, ptr));
        this.freeCountH = bind(linker, lib, "gn_bmgr_get_free_count",
            FunctionDescriptor.of(i32, i64, ptr));

        /* Transactions and counters (thin wrappers, booleans through uint8_t out). */
        this.atCheckpointH = bind(linker, lib, "gn_bmgr_at_checkpoint",
            FunctionDescriptor.of(i32, i64, ptr));
        this.checkpointH = bind(linker, lib, "gn_bmgr_checkpoint",
            FunctionDescriptor.of(i32, i64, ptr));
        this.undoH = bind(linker, lib, "gn_bmgr_undo", FunctionDescriptor.of(i32, i64, u8, ptr));
        this.redoH = bind(linker, lib, "gn_bmgr_redo", FunctionDescriptor.of(i32, i64, ptr));
        this.clearCheckpointsH = bind(linker, lib, "gn_bmgr_clear_checkpoints",
            FunctionDescriptor.of(i32, i64));
        this.setMaxUndosH = bind(linker, lib, "gn_bmgr_set_max_undos",
            FunctionDescriptor.of(i32, i64, i32));
        this.getMaxUndosH = bind(linker, lib, "gn_bmgr_get_max_undos",
            FunctionDescriptor.of(i32, i64, ptr));
        this.hasUndoH = bind(linker, lib, "gn_bmgr_has_undo", FunctionDescriptor.of(i32, i64, ptr));
        this.hasRedoH = bind(linker, lib, "gn_bmgr_has_redo", FunctionDescriptor.of(i32, i64, ptr));
        this.undoCountH = bind(linker, lib, "gn_bmgr_get_undo_count",
            FunctionDescriptor.of(i32, i64, ptr));
        this.redoCountH = bind(linker, lib, "gn_bmgr_get_redo_count",
            FunctionDescriptor.of(i32, i64, ptr));
        this.modCountH = bind(linker, lib, "gn_bmgr_get_mod_count",
            FunctionDescriptor.of(i32, i64, ptr));
        this.isChangedH = bind(linker, lib, "gn_bmgr_is_changed",
            FunctionDescriptor.of(i32, i64, ptr));
        this.modifiedSinceSnapshotH = bind(linker, lib, "gn_bmgr_modified_since_snapshot",
            FunctionDescriptor.of(i32, i64, ptr));

        /* Statistics / diagnostics. */
        this.cacheStatsH = bind(linker, lib, "gn_bmgr_get_cache_stats",
            FunctionDescriptor.of(i32, i64, ptr, ptr, ptr, ptr, ptr));
        this.statusInfoH = bind(linker, lib, "gn_bmgr_get_status_info",
            FunctionDescriptor.of(i32, i64, ptr, i32, ptr));
        this.resetCacheStatsH = bind(linker, lib, "gn_bmgr_reset_cache_stats",
            FunctionDescriptor.of(i32, i64));
        this.cleanupOldCacheFilesH = bind(linker, lib, "gn_bmgr_cleanup_old_cache_files",
            FunctionDescriptor.of(i32));

        /* Save. */
        this.canSaveH = bind(linker, lib, "gn_bmgr_can_save", FunctionDescriptor.of(i32, i64, ptr));
        this.saveH = bind(linker, lib, "gn_bmgr_save", FunctionDescriptor.of(i32, i64, ptr, ptr));
        this.saveAsH = bind(linker, lib, "gn_bmgr_save_as",
            FunctionDescriptor.of(i32, i64, i64, u8, ptr));

        /*
         * Optional bindings. Everything the facade needs is required above and bound eagerly;
         * the only export that may legitimately be absent in a given build is the diagnostic
         * gn_last_error_kind (header :111). Binding it optionally keeps a build that omits it
         * usable while still surfacing the gap through lastErrorKind().
         */
        this.lastErrorKindH =
            bindOptional(linker, lib, "gn_last_error_kind", FunctionDescriptor.of(i32));
    }

    /* ================= loader (mirrors NativeBufferBackend) ================= */

    /**
     * Loads the backend, or returns {@code null} when the flag is off, the library is absent,
     * its build-id mismatches, the ABI major version differs, or a required symbol is missing.
     * Never throws. A successful load is cached, so repeat calls return the same instance until
     * {@link #close()} is called; {@link #isAvailable()} then turns false again.
     */
    public static NativeBufferMgrBackend tryLoad() {
        NativeBufferMgrBackend loaded = current;
        if (loaded != null && !loaded.closed) {
            return loaded;
        }
        if (!enabled()) {
            return null; // feature off by default: not a warning condition
        }
        Arena arena = null;
        try {
            File dll = locateDll();
            if (dll == null) {
                warn(DLL_NAME + " not found via Application.getOSFile, " + DLL_PROP + " or "
                    + DLL_PROP_LEGACY + "; native buffer-manager backend disabled");
                return null;
            }
            if (!verifyBuildId(dll)) {
                return null;
            }
            arena = Arena.ofShared();
            SymbolLookup lib = SymbolLookup.libraryLookup(dll.toPath(), arena);
            MethodHandle abi = lib.find("gn_abi_version")
                    .map(s -> Linker.nativeLinker().downcallHandle(s,
                        FunctionDescriptor.of(ValueLayout.JAVA_INT)))
                    .orElse(null);
            if (abi == null) {
                warn("gn_abi_version missing from " + dll + "; native buffer-manager backend disabled");
                arena.close();
                return null;
            }
            int ver = (int) abi.invokeExact();
            if ((ver >>> 16) != EXPECTED_MAJOR) {
                warn("ABI version mismatch 0x" + Integer.toHexString(ver) + " in " + dll
                    + "; expected major " + EXPECTED_MAJOR
                    + "; native buffer-manager backend disabled");
                arena.close();
                return null;
            }
            NativeBufferMgrBackend backend = new NativeBufferMgrBackend(arena, ver, lib);
            registerShutdownHook();
            current = backend;
            Msg.info(NativeBufferMgrBackend.class, "L0 native buffer manager ACTIVE dll="
                + dll.getAbsolutePath() + " abi=0x" + Integer.toHexString(ver));
            return backend;
        }
        catch (Throwable t) {
            warn("load failed: " + t + "; native buffer-manager backend disabled");
            if (arena != null) {
                try {
                    arena.close();
                }
                catch (Throwable ignored) {
                    // already failing
                }
            }
            return null;
        }
    }

    /**
     * Resolution order, same as {@link NativeBufferBackend}: {@link Application#getOSFile}
     * (module build/os dirs), then this feature's path override, then the override shared with
     * the file layer, then a copy already mapped into the process (loader lookup). The build-id
     * check is not delegated to {@code NativeKernelLoader}: that loader's helpers are private
     * and its gate is {@code ghidra.native.kernel.enabled}, independent of this feature's gate.
     * The same resource, key and SHA-256 rule are reused instead, so a DLL accepted by one
     * loader is accepted by the other.
     */
    private static File locateDll() {
        try {
            File f = Application.getOSFile(DLL_NAME);
            if (f != null && f.isFile()) {
                return f;
            }
        }
        catch (Throwable t) {
            // module registry unavailable (e.g. app not initialized) — fall through
        }
        for (String prop : new String[] { DLL_PROP, DLL_PROP_LEGACY }) {
            try {
                String p = System.getProperty(prop);
                if (p != null && !p.isBlank() && new File(p).isFile()) {
                    return new File(p);
                }
            }
            catch (Throwable t) {
                // ignore malformed override
            }
        }
        try {
            File local = new File(DLL_NAME).getAbsoluteFile();
            if (local.isFile() && SymbolLookup.loaderLookup().find("gn_abi_version").isPresent()) {
                return local;
            }
        }
        catch (Throwable t) {
            // loader lookup unavailable — fall through
        }
        return null;
    }

    private static boolean verifyBuildId(File dll) {
        String expected = readExpectedBuildId();
        if (expected == null) {
            warn("build-id resource " + BUILD_ID_RESOURCE + " missing or unreadable; "
                + "native buffer-manager backend disabled");
            return false;
        }
        String actual = sha256(dll);
        if (actual == null) {
            warn("cannot hash " + dll + "; native buffer-manager backend disabled");
            return false;
        }
        if (!expected.equalsIgnoreCase(actual)) {
            warn("build-id mismatch for " + dll + " expected=" + expected + " actual=" + actual
                + "; native buffer-manager backend disabled");
            return false;
        }
        return true;
    }

    private static String readExpectedBuildId() {
        try (InputStream in = NativeBufferMgrBackend.class.getResourceAsStream(BUILD_ID_RESOURCE)) {
            if (in == null) {
                return null;
            }
            Properties props = new Properties();
            props.load(in);
            String v = props.getProperty(BUILD_ID_KEY);
            return (v == null || v.isBlank()) ? null : v.trim();
        }
        catch (Throwable t) {
            return null;
        }
    }

    private static String sha256(File f) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[65536];
            try (InputStream in = new java.io.FileInputStream(f)) {
                int n;
                while ((n = in.read(buf)) > 0) {
                    md.update(buf, 0, n);
                }
            }
            StringBuilder sb = new StringBuilder(64);
            for (byte b : md.digest()) {
                sb.append(String.format("%02x", b & 0xff));
            }
            return sb.toString();
        }
        catch (Throwable t) {
            return null;
        }
    }

    private static MethodHandle bind(Linker linker, SymbolLookup lib, String name,
            FunctionDescriptor desc) {
        return linker.downcallHandle(
            lib.find(name).orElseThrow(() -> new IllegalStateException("missing symbol: " + name)),
            desc);
    }

    /** Like {@link #bind}, but yields null instead of failing when the symbol is not exported. */
    private static MethodHandle bindOptional(Linker linker, SymbolLookup lib, String name,
            FunctionDescriptor desc) {
        return lib.find(name)
                .map(s -> linker.downcallHandle(s, desc))
                .orElse(null);
    }

    /**
     * Feature flag: {@code ghidra.db.nativeBufferMgr.enabled}, default off; {@code true} /
     * {@code TRUE} / {@code 1} enable.
     */
    private static boolean enabled() {
        String v = System.getProperty(ENABLED_PROP);
        if (v == null) {
            return false;
        }
        v = v.trim();
        return v.equalsIgnoreCase("true") || v.equals("1");
    }

    private static void warn(String msg) {
        System.err.println("WARN native-db: " + msg);
    }

    /** Registers the L0 evidence hook once per JVM; repeated successful loads are no-ops. */
    private static synchronized void registerShutdownHook() {
        if (shutdownHookRegistered) {
            return;
        }
        shutdownHookRegistered = true;
        try {
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                String line = "[L0] nativeBufferMgr downcalls=" + DOWNCALLS.get();
                System.err.println(line);
                System.out.println(line);
            }, "native-buffermgr-l0-shutdown"));
        }
        catch (Throwable t) {
            warn("shutdown hook registration failed: " + t);
        }
    }

    /** {@code MethodHandle} for the monitor callback; null means upcalls are unavailable. */
    private static MethodHandle findCancelStub() {
        try {
            return MethodHandles.lookup().findStatic(NativeBufferMgrBackend.class, "cancelStub",
                MethodType.methodType(int.class, MemorySegment.class));
        }
        catch (ReflectiveOperationException e) {
            warn("cancel callback stub unavailable: " + e);
            return null;
        }
    }

    /** Upcall body; runs on the calling thread (ABI §1.1), so the ThreadLocal lookup is safe. */
    private static int cancelStub(MemorySegment ctx) {
        TaskMonitor monitor = CALL_MONITOR.get();
        return (monitor != null && monitor.isCancelled()) ? 1 : 0;
    }

    /* ================= facade status ================= */

    /** True once {@link #tryLoad()} succeeded and the loader has not been closed. */
    public static boolean isAvailable() {
        NativeBufferMgrBackend b = current;
        return b != null && !b.closed;
    }

    /** Raw ABI value {@code major<<16|minor}; 0 once closed. */
    public int abiVersion() {
        return closed ? 0 : abi;
    }

    /** Last native error on this thread; "" when none or unavailable. */
    public String lastError() {
        if (closed) {
            return "";
        }
        try {
            MemorySegment p = (MemorySegment) lastErrorH.invokeExact();
            if (p == null || p.address() == 0) {
                return "";
            }
            MemorySegment msg = p.reinterpret(4096);
            int n = 0;
            while (n < 4096 && msg.get(ValueLayout.JAVA_BYTE, n) != 0) {
                n++;
            }
            return new String(msg.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE),
                StandardCharsets.UTF_8);
        }
        catch (Throwable t) {
            return "";
        }
    }

    /**
     * Last error kind on this thread (0 = none). Diagnostics only: returns 0 when the loaded
     * build does not export {@code gn_last_error_kind}.
     */
    public int lastErrorKind() {
        if (closed || lastErrorKindH == null) {
            return 0;
        }
        try {
            return (int) lastErrorKindH.invokeExact();
        }
        catch (Throwable t) {
            return 0;
        }
    }

    /** Releases the library binding (idempotent); every later call throws. */
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            libArena.close();
        }
        catch (Throwable t) {
            warn("arena close failed: " + t);
        }
    }

    /* ================= lifecycle ================= */

    /** Process-wide count of native downcalls made through this class. */
    public static long downcallCount() {
        return DOWNCALLS.get();
    }

    /**
     * Opens a manager over {@code sourcePathOrNull}; {@code null} means "no source file", in
     * which case the manager takes {@code requestedBufferSize} (ABI §6.1: with a source file
     * the native side ignores {@code requestedBufferSize} and uses the file's value, recon
     * §6.1/BM:211). {@code approxCacheSize} is the {@code int64_t} cache budget in bytes.
     * Returns the opaque manager handle; a zero handle is never returned.
     */
    public long open(String sourcePathOrNull, int requestedBufferSize, long approxCacheSize,
            int maxUndos) throws IOException {
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment source = sourcePathOrNull == null ? MemorySegment.NULL
                    : a.allocateFrom(Path.of(sourcePathOrNull).toAbsolutePath().toString());
            MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
            out.set(ValueLayout.JAVA_LONG, 0, 0L);
            check(i32(openH, source, requestedBufferSize, approxCacheSize, maxUndos, out),
                "gn_bmgr_open");
            long bm = out.get(ValueLayout.JAVA_LONG, 0);
            if (bm == 0L) {
                throw new IOException("gn_bmgr_open: native returned a null handle");
            }
            return bm;
        }
    }

    /** Closes the manager but keeps the handle alive for {@link #dispose} (ABI: dispose(false)). */
    public void close(long bm) throws IOException {
        call(closeH, "gn_bmgr_close", bm);
    }

    /** Releases the handle; idempotent like {@code gn_bfile_dispose}. */
    public void dispose(long bm) throws IOException {
        call(disposeH, "gn_bmgr_dispose", bm);
    }

    public int getBufferSize(long bm) throws IOException {
        return intOut(bufferSizeH, "gn_bmgr_get_buffer_size", bm);
    }

    public int getLockCount(long bm) throws IOException {
        return intOut(lockCountH, "gn_bmgr_get_lock_count", bm);
    }

    public boolean isCorrupted(long bm) throws IOException {
        return flagOut(isCorruptedH, "gn_bmgr_is_corrupted", bm);
    }

    public void setCorruptedState(long bm) throws IOException {
        call(setCorruptedStateH, "gn_bmgr_set_corrupted_state", bm);
    }

    /* ================= buffers ================= */

    /**
     * Reads block {@code id} into {@code dst}. Two-phase negotiation of the {@code gn_buf}
     * byte surface (see the comment on {@link #GN_BUF}): phase 1 passes
     * {@code data == NULL}/{@code data_len == 0} and learns the required length from the
     * returned {@code data_len}; phase 2 allocates that many bytes ({@code dst} when supplied,
     * else a fresh array) and calls again, so the bytes are copied straight into the caller's
     * array without an intermediate Java copy.
     * <p>
     * {@code dst} may be {@code null} to let the client allocate; the array actually used is
     * returned in the result, so the bytes are never silently dropped. A non-null {@code dst}
     * whose length differs from the negotiated size is rejected like
     * {@code NativeBufferBackend.get} ("Bad buffer size"), never truncated.
     */
    public BufferResult getBuffer(long bm, int id, byte[] dst) throws IOException {
        ensureOpen();
        BufPass probe = getBufferPass(bm, id, null, 0);
        int need = probe.len();
        if (probe.empty() || need <= 0) {
            // Empty block: no bytes exist, id is -1 and dirty is reported as returned.
            return new BufferResult(probe.id(), probe.empty(), probe.dirty(), new byte[0]);
        }
        byte[] target = dst != null ? dst : new byte[need];
        if (target.length != need) {
            throw new IllegalArgumentException(
                "Bad buffer size: " + target.length + ", expected " + need);
        }
        BufPass got = getBufferPass(bm, id, target, need);
        return new BufferResult(got.id(), got.empty(), got.dirty(), target);
    }

    /**
     * Creates a buffer holding {@code data}; {@code null} means an empty buffer (the Java
     * {@code BufferMgr.createBuffer} case with no bytes). The new buffer is dirty by
     * definition (BM:1015), so no dirty bit is passed. Returns the assigned native id.
     * <p>
     * Non-empty data goes through the same two-phase negotiation as {@link #getBuffer}: phase 1
     * learns the manager's buffer size, phase 2 carries the bytes; a mismatching length is an
     * {@link IllegalArgumentException}, never a partial write.
     */
    public int createBuffer(long bm, byte[] data) throws IOException {
        ensureOpen();
        if (data == null) {
            return createBufferPass(bm, null, 0, true).id();
        }
        BufPass probe = createBufferPass(bm, null, 0, false);
        int need = probe.len();
        if (probe.id() >= 0) {
            // Defensive: a probe must not allocate. Never leak a buffer created by mistake.
            throw new IOException("gn_bmgr_create_buffer: probe created buffer id " + probe.id());
        }
        if (data.length != need) {
            throw new IllegalArgumentException(
                "Bad buffer size: " + data.length + ", expected " + need);
        }
        BufPass created = createBufferPass(bm, data, need, false);
        return created.id();
    }

    /**
     * Releases (unlocks) buffer {@code id}. {@code dirty}/{@code empty} are explicit because a
     * bare byte array cannot express them: the facade branches on {@code buf.isDirty()}
     * (BM:1034). {@code data} may be null only when {@code empty}.
     */
    public void releaseBuffer(long bm, int id, byte[] data, boolean dirty, boolean empty)
            throws IOException {
        ensureOpen();
        if (!empty && data == null) {
            throw new IllegalArgumentException("data is null for a non-empty buffer");
        }
        try (Arena a = Arena.ofConfined()) {
            int len = data == null ? 0 : data.length;
            MemorySegment block = data == null ? MemorySegment.NULL : a.allocate(len);
            if (data != null && len > 0) {
                MemorySegment.copy(data, 0, block, ValueLayout.JAVA_BYTE, 0, len);
            }
            MemorySegment buf = a.allocate(GN_BUF);
            buf.set(ValueLayout.JAVA_INT, O_ID, id);
            buf.set(ValueLayout.JAVA_BYTE, O_EMPTY, (byte) (empty ? 1 : 0));
            buf.set(ValueLayout.JAVA_BYTE, O_DIRTY, (byte) (dirty ? 1 : 0));
            buf.set(ValueLayout.ADDRESS, O_DATA, block);
            buf.set(ValueLayout.JAVA_INT, O_LEN, len);
            check(i32(releaseBufferH, bm, id, buf, (byte) (dirty ? 1 : 0), (byte) (empty ? 1 : 0)),
                "gn_bmgr_release_buffer");
        }
    }

    public void deleteBuffer(long bm, int id) throws IOException {
        call(deleteBufferH, "gn_bmgr_delete_buffer", bm, id);
    }

    public int getAllocatedCount(long bm) throws IOException {
        return intOut(allocatedCountH, "gn_bmgr_get_allocated_count", bm);
    }

    public int getFreeCount(long bm) throws IOException {
        return intOut(freeCountH, "gn_bmgr_get_free_count", bm);
    }

    /* ================= transactions ================= */

    public boolean atCheckpoint(long bm) throws IOException {
        return flagOut(atCheckpointH, "gn_bmgr_at_checkpoint", bm);
    }

    public boolean checkpoint(long bm) throws IOException {
        return flagOut(checkpointH, "gn_bmgr_checkpoint", bm);
    }

    /** {@code redoable} mirrors {@code BufferMgr.undo(boolean)}: non-redoable undo discards. */
    public boolean undo(long bm, boolean redoable) throws IOException {
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(ValueLayout.JAVA_BYTE);
            out.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
            check(i32(undoH, bm, (byte) (redoable ? 1 : 0), out), "gn_bmgr_undo");
            return out.get(ValueLayout.JAVA_BYTE, 0) != 0;
        }
    }

    public boolean redo(long bm) throws IOException {
        return flagOut(redoH, "gn_bmgr_redo", bm);
    }

    public void clearCheckpoints(long bm) throws IOException {
        call(clearCheckpointsH, "gn_bmgr_clear_checkpoints", bm);
    }

    /**
     * Sets {@code maxCheckpoints}. {@link #getMaxUndos} returns the stored value verbatim,
     * including the +1 semantics of BM:597-598, so the
     * {@code DBHandle.setMaxUndos/getMaxUndos} round trip closes.
     */
    public void setMaxUndos(long bm, int maxUndos) throws IOException {
        call(setMaxUndosH, "gn_bmgr_set_max_undos", bm, maxUndos);
    }

    public int getMaxUndos(long bm) throws IOException {
        return intOut(getMaxUndosH, "gn_bmgr_get_max_undos", bm);
    }

    public boolean hasUndo(long bm) throws IOException {
        return flagOut(hasUndoH, "gn_bmgr_has_undo", bm);
    }

    public boolean hasRedo(long bm) throws IOException {
        return flagOut(hasRedoH, "gn_bmgr_has_redo", bm);
    }

    public int getUndoCount(long bm) throws IOException {
        return intOut(undoCountH, "gn_bmgr_get_undo_count", bm);
    }

    public int getRedoCount(long bm) throws IOException {
        return intOut(redoCountH, "gn_bmgr_get_redo_count", bm);
    }

    public long getModCount(long bm) throws IOException {
        return longOut(modCountH, "gn_bmgr_get_mod_count", bm);
    }

    public boolean isChanged(long bm) throws IOException {
        return flagOut(isChangedH, "gn_bmgr_is_changed", bm);
    }

    public boolean modifiedSinceSnapshot(long bm) throws IOException {
        return flagOut(modifiedSinceSnapshotH, "gn_bmgr_modified_since_snapshot", bm);
    }

    /* ================= statistics / diagnostics ================= */

    public CacheStats getCacheStats(long bm) throws IOException {
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment hits = a.allocate(ValueLayout.JAVA_LONG);
            MemorySegment misses = a.allocate(ValueLayout.JAVA_LONG);
            MemorySegment lowWater = a.allocate(ValueLayout.JAVA_INT);
            MemorySegment cacheSize = a.allocate(ValueLayout.JAVA_INT);
            MemorySegment onHand = a.allocate(ValueLayout.JAVA_INT);
            hits.set(ValueLayout.JAVA_LONG, 0, 0L);
            misses.set(ValueLayout.JAVA_LONG, 0, 0L);
            lowWater.set(ValueLayout.JAVA_INT, 0, 0);
            cacheSize.set(ValueLayout.JAVA_INT, 0, 0);
            onHand.set(ValueLayout.JAVA_INT, 0, 0);
            check(i32(cacheStatsH, bm, hits, misses, lowWater, cacheSize, onHand),
                "gn_bmgr_get_cache_stats");
            return new CacheStats(hits.get(ValueLayout.JAVA_LONG, 0),
                misses.get(ValueLayout.JAVA_LONG, 0), lowWater.get(ValueLayout.JAVA_INT, 0),
                cacheSize.get(ValueLayout.JAVA_INT, 0), onHand.get(ValueLayout.JAVA_INT, 0));
        }
    }

    /**
     * Status text, using the same two-phase string negotiation as
     * {@code gn_bfile_get_param_names}: the first call may return {@code GN_E_ILLEGAL_ARG}
     * with the required byte count in {@code out_len}; the buffer then grows and the call is
     * retried. Bounded by {@link #MAX_TEXT_BYTES} so a bogus length cannot allocate wildly.
     */
    public String getStatusInfo(long bm) throws IOException {
        ensureOpen();
        int cap = 256;
        for (int attempt = 0; attempt < 8; attempt++) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment buf = a.allocate(cap);
                MemorySegment outLen = a.allocate(ValueLayout.JAVA_INT);
                outLen.set(ValueLayout.JAVA_INT, 0, 0);
                int rc = i32(statusInfoH, bm, buf, cap, outLen);
                long needed = Integer.toUnsignedLong(outLen.get(ValueLayout.JAVA_INT, 0));
                if (needed > cap) {
                    if (needed > MAX_TEXT_BYTES) {
                        throw new IOException("gn_bmgr_get_status_info: " + needed
                            + " bytes exceeds the " + MAX_TEXT_BYTES + " byte limit");
                    }
                    cap = (int) needed;
                    continue; // too small: grow and retry
                }
                if (rc == GN_OK) {
                    int n = (int) Math.min(needed, cap);
                    return new String(buf.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE),
                        StandardCharsets.UTF_8);
                }
                check(rc, "gn_bmgr_get_status_info");
                return "";
            }
        }
        throw new IOException("gn_bmgr_get_status_info: size negotiation failed");
    }

    public void resetCacheStats(long bm) throws IOException {
        call(resetCacheStatsH, "gn_bmgr_reset_cache_stats", bm);
    }

    /** Process-wide: removes stale {@code ghidra*.cache} files; no handle required. */
    public void cleanupOldCacheFiles() throws IOException {
        ensureOpen();
        check(i32(cleanupOldCacheFilesH), "gn_bmgr_cleanup_old_cache_files");
    }

    /* ================= save ================= */

    public boolean canSave(long bm) throws IOException {
        return flagOut(canSaveH, "gn_bmgr_can_save", bm);
    }

    /**
     * Saves the manager's state through its (native-side) save file. {@code comment} may be
     * null. The monitor, when non-null and not {@link TaskMonitor#DUMMY}, is bridged as a
     * {@code gn_monitor} whose callback runs on this thread and reports cancellation; the
     * native side then fails with {@code GN_E_CANCELLED}, which {@link #check} turns into an
     * {@link IOException}. Passing null/DUMMY passes a NULL monitor, i.e. no cancellation check.
     */
    public void save(long bm, String comment, TaskMonitor monitor) throws IOException {
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment c = comment == null ? MemorySegment.NULL : a.allocateFrom(comment);
            MemorySegment mon = monitorOrNull(a, monitor);
            CALL_MONITOR.set(monitor);
            try {
                check(i32(saveH, bm, c, mon), "gn_bmgr_save");
            }
            finally {
                CALL_MONITOR.remove();
            }
        }
    }

    /**
     * Saves into {@code outFileHandle}, which must be an already opened file-layer handle
     * ({@code gn_bfile_open}/{@code gn_bfile_create}). {@code associate} mirrors
     * {@code BufferMgr.saveAs(..., associateWithNewFile, ...)}: when true the manager adopts
     * the output file and rebaselines (BM:1951-1953). The monitor rules match {@link #save}.
     */
    public void saveAs(long bm, long outFileHandle, boolean associate, TaskMonitor monitor)
            throws IOException {
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment mon = monitorOrNull(a, monitor);
            CALL_MONITOR.set(monitor);
            try {
                check(i32(saveAsH, bm, outFileHandle, (byte) (associate ? 1 : 0), mon),
                    "gn_bmgr_save_as");
            }
            finally {
                CALL_MONITOR.remove();
            }
        }
    }

    /* ================= internals ================= */

    private static MemorySegment monitorOrNull(Arena a, TaskMonitor monitor) {
        if (monitor == null || monitor == TaskMonitor.DUMMY) {
            return MemorySegment.NULL;
        }
        MethodHandle stub = CANCEL_STUB;
        if (stub == null) {
            throw new IllegalStateException(
                "cancel callback upcall stub is unavailable in this JVM; "
                    + "cannot honour a non-dummy monitor");
        }
        MemorySegment fn = Linker.nativeLinker().upcallStub(stub, CANCEL_DESC, a);
        MemorySegment mon = a.allocate(GN_MONITOR);
        mon.set(ValueLayout.ADDRESS, O_MON_FN, fn);
        mon.set(ValueLayout.ADDRESS, O_MON_CTX, MemorySegment.NULL);
        return mon;
    }

    /** One {@code gn_bmgr_get_buffer} round-trip; {@code data == null} is the probe pass. */
    private BufPass getBufferPass(long bm, int id, byte[] data, int len) throws IOException {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment block = data == null ? MemorySegment.NULL : a.allocate(len);
            if (data != null && len > 0) {
                MemorySegment.copy(data, 0, block, ValueLayout.JAVA_BYTE, 0, len);
            }
            MemorySegment buf = a.allocate(GN_BUF);
            buf.set(ValueLayout.JAVA_INT, O_ID, id);
            buf.set(ValueLayout.JAVA_BYTE, O_EMPTY, (byte) 0);
            buf.set(ValueLayout.JAVA_BYTE, O_DIRTY, (byte) 0);
            buf.set(ValueLayout.ADDRESS, O_DATA, block);
            buf.set(ValueLayout.JAVA_INT, O_LEN, len);
            MemorySegment outId = a.allocate(ValueLayout.JAVA_INT);
            MemorySegment outEmpty = a.allocate(ValueLayout.JAVA_BYTE);
            MemorySegment outDirty = a.allocate(ValueLayout.JAVA_BYTE);
            outId.set(ValueLayout.JAVA_INT, 0, -1);
            outEmpty.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
            outDirty.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
            check(i32(getBufferH, bm, id, buf, outId, outEmpty, outDirty), "gn_bmgr_get_buffer");
            boolean empty = outEmpty.get(ValueLayout.JAVA_BYTE, 0) != 0;
            if (data != null && !empty && len > 0) {
                MemorySegment.copy(block, ValueLayout.JAVA_BYTE, 0, data, 0, len);
            }
            /* The ABI reports the resolved id in out_id; a probe pass may leave it unset (-1),
             * in which case the id already in the struct is the requested one. Taking the
             * non-negative of the two never silently yields -1 for a real buffer. */
            int reportedId = outId.get(ValueLayout.JAVA_INT, 0);
            int id2 = reportedId >= 0 ? reportedId : buf.get(ValueLayout.JAVA_INT, O_ID);
            return new BufPass(id2, empty, outDirty.get(ValueLayout.JAVA_BYTE, 0) != 0,
                buf.get(ValueLayout.JAVA_INT, O_LEN));
        }
    }

    /** One {@code gn_bmgr_create_buffer} round-trip; {@code data == null} is the probe pass. */
    private BufPass createBufferPass(long bm, byte[] data, int len, boolean empty)
            throws IOException {
        try (Arena a = Arena.ofConfined()) {
            MemorySegment block = data == null ? MemorySegment.NULL : a.allocate(len);
            if (data != null && len > 0) {
                MemorySegment.copy(data, 0, block, ValueLayout.JAVA_BYTE, 0, len);
            }
            MemorySegment buf = a.allocate(GN_BUF);
            buf.set(ValueLayout.JAVA_INT, O_ID, -1);
            buf.set(ValueLayout.JAVA_BYTE, O_EMPTY, (byte) (empty ? 1 : 0));
            buf.set(ValueLayout.JAVA_BYTE, O_DIRTY, (byte) 0);
            buf.set(ValueLayout.ADDRESS, O_DATA, block);
            buf.set(ValueLayout.JAVA_INT, O_LEN, len);
            MemorySegment outId = a.allocate(ValueLayout.JAVA_INT);
            outId.set(ValueLayout.JAVA_INT, 0, -1);
            check(i32(createBufferH, bm, buf, outId), "gn_bmgr_create_buffer");
            /* out_id is the ABI's id channel; the struct field is the fallback when a probe
             * pass legitimately leaves out_id at -1. */
            int reportedId = outId.get(ValueLayout.JAVA_INT, 0);
            int id = reportedId >= 0 ? reportedId : buf.get(ValueLayout.JAVA_INT, O_ID);
            return new BufPass(id, empty, false, buf.get(ValueLayout.JAVA_INT, O_LEN));
        }
    }

    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException("native buffer-manager backend is closed");
        }
        if (abi == 0) {
            throw new IllegalStateException("native buffer-manager backend is not available");
        }
    }

    /* invokeWithArguments keeps the ~37 handles readable; boxing is irrelevant while this is
     * scaffolding. The call counter lives here so every counted path is a real downcall. */
    private int i32(MethodHandle h, Object... args) {
        DOWNCALLS.incrementAndGet();
        try {
            return (int) h.invokeWithArguments(args);
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** Command export: no out-parameter, status only. */
    private void call(MethodHandle h, String what, Object... args) throws IOException {
        ensureOpen();
        check(i32(h, args), what);
    }

    private int intOut(MethodHandle h, String what, long bm) throws IOException {
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(ValueLayout.JAVA_INT);
            out.set(ValueLayout.JAVA_INT, 0, 0);
            check(i32(h, bm, out), what);
            return out.get(ValueLayout.JAVA_INT, 0);
        }
    }

    private long longOut(MethodHandle h, String what, long bm) throws IOException {
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
            out.set(ValueLayout.JAVA_LONG, 0, 0L);
            check(i32(h, bm, out), what);
            return out.get(ValueLayout.JAVA_LONG, 0);
        }
    }

    private boolean flagOut(MethodHandle h, String what, long bm) throws IOException {
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(ValueLayout.JAVA_BYTE);
            out.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
            check(i32(h, bm, out), what);
            return out.get(ValueLayout.JAVA_BYTE, 0) != 0;
        }
    }

    /**
     * Maps any non-{@code GN_OK} status to {@code IOException(what + ": " + lastError())},
     * mirroring {@code NativeBufferBackend.check(int)} with the export name added so a failure
     * names the call and the native message, never just a bare code.
     * <p>
     * {@code GN_E_ILLEGAL_STATE} (-7) is deliberately <b>not</b> special-cased into a different
     * exception type: recon §3.5 maps it onto {@code IllegalStateException}/
     * {@code UnsupportedOperationException}/{@code AssertException}, and the Java facade is
     * expected to branch on that status itself (e.g. {@code hasUndo()} before {@code undo()},
     * {@code canSave()} before {@code save()}) and return its own value. Reaching this method
     * with -7 therefore means a caller did not branch; the status still becomes an
     * {@link IOException} carrying the native text, so the condition is never swallowed.
     */
    private void check(int status, String what) throws IOException {
        if (status == GN_OK) {
            return;
        }
        String msg = lastError();
        if (msg == null || msg.isEmpty()) {
            // lastError() is empty only when the DLL left no text; never report a bare number.
            msg = "native error " + status + " (" + codeName(status) + ")";
        }
        throw new IOException(what + ": " + msg);
    }

    /** Symbolic name of a status code, for the fallback message above. */
    private static String codeName(int status) {
        return switch (status) {
            case GN_E_IO -> "GN_E_IO";
            case GN_E_EOF -> "GN_E_EOF";
            case GN_E_CLOSED -> "GN_E_CLOSED";
            case GN_E_ILLEGAL_ARG -> "GN_E_ILLEGAL_ARG";
            case GN_E_NO_SUCH_ELEMENT -> "GN_E_NO_SUCH_ELEMENT";
            case GN_E_CANCELLED -> "GN_E_CANCELLED";
            case GN_E_ILLEGAL_STATE -> "GN_E_ILLEGAL_STATE";
            case GN_E_FILE_NOT_FOUND -> "GN_E_FILE_NOT_FOUND";
            case GN_E_BAD_HANDLE -> "GN_E_BAD_HANDLE";
            case GN_E_INTERNAL -> "GN_E_INTERNAL";
            case GN_E_ABI -> "GN_E_ABI";
            default -> "status " + status;
        };
    }
}