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

import db.NativeAllocCounters;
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
 * <li>Byte surfaces travel through {@code gn_buf} with a mandatory caller-allocated plane:
 * the header (:267-274) and {@code ffi_bmgr.rs} require {@code data != NULL} and
 * {@code data_len == gn_bmgr_get_buffer_size()} for get/create/release, and reject anything
 * else with {@code GN_E_ILLEGAL_ARG} ("null out pointer" / "Bad buffer size"). There is no
 * NULL-probe pass on the buffer exports; the only two-phase negotiation left is the
 * {@code gn_bmgr_get_status_info} string. See {@link #getBuffer} and the {@link #GN_BUF}
 * layout.</li>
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
    /** Data-path downcalls by live handle; lifecycle and property probes are excluded. */
    private static final java.util.concurrent.ConcurrentHashMap<Long, java.util.concurrent.atomic.AtomicLong> HANDLE_CALLS =
        new java.util.concurrent.ConcurrentHashMap<>();
    /**
     * Counter for the one handle this loader opened. {@link #HANDLE_CALLS} stays the source
     * of truth, but a map lookup on every data-path call cost 2.8% of whole-machine CPU
     * (attribution 2026-12-10); the hot handle is cached here instead.
     */
    private static final class HandleCounter {
        final long bm;
        final java.util.concurrent.atomic.AtomicLong calls =
            new java.util.concurrent.atomic.AtomicLong();

        HandleCounter(long bm) {
            this.bm = bm;
        }
    }

    private volatile HandleCounter hotHandle;
    /** Every handle this loader opened; resolution by scan keeps {@code long} keys out of
     * a boxed map on the data path. */
    private volatile HandleCounter[] counters = new HandleCounter[0];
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
     * Frozen plane rule (header :267-274, ffi_bmgr.rs:410-421, :452-459, :489-496): the
     * caller allocates inout.data with data_len == gn_bmgr_get_buffer_size(), and the manager
     * copies bytes into or out of that plane. data == NULL or any other length is
     * GN_E_ILLEGAL_ARG ("null out pointer" / "Bad buffer size"); there is no length-probe
     * call on these exports, so the plane size always comes from getBufferSize(bm).
     * gn_bmgr_create_buffer's plane is a pure out-copy of the new buffer's current bytes
     * (dirty == 1 is set natively), so persisting caller bytes is a get/create followed by a
     * release with dirty == 1, never a create with data in the plane.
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
    /* L1′ step 3 transaction pins. */
    private final MethodHandle setPinLimitH, unpinAllH;
    private final MethodHandle getBufferH, createBufferH, releaseBufferH, deleteBufferH;
    /* Zero-copy page views (see PinnedPage). */
    private final MethodHandle pinBufferH, unpinBufferH, createBufferViewH;
    private final MethodHandle allocatedCountH, freeCountH, indexCountH;
    private final MethodHandle atCheckpointH, checkpointH, undoH, redoH, clearCheckpointsH;
    private final MethodHandle setMaxUndosH, getMaxUndosH, hasUndoH, hasRedoH;
    private final MethodHandle undoCountH, redoCountH, modCountH, isChangedH;
    private final MethodHandle modifiedSinceSnapshotH, resetModifiedSinceSnapshotH;
    private final MethodHandle cacheStatsH, statusInfoH, resetCacheStatsH, cleanupOldCacheFilesH;
    private final MethodHandle canSaveH, saveH, saveAsH, getFreeIndexesH;
    /** Optional binding: {@code gn_last_error_kind}, diagnostics only (see {@link #lastErrorKind()}). */
    private final MethodHandle lastErrorKindH;

    /*
     * O3: buffer size per open handle. The size is fixed for a manager's lifetime, so it is
     * queried once (at open) and cached; the get/create/release hot paths must never spend a
     * downcall on it. Interleaved {handle, size} pairs behind a single volatile read, so a
     * read never needs a lock and never sees a half-updated entry. A handle that is absent
     * here (closed, disposed, or foreign) still goes to the native export, which is what
     * keeps GN_E_CLOSED / GN_E_BAD_HANDLE surfacing exactly as before.
     */
    private volatile long[] handleSizes = new long[0];
    private final Object handleSizesLock = new Object();

    /*
     * O2: per-thread reusable native scratch. The old code allocated a confined Arena plus a
     * fresh 4 KB (up to 64 KB) segment on every get/create/release, which is one allocation
     * storm per analysis pass. A ThreadLocal gives every thread its own arena and plane, so
     * concurrent analysis pools never share a mutable segment (G8); the arena is never closed
     * explicitly because a confined arena may only be closed by its owner thread - it is
     * released with the thread (the ThreadLocal entry dies with the Thread, taking the arena
     * to its Cleaner).
     */
    private final ThreadLocal<Scratch> scratch = ThreadLocal.withInitial(Scratch::new);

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
        this.setPinLimitH = bind(linker, lib, "gn_bmgr_set_pin_limit",
            FunctionDescriptor.of(i32, i64, i32));
        this.unpinAllH = bind(linker, lib, "gn_bmgr_unpin_all",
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
        /* Zero-copy page views: pin a page, edit it in place, unpin (optionally copying back). */
        this.pinBufferH = bind(linker, lib, "gn_bmgr_pin_buffer",
            FunctionDescriptor.of(i32, i64, i32, ptr, ptr, ptr));
        this.unpinBufferH = bind(linker, lib, "gn_bmgr_unpin_buffer",
            FunctionDescriptor.of(i32, i64, i32, u8, ptr, u8, u8));
        this.createBufferViewH = bind(linker, lib, "gn_bmgr_create_buffer_view",
            FunctionDescriptor.of(i32, i64, ptr, ptr, ptr));
        this.indexCountH = bind(linker, lib, "gn_bmgr_get_index_count",
            FunctionDescriptor.of(i32, i64, ptr));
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
        this.resetModifiedSinceSnapshotH = bind(linker, lib,
            "gn_bmgr_reset_modified_since_snapshot", FunctionDescriptor.of(i32, i64));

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
            FunctionDescriptor.of(i32, i64, ptr, ptr));
        this.getFreeIndexesH = bind(linker, lib, "gn_bmgr_get_free_indexes",
            FunctionDescriptor.of(i32, i64, ptr, i32, ptr));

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
     * Resolution order, same as {@link NativeBufferBackend}: this feature's path
     * override, then the override shared with the file layer (an explicit override
     * must not be shadowed by an installed copy), then {@link Application#getOSFile}
     * (module build/os dirs), then a copy already mapped into the process (loader
     * lookup). The build-id check is not delegated to {@code NativeKernelLoader}:
     * that loader's helpers are private and its gate is
     * {@code ghidra.native.kernel.enabled}, independent of this feature's gate. The
     * same resource, key and SHA-256 rule are reused instead, so a DLL accepted by
     * one loader is accepted by the other.
     */
    private static File locateDll() {
        // The explicit property wins so a test or a developer override cannot be
        // shadowed by an installed copy found through the module registry.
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
            File f = Application.getOSFile(DLL_NAME);
            if (f != null && f.isFile()) {
                return f;
            }
        }
        catch (Throwable t) {
            // module registry unavailable (e.g. app not initialized) — fall through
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
        handleSizes = new long[0]; // no cached size may outlive the binding that produced it
        try {
            libArena.close();
        }
        catch (Throwable t) {
            warn("arena close failed: " + t);
        }
    }

    /* ================= lifecycle ================= */

    /** Actual data-path FFI calls for this handle; zero for an open-only handle. */
    public long handleCalls(long bm) {
        java.util.concurrent.atomic.AtomicLong count = HANDLE_CALLS.get(bm);
        return count == null ? 0 : count.get();
    }

    private void countHandleCall(long bm) {
        HandleCounter hot = hotHandle;
        if (hot != null && hot.bm == bm) {
            hot.calls.incrementAndGet();
            return;
        }
        HandleCounter[] live = counters;
        for (HandleCounter counter : live) {
            if (counter.bm == bm) {
                counter.calls.incrementAndGet();
                return;
            }
        }
        java.util.concurrent.atomic.AtomicLong count = HANDLE_CALLS.get(bm);
        if (count != null) {
            count.incrementAndGet();
        }
    }

    private synchronized void addCounter(HandleCounter counter) {
        HandleCounter[] live = counters;
        HandleCounter[] next = new HandleCounter[live.length + 1];
        System.arraycopy(live, 0, next, 0, live.length);
        next[live.length] = counter;
        counters = next;
    }

    private synchronized void dropCounter(long bm) {
        HandleCounter[] live = counters;
        HandleCounter[] next = new HandleCounter[Math.max(0, live.length - 1)];
        int out = 0;
        for (HandleCounter counter : live) {
            if (counter.bm != bm) {
                if (out < next.length) {
                    next[out++] = counter;
                }
            }
        }
        counters = out == next.length ? next : java.util.Arrays.copyOf(next, out);
    }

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
            /* O3: the one size query this handle ever needs. Every later get/create/release
             * reads the cache instead of spending a downcall (and a 4 KB round trip) on a
             * value that cannot change for the life of the manager. A failure here releases
             * the handle rather than leaking it, because the caller only sees the throw. */
            try {
                cacheBufferSize(bm, intOut(bufferSizeH, "gn_bmgr_get_buffer_size", bm));
            }
            catch (IOException e) {
                try {
                    dispose(bm);
                }
                catch (Throwable ignored) {
                    // already failing; the original error is the one that matters
                }
                throw e;
            }
            HandleCounter counter = new HandleCounter(bm);
            HANDLE_CALLS.put(bm, counter.calls);
            addCounter(counter);
            hotHandle = counter;
            return bm;
        }
    }

    /** Closes the manager but keeps the handle alive for {@link #dispose} (ABI: dispose(false)). */
    public void close(long bm) throws IOException {
        call1(closeH, "gn_bmgr_close", bm);
        /* A closed manager rejects every later export with GN_E_CLOSED, so a cached size must
         * not answer for it any more; dropping the entry restores that error path. */
        forgetBufferSize(bm);
    }

    /** Releases the handle; idempotent like {@code gn_bfile_dispose}. */
    public void dispose(long bm) throws IOException {
        try {
            call1(disposeH, "gn_bmgr_dispose", bm);
        }
        finally {
            forgetBufferSize(bm);
            HANDLE_CALLS.remove(bm);
            dropCounter(bm);
            HandleCounter hot = hotHandle;
            if (hot != null && hot.bm == bm) {
                hotHandle = null;
            }
        }
    }

    /**
     * The manager's buffer size (O3: served from the cache that {@link #open} fills, never a
     * downcall on the hot path). A handle this backend has no size for - closed, disposed, or
     * foreign - still goes to the export, so {@code GN_E_CLOSED} / {@code GN_E_BAD_HANDLE}
     * keep surfacing exactly as before.
     */
    public int getBufferSize(long bm) throws IOException {
        return bufferSize(bm);
    }

    /**
     * Re-reads the buffer size from the native side and refreshes the cache with it. Only
     * needed when a caller genuinely distrusts the cached value: the size is fixed for a
     * manager's lifetime, so nothing on the hot path calls this.
     */
    public int refreshBufferSize(long bm) throws IOException {
        ensureOpen();
        int size = intOut(bufferSizeH, "gn_bmgr_get_buffer_size", bm);
        cacheBufferSize(bm, size);
        return size;
    }

    public int getLockCount(long bm) throws IOException {
        return intOut(lockCountH, "gn_bmgr_get_lock_count", bm);
    }

        public boolean isCorrupted(long bm) throws IOException {
        return flagOut(isCorruptedH, "gn_bmgr_is_corrupted", bm);
    }

    public void setCorruptedState(long bm) throws IOException {
        call1(setCorruptedStateH, "gn_bmgr_set_corrupted_state", bm);
    }

    /**
     * L1′ step 3: enable transaction page pinning with at most {@code limit}
     * pages; {@code 0} disables and releases every pin.
     */
    public void setPinLimit(long bm, int limit) throws IOException {
        call2(setPinLimitH, "gn_bmgr_set_pin_limit", bm, limit);
    }

    /** Release every transaction pin now. */
    public void unpinAll(long bm) throws IOException {
        call1(unpinAllH, "gn_bmgr_unpin_all", bm);
    }

    /* ================= buffers ================= */

    /**
     * Reads block {@code id} into {@code dst}. {@code dst} must be a caller-allocated plane of
     * {@code getBufferSize(bm)} bytes: the frozen ABI requires {@code data != NULL} and
     * {@code data_len == gn_bmgr_get_buffer_size()} and rejects anything else with
     * {@code GN_E_ILLEGAL_ARG} (header :267-274, ffi_bmgr.rs:410-421). There is therefore no
     * length-probe pass here, and {@code dst == null} is a caller error, not "allocate for
     * me". The bytes are copied straight into {@code dst} without an intermediate Java copy.
     * <p>
     * A non-null {@code dst} whose length differs from the manager's buffer size is rejected
     * like {@code NativeBufferBackend.get} ("Bad buffer size"), never truncated.
     * {@code empty} in the result mirrors {@code out_empty}; the returned data array is empty
     * exactly when {@code empty} is set, so the bytes are never silently dropped.
     */
    public BufferResult getBuffer(long bm, int id, byte[] dst) throws IOException {
        ensureOpen();
        int bs = bufferSize(bm);
        if (dst == null) {
            throw new IllegalArgumentException("dst is null: gn_bmgr_get_buffer needs a "
                + "caller-supplied " + bs + "-byte plane");
        }
        if (dst.length != bs) {
            throw new IllegalArgumentException(
                "Bad buffer size: " + dst.length + ", expected " + bs);
        }
        BufPass got = getBufferPass(bm, id, dst, bs);
        return new BufferResult(got.id(), got.empty(), got.dirty(),
            got.empty() ? new byte[0] : dst);
    }

    /**
     * Creates a buffer and leaves {@code data} in it; {@code null} means an empty buffer (the
     * Java {@code BufferMgr.createBuffer} case with no bytes). The new buffer is dirty by
     * definition (BM:1015). Returns the assigned native id.
     * <p>
     * The create export copies the new buffer's <em>current</em> bytes out into the plane and
     * ignores whatever the plane held (ffi_bmgr.rs:452-466), so caller bytes cannot travel on
     * the create call itself. They are persisted by the release that follows with
     * {@code dirty == 1}, which is exactly the {@code createBuffer}/{@code releaseBuffer}
     * pair the Java {@code BufferMgr} performs (BM:996-1040); the returned buffer is therefore
     * unlocked and its bytes are readable through {@link #getBuffer}. A {@code data} length
     * other than the manager's buffer size is an {@link IllegalArgumentException}, never a
     * partial write.
     * <p>
     * An empty create ({@code data == null}) leaves the buffer <em>locked</em>, mirroring
     * {@code BufferMgr.createBuffer()}: the caller finishes it with
     * {@link #releaseBuffer}({@code bm, id, null, false, true}), which is the only way to tag
     * it empty on the native side.
     */
    public int createBuffer(long bm, byte[] data) throws IOException {
        ensureOpen();
        int bs = bufferSize(bm);
        if (data != null && data.length != bs) {
            throw new IllegalArgumentException(
                "Bad buffer size: " + data.length + ", expected " + bs);
        }
        /* data == null: an empty buffer still needs a full-size plane (the export
         * unconditionally copies the new buffer's bytes out into it), and empty == 1 tells
         * the caller's intent to the Java layer below (the native create sets dirty itself).
         * O2: that plane is the thread's reusable scratch, not a fresh zeroed array - the
         * export is an out-copy, so whatever the plane held is overwritten and unobservable. */
        int id = createBufferPass(bm, bs, data == null).id();
        if (data != null) {
            // Persist the caller's bytes: the create export is an out-copy only. This also
            // unlocks the buffer, so a later getBuffer locks it like any other read.
            releaseBuffer(bm, id, data, true, false);
        }
        return id;
    }

    /**
     * Releases (unlocks) buffer {@code id}. {@code dirty}/{@code empty} are explicit because a
     * bare byte array cannot express them: the facade branches on {@code buf.isDirty()}
     * (BM:1034). {@code data} may be null only when {@code empty}.
     * <p>
     * The plane is mandatory even for an empty buffer: the ABI rejects {@code data == NULL}
     * and any length other than the manager's buffer size with {@code GN_E_ILLEGAL_ARG}
     * (ffi_bmgr.rs:489-496). An empty release therefore sends a zero-filled full-size plane,
     * which is what the native side checks and then discards in favour of the {@code empty}
     * flag.
     */
    public void releaseBuffer(long bm, int id, byte[] data, boolean dirty, boolean empty)
            throws IOException {
        ensureOpen();
        if (!empty && data == null) {
            throw new IllegalArgumentException("data is null for a non-empty buffer");
        }
        int bs = bufferSize(bm);
        if (data != null && data.length != bs) {
            throw new IllegalArgumentException(
                "Bad buffer size: " + data.length + ", expected " + bs);
        }
        /* O2: one reusable per-thread plane instead of a fresh Arena plus a 4 KB segment per
         * release. This export is the only one that READS the plane in (ffi_bmgr.rs:514), so
         * the content still matters here: caller bytes are copied in, and the empty case is
         * zeroed because that is exactly what the old fresh allocation sent. */
        Scratch s = scratch();
        MemorySegment block = s.dataAtLeast(bs);
        if (bs > 0) {
            if (data != null) {
                MemorySegment.copy(data, 0, block, ValueLayout.JAVA_BYTE, 0, bs);
            }
            else {
                block.asSlice(0, bs).fill((byte) 0);
            }
        }
        MemorySegment buf = s.buf;
        buf.set(ValueLayout.JAVA_INT, O_ID, id);
        buf.set(ValueLayout.JAVA_BYTE, O_EMPTY, (byte) (empty ? 1 : 0));
        buf.set(ValueLayout.JAVA_BYTE, O_DIRTY, (byte) (dirty ? 1 : 0));
        buf.set(ValueLayout.ADDRESS, O_DATA, block);
        buf.set(ValueLayout.JAVA_INT, O_LEN, bs);
        check(callReleaseBuffer(bm, id, buf, dirty, empty), "gn_bmgr_release_buffer");
    }

    /**
     * A page pinned for in-place access. {@code segment} is the page's own memory inside the
     * native cache: Java reads and writes it directly, with no copy, until the matching
     * {@link #unpinBuffer}. The segment is a reinterpreted view of the native pointer and must
     * not outlive that unpin - the page can be evicted, and the pointer reused, as soon as it
     * is released.
     *
     * @param id the buffer id (the page's id, or the id assigned by a create)
     * @param segment the page bytes, {@code len} long, in native memory
     * @param empty true if the page is an empty buffer ({@code out_empty} set)
     */
    public record PinnedPage(int id, MemorySegment segment, boolean empty) {
    }

    /**
     * Pins page {@code id} and hands back its memory for zero-copy access. The page stays
     * locked in the native cache until {@link #unpinBuffer}; nothing is copied on this call.
     * <p>
     * A null pointer or a non-positive length is the ABI's way of saying the id is not a valid
     * buffer (the old {@code gn_bmgr_get_buffer} reported the same condition through
     * {@code out_empty}), so it becomes {@code IOException("Invalid buffer: " + id)} exactly as
     * the copied path did.
     *
     * @param bm open manager handle
     * @param id buffer id to pin
     * @return the pinned page
     * @throws IOException if the native call fails or the id is not a valid buffer
     */
    public PinnedPage pinBuffer(long bm, int id) throws IOException {
        ensureOpen();
        Scratch s = scratch();
        s.outPtr.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
        s.outLen.set(ValueLayout.JAVA_INT, 0, 0);
        s.outEmpty.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
        check(callPinBuffer(bm, id, s.outPtr, s.outLen, s.outEmpty), "gn_bmgr_pin_buffer");
        MemorySegment addr = s.outPtr.get(ValueLayout.ADDRESS, 0);
        int len = s.outLen.get(ValueLayout.JAVA_INT, 0);
        if (addr == null || addr.address() == 0 || len <= 0) {
            throw new IOException("Invalid buffer: " + id);
        }
        boolean empty = s.outEmpty.get(ValueLayout.JAVA_BYTE, 0) != 0;
        NativeAllocCounters.countSegmentView();
        return new PinnedPage(id, addr.reinterpret(len), empty);
    }

    /**
     * Allocates a buffer and pins it, so its initial bytes can be written in place with no
     * copy. The returned page is dirty by definition and stays locked until
     * {@link #unpinBuffer}.
     *
     * @param bm open manager handle
     * @return the new, pinned page
     * @throws IOException if the native call fails or the create reports no buffer
     */
    public PinnedPage createBufferView(long bm) throws IOException {
        ensureOpen();
        Scratch s = scratch();
        s.outId.set(ValueLayout.JAVA_INT, 0, -1);
        s.outPtr.set(ValueLayout.ADDRESS, 0, MemorySegment.NULL);
        s.outLen.set(ValueLayout.JAVA_INT, 0, 0);
        check(callCreateBufferView(bm, s.outId, s.outPtr, s.outLen),
            "gn_bmgr_create_buffer_view");
        int id = s.outId.get(ValueLayout.JAVA_INT, 0);
        MemorySegment addr = s.outPtr.get(ValueLayout.ADDRESS, 0);
        int len = s.outLen.get(ValueLayout.JAVA_INT, 0);
        if (addr == null || addr.address() == 0 || len <= 0) {
            throw new IOException("Invalid buffer: " + id);
        }
        NativeAllocCounters.countSegmentView();
        return new PinnedPage(id, addr.reinterpret(len), false);
    }

    /**
     * Releases a pinned page. {@code copied} is null when the caller edited the page in place
     * ({@code copied == 0}: the page already holds the bytes, nothing travels); otherwise the
     * bytes are copied back into the page before it is released ({@code copied == 1}), which is
     * the case of a buffer that was materialised into a Java array.
     *
     * @param bm open manager handle
     * @param id buffer id
     * @param copied bytes to copy back into the page, or null to keep the page as it stands
     * @param dirty true if the buffer was modified
     * @param empty true if the buffer is empty
     * @throws IOException if the native call fails
     */
    public void unpinBuffer(long bm, int id, byte[] copied, boolean dirty, boolean empty)
            throws IOException {
        ensureOpen();
        Scratch s = scratch();
        /* A null data pointer is the ABI's "no copy back": the page keeps the bytes the caller
         * wrote in place. A non-null one is the caller's materialised array, which must be
         * copied into the thread-local native plane first - the linker rejects a heap segment
         * as a pointer argument, so the array cannot travel in the struct as it stands. The
         * extra copy happens only on the materialisation path, which has already paid one. */
        MemorySegment block = MemorySegment.NULL;
        int len = 0;
        if (copied != null) {
            len = copied.length;
            block = s.dataAtLeast(len);
            if (len > 0) {
                MemorySegment.copy(copied, 0, block, ValueLayout.JAVA_BYTE, 0, len);
            }
        }
        MemorySegment buf = s.buf;
        buf.set(ValueLayout.JAVA_INT, O_ID, id);
        buf.set(ValueLayout.JAVA_BYTE, O_EMPTY, (byte) (empty ? 1 : 0));
        buf.set(ValueLayout.JAVA_BYTE, O_DIRTY, (byte) (dirty ? 1 : 0));
        buf.set(ValueLayout.ADDRESS, O_DATA, block);
        buf.set(ValueLayout.JAVA_INT, O_LEN, len);
        check(callUnpinBuffer(bm, id, copied != null, buf, dirty, empty), "gn_bmgr_unpin_buffer");
    }

    public void deleteBuffer(long bm, int id) throws IOException {
        call2(deleteBufferH, "gn_bmgr_delete_buffer", bm, id);
    }

    public int getIndexCount(long bm) throws IOException {
        return intOut(indexCountH, "gn_bmgr_get_index_count", bm);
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
            countHandleCall(bm);
            check(i32(undoH, bm, (byte) (redoable ? 1 : 0), out), "gn_bmgr_undo");
            return out.get(ValueLayout.JAVA_BYTE, 0) != 0;
        }
    }

    public boolean redo(long bm) throws IOException {
        return flagOut(redoH, "gn_bmgr_redo", bm);
    }

    public void clearCheckpoints(long bm) throws IOException {
        call1(clearCheckpointsH, "gn_bmgr_clear_checkpoints", bm);
    }

    /**
     * Sets {@code maxCheckpoints}. {@link #getMaxUndos} returns the stored value verbatim,
     * including the +1 semantics of BM:597-598, so the
     * {@code DBHandle.setMaxUndos/getMaxUndos} round trip closes.
     */
    public void setMaxUndos(long bm, int maxUndos) throws IOException {
        call2(setMaxUndosH, "gn_bmgr_set_max_undos", bm, maxUndos);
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

    public void resetModifiedSinceSnapshot(long bm) throws IOException {
        ensureOpen();
        check(i32(resetModifiedSinceSnapshotH, bm), "gn_bmgr_reset_modified_since_snapshot");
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
     * {@code gn_bfile_get_param_names}: the first call passes a NULL buffer and zero capacity
     * purely to learn the length, then a buffer of exactly that length is allocated and the
     * call is repeated. Bounded by {@link #MAX_TEXT_BYTES} so a bogus length cannot allocate
     * wildly.
     */
    public String getStatusInfo(long bm) throws IOException {
        ensureOpen();
        /* Phase 1 is the ABI's documented length probe (ffi_bmgr.rs:797-805): with a NULL
         * buffer or a too-small capacity the export writes out_len and returns GN_OK without
         * copying anything. out_len counts the terminating NUL. */
        long total;
        try (Arena a = Arena.ofConfined()) {
            MemorySegment outLen = a.allocate(ValueLayout.JAVA_INT);
            outLen.set(ValueLayout.JAVA_INT, 0, 0);
            check(i32(statusInfoH, bm, MemorySegment.NULL, 0, outLen), "gn_bmgr_get_status_info");
            total = Integer.toUnsignedLong(outLen.get(ValueLayout.JAVA_INT, 0));
        }
        if (total == 0) {
            return "";
        }
        if (total > MAX_TEXT_BYTES) {
            throw new IOException("gn_bmgr_get_status_info: " + total
                + " bytes exceeds the " + MAX_TEXT_BYTES + " byte limit");
        }
        /* Phase 2: allocate exactly total bytes, then decode total - 1 of them. The last
         * byte is the ASCII NUL the native side appends; including it would put a stray
         * U+0000 at the end of the returned String. */
        try (Arena a = Arena.ofConfined()) {
            MemorySegment buf = a.allocate(total);
            MemorySegment outLen = a.allocate(ValueLayout.JAVA_INT);
            outLen.set(ValueLayout.JAVA_INT, 0, 0);
            check(i32(statusInfoH, bm, buf, (int) total, outLen), "gn_bmgr_get_status_info");
            long got = Integer.toUnsignedLong(outLen.get(ValueLayout.JAVA_INT, 0));
            int n = (int) Math.min(got, total);
            if (n > 0) {
                n--; // strip the NUL terminator
            }
            return new String(buf.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE),
                StandardCharsets.UTF_8);
        }
    }

    public void resetCacheStats(long bm) throws IOException {
        call1(resetCacheStatsH, "gn_bmgr_reset_cache_stats", bm);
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
     * Saves the manager's state into the buffer file at {@code outPath} (the file returned by
     * {@code ManagedBufferFile.getSaveFile()}). The kernel writes the blocks, the free chain and
     * the cache-file parameters; the host then re-applies its in-memory file state (see
     * {@code BufferMgr.doSaveNative}). The monitor, when non-null and not
     * {@link TaskMonitor#DUMMY}, is bridged as a {@code gn_monitor} whose callback runs on this
     * thread and reports cancellation; the native side then fails with {@code GN_E_CANCELLED},
     * which {@link #check} turns into an {@link IOException}. Passing null/DUMMY passes a NULL
     * monitor, i.e. no cancellation check.
     */
    public void save(long bm, String outPath, TaskMonitor monitor) throws IOException {
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment p = a.allocateFrom(outPath);
            MemorySegment mon = monitorOrNull(a, monitor);
            CALL_MONITOR.set(monitor);
            try {
                countHandleCall(bm);
                check(i32(saveH, bm, p, mon), "gn_bmgr_save");
            }
            finally {
                CALL_MONITOR.remove();
            }
        }
    }

    /**
     * Saves into the empty buffer file at {@code outPath} ({@code BufferMgr.saveAs}). The
     * {@code associate} step stays host-side ({@code BufferMgr.saveAs} → {@code doSetSourceFile}),
     * because Java runs it after {@code outFile.setReadOnly()} and after
     * {@code saveCompleted}. The monitor rules match {@link #save}.
     */
    public void saveAs(long bm, String outPath, TaskMonitor monitor) throws IOException {
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment p = a.allocateFrom(outPath);
            MemorySegment mon = monitorOrNull(a, monitor);
            CALL_MONITOR.set(monitor);
            try {
                countHandleCall(bm);
                check(i32(saveAsH, bm, p, mon), "gn_bmgr_save_as");
            }
            finally {
                CALL_MONITOR.remove();
            }
        }
    }

    /**
     * {@code indexProvider.getFreeIndexes()} — the ascending free-index list the Java
     * {@code doSave} passes to {@code outFile.setFreeIndexes(...)}. Two-phase negotiation
     * (NULL buffer asks for the length), mirroring {@link #getStatusInfo}.
     */
    public int[] getFreeIndexes(long bm) throws IOException {
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment outLen = a.allocate(ValueLayout.JAVA_INT);
            outLen.set(ValueLayout.JAVA_INT, 0, 0);
            check(i32(getFreeIndexesH, bm, MemorySegment.NULL, 0, outLen),
                "gn_bmgr_get_free_indexes");
            int count = (int) Integer.toUnsignedLong(outLen.get(ValueLayout.JAVA_INT, 0));
            if (count == 0) {
                return new int[0];
            }
            MemorySegment buf = a.allocate((long) count * ValueLayout.JAVA_INT.byteSize());
            outLen.set(ValueLayout.JAVA_INT, 0, 0);
            check(i32(getFreeIndexesH, bm, buf, count, outLen), "gn_bmgr_get_free_indexes");
            int got = (int) Math.min(Integer.toUnsignedLong(outLen.get(ValueLayout.JAVA_INT, 0)),
                count);
            MemorySegment values = buf.asSlice(0, (long) got * ValueLayout.JAVA_INT.byteSize());
            return values.toArray(ValueLayout.JAVA_INT);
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

    /**
     * One {@code gn_bmgr_get_buffer} round-trip. The plane is always a real {@code len}-byte
     * allocation: the export validates {@code data != NULL} and
     * {@code data_len == gn_bmgr_get_buffer_size()} and rejects anything else with
     * {@code GN_E_ILLEGAL_ARG} (ffi_bmgr.rs:410-421), so a NULL plane is never a length probe.
     * The caller ({@link #getBuffer}) guarantees {@code data.length == len == buffer size}.
     * <p>
     * O2: the plane is the calling thread's reusable scratch segment, not a fresh 4 KB
     * allocation. The export only writes into it ({@code copy_nonoverlapping(data.as_ptr(),
     * b.data, bs)}, ffi_bmgr.rs:441-455), so no input content has to be copied in and whatever
     * the previous call left there is unobservable; the bytes are copied out to {@code data}
     * before this method returns, so no segment escapes to a caller.
     */
    private BufPass getBufferPass(long bm, int id, byte[] data, int len) throws IOException {
        Scratch s = scratch();
        MemorySegment block = s.dataAtLeast(len);
        MemorySegment buf = s.buf;
        buf.set(ValueLayout.JAVA_INT, O_ID, id);
        buf.set(ValueLayout.JAVA_BYTE, O_EMPTY, (byte) 0);
        buf.set(ValueLayout.JAVA_BYTE, O_DIRTY, (byte) 0);
        buf.set(ValueLayout.ADDRESS, O_DATA, block);
        buf.set(ValueLayout.JAVA_INT, O_LEN, len);
        s.outId.set(ValueLayout.JAVA_INT, 0, -1);
        s.outEmpty.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
        s.outDirty.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
        check(callGetBuffer(bm, id, buf, s.outId, s.outEmpty, s.outDirty), "gn_bmgr_get_buffer");
        boolean empty = s.outEmpty.get(ValueLayout.JAVA_BYTE, 0) != 0;
        if (!empty && len > 0) {
            MemorySegment.copy(block, ValueLayout.JAVA_BYTE, 0, data, 0, len);
        }
        /* The ABI reports the resolved id in out_id (ffi_bmgr.rs:431). The struct field is
         * the fallback only if an implementation leaves out_id unset, so a real buffer
         * never resolves to -1. */
        int reportedId = s.outId.get(ValueLayout.JAVA_INT, 0);
        int id2 = reportedId >= 0 ? reportedId : buf.get(ValueLayout.JAVA_INT, O_ID);
        return new BufPass(id2, empty, s.outDirty.get(ValueLayout.JAVA_BYTE, 0) != 0,
            buf.get(ValueLayout.JAVA_INT, O_LEN));
    }

    /**
     * One {@code gn_bmgr_create_buffer} round-trip with a full-size, non-NULL plane. The
     * native side copies the new buffer's current bytes out into the plane and overwrites
     * whatever it held (ffi_bmgr.rs:452-466), so the plane is a shape requirement only: its
     * incoming content is never read, which is why this takes no data array.
     */
    private BufPass createBufferPass(long bm, int len, boolean empty) throws IOException {
        Scratch s = scratch();
        MemorySegment block = s.dataAtLeast(len);
        MemorySegment buf = s.buf;
        buf.set(ValueLayout.JAVA_INT, O_ID, -1);
        buf.set(ValueLayout.JAVA_BYTE, O_EMPTY, (byte) (empty ? 1 : 0));
        buf.set(ValueLayout.JAVA_BYTE, O_DIRTY, (byte) 0);
        buf.set(ValueLayout.ADDRESS, O_DATA, block);
        buf.set(ValueLayout.JAVA_INT, O_LEN, len);
        s.outId.set(ValueLayout.JAVA_INT, 0, -1);
        check(callCreateBuffer(bm, buf, s.outId), "gn_bmgr_create_buffer");
        /* out_id is the ABI's id channel; the struct field is only a fallback. */
        int reportedId = s.outId.get(ValueLayout.JAVA_INT, 0);
        int id = reportedId >= 0 ? reportedId : buf.get(ValueLayout.JAVA_INT, O_ID);
        return new BufPass(id, empty, false, buf.get(ValueLayout.JAVA_INT, O_LEN));
    }

    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException("native buffer-manager backend is closed");
        }
        if (abi == 0) {
            throw new IllegalStateException("native buffer-manager backend is not available");
        }
    }

    /* O1: the generic invokeWithArguments path boxes every argument and enters the varargs
     * collector of the bound handle (measured 138-195 ns against 12-14 ns for an exact
     * invokeExact call). It survives only for exports that no per-buffer path touches:
     * open, undo, cache_stats, status_info, save, save_as, get_free_indexes, cleanup, abi.
     * Everything on the get/create/release axis has an exact-typed wrapper below whose
     * signature matches the bound MethodType literally, so the call mutates no arguments and
     * a descriptor mismatch fails loudly (WrongMethodTypeException wrapped as
     * IllegalStateException) instead of silently mis-dispatching. */
    private int i32(MethodHandle h, Object... args) {
        DOWNCALLS.incrementAndGet();
        try {
            return (int) h.invokeWithArguments(args);
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** {@code gn_bmgr_get_buffer}: (int64, int32, gn_buf*, int32*, u8*, u8*) -> int32. */
    private int callGetBuffer(long bm, int id, MemorySegment buf, MemorySegment outId,
            MemorySegment outEmpty, MemorySegment outDirty) {
        DOWNCALLS.incrementAndGet();
        countHandleCall(bm);
        try {
            return (int) getBufferH.invokeExact(bm, id, buf, outId, outEmpty, outDirty);
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** {@code gn_bmgr_create_buffer}: (int64, gn_buf*, int32*) -> int32. */
    private int callCreateBuffer(long bm, MemorySegment buf, MemorySegment outId) {
        DOWNCALLS.incrementAndGet();
        countHandleCall(bm);
        try {
            return (int) createBufferH.invokeExact(bm, buf, outId);
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** {@code gn_bmgr_release_buffer}: (int64, int32, gn_buf*, u8, u8) -> int32. */
    private int callReleaseBuffer(long bm, int id, MemorySegment buf, boolean dirty,
            boolean empty) {
        DOWNCALLS.incrementAndGet();
        countHandleCall(bm);
        try {
            return (int) releaseBufferH.invokeExact(bm, id, buf, (byte) (dirty ? 1 : 0),
                (byte) (empty ? 1 : 0));
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** {@code gn_bmgr_pin_buffer}: (int64, int32, u8**, int32*, u8*) -> int32. */
    private int callPinBuffer(long bm, int id, MemorySegment outPtr, MemorySegment outLen,
            MemorySegment outEmpty) {
        DOWNCALLS.incrementAndGet();
        countHandleCall(bm);
        try {
            return (int) pinBufferH.invokeExact(bm, id, outPtr, outLen, outEmpty);
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** {@code gn_bmgr_create_buffer_view}: (int64, int32*, u8**, int32*) -> int32. */
    private int callCreateBufferView(long bm, MemorySegment outId, MemorySegment outPtr,
            MemorySegment outLen) {
        DOWNCALLS.incrementAndGet();
        countHandleCall(bm);
        try {
            return (int) createBufferViewH.invokeExact(bm, outId, outPtr, outLen);
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** {@code gn_bmgr_unpin_buffer}: (int64, int32, u8, gn_buf*, u8, u8) -> int32. */
    private int callUnpinBuffer(long bm, int id, boolean copied, MemorySegment buf,
            boolean dirty, boolean empty) {
        DOWNCALLS.incrementAndGet();
        countHandleCall(bm);
        try {
            return (int) unpinBufferH.invokeExact(bm, id, (byte) (copied ? 1 : 0), buf,
                (byte) (dirty ? 1 : 0), (byte) (empty ? 1 : 0));
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** Every {@code (int64, ptr) -> int32} export: the int/long/flag out-parameter queries. */
    private int callOut(MethodHandle h, long bm, MemorySegment out) {
        DOWNCALLS.incrementAndGet();
        if (h == checkpointH || h == redoH) {
            countHandleCall(bm);
        }
        try {
            return (int) h.invokeExact(bm, out);
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** Every {@code (int64) -> int32} command export. */
    private int callCmd(MethodHandle h, long bm) {
        DOWNCALLS.incrementAndGet();
        if (h == clearCheckpointsH) {
            countHandleCall(bm);
        }
        try {
            return (int) h.invokeExact(bm);
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** Every {@code (int64, int32) -> int32} command export. */
    private int callCmd2(MethodHandle h, long bm, int arg) {
        DOWNCALLS.incrementAndGet();
        if (h == deleteBufferH || h == setMaxUndosH) {
            countHandleCall(bm);
        }
        try {
            return (int) h.invokeExact(bm, arg);
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** Command export: no out-parameter, status only. */
    private void call1(MethodHandle h, String what, long bm) throws IOException {
        ensureOpen();
        check(callCmd(h, bm), what);
    }

    /** Command export with one int32 argument ({@code delete_buffer}, {@code set_max_undos}). */
    private void call2(MethodHandle h, String what, long bm, int arg) throws IOException {
        ensureOpen();
        check(callCmd2(h, bm, arg), what);
    }

    private int intOut(MethodHandle h, String what, long bm) throws IOException {
        ensureOpen();
        Scratch s = scratch();
        s.outInt.set(ValueLayout.JAVA_INT, 0, 0);
        check(callOut(h, bm, s.outInt), what);
        return s.outInt.get(ValueLayout.JAVA_INT, 0);
    }

    private long longOut(MethodHandle h, String what, long bm) throws IOException {
        ensureOpen();
        Scratch s = scratch();
        s.outLong.set(ValueLayout.JAVA_LONG, 0, 0L);
        check(callOut(h, bm, s.outLong), what);
        return s.outLong.get(ValueLayout.JAVA_LONG, 0);
    }

    private boolean flagOut(MethodHandle h, String what, long bm) throws IOException {
        ensureOpen();
        Scratch s = scratch();
        s.outEmpty.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
        check(callOut(h, bm, s.outEmpty), what);
        return s.outEmpty.get(ValueLayout.JAVA_BYTE, 0) != 0;
    }

    /* ================= O2: per-thread call scratch ================= */

    private Scratch scratch() {
        return scratch.get();
    }

    /**
     * Reusable call scratch, one instance per thread: the confined arena and the parameter
     * planes every hot call needs are allocated once per thread instead of once per call (the
     * old code paid an {@code Arena.ofConfined()} plus four to five segments per buffer
     * get/release). Concurrency is by construction: {@link ThreadLocal} runs the constructor
     * on the thread that will use it, so analysis-pool threads never share a mutable segment,
     * and a confined arena rejects access from any other thread, turning a sharing mistake
     * into an immediate exception instead of silent corruption. Nothing escapes a call: bytes
     * are copied into Java arrays before the method returns, and the arena is reclaimed with
     * the thread (its ThreadLocal entry) by the GC.
     */
    private static final class Scratch {
        final Arena arena = Arena.ofConfined();
        final MemorySegment buf = arena.allocate(GN_BUF);
        final MemorySegment outId = arena.allocate(ValueLayout.JAVA_INT);
        final MemorySegment outEmpty = arena.allocate(ValueLayout.JAVA_BYTE);
        final MemorySegment outDirty = arena.allocate(ValueLayout.JAVA_BYTE);
        final MemorySegment outInt = arena.allocate(ValueLayout.JAVA_INT);
        final MemorySegment outLong = arena.allocate(ValueLayout.JAVA_LONG);
        /* Zero-copy page views: the pinned page pointer and its length. */
        final MemorySegment outPtr = arena.allocate(ValueLayout.ADDRESS);
        final MemorySegment outLen = arena.allocate(ValueLayout.JAVA_INT);
        private MemorySegment data;
        private long dataSize;

        /**
         * The data plane, at least {@code len} bytes. It grows and never shrinks: a thread
         * that served a large file keeps that segment and pays nothing for smaller sizes.
         * Never null - the ABI rejects a NULL plane - hence the minimum of one byte.
         */
        MemorySegment dataAtLeast(int len) {
            int need = Math.max(len, 1);
            if (data == null || dataSize < need) {
                data = arena.allocate(need);
                dataSize = need;
            }
            return data;
        }
    }

    /* ================= O3: per-handle buffer size ================= */

    /**
     * The buffer size is fixed for a manager's lifetime, so it is read once in {@link #open}
     * and served from this table afterwards; {@link #refreshBufferSize} is the explicit escape
     * hatch, and a handle with no entry (closed, disposed, foreign) still goes to the export so
     * {@code GN_E_CLOSED}/{@code GN_E_BAD_HANDLE} keep surfacing unchanged.
     * <p>
     * Storage is an interleaved {@code {handle, size}} array published through a single volatile
     * write (copy-on-write), so a reader takes no lock and never observes a half-written entry,
     * while the lock serialises only the rare open/close/refresh writers. A handful of live
     * managers means a handful of entries; a linear scan beats any map here.
     */
    private void cacheBufferSize(long bm, int size) {
        synchronized (handleSizesLock) {
            long[] cur = handleSizes;
            for (int i = 0; i < cur.length; i += 2) {
                if (cur[i] == bm) {
                    if (cur[i + 1] == size) {
                        return;
                    }
                    long[] next = cur.clone();
                    next[i + 1] = size;
                    handleSizes = next;
                    return;
                }
            }
            long[] next = new long[cur.length + 2];
            System.arraycopy(cur, 0, next, 0, cur.length);
            next[cur.length] = bm;
            next[cur.length + 1] = size;
            handleSizes = next;
        }
    }

    /** Cached size for {@code bm}, or -1 when this backend never cached one. */
    private int cachedBufferSize(long bm) {
        long[] cur = handleSizes; // single volatile read: the whole table, consistently
        for (int i = 0; i < cur.length; i += 2) {
            if (cur[i] == bm) {
                return (int) cur[i + 1];
            }
        }
        return -1;
    }

    private void forgetBufferSize(long bm) {
        synchronized (handleSizesLock) {
            long[] cur = handleSizes;
            int at = -1;
            for (int i = 0; i < cur.length; i += 2) {
                if (cur[i] == bm) {
                    at = i;
                    break;
                }
            }
            if (at < 0) {
                return;
            }
            long[] next = new long[cur.length - 2];
            System.arraycopy(cur, 0, next, 0, at);
            System.arraycopy(cur, at + 2, next, at, cur.length - at - 2);
            handleSizes = next;
        }
    }

    private int bufferSize(long bm) throws IOException {
        int size = cachedBufferSize(bm);
        if (size >= 0) {
            return size;
        }
        return refreshBufferSize(bm);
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