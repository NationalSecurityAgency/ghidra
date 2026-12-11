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

import java.io.EOFException;
import java.io.File;
import java.io.FileNotFoundException;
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
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Properties;

/**
 * FFM (java.lang.foreign, JEP 454) downcall client for the L0 buffer-layer ABI in
 * {@code native/ghidra-native/include/ghidra_native_db.h}.
 * <p>
 * <b>Status: L0 step 3 scaffolding.</b> Not wired into {@link LocalBufferFile} yet;
 * nothing in the product calls this class. Gated by the system property
 * {@code ghidra.db.native.buffers.enabled} (default {@code false}), so {@link #tryLoad()}
 * normally returns {@code null}.
 * <p>
 * Rules taken from the ABI draft §3: handles are opaque native values and are not
 * thread-safe (callers keep their existing {@code synchronized} blocks); every buffer
 * is caller-allocated, scratch memory coming from a per-call confined {@link Arena}
 * that is closed before returning, so no {@link MemorySegment} escapes; negative native
 * status becomes a Java exception via {@link #check(int)} carrying the thread-local
 * {@code gn_last_error()} text. All symbols belong to this instance's own shared
 * {@link Arena}, so after {@link #close()} no native call is possible.
 */
public final class NativeBufferBackend {

    private static final String DLL_NAME = "ghidra_native.dll";
    /** Canonical spelling (design docs / MVP plan); see {@link #enabled()}. */
    private static final String ENABLED_PROP = "ghidra.db.nativeBuffers.enabled";
    /** Legacy spelling, honoured only when the canonical property is absent. */
    private static final String ENABLED_PROP_LEGACY = "ghidra.db.native.buffers.enabled";
    private static final String DLL_PROP = "ghidra.db.native.buffers.dll";
    /** Same DLL as the kernel, so its path override is honoured as a fallback. */
    private static final String DLL_PROP_LEGACY = "ghidra.native.kernel.dll";
    private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
    private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
    private static final int EXPECTED_MAJOR = 1;

    /* L0 observability: process-wide count of native downcalls, and the load state. */
    private static final java.util.concurrent.atomic.AtomicLong DOWNCALLS =
        new java.util.concurrent.atomic.AtomicLong();
    private static volatile boolean active;
    private static boolean shutdownHookRegistered;

    /* Error codes, mirroring ghidra_native_db.h / l0-abi-draft.md §2. */
    private static final int GN_E_IO = -1, GN_E_EOF = -2, GN_E_CLOSED = -3,
            GN_E_ILLEGAL_ARG = -4, GN_E_NO_SUCH_ELEMENT = -5, GN_E_CANCELLED = -6,
            GN_E_ILLEGAL_STATE = -7, GN_E_FILE_NOT_FOUND = -8, GN_E_BAD_HANDLE = -100,
            GN_E_INTERNAL = -101, GN_E_ABI = -102;

    /** {@code struct gn_buf}: LP64, empty/dirty then 2 pad bytes then the pointer. */
    private static final MemoryLayout GN_BUF = MemoryLayout.structLayout(
        ValueLayout.JAVA_INT.withName("id"),
        ValueLayout.JAVA_BYTE.withName("empty"),
        ValueLayout.JAVA_BYTE.withName("dirty"),
        MemoryLayout.paddingLayout(2),
        ValueLayout.ADDRESS.withName("data"),
        ValueLayout.JAVA_INT.withName("data_len"));
    private static final long O_ID = GN_BUF.byteOffset(PathElement.groupElement("id"));
    private static final long O_EMPTY = GN_BUF.byteOffset(PathElement.groupElement("empty"));
    private static final long O_DATA = GN_BUF.byteOffset(PathElement.groupElement("data"));
    private static final long O_LEN = GN_BUF.byteOffset(PathElement.groupElement("data_len"));

    /** Native id (-1 when empty), emptiness flag, and the block bytes. */
    public record BufResult(int id, boolean empty, byte[] data) {
    }

    private final Arena libArena;
    private final int abi;
    private volatile boolean closed;
    private final MethodHandle abiH, lastErrorH, createH, openH, closeH, disposeH;
    private final MethodHandle bufferSizeH, indexCountH, getH, putH;
    private final MethodHandle getFreeH, setFreeH, getParamH, setParamH, clearParamsH;
    private final MethodHandle getParamNamesH, setParamOrderH;
    /* Optional bindings: null when the loaded build does not export the symbol. */
    private final MethodHandle deleteH, isReadOnlyH, setReadOnlyH, getFileIdH, setPathH;
    /* Mandatory bindings: eager like the original core set. */
    private final MethodHandle putFreeBlockH, truncateH, setFileIdH, setBufferCountH;
    private final MethodHandle peekH, pokeH, cloneH;

    private NativeBufferBackend(Arena libArena, int abi, SymbolLookup lib) {
        this.libArena = libArena;
        this.abi = abi;
        Linker linker = Linker.nativeLinker();
        ValueLayout.OfInt i32 = ValueLayout.JAVA_INT;
        ValueLayout.OfLong i64 = ValueLayout.JAVA_LONG;
        var ptr = ValueLayout.ADDRESS;
        this.abiH = bind(linker, lib, "gn_abi_version", FunctionDescriptor.of(i32));
        this.lastErrorH = bind(linker, lib, "gn_last_error", FunctionDescriptor.of(ptr));
        this.createH =
            bind(linker, lib, "gn_bfile_create", FunctionDescriptor.of(i32, ptr, i32, ptr));
        this.openH = bind(linker, lib, "gn_bfile_open",
            FunctionDescriptor.of(i32, ptr, ValueLayout.JAVA_BYTE, ptr));
        this.closeH = bind(linker, lib, "gn_bfile_close", FunctionDescriptor.of(i32, i64));
        this.disposeH = bind(linker, lib, "gn_bfile_dispose", FunctionDescriptor.of(i32, i64));
        this.bufferSizeH = bind(linker, lib, "gn_bfile_get_buffer_size",
            FunctionDescriptor.of(i32, i64, ptr));
        this.indexCountH = bind(linker, lib, "gn_bfile_get_index_count",
            FunctionDescriptor.of(i32, i64, ptr));
        this.getH = bind(linker, lib, "gn_bfile_get", FunctionDescriptor.of(i32, i64, i32, ptr));
        this.putH = bind(linker, lib, "gn_bfile_put", FunctionDescriptor.of(i32, i64, i32, ptr));
        this.getFreeH = bind(linker, lib, "gn_bfile_get_free_indexes",
            FunctionDescriptor.of(i32, i64, ptr, i32, ptr));
        this.setFreeH = bind(linker, lib, "gn_bfile_set_free_indexes",
            FunctionDescriptor.of(i32, i64, ptr, i32));
        this.getParamH = bind(linker, lib, "gn_bfile_get_param",
            FunctionDescriptor.of(i32, i64, ptr, ptr));
        this.setParamH = bind(linker, lib, "gn_bfile_set_param",
            FunctionDescriptor.of(i32, i64, ptr, i32));
        this.clearParamsH =
            bind(linker, lib, "gn_bfile_clear_params", FunctionDescriptor.of(i32, i64));
        this.getParamNamesH = bind(linker, lib, "gn_bfile_get_param_names",
            FunctionDescriptor.of(i32, i64, ptr, i32, ptr, ptr));
        this.setParamOrderH = bind(linker, lib, "gn_bfile_set_param_order",
            FunctionDescriptor.of(i32, i64, ptr, i32));
        // Optional bindings. LocalBufferFile's delete / read-only / file-id / clone / peek / poke
        // entry points are not exported by every build yet, and eagerly binding a symbol the
        // current build lacks would disable the whole backend at load time. They are therefore
        // resolved through bindOptional; a call into a missing symbol raises
        // IllegalStateException via need() and leaves the rest of the backend usable.
        // put_free_block / truncate are mandatory for the facade, hence the eager bind().
        this.deleteH = bindOptional(linker, lib, "gn_bfile_delete",
            FunctionDescriptor.of(i32, i64, ptr));
        this.isReadOnlyH = bindOptional(linker, lib, "gn_bfile_is_read_only",
            FunctionDescriptor.of(i32, i64, ptr));
        this.setReadOnlyH = bindOptional(linker, lib, "gn_bfile_set_read_only",
            FunctionDescriptor.of(i32, i64, ValueLayout.JAVA_BYTE, ptr));
        this.getFileIdH = bindOptional(linker, lib, "gn_bfile_get_file_id",
            FunctionDescriptor.of(i32, i64, ptr));
        // New in the rename fix: older builds of this DLL do not export it. A Java facade
        // running against such a build falls back to the Java buffer file for that instance
        // when it needs to follow a rename (see LocalBufferFile.renameFile).
        this.setPathH = bindOptional(linker, lib, "gn_bfile_set_path",
            FunctionDescriptor.of(i32, i64, ptr));
        this.putFreeBlockH = bind(linker, lib, "gn_bfile_put_free_block",
            FunctionDescriptor.of(i32, i64, i32, i32));
        this.truncateH = bind(linker, lib, "gn_bfile_truncate",
            FunctionDescriptor.of(i32, i64, i32));
        this.setFileIdH = bind(linker, lib, "gn_bfile_set_file_id",
            FunctionDescriptor.of(i32, i64, i64));
        this.setBufferCountH = bind(linker, lib, "gn_bfile_set_buffer_count",
            FunctionDescriptor.of(i32, i64, i32));
        this.peekH = bindOptional(linker, lib, "gn_bfile_peek",
            FunctionDescriptor.of(i32, ptr, i32, ptr));
        this.pokeH = bindOptional(linker, lib, "gn_bfile_poke",
            FunctionDescriptor.of(i32, ptr, i32, ptr));
        this.cloneH = bindOptional(linker, lib, "gn_bfile_clone",
            FunctionDescriptor.of(i32, i64, ptr, ptr));
    }

    /**
     * Loads the backend, or returns {@code null} when the flag is off, the library is
     * absent, its build-id mismatches, or a symbol is missing. Never throws.
     */
    public static NativeBufferBackend tryLoad() {
        if (!enabled()) {
            return null; // feature off by default: not a warning condition
        }
        Arena arena = null;
        try {
            File dll = locateDll();
            if (dll == null) {
                warn(DLL_NAME + " not found via Application.getOSFile, " + DLL_PROP + " or "
                    + DLL_PROP_LEGACY + "; native buffer backend disabled");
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
                warn("gn_abi_version missing from " + dll + "; native buffer backend disabled");
                arena.close();
                return null;
            }
            int ver = (int) abi.invokeExact();
            if ((ver >>> 16) != EXPECTED_MAJOR) {
                warn("ABI version mismatch 0x" + Integer.toHexString(ver) + " in " + dll
                    + "; expected major " + EXPECTED_MAJOR + "; native buffer backend disabled");
                arena.close();
                return null;
            }
            NativeBufferBackend backend = new NativeBufferBackend(arena, ver, lib);
            registerShutdownHook();
            active = true;
            Msg.info(NativeBufferBackend.class, "L0 native buffers ACTIVE dll="
                + dll.getAbsolutePath() + " abi=0x" + Integer.toHexString(ver));
            return backend;
        }
        catch (Throwable t) {
            warn("load failed: " + t + "; native buffer backend disabled");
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
     * Same resolution chain as {@link NativeKernelLoader}: a system-property
     * override first (ours, then the kernel's; an explicit override must not be
     * shadowed by an installed copy), then {@link Application#getOSFile} (module
     * build/os dirs), then the JVM loader lookup for a copy already mapped. The
     * build-id check is not delegated: NativeKernelLoader's helpers are private and
     * its gate is {@code ghidra.native.kernel.enabled}, independent of this
     * feature's gate, so delegating would couple the two flags. The same resource,
     * key and SHA-256 rule are reused instead, so a DLL accepted by one loader is
     * accepted by the other.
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
                + "native buffer backend disabled");
            return false;
        }
        String actual = sha256(dll);
        if (actual == null) {
            warn("cannot hash " + dll + "; native buffer backend disabled");
            return false;
        }
        if (!expected.equalsIgnoreCase(actual)) {
            warn("build-id mismatch for " + dll + " expected=" + expected + " actual=" + actual
                + "; native buffer backend disabled");
            return false;
        }
        return true;
    }

    private static String readExpectedBuildId() {
        try (InputStream in = NativeBufferBackend.class.getResourceAsStream(BUILD_ID_RESOURCE)) {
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

    /** Guard for an optional binding; the message names the symbol the build is missing. */
    private static MethodHandle need(MethodHandle h, String name) {
        if (h == null) {
            throw new IllegalStateException(
                "native buffer backend does not provide " + name + " in this build");
        }
        return h;
    }

    /**
     * Feature flag: canonical {@code ghidra.db.nativeBuffers.enabled}, falling back to the
     * legacy {@code ghidra.db.native.buffers.enabled} when the canonical one is absent
     * (canonical wins when both are set). {@code true}/{@code TRUE}/{@code 1} enable.
     */
    private static boolean enabled() {
        String v = System.getProperty(ENABLED_PROP);
        if (v == null) {
            v = System.getProperty(ENABLED_PROP_LEGACY);
        }
        if (v == null) {
            return false;
        }
        v = v.trim();
        return v.equalsIgnoreCase("true") || v.equals("1");
    }

    private static void warn(String msg) {
        System.err.println("WARN native-db: " + msg);
    }

    /* ---------------- facade status ---------------- */

    /** True once a backend instance loaded successfully (feature flag on, DLL and ABI good). */
    public static boolean isActive() {
        return active;
    }

    /** Process-wide count of native downcalls made through this class. */
    public static long downcallCount() {
        return DOWNCALLS.get();
    }

    /** Registers the L0 evidence hook once per JVM; repeated successful loads are no-ops. */
    private static synchronized void registerShutdownHook() {
        if (shutdownHookRegistered) {
            return;
        }
        shutdownHookRegistered = true;
        try {
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                String line = "[L0] nativeBuffers downcalls=" + DOWNCALLS.get();
                System.err.println(line);
                System.out.println(line);
            }, "native-buffers-l0-shutdown"));
        }
        catch (Throwable t) {
            warn("shutdown hook registration failed: " + t);
        }
    }

    public boolean isAvailable() {
        return !closed;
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

    /* ---------------- file handles ---------------- */

    public long createBufferFile(Path path, int bufferSize) throws IOException {
        DOWNCALLS.incrementAndGet();
        Objects.requireNonNull(path, "path");
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment p = a.allocateFrom(path.toAbsolutePath().toString());
            MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
            check(i32(createH, p, bufferSize, out));
            return out.get(ValueLayout.JAVA_LONG, 0);
        }
    }

    public long openBufferFile(Path path, boolean readOnly) throws IOException {
        DOWNCALLS.incrementAndGet();
        Objects.requireNonNull(path, "path");
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment p = a.allocateFrom(path.toAbsolutePath().toString());
            MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
            check(i32(openH, p, (byte) (readOnly ? 1 : 0), out));
            return out.get(ValueLayout.JAVA_LONG, 0);
        }
    }

    public int close(long f) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        check(i32(closeH, f));
        return 0;
    }

    public int dispose(long f) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        check(i32(disposeH, f));
        return 0;
    }

    public int getBufferSize(long f) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(ValueLayout.JAVA_INT);
            check(i32(bufferSizeH, f, out));
            return out.get(ValueLayout.JAVA_INT, 0);
        }
    }

    public int getIndexCount(long f) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(ValueLayout.JAVA_INT);
            check(i32(indexCountH, f, out));
            return out.get(ValueLayout.JAVA_INT, 0);
        }
    }

    /* ---------------- block I/O ---------------- */

    /** Reads block {@code index}; {@code data} may be null, else must be bufferSize long. */
    public BufResult get(long f, int index, byte[] data) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        int size = getBufferSize(f);
        byte[] dst = data != null ? data : new byte[size];
        if (dst.length != size) {
            throw new IllegalArgumentException(
                "Bad buffer size: " + dst.length + ", expected " + size);
        }
        try (Arena a = Arena.ofConfined()) {
            MemorySegment blockData = a.allocate(size);
            MemorySegment buf = a.allocate(GN_BUF);
            buf.set(ValueLayout.JAVA_INT, O_ID, -1);
            buf.set(ValueLayout.JAVA_BYTE, O_EMPTY, (byte) 0);
            buf.set(ValueLayout.ADDRESS, O_DATA, blockData);
            buf.set(ValueLayout.JAVA_INT, O_LEN, size);
            check(i32(getH, f, index, buf));
            int id = buf.get(ValueLayout.JAVA_INT, O_ID);
            boolean empty = buf.get(ValueLayout.JAVA_BYTE, O_EMPTY) != 0;
            if (!empty) {
                MemorySegment.copy(blockData, ValueLayout.JAVA_BYTE, 0, dst, 0, size);
            }
            return new BufResult(id, empty, dst);
        }
    }

    public BufResult get(long f, int index) throws IOException {
        return get(f, index, null);
    }

    /** Writes block {@code index}; {@code data} may be null only when {@code empty}. */
    public int put(long f, int index, int id, boolean empty, byte[] data) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        int size = getBufferSize(f);
        if (!empty) {
            if (data == null) {
                throw new IllegalArgumentException("data is null for a non-empty buffer");
            }
            if (data.length != size) {
                throw new IllegalArgumentException(
                    "Bad buffer size: " + data.length + ", expected " + size);
            }
        }
        try (Arena a = Arena.ofConfined()) {
            MemorySegment blockData = MemorySegment.NULL;
            if (!empty) {
                blockData = a.allocate(size);
                MemorySegment.copy(data, 0, blockData, ValueLayout.JAVA_BYTE, 0, size);
            }
            MemorySegment buf = a.allocate(GN_BUF);
            buf.set(ValueLayout.JAVA_INT, O_ID, id);
            buf.set(ValueLayout.JAVA_BYTE, O_EMPTY, (byte) (empty ? 1 : 0));
            buf.set(ValueLayout.ADDRESS, O_DATA, blockData);
            buf.set(ValueLayout.JAVA_INT, O_LEN, size);
            check(i32(putH, f, index, buf));
            return 0;
        }
    }

    /** Free indexes, ascending (ABI §4 Q2). Two-phase length negotiation. */
    public int[] getFreeIndexes(long f) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        int cap = 64;
        for (int attempt = 0; attempt < 8; attempt++) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment buf = a.allocate((long) Math.max(1, cap) * Integer.BYTES);
                MemorySegment outLen = a.allocate(ValueLayout.JAVA_INT);
                outLen.set(ValueLayout.JAVA_INT, 0, 0);
                int rc = i32(getFreeH, f, buf, cap, outLen);
                int n = outLen.get(ValueLayout.JAVA_INT, 0);
                if (rc == 0) {
                    int count = Math.min(Math.max(n, 0), cap);
                    int[] result = new int[count];
                    MemorySegment.copy(buf, ValueLayout.JAVA_INT, 0, result, 0, count);
                    return result;
                }
                if (n > cap) {
                    cap = n; // too small: grow and retry
                    continue;
                }
                check(rc);
            }
        }
        throw new IOException("gn_bfile_get_free_indexes: size negotiation failed");
    }

    public int setFreeIndexes(long f, int[] indexes) throws IOException {
        DOWNCALLS.incrementAndGet();
        Objects.requireNonNull(indexes, "indexes");
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment idx = indexes.length == 0 ? MemorySegment.NULL
                    : a.allocateFrom(ValueLayout.JAVA_INT, indexes);
            check(i32(setFreeH, f, idx, indexes.length));
            return 0;
        }
    }

    /* ---------------- file lifecycle, free-block chain, clone, static block I/O ---------------- */

    /**
     * Deletes the file behind {@code f} (ABI: {@code gn_bfile_delete}, which reports the
     * boolean result through {@code out_ok}). A false result (read-only file or failed
     * removal) is returned, not thrown; only a negative status throws.
     */
    public boolean delete(long f) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        MethodHandle h = need(deleteH, "gn_bfile_delete");
        try (Arena a = Arena.ofConfined()) {
            MemorySegment outOk = a.allocate(ValueLayout.JAVA_BYTE);
            outOk.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
            check(i32(h, f, outOk));
            return outOk.get(ValueLayout.JAVA_BYTE, 0) != 0;
        }
    }

    public boolean isReadOnly(long f) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        MethodHandle h = need(isReadOnlyH, "gn_bfile_is_read_only");
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(ValueLayout.JAVA_BYTE);
            out.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
            check(i32(h, f, out));
            return out.get(ValueLayout.JAVA_BYTE, 0) != 0;
        }
    }

    /**
     * Sets the read-only state (ABI: {@code gn_bfile_set_read_only(f, read_only,
     * *out_changed)}); {@code out_changed} reports whether the state actually changed and is
     * ignored. After a successful call {@code gn_bfile_is_read_only(f)} returns
     * {@code readOnly}.
     */
    public void setReadOnly(long f, boolean readOnly) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        MethodHandle h = need(setReadOnlyH, "gn_bfile_set_read_only");
        try (Arena a = Arena.ofConfined()) {
            MemorySegment outChanged = a.allocate(ValueLayout.JAVA_BYTE);
            outChanged.set(ValueLayout.JAVA_BYTE, 0, (byte) 0);
            check(i32(h, f, (byte) (readOnly ? 1 : 0), outChanged));
        }
    }

    /**
     * Repoints an open native handle at the new path of its file (ABI:
     * {@code gn_bfile_set_path}). The Java facade calls this after it renamed the file on
     * disk, because the native handle keeps the old path and later path-based operations
     * ({@code set_read_only}, {@code delete}) would otherwise target a file that no longer
     * exists. The new path must already name the renamed file.
     */
    public void setPath(long f, Path path) throws IOException {
        DOWNCALLS.incrementAndGet();
        Objects.requireNonNull(path, "path");
        ensureOpen();
        MethodHandle h = need(setPathH, "gn_bfile_set_path");
        try (Arena a = Arena.ofConfined()) {
            MemorySegment p = a.allocateFrom(path.toAbsolutePath().toString());
            check(i32(h, f, p));
        }
    }

    /** {@code file_id} written through an {@code int64_t *} out-param. */
    public long getFileId(long f) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        MethodHandle h = need(getFileIdH, "gn_bfile_get_file_id");
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
            out.set(ValueLayout.JAVA_LONG, 0, 0L);
            check(i32(h, f, out));
            return out.get(ValueLayout.JAVA_LONG, 0);
        }
    }

    /** Links {@code index} into the free-block chain as pointing at {@code nextIndex}. */
    public void putFreeBlock(long f, int index, int nextIndex) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        check(i32(putFreeBlockH, f, index, nextIndex));
    }

    public void truncate(long f, int indexCount) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        check(i32(truncateH, f, indexCount));
    }

    /** Sets the file id written into the header (ABI §1.3). */
    public void setFileId(long f, long fileId) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        int rc = i32(setFileIdH, f, fileId);
        if (rc == GN_E_ILLEGAL_ARG) {
            throw new IllegalArgumentException(illegalArgMessage(rc));
        }
        check(rc);
    }

    /** Sets the buffer count, i.e. grows or shrinks the index space (ABI §1.3). */
    public void setBufferCount(long f, int count) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        int rc = i32(setBufferCountH, f, count);
        if (rc == GN_E_ILLEGAL_ARG) {
            throw new IllegalArgumentException(illegalArgMessage(rc));
        }
        check(rc);
    }

    /**
     * Clones the file behind {@code f} to {@code newPath} (ABI: {@code gn_bfile_clone}).
     * The monitor argument is passed as NULL, i.e. no cancellation check.
     */
    public void cloneFile(long f, String newPath) throws IOException {
        DOWNCALLS.incrementAndGet();
        Objects.requireNonNull(newPath, "newPath");
        ensureOpen();
        MethodHandle h = need(cloneH, "gn_bfile_clone");
        try (Arena a = Arena.ofConfined()) {
            MemorySegment dest = a.allocateFrom(Path.of(newPath).toAbsolutePath().toString());
            check(i32(h, f, dest, MemorySegment.NULL));
        }
    }

    /**
     * Static read of block {@code index} from {@code path} (ABI: {@code gn_bfile_peek}, which
     * opens the file read-only itself). Returns an empty array when the block is empty, else
     * exactly {@code bufferSize} bytes; the native side requires the buffer to be exactly the
     * file's buffer size, so a mismatch is reported as IllegalArgumentException.
     */
    public byte[] peek(String path, int index, int bufferSize) throws IOException {
        Objects.requireNonNull(path, "path");
        if (bufferSize <= 0) {
            throw new IllegalArgumentException("bufferSize must be positive: " + bufferSize);
        }
        byte[] data = peekBlock(path, index, bufferSize);
        if (data == null) {
            throw new IllegalArgumentException("Bad buffer size: " + bufferSize);
        }
        return data;
    }

    /**
     * Path-only overload of {@link #peek(String, int, int)} for block 0. The buffer size is
     * not derivable from a path, so powers of two from 512 to 1 MiB are tried until the native
     * side stops rejecting the size with GN_E_ILLEGAL_ARG "Bad buffer size".
     */
    public byte[] peek(String path) throws IOException {
        Objects.requireNonNull(path, "path");
        for (int cap = 512; cap <= (1 << 20); cap <<= 1) {
            byte[] data = peekBlock(path, 0, cap);
            if (data != null) {
                return data;
            }
        }
        throw new IOException("gn_bfile_peek: no buffer size in 512..1 MiB matched " + path);
    }

    /** Null when the native side rejected {@code bufferSize} ("Bad buffer size"). */
    private byte[] peekBlock(String path, int index, int bufferSize) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        MethodHandle h = need(peekH, "gn_bfile_peek");
        try (Arena a = Arena.ofConfined()) {
            MemorySegment p = a.allocateFrom(Path.of(path).toAbsolutePath().toString());
            MemorySegment blockData = a.allocate(bufferSize);
            MemorySegment buf = a.allocate(GN_BUF);
            buf.set(ValueLayout.JAVA_INT, O_ID, -1);
            buf.set(ValueLayout.JAVA_BYTE, O_EMPTY, (byte) 0);
            buf.set(ValueLayout.ADDRESS, O_DATA, blockData);
            buf.set(ValueLayout.JAVA_INT, O_LEN, bufferSize);
            int rc = i32(h, p, index, buf);
            if (rc == GN_E_ILLEGAL_ARG && isBadBufferSize()) {
                return null; // caller may retry with another size
            }
            check(rc);
            if (buf.get(ValueLayout.JAVA_BYTE, O_EMPTY) != 0) {
                return new byte[0];
            }
            return blockData.toArray(ValueLayout.JAVA_BYTE);
        }
    }

    /**
     * Static write of block {@code index} to {@code path} (ABI: {@code gn_bfile_poke}); the
     * block's buffer size is {@code bytes.length}.
     */
    public void poke(String path, int index, byte[] bytes) throws IOException {
        DOWNCALLS.incrementAndGet();
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(bytes, "bytes");
        ensureOpen();
        MethodHandle h = need(pokeH, "gn_bfile_poke");
        try (Arena a = Arena.ofConfined()) {
            MemorySegment p = a.allocateFrom(Path.of(path).toAbsolutePath().toString());
            MemorySegment blockData = a.allocate(bytes.length);
            MemorySegment.copy(bytes, 0, blockData, ValueLayout.JAVA_BYTE, 0, bytes.length);
            MemorySegment buf = a.allocate(GN_BUF);
            buf.set(ValueLayout.JAVA_INT, O_ID, -1);
            buf.set(ValueLayout.JAVA_BYTE, O_EMPTY, (byte) (bytes.length == 0 ? 1 : 0));
            buf.set(ValueLayout.ADDRESS, O_DATA, blockData);
            buf.set(ValueLayout.JAVA_INT, O_LEN, bytes.length);
            check(i32(h, p, index, buf));
        }
    }

    /** Path-only overload of {@link #poke(String, int, byte[])}, writing block 0. */
    public void poke(String path, byte[] bytes) throws IOException {
        poke(path, 0, bytes);
    }

    /** Native error text for a GN_E_ILLEGAL_ARG result, else a generic fallback. */
    private String illegalArgMessage(int rc) {
        String msg = lastError();
        return msg == null || msg.isEmpty() ? "native error " + rc : msg;
    }

    /** True when the last native error is the ABI's "Bad buffer size" (§1.2). */
    private boolean isBadBufferSize() {
        String msg = lastError();
        return msg != null && msg.contains("Bad buffer size");
    }

    /* ---------------- user parameters ---------------- */

    /** Returns null when the parameter does not exist (GN_E_NO_SUCH_ELEMENT). */
    public Integer getParam(long f, String name) throws IOException {
        DOWNCALLS.incrementAndGet();
        Objects.requireNonNull(name, "name");
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            MemorySegment n = a.allocateFrom(name);
            MemorySegment out = a.allocate(ValueLayout.JAVA_INT);
            int rc = i32(getParamH, f, n, out);
            if (rc == GN_E_NO_SUCH_ELEMENT) {
                return null;
            }
            check(rc);
            return out.get(ValueLayout.JAVA_INT, 0);
        }
    }

    public int setParam(long f, String name, int value) throws IOException {
        DOWNCALLS.incrementAndGet();
        Objects.requireNonNull(name, "name");
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            check(i32(setParamH, f, a.allocateFrom(name), value));
            return 0;
        }
    }

    public int clearParams(long f) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        check(i32(clearParamsH, f));
        return 0;
    }

    /** Sets the header write-out order (Hashtable.keys() order, ABI §1.3a). */
    public int setParamOrder(long f, String[] names) throws IOException {
        DOWNCALLS.incrementAndGet();
        Objects.requireNonNull(names, "names");
        ensureOpen();
        try (Arena a = Arena.ofConfined()) {
            check(i32(setParamOrderH, f, joinNulTerminated(a, names), names.length));
            return 0;
        }
    }

    /**
     * Parameter names in native-reported order (not stable across runs, ABI §4 Q1);
     * empty when there are none. Two-phase length negotiation as everywhere else.
     */
    public String[] getParamNames(long f) throws IOException {
        DOWNCALLS.incrementAndGet();
        ensureOpen();
        int cap = 256;
        for (int attempt = 0; attempt < 8; attempt++) {
            try (Arena a = Arena.ofConfined()) {
                MemorySegment buf = a.allocate(cap);
                MemorySegment outBytes = a.allocate(ValueLayout.JAVA_INT);
                MemorySegment outCount = a.allocate(ValueLayout.JAVA_INT);
                outBytes.set(ValueLayout.JAVA_INT, 0, 0);
                outCount.set(ValueLayout.JAVA_INT, 0, 0);
                int rc = i32(getParamNamesH, f, buf, cap, outBytes, outCount);
                int bytes = outBytes.get(ValueLayout.JAVA_INT, 0);
                int count = outCount.get(ValueLayout.JAVA_INT, 0);
                if (rc == 0) {
                    return splitNulTerminated(buf, Math.min(Math.max(bytes, 0), cap), count);
                }
                if (bytes > cap) {
                    cap = bytes; // too small: grow and retry
                    continue;
                }
                check(rc);
            }
        }
        throw new IOException("gn_bfile_get_param_names: size negotiation failed");
    }

    /* ---------------- internals ---------------- */

    private static MemorySegment joinNulTerminated(Arena a, String[] names) {
        byte[][] enc = new byte[names.length][];
        int total = 0;
        for (int i = 0; i < names.length; i++) {
            enc[i] = names[i].getBytes(StandardCharsets.UTF_8);
            total += enc[i].length + 1;
        }
        if (total == 0) {
            return MemorySegment.NULL;
        }
        MemorySegment seg = a.allocate(total);
        long off = 0;
        for (byte[] b : enc) {
            MemorySegment.copy(b, 0, seg, ValueLayout.JAVA_BYTE, off, b.length);
            off += b.length;
            seg.set(ValueLayout.JAVA_BYTE, off++, (byte) 0);
        }
        return seg;
    }

    private static String[] splitNulTerminated(MemorySegment buf, int bytes, int count) {
        if (bytes <= 0 || count <= 0) {
            return new String[0];
        }
        List<String> out = new ArrayList<>(count);
        int start = 0;
        for (int i = 0; i < bytes && out.size() < count; i++) {
            if (buf.get(ValueLayout.JAVA_BYTE, i) == 0) {
                out.add(new String(buf.asSlice(start, i - start).toArray(ValueLayout.JAVA_BYTE),
                    StandardCharsets.UTF_8));
                start = i + 1;
            }
        }
        return out.toArray(new String[0]);
    }

    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException("native buffer backend is closed");
        }
        if (abi == 0) {
            throw new IllegalStateException("native buffer backend is not available");
        }
    }

    /* invokeWithArguments keeps 17 handles readable; boxing is irrelevant while this is
     * scaffolding. Switch to typed invokeExact when LocalBufferFile drives the hot path. */
    private int i32(MethodHandle h, Object... args) {
        try {
            return (int) h.invokeWithArguments(args);
        }
        catch (Throwable t) {
            throw new IllegalStateException("native call failed: " + t, t);
        }
    }

    /** Maps a negative native status to the exception of the draft's §2 table. */
    private void check(int rc) throws IOException {
        if (rc >= 0) {
            return;
        }
        String msg = lastError();
        if (msg == null || msg.isEmpty()) {
            msg = "native error " + rc;
        }
        switch (rc) {
            case GN_E_IO:
                throw new IOException(msg);
            case GN_E_EOF:
                throw new EOFException(msg);
            case GN_E_CLOSED:
                throw new IOException(msg);
            case GN_E_ILLEGAL_ARG:
                throw new IllegalArgumentException(msg);
            case GN_E_NO_SUCH_ELEMENT:
                throw new NoSuchElementException(msg);
            case GN_E_CANCELLED:
                throw new IOException(msg);
            case GN_E_ILLEGAL_STATE:
            case GN_E_BAD_HANDLE:
            case GN_E_ABI:
                throw new IllegalStateException(msg);
            case GN_E_FILE_NOT_FOUND:
                throw new FileNotFoundException(msg);
            case GN_E_INTERNAL:
            default:
                throw new IOException(msg);
        }
    }
}
