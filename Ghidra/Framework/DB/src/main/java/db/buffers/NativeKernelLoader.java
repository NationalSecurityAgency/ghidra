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

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.security.MessageDigest;

/**
 * A-mode FFM loader facade for the unified Rust native kernel (ghidra_native.dll).
 *
 * Three-step DLL resolution chain:
 * <ol>
 * <li>{@link Application#getOSFile(String)} — searches every module's build/os/&lt;plat&gt;
 * then os/&lt;plat&gt; (we deploy to Ghidra/Framework/DB's win_x86_64 dirs)</li>
 * <li>System property {@code ghidra.native.kernel.dll} (absolute path override)</li>
 * <li>not found → available=false</li>
 * </ol>
 *
 * Gated by {@code ghidra.native.kernel.enabled} (default false). Self-check on load:
 * the SHA-256 of the loaded DLL must match the build-id resource
 * {@code /ghidra_native_build.properties} (written by the build from the produced DLL);
 * gn_abi_version() major (top 16 bits) must equal 1 and gn_native_ping(0x1234,&amp;out)
 * must return 0 with out==0x486E; otherwise WARN "kernel" + available=false.
 * Never throws — every failure degrades silently to pure-Java operation.
 **/
public class NativeKernelLoader {

    private static final String DLL_NAME = "ghidra_native.dll";
    private static final String ENABLED_PROP = "ghidra.native.kernel.enabled";
    private static final String DLL_PROP = "ghidra.native.kernel.dll";
    private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
    private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
    private static final int EXPECTED_MAJOR = 1;

    private static NativeKernelLoader INSTANCE;

    private final boolean available;
    private final int abi;
    private final SymbolLookup handle;
    private final MethodHandle abiH;
    private final MethodHandle lastErrorH;
    private final MethodHandle lastErrorKindH;
    private final MethodHandle pingH;

    private static final NativeKernelLoader UNAVAILABLE =
        new NativeKernelLoader(false, 0, null, null, null, null, null);

    private NativeKernelLoader(boolean available, int abi, SymbolLookup handle, MethodHandle abiH,
            MethodHandle lastErrorH, MethodHandle lastErrorKindH, MethodHandle pingH) {
        this.available = available;
        this.abi = abi;
        this.handle = handle;
        this.abiH = abiH;
        this.lastErrorH = lastErrorH;
        this.lastErrorKindH = lastErrorKindH;
        this.pingH = pingH;
    }

    /** Lazily loads (once) and returns the singleton facade. */
    public static synchronized NativeKernelLoader get() {
        if (INSTANCE == null) {
            INSTANCE = doLoad();
        }
        return INSTANCE;
    }

    /** Alias for {@link #get()} — performs the full load + self-check. */
    public static NativeKernelLoader load() {
        return get();
    }

    private static NativeKernelLoader doLoad() {
        if (!Boolean.getBoolean(ENABLED_PROP)) {
            return UNAVAILABLE; // feature off by default: not a warning condition
        }
        try {
            File dll = locateDll();
            if (dll == null) {
                System.err.println("WARN kernel: " + DLL_NAME
                    + " not found via Application.getOSFile or " + DLL_PROP
                    + "; native kernel disabled");
                return UNAVAILABLE;
            }
            if (!verifyBuildId(dll)) {
                return UNAVAILABLE;
            }
            Arena arena = Arena.global();
            SymbolLookup lib = SymbolLookup.libraryLookup(dll.getAbsolutePath(), arena);
            Linker linker = Linker.nativeLinker();
            MethodHandle abiH = downcall(linker, lib, "gn_abi_version",
                FunctionDescriptor.of(ValueLayout.JAVA_INT));
            MethodHandle lastErrorH = downcall(linker, lib, "gn_last_error",
                FunctionDescriptor.of(ValueLayout.ADDRESS));
            MethodHandle lastErrorKindH = downcall(linker, lib, "gn_last_error_kind",
                FunctionDescriptor.of(ValueLayout.JAVA_INT));
            MethodHandle pingH = downcall(linker, lib, "gn_native_ping",
                FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
                    ValueLayout.JAVA_LONG));

            int ver = (int) abiH.invokeExact();
            if ((ver >>> 16) != EXPECTED_MAJOR) {
                System.err.println("WARN kernel: ABI version mismatch 0x"
                    + Integer.toHexString(ver) + "; expected major " + EXPECTED_MAJOR
                    + "; native kernel disabled");
                return UNAVAILABLE;
            }

            MemorySegment out = Arena.global().allocate(ValueLayout.JAVA_INT, 1);
            out.set(ValueLayout.JAVA_INT, 0, 0);
            int ret = (int) pingH.invokeExact(0x1234, out.address());
            int echo = out.get(ValueLayout.JAVA_INT, 0);
            if (ret != 0 || echo != 0x486E) {
                System.err.println("WARN kernel: smoke self-test failed ret=" + ret
                    + " echo=0x" + Integer.toHexString(echo) + "; native kernel disabled");
                return UNAVAILABLE;
            }
            return new NativeKernelLoader(true, ver, lib, abiH, lastErrorH, lastErrorKindH,
                pingH);
        } catch (Throwable t) {
            System.err.println(
                "WARN kernel: load failed: " + t + "; native kernel disabled");
            return UNAVAILABLE;
        }
    }

    /**
     * Build-id guard: compares the SHA-256 of the actually-loaded DLL against the
     * expected hash published by the build as a classpath resource. A missing
     * resource or a mismatch disables the native kernel with a WARN (never throws).
     */
    private static boolean verifyBuildId(File dll) {
        String expected = readExpectedBuildId();
        if (expected == null) {
            System.err.println("WARN kernel: build-id resource " + BUILD_ID_RESOURCE
                + " missing or unreadable; native kernel disabled");
            return false;
        }
        String actual = sha256(dll);
        if (actual == null) {
            System.err.println("WARN kernel: cannot hash " + dll + "; native kernel disabled");
            return false;
        }
        if (!expected.equalsIgnoreCase(actual)) {
            System.err.println("WARN kernel: build-id mismatch for " + dll
                + " expected=" + expected + " actual=" + actual + "; native kernel disabled");
            return false;
        }
        return true;
    }

    private static String readExpectedBuildId() {
        try (InputStream in = NativeKernelLoader.class.getResourceAsStream(BUILD_ID_RESOURCE)) {
            if (in == null) {
                return null;
            }
            java.util.Properties props = new java.util.Properties();
            props.load(in);
            String v = props.getProperty(BUILD_ID_KEY);
            return (v == null || v.isBlank()) ? null : v.trim();
        } catch (Throwable t) {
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
        } catch (Throwable t) {
            return null;
        }
    }

    private static MethodHandle downcall(Linker linker, SymbolLookup lib, String name,
            FunctionDescriptor desc) {
        return linker.downcallHandle(
            lib.find(name).orElseThrow(() -> new IllegalStateException("missing symbol: " + name)),
            desc);
    }

    private static File locateDll() {
        // The explicit property wins so a test or a developer override cannot be
        // shadowed by an installed copy found through the module registry.
        try {
            String p = System.getProperty(DLL_PROP);
            if (p != null && !p.isBlank()) {
                File f = new File(p);
                if (f.isFile()) {
                    return f;
                }
            }
        } catch (Throwable t) {
            // ignore malformed override
        }
        try {
            File f = Application.getOSFile(DLL_NAME);
            if (f != null && f.isFile()) {
                return f;
            }
        } catch (Throwable t) {
            // module lookup unavailable (e.g. app not initialized) — fall through
        }
        return null;
    }

    public boolean isAvailable() {
        return available;
    }

    /** Raw ABI value, or 0 when unavailable. */
    public int abi() {
        return abi;
    }

    /**
     * Link canary: {ret, echo} from gn_native_ping(seed, &amp;out).
     * Returns {-999, 0} when the kernel is unavailable or the call fails.
     */
    public int[] ping(int seed) {
        if (!available) {
            return new int[] { -999, 0 };
        }
        try {
            MemorySegment out = Arena.global().allocate(ValueLayout.JAVA_INT, 1);
            out.set(ValueLayout.JAVA_INT, 0, 0);
            int ret = (int) pingH.invokeExact(seed, out.address());
            return new int[] { ret, out.get(ValueLayout.JAVA_INT, 0) };
        } catch (Throwable t) {
            return new int[] { -999, 0 };
        }
    }

    public int lastErrorKind() {
        if (!available) {
            return 0;
        }
        try {
            return (int) lastErrorKindH.invokeExact();
        } catch (Throwable t) {
            return 0;
        }
    }

    public String lastErrorMessage() {
        if (!available) {
            return null;
        }
        try {
            MemorySegment p = (MemorySegment) lastErrorH.invokeExact();
            if (p == null || p.address() == 0) {
                return "";
            }
            MemorySegment buf = p.reinterpret(4096);
            int n = 0;
            while (n < 4096 && buf.get(ValueLayout.JAVA_BYTE, n) != 0) {
                n++;
            }
            return new String(buf.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE),
                StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return null;
        }
    }
}
