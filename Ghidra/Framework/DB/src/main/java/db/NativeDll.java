/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package db;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.security.MessageDigest;
import java.util.Properties;

import ghidra.framework.Application;

/**
 * Loading of the kernel DLL, shared by every FFM client in this package: where the
 * library is, whether it is the build this tree was compiled against, and how one of
 * its symbols becomes a {@link MethodHandle}.
 * <p>
 * Both clients - {@link NativeChainedBackend} ({@code gn_chained_*}) and
 * {@link NativeMemoryView} ({@code gn_mem_*}) - talk to the same {@code
 * ghidra_native.dll}, read the same build-id resource and must agree on the ABI they
 * were compiled against, so they resolve it here instead of each carrying a copy of the
 * resolution chain. That chain is deliberately the one {@link
 * db.buffers.NativeBufferMgrBackend} and {@link NativeTableStorage} already use, so the
 * three features cannot disagree about which DLL is "the" DLL.
 * <p>
 * This class only resolves. It does not load, cache or own a library or an {@link
 * java.lang.foreign.Arena}: each client keeps its own, because that {@code Arena} is
 * what decides how long the mapped library stays in the process, and a client's
 * lifetime is not this utility's business.
 */
final class NativeDll {

	/** Shared with the buffer-manager and table features; never a new switch. */
	private static final String DLL_PROP_SHARED = "ghidra.db.nativeBufferMgr.dll";
	private static final String DLL_PROP_LEGACY = "ghidra.db.native.buffers.dll";
	/** Key of the build-id property in {@value #BUILD_ID_RESOURCE_NAME}. */
	private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
	/** Resource name of the build id, for the error text only. */
	private static final String BUILD_ID_RESOURCE_NAME = "ghidra_native_build.properties";

	private NativeDll() {
		// utility
	}

	/**
	 * DLL resolution, same chain as {@link db.buffers.NativeBufferMgrBackend} and
	 * {@link NativeTableStorage}: the shared, pre-existing property overrides first
	 * (an explicit override must not be shadowed by an installed copy), then
	 * {@link Application#getOSFile}, then a copy already mapped into the process.
	 * @param dllName bare file name of the DLL, e.g. {@code ghidra_native.dll}
	 * @return the DLL to open, or null when none is usable
	 */
	static File locate(String dllName) {
		// An explicit override wins so it cannot be shadowed by an installed copy
		// found through the module registry.
		for (String prop : new String[] { DLL_PROP_SHARED, DLL_PROP_LEGACY }) {
			try {
				String path = System.getProperty(prop);
				if (path != null && !path.isBlank() && new File(path).isFile()) {
					return new File(path);
				}
			}
			catch (Throwable t) {
				// ignore malformed override
			}
		}
		try {
			File f = Application.getOSFile(dllName);
			if (f != null && f.isFile()) {
				return f;
			}
		}
		catch (Throwable t) {
			// module registry unavailable (e.g. app not initialized) - fall through
		}
		try {
			File local = new File(dllName).getAbsoluteFile();
			if (local.isFile() && SymbolLookup.loaderLookup().find("gn_abi_version").isPresent()) {
				return local;
			}
		}
		catch (Throwable t) {
			// loader lookup unavailable - fall through
		}
		return null;
	}

	/**
	 * Check that {@code dll} is the build whose id was compiled into this tree.
	 * <p>
	 * The id is written to the resource by the native build and is the SHA-256 of the
	 * DLL itself, so a stale or foreign {@code ghidra_native.dll} next to the classes
	 * is refused instead of being opened and quietly misbehaving: both clients then
	 * stay on the Java path, which is the documented degradation.
	 * @param dll candidate DLL
	 * @param buildIdResource classpath resource holding the id, e.g.
	 *   {@code /ghidra_native_build.properties}
	 * @return true when the resource names exactly this file's digest
	 */
	static boolean verifyBuildId(File dll, String buildIdResource) {
		String expected = readExpectedBuildId(buildIdResource);
		String actual = expected == null ? null : sha256(dll);
		return actual != null && expected.equalsIgnoreCase(actual);
	}

	/**
	 * Bind one {@code extern "C"} symbol of the kernel to its FFM descriptor.
	 * @param symbols lookup on the loaded library
	 * @param name exported symbol name, e.g. {@code gn_mem_get_into}
	 * @param desc downcall descriptor
	 * @return the downcall handle
	 * @throws IllegalStateException if the library lacks that symbol, i.e. the DLL is
	 *   not the build this tree was compiled against
	 */
	static MethodHandle bind(SymbolLookup symbols, String name, FunctionDescriptor desc) {
		return Linker.nativeLinker()
				.downcallHandle(symbols.find(name)
						.orElseThrow(() -> new IllegalStateException("missing symbol: " + name)),
					desc);
	}

	private static String readExpectedBuildId(String buildIdResource) {
		try (InputStream in = NativeDll.class.getResourceAsStream(buildIdResource)) {
			if (in == null) {
				return null;
			}
			Properties props = new Properties();
			props.load(in);
			String value = props.getProperty(BUILD_ID_KEY);
			return (value == null || value.isBlank()) ? null : value.trim();
		}
		catch (Throwable t) {
			return null;
		}
	}

	private static String sha256(File file) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			byte[] buffer = new byte[65536];
			try (InputStream in = new FileInputStream(file)) {
				int n;
				while ((n = in.read(buffer)) > 0) {
					md.update(buffer, 0, n);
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

	/**
	 * @return the resource name the build id is read from, for diagnostics
	 */
	static String buildIdResourceName() {
		return BUILD_ID_RESOURCE_NAME;
	}
}
