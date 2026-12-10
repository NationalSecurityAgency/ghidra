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
package db.buffers;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.*;

import db.*;
import ghidra.framework.*;
import ghidra.util.Msg;
import ghidra.util.exception.*;
import ghidra.util.task.TaskMonitor;

/**
 * <code>BufferMgr</code> provides low-level buffer management and caching.
 * Checkpointing and buffer versioning is supported along with an undo/redo
 * capability.
 * <p>
 * L0 stage S2: this class is now a facade.  The implementation lives either in
 * {@link JavaBufferMgr} (the original, unchanged Java implementation) or in the
 * native kernel reached through {@link NativeBufferMgrBackend}.  The
 * implementation is chosen once, at construction time, and stored in a final
 * field; it never changes for the life of the instance.  With the switch off
 * ({@code -Dghidra.db.nativeBufferMgr.enabled} unset/false) every call delegates
 * to {@link JavaBufferMgr} and behaviour is identical to the pre-S2 class.
 * <p>
 * Lock semantics remain in Java: the <code>synchronized</code> boundaries of the
 * original class are preserved here (the native kernel adds no internal lock).
 * The Java-side planes which are not yet native (parameters, pre-cache, recovery,
 * change-map/versioned sources) are implemented here; the save plane (save /
 * saveAs) is native and mirrors JavaBufferMgr.doSave through the S3 ABI.
 */
public class BufferMgr {

	public static final String ALWAYS_PRECACHE_PROPERTY = JavaBufferMgr.ALWAYS_PRECACHE_PROPERTY;

	public static final int DEFAULT_BUFFER_SIZE = JavaBufferMgr.DEFAULT_BUFFER_SIZE;
	public static final int DEFAULT_CHECKPOINT_COUNT = JavaBufferMgr.DEFAULT_CHECKPOINT_COUNT;
	public static final int DEFAULT_CACHE_SIZE = JavaBufferMgr.DEFAULT_CACHE_SIZE;

	/** System property which enables the native buffer manager (S2 switch). */
	private static final String NATIVE_ENABLED_PROPERTY = "ghidra.db.nativeBufferMgr.enabled";
	/** Temporary B1 managed-source gate; default off until G6 (DA51/DA52). */
	static final String NATIVE_MANAGED_ENABLED_PROPERTY = "ghidra.db.nativeManaged.enabled";

	private static final String L0 = "L0 ";

	/** Shared detached storage exposed by DataBuffers whose native release succeeded. */
	private static final byte[] EMPTY_DATA = new byte[0];

	/**
	 * Native-mode plane cache bound. At the 64 KiB maximum buffer size this retains
	 * at most 16 MiB per BufferMgr instance; excess releases are left for GC.
	 */
	private static final int MAX_POOLED_PLANES = 256;

	/** One-time log gates so that a headless log stays greppable without spam. */
	private static boolean nativeActiveLogged = false;
	private static boolean fallbackUnavailableLogged = false;
	private static boolean fallbackIneligibleLogged = false;
	private static boolean fallbackOpenFailedLogged = false;

	/** Native-mode instances, disposed by a shutdown hook (Java mode uses JavaBufferMgr's list). */
	private static HashSet<BufferMgr> nativeInstances = null;
	private static boolean nativeShutdownHookAdded = false;

	private enum Impl {
		JAVA, NATIVE
	}

	/** Implementation chosen at construction; never switched at runtime. */
	private final Impl impl;

	/** Java implementation - non-null exactly when impl == JAVA. */
	private final JavaBufferMgr javaMgr;

	/** Native client - non-null exactly when impl == NATIVE. */
	private final NativeBufferMgrBackend nativeMgr;

	/** Native manager handle (replaced only by an explicit source-file change). */
	private long nativeHandle;
	/** Data calls retired with earlier handles, retained for instance-level observability. */
	private long retiredNativeHandleCalls;
	/** Page views released without a copy back (bytes written in place by the caller). */
	private long viewReleases;
	/** Page views released after a consumer forced a Java array (one copy back). */
	private long materialisedReleases;

	/**
	 * Page views this manager handed out and has not taken back, in hand-out order.  Kept
	 * per instance (never static): a page belongs to exactly one manager's native cache.
	 * The views must be empty before the native handle may be dropped or replaced, because
	 * dropping the handle frees every page still pinned underneath a live Java
	 * {@link java.lang.foreign.MemorySegment} - a dangling view no Java exception can catch.
	 */
	private final Set<DataBuffer> outstandingViews = new LinkedHashSet<>();

	/**
	 * Monotonic generation of this manager's page views.  Advanced when the native handle is
	 * released or replaced; {@link DataBuffer#attachView} records the value into each view so
	 * an accessor can reject a view whose page went with an earlier handle.
	 */
	private volatile long managerGeneration = 1;

	/** Buffer size reported by the chosen implementation. */
	private final int bufferSize;

	/** Native open parameters, retained so the handle can be re-opened on a new source file. */
	private final long approxCacheSize;
	private final int maxUndos;

	/** Current backing file; Java mode retains it only for disposal observability. */
	private BufferFile sourceFile;

	/** Native mode: cache-file parameter store (the Java implementation stores them in its cache file). */
	private final Map<String, Integer> parameters = new LinkedHashMap<>();

	/** Native mode: full-size plane required by the frozen get/create/release ABI. */
	private byte[] ioPlane;

	/**
	 * Native mode: detached planes which a page view is materialised into.  A plane is
	 * recycled only after its buffer was successfully released, and it is handed to exactly
	 * one materialisation at a time, so a live buffer never shares a plane with another.
	 * <p>
	 * Guarded by {@link #planeLock} rather than by this manager's monitor: getData() may be
	 * called on a buffer of another manager, from any thread.  planeLock is a leaf - no other
	 * lock is acquired while it is held - so it cannot deadlock against the manager lock.
	 */
	private final Object planeLock = new Object();

	/** Native mode: pooled planes; every access happens while holding {@link #planeLock}. */
	private final ArrayDeque<byte[]> planePool = new ArrayDeque<>();

	private final Object snapshotLock = new Object();

	/** Native mode: lazy Java recovery orchestration over the native Bm handle. */
	private RecoveryMgr recoveryMgr;

	private boolean corruptedState = false;

	/*
	 * ==================== construction ====================
	 */

	/**
	 * Construct a new buffer manager.
	 * @throws IOException if an IO error occurs
	 */
	public BufferMgr() throws IOException {
		this(null, DEFAULT_BUFFER_SIZE, DEFAULT_CACHE_SIZE, DEFAULT_CHECKPOINT_COUNT);
	}

	/**
	 * Construct a new buffer manager with no source file.
	 * @param requestedBufferSize requested buffer size
	 * @param approxCacheSize approximate cache size in bytes
	 * @param maxUndos maximum number of undo checkpoints
	 * @throws IOException if an IO error occurs
	 */
	public BufferMgr(int requestedBufferSize, long approxCacheSize, int maxUndos)
			throws IOException {
		this(null, requestedBufferSize, approxCacheSize, maxUndos);
	}

	/**
	 * Construct a buffer manager for an existing buffer file.
	 * @param sourceFile source buffer file
	 * @throws IOException if an IO error occurs
	 */
	public BufferMgr(BufferFile sourceFile) throws IOException {
		this(sourceFile, DEFAULT_BUFFER_SIZE, DEFAULT_CACHE_SIZE, DEFAULT_CHECKPOINT_COUNT);
	}

	/**
	 * Construct a buffer manager for an existing buffer file.
	 * @param sourceFile source buffer file
	 * @param approxCacheSize approximate cache size in bytes
	 * @param maxUndos maximum number of undo checkpoints
	 * @throws IOException if an IO error occurs
	 */
	public BufferMgr(BufferFile sourceFile, long approxCacheSize, int maxUndos)
			throws IOException {
		this(sourceFile, 0, approxCacheSize, maxUndos);
	}

	/**
	 * Construct a buffer manager, selecting the implementation exactly once.
	 * @param sourceFile source buffer file or null
	 * @param requestedBufferSize requested buffer size
	 * @param approxCacheSize approximate cache size in bytes
	 * @param maxUndos maximum number of undo checkpoints
	 * @throws IOException if an IO error occurs
	 */
	private BufferMgr(BufferFile sourceFile, int requestedBufferSize, long approxCacheSize,
			int maxUndos) throws FileNotFoundException, IOException {

		this.approxCacheSize = approxCacheSize;
		this.maxUndos = maxUndos;

		NativeBufferMgrBackend backend = null;
		long handle = 0;
		int size = 0;

		if (isNativeRequested()) {
			if (!isNativeEligible(sourceFile)) {
				logIneligibleOnce(sourceFile);
			}
			else {
				backend = NativeBufferMgrBackend.tryLoad();
				if (backend == null) {
					logUnavailableOnce();
				}
				else {
					try {
						handle = backend.open(nativePath(sourceFile),
							sourceFile == null ? requestedBufferSize : 0, approxCacheSize,
							maxUndos);
						size = backend.getBufferSize(handle);
						if (sourceFile != null && size != sourceFile.getBufferSize()) {
							throw new IOException("buffer size mismatch (native=" + size +
								", source=" + sourceFile.getBufferSize() + ")");
						}
					}
					catch (IOException | RuntimeException e) {
						if (handle != 0) {
							try {
								backend.dispose(handle);
							}
							catch (Throwable t) {
								// ignore - already falling back
							}
							handle = 0;
						}
						backend = null;
						logOpenFailedOnce(e);
					}
				}
			}
		}

		if (backend != null) {
			this.impl = Impl.NATIVE;
			this.javaMgr = null;
			this.nativeMgr = backend;
			this.nativeHandle = handle;
			this.bufferSize = size;
			this.sourceFile = sourceFile;
			if (sourceFile != null) {
				seedParameters(sourceFile);
			}
			logNativeActiveOnce(sourceFile);
			addNativeInstance(this);
		}
		else {
			this.impl = Impl.JAVA;
			this.sourceFile = sourceFile;
			this.nativeMgr = null;
			this.nativeHandle = 0;
			JavaBufferMgr mgr =
				new JavaBufferMgr(sourceFile, requestedBufferSize, approxCacheSize, maxUndos);
			mgr.setOwner(this);
			this.javaMgr = mgr;
			this.bufferSize = mgr.getBufferSize();
		}
	}

	/* ==================== native mode selection (S2) ==================== */

	private static boolean isNativeRequested() {
		String value = System.getProperty(NATIVE_ENABLED_PROPERTY);
		if (value == null) {
			return false;
		}
		value = value.trim();
		return "true".equalsIgnoreCase(value) || "1".equals(value);
	}

	static boolean isNativeManagedRequested() {
		String value = System.getProperty(NATIVE_MANAGED_ENABLED_PROPERTY);
		if (value == null) {
			return false;
		}
		value = value.trim();
		return "true".equalsIgnoreCase(value) || "1".equals(value);
	}

	/**
	 * The S1 native kernel serves plain files; B1 also admits managed sources when
	 * both the L0 switch and the temporary managed-source switch are enabled.
	 */
	private static boolean isNativeEligible(BufferFile sourceFile) {
		if (sourceFile == null) {
			return true;
		}
		if (sourceFile instanceof LocalManagedBufferFile) {
			// Old versions are reconstructed read-by-read through the Java version file
			// handler; the native kernel would read the current file by buffer id instead.
			if (((LocalManagedBufferFile) sourceFile).hasVersionFileHandler()) {
				return false;
			}
			return isNativeManagedRequested();
		}
		return sourceFile instanceof LocalBufferFile;
	}

	private static String nativePath(BufferFile sourceFile) {
		if (sourceFile == null) {
			return null;
		}
		return ((LocalBufferFile) sourceFile).getFile().getAbsolutePath();
	}

	private void seedParameters(BufferFile src) throws IOException {
		if (!(src instanceof LocalBufferFile)) {
			return;
		}
		Map<String, Integer> sourceParameters = new LinkedHashMap<>();
		for (String name : src.getParameterNames()) {
			sourceParameters.put(name, src.getParameter(name));
		}
		// Replace only after the complete new source has been read successfully.  A failed
		// read or native source open must leave the previous parameter store untouched.
		parameters.clear();
		parameters.putAll(sourceParameters);
	}

	private static synchronized void logNativeActiveOnce(BufferFile sourceFile) {
		if (nativeActiveLogged) {
			return;
		}
		nativeActiveLogged = true;
		Msg.info(BufferMgr.class, L0 + "native BufferMgr ACTIVE (Java-side planes:" +
			" parameters, pre-cache and recovery; B1 managed change-maps use the native backend)");
	}

	private static synchronized void logUnavailableOnce() {
		if (fallbackUnavailableLogged) {
			return;
		}
		fallbackUnavailableLogged = true;
		Msg.warn(BufferMgr.class, L0 + "native BufferMgr requested but the native backend is" +
			" unavailable (see native-db warnings) - falling back to Java BufferMgr");
	}

	private static synchronized void logIneligibleOnce(BufferFile sourceFile) {
		if (fallbackIneligibleLogged) {
			return;
		}
		fallbackIneligibleLogged = true;
		Msg.warn(BufferMgr.class, L0 + "native BufferMgr: " +
			sourceFile.getClass().getSimpleName() +
			" sources are not supported by the S1 native kernel (no change-map support) -" +
			" this instance falls back to Java BufferMgr");
	}

	private static synchronized void logOpenFailedOnce(Exception e) {
		if (fallbackOpenFailedLogged) {
			return;
		}
		fallbackOpenFailedLogged = true;
		Msg.warn(BufferMgr.class, L0 + "native BufferMgr open failed (" + e.getMessage() +
			") - falling back to Java BufferMgr", e);
	}

	private static synchronized void addNativeInstance(BufferMgr bufMgr) {
		if (nativeInstances == null) {
			nativeInstances = new HashSet<>();
		}
		if (!nativeShutdownHookAdded) {
			nativeShutdownHookAdded = true;
			Runnable cleanupTask = () -> {
				BufferMgr[] list;
				synchronized (BufferMgr.class) {
					if (nativeInstances == null) {
						return;
					}
					list = nativeInstances.toArray(new BufferMgr[nativeInstances.size()]);
				}
				for (BufferMgr mgr : list) {
					try {
						mgr.dispose(true);
					}
					catch (Throwable t) {
						// ignore
					}
				}
			};
			ShutdownHookRegistry.addShutdownHook(cleanupTask,
				ghidra.framework.ShutdownPriority.DISPOSE_FILE_HANDLES);
		}
		nativeInstances.add(bufMgr);
	}

	private static synchronized void removeNativeInstance(BufferMgr bufMgr) {
		if (nativeInstances != null) {
			nativeInstances.remove(bufMgr);
		}
	}

	boolean isNative() {
		return impl == Impl.NATIVE;
	}

	/**
	 * Native manager handle for layers which must bind to this manager (the L1
	 * table backend opens its tree over it).
	 * <p>
	 * The handle is owned <b>exclusively</b> by this manager: callers must never
	 * close, dispose or re-open it, and must not use it after this manager has been
	 * disposed or has switched its source file (the internal
	 * {@code doSetSourceFile(BufferFile)} used by save/saveAs), which replaces the
	 * native handle. This method exists only to cross the
	 * {@code db} / {@code db.buffers} package boundary (decision DA58.4).
	 * @return native handle, or 0 when this manager uses the Java implementation,
	 * is closed, or is disposed
	 */
	public long getNativeHandle() {
		return nativeHandle;
	}

	private long handle() throws IOException {
		if (nativeHandle == 0) {
			throw new ClosedException();
		}
		return nativeHandle;
	}

	/** Full-size plane required by the frozen native get/create/release ABI. */
	private byte[] plane() {
		if (ioPlane == null) {
			ioPlane = new byte[bufferSize];
		}
		return ioPlane;
	}

	/**
	 * A detached plane for {@link DataBuffer#getData()} to materialise a page view into, or
	 * null when the pool holds no plane of that exact length (the caller then allocates one).
	 * <p>
	 * Exact length matters: a pooled plane is one whole cache page and a view is exactly one
	 * page long, so a longer plane would leave bytes of a previous buffer visible past the end
	 * of the view, and a shorter one would overflow.  Taking the plane out of the pool is what
	 * makes the array the single owner of those bytes for the lifetime of the buffer, exactly
	 * as recycleBufferPlane() does for the copying release path and as JavaBufferMgr's
	 * recycled DataBuffers do in Java mode.
	 * @param len required plane length in bytes
	 * @return detached plane of exactly {@code len} bytes, or null
	 */
	byte[] materialisationPlane(int len) {
		synchronized (planeLock) {
			// The pool normally holds only full pages, so this finds a plane immediately;
			// the rotation keeps a mismatched plane available for a later materialisation.
			for (int i = planePool.size(); i > 0; i--) {
				byte[] plane = planePool.pollFirst();
				if (plane.length == len) {
					return plane;
				}
				planePool.offerLast(plane);
			}
		}
		return null;
	}

	/**
	 * Return a detached plane to the pool.  The caller must hold no further reference to it:
	 * once pooled, the next materialisation of a page view overwrites its bytes and gives it
	 * to another buffer.
	 * @param plane detached plane, may be null
	 */
	private void recyclePlane(byte[] plane) {
		if (plane == null || plane.length != bufferSize) {
			return;
		}
		synchronized (planeLock) {
			if (planePool.size() < MAX_POOLED_PLANES) {
				planePool.offerLast(plane);
			}
		}
	}

	/** Must be called only after a successful native release. */
	private void recycleBufferPlane(DataBuffer buf) {
		byte[] plane = buf.getData();
		buf.setData(EMPTY_DATA);
		recyclePlane(plane);
	}

	private byte[] planeOf(DataBuffer buf) {
		byte[] plane = plane();
		int n = Math.min(buf.length(), plane.length);
		if (n > 0) {
			buf.get(0, plane, 0, n);
		}
		if (n < plane.length) {
			Arrays.fill(plane, n, plane.length, (byte) 0);
		}
		return plane;
	}

	/**
	 * Strip the FFM client's export-name wrapper so the Java exception text is preserved.
	 * The client prefixes kernel text with the export that failed
	 * ("gn_bmgr_get_buffer: Invalid buffer: 7"); the Java exception contract carries the
	 * bare kernel text ("Invalid buffer: 7").  A legacy "export: " prefix is also stripped.
	 * @param e native failure
	 * @return normalised kernel text
	 */
	private static String nativeText(IOException e) {
		return normaliseNativeText(e.getMessage());
	}

	/**
	 * @param msg native failure message
	 * @return message with the "gn_bmgr_&lt;export&gt;: " (or legacy "export: ") wrapper removed
	 */
	private static String normaliseNativeText(String msg) {
		if (msg == null) {
			return "";
		}
		if (msg.startsWith("gn_bmgr_")) {
			int delim = msg.indexOf(": ");
			if (delim > 0) {
				return msg.substring(delim + 2);
			}
		}
		if (msg.startsWith("export: ")) {
			return msg.substring("export: ".length());
		}
		return msg;
	}

	/**
	 * @param text normalised native text
	 * @return true if this is the kernel's reply for a free/empty buffer id
	 */
	private static boolean isFreeIndexText(String text) {
		return "Invalid buffer".equals(text) || text.startsWith("Invalid buffer: ");
	}

	private static IOException nativeIo(IOException e) {
		return new IOException(nativeText(e), e);
	}

	/**
	 * Native-mode counterpart of the Java handleCorruptionException(...) contract.
	 * @param exception exception
	 * @param errorText associated error text
	 * @throws IOException exception thrown if instance of IOException
	 */
	private void handleNativeCorruption(Exception exception, String errorText) throws IOException {
		if (exception instanceof ClosedException) {
			throw (IOException) exception;
		}
		Msg.error(this, errorText, exception);
		corruptedState = true;
		if (nativeHandle != 0) {
			try {
				nativeMgr.setCorruptedState(nativeHandle);
			}
			catch (Throwable t) {
				// ignore - native manager may already be gone
			}
		}
		if (exception instanceof IOException) {
			throw nativeIo((IOException) exception);
		}
		if (!(exception instanceof RuntimeException)) {
			exception = new RuntimeException(errorText, exception);
		}
		throw (RuntimeException) exception;
	}

	/*
	 * ==================== observability / source ====================
	 */

	/**
	 * Enable pre-cache of the source file, if enabled.
	 */
	public void enablePreCache() {
		if (isNative()) {
			return; // pre-cache remains Java-side (S4)
		}
		javaMgr.enablePreCache();
	}

	/**
	 * Indicate that the buffer manager state is corrupted.
	 */
	public void setCorruptedState() {
		if (isNative()) {
			corruptedState = true;
			try {
				if (nativeHandle != 0) {
					nativeMgr.setCorruptedState(nativeHandle);
				}
			}
			catch (IOException e) {
				// ignore
			}
			return;
		}
		javaMgr.setCorruptedState();
	}

	/**
	 * @return true if the buffer manager state is corrupted
	 */
	public boolean isCorrupted() {
		if (isNative()) {
			return corruptedState;
		}
		return javaMgr.isCorrupted();
	}

	/**
	 * @return number of locked buffers
	 */
	public synchronized int getLockCount() {
		if (isNative()) {
			try {
				return nativeMgr.getLockCount(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr getLockCount failed", e);
				return 0;
			}
		}
		return javaMgr.getLockCount();
	}

	/**
	 * @return buffer size
	 */
	public int getBufferSize() {
			return bufferSize;
	}

	/**
	 * @return source buffer file or null
	 */
	public BufferFile getSourceFile() {
		if (isNative()) {
			return sourceFile;
		}
		return javaMgr.getSourceFile();
	}

	/**
	 * Read a buffer-manager parameter from the cache-file parameter store.
	 * @param name parameter name
	 * @return parameter value
	 * @throws NoSuchElementException if the parameter does not exist
	 */
	int getParameter(String name) throws NoSuchElementException {
		if (isNative()) {
			Integer value = parameters.get(name);
			if (value == null) {
				throw new NoSuchElementException(name);
			}
			return value;
		}
		return javaMgr.getParameter(name);
	}

	/**
	 * Set a buffer-manager parameter in the cache-file parameter store.
	 * @param name parameter name
	 * @param value parameter value
	 */
	void setParameter(String name, int value) {
		if (isNative()) {
			parameters.put(name, value);
			return;
		}
		javaMgr.setParameter(name, value);
	}

	/*
	 * ==================== dispose ====================
	 */

	/**
	 * Dispose of all buffer manager resources including any source buffer file.
	 */
	public void dispose() {
		dispose(false);
	}

	/**
	 * Dispose of all buffer manager resources including any source buffer file.
	 * @param keepRecoveryData true if existing snapshot recovery files should not be deleted
	 */
	public void dispose(boolean keepRecoveryData) {
		dispose(keepRecoveryData, false);
	}

	/**
	 * Dispose of all buffer manager resources, optionally releasing the native handle even
	 * though page views are still counted.
	 * @param keepRecoveryData true if existing snapshot recovery files should not be deleted
	 * @param releasingLeakedViews true only from {@link #finalize()}: skip the
	 *            unreleased-view guard and release the handle anyway.  The outstanding views
	 *            are deliberately left counted, so the diagnostic line below still names the
	 *            leak; the kernel reports the views it had to reclaim
	 *            ({@code bmgr.rs try_dispose}).
	 */
	private void dispose(boolean keepRecoveryData, boolean releasingLeakedViews) {

		synchronized (snapshotLock) {

			if (!isNative()) {
				Msg.debug(BufferMgr.class, "L1-B1 BufferMgr dispose impl=" + impl +
					" sourceClass=" + (sourceFile == null ? "null" : sourceFile.getClass().getName()) +
					" handleCalls=0");
				javaMgr.dispose(keepRecoveryData);
				return;
			}

			synchronized (this) {
				// Dropping the handle frees every page pinned by it (gn_bmgr_dispose drops the
				// Bm).  Refuse while a page view is still out, so the mistake is reported here
				// instead of surfacing later as a segfault or silent heap corruption.
				if (!releasingLeakedViews) {
					requireNoOutstandingViews("dispose the BufferMgr");
				}
				long instanceCalls = retiredNativeHandleCalls +
					(nativeHandle == 0 ? 0 : nativeMgr.handleCalls(nativeHandle));
				Msg.debug(BufferMgr.class, "L1-B1 BufferMgr dispose impl=" + impl +
					" sourceClass=" + (sourceFile == null ? "null" : sourceFile.getClass().getName()) +
					" handleCalls=" + instanceCalls + " viewReleases=" + viewReleases +
					" materialisedReleases=" + materialisedReleases +
					" viewToArrayBytes=" + DataBuffer.viewToArrayBytes() +
					" arrayToViewBytes=" + DataBuffer.arrayToViewBytes() +
					" viewScalarReads=" + DataBuffer.viewScalarReads() +
					" " + NativeAllocCounters.summary() +
					" " + db.NativeWriteCounters.summary());
				removeNativeInstance(this);
				if (recoveryMgr != null) {
					if (!keepRecoveryData) {
						try {
							recoveryMgr.dispose();
						}
						catch (RuntimeException e) {
							Msg.warn(this, "Unable to clean native recovery files during dispose", e);
						}
					}
					recoveryMgr = null;
				}
				if (nativeHandle != 0) {
					try {
						nativeMgr.dispose(nativeHandle);
					}
					catch (IOException e) {
						Msg.error(this, "L0 native BufferMgr dispose failed", e);
					}
					nativeHandle = 0;
				}
				// Every page pinned by that handle is gone: retire the views which named it.
				nextGeneration();
				if (sourceFile != null) {
					sourceFile.dispose();
					sourceFile = null;
				}
				parameters.clear();
				ioPlane = null;
				synchronized (planeLock) {
					planePool.clear();
				}
				corruptedState = false;
			}
		}
	}

	@Override
	protected void finalize() throws Throwable {
		try {
			dispose(true);
		}
		catch (AssertException e) {
			/*
			 * A page view holds a reference to the manager that pinned it, so reaching the
			 * finalizer with views still counted means those views were dropped by a caller
			 * without a release and nothing can read their pages any more.  Report the leak and
			 * give the handle up; the set is left alone so the count still tells which buffers
			 * were leaked (the kernel reports the views it reclaims in try_dispose).
			 */
			Msg.warn(this, "BufferMgr finalized with unreleased page views; releasing the" +
				" native handle anyway", e);
			dispose(true, true);
		}
		super.finalize();
	}

	/*
	 * ==================== buffer plane ====================
	 */

	/**
	 * Get the buffer with the specified id.
	 * @param id buffer id
	 * @return data buffer
	 * @throws IOException if an IO error occurs
	 */
	public synchronized DataBuffer getBuffer(int id) throws IOException {
			if (isNative()) {
				if (corruptedState) {
					throw new IOException("Corrupted BufferMgr state");
				}
				try {
					// Zero copy: the page stays pinned and the buffer reads and writes its memory
					// in place. Nothing is copied on this path.
					NativeBufferMgrBackend.PinnedPage page = nativeMgr.pinBuffer(handle(), id);
					if (page.empty()) {
						// An empty buffer has no bytes to view. It is pinned all the same, so it is
						// unpinned here (best effort - the id is reported invalid either way) to
						// keep the pin count balanced.
						try {
							nativeMgr.unpinBuffer(handle(), id, null, false, true);
						}
						catch (IOException ignored) {
							// the id is invalid; the exception below is the reportable outcome
						}
						throw new IOException("Invalid buffer: " + id);
					}
					DataBuffer buf = new DataBuffer();
					NativeAllocCounters.countBufferWrapper();
					buf.attachView(page.segment(), this, managerGeneration);
					buf.setId(id);
					outstandingViews.add(buf);
					return buf;
				}
				catch (IOException e) {
					String text = nativeText(e);
					if (isFreeIndexText(text) || text.startsWith("Corrupted BufferMgr")) {
						throw new IOException(text, e);
					}
					throw nativeIo(e);
				}
			}
			return javaMgr.getBuffer(id);
	}

	/**
	 * Create a new buffer.
	 * @return a locked data buffer with a newly allocated id
	 * @throws IOException if an IO error occurs
	 */
	public DataBuffer createBuffer() throws IOException {
		if (isNative()) {
			synchronized (snapshotLock) {
				synchronized (this) {
					if (corruptedState) {
						throw new IOException("Corrupted BufferMgr state");
					}
					try {
						// Zero copy: the new page is allocated and pinned, and the returned buffer
						// writes its bytes in place.
						NativeBufferMgrBackend.PinnedPage page = nativeMgr.createBufferView(handle());
						DataBuffer buf = new DataBuffer();
						NativeAllocCounters.countBufferWrapper();
						buf.attachView(page.segment(), this, managerGeneration);
						buf.setId(page.id());
						buf.setDirty(true);
						buf.setEmpty(false);
						outstandingViews.add(buf);
						return buf;
					}
					catch (IOException e) {
						throw nativeIo(e);
					}
				}
			}
		}
		return javaMgr.createBuffer();
	}

	/**
	 * Release buffer back to buffer manager.
	 * @param buf data buffer
	 * @throws IOException if IO error occurs
	 */
	public void releaseBuffer(DataBuffer buf) throws IOException {
			/*
			 * A second release of the same buffer is a caller bug, and it used to be reported by
			 * the kernel instead: the buffer has no page any more, so releaseNativeBuffer()
			 * handed down a wrongly sized plane and the "Bad buffer size" replay marked this
			 * manager corrupted for the rest of its life.  Catch it before any page is touched,
			 * so the mistake costs the caller an exception and nothing else.
			 */
			if (buf.isReleased()) {
				throw new AssertException(
					"Buffer " + buf.getId() + " was already released to the buffer manager");
			}
			if (isNative()) {
				if (corruptedState) {
					throw new IOException("Corrupted BufferMgr state");
				}
				try {
					// JavaBufferMgr.releaseBuffer() splits by dirtiness first: a dirty buffer goes
					// through releaseDirtyBuffer(), which locks snapshotLock and then this; a clean
					// buffer goes through releaseCleanBuffer(), which locks this only.  The whole
					// native body, including the shared ioPlane write in planeOf(), must run inside
					// those same locks (Java locks outside the Rust lock, l0-abi-draft.md:227).
					if (buf.isDirty()) {
						synchronized (snapshotLock) {
							synchronized (this) {
								if (buf.hasView()) {
									releaseNativeView(buf, true);
								}
								else {
									releaseNativeBuffer(buf, true);
								}
							}
						}
					}
					else {
						synchronized (this) {
							if (buf.hasView()) {
								releaseNativeView(buf, false);
							}
							else {
								releaseNativeBuffer(buf, false);
							}
						}
					}
				}
				catch (Exception e) {
					handleNativeCorruption(e, "BufferMgr buffer release failed");
				}
				return;
			}
			javaMgr.releaseBuffer(buf);
	}

	/**
	 * Native body of releaseBuffer(), factored out so it runs under the same lock nesting
	 * JavaBufferMgr uses: snapshotLock then this for a dirty buffer, this only for a clean one.
	 * Nothing here may touch the shared ioPlane outside those locks.
	 * @param buf data buffer
	 * @param dirty buf.isDirty() as read by the caller (releaseBuffer() commits to one path)
	 * @throws IOException if IO error occurs
	 */
	private void releaseNativeBuffer(DataBuffer buf, boolean dirty) throws IOException {
		int id = buf.getId();
		boolean empty = buf.isEmpty();
		byte[] data = (empty && buf.length() == 0) ? null : planeOf(buf);
		try {
			nativeMgr.releaseBuffer(handle(), id, data, dirty, empty);
		}
		catch (IOException e) {
			String text = nativeText(e);
			if ("Invalid buffer state".equals(text)) {
				// releaseClean/DirtyBuffer() report an unlocked or unknown buffer with
				// AssertException(); keep that type and text, and keep the corruption
				// side effect that handleCorruptionException() applies below.
				throw new AssertException();
			}
			throw nativeIo(e);
		}
		if (dirty) {
			buf.setDirty(false); // releaseDirtyBuffer() clears the caller's dirty flag
		}
		recycleBufferPlane(buf);
	}

	/**
	 * @return number of page views this manager handed out and has not taken back
	 */
	synchronized int getOutstandingViewCount() {
		return outstandingViews.size();
	}

	/**
	 * @return current generation of this manager's page views
	 */
	long getManagerGeneration() {
		return managerGeneration;
	}

	/**
	 * Advance the page-view generation.  Called only once the native handle behind the
	 * current views has been released or replaced, so every view of the previous generation
	 * is stale.  Views are required to be empty at that point; the counter is bumped anyway
	 * so a view which outlived the handle (a bug, or a handle released outside these
	 * methods) fails with an IllegalStateException instead of touching freed memory.
	 */
	private void nextGeneration() {
		managerGeneration++;
	}

	/**
	 * Refuse to drop or replace the native handle while this manager still owns page views.
	 * Dropping the handle frees every page still pinned underneath a live Java
	 * {@link java.lang.foreign.MemorySegment}: the view would dangle, the JVM would read or
	 * write freed memory, and no Java exception could be raised for it afterwards.  Failing
	 * here keeps that mistake visible and catchable.
	 * @param operation operation about to run, for the message
	 * @throws AssertException if any page view this manager handed out is unreleased
	 */
	private void requireNoOutstandingViews(String operation) {
		if (outstandingViews.isEmpty()) {
			return;
		}
		DataBuffer first = outstandingViews.iterator().next();
		throw new AssertException("Cannot " + operation + " while " + outstandingViews.size() +
			" buffer page view(s) are unreleased (first unreleased buffer id=" + first.getId() +
			"); release every buffer first");
	}

	/**
	 * Detach every page view this manager still counts, because the pages behind them are
	 * being freed.  Used only where the manager cannot keep its handle (a failed recovery
	 * leaves a ledger nobody can trust), so the views have to die: detaching makes every later
	 * access fail with {@code IllegalStateException} - the pages are gone either way - and
	 * empties the outstanding-view set so the handle can be disposed without tripping
	 * {@link #requireNoOutstandingViews(String)}.  Callers must report the count.
	 * @return number of views which were detached
	 */
	private int detachOutstandingViews() {
		int count = outstandingViews.size();
		for (DataBuffer view : outstandingViews) {
			view.detachView();
		}
		outstandingViews.clear();
		return count;
	}

	/**
	 * Native body of releaseBuffer() for a page view. The bytes never left native memory, so
	 * there is no plane to copy: the page is unpinned and stays exactly as the caller left it.
	 * Only a buffer whose array was forced out by a consumer ({@link DataBuffer#getData()})
	 * hands a copy back, and that copy is the array the consumer worked on.
	 * <p>
	 * Must run under the same lock nesting as {@link #releaseNativeBuffer(DataBuffer, boolean)}:
	 * snapshotLock then this for a dirty buffer, this only for a clean one.
	 * @param buf data buffer holding the page view
	 * @param dirty buf.isDirty() as read by the caller (releaseBuffer() commits to one path)
	 * @throws IOException if IO error occurs
	 */
	private void releaseNativeView(DataBuffer buf, boolean dirty) throws IOException {
		int id = buf.getId();
		/*
		 * A view pinned by an earlier handle must never reach the current kernel: its id was
		 * allocated by a Bm which is gone, so unpinning it here would hand a stranger's id to
		 * the new handle - the new kernel either rejects it (sticky corruption) or, worse,
		 * frees the page of a buffer this manager still owns.  The handles are replaced only
		 * once the outstanding views are empty, so this is the backstop for a handle released
		 * outside dispose()/doSetSourceFile(); the page is gone either way and the buffer is
		 * detached so later access fails loudly.
		 */
		if (buf.hasView() && buf.getViewGeneration() != managerGeneration) {
			long staleGeneration = buf.getViewGeneration();
			buf.detachView();
			outstandingViews.remove(buf);
			throw new AssertException("Cannot release buffer " + id + ": its page view belongs" +
				" to buffer-manager generation " + staleGeneration + " but the manager is now at" +
				" generation " + managerGeneration + "; the page was released with the previous" +
				" native handle, so the buffer was detached instead of unpinned");
		}
		// null means "edited in place, nothing to copy back"; a non-null array is a buffer
		// whose bytes were materialised for a consumer and must travel to the page.
		byte[] copied = buf.materialisedData();
		if (copied == null) {
			viewReleases++;
		}
		else {
			materialisedReleases++;
		}
		try {
			try {
				nativeMgr.unpinBuffer(handle(), id, copied, dirty, buf.isEmpty());
			}
			catch (IOException e) {
				String text = nativeText(e);
				if ("Invalid buffer state".equals(text)) {
					// Same contract as the copied path: releaseClean/DirtyBuffer() report an
					// unlocked or unknown buffer with AssertException().
					throw new AssertException();
				}
				throw nativeIo(e);
			}
			if (dirty) {
				buf.setDirty(false); // releaseDirtyBuffer() clears the caller's dirty flag
			}
			/*
			 * The array a consumer forced out of the page is the plane of this buffer: it has
			 * just travelled back to the page, and detachView() below drops the buffer's own
			 * reference to it, so it is detached in exactly the sense recycleBufferPlane()
			 * requires - nothing but the caller's copy names it, and the next materialisation
			 * refills it from a page.  Only a released plane may be pooled, which is why this
			 * runs after a successful unpin: on a rejected unpin the page still belongs to this
			 * buffer and its bytes must not be handed to another one.
			 */
			recyclePlane(copied);
		}
		finally {
			/*
			 * The buffer is released from the Java side whatever the kernel said, so a failed
			 * unpin cannot leave a DataBuffer which still reads a page the manager may pool or
			 * free next.  The kernel validates before it touches its pin table
			 * (bmgr.rs unpin_buffer_view_inner: "every check runs before the view is touched"),
			 * so a rejected unpin leaves the plane pinned and the caller could in principle
			 * retry - but this DataBuffer is the caller's only handle on it, so retrying is not
			 * possible and the pin would leak instead.  Detaching keeps the Java state honest
			 * and leaves that leak where dispose() reports it: gn_bmgr_dispose names the views
			 * it has to reclaim.
			 */
			buf.detachView();
			outstandingViews.remove(buf);
		}
	}

	/**
	 * Delete the buffer with the specified id.
	 * @param id buffer id
	 * @throws IOException if an IO error occurs
	 */
	public void deleteBuffer(int id) throws IOException {
		if (isNative()) {
			synchronized (snapshotLock) {
				synchronized (this) {
					if (corruptedState) {
						throw new IOException("Corrupted BufferMgr state");
					}
					try {
						nativeMgr.deleteBuffer(handle(), id);
					}
					catch (Exception e) {
						handleNativeCorruption(e, "BufferMgr buffer delete failed");
					}
				}
			}
			return;
		}
		javaMgr.deleteBuffer(id);
	}

	/*
	 * ==================== transaction plane ====================
	 */

	/**
	 * @return true if the current state is at a checkpoint
	 */
	public boolean atCheckpoint() {
		if (isNative()) {
			try {
				return nativeMgr.atCheckpoint(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr atCheckpoint failed", e);
				return true;
			}
		}
		return javaMgr.atCheckpoint();
	}

	/**
	 * Set the maximum number of undo checkpoints.
	 * @param maxUndos maximum number of undo checkpoints
	 */
	public void setMaxUndos(int maxUndos) {
		if (isNative()) {
			synchronized (snapshotLock) {
				synchronized (this) {
					try {
						nativeMgr.setMaxUndos(handle(), maxUndos);
					}
					catch (IOException e) {
						Msg.error(this, "L0 native BufferMgr setMaxUndos failed", e);
					}
				}
			}
			return;
		}
		javaMgr.setMaxUndos(maxUndos);
	}

	/**
	 * Clear all checkpoints and undo/redo capabilities.
	 */
	public void clearCheckpoints() {
		if (isNative()) {
			synchronized (snapshotLock) {
				synchronized (this) {
					try {
						nativeMgr.clearCheckpoints(handle());
					}
					catch (IOException e) {
						Msg.error(this, "L0 native BufferMgr clearCheckpoints failed", e);
					}
				}
			}
			return;
		}
		javaMgr.clearCheckpoints();
	}

	/**
	 * @return maximum number of undo checkpoints
	 */
	public int getMaxUndos() {
		if (isNative()) {
			try {
				return nativeMgr.getMaxUndos(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr getMaxUndos failed", e);
				return maxUndos;
			}
		}
		return javaMgr.getMaxUndos();
	}

	/**
	 * Flush every native transaction pin (L1′ step 3). Called at DBHandle
	 * transaction boundaries before checkpoint/undo/redo/save so no boundary
	 * ever observes a locked buffer. The native manager also flushes internally;
	 * this hook is the explicit boundary and keeps the Java/native contract
	 * visible at the transaction layer.
	 */
	public void flushNativePins() {
		if (isNative()) {
			synchronized (this) {
				try {
					nativeMgr.unpinAll(handle());
				}
				catch (IOException e) {
					throw new RuntimeException(nativeText(e), e);
				}
			}
		}
	}

	/**
	 * Create a new checkpoint.
	 * @return true if the checkpoint was created
	 */
	public boolean checkpoint() {
		if (isNative()) {
			synchronized (snapshotLock) {
				synchronized (this) {
					if (corruptedState) {
						throw new IllegalStateException("Corrupted BufferMgr state");
					}
					try {
						return nativeMgr.checkpoint(handle());
					}
					catch (IOException e) {
						throw new RuntimeException(nativeText(e), e);
					}
				}
			}
		}
		return javaMgr.checkpoint();
	}

	/**
	 * @return modCount - the number of buffer modifications
	 */
	public synchronized long getModCount() {
		if (isNative()) {
			if (corruptedState) {
				throw new IllegalStateException("Corrupted BufferMgr state");
			}
			try {
				return nativeMgr.getModCount(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr getModCount failed", e);
				return 0;
			}
		}
		return javaMgr.getModCount();
	}

	/**
	 * @return true if changes have been made since the last checkpoint
	 */
	public synchronized boolean isChanged() {
		if (isNative()) {
			try {
				return nativeMgr.isChanged(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr isChanged failed", e);
				return false;
			}
		}
		return javaMgr.isChanged();
	}

	/**
	 * @return true if undo checkpoints exist
	 */
	public boolean hasUndoCheckpoints() {
		if (isNative()) {
			try {
				return nativeMgr.hasUndo(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr hasUndoCheckpoints failed", e);
				return false;
			}
		}
		return javaMgr.hasUndoCheckpoints();
	}

	/**
	 * @return true if redo checkpoints exist
	 */
	public boolean hasRedoCheckpoints() {
		if (isNative()) {
			try {
				return nativeMgr.hasRedo(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr hasRedoCheckpoints failed", e);
				return false;
			}
		}
		return javaMgr.hasRedoCheckpoints();
	}

	/**
	 * @return the number of undoable checkpoints
	 */
	public int getAvailableUndoCount() {
		if (isNative()) {
			try {
				return nativeMgr.getUndoCount(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr getAvailableUndoCount failed", e);
				return 0;
			}
		}
		return javaMgr.getAvailableUndoCount();
	}

	/**
	 * @return the number of redoable checkpoints
	 */
	public int getAvailableRedoCount() {
		if (isNative()) {
			try {
				return nativeMgr.getRedoCount(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr getAvailableRedoCount failed", e);
				return 0;
			}
		}
		return javaMgr.getAvailableRedoCount();
	}

	/**
	 * Undo the last checkpoint.
	 * @param redoable true to allow redo
	 * @return true if the undo was successful
	 * @throws IOException if an IO error occurs
	 */
	public boolean undo(boolean redoable) throws IOException {
		if (isNative()) {
			synchronized (snapshotLock) {
				synchronized (this) {
					try {
						return nativeMgr.undo(handle(), redoable);
					}
					catch (IOException e) {
						throw nativeIo(e);
					}
				}
			}
		}
		return javaMgr.undo(redoable);
	}

	/**
	 * Redo the last undo.
	 * @return true if the redo was successful
	 */
	public boolean redo() {
		if (isNative()) {
			synchronized (snapshotLock) {
				synchronized (this) {
					try {
						return nativeMgr.redo(handle());
					}
					catch (IOException e) {
						throw new RuntimeException(nativeText(e), e);
					}
				}
			}
		}
		return javaMgr.redo();
	}

	/*
	 * ==================== save plane (Java side; reads native buffers through the facade) ====================
	 */

	/**
	 * @return true if this buffer manager may be saved
	 * @throws IOException if an IO error occurs
	 */
	public boolean canSave() throws IOException {
		if (isNative()) {
			if (corruptedState) {
				return false;
			}
			if (sourceFile instanceof ManagedBufferFile) {
				return ((ManagedBufferFile) sourceFile).canSave();
			}
			return false;
		}
		return javaMgr.canSave();
	}

	/**
	 * @return true if changes have been made since the last recovery snapshot
	 */
	public synchronized boolean modifiedSinceSnapshot() {
		if (isNative()) {
			try {
				return nativeMgr.modifiedSinceSnapshot(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr modifiedSinceSnapshot failed", e);
				return false;
			}
		}
		return javaMgr.modifiedSinceSnapshot();
	}

	/**
	 * Save the state of this buffer manager to a new version of the source file.
	 * @param comment version comment or null
	 * @param changeSet change set or null
	 * @param monitor task monitor or null
	 * @throws IOException if an IO error occurs
	 * @throws CancelledException if the operation is cancelled
	 */
	public void save(String comment, DBChangeSet changeSet, TaskMonitor monitor)
			throws IOException, CancelledException {

		if (!isNative()) {
			javaMgr.save(comment, changeSet, monitor);
			return;
		}

		synchronized (snapshotLock) {
			synchronized (this) {
				if (!(sourceFile instanceof ManagedBufferFile)) {
					throw new IOException("Save not allowed");
				}
				if (corruptedState) {
					throw new IOException("Corrupted BufferMgr state");
				}
				if (getLockCount() != 0) {
					throw new IOException("Attempted save while buffers are locked");
				}
				if (monitor == null) {
					monitor = TaskMonitor.DUMMY;
				}
				boolean oldCancelState = monitor.isCancelEnabled();
				ManagedBufferFile outFile = null;
				monitor.setMessage("Waiting for pre-save to complete...");
				if (sourceFile instanceof LocalManagedBufferFile) {
					outFile = ((LocalManagedBufferFile) sourceFile).getSaveFile(monitor);
				}
				else {
					monitor.setCancelEnabled(false);
					outFile = ((ManagedBufferFile) sourceFile).getSaveFile();
					monitor.setCancelEnabled(oldCancelState && !monitor.isCancelled());
				}
				if (outFile == null) {
					throw new IOException("Save not allowed");
				}
				boolean success = false;
				try {
					if (comment != null) {
						outFile.setVersionComment(comment);
					}
					doSaveNative(outFile, false, monitor);
					monitor.setCancelEnabled(false);
					if (changeSet != null) {
						BufferFile changeFile = ((ManagedBufferFile) sourceFile).getSaveChangeDataFile();
						if (changeFile != null) {
							monitor.setMessage("Saving change data...");
							DBHandle changeHandle = new DBHandle(outFile.getBufferSize());
							changeSet.write(changeHandle, false);
							changeHandle.saveAs(changeFile, true, null);
							changeHandle.close();
						}
					}
					monitor.setMessage("Completing file save...");
					clearRecoveryFilesChecked();
					success = true;
				}
				finally {
					((ManagedBufferFile) sourceFile).saveCompleted(success);
					monitor.setCancelEnabled(oldCancelState && !monitor.isCancelled());
				}
				doSetSourceFile(outFile);
			}
		}
	}

	/**
	 * Save the current state of this buffer manager to the specified buffer file.
	 * @param outFile output buffer file
	 * @param associateWithNewFile true to associate this buffer manager with the new file
	 * @param monitor task monitor or null
	 * @throws IOException if an IO error occurs
	 * @throws CancelledException if the operation is cancelled
	 */
	public void saveAs(BufferFile outFile, boolean associateWithNewFile, TaskMonitor monitor)
			throws IOException, CancelledException {

		if (!isNative()) {
			javaMgr.saveAs(outFile, associateWithNewFile, monitor);
			return;
		}

		synchronized (snapshotLock) {
			synchronized (this) {
				if (corruptedState) {
					throw new IOException("Corrupted BufferMgr state");
				}
				if (outFile.getIndexCount() != 0) {
					throw new IllegalArgumentException("Empty buffer file must be provided");
				}
				if (getLockCount() != 0) {
					throw new IOException("Attempted saveAs while buffers are locked");
				}
				if (monitor == null) {
					monitor = TaskMonitor.DUMMY;
				}
				int indexCnt = getAllocatedBufferCount() + getFreeBufferCount();
				monitor.initialize(indexCnt);
				boolean success = false;
				try {
					doSaveNative(outFile, true, monitor);
					monitor.setCancelEnabled(false);
					monitor.setMessage("Completing file save...");
					outFile.setReadOnly();
					clearRecoveryFilesChecked();
					success = true;
				}
				finally {
					if (!success) {
						if (outFile instanceof LocalBufferFile) {
							LocalBufferFile localOut = (LocalBufferFile) outFile;
							localOut.dispose();
							localOut.getFile().delete();
						}
						else {
							outFile.delete();
						}
					}
					monitor.setCancelEnabled(true);
				}
				if (associateWithNewFile) {
					doSetSourceFile(outFile);
				}
			}
		}
	}

/**
	 * Native-mode save: hand the target file to the S3 ABI ({@code gn_bmgr_save} /
	 * {@code gn_bmgr_save_as}), which streams every allocated buffer of the current
	 * generation, the free chain and the cache-file parameters straight into that file -
	 * the native equivalent of JavaBufferMgr.doSave (lines 1982-2052).  The kernel cannot
	 * touch Java-side objects, so this method then performs the bookkeeping doSave does:
	 * the target's in-memory state is reloaded from the header the kernel just wrote, the
	 * change map of a managed target records content changes and free indexes, and the facade's
	 * parameter map is pushed into the target.
	 * @param outFile output buffer file
	 * @param saveAs true for saveAs (the target must be empty), false for save
	 * @param monitor task monitor
	 * @throws IOException if an IO error occurs
	 * @throws CancelledException if the operation is cancelled
	 */
	private void doSaveNative(BufferFile outFile, boolean saveAs, TaskMonitor monitor)
			throws IOException, CancelledException {

		if (!(outFile instanceof LocalBufferFile)) {
			throw new IOException("Save not allowed");
		}
		LocalBufferFile localOut = (LocalBufferFile) outFile;
		if (monitor == null) {
			monitor = TaskMonitor.DUMMY;
		}
		int indexCnt = getAllocatedBufferCount() + getFreeBufferCount();
		monitor.initialize(indexCnt);
		monitor.setMessage("Saving file...");

		long bm = handle();
		String outPath = localOut.getFile().getAbsolutePath();
		long targetFileId = localOut.getFileId();
		int preSaveCnt = localOut.getIndexCount();
		int[] freeIndexes = nativeMgr.getFreeIndexes(bm);
		boolean[] free = new boolean[indexCnt];
		for (int id : freeIndexes) {
			if (id >= 0 && id < indexCnt) {
				free[id] = true;
			}
		}

		LocalManagedBufferFile managed = localOut instanceof LocalManagedBufferFile
			? (LocalManagedBufferFile) localOut : null;
		List<Integer> changedIndexes = new ArrayList<>();
		if (managed != null) {
			// The pre-save file is the only remaining copy of the old generation.  Capture
			// version data before the kernel overwrites it, including buffers now on the
			// free list; after the write only change-map bookkeeping is safe.
			managed.captureOldBuffersForNativeSave(indexCnt, monitor);
			if (managed.hasNativeChangeMap()) {
				// The native ABI exposes the free list but not individual dirty-node flags.
				// Compare against pre-save contents before the write so unchanged buffers do
				// not become false positive changes.  This costs one native and one old-file
				// read per allocated pre-save index, only when a change map is present.
				byte[] current = plane();
				for (int id = 0; id < indexCnt; id++) {
					monitor.checkCancelled();
					if (free[id] || id >= preSaveCnt) {
						continue;
					}
					DataBuffer oldBuffer = managed.get(new DataBuffer(), id);
					NativeBufferMgrBackend.BufferResult result =
						nativeMgr.getBuffer(bm, id, current);
					try {
						if (result.empty() || !Arrays.equals(oldBuffer.data, current)) {
							changedIndexes.add(id);
						}
					}
					finally {
						// getBuffer locks the native node; this comparison is a clean read.
						nativeMgr.releaseBuffer(bm, id, current, false, false);
					}
				}
			}
		}
		if (saveAs) {
			nativeMgr.saveAs(bm, outPath, monitor);
		}
		else {
			nativeMgr.save(bm, outPath, monitor);
		}

		/*
		 * The kernel owns the bytes on disk now: reload the Java-side state before the
		 * flush / setReadOnly / saveCompleted path writes a header of its own.
		 */
		localOut.reloadFileState();
		// Keep the Java pre-save target ID already recorded in its ChangeMapFile.
		localOut.setFileId(targetFileId);

		if (managed != null && managed.hasNativeChangeMap()) {
			for (int id = 0; id < indexCnt; id++) {
				if (free[id]) {
					managed.nativeBufferFreed(id);
				}
			}
			for (int id : changedIndexes) {
				managed.nativeBufferWritten(id);
			}
		}

		/*
		 * doSave epilogue (JavaBufferMgr.java:2045-2050): the facade parameter map is the
		 * save-time authority; the kernel only carries the cache-file parameters seeded
		 * from the source file.
		 */
		for (Map.Entry<String, Integer> entry : parameters.entrySet()) {
			localOut.setParameter(entry.getKey(), entry.getValue());
		}
	}
	/**
	 * Native-mode doSetSourceFile: adopt the new backing file.  The S1 ABI has no
	 * "replace source" export, so the native manager is re-opened on the new file;
	 * the resulting observable state (all buffers at baseline, no undo history,
	 * clean) matches the Java doSetSourceFile().
	 * @param newFile new source buffer file
	 * @throws IOException if the native manager cannot be re-opened; the manager is
	 * then marked corrupted (an unrecoverable condition, never a silent fallback)
	 */
	private void doSetSourceFile(BufferFile newFile) throws IOException {

		/*
		 * The check and the exchange run under `this`: the lock getBuffer()/createBuffer()
		 * hold while they hand a page view out, and that releaseBuffer() holds while it takes
		 * one back.  The guard alone would leave a window - a thread could pin a page from the
		 * old handle between the check and the swap, be recorded with the old generation, and
		 * then have to unpin that id against the new handle (see releaseNativeView) - so the
		 * whole exchange is serialised with the hand-out sites.  The native calls below do not
		 * re-enter Java, and every caller locks snapshotLock before this, which is the same
		 * order releaseBuffer() uses.
		 * <p>
		 * Both ends of the exchange free native pages: the previous handle is disposed below,
		 * and a failed re-open leaves the manager unusable.  With a page view still out, that
		 * frees memory under a live Java view, so it is refused first.
		 */
		synchronized (this) {
			requireNoOutstandingViews("change the source file of the BufferMgr");
			swapSourceFile(newFile);
		}
	}

	/**
	 * Body of {@link #doSetSourceFile(BufferFile)}; must run holding {@code this}.
	 * @param newFile new source file
	 * @throws IOException if the native manager cannot be re-opened on the new file
	 */
	private void swapSourceFile(BufferFile newFile) throws IOException {

		BufferFile oldFile = sourceFile;
		if (oldFile != null) {
			oldFile.dispose();
		}
		sourceFile = null;

		long newHandle = 0;
		if (newFile instanceof LocalBufferFile) {
			try {
				newHandle = nativeMgr.open(((LocalBufferFile) newFile).getFile().getAbsolutePath(),
					0, approxCacheSize, maxUndos);
				int size = nativeMgr.getBufferSize(newHandle);
				if (size != bufferSize) {
					throw new IOException("buffer size mismatch (native=" + size + ", manager=" +
						bufferSize + ")");
				}
			}
			catch (IOException e) {
				if (newHandle != 0) {
					try {
						nativeMgr.dispose(newHandle);
					}
					catch (Throwable t) {
						// ignore
					}
					newHandle = 0;
				}
				Msg.error(this, "L0 native BufferMgr: cannot re-open the native manager on the new" +
					" source file (" + e.getMessage() + "); the manager is now unusable", e);
				corruptedState = true;
				sourceFile = newFile;
				return;
			}
		}

		if (newHandle == 0) {
			Msg.error(this, "L0 native BufferMgr: source file " +
				(newFile == null ? "null" : newFile.getClass().getSimpleName()) +
				" cannot back the native manager; the manager is now unusable");
			corruptedState = true;
			sourceFile = newFile;
			return;
		}

		if (nativeHandle != 0) {
			retiredNativeHandleCalls += nativeMgr.handleCalls(nativeHandle);
			try {
				nativeMgr.dispose(nativeHandle);
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr: dispose of the previous native handle failed",
					e);
			}
		}
		nativeHandle = newHandle;
		sourceFile = newFile;
		// The pages of the previous handle went with it: retire the views which named it.
		nextGeneration();
		if (newFile != null) {
			/*
			 * The manager now runs on a kernel opened on the new file: a freshly opened Bm is
			 * clean, so whatever the previous handle reported does not carry over.  (The code
			 * this replaces read `corruptedState = corruptedState && false`, i.e. it cleared
			 * the flag on every successful source-file change while looking like a no-op.)
			 * Parameters are already in the new file (written by doSave) and retained here for
			 * subsequent saveAs calls, exactly like the Java cache-file parameter store.
			 */
			corruptedState = false;
		}
	}

	/*
	 * ==================== recovery plane (Java orchestration; native Bm data) ====================
	 */

	/**
	 * Take a recovery snapshot if supported.
	 * @param changeSet change set
	 * @param monitor task monitor
	 * @return true if a snapshot was taken
	 * @throws IOException if an IO error occurs
	 */
	public boolean takeRecoverySnapshot(DBChangeSet changeSet, TaskMonitor monitor)
			throws IOException, CancelledException {
		if (isNative()) {
			synchronized (snapshotLock) {
				synchronized (this) {
					if (corruptedState) {
						throw new IOException("Corrupted BufferMgr state");
					}
					if (!(sourceFile instanceof LocalBufferFile)) {
						throw new RuntimeException("Invalid use of recovery manager");
					}
					if (!canSave()) {
						throw new RuntimeException(
							"Recovery snapshot only permitted for update of existing file");
					}
					if (monitor == null) {
						monitor = TaskMonitor.DUMMY;
					}
					try {
						if (!nativeMgr.atCheckpoint(handle())) {
							return false;
						}
						if (recoveryMgr == null) {
							recoveryMgr = new RecoveryMgr(this);
						}
						long bm = handle();
						int indexCnt = nativeMgr.getIndexCount(bm);
						int[] freeIndexes = nativeMgr.getFreeIndexes(bm);
						boolean[] free = new boolean[indexCnt];
						for (int id : freeIndexes) {
							free[id] = true;
						}
						recoveryMgr.startSnapshot(indexCnt, freeIndexes, changeSet, monitor);
						monitor.initialize(indexCnt);
						byte[] plane = plane();
						for (int id = 0; id < indexCnt; id++) {
							monitor.checkCancelled();
							monitor.setProgress(id);
							if (free[id]) {
								continue;
							}
							NativeBufferMgrBackend.BufferResult result =
								nativeMgr.getBuffer(bm, id, plane);
							try {
								if (!result.empty()) {
									DataBuffer buffer = new DataBuffer(plane.clone());
									buffer.setId(id);
									recoveryMgr.putBuffer(buffer);
								}
							}
							finally {
								nativeMgr.releaseBuffer(bm, id, plane, false, result.empty());
							}
						}
						recoveryMgr.endSnapshot(true, monitor);
						nativeMgr.resetModifiedSinceSnapshot(bm);
						return true;
					}
					catch (CancelledException | IOException | RuntimeException e) {
						if (recoveryMgr != null && recoveryMgr.isSnapshotInProgress()) {
							try {
								recoveryMgr.endSnapshot(false);
							}
							catch (IOException cleanupFailure) {
								e.addSuppressed(cleanupFailure);
							}
						}
						throw e;
					}
				}
			}
		}
		return javaMgr.takeRecoverySnapshot(changeSet, monitor);
	}

	/**
	 * @return recovery change-set file or null
	 * @throws IOException if an IO error occurs
	 */
	public LocalBufferFile getRecoveryChangeSetFile() throws IOException {
		if (isNative()) {
			synchronized (snapshotLock) {
				return recoveryMgr == null ? null : recoveryMgr.getRecoveryChangeSetFile();
			}
		}
		return javaMgr.getRecoveryChangeSetFile();
	}

	/**
	 * Delete any existing recovery snapshot files.
	 */
	public void clearRecoveryFiles() {
		if (isNative()) {
			synchronized (snapshotLock) {
				synchronized (this) {
					try {
						if (!(sourceFile instanceof LocalBufferFile) || recoveryMgr != null ||
								nativeMgr.getLockCount(handle()) != 0) {
							return;
						}
						if (!nativeMgr.isChanged(handle())) {
							new RecoveryMgr(this);
						}
					}
					catch (IOException e) {
						Msg.warn(this, "Unable to clear native recovery files", e);
					}
				}
			}
			return;
		}
		javaMgr.clearRecoveryFiles();
	}

	/** Save/source-switch cleanup: durably invalidate before deleting and propagate failures. */
	private void clearRecoveryFilesChecked() throws IOException {
		if (!(sourceFile instanceof LocalBufferFile)) {
			return;
		}
		RecoveryMgr cleanup = recoveryMgr;
		if (cleanup == null) {
			cleanup = new RecoveryMgr(this, false);
		}
		cleanup.clearChecked();
		recoveryMgr = null;
	}

	/**
	 * Recover the buffer manager state from a recovery snapshot.
	 * @param monitor task monitor
	 * @return true if recovery was performed
	 * @throws IOException if an IO error occurs
	 * @throws CancelledException if the operation is cancelled
	 */
	public boolean recover(TaskMonitor monitor) throws IOException, CancelledException {
		if (isNative()) {
			synchronized (snapshotLock) {
				synchronized (this) {
					if (!(sourceFile instanceof LocalBufferFile) || recoveryMgr != null ||
							corruptedState) {
						return false;
					}
					try {
						if (nativeMgr.isChanged(handle()) || nativeMgr.getLockCount(handle()) != 0) {
							return false;
						}
					}
					catch (IOException e) {
						throw nativeIo(e);
					}
					recoveryMgr = new RecoveryMgr(this, monitor);
					return recoveryMgr.recovered();
				}
			}
		}
		return javaMgr.recover(monitor);
	}

	/**
	 * Restore buffer state from a recovery file.
	 * @param recoveryFile recovery file
	 * @param recoveryIndex recovery index
	 * @param monitor task monitor
	 * @throws IOException if an IO error occurs
	 * @throws CancelledException if the operation is cancelled
	 */
	synchronized void recover(RecoveryFile recoveryFile, int recoveryIndex, TaskMonitor monitor)
			throws IOException, CancelledException {
		if (isNative()) {
			if (corruptedState) {
				throw new IOException("Corrupted BufferMgr state");
			}
			try {
				recoveryFile.apply(handle(), monitor);
			}
			catch (CancelledException | IOException | RuntimeException e) {
				corruptedState = true;
				long failedHandle = nativeHandle;
				nativeHandle = 0;
				/*
				 * This path has to release the handle unconditionally: the recovery file left the
				 * kernel ledger in a state nobody can trust (that is what corruptedState says),
				 * and a corrupted manager refuses releaseBuffer() as well as getBuffer(), so a
				 * page view kept alive here could never be returned - the handle would leak for
				 * the life of the JVM.  Releasing it costs the caller those pages either way, so
				 * every outstanding view is detached first: access then fails with
				 * IllegalStateException instead of reading memory dispose() is about to free.
				 * The count travels with the failure, so the drop is reported and not silent.
				 */
				DataBuffer firstView = outstandingViews.isEmpty() ? null
						: outstandingViews.iterator().next();
				int leakedViews = detachOutstandingViews();
				// Retire the generation before the dispose below: a view which escaped
				// detachOutstandingViews() must fail on access rather than read freed memory.
				nextGeneration();
				if (leakedViews != 0) {
					String leaked = leakedViews + " buffer page view(s) were unreleased" +
						" (first unreleased buffer id=" + firstView.getId() + ")";
					Msg.warn(this, "Native BufferMgr released after a failed recovery while " +
						leaked + "; the views were detached and access to them now fails", e);
					e.addSuppressed(new AssertException("Released the native buffer manager" +
						" after a failed recovery while " + leaked +
						"; the views were detached instead of unpinned, so any access to them" +
						" now fails"));
				}
				if (failedHandle != 0) {
					try {
						nativeMgr.dispose(failedHandle);
					}
					catch (IOException | RuntimeException disposeFailure) {
						e.addSuppressed(disposeFailure);
					}
				}
				throw e;
			}
			return;
		}
		javaMgr.recover(recoveryFile, recoveryIndex, monitor);
	}

	/**
	 * Determine if unsaved changes can be recovered for the current BufferFile
	 * associated with the specified bfMgr.
	 * <p>
	 * The answer comes from the recovery files present on disk, not from the
	 * process-level native switch: a manager instance may fall back to the Java
	 * BufferMgr (see {@link #isNativeEligible}), and that instance does write
	 * recovery snapshots.
	 * @param bfMgr buffer file manager
	 * @return true if recovery is possible
	 */
	public static boolean canRecover(BufferFileManager bfMgr) {
		// The probe reflects only recovery files on disk, regardless of the selected
		// BufferMgr implementation or the current process switches.
		return JavaBufferMgr.canRecover(bfMgr);
	}

	/**
	 * Transition this manager to a new versioned source file.
	 * @param versionedSourceBufferFile new versioned source file
	 * @throws IOException if an IO error occurs
	 */
	public void setDBVersionedSourceFile(LocalManagedBufferFile versionedSourceBufferFile)
			throws IOException {

		if (!isNative()) {
			javaMgr.setDBVersionedSourceFile(versionedSourceBufferFile);
			return;
		}

		synchronized (snapshotLock) {
			synchronized (this) {
				if (!(sourceFile instanceof LocalManagedBufferFile)) {
					throw new UnsupportedOperationException("BufferMgr" +
						".setDBSourceFile not allowed: " + sourceFile.getClass());
				}
				if (bufferSize != sourceFile.getBufferSize()) {
					throw new IllegalArgumentException("Buffer size mismatch");
				}
				if (corruptedState) {
					throw new IOException("Corrupted BufferMgr state");
				}
				if (getLockCount() != 0) {
					throw new IOException("Attempted checkout update while buffers are locked");
				}
				clearRecoveryFilesChecked();
				clearCheckpoints();
				doSetSourceFile(versionedSourceBufferFile);
				if (corruptedState) {
					throw new IOException("Corrupted BufferMgr state");
				}
				seedParameters(versionedSourceBufferFile);
			}
		}
	}

	/*
	 * ==================== cache statistics / status ====================
	 */

	/**
	 * @return number of cache hits
	 */
	public long getCacheHits() {
		if (isNative()) {
			return cacheStats().hits();
		}
		return javaMgr.getCacheHits();
	}

	/**
	 * @return number of cache misses
	 */
	public long getCacheMisses() {
		if (isNative()) {
			return cacheStats().misses();
		}
		return javaMgr.getCacheMisses();
	}

	/**
	 * @return lowest number of buffers in cache
	 */
	public int getLowBufferCount() {
		if (isNative()) {
			return cacheStats().lowWater();
		}
		return javaMgr.getLowBufferCount();
	}

	/**
	 * Reset the cache statistics.
	 */
	public void resetCacheStatistics() {
		if (isNative()) {
			try {
				nativeMgr.resetCacheStats(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr resetCacheStatistics failed", e);
			}
			return;
		}
		javaMgr.resetCacheStatistics();
	}

	private NativeBufferMgrBackend.CacheStats cacheStats() {
		try {
			return nativeMgr.getCacheStats(handle());
		}
		catch (IOException e) {
			Msg.error(this, "L0 native BufferMgr getCacheStats failed", e);
			return new NativeBufferMgrBackend.CacheStats(0, 0, 0, 0, 0);
		}
	}

	/**
	 * @return descriptive status text
	 */
	public String getStatusInfo() {
		if (isNative()) {
			String text;
			try {
				text = nativeMgr.getStatusInfo(handle());
			}
			catch (IOException e) {
				text = " native status unavailable: " + nativeText(e);
			}
			// The kernel renders the same field set as JavaBufferMgr, including the banner.
			if (corruptedState && !text.startsWith("BufferMgr is Corrupt!")) {
				return "BufferMgr is Corrupt!\n" + text;
			}
			return text;
		}
		return javaMgr.getStatusInfo();
	}

	/**
	 * @return number of allocated buffers
	 */
	public int getAllocatedBufferCount() {
		if (isNative()) {
			try {
				return nativeMgr.getAllocatedCount(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr getAllocatedBufferCount failed", e);
				return 0;
			}
		}
		return javaMgr.getAllocatedBufferCount();
	}

	/**
	 * @return number of free buffers (indexes)
	 */
	public int getFreeBufferCount() {
		if (isNative()) {
			try {
				return nativeMgr.getFreeCount(handle());
			}
			catch (IOException e) {
				Msg.error(this, "L0 native BufferMgr getFreeBufferCount failed", e);
				return 0;
			}
		}
		return javaMgr.getFreeBufferCount();
	}

	/**
	 * Delete old buffer cache files.
	 */
	public static void cleanupOldCacheFiles() {
		JavaBufferMgr.cleanupOldCacheFiles();
		if (!isNativeRequested()) {
			return;
		}
		try {
			NativeBufferMgrBackend backend = NativeBufferMgrBackend.tryLoad();
			if (backend != null) {
				backend.cleanupOldCacheFiles();
			}
		}
		catch (IOException e) {
			Msg.warn(BufferMgr.class, L0 + "native cleanupOldCacheFiles failed", e);
		}
	}
}
