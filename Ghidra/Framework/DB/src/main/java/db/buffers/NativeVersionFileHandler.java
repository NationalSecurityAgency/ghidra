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

import java.io.IOException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.Hashtable;
import java.util.NoSuchElementException;

import ghidra.util.Msg;
import ghidra.util.exception.ClosedException;

/**
 * {@link VersionHandler} backed by the native version file chain.
 * <p>
 * The original file id, buffer count, free list, parameters and forward mod map
 * are read once at construction, mirroring the Java handler which parses only
 * its first version file. {@link #getOldBuffer(DataBuffer, int)} stays two-phase
 * because the payload is only read on demand.
 * <p>
 * Parameter enumeration order is rebuilt with the same two {@link Hashtable}
 * layers the Java implementation uses (see design 8.5): the native side reports
 * the first version file's parameters in on-disk storage order with the
 * {@code ~VF.*} keys included; filtering and re-inserting them here reproduces
 * the Java {@code Hashtable} enumeration order exactly, without reimplementing
 * {@code String.hashCode} bucketing in Rust.
 */
final class NativeVersionFileHandler implements VersionHandler {

	private static final String VERSION_PARM_PREFIX = "~VF.";

	private final NativeVersionBackend backend;

	private long handle;
	private long nativeCalls;

	private long originalFileId;
	private int originalBufferCount;
	private int[] freeIndexes;
	private byte[] forwardModMap;
	private final Hashtable<String, Integer> origParms = new Hashtable<>();

	/**
	 * Open and cache the chain which reconstructs version {@code origVer}.
	 * @param backend loaded native backend
	 * @param paths version file paths in ascending version order
	 * @param targetFileId file ID of the buffer file the chain was applied to
	 * @param targetVer target version
	 * @param origVer older version to reconstruct
	 * @throws IOException if the chain is missing or corrupt
	 */
	NativeVersionFileHandler(NativeVersionBackend backend, String[] paths, long targetFileId,
			int targetVer, int origVer) throws IOException {
		this.backend = backend;
		long opened = 0;
		boolean success = false;
		try {
			nativeCalls++;
			opened = backend.open(paths, targetFileId, targetVer, origVer);
			handle = opened;
			nativeCalls++;
			originalFileId = backend.getOriginalFileId(opened);
			nativeCalls++;
			originalBufferCount = backend.getOriginalBufferCount(opened);
			nativeCalls++;
			freeIndexes = backend.getFreeIndexes(opened);

			nativeCalls++;
			String[] storedNames = backend.getOldParameterNames(opened);
			// Layer 1 must hold every stored name, reserved ~VF.* keys included, so the
			// Hashtable capacity/rehash history matches the version file's own
			// Hashtable. Only then does enumerating, filtering and re-inserting into
			// layer 2 reproduce the Java enumeration order bit for bit.
			Hashtable<String, Integer> firstLayer = new Hashtable<>();
			for (String name : storedNames) {
				nativeCalls++;
				firstLayer.put(name, Integer.valueOf(backend.getOldParameter(opened, name)));
			}
			Enumeration<String> it = firstLayer.keys();
			while (it.hasMoreElements()) {
				String name = it.nextElement();
				if (name.startsWith(VERSION_PARM_PREFIX)) {
					continue;
				}
				origParms.put(name, firstLayer.get(name));
			}

			nativeCalls++;
			forwardModMap = backend.getForwardModMap(opened);
			success = true;
		}
		finally {
			if (!success) {
				handle = 0;
				release(opened);
			}
		}
	}

	@Override
	public long getOriginalFileID() {
		return originalFileId;
	}

	@Override
	public int getOriginalBufferCount() {
		return originalBufferCount;
	}

	@Override
	public int[] getFreeIndexList() {
		return freeIndexes.clone();
	}

	@Override
	public DataBuffer getOldBuffer(DataBuffer buf, int index) throws IOException {
		long h = openHandle();
		nativeCalls++;
		NativeVersionBackend.OldBuffer meta = backend.getOldBuffer(h, index, null);
		if (meta == null) {
			return null;
		}
		if (meta.empty()) {
			buf.setId(-1);
			buf.setEmpty(true);
			buf.setDirty(false);
			return buf;
		}
		byte[] data = buf.data;
		if (data != null && data.length != meta.size()) {
			throw new IllegalArgumentException("Bad buffer size");
		}
		if (data == null) {
			data = new byte[meta.size()];
		}
		nativeCalls++;
		backend.getOldBuffer(h, index, data);
		buf.data = data;
		buf.setId(meta.id());
		buf.setEmpty(false);
		buf.setDirty(false);
		return buf;
	}

	@Override
	public byte[] getForwardModMapData() {
		return forwardModMap.clone();
	}

	@Override
	public synchronized void close() {
		long h = handle;
		handle = 0;
		if (h == 0) {
			return;
		}
		release(h);
	}

	@Override
	public String impl() {
		return "NATIVE";
	}

	@Override
	public long nativeCalls() {
		return nativeCalls;
	}

	@Override
	public String[] getOldParameterNames() {
		ArrayList<String> list = new ArrayList<>();
		Enumeration<String> it = origParms.keys();
		while (it.hasMoreElements()) {
			list.add(it.nextElement());
		}
		return list.toArray(new String[list.size()]);
	}

	@Override
	public int getOldParameter(String name) {
		Object obj = origParms.get(name);
		if (obj == null) {
			throw new NoSuchElementException();
		}
		return ((Integer) obj).intValue();
	}

	private long openHandle() throws IOException {
		long h = handle;
		if (h == 0) {
			throw new ClosedException();
		}
		return h;
	}

	/**
	 * Close and dispose a native handle, never propagating a failure: the Java
	 * {@code VersionHandler.close()} contract does not allow a checked exception.
	 * @param h native handle
	 */
	private void release(long h) {
		if (h == 0) {
			return;
		}
		try {
			nativeCalls++;
			backend.close(h);
		}
		catch (Throwable t) {
			Msg.warn(this, "Failed to close native version file handler: " + t);
		}
		try {
			nativeCalls++;
			backend.dispose(h);
		}
		catch (Throwable t) {
			Msg.warn(this, "Failed to dispose native version file handler: " + t);
		}
	}
}