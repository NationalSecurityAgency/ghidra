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

import java.io.File;
import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.Hashtable;
import java.util.NoSuchElementException;

import ghidra.util.datastruct.IntIntHashtable;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.NoValueException;
import ghidra.util.task.TaskMonitor;

/**
 * <code>VersionFile</code> records buffer changes and parameters necessary to reconstruct an
 * older version of a LocalBufferFile. The legacy constructors always retain Java behavior;
 * owner-aware constructors bind the backend once for this file's lifetime.
 */
class RecoveryFile {
	private JavaRecoveryFile javaFile;
	private NativeRecoveryBackend nativeBackend;
	private long nativeHandle;
	private File file;
	private boolean readOnly;
	private boolean closed;
	private boolean valid;
	private long timestamp;
	private long srcFileId;
	private int indexCnt;
	private int bufferSize;
	private int[] freeIndexes = new int[0];
	private final IntIntHashtable bufferIndexMap = new IntIntHashtable();

	/** Construct a new recovery file for update/output using the Java implementation. */
	RecoveryFile(LocalBufferFile srcBf, File rfile, boolean create) throws IOException {
		javaFile = new JavaRecoveryFile(srcBf, rfile, create);
	}

	/** Construct a read-only recovery file using the Java implementation. */
	RecoveryFile(LocalBufferFile srcBf, File rfile) throws IOException {
		javaFile = new JavaRecoveryFile(srcBf, rfile);
	}

	/** Bind native recovery only when the owning manager actually selected native. */
	RecoveryFile(BufferMgr owner, LocalBufferFile srcBf, File rfile, boolean create)
			throws IOException {
		this(owner, srcBf, rfile, create, false);
	}

	/** Owner-aware read-only constructor used by RecoveryMgr. */
	RecoveryFile(BufferMgr owner, LocalBufferFile srcBf, File rfile) throws IOException {
		this(owner, srcBf, rfile, false, true);
	}

	private RecoveryFile(BufferMgr owner, LocalBufferFile srcBf, File rfile, boolean create,
			boolean readOnly) throws IOException {
		file = rfile;
		this.readOnly = readOnly;
		if ((owner == null || owner.isNative()) && openNative(srcBf, rfile, create)) {
			return;
		}
		javaFile = create ? new JavaRecoveryFile(srcBf, rfile, true)
			: readOnly ? new JavaRecoveryFile(srcBf, rfile)
				: new JavaRecoveryFile(srcBf, rfile, false);
	}

	private boolean openNative(LocalBufferFile srcBf, File rfile, boolean create) throws IOException {
		NativeRecoveryBackend backend = NativeRecoveryBackend.tryLoad();
		if (backend == null) {
			return false;
		}
		long handle = 0;
		boolean success = false;
		try {
			bufferSize = srcBf.getBufferSize();
			handle = create ? backend.createWrite(rfile, srcBf.getFileId(), srcBf.getIndexCount(),
				bufferSize) : readOnly ? backend.openRead(rfile)
					: backend.openWrite(rfile, srcBf.getFileId());
			nativeBackend = backend;
			nativeHandle = handle;
			srcFileId = backend.getSourceId(handle);
			indexCnt = backend.getIndexCount(handle);
			timestamp = backend.getTimestamp(handle);
			valid = create ? false : backend.isValidFor(handle, srcBf.getFileId());
			if (!create) {
				freeIndexes = backend.getFreeIndexList(handle);
				for (int id : backend.getBufferIndexes(handle)) {
					bufferIndexMap.put(id, 0);
				}
			}
			success = true;
			return true;
		}
		finally {
			if (!success && handle != 0) {
				try { backend.dispose(handle); } catch (IOException ignored) { }
				nativeHandle = 0;
				nativeBackend = null;
			}
		}
	}

	/** Create/truncate a snapshot and leave it durably invalid for checked cleanup. */
	static void invalidateSnapshot(BufferMgr owner, LocalBufferFile srcBf, File file)
			throws IOException {
		if (owner != null && owner.isNative()) {
			NativeRecoveryBackend backend = NativeRecoveryBackend.tryLoad();
			if (backend == null) {
				throw new IOException("Native recovery backend unavailable");
			}
			backend.invalidate(file, srcBf.getFileId(), srcBf.getIndexCount(),
				srcBf.getBufferSize());
			return;
		}
		JavaRecoveryFile.invalidateSnapshot(srcBf, file);
	}

	/** Native handle for diagnostics, or zero for the Java implementation. */
	long nativeHandle() {
		return nativeHandle;
	}

	/** Apply through the backend bound at open, without consulting runtime switches. */
	void apply(long bmHandle, TaskMonitor monitor) throws IOException, CancelledException {
		if (nativeBackend == null) {
			throw new UnsupportedOperationException("Recovery file is not native-backed");
		}
		nativeBackend.apply(nativeHandle, bmHandle, monitor);
	}

	File getFile() {
		return javaFile != null ? javaFile.getFile() : file;
	}

	boolean isValid() {
		return javaFile != null ? javaFile.isValid() : valid;
	}

	long getTimestamp() {
		return javaFile != null ? javaFile.getTimestamp() : timestamp;
	}

	void close() throws IOException {
		try {
			close(TaskMonitor.DUMMY);
		}
		catch (CancelledException e) {
			throw new IOException(e.getMessage(), e);
		}
	}

	void close(TaskMonitor monitor) throws IOException, CancelledException {
		if (javaFile != null) {
			javaFile.close(monitor);
			return;
		}
		if (nativeHandle == 0) {
			return;
		}
		boolean closeSucceeded = false;
		try {
			if (!readOnly) {
				nativeBackend.setParameterOrder(nativeHandle,
					parameterOrder(nativeBackend.getParameterNames(nativeHandle)));
			}
			nativeBackend.close(nativeHandle, monitor);
			closeSucceeded = true;
		}
		finally {
			if (closeSucceeded) {
				try { nativeBackend.dispose(nativeHandle); }
				catch (IOException e) {
					System.err.println("WARN native-db: recovery dispose failed: " + e.getMessage());
				}
				nativeHandle = 0;
				closed = true;
			}
		}
	}

	/** Close an in-progress snapshot without ever publishing valid=1. */
	void invalidateAndClose() throws IOException {
		if (javaFile != null) {
			javaFile.invalidateAndClose();
			closed = true;
			return;
		}
		if (closed) {
			return;
		}
		if (nativeHandle == 0) {
			nativeBackend.invalidate(file, srcFileId, indexCnt, bufferSize);
			valid = false;
			closed = true;
			return;
		}
		long handle = nativeHandle;
		nativeHandle = 0;
		IOException failure = null;
		try {
			nativeBackend.dispose(handle);
		}
		catch (IOException e) {
			failure = e;
		}
		try {
			nativeBackend.invalidate(file, srcFileId, indexCnt, bufferSize);
			valid = false;
			closed = true;
		}
		catch (IOException e) {
			if (failure == null) {
				failure = e;
			}
			else {
				failure.addSuppressed(e);
			}
		}
		if (failure != null) {
			throw failure;
		}
	}

	private void setModified() throws IOException {
		if (valid) {
			valid = false;
		}
	}

	void setIndexCount(int newIndexCount) {
		if (javaFile != null) {
			javaFile.setIndexCount(newIndexCount);
			return;
		}
		try {
			setModified();
			for (int index = indexCnt; index < newIndexCount; index++) {
				removeBuffer(index);
			}
			nativeBackend.setIndexCount(nativeHandle, newIndexCount);
			indexCnt = newIndexCount;
		}
		catch (IOException e) {
			throw new IllegalStateException(e.getMessage(), e);
		}
	}

	int getIndexCount() {
		return javaFile != null ? javaFile.getIndexCount() : indexCnt;
	}

	void setFreeIndexList(int[] freeIndexes) {
		if (javaFile != null) {
			javaFile.setFreeIndexList(freeIndexes);
			return;
		}
		try {
			setModified();
			nativeBackend.setFreeIndexList(nativeHandle, freeIndexes);
			freeIndexes = freeIndexes.clone();
			java.util.Arrays.sort(freeIndexes);
			for (int index : freeIndexes) {
				removeLocal(index);
			}
		}
		catch (IOException e) {
			throw new IllegalStateException(e.getMessage(), e);
		}
	}

	int[] getFreeIndexList() {
		return javaFile != null ? javaFile.getFreeIndexList() : freeIndexes;
	}

	void putBuffer(DataBuffer buf) throws IOException {
		if (javaFile != null) {
			javaFile.putBuffer(buf);
			return;
		}
		checkOpen();
		if (readOnly) {
			throw new IOException("Version file is read-only");
		}
		setModified();
		byte[] data = buf.getData();
		if (data != null && data.length != bufferSize()) {
			throw new IllegalArgumentException("Bad buffer size");
		}
		if (buf.isEmpty()) {
			data = new byte[bufferSize()];
		}
		nativeBackend.putBuffer(nativeHandle, buf.getId(), data);
		try {
			bufferIndexMap.get(buf.getId());
		}
		catch (NoValueException e) {
			bufferIndexMap.put(buf.getId(), 0);
		}
	}

	void removeBuffer(int id) {
		if (javaFile != null) {
			javaFile.removeBuffer(id);
			return;
		}
		try {
			setModified();
			nativeBackend.removeBuffer(nativeHandle, id);
			removeLocal(id);
		}
		catch (IOException e) {
			throw new IllegalStateException(e.getMessage(), e);
		}
	}

	DataBuffer getBuffer(DataBuffer buf, int id) throws IOException {
		if (javaFile != null) {
			return javaFile.getBuffer(buf, id);
		}
		checkOpen();
		byte[] data = nativeBackend.getBuffer(nativeHandle, id);
		if (data == null) {
			return null;
		}
		if (buf.getData() != null && buf.getData().length != data.length) {
			throw new IllegalArgumentException("Bad buffer size");
		}
		if (buf.getData() == null) {
			buf.setData(data);
		}
		else {
			buf.put(0, data);
		}
		buf.setId(id);
		buf.setEmpty(false);
		buf.setDirty(false);
		return buf;
	}

	int[] getBufferIndexes() {
		return javaFile != null ? javaFile.getBufferIndexes() : bufferIndexMap.getKeys();
	}

	long getSourceFileID() {
		return javaFile != null ? javaFile.getSourceFileID() : srcFileId;
	}

	String[] getUserParameterNames() throws IOException {
		if (javaFile != null) {
			return javaFile.getUserParameterNames();
		}
		checkOpen();
		return nativeBackend.getUserParameterNames(nativeHandle);
	}

	int getParameter(String name) throws IOException {
		if (javaFile != null) {
			return javaFile.getParameter(name);
		}
		checkOpen();
		return nativeBackend.getParameter(nativeHandle, name);
	}

	void clearParameters() {
		if (javaFile != null) {
			javaFile.clearParameters();
			return;
		}
		try {
			setModified();
			nativeBackend.clearParameters(nativeHandle);
			nativeBackend.setParameterOrder(nativeHandle,
				parameterOrder(nativeBackend.getParameterNames(nativeHandle)));
		}
		catch (IOException e) {
			throw new IllegalStateException(e.getMessage(), e);
		}
	}

	void setParameter(String name, int value) {
		if (javaFile != null) {
			javaFile.setParameter(name, value);
			return;
		}
		try {
			setModified();
			nativeBackend.setParameter(nativeHandle, name, value);
		}
		catch (IOException e) {
			throw new IllegalStateException(e.getMessage(), e);
		}
	}

	private int bufferSize() {
		return bufferSize;
	}

	private void removeLocal(int id) {
		try {
			bufferIndexMap.remove(id);
		}
		catch (NoValueException e) { }
	}

	private void checkOpen() throws IOException {
		if (closed || (javaFile != null && javaFile.getFile() == null)) {
			throw new IOException("Version file is closed");
		}
	}

	private String[] parameterOrder(String[] allNames) {
		Hashtable<String, Integer> parameters = new Hashtable<>();
		for (String name : allNames) {
			parameters.put(name, 0);
		}
		// Seed the complete Java key set in Java insertion order so late keys
		// participate in Hashtable collision chains instead of being appended.
		for (String name : new String[] { JavaRecoveryFile.MAGIC_NUMBER_PARM,
			JavaRecoveryFile.IS_VALID_PARM, JavaRecoveryFile.SRC_FILE_ID_HI_PARM,
			JavaRecoveryFile.SRC_FILE_ID_LOW_PARM, JavaRecoveryFile.MAP_BUFFER_INDEX_PARM,
			JavaRecoveryFile.FREE_LIST_BUFFER_INDEX_PARM, JavaRecoveryFile.FREE_LIST_SIZE_PARM,
			JavaRecoveryFile.INDEX_COUNT_PARM, JavaRecoveryFile.TIMESTAMP_HI_PARM,
			JavaRecoveryFile.TIMESTAMP_LOW_PARM }) {
			parameters.put(name, 0);
		}
		return Collections.list(parameters.keys()).toArray(new String[0]);
	}
}
