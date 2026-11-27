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

import ghidra.util.exception.AssertException;
import ghidra.util.exception.CancelledException;

import java.io.File;
import java.io.IOException;
import java.util.Hashtable;
import java.util.NoSuchElementException;

import db.ChainedBuffer;

/**
 * <code>ChangeMapFile</code> tracks which buffers within a LocalBufferFile 
 * have been modified between an older and newer version.  The older
 * file is also referred to as the target file.
 */
public class ChangeMapFile {

	private static final int MAGIC_NUMBER = 0x73D9A3BC;
	private static final int CACHE_SIZE = 64*1024;

	// ModMap file parameter keys
	private static final String MODMAP_PARM_PREFIX = "~MF.";
	private static final String MAGIC_NUMBER_PARM = MODMAP_PARM_PREFIX + "ModMapFile";
	private static final String BUFFER_ID_PARM = MODMAP_PARM_PREFIX + "BufferId";
	private static final String TARGET_FILE_ID_HI_PARM = MODMAP_PARM_PREFIX + "TargetIdHi";
	private static final String TARGET_FILE_ID_LOW_PARM = MODMAP_PARM_PREFIX + "TargetIdLow";
	private static final String INDEX_CNT_PARM = MODMAP_PARM_PREFIX + "IndexCnt";
	private static final String INITIAL_VERSION_PARM = MODMAP_PARM_PREFIX + "InitialVersion";

	private File file;
	private BufferMgr bufMgr;
	private ChainedBuffer buffer;
	private int indexCnt;
	private boolean readOnly;
	private NativeChangeMapBackend nativeBackend;
	private long nativeHandle;
	private String[] parameterOrder;

	/**
	 * Construct a map file for output.  If the file exists it will be updated,
	 * otherwise a new file will be created.
	 * @param file map file
	 * @param targetFile associated target buffer file
	 * @param create if true a new map file will be created
	 * @throws IOException if file already exists or an IO error occurs
	 */
	ChangeMapFile(File file, LocalManagedBufferFile oldFile, LocalManagedBufferFile newFile) throws IOException {

		this.file = file;
		readOnly = false;
		if (createNative(file, oldFile, newFile)) {
			return;
		}
		
		LocalBufferFile mapFile = null;
		boolean success = false;
		try {
			if (!file.exists()) {
	
				indexCnt = oldFile.getIndexCount();

				bufMgr = new BufferMgr(BufferMgr.DEFAULT_BUFFER_SIZE, CACHE_SIZE, 1);
				bufMgr.setParameter(MAGIC_NUMBER_PARM, MAGIC_NUMBER);
				int ver = oldFile.getVersion();
				bufMgr.setParameter(INITIAL_VERSION_PARM, ver);
				bufMgr.setParameter(INDEX_CNT_PARM, indexCnt);
				
				// Create chained buffer
				int size = ((indexCnt - 1) / 8) + 1;
				buffer = new ChainedBuffer(size, bufMgr);
				bufMgr.setParameter(BUFFER_ID_PARM, buffer.getId());
				
				// Mark all spare bits as changed
				
				
				int lastByteOffset = (indexCnt-1) / 8;
				byte lastByte = 0;
				int index = indexCnt;
				int bit;
				while((bit = index % 8) != 0) {
					int bitMask = 1 << bit;
					lastByte = (byte)(lastByte | bitMask);
					++index;
				}
				buffer.putByte(lastByteOffset, lastByte);
								
			}
			else {

				mapFile = new LocalBufferFile(file, true);
				if (mapFile.getParameter(MAGIC_NUMBER_PARM) != MAGIC_NUMBER) {
					throw new IOException("Bad modification map file: " + file);
				}
				
				long oldTargetFileId = ((long)mapFile.getParameter(TARGET_FILE_ID_HI_PARM) << 32) |
					(mapFile.getParameter(TARGET_FILE_ID_LOW_PARM) & 0xffffffffL);
				if (oldTargetFileId != oldFile.getFileId()) {
					throw new IOException("Modification map file does not correspond to target: " + file);
				}
				
				bufMgr = new BufferMgr(mapFile, CACHE_SIZE, 1);
				
				indexCnt = bufMgr.getParameter(INDEX_CNT_PARM);
				if (newFile.getIndexCount() < indexCnt) {
					throw new AssertException();
				}

				int id = bufMgr.getParameter(BUFFER_ID_PARM);
				buffer = new ChainedBuffer(bufMgr, id);
			}
			
			long targetFileId = newFile.getFileId();
			bufMgr.setParameter(TARGET_FILE_ID_HI_PARM, (int)(targetFileId >> 32));
			bufMgr.setParameter(TARGET_FILE_ID_LOW_PARM, (int)(targetFileId & 0xffffffffL));
			
			success = true;
		}
		catch (NoSuchElementException e) {
			throw new IOException("Required modification map paramater (" + e.getMessage() + ") not found: " + file);
		}
		finally {
			if (!success) {
				if (bufMgr != null) {
					bufMgr.dispose();
				}
				else if (mapFile != null) {
					mapFile.dispose();
				}
			}
		}
	}
	
	/**
	 * Construct map file for reading.  
	 * @param file existing map file
	 * @throws IOException if an IO error occurs
	 */
	ChangeMapFile(File file, LocalBufferFile targetFile) throws IOException {

		this.file = file;
		readOnly = true;
		if (openNative(file, targetFile)) {
			return;
		}
		
		LocalBufferFile mapFile = null;
		boolean success = false;
		try {
			mapFile = new LocalBufferFile(file, true);
			if (mapFile.getParameter(MAGIC_NUMBER_PARM) != MAGIC_NUMBER) {
				throw new IOException("Bad modification map file: " + file);
			}
			
			long oldTargetFileId = ((long)mapFile.getParameter(TARGET_FILE_ID_HI_PARM) << 32) |
				(mapFile.getParameter(TARGET_FILE_ID_LOW_PARM) & 0xffffffffL);
			if (oldTargetFileId != targetFile.getFileId()) {
				throw new IOException("Modification map file does not correspond to target: " + file);
			}
		
			bufMgr = new BufferMgr(mapFile, CACHE_SIZE, 1);
			
			indexCnt = bufMgr.getParameter(INDEX_CNT_PARM);
			if (targetFile.getIndexCount() < indexCnt) {
				throw new AssertException();
			}
			
			int id = bufMgr.getParameter(BUFFER_ID_PARM);
			buffer = new ChainedBuffer(bufMgr, id);
			success = true;
		}
		catch (NoSuchElementException e) {
			throw new IOException("Required modification map paramater (" + e.getMessage() + ") not found: " + file);
		}
		finally {
			if (!success) {
				if (bufMgr != null) {
					bufMgr.dispose();
				}
				else if (mapFile != null) {
					mapFile.dispose();
				}
			}
		}
	}

	/**
	 * Returns true if this change map corresponds to the specified target file.
	 * @param targetFile
	 */
	boolean isValidFor(LocalBufferFile targetFile) {
		if (nativeHandle != 0) {
			try {
				return nativeBackend.isValidFor(nativeHandle, targetFile.getFileId());
			}
			catch (IOException e) {
				throw new IllegalStateException(e.getMessage(), e);
			}
		}
		long targetFileId = ((long)bufMgr.getParameter(TARGET_FILE_ID_HI_PARM) << 32) |
			(bufMgr.getParameter(TARGET_FILE_ID_LOW_PARM) & 0xffffffffL);
		return (targetFileId == targetFile.getFileId());
	}

	/**
	 * Abort the creation/update of this file.
	 * This method should be invoked in place of close on a failure condition.
	 * An attempt is made to restore the version file to its initial state
	 * or remove it if it was new.
	 */
	void abort() {
		if (nativeHandle != 0) {
			try {
				nativeBackend.abort(nativeHandle);
			}
			catch (IOException e) {
				throw new IllegalStateException(e.getMessage(), e);
			}
			finally {
				disposeNative();
			}
		}
		else if (bufMgr != null) {
			bufMgr.dispose();
			bufMgr = null;
		}
	}
	
	/**
	 * Close the file.
	 */
	void close() throws IOException {		
		if (nativeHandle != 0) {
			try {
				if (!readOnly) {
					nativeBackend.setParamOrder(nativeHandle, parameterOrder);
				}
				nativeBackend.close(nativeHandle);
			}
			finally {
				disposeNative();
			}
			return;
		}
		LocalBufferFile mapFile = null;
		boolean success = false;
		try {
			if (!readOnly) {
				File tmpFile = new File(file.getParentFile(), file.getName() + LocalBufferFile.TEMP_FILE_EXT);
				mapFile = new LocalBufferFile(tmpFile, bufMgr.getBufferSize());
				bufMgr.saveAs(mapFile, true, null);
				bufMgr.dispose();
				bufMgr = null;
				file.delete();
				if (!tmpFile.renameTo(file)) {
					throw new IOException("Failed to update file: " + file);
				}
			}
			else {
				bufMgr.dispose();
				bufMgr = null;
			}
			success = true;
		} catch (CancelledException e) {
		}
		finally {
			if (!success) {
				if (mapFile != null) {
					mapFile.delete();
				}
				if (bufMgr != null) {
					bufMgr.dispose();
				}
			}
		}
	}

	/**
	 * Mark buffer as changed
	 * @param id
	 * @throws IOException
	 */
	void bufferChanged(int index, boolean empty) throws IOException {
		if (index >= indexCnt) {
			return; // no need to track new buffers
		}
		if (nativeHandle != 0) {
			nativeBackend.bufferChanged(nativeHandle, index, empty);
			return;
		}
		int byteOffset = index / 8;
		byte b;
		if (empty) {
			// Clear bit if buffer is removed
			int bitMask = ~(1 << (index % 8));
			b = (byte)(buffer.getByte(byteOffset) & bitMask);
		}
		else {
			// Set bit if buffer is set
			int bitMask = 1 << (index % 8);
			b = (byte)(buffer.getByte(byteOffset) | bitMask);
		}
		buffer.putByte(byteOffset, b);
	}

	/**
	 * Returns data suitable for use by the ChangeMap class.
	 * @throws IOException
	 * @see ChangeMap
	 */
	byte[] getModData() throws IOException {
		if (nativeHandle != 0) {
			return nativeBackend.getModData(nativeHandle);
		}
		return buffer.get(0, buffer.length());
	}

	private boolean createNative(File file, LocalManagedBufferFile oldFile,
			LocalManagedBufferFile newFile) throws IOException {
		if (!nativeRequested()) {
			return false;
		}
		NativeChangeMapBackend backend = NativeChangeMapBackend.tryLoad();
		if (backend == null) {
			return false;
		}
		long handle = 0;
		try {
			boolean existing = file.exists();
			handle = backend.createWrite(file, oldFile.getFileId(), oldFile.getIndexCount(),
				oldFile.getVersion(), newFile.getFileId(), newFile.getIndexCount());
			indexCnt = existing ? persistedIndexCount(file) : oldFile.getIndexCount();
			nativeBackend = backend;
			nativeHandle = handle;
			parameterOrder = existing ? existingJavaParameterOrder(file)
				: javaParameterOrder(oldFile.getVersion());
			backend.setParamOrder(handle, parameterOrder);
			return true;
		}
		catch (IOException | RuntimeException e) {
			if (handle != 0) {
				try { backend.dispose(handle); } catch (IOException ignored) { }
			}
			throw e;
		}
	}

	private boolean openNative(File file, LocalBufferFile targetFile) throws IOException {
		if (!nativeRequested()) {
			return false;
		}
		NativeChangeMapBackend backend = NativeChangeMapBackend.tryLoad();
		if (backend == null) {
			return false;
		}
		long handle;
		try {
			handle = backend.openRead(file, targetFile.getFileId(), targetFile.getIndexCount());
		}
		catch (IOException e) {
			if ("Corrupt file".equals(e.getMessage())) {
				throw new IOException("Bad modification map file: " + file);
			}
			throw e;
		}
		nativeBackend = backend;
		nativeHandle = handle;
		boolean success = false;
		try {
			LocalBufferFile raw = new LocalBufferFile(file, true);
			try {
				indexCnt = raw.getParameter(INDEX_CNT_PARM);
			}
			catch (NoSuchElementException e) {
				throw new IOException("Required modification map paramater (" + e.getMessage() +
					") not found: " + file);
			}
			finally {
				raw.close();
			}
			success = true;
			return true;
		}
		finally {
			if (!success) {
				disposeNative();
			}
		}
	}

	private static int persistedIndexCount(File file) throws IOException {
		LocalBufferFile raw = new LocalBufferFile(file, true);
		try {
			return raw.getParameter(INDEX_CNT_PARM);
		}
		catch (NoSuchElementException e) {
			throw new IOException("Required modification map paramater (" + e.getMessage() +
				") not found: " + file);
		}
		finally {
			raw.close();
		}
	}

	private static boolean nativeRequested() {
		return BufferMgr.isNativeManagedRequested();
	}

	private static String[] existingJavaParameterOrder(File file) throws IOException {
		LocalBufferFile raw = new LocalBufferFile(file, true);
		try {
			Hashtable<String, Integer> parameters = new Hashtable<>();
			for (String name : raw.getParameterNames()) {
				parameters.put(name, raw.getParameter(name));
			}
			return java.util.Collections.list(parameters.keys()).toArray(new String[0]);
		}
		finally {
			raw.close();
		}
	}

	/** Reproduce the Java parameter Hashtable, then supply its actual keys() enumeration. */
	private static String[] javaParameterOrder(int version) {
		Hashtable<String, Integer> parameters = new Hashtable<>();
		parameters.put(MAGIC_NUMBER_PARM, MAGIC_NUMBER);
		parameters.put(INITIAL_VERSION_PARM, version);
		parameters.put(INDEX_CNT_PARM, 0);
		parameters.put(BUFFER_ID_PARM, 0);
		parameters.put(TARGET_FILE_ID_HI_PARM, 0);
		parameters.put(TARGET_FILE_ID_LOW_PARM, 0);
		return java.util.Collections.list(parameters.keys()).toArray(new String[0]);
	}

	private void disposeNative() {
		if (nativeHandle != 0) {
			try {
				nativeBackend.dispose(nativeHandle);
			}
			catch (IOException e) {
				System.err.println("WARN native-db: change-map dispose failed: " + e.getMessage());
			}
			finally {
				nativeHandle = 0;
			}
		}
	}
	
}
