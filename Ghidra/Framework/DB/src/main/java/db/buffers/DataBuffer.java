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

import java.io.*;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.concurrent.atomic.LongAdder;
import java.util.zip.*;

import db.Buffer;

/**
 * <code>DataBuffer</code> provides an accessible binary buffer
 * for use with a BufferMgr and BufferFile.
 * <p>
 * A buffer is normally backed by a Java byte array.  Under the native buffer manager it
 * may instead be a <i>page view</i>: the bytes live in the manager's cache page memory
 * and are read and written in place, with no copy on the Java side (see
 * {@link #attachView(MemorySegment)}).  Every accessor routes to the page while the view
 * is attached, and {@link #getData()} is the single degradation point, materialising an
 * array for a consumer which insists on one.  A view must be released through the
 * manager before its page is unpinned; touching a released buffer is a bug and fails
 * loudly.
 */
public class DataBuffer implements Buffer, Externalizable {

	public static final long serialVersionUID = 3L;

	public static final String COMPRESSED_SERIAL_OUTPUT_PROPERTY =
		"db.buffers.DataBuffer.compressedOutput";

	private static boolean enableCompressedSerializationOutput =
		Boolean.parseBoolean(System.getProperty(COMPRESSED_SERIAL_OUTPUT_PROPERTY, "true"));

	public static void enableCompressedSerializationOutput(boolean enable) {
		System.setProperty(COMPRESSED_SERIAL_OUTPUT_PROPERTY, Boolean.toString(enable));
		enableCompressedSerializationOutput = enable;
	}

	public static boolean isCompressedSerializationOutputEnabled() {
		return enableCompressedSerializationOutput;
	}

	private static int FORMAT_VERSION = 0xEA; // 0xEA is first version (avoided simple value like 0 or 1)

	// Maximum support buffer size supported
	public static final int MAX_BUFFER_SIZE = 65536;

	// Establish safe limit for compressed buffer size
	private static final int MAX_COMPRESSED_BUFFER_SIZE = MAX_BUFFER_SIZE + 1024;

	/**
	 * NOTE: See custom serialization methods at bottom which implement compression.
	 */

	private int id;

	protected byte[] data;
	private boolean dirty = false;
	private boolean empty = false;

	/** Non-null while the bytes live in a native page pinned by the buffer manager. */
	private MemorySegment view;
	/** Manager which pinned {@link #view}, or null when this buffer holds no page. */
	private BufferMgr viewOwner;
	/** Generation of {@link #viewOwner} which handed out {@link #view}. */
	private long viewGeneration;
	/** True once {@link #getData()} copied a page view into {@link #data}. */
	private boolean viewMaterialised;
	/** True once the buffer was released (detached from its page) by the buffer manager. */
	private boolean released;

	/*
	 * Diagnostic: page bytes that still cross into or out of a Java byte array, i.e. the
	 * copies a view does not avoid.  Reported by BufferMgr on dispose.
	 */
	private static final boolean TRACK_CROSSINGS =
		Boolean.getBoolean("ghidra.db.nativeViewStats");
	private static final LongAdder VIEW_TO_ARRAY = new LongAdder();
	private static final LongAdder ARRAY_TO_VIEW = new LongAdder();
	private static final LongAdder VIEW_SCALAR = new LongAdder();

	public static long viewToArrayBytes() {
		return VIEW_TO_ARRAY.sum();
	}

	public static long arrayToViewBytes() {
		return ARRAY_TO_VIEW.sum();
	}

	public static long viewScalarReads() {
		return VIEW_SCALAR.sum();
	}

	/*
	 * Big-endian layouts for page views.  A page is a byte string with no alignment
	 * guarantee, so the unaligned forms are used; the byte order matches the manual
	 * big-endian byte math of the array path exactly.
	 */
	private static final ValueLayout.OfInt BE_INT =
		ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
	private static final ValueLayout.OfShort BE_SHORT =
		ValueLayout.JAVA_SHORT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
	private static final ValueLayout.OfLong BE_LONG =
		ValueLayout.JAVA_LONG_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);

	/**
	 * Constructor for de-serialization
	 */
	public DataBuffer() {
	}

	/**
	 * Construct a data buffer.  A new binary buffer is created.
	 * @param bufsize buffer size
	 */
	protected DataBuffer(int bufsize) {
		this.data = new byte[bufsize];
	}

	/**
	 * Construct a data buffer.
	 * @param data binary storage array for this buffer.
	 */
	protected DataBuffer(byte[] data) {
		this.data = data;
	}

	/**
	 * @return true if this buffer has already been released to the buffer manager, so the
	 *         manager owns its page again
	 */
	boolean isReleased() {
		return released;
	}

	/**
	 * Fail loudly if this buffer has already been released to the buffer manager, or if the
	 * page it views was reclaimed with an earlier native handle.
	 * A released page belongs to the native cache again, so access through this buffer
	 * would race with the manager; a page whose manager generation moved on was freed with
	 * the handle it came from, so its memory segment dangles.
	 * @throws IllegalStateException if the buffer was released or its page view expired
	 */
	private void checkReleased() {
		if (released) {
			throw new IllegalStateException(
				"Buffer " + id + " was released to the buffer manager");
		}
		if (viewOwner != null) {
			long current = viewOwner.getManagerGeneration();
			if (current != viewGeneration) {
				throw new IllegalStateException("Buffer " + id + " page view belongs to" +
					" buffer-manager generation " + viewGeneration + " but the manager is now at" +
					" generation " + current + "; its native page was released with the" +
					" previous handle");
			}
		}
	}

	/**
	 * Attach a native page view: the buffer's bytes become the page memory at
	 * {@code page}, read and written in place.
	 * <p>
	 * Package-private: only {@code BufferMgr} attaches a view, and only for a page it has
	 * pinned.  The page stays pinned until {@link #detachView()} runs after the matching
	 * release, so the segment must not outlive that release.  The owner and its generation
	 * let every accessor reject the view once the manager released or replaced the native
	 * handle the page came from.
	 * @param page native page memory (non-null, at most {@link Integer#MAX_VALUE} bytes)
	 * @param owner buffer manager which pinned the page
	 * @param generation generation of {@code owner} which handed out the page
	 * @throws IllegalArgumentException if the segment is null or too large to index
	 */
	void attachView(MemorySegment page, BufferMgr owner, long generation) {
		// Checked unconditionally rather than with assert, so the contract holds without -ea.
		if (page == null) {
			throw new IllegalArgumentException("page view is null");
		}
		if (owner == null) {
			throw new IllegalArgumentException("page view owner is null");
		}
		long size = page.byteSize();
		if (size > Integer.MAX_VALUE) {
			throw new IllegalArgumentException("page view too large: " + size + " bytes");
		}
		view = page;
		viewOwner = owner;
		viewGeneration = generation;
		data = null;
		viewMaterialised = false;
		released = false;
	}

	/**
	 * @return true if this buffer is attached to a page pinned by the buffer manager.
	 * A view which {@link #getData()} materialised still counts: its page is pinned and
	 * must be released through the manager, with the copy handed back.
	 */
	boolean hasView() {
		return view != null || viewMaterialised;
	}

	/**
	 * @return true if the bytes still live only in the native page, i.e. no accessor has
	 * forced a Java array copy
	 */
	boolean isZeroCopy() {
		return view != null;
	}

	/**
	 * Drop the view once its page has been released back to the buffer manager.  The
	 * buffer then holds no bytes: {@link #length()} is 0 and every byte accessor throws.
	 */
	void detachView() {
		view = null;
		viewOwner = null;
		data = null;
		viewMaterialised = false;
		released = true;
	}

	/**
	 * The array a caller forced out of a page view, or null when the bytes were never
	 * materialised (they are already up to date in place, so there is nothing to copy back).
	 * @return materialised array or null
	 */
	byte[] materialisedData() {
		return viewMaterialised ? data : null;
	}

	/**
	 * Generation of the buffer manager which handed out this buffer's page view, or 0 when the
	 * buffer holds no view.  The manager compares it with its current generation before it
	 * unpins: a view of an earlier generation was pinned by a native handle which is gone, so
	 * its id must never be presented to the current handle.
	 * @return page-view generation
	 */
	long getViewGeneration() {
		return viewGeneration;
	}

	/**
	 * Get the storage array associated with this buffer.
	 * <p>
	 * A page view is materialised here, once: its bytes are copied into an array, the view
	 * is dropped and the buffer continues as an ordinary array-backed buffer.  This is the
	 * single degradation point of the zero-copy path - any consumer which insists on an
	 * array gets a correct one.
	 * <p>
	 * The array is this buffer's own plane: a plane released by an earlier buffer is reused
	 * when the manager has one of the same length, which is what keeps a page's array alive
	 * across a release/re-get cycle instead of allocating a fresh array per accessor call
	 * (BufferMgrPlaneReuseTest).  The plane is still exclusively this buffer's: a pooled plane
	 * is taken out of the pool by the manager before it is returned here, and it is only put
	 * back once this buffer has been released.
	 * @return byte storage array.
	 */
	protected byte[] getData() {
		checkReleased();
		if (view == null) {
			return data;
		}
		int len = (int) view.byteSize();
		// A view is exactly one cache page, so a pooled plane of this length is ours to fill.
		byte[] target = (viewOwner != null) ? viewOwner.materialisationPlane(len) : null;
		if (target == null) {
			target = new byte[len];
		}
		MemorySegment.copy(view, 0, MemorySegment.ofArray(target), 0, len);
		data = target;
		view = null;
		viewMaterialised = true;
		return data;
	}

	/**
	 * Get the storage array associated with this buffer.
	 * @param data byte storage array
	 */
	protected void setData(byte[] data) {
		if (hasView()) {
			throw new IllegalStateException(
				"Buffer " + id + " is attached to a native page and cannot take a byte array");
		}
		this.data = data;
	}

	/**
	 * Get the ID associated with this buffer.
	 * @return buffer ID.
	 */
	@Override
	public int getId() {
		return id;
	}

	/**
	 * Set the ID associated with this buffer.
	 * @param id buffer ID
	 */
	protected void setId(int id) {
		this.id = id;
	}

	/**
	 * Return true if this buffer contains modified data.
	 * When this buffer is released to the BufferMgr, the data is consumed and 
	 * this flag reset to false.
	 */
	public boolean isDirty() {
		return dirty;
	}

	/**
	 * Set the dirty flag.
	 * @param state flag state.  
	 */
	protected void setDirty(boolean state) {
		dirty = state;
	}

	/**
	 * Return true if this buffer is empty/unused.  Writing to empty buffer
	 * does not change the state of this flag.
	 */
	public boolean isEmpty() {
		return empty;
	}

	/**
	 * Set the empty flag.
	 * @param state flag state
	 */
	protected void setEmpty(boolean state) {
		empty = state;
	}

	@Override
	public int length() {
		if (view != null) {
			return (int) view.byteSize();
		}
		return data != null ? data.length : 0;
	}

	@Override
	public void get(int offset, byte[] bytes, int dataOffset, int length)
			throws IndexOutOfBoundsException {
		checkReleased();
		if (view != null) {
			if (TRACK_CROSSINGS) { VIEW_TO_ARRAY.add(length); }
			MemorySegment.copy(view, offset, MemorySegment.ofArray(bytes), dataOffset, length);
			return;
		}
		System.arraycopy(data, offset, bytes, dataOffset, length);
	}

	@Override
	public void get(int offset, byte[] bytes) {
		checkReleased();
		if (view != null) {
			if (TRACK_CROSSINGS) { VIEW_TO_ARRAY.add(bytes.length); }
			MemorySegment.copy(view, offset, MemorySegment.ofArray(bytes), 0, bytes.length);
			return;
		}
		System.arraycopy(data, offset, bytes, 0, bytes.length);
	}

	@Override
	public byte[] get(int offset, int length) throws IndexOutOfBoundsException {
		checkReleased();
		byte[] bytes = new byte[length];
		if (view != null) {
			if (TRACK_CROSSINGS) { VIEW_TO_ARRAY.add(length); }
			MemorySegment.copy(view, offset, MemorySegment.ofArray(bytes), 0, length);
			return bytes;
		}
		System.arraycopy(data, offset, bytes, 0, bytes.length);
		return bytes;
	}

	@Override
	public byte getByte(int offset) {
		checkReleased();
		if (view != null) {
			if (TRACK_CROSSINGS) { VIEW_SCALAR.increment(); }
			return view.get(ValueLayout.JAVA_BYTE, offset);
		}
		return data[offset];
	}

	@Override
	public int getInt(int offset) {
		checkReleased();
		if (view != null) {
			if (TRACK_CROSSINGS) { VIEW_SCALAR.increment(); }
			return view.get(BE_INT, offset);
		}
		return ((data[offset] & 0xff) << 24) | ((data[++offset] & 0xff) << 16) |
			((data[++offset] & 0xff) << 8) | (data[++offset] & 0xff);
	}

	@Override
	public short getShort(int offset) {
		checkReleased();
		if (view != null) {
			if (TRACK_CROSSINGS) { VIEW_SCALAR.increment(); }
			return view.get(BE_SHORT, offset);
		}
		return (short) (((data[offset] & 0xff) << 8) | (data[++offset] & 0xff));
	}

	@Override
	public long getLong(int offset) {
		checkReleased();
		if (view != null) {
			if (TRACK_CROSSINGS) { VIEW_SCALAR.increment(); }
			return view.get(BE_LONG, offset);
		}
		return (((long) data[offset] & 0xff) << 56) | (((long) data[++offset] & 0xff) << 48) |
			(((long) data[++offset] & 0xff) << 40) | (((long) data[++offset] & 0xff) << 32) |
			(((long) data[++offset] & 0xff) << 24) | (((long) data[++offset] & 0xff) << 16) |
			(((long) data[++offset] & 0xff) << 8) | ((long) data[++offset] & 0xff);
	}

	@Override
	public int put(int offset, byte[] bytes, int dataOffset, int length) {
		checkReleased();
		dirty = true;
		if (view != null) {
			if (TRACK_CROSSINGS) { ARRAY_TO_VIEW.add(length); }
			MemorySegment.copy(MemorySegment.ofArray(bytes), dataOffset, view, offset, length);
			return offset + length;
		}
		System.arraycopy(bytes, dataOffset, data, offset, length);
		return offset + length;
	}

	@Override
	public int put(int offset, byte[] bytes) {
		checkReleased();
		dirty = true;
		if (view != null) {
			if (TRACK_CROSSINGS) { ARRAY_TO_VIEW.add(bytes.length); }
			MemorySegment.copy(MemorySegment.ofArray(bytes), 0, view, offset, bytes.length);
			return offset + bytes.length;
		}
		System.arraycopy(bytes, 0, data, offset, bytes.length);
		return offset + bytes.length;
	}

	@Override
	public int putByte(int offset, byte b) {
		checkReleased();
		dirty = true;
		if (view != null) {
			view.set(ValueLayout.JAVA_BYTE, offset, b);
			return offset + 1;
		}
		data[offset] = b;
		return ++offset;
	}

	@Override
	public int putInt(int offset, int v) {
		checkReleased();
		dirty = true;
		if (view != null) {
			view.set(BE_INT, offset, v);
			return offset + 4;
		}
		data[offset] = (byte) (v >> 24);
		data[++offset] = (byte) (v >> 16);
		data[++offset] = (byte) (v >> 8);
		data[++offset] = (byte) v;
		return ++offset;
	}

	@Override
	public int putShort(int offset, short v) {
		checkReleased();
		dirty = true;
		if (view != null) {
			view.set(BE_SHORT, offset, v);
			return offset + 2;
		}
		data[offset] = (byte) (v >> 8);
		data[++offset] = (byte) v;
		return ++offset;
	}

	@Override
	public int putLong(int offset, long v) {
		checkReleased();
		dirty = true;
		if (view != null) {
			view.set(BE_LONG, offset, v);
			return offset + 8;
		}
		data[offset] = (byte) (v >> 56);
		data[++offset] = (byte) (v >> 48);
		data[++offset] = (byte) (v >> 40);
		data[++offset] = (byte) (v >> 32);
		data[++offset] = (byte) (v >> 24);
		data[++offset] = (byte) (v >> 16);
		data[++offset] = (byte) (v >> 8);
		data[++offset] = (byte) v;
		return ++offset;
	}

	/**
	 * Sets all the values in the buffer to 0;
	 */
	public void clear() {
		checkReleased();
		if (view != null) {
			view.fill((byte) 0);
			return;
		}
		Arrays.fill(data, (byte) 0);
	}

	/**
	 * Move the data within this buffer.
	 * @param src source offset within this buffer
	 * @param dest destination offset within this buffer
	 * @param length length of data to be moved
	 * @throws IndexOutOfBoundsException is thrown if parameters result in
	 * data access beyond the buffer size.
	 */
	public void move(int src, int dest, int length) {
		checkReleased();
		dirty = true;
		if (view != null) {
			MemorySegment.copy(view, src, view, dest, length);
			return;
		}
		System.arraycopy(data, src, data, dest, length);
	}

	/**
	 * Copy data from another buffer into this buffer.
	 * @param offset offset within this buffer.
	 * @param buf source buffer
	 * @param bufOffset source buffer offset
	 * @param length amount of data to copy.
	 * @throws IndexOutOfBoundsException is thrown if parameters result in
	 * data access beyond the buffer size.
	 * @throws IllegalStateException if this buffer or the source buffer was released
	 */
	public void copy(int offset, DataBuffer buf, int bufOffset, int length) {
		checkReleased();
		// Checked before the source segment or array is touched: a released source has
		// neither, so reading it would otherwise surface as a bare NullPointerException.
		buf.checkReleased();
		dirty = true;
		if (view != null) {
			MemorySegment src = buf.view;
			if (src == null) {
				src = MemorySegment.ofArray(buf.data);
			}
			MemorySegment.copy(src, bufOffset, view, offset, length);
			return;
		}
		// A view source is materialised here: this buffer needs a Java array anyway.
		byte[] src = buf.data != null ? buf.data : buf.getData();
		System.arraycopy(src, bufOffset, data, offset, length);
	}

	@Override
	public void writeExternal(ObjectOutput out) throws IOException {

		// Serialisation is not a hot path: a page view is materialised here.
		byte[] bytes = getData();

		boolean compress = enableCompressedSerializationOutput;

		byte[] compressedData = null;
		int compressedLen = -1;

		if (empty || bytes == null) {
			compress = false;
		}
		else if (compress) {
			// attempt to compress data
			compressedData = new byte[bytes.length];
			compressedLen = deflateData(bytes, compressedData);
			if (compressedLen < 0) {
				compress = false; // compression ineffective
			}
		}

		out.writeInt(FORMAT_VERSION);
		out.writeBoolean(compress);

		out.writeInt(id);
		out.writeBoolean(dirty);
		out.writeBoolean(empty);

		if (bytes == null) {
			out.writeInt(-1);
		}
		else {

			out.writeInt(bytes.length);

			if (compress) {
				out.writeInt(compressedLen); // compressed buf size
				out.write(compressedData, 0, compressedLen);
			}
			else {
				out.write(bytes);
			}
		}
	}

	/**
	 * Deflate data into compressedData array.  Both arrays must have equal lengths.
	 * @param data
	 * @param compressedData
	 * @return length of compressed data within the compressedData array, or -1 if 
	 * unable to compress.
	 */
	private static int deflateData(byte[] data, byte[] compressedData) {

		// Deflater must be consistent with inflateData nowrap option and should
		// not be changed since client/server must match.
		// NOTE: compression mode may be adjusted to optimize performance
		try (Deflater deflate = new Deflater(Deflater.BEST_SPEED, true)) {
			deflate.setInput(data, 0, data.length);
			deflate.finish();

			int compressedDataOffset = 0;
	
			while (!deflate.finished() && compressedDataOffset < compressedData.length) {
				compressedDataOffset += deflate.deflate(compressedData, compressedDataOffset,
					compressedData.length - compressedDataOffset);
			}
	
			if (!deflate.finished()) {
				return -1;
			}
			
			return compressedDataOffset;
		}
	}

	@Override
	public void readExternal(ObjectInput in) throws IOException, ClassNotFoundException {

		/*
		 * A deserialised buffer holds its own array again, but a buffer which still views a
		 * pinned page cannot be overwritten in place: dropping the view here would abandon
		 * the pin (the page would stay pinned until the manager is disposed) and leave the
		 * manager's unreleased-view count wrong.  Refuse instead, before consuming the stream.
		 */
		if (hasView()) {
			throw new IllegalStateException("Buffer " + id + " is attached to a native page" +
				" and cannot be deserialised in place; release it to the buffer manager first");
		}

		int formatVersion = in.readInt();
		if (formatVersion != FORMAT_VERSION) {
			throw new IOException("Unsupported DataBuffer serialization");
		}

		boolean compressed = in.readBoolean();

		id = in.readInt();
		dirty = in.readBoolean();
		empty = in.readBoolean();
		int len = in.readInt();
		data = null;
		released = false;

		if (len >= 0) {
			if (len > MAX_BUFFER_SIZE) {
				throw new IOException("Unsupported buffer size: " + len);
			}
			data = new byte[len];
			if (compressed) {
				int compressedLen = in.readInt();
				if (compressedLen > MAX_COMPRESSED_BUFFER_SIZE) {
					throw new IOException("Unsupported compressed buffer size: " + compressedLen);
				}
				byte[] compressedData = new byte[compressedLen];
				in.readFully(compressedData);
				inflateData(compressedData, data);
			}
			else {
				in.readFully(data);
			}
		}
	}

	/**
	 * Perform an unsigned data comparison 
	 * @param otherData other data to be compared
	 * @param offset offset within this buffer
	 * @param len length of data within this buffer
	 * @return unsigned comparison result
	 * @throws IndexOutOfBoundsException if specified region is not 
	 * contained within this buffer.
	 */
	public int unsignedCompareTo(byte[] otherData, int offset, int len) {

		checkReleased();
		int otherLen = otherData.length;
		int otherOffset = 0;
		int n = Math.min(len, otherLen);
		if (view != null) {
			while (n-- != 0) {
				int b = view.get(ValueLayout.JAVA_BYTE, offset++) & 0xff;
				int otherByte = otherData[otherOffset++] & 0xff;
				if (b != otherByte) {
					return b - otherByte;
				}
			}
			return len - otherLen;
		}
		while (n-- != 0) {
			int b = data[offset++] & 0xff;
			int otherByte = otherData[otherOffset++] & 0xff;
			if (b != otherByte) {
				return b - otherByte;
			}
		}
		return len - otherLen;
	}

	/**
	 * Inflate compressedData into a properly sized data array.  
	 * @param compressedData array containing compressed data
	 * @param data target data array size to receive fully inflated data.
	 * @throws IOException if an IO error occurs
	 */
	private static void inflateData(byte[] compressedData, byte[] data) throws IOException {

		// Inflater must be consistent with deflateData nowrap option and should
		// not be changed since client/server must match.
		try (Inflater inflater = new Inflater(true)) {
			inflater.setInput(compressedData);
			int off = 0;
			while (!inflater.finished() && off < data.length) {
				off += inflater.inflate(data, off, data.length - off);
				if (inflater.needsDictionary()) { // unexpected
					throw new IOException("DataBuffer dictionary error");
				}
			}
			if (!inflater.finished()) {
				throw new IOException("DataBuffer inflate size error");
			}
		}
		catch (DataFormatException e) {
			throw new IOException("DataBuffer inflation failed", e);
		}
	}

}
