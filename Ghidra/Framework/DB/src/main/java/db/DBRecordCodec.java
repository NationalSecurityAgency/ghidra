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

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteOrder;

/**
 * <code>DBRecordCodec</code> converts a {@link DBRecord} to and from the flat
 * record body which crosses the native table boundary.
 * <p>
 * The body is defined to be byte-identical to the existing
 * {@link DBRecord#write(Buffer, int)} output for the record's schema: field
 * values are written in schema column order (non-sparse columns, then the
 * present sparse column count and present sparse entries in ascending column
 * order), using the field's own encoding.  The codec never switches on field
 * type itself, so variable-length lengths, null vs empty values, UTF-8
 * encoding, {@link BinaryCodedField} payloads and dirty clearing are exactly
 * those of the existing record implementation.
 * <p>
 * A body contains no key, record length, field count, type tag or magic value.
 * The record key is carried separately by the caller (point lookup argument or
 * iterator page entry) and the body length is carried by the transport
 * envelope, never by the body itself.
 * <p>
 * This class is not thread safe and holds no state; it is only a set of
 * conversions and a schema selection predicate.
 */
class DBRecordCodec {

	/**
	 * Lowest schema field type which has a stable flat record encoding
	 * (see {@link Field} type constants).
	 */
	private static final byte MIN_SUPPORTED_FIELD_TYPE = 0;

	/**
	 * Highest schema field type which has a stable flat record encoding.
	 * Types 8 and 15 are legacy/reserved and unsupported.
	 */
	private static final byte MAX_SUPPORTED_FIELD_TYPE = 7;

	/**
	 * Sparse column count limit.  The sparse present count and column index are
	 * written as signed Java bytes ({@link SparseRecord}), so 128 or more sparse
	 * columns can not roundtrip and such schemas must stay on the Java storage
	 * path.
	 */
	private static final int MAX_SPARSE_COLUMNS = 128;

	private DBRecordCodec() {
		// static use only
	}

	/**
	 * Encode a record body for the specified schema.
	 * @param schema record schema
	 * @param record record to encode (must belong to a schema with the same
	 * field layout as <code>schema</code>)
	 * @return flat record body of exactly <code>record.length()</code> bytes
	 * @throws IOException if the body can not be produced or the bytes consumed
	 * by the record do not match its computed length
	 */
	static byte[] encode(Schema schema, DBRecord record) throws IOException {
		if (!record.hasSameSchema(schema)) {
			throw new IOException("DBRecord schema mismatch");
		}
		byte[] out = new byte[record.length()];
		encode(schema, record, out);
		return out;
	}

	/**
	 * Encode a record body into a caller-supplied buffer.
	 * @param schema record schema
	 * @param record record to encode (must belong to a schema with the same
	 * field layout as <code>schema</code>)
	 * @param out destination, at least {@code record.length()} bytes
	 * @return exact record body length written to {@code out}
	 * @throws IOException if the schema does not match, the destination is null
	 * or too small, or the bytes consumed by the record do not match its computed
	 * length
	 */
	static int encode(Schema schema, DBRecord record, byte[] out) throws IOException {
			if (!record.hasSameSchema(schema)) {
				throw new IOException("DBRecord schema mismatch");
			}
			int length = record.length();
			if (out == null) {
				throw new IOException("Record body destination is null");
			}
			if (out.length < length) {
				throw new IOException("Record body destination too small: required " + length +
					" bytes, available " + out.length);
			}
			ByteArrayBuffer buf = new ByteArrayBuffer(out, 0, length);
			record.write(buf, 0);
			if (buf.getConsumed() != length) {
				throw new IOException("DBRecord length mismatch");
			}
			return length;
	}

	/**
	 * Encode a record body directly into a native segment, so a native put does
	 * not have to copy the body through a Java array.
	 * @param schema record schema
	 * @param record record to encode (must belong to a schema with the same
	 * field layout as <code>schema</code>)
	 * @param out destination segment, at least {@code length} bytes
	 * @param length exact record body length
	 * @return exact record body length written to {@code out}
	 * @throws IOException if the schema does not match, the destination is null
	 * or too small, or the bytes consumed by the record do not match its computed
	 * length
	 */
	static int encode(Schema schema, DBRecord record, MemorySegment out, int length)
			throws IOException {
		if (!record.hasSameSchema(schema)) {
			throw new IOException("DBRecord schema mismatch");
		}
		if (out == null) {
			throw new IOException("Record body destination is null");
		}
		if (length < 0 || out.byteSize() < length) {
			throw new IOException("Record body destination too small: required " + length +
				" bytes, available " + out.byteSize());
		}
		SegmentWriteBuffer buf = new SegmentWriteBuffer(out, 0, length);
		record.write(buf, 0);
		if (buf.getConsumed() != length) {
			throw new IOException("DBRecord length mismatch");
		}
		return length;
	}

	/**
	 * Decode a record body using the specified schema and key.
	 * @param schema record schema used to create the record
	 * @param key primary key for the decoded record (not part of the body)
	 * @param body flat record body previously produced by {@link #encode}
	 * @return decoded record
	 * @throws IOException if the body is truncated, malformed, or does not
	 * consume exactly <code>body.length</code> bytes
	 */
	static DBRecord decode(Schema schema, long key, byte[] body) throws IOException {
		return decode(schema, key, body, 0, body == null ? 0 : body.length);
	}

	/**
	 * Decode a record body slice using the specified schema and key.
	 * @param schema record schema used to create the record
	 * @param key primary key for the decoded record (not part of the body)
	 * @param body array containing the flat record body
	 * @param offset first byte of the body in {@code body}
	 * @param length exact body length
	 * @return decoded record
	 * @throws IOException if the array or range is null/invalid, the body is
	 * truncated, malformed, or does not consume exactly {@code length} bytes
	 */
	static DBRecord decode(Schema schema, long key, byte[] body, int offset, int length)
			throws IOException {
			if (body == null) {
				throw new IOException("Record body is null");
			}
			if (offset < 0 || length < 0 || offset > body.length - length) {
				throw new IOException("Record body range invalid: offset=" + offset + ", length=" +
					length + ", array size=" + body.length);
			}
			DBRecord record = schema.createRecord(key);
			ByteArrayBuffer buf = new ByteArrayBuffer(body, offset, length);
			record.read(buf, 0);
			if (buf.getConsumed() != length) {
				throw new IOException(
					"DBRecord length mismatch: expected " + length + " bytes, consumed " +
						buf.getConsumed());
			}
			return record;
	}

	/**
	 * Decode a record body which lives in a native memory segment, without
	 * copying it into a Java array first.
	 * <p>
	 * This is the zero-copy entry of the native record-view path: the segment is
	 * a borrowed view of a page image owned by the native session, so it must not
	 * be retained past {@code gn_session_view_release}. The body is read through
	 * {@link SegmentBuffer}, which is strictly read-only.
	 * @param schema record schema used to create the record
	 * @param key primary key for the decoded record (not part of the body)
	 * @param body native segment containing the flat record body
	 * @param offset first byte of the body in {@code body}
	 * @param length exact body length
	 * @return decoded record
	 * @throws IOException if the segment or range is null/invalid, the body is
	 * truncated, malformed, or does not consume exactly {@code length} bytes
	 */
	static DBRecord decode(Schema schema, long key, MemorySegment body, int offset, int length)
			throws IOException {
		if (body == null) {
			throw new IOException("Record body is null");
		}
		if (offset < 0 || length < 0 || offset > body.byteSize() - length) {
			throw new IOException("Record body range invalid: offset=" + offset + ", length=" +
				length + ", segment size=" + body.byteSize());
		}
		DBRecord record = schema.createRecord(key);
		SegmentBuffer buf = new SegmentBuffer(body, offset, length);
		record.read(buf, 0);
		if (buf.getConsumed() != length) {
			throw new IOException(
				"DBRecord length mismatch: expected " + length + " bytes, consumed " +
					buf.getConsumed());
		}
		return record;
	}

	/**
	 * Determine if records of the specified schema can be encoded by this codec
	 * and therefore stored by a native table.
	 * <p>
	 * Supported schemas use long key nodes, contain only field types 0..7 and
	 * have fewer than 128 sparse columns.
	 * @param schema record schema
	 * @return true if a flat body is a lossless representation of the records
	 */
	static boolean isSupported(Schema schema) {
		if (!schema.useLongKeyNodes()) {
			return false;
		}

		// encoded types are the column types followed by the optional field
		// extension (indicated by FIELD_EXTENSION_INDICATOR) carrying sparse columns
		for (byte type : schema.getEncodedFieldTypes()) {
			if (type == Schema.FIELD_EXTENSION_INDICATOR) {
				break;
			}
			if (type < MIN_SUPPORTED_FIELD_TYPE || type > MAX_SUPPORTED_FIELD_TYPE) {
				return false;
			}
		}

		int sparseColumnCount = 0;
		for (int colIndex = 0; colIndex < schema.getFieldCount(); colIndex++) {
			if (schema.isSparseColumn(colIndex)) {
				++sparseColumnCount;
			}
		}
		return sparseColumnCount < MAX_SPARSE_COLUMNS;
	}

	/**
	 * Fixed size byte array <code>Buffer</code> which tracks the offset
	 * consumed by the last record read or write.  Since
	 * {@link DBRecord#write(Buffer, int)} and {@link DBRecord#read(Buffer, int)}
	 * do not report the final offset, the consumed offset is needed to verify
	 * that the body size is exactly the size used by the record.
	 * <p>
	 * All primitive accessors are big-endian and range checked, matching
	 * <code>DataBuffer</code> byte order.  Out of range access throws
	 * <code>IOException</code> so that a truncated body is rejected as a whole
	 * rather than yielding a partially read record.
	 */
	private static class ByteArrayBuffer implements Buffer {

		private final byte[] data;
		private final int baseOffset;
		private final int logicalLength;

		/** Offset immediately following the last completed read or write */
		private int consumed;

		ByteArrayBuffer(byte[] data) {
			this(data, 0, data.length);
		}

		ByteArrayBuffer(byte[] data, int baseOffset, int logicalLength) {
			this.data = data;
			this.baseOffset = baseOffset;
			this.logicalLength = logicalLength;
		}

		int getConsumed() {
			return consumed;
		}

		private int checkRange(int offset, int length) throws IOException {
			if (offset < 0 || length < 0 || offset > logicalLength - length) {
				throw new IOException("Record body truncated: offset=" + offset + ", length=" +
					length + ", body size=" + logicalLength);
			}
			return baseOffset + offset;
		}

		@Override
		public int getId() {
			return 0;
		}

		@Override
		public int length() {
			return logicalLength;
		}

		@Override
		public void get(int offset, byte[] bytes) throws IOException {
			int at = checkRange(offset, bytes.length);
			System.arraycopy(data, at, bytes, 0, bytes.length);
			consumed = offset + bytes.length;
		}

		@Override
		public void get(int offset, byte[] bytes, int dataOffset, int length) throws IOException {
			int at = checkRange(offset, length);
			System.arraycopy(data, at, bytes, dataOffset, length);
			consumed = offset + length;
		}

		@Override
		public byte[] get(int offset, int length) throws IOException {
			int at = checkRange(offset, length);
			byte[] bytes = new byte[length];
			System.arraycopy(data, at, bytes, 0, length);
			consumed = offset + length;
			return bytes;
		}

		@Override
		public byte getByte(int offset) throws IOException {
			int at = checkRange(offset, 1);
			consumed = offset + 1;
			return data[at];
		}

		@Override
		public int getInt(int offset) throws IOException {
			int at = checkRange(offset, 4);
			consumed = offset + 4;
			return ((data[at] & 0xff) << 24) | ((data[at + 1] & 0xff) << 16) |
				((data[at + 2] & 0xff) << 8) | (data[at + 3] & 0xff);
		}

		@Override
		public short getShort(int offset) throws IOException {
			int at = checkRange(offset, 2);
			consumed = offset + 2;
			return (short) (((data[at] & 0xff) << 8) | (data[at + 1] & 0xff));
		}

		@Override
		public long getLong(int offset) throws IOException {
			int at = checkRange(offset, 8);
			consumed = offset + 8;
			return ((long) data[at] & 0xff) << 56 |
				((long) data[at + 1] & 0xff) << 48 | ((long) data[at + 2] & 0xff) << 40 |
				((long) data[at + 3] & 0xff) << 32 | ((long) data[at + 4] & 0xff) << 24 |
				((long) data[at + 5] & 0xff) << 16 | ((long) data[at + 6] & 0xff) << 8 |
				((long) data[at + 7] & 0xff);
		}

		@Override
		public int put(int offset, byte[] bytes, int dataOffset, int length) throws IOException {
			int at = checkRange(offset, length);
			System.arraycopy(bytes, dataOffset, data, at, length);
			consumed = offset + length;
			return consumed;
		}

		@Override
		public int put(int offset, byte[] bytes) throws IOException {
			int at = checkRange(offset, bytes.length);
			System.arraycopy(bytes, 0, data, at, bytes.length);
			consumed = offset + bytes.length;
			return consumed;
		}

		@Override
		public int putByte(int offset, byte b) throws IOException {
			int at = checkRange(offset, 1);
			data[at] = b;
			consumed = offset + 1;
			return consumed;
		}

		@Override
		public int putInt(int offset, int v) throws IOException {
			int at = checkRange(offset, 4);
			data[at] = (byte) (v >> 24);
			data[at + 1] = (byte) (v >> 16);
			data[at + 2] = (byte) (v >> 8);
			data[at + 3] = (byte) v;
			consumed = offset + 4;
			return consumed;
		}

		@Override
		public int putShort(int offset, short v) throws IOException {
			int at = checkRange(offset, 2);
			data[at] = (byte) (v >> 8);
			data[at + 1] = (byte) v;
			consumed = offset + 2;
			return consumed;
		}

		@Override
		public int putLong(int offset, long v) throws IOException {
			int at = checkRange(offset, 8);
			data[at] = (byte) (v >> 56);
			data[at + 1] = (byte) (v >> 48);
			data[at + 2] = (byte) (v >> 40);
			data[at + 3] = (byte) (v >> 32);
			data[at + 4] = (byte) (v >> 24);
			data[at + 5] = (byte) (v >> 16);
			data[at + 6] = (byte) (v >> 8);
			data[at + 7] = (byte) v;
			consumed = offset + 8;
			return consumed;
		}
	}

	/*
	 * Big-endian layouts for a native record view. The body of a record is a
	 * byte string with no alignment guarantee, so the unaligned forms are used.
	 */
	private static final ValueLayout.OfInt VIEW_INT =
		ValueLayout.JAVA_INT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
	private static final ValueLayout.OfShort VIEW_SHORT =
		ValueLayout.JAVA_SHORT_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);
	private static final ValueLayout.OfLong VIEW_LONG =
		ValueLayout.JAVA_LONG_UNALIGNED.withOrder(ByteOrder.BIG_ENDIAN);

	/**
	 * Read-only {@link Buffer} over a native record view. Reads go straight to
	 * the borrowed page image, so decoding does not copy the body. The put
	 * methods are rejected: the image is shared page memory which must never be
	 * modified through a view.
	 */
	private static final class SegmentBuffer implements Buffer {

		private final MemorySegment body;
		private final int baseOffset;
		private final int logicalLength;

		/** Offset immediately following the last completed read. */
		private int consumed;

		SegmentBuffer(MemorySegment body, int baseOffset, int logicalLength) {
			this.body = body;
			this.baseOffset = baseOffset;
			this.logicalLength = logicalLength;
		}

		int getConsumed() {
			return consumed;
		}

		private long checkRange(int offset, int length) throws IOException {
			if (offset < 0 || length < 0 || offset > logicalLength - length) {
				throw new IOException("Record body truncated: offset=" + offset + ", length=" +
					length + ", body size=" + logicalLength);
			}
			return baseOffset + offset;
		}

		@Override
		public int getId() {
			return 0;
		}

		@Override
		public int length() {
			return logicalLength;
		}

		@Override
		public void get(int offset, byte[] bytes) throws IOException {
			get(offset, bytes, 0, bytes.length);
		}

		@Override
		public void get(int offset, byte[] bytes, int dataOffset, int length) throws IOException {
			long at = checkRange(offset, length);
			MemorySegment.copy(body, at, MemorySegment.ofArray(bytes), dataOffset, length);
			consumed = offset + length;
		}

		@Override
		public byte[] get(int offset, int length) throws IOException {
			long at = checkRange(offset, length);
			byte[] bytes = new byte[length];
			MemorySegment.copy(body, at, MemorySegment.ofArray(bytes), 0, length);
			consumed = offset + length;
			return bytes;
		}

		@Override
		public byte getByte(int offset) throws IOException {
			long at = checkRange(offset, 1);
			consumed = offset + 1;
			return body.get(ValueLayout.JAVA_BYTE, at);
		}

		@Override
		public int getInt(int offset) throws IOException {
			long at = checkRange(offset, 4);
			consumed = offset + 4;
			return body.get(VIEW_INT, at);
		}

		@Override
		public short getShort(int offset) throws IOException {
			long at = checkRange(offset, 2);
			consumed = offset + 2;
			return body.get(VIEW_SHORT, at);
		}

		@Override
		public long getLong(int offset) throws IOException {
			long at = checkRange(offset, 8);
			consumed = offset + 8;
			return body.get(VIEW_LONG, at);
		}

		private static IOException readOnly() {
			return new IOException("record view is read-only");
		}

		@Override
		public int put(int offset, byte[] data, int dataOffset, int length) throws IOException {
			throw readOnly();
		}

		@Override
		public int put(int offset, byte[] bytes) throws IOException {
			throw readOnly();
		}

		@Override
		public int putByte(int offset, byte b) throws IOException {
			throw readOnly();
		}

		@Override
		public int putInt(int offset, int v) throws IOException {
			throw readOnly();
		}

		@Override
		public int putShort(int offset, short v) throws IOException {
			throw readOnly();
		}

		@Override
		public int putLong(int offset, long v) throws IOException {
			throw readOnly();
		}
	}

	/**
	 * Writable {@link Buffer} over a native scratch plane. Encoding writes field
	 * values straight into the plane, so a native put does not copy the body
	 * through a Java array first. Primitive accessors are big-endian and range
	 * checked, matching {@link ByteArrayBuffer}.
	 */
	private static final class SegmentWriteBuffer implements Buffer {

		private final MemorySegment body;
		private final int baseOffset;
		private final int logicalLength;

		/** Offset immediately following the last completed read or write. */
		private int consumed;

		SegmentWriteBuffer(MemorySegment body, int baseOffset, int logicalLength) {
			this.body = body;
			this.baseOffset = baseOffset;
			this.logicalLength = logicalLength;
		}

		int getConsumed() {
			return consumed;
		}

		private long checkRange(int offset, int length) throws IOException {
			if (offset < 0 || length < 0 || offset > logicalLength - length) {
				throw new IOException("Record body truncated: offset=" + offset + ", length=" +
					length + ", body size=" + logicalLength);
			}
			return baseOffset + offset;
		}

		@Override
		public int getId() {
			return 0;
		}

		@Override
		public int length() {
			return logicalLength;
		}

		@Override
		public void get(int offset, byte[] bytes) throws IOException {
			get(offset, bytes, 0, bytes.length);
		}

		@Override
		public void get(int offset, byte[] bytes, int dataOffset, int length) throws IOException {
			long at = checkRange(offset, length);
			MemorySegment.copy(body, at, MemorySegment.ofArray(bytes), dataOffset, length);
			consumed = offset + length;
		}

		@Override
		public byte[] get(int offset, int length) throws IOException {
			long at = checkRange(offset, length);
			byte[] bytes = new byte[length];
			MemorySegment.copy(body, at, MemorySegment.ofArray(bytes), 0, length);
			consumed = offset + length;
			return bytes;
		}

		@Override
		public byte getByte(int offset) throws IOException {
			long at = checkRange(offset, 1);
			consumed = offset + 1;
			return body.get(ValueLayout.JAVA_BYTE, at);
		}

		@Override
		public int getInt(int offset) throws IOException {
			long at = checkRange(offset, 4);
			consumed = offset + 4;
			return body.get(VIEW_INT, at);
		}

		@Override
		public short getShort(int offset) throws IOException {
			long at = checkRange(offset, 2);
			consumed = offset + 2;
			return body.get(VIEW_SHORT, at);
		}

		@Override
		public long getLong(int offset) throws IOException {
			long at = checkRange(offset, 8);
			consumed = offset + 8;
			return body.get(VIEW_LONG, at);
		}

		@Override
		public int put(int offset, byte[] data, int dataOffset, int length) throws IOException {
			long at = checkRange(offset, length);
			MemorySegment.copy(MemorySegment.ofArray(data), dataOffset, body, at, length);
			consumed = offset + length;
			return consumed;
		}

		@Override
		public int put(int offset, byte[] bytes) throws IOException {
			return put(offset, bytes, 0, bytes.length);
		}

		@Override
		public int putByte(int offset, byte b) throws IOException {
			long at = checkRange(offset, 1);
			body.set(ValueLayout.JAVA_BYTE, at, b);
			consumed = offset + 1;
			return consumed;
		}

		@Override
		public int putInt(int offset, int v) throws IOException {
			long at = checkRange(offset, 4);
			body.set(VIEW_INT, at, v);
			consumed = offset + 4;
			return consumed;
		}

		@Override
		public int putShort(int offset, short v) throws IOException {
			long at = checkRange(offset, 2);
			body.set(VIEW_SHORT, at, v);
			consumed = offset + 2;
			return consumed;
		}

		@Override
		public int putLong(int offset, long v) throws IOException {
			long at = checkRange(offset, 8);
			body.set(VIEW_LONG, at, v);
			consumed = offset + 8;
			return consumed;
		}
	}
}
