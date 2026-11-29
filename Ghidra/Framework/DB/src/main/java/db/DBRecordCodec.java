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
		ByteArrayBuffer buf = new ByteArrayBuffer(out);
		record.write(buf, 0);
		if (buf.getConsumed() != out.length) {
			throw new IOException("DBRecord length mismatch");
		}
		return out;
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
		if (body == null) {
			throw new IOException("Record body is null");
		}
		DBRecord record = schema.createRecord(key);
		ByteArrayBuffer buf = new ByteArrayBuffer(body);
		record.read(buf, 0);
		if (buf.getConsumed() != body.length) {
			throw new IOException(
				"DBRecord length mismatch: expected " + body.length + " bytes, consumed " +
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

		/** Offset immediately following the last completed read or write */
		private int consumed;

		ByteArrayBuffer(byte[] data) {
			this.data = data;
		}

		int getConsumed() {
			return consumed;
		}

		private void checkRange(int offset, int length) throws IOException {
			if (offset < 0 || length < 0 || offset > data.length - length) {
				throw new IOException("Record body truncated: offset=" + offset + ", length=" +
					length + ", body size=" + data.length);
			}
		}

		@Override
		public int getId() {
			return 0;
		}

		@Override
		public int length() {
			return data.length;
		}

		@Override
		public void get(int offset, byte[] bytes) throws IOException {
			checkRange(offset, bytes.length);
			System.arraycopy(data, offset, bytes, 0, bytes.length);
			consumed = offset + bytes.length;
		}

		@Override
		public void get(int offset, byte[] bytes, int dataOffset, int length) throws IOException {
			checkRange(offset, length);
			System.arraycopy(data, offset, bytes, dataOffset, length);
			consumed = offset + length;
		}

		@Override
		public byte[] get(int offset, int length) throws IOException {
			checkRange(offset, length);
			byte[] bytes = new byte[length];
			System.arraycopy(data, offset, bytes, 0, length);
			consumed = offset + length;
			return bytes;
		}

		@Override
		public byte getByte(int offset) throws IOException {
			checkRange(offset, 1);
			consumed = offset + 1;
			return data[offset];
		}

		@Override
		public int getInt(int offset) throws IOException {
			checkRange(offset, 4);
			consumed = offset + 4;
			return ((data[offset] & 0xff) << 24) | ((data[offset + 1] & 0xff) << 16) |
				((data[offset + 2] & 0xff) << 8) | (data[offset + 3] & 0xff);
		}

		@Override
		public short getShort(int offset) throws IOException {
			checkRange(offset, 2);
			consumed = offset + 2;
			return (short) (((data[offset] & 0xff) << 8) | (data[offset + 1] & 0xff));
		}

		@Override
		public long getLong(int offset) throws IOException {
			checkRange(offset, 8);
			consumed = offset + 8;
			return ((long) data[offset] & 0xff) << 56 |
				((long) data[offset + 1] & 0xff) << 48 | ((long) data[offset + 2] & 0xff) << 40 |
				((long) data[offset + 3] & 0xff) << 32 | ((long) data[offset + 4] & 0xff) << 24 |
				((long) data[offset + 5] & 0xff) << 16 | ((long) data[offset + 6] & 0xff) << 8 |
				((long) data[offset + 7] & 0xff);
		}

		@Override
		public int put(int offset, byte[] bytes, int dataOffset, int length) throws IOException {
			checkRange(offset, length);
			System.arraycopy(bytes, dataOffset, data, offset, length);
			consumed = offset + length;
			return offset + length;
		}

		@Override
		public int put(int offset, byte[] bytes) throws IOException {
			checkRange(offset, bytes.length);
			System.arraycopy(bytes, 0, data, offset, bytes.length);
			consumed = offset + bytes.length;
			return offset + bytes.length;
		}

		@Override
		public int putByte(int offset, byte b) throws IOException {
			checkRange(offset, 1);
			data[offset] = b;
			consumed = offset + 1;
			return offset + 1;
		}

		@Override
		public int putInt(int offset, int v) throws IOException {
			checkRange(offset, 4);
			data[offset] = (byte) (v >> 24);
			data[offset + 1] = (byte) (v >> 16);
			data[offset + 2] = (byte) (v >> 8);
			data[offset + 3] = (byte) v;
			consumed = offset + 4;
			return offset + 4;
		}

		@Override
		public int putShort(int offset, short v) throws IOException {
			checkRange(offset, 2);
			data[offset] = (byte) (v >> 8);
			data[offset + 1] = (byte) v;
			consumed = offset + 2;
			return offset + 2;
		}

		@Override
		public int putLong(int offset, long v) throws IOException {
			checkRange(offset, 8);
			data[offset] = (byte) (v >> 56);
			data[offset + 1] = (byte) (v >> 48);
			data[offset + 2] = (byte) (v >> 40);
			data[offset + 3] = (byte) (v >> 32);
			data[offset + 4] = (byte) (v >> 24);
			data[offset + 5] = (byte) (v >> 16);
			data[offset + 6] = (byte) (v >> 8);
			data[offset + 7] = (byte) v;
			consumed = offset + 8;
			return offset + 8;
		}
	}
}
