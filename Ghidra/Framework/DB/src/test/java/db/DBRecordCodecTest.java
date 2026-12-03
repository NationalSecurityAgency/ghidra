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

import static org.junit.Assert.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;

import org.junit.Test;

/**
 * Tests for {@link DBRecordCodec}: the flat record body used across the native
 * table boundary.  The body must be byte-identical to {@link DBRecord#write}
 * output and must roundtrip through {@link DBRecord#read} without any codec
 * level field interpretation.
 */
public class DBRecordCodecTest {

	private static final Schema ALL_FIELDS = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { ByteField.INSTANCE, ShortField.INSTANCE, IntField.INSTANCE,
			LongField.INSTANCE, StringField.INSTANCE, BinaryField.INSTANCE,
			BooleanField.INSTANCE, FixedField10.INSTANCE },
		new String[] { "b", "s", "i", "l", "str", "bin", "bool", "fixed" }, null);

	private static final Schema SPARSE = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { IntField.INSTANCE, StringField.INSTANCE, LongField.INSTANCE,
			BinaryField.INSTANCE },
		new String[] { "a", "b", "c", "d" }, new int[] { 1, 3 });

	@Test
	public void testAllFieldTypesRoundtrip() throws IOException {
		assertTrue(DBRecordCodec.isSupported(ALL_FIELDS));

		DBRecord rec = ALL_FIELDS.createRecord(42);
		rec.setByteValue(0, (byte) 0x81);
		rec.setShortValue(1, (short) 0x1234);
		rec.setIntValue(2, 0x12345678);
		rec.setLongValue(3, 0x0102030405060708L);
		rec.setString(4, "h\u00e9llo \u6f22\u5b57");
		rec.setBinaryData(5, new byte[] { 0, 1, 2, 0x7f, (byte) 0x80, (byte) 0xff });
		rec.setBooleanValue(6, true);
		rec.setBinaryData(7, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 });

		byte[] body = DBRecordCodec.encode(ALL_FIELDS, rec);
		DBRecord dec = DBRecordCodec.decode(ALL_FIELDS, 42, body);

		assertEquals(42, dec.getKey());
		assertEquals(ALL_FIELDS.getFieldCount(), dec.getColumnCount());
		for (int i = 0; i < ALL_FIELDS.getFieldCount(); i++) {
			assertEquals("column " + i, rec.getFieldValue(i), dec.getFieldValue(i));
			assertTrue("column " + i + " null state", rec.getFieldValue(i).isNull() ==
				dec.getFieldValue(i).isNull());
		}
	}

	@Test
	public void testNullVsEmptyStringAndBinary() throws IOException {
		Schema schema = new Schema(0, LongField.INSTANCE, "Key",
			new Field[] { StringField.INSTANCE, BinaryField.INSTANCE },
			new String[] { "str", "bin" }, null);

		DBRecord nullRec = schema.createRecord(1);
		nullRec.setString(0, null);
		nullRec.setBinaryData(1, null);

		DBRecord emptyRec = schema.createRecord(2);
		emptyRec.setString(0, "");
		emptyRec.setBinaryData(1, new byte[0]);

		byte[] nullBody = DBRecordCodec.encode(schema, nullRec);
		byte[] emptyBody = DBRecordCodec.encode(schema, emptyRec);

		// null is encoded as length -1, empty as length 0 (same size, distinct bytes)
		assertEquals(8, nullBody.length);
		assertEquals(8, emptyBody.length);
		assertFalse(Arrays.equals(nullBody, emptyBody));
		assertArrayEquals(new byte[] { -1, -1, -1, -1, -1, -1, -1, -1 }, nullBody);
		assertArrayEquals(new byte[8], emptyBody);

		DBRecord nullDec = DBRecordCodec.decode(schema, 1, nullBody);
		assertTrue(nullDec.getFieldValue(0).isNull());
		assertTrue(nullDec.getFieldValue(1).isNull());
		assertNull(nullDec.getString(0));
		assertNull(nullDec.getBinaryData(1));

		DBRecord emptyDec = DBRecordCodec.decode(schema, 2, emptyBody);
		assertFalse(emptyDec.getFieldValue(0).isNull());
		assertFalse(emptyDec.getFieldValue(1).isNull());
		assertEquals("", emptyDec.getString(0));
		assertEquals(0, emptyDec.getBinaryData(1).length);
		assertEquals(emptyRec.getFieldValue(0), emptyDec.getFieldValue(0));
		assertEquals(emptyRec.getFieldValue(1), emptyDec.getFieldValue(1));
	}

	@Test
	public void testSparseRoundtrip() throws IOException {
		assertTrue(DBRecordCodec.isSupported(SPARSE));

		// all sparse columns null
		DBRecord allNull = SPARSE.createRecord(7);
		assertTrue(allNull.getFieldValue(1).isNull());
		assertTrue(allNull.getFieldValue(3).isNull());
		byte[] nullBody = DBRecordCodec.encode(SPARSE, allNull);
		assertEquals(4 + 8 + 1, nullBody.length);
		DBRecord allNullDec = DBRecordCodec.decode(SPARSE, 7, nullBody);
		assertTrue(allNullDec.getFieldValue(1).isNull());
		assertTrue(allNullDec.getFieldValue(3).isNull());

		// partial present: columns 1 and 3 present, ascending column order
		DBRecord some = SPARSE.createRecord(8);
		some.setIntValue(0, -5);
		some.setString(1, "sparse");
		some.setLongValue(2, 99L);
		some.setBinaryData(3, new byte[] { 9, 8, 7 });
		byte[] someBody = DBRecordCodec.encode(SPARSE, some);
		assertEquals(4 + 8 + 1 + (1 + 4 + 6) + (1 + 4 + 3), someBody.length);
		DBRecord someDec = DBRecordCodec.decode(SPARSE, 8, someBody);
		assertEquals(some.getFieldValue(0), someDec.getFieldValue(0));
		assertEquals(some.getFieldValue(1), someDec.getFieldValue(1));
		assertEquals(some.getFieldValue(2), someDec.getFieldValue(2));
		assertEquals(some.getFieldValue(3), someDec.getFieldValue(3));

		// present -> null shrinks the body and roundtrips
		someDec.setNull(1);
		assertTrue(someDec.getFieldValue(1).isNull());
		byte[] shrunkBody = DBRecordCodec.encode(SPARSE, someDec);
		assertTrue(shrunkBody.length < someBody.length);
		assertEquals(someBody.length - (1 + 4 + 6), shrunkBody.length);
		DBRecord shrunkDec = DBRecordCodec.decode(SPARSE, 8, shrunkBody);
		assertTrue(shrunkDec.getFieldValue(1).isNull());
		assertEquals(some.getFieldValue(3), shrunkDec.getFieldValue(3));
	}

	@Test
	public void testBinaryCodedFieldOpaque() throws IOException {
		assertTrue(DBRecordCodec.isSupported(ALL_FIELDS));

		BinaryCodedField coded = new BinaryCodedField(new double[] { 1.5, -2.25 });
		byte[] payload = coded.getBinaryData();
		assertEquals(BinaryCodedField.DOUBLE_ARRAY, payload[0]);

		DBRecord rec = ALL_FIELDS.createRecord(11);
		rec.setBinaryData(5, payload);

		byte[] body = DBRecordCodec.encode(ALL_FIELDS, rec);
		DBRecord dec = DBRecordCodec.decode(ALL_FIELDS, 11, body);

		// codec must not interpret the type-5 tag/payload
		assertArrayEquals(payload, dec.getBinaryData(5));
		assertEquals(payload.length, dec.getFieldValue(5).length() - 4);
	}

	@Test
	public void testBodyMatchesRecordWrite() throws IOException {
		DBRecord rec = ALL_FIELDS.createRecord(3);
		rec.setByteValue(0, (byte) -3);
		rec.setShortValue(1, (short) -300);
		rec.setIntValue(2, -70000);
		rec.setLongValue(3, -1234567890123L);
		rec.setString(4, "compare");
		rec.setBinaryData(5, new byte[] { 4, 5, 6 });
		rec.setBooleanValue(6, true);
		rec.setBinaryData(7, new byte[] { 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 });

		byte[] body = DBRecordCodec.encode(ALL_FIELDS, rec);

		TestBuffer testBuf = new TestBuffer(rec.length());
		rec.write(testBuf, 0);

		assertArrayEquals(testBuf.toByteArray(), body);
	}

	/**
	 * The zero-copy decode reads the exact same bytes from a native segment as
	 * from a byte array, including every field encoding.
	 */
	@Test
	public void testDecodeFromNativeSegmentMatchesArrayDecode() throws IOException {
		DBRecord rec = ALL_FIELDS.createRecord(91);
		rec.setByteValue(0, (byte) 0x81);
		rec.setShortValue(1, (short) 0x1234);
		rec.setIntValue(2, 0x12345678);
		rec.setLongValue(3, 0x0102030405060708L);
		rec.setString(4, "segment-\u6f22\u5b57");
		rec.setBinaryData(5, new byte[] { 0, 1, 2, (byte) 0xff });
		rec.setBooleanValue(6, true);
		rec.setBinaryData(7, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 });
		byte[] body = DBRecordCodec.encode(ALL_FIELDS, rec);

		DBRecord expected = DBRecordCodec.decode(ALL_FIELDS, 91, body);
		try (java.lang.foreign.Arena arena = java.lang.foreign.Arena.ofConfined()) {
			java.lang.foreign.MemorySegment segment = arena.allocate(body.length);
			java.lang.foreign.MemorySegment.copy(java.lang.foreign.MemorySegment.ofArray(body),
				0, segment, 0, body.length);

			DBRecord actual = DBRecordCodec.decode(ALL_FIELDS, 91, segment, 0, body.length);
			assertEquals(91, actual.getKey());
			for (int i = 0; i < ALL_FIELDS.getFieldCount(); i++) {
				assertEquals("column " + i, expected.getFieldValue(i), actual.getFieldValue(i));
			}
			assertThrows(IOException.class,
				() -> DBRecordCodec.decode(ALL_FIELDS, 91, segment, 1, body.length));
		}
	}

	@Test
	public void testDecodeSliceHonorsOffsetAndLength() throws IOException {
		DBRecord rec = ALL_FIELDS.createRecord(81);
		rec.setByteValue(0, (byte) 0x91);
		rec.setShortValue(1, (short) -1234);
		rec.setIntValue(2, 0x10203040);
		rec.setLongValue(3, -0x0102030405060708L);
		rec.setString(4, "slice-\u6f22\u5b57");
		rec.setBinaryData(5, new byte[] { 0, -1, 42 });
		rec.setBooleanValue(6, true);
		rec.setBinaryData(7, new byte[] { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 });
		byte[] body = DBRecordCodec.encode(ALL_FIELDS, rec);

		byte[] wrapped = new byte[body.length + 13];
		Arrays.fill(wrapped, (byte) 0x5a);
		System.arraycopy(body, 0, wrapped, 5, body.length);

		DBRecord dec = DBRecordCodec.decode(ALL_FIELDS, 81, wrapped, 5, body.length);

		assertEquals(81, dec.getKey());
		for (int i = 0; i < ALL_FIELDS.getFieldCount(); i++) {
			assertEquals("column " + i, rec.getFieldValue(i), dec.getFieldValue(i));
		}
	}

	@Test
	public void testDecodeSliceRejectsNullAndInvalidRanges() throws IOException {
		DBRecord rec = ALL_FIELDS.createRecord(82);
		rec.setIntValue(2, 17);
		byte[] body = DBRecordCodec.encode(ALL_FIELDS, rec);

		assertThrows(IOException.class,
			() -> DBRecordCodec.decode(ALL_FIELDS, 82, (byte[]) null, 0, 0));
		assertThrows(IOException.class,
			() -> DBRecordCodec.decode(ALL_FIELDS, 82, body, -1, body.length));
		assertThrows(IOException.class,
			() -> DBRecordCodec.decode(ALL_FIELDS, 82, body, 0, -1));
		assertThrows(IOException.class,
			() -> DBRecordCodec.decode(ALL_FIELDS, 82, body, body.length + 1, 0));
		assertThrows(IOException.class,
			() -> DBRecordCodec.decode(ALL_FIELDS, 82, body, body.length, 1));
		assertThrows(IOException.class,
			() -> DBRecordCodec.decode(ALL_FIELDS, 82, body, Integer.MAX_VALUE, 1));
		assertThrows(IOException.class,
			() -> DBRecordCodec.decode(ALL_FIELDS, 82, body, 0, body.length - 1));

		byte[] withTrailingByte = Arrays.copyOf(body, body.length + 1);
		assertThrows(IOException.class,
			() -> DBRecordCodec.decode(ALL_FIELDS, 82, withTrailingByte, 0, withTrailingByte.length));
	}

	@Test
	public void testEncodeIntoCallerBufferReturnsExactLength() throws IOException {
		DBRecord rec = ALL_FIELDS.createRecord(83);
		rec.setIntValue(2, -70000);
		rec.setString(4, "caller-buffer");
		rec.setBinaryData(5, new byte[] { 4, 5, 6 });
		TestBuffer expectedBuffer = new TestBuffer(rec.length());
		rec.write(expectedBuffer, 0);
		byte[] expected = expectedBuffer.toByteArray();

		byte[] out = new byte[rec.length() + 17];
		Arrays.fill(out, (byte) 0x33);
		int written = DBRecordCodec.encode(ALL_FIELDS, rec, out);

		assertEquals(expected.length, written);
		assertArrayEquals(expected, Arrays.copyOfRange(out, 0, written));
		for (int i = written; i < out.length; i++) {
			assertEquals("bytes after the record must be untouched", (byte) 0x33, out[i]);
		}
	}

	@Test
	public void testEncodeRejectsNullAndShortCallerBuffer() throws IOException {
		DBRecord rec = ALL_FIELDS.createRecord(84);
		rec.setString(4, "not-partially-written");

		assertThrows(IOException.class, () -> DBRecordCodec.encode(ALL_FIELDS, rec, null));

		byte[] shortBuffer = new byte[rec.length() - 1];
		Arrays.fill(shortBuffer, (byte) 0x44);
		byte[] before = shortBuffer.clone();
		assertThrows(IOException.class,
			() -> DBRecordCodec.encode(ALL_FIELDS, rec, shortBuffer));
		assertArrayEquals("capacity failure must not partially overwrite the caller buffer",
			before, shortBuffer);
	}

	@Test
	public void testDirtyCleared() throws IOException {
		DBRecord rec = ALL_FIELDS.createRecord(4);
		rec.setIntValue(2, 1);
		rec.setString(4, "dirty");
		assertTrue(rec.isDirty());

		byte[] body = DBRecordCodec.encode(ALL_FIELDS, rec);
		assertFalse("encode must clear dirty", rec.isDirty());

		DBRecord dec = DBRecordCodec.decode(ALL_FIELDS, 4, body);
		assertFalse("decode result must be clean", dec.isDirty());

		dec.setString(4, "dirty again");
		assertTrue(dec.isDirty());
	}

	@Test
	public void testSparse128Unsupported() {
		Field[] fields = new Field[128];
		String[] names = new String[128];
		int[] sparseColumns = new int[128];
		for (int i = 0; i < 128; i++) {
			fields[i] = IntField.INSTANCE;
			names[i] = "f" + i;
			sparseColumns[i] = i;
		}
		Schema schema = new Schema(0, LongField.INSTANCE, "Key", fields, names, sparseColumns);
		assertTrue(schema.hasSparseColumns());
		assertEquals(128, schema.getFieldCount());

		// signed-byte present count cannot roundtrip 128 sparse columns
		assertFalse(DBRecordCodec.isSupported(schema));
	}

	@Test
	public void testFieldKeyUnsupported() {
		Schema intKeySchema = new Schema(0, IntField.INSTANCE, "Key",
			new Field[] { IntField.INSTANCE }, new String[] { "i" }, null);
		assertFalse(DBRecordCodec.isSupported(intKeySchema));

		Schema stringKeySchema = new Schema(0, StringField.INSTANCE, "Key",
			new Field[] { IntField.INSTANCE }, new String[] { "i" }, null);
		assertFalse(DBRecordCodec.isSupported(stringKeySchema));
	}

	@Test
	public void testUnknownFieldTypeUnsupported() {
		Schema legacySchema = new Schema(0, LongField.INSTANCE, "Key",
			new Field[] { new UnsupportedTypeField(Field.LEGACY_INDEX_LONG_TYPE) },
			new String[] { "legacy" }, null);
		assertFalse(DBRecordCodec.isSupported(legacySchema));

		Schema reservedSchema = new Schema(0, LongField.INSTANCE, "Key",
			new Field[] { new UnsupportedTypeField(Field.FIELD_RESERVED_15_TYPE) },
			new String[] { "reserved" }, null);
		assertFalse(DBRecordCodec.isSupported(reservedSchema));
	}

	@Test(expected = IOException.class)
	public void testTruncatedBodyRejected() throws IOException {
		DBRecord rec = ALL_FIELDS.createRecord(5);
		rec.setLongValue(3, 1L);
		rec.setString(4, "truncated");
		rec.setBinaryData(5, new byte[] { 1, 2, 3 });
		rec.setBinaryData(7, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 });

		byte[] body = DBRecordCodec.encode(ALL_FIELDS, rec);
		byte[] truncated = Arrays.copyOf(body, body.length - 1);

		DBRecordCodec.decode(ALL_FIELDS, 5, truncated);
	}

	/**
	 * Minimal byte array {@link Buffer} used to compare codec output against a
	 * direct {@link DBRecord#write}.  Production {@link db.buffers.DataBuffer}
	 * cannot be instantiated from a test due to its protected constructors.
	 */
	private static class TestBuffer implements Buffer {

		private final byte[] data;
		private final ByteBuffer view;

		TestBuffer(int length) {
			data = new byte[length];
			view = ByteBuffer.wrap(data); // big-endian by default, same as DataBuffer
		}

		byte[] toByteArray() {
			return data.clone();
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
		public void get(int offset, byte[] bytes) {
			System.arraycopy(data, offset, bytes, 0, bytes.length);
		}

		@Override
		public void get(int offset, byte[] bytes, int dataOffset, int len) {
			System.arraycopy(data, offset, bytes, dataOffset, len);
		}

		@Override
		public byte[] get(int offset, int len) {
			byte[] bytes = new byte[len];
			System.arraycopy(data, offset, bytes, 0, len);
			return bytes;
		}

		@Override
		public byte getByte(int offset) {
			return data[offset];
		}

		@Override
		public int getInt(int offset) {
			return view.getInt(offset);
		}

		@Override
		public short getShort(int offset) {
			return view.getShort(offset);
		}

		@Override
		public long getLong(int offset) {
			return view.getLong(offset);
		}

		@Override
		public int put(int offset, byte[] bytes, int dataOffset, int len) {
			System.arraycopy(bytes, dataOffset, data, offset, len);
			return offset + len;
		}

		@Override
		public int put(int offset, byte[] bytes) {
			System.arraycopy(bytes, 0, data, offset, bytes.length);
			return offset + bytes.length;
		}

		@Override
		public int putByte(int offset, byte b) {
			data[offset] = b;
			return offset + 1;
		}

		@Override
		public int putInt(int offset, int v) {
			view.putInt(offset, v);
			return offset + 4;
		}

		@Override
		public int putShort(int offset, short v) {
			view.putShort(offset, v);
			return offset + 2;
		}

		@Override
		public int putLong(int offset, long v) {
			view.putLong(offset, v);
			return offset + 8;
		}
	}

	/**
	 * Stand-in field used only to build schemas which carry a field type the
	 * codec must reject (8 and 15).  The codec only inspects the encoded schema
	 * type list for these cases, so a valid fixed field with an overridden type
	 * is sufficient.
	 */
	private static class UnsupportedTypeField extends FixedField10 {

		private final byte type;

		UnsupportedTypeField(byte type) {
			this.type = type;
		}

		@Override
		byte getFieldType() {
			return type;
		}

		@Override
		public FixedField10 copyField() {
			return new UnsupportedTypeField(type);
		}

		@Override
		public FixedField10 newField() {
			return new UnsupportedTypeField(type);
		}
	}
}
