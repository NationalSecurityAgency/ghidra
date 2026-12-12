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
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;

import org.junit.*;

import generic.test.AbstractGenericTest;

/**
 * LS-2 code-M3: [@code NativeCodeRowCodec} gate.
 * <p>
 * Three properties are pinned here, in order:
 * <ol>
 * <li>the kernel encoder produces byte-for-byte the same body as the Java
 * {@link DBRecordCodec} baseline (the authority is {@code DBRecord.write});</li>
 * <li>a record written through {@code Table.putRecord} is readable through both
 * the Java record API and the native projection;</li>
 * <li>after {@code endTransaction(false)}, {@code undo()} and {@code redo()} the
 * rows stay readable and correct (the transaction-boundary pit from DA106).</li>
 * </ol>
 * The class is skipped unless the native table backend is available; the
 * acceptance init script sets {@code ghidra.db.nativeCode.requireNative=true}
 * so a silent Java run fails instead of skipping.
 */
public class NativeCodeRowCodecTest extends AbstractGenericTest {

	private static final String CODEC_SWITCH = "ghidra.db.nativeCodeRowCodec.enabled";
	private static final String CODE_SWITCH = "ghidra.db.nativeCode.enabled";
	private static final String REQUIRE_NATIVE_PROP = "ghidra.db.nativeCode.requireNative";

	private static final Schema INST_SCHEMA = new Schema(1, "Address",
		new Field[] { IntField.INSTANCE, ByteField.INSTANCE },
		new String[] { "Proto ID", "Flags" });
	private static final Schema DATA_SCHEMA = new Schema(0, "Address",
		new Field[] { LongField.INSTANCE }, new String[] { "Data Type ID" });
	private static final Schema COMMENTS_SCHEMA = new Schema(1, "Address",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, StringField.INSTANCE,
			StringField.INSTANCE, StringField.INSTANCE },
		new String[] { "EOL", "Pre", "Post", "Plate", "Repeatable" });
	private static final Schema PROTO_SCHEMA = new Schema(1, "Keys",
		new Field[] { BinaryField.INSTANCE, LongField.INSTANCE, BooleanField.INSTANCE },
		new String[] { "Bytes", "Address", "InDelaySlot" });
	private static final Schema CONTEXT_SCHEMA = new Schema(1, "Keys",
		new Field[] { StringField.INSTANCE }, new String[] { "Register Context" });
	// LS-2b M2: Comment History. Unlike the code-M3 shapes its key name is
	// "Key" (internal row id) and "Address" is an ordinary first column.
	private static final Schema HISTORY_SCHEMA = new Schema(0, "Key",
		new Field[] { LongField.INSTANCE, ByteField.INSTANCE, IntField.INSTANCE,
			IntField.INSTANCE, StringField.INSTANCE, StringField.INSTANCE,
			LongField.INSTANCE },
		new String[] { "Address", "Comment Type", "Pos1", "Pos2", "String Data",
			"User", "Date" });

	private String oldCodec;
	private String oldCode;

	@Before
	public void enableCodec() {
		oldCodec = System.getProperty(CODEC_SWITCH);
		oldCode = System.getProperty(CODE_SWITCH);
		System.setProperty(CODEC_SWITCH, "true");
	}

	@After
	public void restoreSwitches() {
		restore(CODEC_SWITCH, oldCodec);
		restore(CODE_SWITCH, oldCode);
	}

	private static void restore(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, value);
		}
	}

	private static NativeTableStorage.Loader requireLoader() {
		var lib = NativeTableStorage.loadForTest();
		if (lib == null) {
			if (Boolean.getBoolean(REQUIRE_NATIVE_PROP)) {
				fail("native table backend unavailable while " + REQUIRE_NATIVE_PROP + " is set");
			}
			Assume.assumeTrue("native table backend unavailable", false);
		}
		return lib;
	}

	/** Java body is the authority; the kernel encoder must reproduce it. */
	private static void assertSameBody(Schema schema, DBRecord record) throws Exception {
		NativeTableStorage.Loader lib = requireLoader();
		byte[] javaBody = DBRecordCodec.encode(schema, record);
		NativeCodeRowCodec codec = NativeCodeRowCodec.forSchema(schema);
		assertNotNull("schema must select the kernel codec", codec);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment out = arena.allocate(javaBody.length);
			int n = codec.encode(lib, record, out, javaBody.length);
			assertEquals(javaBody.length, n);
			assertArrayEquals(javaBody, out.toArray(ValueLayout.JAVA_BYTE));
		}
	}

	@Test
	public void instructionKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		for (int proto : new int[] { 0, 1, -1, Integer.MAX_VALUE, Integer.MIN_VALUE }) {
			for (byte flags : new byte[] { 0, 1, 0x40, 0x7f, (byte) 0x80, (byte) 0xff }) {
				DBRecord r = INST_SCHEMA.createRecord(0x1000);
				r.setIntValue(0, proto);
				r.setByteValue(1, flags);
				assertSameBody(INST_SCHEMA, r);
			}
		}
	}

	@Test
	public void dataKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		for (long id : new long[] { 0, 1, -1, Long.MAX_VALUE, Long.MIN_VALUE }) {
			DBRecord r = DATA_SCHEMA.createRecord(0x2000);
			r.setLongValue(0, id);
			assertSameBody(DATA_SCHEMA, r);
		}
	}

	@Test
	public void commentKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		String[] values = { null, "", "hello", "\u4e2d\u6587", "a".repeat(4000) };
		for (String eol : values) {
			for (String pre : values) {
				DBRecord r = COMMENTS_SCHEMA.createRecord(0x3000);
				setStringOrNull(r, 0, eol);
				setStringOrNull(r, 1, pre);
				setStringOrNull(r, 2, "post");
				setStringOrNull(r, 3, null);
				setStringOrNull(r, 4, "");
				assertSameBody(COMMENTS_SCHEMA, r);
			}
		}
	}

	@Test
	public void rollbackUndoRedoStayReadableThroughBothPaths() throws Exception {
		requireLoader();
		NativeCodeRowCodec.resetCountersForTest();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			long tx = db.startTransaction();
			Table inst = db.createTable("Instructions", INST_SCHEMA);
			Table data = db.createTable("Data", DATA_SCHEMA);
			Table comments = db.createTable("Comments", COMMENTS_SCHEMA);
			Table protos = db.createTable("Prototypes", PROTO_SCHEMA);
			Table contexts = db.createTable("ContextTable", CONTEXT_SCHEMA);
			putInst(inst, 0x1000, 7, (byte) 1);
			DBRecord dataRow = DATA_SCHEMA.createRecord(0x2000);
			dataRow.setLongValue(0, 0x1234_5678_9aL);
			data.putRecord(dataRow);
			DBRecord commentRow = COMMENTS_SCHEMA.createRecord(0x3000);
			commentRow.setNull(0);
			commentRow.setString(1, "");
			commentRow.setString(2, "\u4e2d\u6587");
			commentRow.setString(3, "plate");
			commentRow.setNull(4);
			comments.putRecord(commentRow);
			db.endTransaction(tx, true);

			if (!inst.hasNativeStorageForTest()) {
				if (Boolean.getBoolean(REQUIRE_NATIVE_PROP)) {
					fail("native table backend unavailable while " + REQUIRE_NATIVE_PROP +
						" is set");
				}
				Assume.assumeTrue("native table backend unavailable", false);
			}

			assertEquals(7, inst.getRecord(0x1000).getIntValue(0));
			assertEquals(0x1234_5678_9aL, data.getRecord(0x2000).getLongValue(0));
			DBRecord commentRead = comments.getRecord(0x3000);
			assertNull(commentRead.getString(0));
			assertEquals("", commentRead.getString(1));
			assertEquals("\u4e2d\u6587", commentRead.getString(2));
			assertEquals("plate", commentRead.getString(3));
			assertNull(commentRead.getString(4));
			NativeCodeView view = NativeCodeView.get();
			assertNotNull(view);
			view.bind(inst, data, comments, protos, contexts);
			assertTrue("native projection reads the committed row", view.instGet(0x1000).found());
			assertEquals(0x1234_5678_9aL, view.dataGet(0x2000).datatypeId());
			assertArrayEquals("\u4e2d\u6587".getBytes(StandardCharsets.UTF_8),
				view.commentGet(0x3000).post());

			// rollback: the committed row must survive, the uncommitted one must not.
			tx = db.startTransaction();
			putInst(inst, 0x1004, 8, (byte) 2);
			inst.deleteRecord(0x1000);
			db.endTransaction(tx, false);
			assertNotNull("committed row survives a rollback", inst.getRecord(0x1000));
			assertNull("rolled-back row is gone", inst.getRecord(0x1004));
			view.bind(inst, data, comments, protos, contexts);
			assertTrue("projection survives the rollback boundary", view.instGet(0x1000).found());

			// undo / redo over a committed write.
			tx = db.startTransaction();
			putInst(inst, 0x1008, 9, (byte) 3);
			db.endTransaction(tx, true);
			db.undo();
			assertNull("undo removes the row", inst.getRecord(0x1008));
			view.bind(inst, data, comments, protos, contexts);
			assertFalse("undo is visible to the projection", view.instGet(0x1008).found());
			db.redo();
			assertNotNull("redo restores the row", inst.getRecord(0x1008));
			assertEquals(9, inst.getRecord(0x1008).getIntValue(0));
			view.bind(inst, data, comments, protos, contexts);
			assertTrue("redo is visible to the projection", view.instGet(0x1008).found());

			assertTrue("decodes went through the kernel", NativeCodeRowCodec.decodes() > 0);
			assertTrue("encodes went through the kernel", NativeCodeRowCodec.encodes() > 0);
		}
		finally {
			db.close();
		}
	}

	@Test
	public void prototypeKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		long[] addresses = { 0, 1, -1, 0x1000, Long.MAX_VALUE, Long.MIN_VALUE };
		byte[][] blobs = { null, new byte[0], new byte[] { (byte) 0xDE, (byte) 0xAD },
			new byte[4096] };
		for (long address : addresses) {
			for (byte[] blob : blobs) {
				for (boolean delay : new boolean[] { false, true }) {
					DBRecord r = PROTO_SCHEMA.createRecord(0);
					if (blob == null) {
						r.setNull(0);
					}
					else {
						r.setBinaryData(0, blob);
					}
					r.setLongValue(1, address);
					r.setBooleanValue(2, delay);
					assertSameBody(PROTO_SCHEMA, r);
				}
			}
		}
	}

	@Test
	public void contextKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		String[] values = { null, "", "0", "abc", "\u4e2d\u6587",
			new java.math.BigInteger("-123456789012345678901234567890").toString(),
			"9".repeat(4000) };
		for (String value : values) {
			DBRecord r = CONTEXT_SCHEMA.createRecord(0);
			setStringOrNull(r, 0, value);
			assertSameBody(CONTEXT_SCHEMA, r);
		}
	}

	// LS-2b M2: String Data distinguishes null (-1) from empty (0) because
	// a deletion diff (text = null) must not collapse into an empty
	// replacement. The kernel encoder must reproduce the Java body exactly
	// in all three states, and the row must round-trip through the table.
	@Test
	public void historyKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		String[] dataValues = { null, "", "plate text", "中文注释", "a".repeat(4000) };
		String[] userValues = { null, "", "qiang", "user@example.com" };
		long[] addresses = { 0, -1, 0x1000, Long.MAX_VALUE, Long.MIN_VALUE };
		byte[] types = { 0, 1, 3, 5, (byte) 0x80, (byte) 0xff };
		for (int i = 0; i < dataValues.length; i++) {
			DBRecord r = HISTORY_SCHEMA.createRecord(0);
			r.setLongValue(0, addresses[i % addresses.length]);
			r.setByteValue(1, types[i % types.length]);
			r.setIntValue(2, i - 1);
			r.setIntValue(3, i * 1000);
			setStringOrNull(r, 4, dataValues[i]);
			setStringOrNull(r, 5, userValues[i % userValues.length]);
			r.setLongValue(6, 0x0102_0304_0506_0708L - i);
			assertSameBody(HISTORY_SCHEMA, r);
		}
		for (String user : userValues) {
			DBRecord r = HISTORY_SCHEMA.createRecord(0);
			r.setLongValue(0, 0x1000);
			r.setByteValue(1, (byte) 3);
			r.setIntValue(2, -1);
			r.setIntValue(3, 7);
			setStringOrNull(r, 4, null);
			setStringOrNull(r, 5, user);
			r.setLongValue(6, 42);
			assertSameBody(HISTORY_SCHEMA, r);
		}
	}

	@Test
	public void historyRowsRoundTrip() throws Exception {
		requireLoader();
		NativeCodeRowCodec.resetCountersForTest();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			long tx = db.startTransaction();
			Table history = db.createTable("Comment History", HISTORY_SCHEMA);
			putHistory(history, 0, 0x1000, (byte) 3, -1, 7, null, "qiang", 0x0102_0304_0506_0708L);
			putHistory(history, 1, 0x1004, (byte) 1, 0, 0, "", null, 0);
			putHistory(history, 2, 0x1008, (byte) 5, 12, 3, "plate text", "", -1);
			db.endTransaction(tx, true);

			assertTrue("native storage must be active for Comment History",
				history.hasNativeStorageForTest());
			DBRecord read = history.getRecord(0);
			assertEquals(0x1000, read.getLongValue(0));
			assertEquals(3, read.getByteValue(1));
			assertEquals(-1, read.getIntValue(2));
			assertEquals(7, read.getIntValue(3));
			assertNull("deletion diff keeps String Data null", read.getString(4));
			assertEquals("qiang", read.getString(5));
			assertEquals(0x0102_0304_0506_0708L, read.getLongValue(6));
			read = history.getRecord(1);
			assertEquals("", read.getString(4));
			assertNull(read.getString(5));
			read = history.getRecord(2);
			assertEquals("plate text", read.getString(4));
			assertEquals("", read.getString(5));
			assertTrue("all rows were encoded by the kernel",
				NativeCodeRowCodec.encodes() >= 3);
			assertTrue("rows were decoded by the kernel",
				NativeCodeRowCodec.decodes() > 0);

			// Cross-path read (T4): the Java-codec table written with the kernel
			// switch off must read back through the kernel codec with every
			// field intact, and vice versa. With assertSameBody's byte
			// equivalence this pins the on-disk bytes to the Java layout.
			System.setProperty(CODEC_SWITCH, "false");
			tx = db.startTransaction();
			Table javaHistory = db.createTable("Java History", HISTORY_SCHEMA);
			putHistory(javaHistory, 0, 0x1000, (byte) 3, -1, 7, null, "qiang", 0x0102_0304_0506_0708L);
			putHistory(javaHistory, 1, 0x1004, (byte) 1, 0, 0, "", null, 0);
			putHistory(javaHistory, 2, 0x1008, (byte) 5, 12, 3, "plate text", "", -1);
			db.endTransaction(tx, true);
			System.setProperty(CODEC_SWITCH, "true");
			DBRecord cross = javaHistory.getRecord(0);
			assertEquals(0x1000, cross.getLongValue(0));
			assertEquals(3, cross.getByteValue(1));
			assertEquals(-1, cross.getIntValue(2));
			assertEquals(7, cross.getIntValue(3));
			assertNull("Java-written null stays null through the kernel decoder",
				cross.getString(4));
			assertEquals("qiang", cross.getString(5));
			assertEquals("Java-written date survives the kernel decoder",
				0x0102_0304_0506_0708L, cross.getLongValue(6));
			cross = javaHistory.getRecord(1);
			assertEquals("", cross.getString(4));
			assertNull(cross.getString(5));
			assertEquals(0, cross.getLongValue(6));
		}
		finally {
			db.close();
		}
	}

	private static void putHistory(Table table, long key, long address, byte type,
			int pos1, int pos2, String data, String user, long date) throws Exception {
		DBRecord r = HISTORY_SCHEMA.createRecord(key);
		r.setLongValue(0, address);
		r.setByteValue(1, type);
		r.setIntValue(2, pos1);
		r.setIntValue(3, pos2);
		setStringOrNull(r, 4, data);
		setStringOrNull(r, 5, user);
		r.setLongValue(6, date);
		table.putRecord(r);
	}

	@Test
	public void prototypeAndContextRowsRoundTrip() throws Exception {
		requireLoader();
		NativeCodeRowCodec.resetCountersForTest();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			long tx = db.startTransaction();
			Table protos = db.createTable("Prototypes", PROTO_SCHEMA);
			Table contexts = db.createTable("ContextTable", CONTEXT_SCHEMA);
			DBRecord proto = PROTO_SCHEMA.createRecord(3);
			proto.setBinaryData(0, new byte[] { 1, 2, 3 });
			proto.setLongValue(1, 0x2000);
			proto.setBooleanValue(2, true);
			protos.putRecord(proto);
			DBRecord ctx = CONTEXT_SCHEMA.createRecord(3);
			ctx.setString(0, "12345678901234567890");
			contexts.putRecord(ctx);
			db.endTransaction(tx, true);

			assertTrue("native storage must be active for Prototypes",
				protos.hasNativeStorageForTest());
			assertTrue("native storage must be active for ContextTable",
				contexts.hasNativeStorageForTest());
			DBRecord protoRead = protos.getRecord(3);
			assertArrayEquals(new byte[] { 1, 2, 3 }, protoRead.getBinaryData(0));
			assertEquals(0x2000, protoRead.getLongValue(1));
			assertTrue(protoRead.getBooleanValue(2));
			assertEquals("12345678901234567890", contexts.getRecord(3).getString(0));
			assertTrue("both rows were encoded by the kernel",
				NativeCodeRowCodec.encodes() >= 2);
		}
		finally {
			db.close();
		}
	}

	/**
	 * Key allocation is an attribute of the table record, not of the row body:
	 * {@code Table.getKey()} is {@code maxKey + 1} and the native write keeps that
	 * ledger in step. Moving it into the kernel would create a second ledger.
	 */
	/**
	 * checkBlobRange is a pure guard, so it can be pinned without loading the
	 * DLL: -1 is the ABI null marker, other negatives and out-of-body ranges
	 * must be rejected before asSlice instead of surfacing as a FFM crash.
	 */
	@Test
	public void checkBlobRangeAcceptsLegalRanges() throws Exception {
		NativeCodeRowCodec.checkBlobRange("COMMENT", 2, 3, 5);
		NativeCodeRowCodec.checkBlobRange("COMMENT", 5, 0, 5);
	}

	@Test
	public void checkBlobRangeAcceptsNullMarker() throws Exception {
		NativeCodeRowCodec.checkBlobRange("PROTOTYPE", 0, -1, 5);
	}

	@Test
	public void checkBlobRangeRejectsNegativeLengthBelowMinusOne() {
		IOException e = assertThrows(IOException.class,
			() -> NativeCodeRowCodec.checkBlobRange("CONTEXT", 0, -2, 5));
		assertTrue(e.getMessage().contains("CONTEXT"));
		assertTrue(e.getMessage().contains("len=-2"));
		assertTrue(e.getMessage().contains("length=5"));
	}

	@Test
	public void checkBlobRangeRejectsRangePastBody() {
		IOException e = assertThrows(IOException.class,
			() -> NativeCodeRowCodec.checkBlobRange("HISTORY", 4, 2, 5));
		assertTrue(e.getMessage().contains("HISTORY"));
		assertTrue(e.getMessage().contains("off=4"));
		assertTrue(e.getMessage().contains("len=2"));
		assertTrue(e.getMessage().contains("length=5"));
	}

	@Test
	public void prototypeKeyAllocationIsMaxKeyPlusOne() throws Exception {
		requireLoader();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			long tx = db.startTransaction();
			Table protos = db.createTable("Prototypes", PROTO_SCHEMA);
			assertTrue("native storage must be active for Prototypes",
				protos.hasNativeStorageForTest());
			assertEquals("empty table allocates 0", 0, protos.getKey());
			putProto(protos, 0);
			putProto(protos, 1);
			putProto(protos, 2);
			assertEquals(3, protos.getKey());
			putProto(protos, 1); // overwrite must not move the allocator
			assertEquals(3, protos.getKey());
			db.endTransaction(tx, true);
			assertEquals(3, protos.getKey());

			// A rolled-back insert must not consume an ID.
			tx = db.startTransaction();
			putProto(protos, 7);
			assertEquals(8, protos.getKey());
			db.endTransaction(tx, false);
			assertEquals(3, protos.getKey());

			// undo / redo move the ledger with the row.
			tx = db.startTransaction();
			putProto(protos, 3);
			db.endTransaction(tx, true);
			assertEquals(4, protos.getKey());
			db.undo();
			assertEquals(3, protos.getKey());
			db.redo();
			assertEquals(4, protos.getKey());
		}
		finally {
			db.close();
		}
	}

	private static void putProto(Table table, long key) throws Exception {
		DBRecord r = PROTO_SCHEMA.createRecord(key);
		r.setBinaryData(0, new byte[] { 1 });
		r.setLongValue(1, key);
		r.setBooleanValue(2, false);
		table.putRecord(r);
	}

	private static void putInst(Table table, long key, int proto, byte flags) throws Exception {
		DBRecord r = INST_SCHEMA.createRecord(key);
		r.setIntValue(0, proto);
		r.setByteValue(1, flags);
		table.putRecord(r);
	}

	private static void setStringOrNull(DBRecord r, int col, String value) {
		if (value == null) {
			r.setNull(col);
		}
		else {
			r.setString(col, value);
		}
	}
}
