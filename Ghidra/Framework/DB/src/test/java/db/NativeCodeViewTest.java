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
package db;

import static org.junit.Assert.*;

import java.lang.foreign.MemoryLayout.PathElement;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.util.exception.ClosedException;

/**
 * LS-2 code-M1: FFM boundary test for {@link NativeCodeView}. The five tables
 * use the real ProgramDB code schemas, but the schemas are duplicated here
 * because the DB module does not depend on SoftwareModeling.
 * <p>
 * The native tests are skipped unless the native table backend is selected and
 * every table exposes a native handle. Run with
 * {@code -I docs/programdb/tools/native-code.init.gradle}.
 */
public class NativeCodeViewTest extends AbstractGenericTest {

	private static final String CODE_SWITCH = "ghidra.db.nativeCode.enabled";
	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	/** Set by the acceptance init script: native unavailability must fail, not skip. */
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

	private static final long INST_A = 0x1000;
	private static final long INST_B = 0x1004;
	private static final long INST_C = 0x1008;
	private static final long INST_D = 0x1010;
	private static final long DATA_A = 0x2000;
	private static final long DATA_B = 0x2010;
	private static final long CONTEXT_A = 0x3000;
	private static final long PROTO_A = 7;
	private static final long PROTO_B = 8;

	private String oldCode;
	private String oldBufferMgr;
	private String oldManaged;
	private String oldTable;

	private DBHandle db;
	private Table inst;
	private Table data;
	private Table comments;
	private Table protos;
	private Table contexts;
	private NativeCodeView view;

	@Before
	public void saveSwitches() {
		oldCode = System.getProperty(CODE_SWITCH);
		oldBufferMgr = System.getProperty(BUFFERMGR_SWITCH);
		oldManaged = System.getProperty(MANAGED_SWITCH);
		oldTable = System.getProperty(TABLE_SWITCH);
	}

	@After
	public void tearDown() {
		if (db != null) {
			db.close();
			db = null;
		}
		restore(CODE_SWITCH, oldCode);
		restore(BUFFERMGR_SWITCH, oldBufferMgr);
		restore(MANAGED_SWITCH, oldManaged);
		restore(TABLE_SWITCH, oldTable);
	}

	private static void restore(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, value);
		}
	}

	private interface Filler {
		void fill(DBRecord record);
	}

	/** Build the five native tables, put the fixture rows and bind the view. */
	private void connect() throws Exception {
		requireNativeView();

		db = new DBHandle(1024, 4 * 1024 * 1024);
		long tx = db.startTransaction();
		try {
			inst = db.createTable("Instructions", INST_SCHEMA);
			data = db.createTable("Data", DATA_SCHEMA);
			comments = db.createTable("Comments", COMMENTS_SCHEMA);
			protos = db.createTable("Prototypes", PROTO_SCHEMA);
			contexts = db.createTable("ContextTable", CONTEXT_SCHEMA);

			put(inst, INST_SCHEMA, INST_A, r -> {
				r.setIntValue(0, 7);
				r.setByteValue(1, (byte) 0x40);
			});
			put(inst, INST_SCHEMA, INST_B, r -> {
				r.setIntValue(0, 11);
				r.setByteValue(1, (byte) 0x80);
			});
			put(inst, INST_SCHEMA, INST_C, r -> r.setIntValue(0, 12));
			put(inst, INST_SCHEMA, INST_D, r -> r.setIntValue(0, 13));

			put(data, DATA_SCHEMA, DATA_A, r -> r.setLongValue(0, 0x1234_5678_9aL));
			put(data, DATA_SCHEMA, DATA_B, r -> r.setLongValue(0, 5));

			put(comments, COMMENTS_SCHEMA, INST_A, r -> r.setString(0, "hello"));
			put(comments, COMMENTS_SCHEMA, INST_C, r -> {
				char[] big = new char[400];
				Arrays.fill(big, 'a');
				r.setString(3, new String(big));
			});

			put(protos, PROTO_SCHEMA, PROTO_A, r -> {
				r.setBinaryData(0, new byte[] { 1, 2, 3 });
				r.setLongValue(1, INST_A);
				r.setBooleanValue(2, false);
			});
			put(protos, PROTO_SCHEMA, PROTO_B, r -> {
				r.setBinaryData(0, new byte[] { 9 });
				r.setLongValue(1, INST_C);
				r.setBooleanValue(2, true);
			});

			put(contexts, CONTEXT_SCHEMA, CONTEXT_A,
				r -> r.setString(0, "reg1:reg2"));
		}
		finally {
			db.endTransaction(tx, true);
		}

		boolean nativeTables = inst.hasNativeStorageForTest() &&
			data.hasNativeStorageForTest() && comments.hasNativeStorageForTest() &&
			protos.hasNativeStorageForTest() && contexts.hasNativeStorageForTest();
		if (!nativeTables) {
			db.close();
			db = null;
			if (Boolean.getBoolean(REQUIRE_NATIVE_PROP)) {
				fail("native table backend unavailable while " + REQUIRE_NATIVE_PROP + " is set");
			}
			Assume.assumeTrue("native table backend unavailable", false);
		}
		view.bind(inst, data, comments, protos, contexts);
	}

	private void requireNativeView() {
		boolean required = Boolean.getBoolean(REQUIRE_NATIVE_PROP);
		if (!NativeCodeView.isRequested()) {
			if (required) {
				fail("ghidra.db.nativeCode.enabled is off while " + REQUIRE_NATIVE_PROP + " is set");
			}
			Assume.assumeTrue("ghidra.db.nativeCode.enabled is off", false);
		}
		view = NativeCodeView.get();
		if (view == null) {
			if (required) {
				fail("NativeCodeView did not load while " + REQUIRE_NATIVE_PROP + " is set");
			}
			Assume.assumeTrue("NativeCodeView did not load", false);
		}
	}

	private static void put(Table table, Schema schema, long key, Filler filler)
			throws Exception {
		DBRecord record = schema.createRecord(key);
		filler.fill(record);
		table.putRecord(record);
	}

	/** Struct offsets are the contract with the Rust #[repr(C)] definitions. */
	@Test
	public void layoutOffsetsMatchTheRustStructs() {
		assertEquals(16, NativeCodeView.INST_LAYOUT.byteSize());
		assertEquals(0, NativeCodeView.INST_LAYOUT.byteOffset(PathElement.groupElement("key")));
		assertEquals(8, NativeCodeView.INST_LAYOUT.byteOffset(PathElement.groupElement("proto_id")));
		assertEquals(12, NativeCodeView.INST_LAYOUT.byteOffset(PathElement.groupElement("flags")));
		assertEquals(13, NativeCodeView.INST_LAYOUT.byteOffset(PathElement.groupElement("found")));

		assertEquals(24, NativeCodeView.DATA_LAYOUT.byteSize());
		assertEquals(8, NativeCodeView.DATA_LAYOUT.byteOffset(PathElement.groupElement("datatype_id")));
		assertEquals(16, NativeCodeView.DATA_LAYOUT.byteOffset(PathElement.groupElement("found")));

		assertEquals(56, NativeCodeView.COMMENT_LAYOUT.byteSize());
		assertEquals(8, NativeCodeView.COMMENT_LAYOUT.byteOffset(PathElement.groupElement("found")));
		assertEquals(44, NativeCodeView.COMMENT_LAYOUT.byteOffset(PathElement.groupElement("repeat_off")));
		assertEquals(48, NativeCodeView.COMMENT_LAYOUT.byteOffset(PathElement.groupElement("repeat_len")));

		assertEquals(32, NativeCodeView.PROTO_LAYOUT.byteSize());
		assertEquals(8, NativeCodeView.PROTO_LAYOUT.byteOffset(PathElement.groupElement("address")));
		assertEquals(16, NativeCodeView.PROTO_LAYOUT.byteOffset(PathElement.groupElement("bytes_off")));
		assertEquals(24, NativeCodeView.PROTO_LAYOUT.byteOffset(PathElement.groupElement("in_delay_slot")));
		assertEquals(25, NativeCodeView.PROTO_LAYOUT.byteOffset(PathElement.groupElement("found")));

		assertEquals(24, NativeCodeView.CONTEXT_LAYOUT.byteSize());
		assertEquals(8, NativeCodeView.CONTEXT_LAYOUT.byteOffset(PathElement.groupElement("off")));
		assertEquals(12, NativeCodeView.CONTEXT_LAYOUT.byteOffset(PathElement.groupElement("len")));
		assertEquals(16, NativeCodeView.CONTEXT_LAYOUT.byteOffset(PathElement.groupElement("found")));
	}

	@Test
	public void switchOffReturnsNull() {
		System.setProperty(CODE_SWITCH, "false");
		assertFalse(NativeCodeView.isRequested());
		assertNull(NativeCodeView.get());
	}

	@Test
	public void missingKeyReportsFoundFalse() throws Exception {
		connect();
		assertFalse(view.instGet(0x9999).found());
		assertFalse(view.dataGet(0x9999).found());
		assertFalse(view.commentGet(0x9999).found());
		assertFalse(view.protoGet(0x9999).found());
		assertFalse(view.contextGet(0x9999).found());
	}

	@Test
	public void pointReadCrossesTheBoundaryExactlyOnce() throws Exception {
		connect();
		long before = view.downcalls();
		view.instGet(INST_A);
		assertEquals("one point read is exactly one downcall", before + 1, view.downcalls());

		before = view.downcalls();
		view.instGet(0x9999);
		assertEquals("a missing key still crosses the boundary once", before + 1,
			view.downcalls());

		before = view.downcalls();
		try (NativeCodeView.InstCursor cursor =
				view.instIter(new long[] { INST_A, INST_D })) {
			assertTrue(cursor.next(10).length > 0);
		}
		assertTrue("iteration must use projection downcalls",
			view.downcalls() > before);
	}

	@Test
	public void failedDowncallDoesNotCountAsCompleted() throws Exception {
		connect();
		long before = view.downcalls();
		assertThrows(IllegalStateException.class, () -> view.check(-10, "gn_code_test_export"));
		assertEquals("a failed downcall must not increment downcalls", before, view.downcalls());
	}

	@Test
	public void pointAndBoundaryReads() throws Exception {
		connect();
		NativeCodeView.Inst a = view.instGet(INST_A);
		assertTrue(a.found());
		assertEquals(INST_A, a.key());
		assertEquals(7, a.protoId());
		assertEquals((byte) 0x40, a.flags());

		NativeCodeView.Inst forward = view.instBoundary(INST_A, INST_D, 0x1005, true, true);
		assertTrue(forward.found());
		assertEquals(INST_C, forward.key());
		assertEquals(12, forward.protoId());

		NativeCodeView.Inst reverse = view.instBoundary(INST_A, INST_D, 0x1005, false, false);
		assertTrue(reverse.found());
		assertEquals(INST_B, reverse.key());

		NativeCodeView.Inst exclusive = view.instBoundary(INST_A, INST_D, INST_A, false, true);
		assertTrue(exclusive.found());
		assertEquals(INST_B, exclusive.key());

		assertFalse(view.instBoundary(0x1100, 0x1200, 0x1100, true, true).found());

		NativeCodeView.DataRow row = view.dataGet(DATA_A);
		assertTrue(row.found());
		assertEquals(0x1234_5678_9aL, row.datatypeId());
		assertEquals(DATA_A, view.dataBoundary(DATA_A, DATA_B, DATA_A, true, true).key());
	}

	@Test
	public void variableBlobsAndNulls() throws Exception {
		connect();
		NativeCodeView.Comment comment = view.commentGet(INST_A);
		assertTrue(comment.found());
		assertArrayEquals("hello".getBytes(StandardCharsets.UTF_8), comment.eol());
		assertNull("unset PRE must stay null", comment.pre());
		assertNull(comment.post());
		assertNull(comment.plate());

		NativeCodeView.Comment large = view.commentGet(INST_C);
		assertEquals(400, large.plate().length);
		assertEquals('a', large.plate()[0]);
		assertNull(large.eol());

		NativeCodeView.Proto proto = view.protoGet(PROTO_A);
		assertTrue(proto.found());
		assertArrayEquals(new byte[] { 1, 2, 3 }, proto.bytes());
		assertEquals(INST_A, proto.address());
		assertFalse(proto.inDelaySlot());
		NativeCodeView.Proto delayed = view.protoGet(PROTO_B);
		assertTrue(delayed.inDelaySlot());
		assertEquals(INST_C, delayed.address());

		NativeCodeView.Context context = view.contextGet(CONTEXT_A);
		assertTrue(context.found());
		assertArrayEquals("reg1:reg2".getBytes(StandardCharsets.UTF_8), context.context());
	}

	@Test
	public void cursorsWalkMultiRangesWithoutDuplicates() throws Exception {
		connect();
		try (NativeCodeView.InstCursor cursor =
				view.instIter(new long[] { INST_A, INST_B, INST_C, INST_D })) {
			NativeCodeView.Inst[] first = cursor.next(2);
			assertEquals(2, first.length);
			assertEquals(INST_A, first[0].key());
			assertEquals(INST_B, first[1].key());
			assertTrue(cursor.hasMore());

			NativeCodeView.Inst[] second = cursor.next(10);
			assertEquals(2, second.length);
			assertEquals(INST_C, second[0].key());
			assertEquals(INST_D, second[1].key());
			assertFalse(cursor.hasMore());
			assertEquals(0, cursor.next(10).length);
		}

		try (NativeCodeView.DataCursor cursor =
				view.dataIter(new long[] { DATA_A, DATA_B })) {
			NativeCodeView.DataRow[] rows = cursor.next(10);
			assertEquals(2, rows.length);
			assertEquals(DATA_A, rows[0].key());
			assertEquals(DATA_B, rows[1].key());
		}
	}

	@Test
	public void variableCursorsBatchAndRetrySmallBuffers() throws Exception {
		connect();
		try (NativeCodeView.CommentCursor cursor =
				view.commentIter(new long[] { INST_A, INST_D })) {
			NativeCodeView.Comment[] rows = cursor.next(10);
			assertEquals(2, rows.length);
			assertArrayEquals("hello".getBytes(StandardCharsets.UTF_8), rows[0].eol());
			assertEquals(400, rows[1].plate().length);
		}

		try (NativeCodeView.ProtoCursor cursor =
				view.protoIter(new long[] { PROTO_A, PROTO_B })) {
			NativeCodeView.Proto[] rows = cursor.next(10);
			assertEquals(2, rows.length);
			assertArrayEquals(new byte[] { 1, 2, 3 }, rows[0].bytes());
			assertTrue(rows[1].inDelaySlot());
		}

		try (NativeCodeView.ContextCursor cursor =
				view.contextIter(new long[] { CONTEXT_A, CONTEXT_A })) {
			NativeCodeView.Context[] rows = cursor.next(10);
			assertEquals(1, rows.length);
			assertArrayEquals("reg1:reg2".getBytes(StandardCharsets.UTF_8),
				rows[0].context());
		}
	}

	@Test
	public void oldHandlesFailLoudlyAfterResetNativeStorage() throws Exception {
		connect();
		inst.resetNativeStorage();
		try {
			view.instGet(INST_A);
			fail("a disposed projection handle must not fall back to Java or return data");
		}
		catch (ClosedException expected) {
			// GN_E_BAD_HANDLE from the disposed generation
		}
	}

	@Test
	public void staleSnapshotIsReportedByBothFacades() throws Exception {
		connect();
		var tableLib = NativeTableStorage.loadForTest();
		assertNotNull("native table loader required", tableLib);
		IllegalStateException viewError = assertThrows(IllegalStateException.class,
			() -> view.check(-10, "gn_code_test_export"));
		assertTrue(viewError.getMessage().contains("gn_code_test_export"));
		assertTrue(viewError.getMessage().contains("-10"));

		IllegalStateException tableError = assertThrows(IllegalStateException.class,
			() -> NativeTableStorage.check(tableLib, -10, "gn_table_test_export"));
		assertTrue(tableError.getMessage().contains("gn_table_test_export"));
		assertTrue(tableError.getMessage().contains("-10"));
	}

	@Test
	public void bindRejectsAJavaTable() throws Exception {
		connect();
		Table javaTable;
		String saved = System.getProperty(TABLE_SWITCH);
		System.setProperty(TABLE_SWITCH, "false");
		try {
			long tx = db.startTransaction();
			try {
				javaTable = db.createTable("JavaOnly", INST_SCHEMA);
			}
			finally {
				db.endTransaction(tx, true);
			}
		}
		finally {
			restore(TABLE_SWITCH, saved);
		}
		assertFalse(javaTable.hasNativeStorageForTest());
		try {
			view.bind(javaTable, data, comments, protos, contexts);
			fail("bind must reject a Java-backed code table");
		}
		catch (IllegalStateException expected) {
			assertTrue(expected.getMessage().contains("Instructions"));
		}
	}
}
