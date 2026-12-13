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

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;

import org.junit.*;

import generic.test.AbstractGenericTest;

/**
 * LS-5a M2: {@code NativeDataTypeRowCodec} gate (ParentChild / Category /
 * ArchiveIDs). Mirrors {@code NativeCodeRowCodecTest} with two deliberate
 * deviations, both noted at their sites:
 * <ol>
 * <li>this suite owns the three-switch gate in {@code @Before} because a
 * plain {@code :DB:test} run has no init script to open it;</li>
 * <li>the require-native property is {@code ghidra.db.nativeDataTypeRowCodec.requireNative}
 * (DT_PROP), not the code suite's {@code ghidra.db.nativeCode.requireNative}
 * (CODE_PROP): the M2 codec has its own switch family, so its acceptance gate
 * is named after it.</li>
 * </ol>
 * Three properties are pinned:
 * <ol>
 * <li>the kernel encoder produces byte-for-byte the same body as the Java
 * {@link DBRecordCodec} baseline, so the on-disk layout is unchanged;</li>
 * <li>a Java-written row (codec switch off) reads back intact through a
 * storage opened with the switch on — {@code NativeTableStorage} snapshots
 * the switch at open time, so the cross-path case must open a fresh
 * storage rather than flip the switch on a live one;</li>
 * <li>encodes/decodes counters move, proving the bodies really went
 * through the kernel.</li>
 * </ol>
 * Skipped cases are only the {@code Assume} gate for a missing native
 * backend; set {@code ghidra.db.nativeDataTypeRowCodec.requireNative=true}
 * to turn a silent Java run into a failure.
 */
public class NativeDataTypeRowCodecTest extends AbstractGenericTest {

	private static final String DT_CODEC_SWITCH = "ghidra.db.nativeDataTypeRowCodec.enabled";
	private static final String REQUIRE_NATIVE_PROP =
		"ghidra.db.nativeDataTypeRowCodec.requireNative";
	// The three-switch gate (NativeTableStorage.isRequested) must be open or
	// loadForTest()/tryOpen stay on the Java path. The code-M3 suite never sets
	// these because its acceptance init script does; a plain :DB:test has no
	// such script, so this suite owns the gate itself.
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";

	private static final Schema PARENT_SCHEMA = new Schema(0, "KEY",
		new Field[] { LongField.INSTANCE, LongField.INSTANCE },
		new String[] { "Parent ID", "Child ID" });
	private static final Schema CATEGORY_SCHEMA = new Schema(0, "Category ID",
		new Field[] { StringField.INSTANCE, LongField.INSTANCE },
		new String[] { "Name", "Parent ID" });
	private static final Schema ARCHIVE_SCHEMA = new Schema(0, "Archive ID",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, ByteField.INSTANCE,
			LongField.INSTANCE, BooleanField.INSTANCE },
		new String[] { "Domain File ID", "Name", "Type", "Last Sync Time",
			"Dirty Flag" });

	private String oldDtCodec;
	private String oldTable;
	private String oldBufferMgr;
	private String oldManaged;

	@Before
	public void enableCodec() {
		oldDtCodec = System.getProperty(DT_CODEC_SWITCH);
		oldTable = System.getProperty(TABLE_SWITCH);
		oldBufferMgr = System.getProperty(BUFFERMGR_SWITCH);
		oldManaged = System.getProperty(MANAGED_SWITCH);
		System.setProperty(DT_CODEC_SWITCH, "true");
		System.setProperty(TABLE_SWITCH, "true");
		System.setProperty(BUFFERMGR_SWITCH, "true");
		System.setProperty(MANAGED_SWITCH, "true");
	}

	@After
	public void restoreSwitches() {
		restore(DT_CODEC_SWITCH, oldDtCodec);
		restore(TABLE_SWITCH, oldTable);
		restore(BUFFERMGR_SWITCH, oldBufferMgr);
		restore(MANAGED_SWITCH, oldManaged);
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
		NativeDataTypeRowCodec codec = NativeDataTypeRowCodec.forSchema(schema);
		assertNotNull("schema must select the kernel codec", codec);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment out = arena.allocate(javaBody.length);
			int n = codec.encode(lib, record, out, javaBody.length);
			assertEquals(javaBody.length, n);
			assertArrayEquals(javaBody, out.toArray(ValueLayout.JAVA_BYTE));
		}
	}

	@Test
	public void switchOffSelectsNoCodecAndOnSelectsThreeTables() {
		System.setProperty(DT_CODEC_SWITCH, "false");
		assertNull("switch off keeps the Java codec (PARENT)",
			NativeDataTypeRowCodec.forSchema(PARENT_SCHEMA));
		assertNull("switch off keeps the Java codec (CATEGORY)",
			NativeDataTypeRowCodec.forSchema(CATEGORY_SCHEMA));
		assertNull("switch off keeps the Java codec (ARCHIVE)",
			NativeDataTypeRowCodec.forSchema(ARCHIVE_SCHEMA));

		System.setProperty(DT_CODEC_SWITCH, "true");
		assertNotNull("switch on selects PARENT",
			NativeDataTypeRowCodec.forSchema(PARENT_SCHEMA));
		assertEquals(NativeDataTypeRowCodec.Kind.PARENT,
			NativeDataTypeRowCodec.forSchema(PARENT_SCHEMA).kind());
		assertNotNull("switch on selects CATEGORY",
			NativeDataTypeRowCodec.forSchema(CATEGORY_SCHEMA));
		assertEquals(NativeDataTypeRowCodec.Kind.CATEGORY,
			NativeDataTypeRowCodec.forSchema(CATEGORY_SCHEMA).kind());
		assertNotNull("switch on selects ARCHIVE",
			NativeDataTypeRowCodec.forSchema(ARCHIVE_SCHEMA));
		assertEquals(NativeDataTypeRowCodec.Kind.ARCHIVE,
			NativeDataTypeRowCodec.forSchema(ARCHIVE_SCHEMA).kind());
	}

	@Test
	public void parentKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		long[] values = { 0, 1, -1, Long.MAX_VALUE, Long.MIN_VALUE };
		for (long parent : values) {
			for (long child : values) {
				DBRecord r = PARENT_SCHEMA.createRecord(0);
				r.setLongValue(0, parent);
				r.setLongValue(1, child);
				assertSameBody(PARENT_SCHEMA, r);
			}
		}
	}

	@Test
	public void categoryKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		// null / empty / ASCII / non-ASCII (CJK + emoji) / 4000 chars: the
		// encode side takes getBytes(UTF_8), so byte equivalence here is what
		// pins the decode side's new String(bytes, UTF_8) round-trip.
		String[] names = { null, "", "hello", "分类", "\uD83D\uDE00", "a".repeat(4000) };
		long[] parents = { -1, 0, 1, Long.MAX_VALUE, Long.MIN_VALUE };
		for (String name : names) {
			for (long parent : parents) {
				DBRecord r = CATEGORY_SCHEMA.createRecord(0);
				setStringOrNull(r, 0, name);
				r.setLongValue(1, parent);
				assertSameBody(CATEGORY_SCHEMA, r);
			}
		}
	}

	@Test
	public void archiveKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		String[] domains = { null, "", "domain", "域文件" };
		byte[] types = { -128, 0, 127 };
		boolean[] dirties = { false, true };
		for (String domain : domains) {
			for (byte type : types) {
				for (boolean dirty : dirties) {
					DBRecord r = ARCHIVE_SCHEMA.createRecord(0);
					setStringOrNull(r, 0, domain);
					setStringOrNull(r, 1, null);
					r.setByteValue(2, type);
					r.setLongValue(3, 0x0102_0304_0506_0708L);
					r.setBooleanValue(4, dirty);
					assertSameBody(ARCHIVE_SCHEMA, r);
				}
			}
		}
		// Named / non-ASCII name column, both dirties, type extremes.
		String[] names = { "", "archive", "归档\uD83D\uDE00", "b".repeat(4000) };
		for (String name : names) {
			for (boolean dirty : dirties) {
				DBRecord r = ARCHIVE_SCHEMA.createRecord(0);
				setStringOrNull(r, 0, "domain-1");
				setStringOrNull(r, 1, name);
				r.setByteValue(2, (byte) 127);
				r.setLongValue(3, -1);
				r.setBooleanValue(4, dirty);
				assertSameBody(ARCHIVE_SCHEMA, r);
			}
		}
	}

	@Test
	public void dtRowsRoundTripThroughKernel() throws Exception {
		requireLoader();
		NativeDataTypeRowCodec.resetCountersForTest();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			long tx = db.startTransaction();
			Table parentChild = db.createTable("DT_PARENT_CHILD", PARENT_SCHEMA);
			Table categories = db.createTable("Categories", CATEGORY_SCHEMA);
			Table archives = db.createTable("Data Type Archive IDs", ARCHIVE_SCHEMA);
			putParent(parentChild, 0, -1, Long.MIN_VALUE);
			putParent(parentChild, 1, 0, 0);
			putCategory(categories, 1, null, -1L);
			putCategory(categories, 2, "", 0L);
			putCategory(categories, 3, "分类\uD83D\uDE00", Long.MAX_VALUE);
			putCategory(categories, 4, "a".repeat(4000), 42L);
			putArchive(archives, 0, null, null, (byte) -128, -1L, true);
			putArchive(archives, 1, "", "archive", (byte) 127, 0L, false);
			putArchive(archives, 2, "域文件", "归档\uD83D\uDE00", (byte) 0,
				0x0102_0304_0506_0708L, true);
			db.endTransaction(tx, true);

			assertTrue("native storage must be active for DT_PARENT_CHILD",
				parentChild.hasNativeStorageForTest());
			assertTrue("native storage must be active for Categories",
				categories.hasNativeStorageForTest());
			assertTrue("native storage must be active for Data Type Archive IDs",
				archives.hasNativeStorageForTest());

			DBRecord parentRead = parentChild.getRecord(0);
			assertEquals(-1, parentRead.getLongValue(0));
			assertEquals(Long.MIN_VALUE, parentRead.getLongValue(1));
			parentRead = parentChild.getRecord(1);
			assertEquals(0, parentRead.getLongValue(0));
			assertEquals(0, parentRead.getLongValue(1));

			assertNull(categories.getRecord(1).getString(0));
			assertEquals(-1, categories.getRecord(1).getLongValue(1));
			assertEquals("", categories.getRecord(2).getString(0));
			assertEquals(0, categories.getRecord(2).getLongValue(1));
			assertEquals("分类\uD83D\uDE00", categories.getRecord(3).getString(0));
			assertEquals(Long.MAX_VALUE, categories.getRecord(3).getLongValue(1));
			assertEquals("a".repeat(4000), categories.getRecord(4).getString(0));
			assertEquals(42, categories.getRecord(4).getLongValue(1));

			DBRecord archiveRead = archives.getRecord(0);
			assertNull(archiveRead.getString(0));
			assertNull("null Name stays null", archiveRead.getString(1));
			assertEquals(-128, archiveRead.getByteValue(2));
			assertEquals(-1, archiveRead.getLongValue(3));
			assertTrue(archiveRead.getBooleanValue(4));
			archiveRead = archives.getRecord(1);
			assertEquals("", archiveRead.getString(0));
			assertEquals("archive", archiveRead.getString(1));
			assertEquals(127, archiveRead.getByteValue(2));
			assertEquals(0, archiveRead.getLongValue(3));
			assertFalse(archiveRead.getBooleanValue(4));
			archiveRead = archives.getRecord(2);
			assertEquals("域文件", archiveRead.getString(0));
			assertEquals("归档\uD83D\uDE00", archiveRead.getString(1));
			assertEquals(0, archiveRead.getByteValue(2));
			assertEquals(0x0102_0304_0506_0708L, archiveRead.getLongValue(3));
			assertTrue(archiveRead.getBooleanValue(4));

			assertTrue("all rows were encoded by the kernel",
				NativeDataTypeRowCodec.encodes() >= 9);
			assertTrue("rows were decoded by the kernel",
				NativeDataTypeRowCodec.decodes() > 0);
		}
		finally {
			db.close();
		}
	}

	@Test
	public void javaWrittenRowsReadBackThroughKernel() throws Exception {
		requireLoader();
		NativeDataTypeRowCodec.resetCountersForTest();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			// Cross-path read: rows written with the codec switch off (Java
			// DBRecordCodec bodies) must read back through the kernel codec,
			// field for field. NativeTableStorage snapshots the codec at
			// open time, so the table written "off" here is a *separate*
			// table from the kernel-written one above; flipping the switch
			// back on makes the next table open select the kernel codec.
			// Flipping the switch on an already-open storage would keep its
			// snapshot and prove nothing.
			System.setProperty(DT_CODEC_SWITCH, "false");
			long tx = db.startTransaction();
			Table javaParents = db.createTable("DT_PARENT_CHILD-java", PARENT_SCHEMA);
			Table javaCategories = db.createTable("Categories-java", CATEGORY_SCHEMA);
			Table javaArchives = db.createTable("Data Type Archive IDs-java", ARCHIVE_SCHEMA);
			putParent(javaParents, 0, Long.MAX_VALUE, -1);
			putParent(javaParents, 1, -1, Long.MIN_VALUE);
			putCategory(javaCategories, 1, "分类\uD83D\uDE00", -1L);
			putCategory(javaCategories, 2, null, Long.MIN_VALUE);
			putArchive(javaArchives, 0, null, "归档", (byte) -128, 123456789L, true);
			putArchive(javaArchives, 1, "域文件", null, (byte) 127, -1L, false);
			db.endTransaction(tx, true);

			System.setProperty(DT_CODEC_SWITCH, "true");
			// Fresh storage selection: the switch is re-read when the storage
			// is (re)selected, which a reset forces.
			javaParents.resetNativeStorage();
			javaCategories.resetNativeStorage();
			javaArchives.resetNativeStorage();

			// The native backend must be live before any read, or every
			// assertion below could pass on the Java path. Selection is lazy:
			// hasNativeStorageForTest() only reports an already-selected
			// storage, and getRecordCount() never touches the storage, so
			// force the (re)selection through nativeProjectionHandle(),
			// which routes through getNativeStorage() and returns 0 exactly
			// when the Java B+ tree was (re)selected instead.
			assertNotEquals("native storage must reopen for DT_PARENT_CHILD-java",
				0, javaParents.nativeProjectionHandle());
			assertNotEquals("native storage must reopen for Categories-java",
				0, javaCategories.nativeProjectionHandle());
			assertNotEquals("native storage must reopen for Data Type Archive IDs-java",
				0, javaArchives.nativeProjectionHandle());
			assertTrue("native storage must be active for DT_PARENT_CHILD-java",
				javaParents.hasNativeStorageForTest());
			assertTrue("native storage must be active for Categories-java",
				javaCategories.hasNativeStorageForTest());
			assertTrue("native storage must be active for Data Type Archive IDs-java",
				javaArchives.hasNativeStorageForTest());

			DBRecord parentRead = javaParents.getRecord(0);
			assertEquals(Long.MAX_VALUE, parentRead.getLongValue(0));
			assertEquals(-1, parentRead.getLongValue(1));
			parentRead = javaParents.getRecord(1);
			assertEquals(-1, parentRead.getLongValue(0));
			assertEquals(Long.MIN_VALUE, parentRead.getLongValue(1));

			assertEquals("分类\uD83D\uDE00", javaCategories.getRecord(1).getString(0));
			assertEquals(-1, javaCategories.getRecord(1).getLongValue(1));
			assertNull(javaCategories.getRecord(2).getString(0));
			assertEquals(Long.MIN_VALUE, javaCategories.getRecord(2).getLongValue(1));

			DBRecord archiveRead = javaArchives.getRecord(0);
			assertNull(archiveRead.getString(0));
			assertEquals("归档", archiveRead.getString(1));
			assertEquals(-128, archiveRead.getByteValue(2));
			assertEquals(123456789L, archiveRead.getLongValue(3));
			assertTrue(archiveRead.getBooleanValue(4));
			archiveRead = javaArchives.getRecord(1);
			assertEquals("域文件", archiveRead.getString(0));
			assertNull(archiveRead.getString(1));
			assertEquals(127, archiveRead.getByteValue(2));
			assertEquals(-1, archiveRead.getLongValue(3));
			assertFalse(archiveRead.getBooleanValue(4));

			assertTrue("Java-written rows were decoded by the kernel",
				NativeDataTypeRowCodec.decodes() > 0);
		}
		finally {
			db.close();
		}
	}

	private static void putParent(Table table, long key, long parent, long child)
			throws Exception {
		DBRecord r = PARENT_SCHEMA.createRecord(key);
		r.setLongValue(0, parent);
		r.setLongValue(1, child);
		table.putRecord(r);
	}

	private static void putCategory(Table table, long key, String name, long parent)
			throws Exception {
		DBRecord r = CATEGORY_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, name);
		r.setLongValue(1, parent);
		table.putRecord(r);
	}

	private static void putArchive(Table table, long key, String domain, String name,
			byte type, long lastSync, boolean dirty) throws Exception {
		DBRecord r = ARCHIVE_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, domain);
		setStringOrNull(r, 1, name);
		r.setByteValue(2, type);
		r.setLongValue(3, lastSync);
		r.setBooleanValue(4, dirty);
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
