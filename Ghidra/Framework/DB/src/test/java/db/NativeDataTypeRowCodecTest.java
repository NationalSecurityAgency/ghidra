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
	// Verbatim copies of the production schemas (CompositeDBAdapterV5V6
	// :58-65, ComponentDBAdapterV0 :41-45): Composite is 13 cols at version 6,
	// Component is 7 cols at version 0, both keyed on "Data Type ID".
	private static final Schema COMPOSITE_SCHEMA = new Schema(6, "Data Type ID",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, BooleanField.INSTANCE,
			LongField.INSTANCE, IntField.INSTANCE, IntField.INSTANCE, IntField.INSTANCE,
			LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE,
			IntField.INSTANCE, IntField.INSTANCE },
		new String[] { "Name", "Comment", "Is Union", "Category ID", "Length", "Alignment",
			"Number Of Components", "Source Archive ID", "Source Data Type ID",
			"Source Sync Time", "Last Change Time", "Pack", "MinAlign" });
	private static final Schema COMPONENT_SCHEMA = new Schema(0, "Data Type ID",
		new Field[] { LongField.INSTANCE, IntField.INSTANCE, LongField.INSTANCE,
			StringField.INSTANCE, StringField.INSTANCE, IntField.INSTANCE, IntField.INSTANCE },
		new String[] { "Parent", "Offset", "Data Type ID", "Field Name", "Comment",
			"Component Size", "Ordinal" });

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

	@Test
	public void switchOffSelectsNoCodecAndOnSelectsCompositeComponent() {
		System.setProperty(DT_CODEC_SWITCH, "false");
		assertNull("switch off keeps the Java codec (COMPOSITE)",
			NativeDataTypeRowCodec.forSchema(COMPOSITE_SCHEMA));
		assertNull("switch off keeps the Java codec (COMPONENT)",
			NativeDataTypeRowCodec.forSchema(COMPONENT_SCHEMA));

		System.setProperty(DT_CODEC_SWITCH, "true");
		assertNotNull("switch on selects COMPOSITE",
			NativeDataTypeRowCodec.forSchema(COMPOSITE_SCHEMA));
		assertEquals(NativeDataTypeRowCodec.Kind.COMPOSITE,
			NativeDataTypeRowCodec.forSchema(COMPOSITE_SCHEMA).kind());
		assertNotNull("switch on selects COMPONENT",
			NativeDataTypeRowCodec.forSchema(COMPONENT_SCHEMA));
		assertEquals(NativeDataTypeRowCodec.Kind.COMPONENT,
			NativeDataTypeRowCodec.forSchema(COMPONENT_SCHEMA).kind());
	}

	@Test
	public void compositeKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		// null / empty / ASCII / non-ASCII (CJK + emoji) / 4000 chars on both
		// string columns, x both isUnion values, x scalar extremes: Int cols
		// (Length/Alignment/NumComponents/Pack/MinAlign) swing MIN/MAX/0/-1
		// while the Long cols (CategoryID/SourceArchiveID/SourceDataTypeID/
		// SyncTime/LastChange) swing their own extremes.
		String[] names = { null, "", "hello", "分类", "\uD83D\uDE00", "a".repeat(4000) };
		String[] comments = { null, "", "注释\uD83D\uDE00", "b".repeat(4000) };
		boolean[] unions = { false, true };
		int[] intVals = { Integer.MIN_VALUE, Integer.MAX_VALUE, 0, -1 };
		long[] longVals = { Long.MIN_VALUE, Long.MAX_VALUE, 0, -1 };
		for (String name : names) {
			for (String comment : comments) {
				for (boolean union : unions) {
					DBRecord r = COMPOSITE_SCHEMA.createRecord(0);
					setStringOrNull(r, 0, name);
					setStringOrNull(r, 1, comment);
					r.setBooleanValue(2, union);
					r.setLongValue(3, longVals[1]);
					r.setIntValue(4, intVals[1]);
					r.setIntValue(5, intVals[0]);
					r.setIntValue(6, intVals[2]);
					r.setLongValue(7, longVals[0]);
					r.setLongValue(8, longVals[2]);
					r.setLongValue(9, longVals[3]);
					r.setLongValue(10, longVals[1]);
					r.setIntValue(11, intVals[3]);
					r.setIntValue(12, intVals[1]);
					assertSameBody(COMPOSITE_SCHEMA, r);
				}
			}
		}
		// Rotate the scalar extremes so every Int/Long column sees every
		// extreme value at least once across rows.
		for (boolean union : unions) {
			for (int i = 0; i < intVals.length; i++) {
				DBRecord r = COMPOSITE_SCHEMA.createRecord(0);
				setStringOrNull(r, 0, "rotate");
				setStringOrNull(r, 1, "");
				r.setBooleanValue(2, union);
				r.setLongValue(3, longVals[i]);
				r.setIntValue(4, intVals[i]);
				r.setIntValue(5, intVals[(i + 1) % 4]);
				r.setIntValue(6, intVals[(i + 2) % 4]);
				r.setLongValue(7, longVals[(i + 1) % 4]);
				r.setLongValue(8, longVals[(i + 2) % 4]);
				r.setLongValue(9, longVals[(i + 3) % 4]);
				r.setLongValue(10, longVals[i]);
				r.setIntValue(11, intVals[(i + 3) % 4]);
				r.setIntValue(12, intVals[i]);
				assertSameBody(COMPOSITE_SCHEMA, r);
			}
		}
	}

	@Test
	public void componentKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		// Offset is written with setIntValue here: the adapter's setLongValue
		// write into the Int column is the quirk under test, but the body
		// bytes are decided by DBRecord, so the authoritative body uses the
		// Int col's own setter; the codec encode reads getIntValue and its
		// decode returns via setIntValue.
		String[] fieldNames = { null, "", "field", "字段\uD83D\uDE00", "f".repeat(4000) };
		String[] comments = { null, "", "注释", "\uD83D\uDE00", "c".repeat(4000) };
		long[] parents = { -1, 0, Long.MIN_VALUE, Long.MAX_VALUE };
		int[] offsets = { Integer.MIN_VALUE, Integer.MAX_VALUE, 0, -1 };
		long[] dataTypes = { Long.MAX_VALUE, Long.MIN_VALUE, 0, -1 };
		int[] sizes = { Integer.MAX_VALUE, Integer.MIN_VALUE, -1, 0 };
		int[] ordinals = { 0, -1, Integer.MAX_VALUE, Integer.MIN_VALUE };
		for (String fieldName : fieldNames) {
			for (String comment : comments) {
				DBRecord r = COMPONENT_SCHEMA.createRecord(0);
				r.setLongValue(0, parents[0]);
				r.setIntValue(1, offsets[0]);
				r.setLongValue(2, dataTypes[0]);
				setStringOrNull(r, 3, fieldName);
				setStringOrNull(r, 4, comment);
				r.setIntValue(5, sizes[0]);
				r.setIntValue(6, ordinals[0]);
				assertSameBody(COMPONENT_SCHEMA, r);
			}
		}
		// Rotate the scalar extremes so Parent/Offset/DataTypeID/Size/Ordinal
		// each see every extreme value at least once across rows.
		for (int i = 0; i < parents.length; i++) {
			DBRecord r = COMPONENT_SCHEMA.createRecord(0);
			r.setLongValue(0, parents[i]);
			r.setIntValue(1, offsets[(i + 1) % 4]);
			r.setLongValue(2, dataTypes[(i + 2) % 4]);
			setStringOrNull(r, 3, "字段\uD83D\uDE00");
			setStringOrNull(r, 4, null);
			r.setIntValue(5, sizes[(i + 3) % 4]);
			r.setIntValue(6, ordinals[i]);
			assertSameBody(COMPONENT_SCHEMA, r);
		}
	}

	@Test
	public void compositeComponentRoundTripThroughKernel() throws Exception {
		requireLoader();
		NativeDataTypeRowCodec.resetCountersForTest();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			long tx = db.startTransaction();
			Table composites = db.createTable("Composite", COMPOSITE_SCHEMA);
			Table components = db.createTable("Component", COMPONENT_SCHEMA);
			putComposite(composites, 0, null, null, false, -1L, 0, 0, 0, -1L, -1L, -1L, -1L, 0, 0);
			putComposite(composites, 1, "", "", true, Long.MAX_VALUE, Integer.MAX_VALUE,
				Integer.MIN_VALUE, -1, Long.MIN_VALUE, 0L, Long.MAX_VALUE, -1L, -1, Integer.MAX_VALUE);
			putComposite(composites, 2, "分类\uD83D\uDE00", "注释文本", true, 0L, -1, 8, 3,
				0x0102_0304_0506_0708L, 42L, 123456789L, -123456789L, 1, 4);
			putComposite(composites, 3, "a".repeat(4000), "b".repeat(4000), false, 7L, 4000, 1, 0,
				9L, 10L, 11L, 12L, 0, 0);
			putComponent(components, 0, -1L, Integer.MIN_VALUE, Long.MAX_VALUE, null, null,
				Integer.MAX_VALUE, 0);
			putComponent(components, 1, 0L, 0, 0L, "", "", 0, -1);
			putComponent(components, 2, Long.MIN_VALUE, Integer.MAX_VALUE, -1L, "字段\uD83D\uDE00",
				"注释", -1, Integer.MIN_VALUE);
			putComponent(components, 3, 99L, -1, 123456789L, "f".repeat(4000), "c".repeat(4000), 4000, 3);
			db.endTransaction(tx, true);

			assertTrue("native storage must be active for Composite",
				composites.hasNativeStorageForTest());
			assertTrue("native storage must be active for Component",
				components.hasNativeStorageForTest());

			DBRecord read = composites.getRecord(0);
			assertNull(read.getString(0));
			assertNull(read.getString(1));
			assertFalse(read.getBooleanValue(2));
			assertEquals(-1, read.getLongValue(3));
			assertEquals(0, read.getIntValue(4));
			assertEquals(0, read.getIntValue(5));
			assertEquals(0, read.getIntValue(6));
			assertEquals(-1, read.getLongValue(7));
			assertEquals(-1, read.getLongValue(8));
			assertEquals(-1, read.getLongValue(9));
			assertEquals(-1, read.getLongValue(10));
			assertEquals(0, read.getIntValue(11));
			assertEquals(0, read.getIntValue(12));

			read = composites.getRecord(1);
			assertEquals("", read.getString(0));
			assertEquals("", read.getString(1));
			assertTrue(read.getBooleanValue(2));
			assertEquals(Long.MAX_VALUE, read.getLongValue(3));
			assertEquals(Integer.MAX_VALUE, read.getIntValue(4));
			assertEquals(Integer.MIN_VALUE, read.getIntValue(5));
			assertEquals(-1, read.getIntValue(6));
			assertEquals(Long.MIN_VALUE, read.getLongValue(7));
			assertEquals(0, read.getLongValue(8));
			assertEquals(Long.MAX_VALUE, read.getLongValue(9));
			assertEquals(-1, read.getLongValue(10));
			assertEquals(-1, read.getIntValue(11));
			assertEquals(Integer.MAX_VALUE, read.getIntValue(12));

			read = composites.getRecord(2);
			assertEquals("分类\uD83D\uDE00", read.getString(0));
			assertEquals("注释文本", read.getString(1));
			assertTrue(read.getBooleanValue(2));
			assertEquals(0, read.getLongValue(3));
			assertEquals(-1, read.getIntValue(4));
			assertEquals(8, read.getIntValue(5));
			assertEquals(3, read.getIntValue(6));
			assertEquals(0x0102_0304_0506_0708L, read.getLongValue(7));
			assertEquals(42, read.getLongValue(8));
			assertEquals(123456789L, read.getLongValue(9));
			assertEquals(-123456789L, read.getLongValue(10));
			assertEquals(1, read.getIntValue(11));
			assertEquals(4, read.getIntValue(12));

			read = composites.getRecord(3);
			assertEquals("a".repeat(4000), read.getString(0));
			assertEquals("b".repeat(4000), read.getString(1));
			assertFalse(read.getBooleanValue(2));
			assertEquals(7, read.getLongValue(3));
			assertEquals(4000, read.getIntValue(4));
			assertEquals(1, read.getIntValue(5));
			assertEquals(0, read.getIntValue(6));
			assertEquals(9, read.getLongValue(7));
			assertEquals(10, read.getLongValue(8));
			assertEquals(11, read.getLongValue(9));
			assertEquals(12, read.getLongValue(10));
			assertEquals(0, read.getIntValue(11));
			assertEquals(0, read.getIntValue(12));

			DBRecord compRead = components.getRecord(0);
			assertEquals(-1, compRead.getLongValue(0));
			assertEquals(Integer.MIN_VALUE, compRead.getIntValue(1));
			assertEquals(Long.MAX_VALUE, compRead.getLongValue(2));
			assertNull(compRead.getString(3));
			assertNull(compRead.getString(4));
			assertEquals(Integer.MAX_VALUE, compRead.getIntValue(5));
			assertEquals(0, compRead.getIntValue(6));

			compRead = components.getRecord(1);
			assertEquals(0, compRead.getLongValue(0));
			assertEquals(0, compRead.getIntValue(1));
			assertEquals(0, compRead.getLongValue(2));
			assertEquals("", compRead.getString(3));
			assertEquals("", compRead.getString(4));
			assertEquals(0, compRead.getIntValue(5));
			assertEquals(-1, compRead.getIntValue(6));

			compRead = components.getRecord(2);
			assertEquals(Long.MIN_VALUE, compRead.getLongValue(0));
			assertEquals(Integer.MAX_VALUE, compRead.getIntValue(1));
			assertEquals(-1, compRead.getLongValue(2));
			assertEquals("字段\uD83D\uDE00", compRead.getString(3));
			assertEquals("注释", compRead.getString(4));
			assertEquals(-1, compRead.getIntValue(5));
			assertEquals(Integer.MIN_VALUE, compRead.getIntValue(6));

			compRead = components.getRecord(3);
			assertEquals(99, compRead.getLongValue(0));
			assertEquals(-1, compRead.getIntValue(1));
			assertEquals(123456789L, compRead.getLongValue(2));
			assertEquals("f".repeat(4000), compRead.getString(3));
			assertEquals("c".repeat(4000), compRead.getString(4));
			assertEquals(4000, compRead.getIntValue(5));
			assertEquals(3, compRead.getIntValue(6));

			assertTrue("all rows were encoded by the kernel",
				NativeDataTypeRowCodec.encodes() >= 8);
			assertTrue("rows were decoded by the kernel",
				NativeDataTypeRowCodec.decodes() > 0);
		}
		finally {
			db.close();
		}
	}

	@Test
	public void javaWrittenRowsReadBackThroughKernelCompositeComponent() throws Exception {
		requireLoader();
		NativeDataTypeRowCodec.resetCountersForTest();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			// Cross-path read: rows written with the codec switch off (Java
			// DBRecordCodec bodies) must read back through the kernel codec,
			// field for field. NativeTableStorage snapshots the codec at open
			// time, so the tables written "off" here are separate tables;
			// flipping the switch back on makes their next open select the
			// kernel codec. resetNativeStorage() forces that reselection,
			// and nativeProjectionHandle()!=0 proves the native backend
			// reopened before any read is trusted.
			System.setProperty(DT_CODEC_SWITCH, "false");
			long tx = db.startTransaction();
			Table javaComposites = db.createTable("Composite-java", COMPOSITE_SCHEMA);
			Table javaComponents = db.createTable("Component-java", COMPONENT_SCHEMA);
			putComposite(javaComposites, 0, "分类\uD83D\uDE00", null, true, Long.MIN_VALUE,
				Integer.MIN_VALUE, Integer.MAX_VALUE, -1, Long.MAX_VALUE, -1L, 0L, Long.MIN_VALUE, 0, -1);
			putComposite(javaComposites, 1, null, "", false, 0L, 0, -1, Integer.MAX_VALUE, -1L, 0L,
				Long.MAX_VALUE, -1L, Integer.MIN_VALUE, 0);
			putComponent(javaComponents, 0, Long.MAX_VALUE, Integer.MAX_VALUE, Long.MIN_VALUE,
				"字段", null, Integer.MIN_VALUE, -1);
			putComponent(javaComponents, 1, -1L, Integer.MIN_VALUE, 0L, null, "注释\uD83D\uDE00", -1, Integer.MAX_VALUE);
			db.endTransaction(tx, true);

			System.setProperty(DT_CODEC_SWITCH, "true");
			javaComposites.resetNativeStorage();
			javaComponents.resetNativeStorage();

			assertNotEquals("native storage must reopen for Composite-java",
				0, javaComposites.nativeProjectionHandle());
			assertNotEquals("native storage must reopen for Component-java",
				0, javaComponents.nativeProjectionHandle());
			assertTrue("native storage must be active for Composite-java",
				javaComposites.hasNativeStorageForTest());
			assertTrue("native storage must be active for Component-java",
				javaComponents.hasNativeStorageForTest());

			DBRecord read = javaComposites.getRecord(0);
			assertEquals("分类\uD83D\uDE00", read.getString(0));
			assertNull(read.getString(1));
			assertTrue(read.getBooleanValue(2));
			assertEquals(Long.MIN_VALUE, read.getLongValue(3));
			assertEquals(Integer.MIN_VALUE, read.getIntValue(4));
			assertEquals(Integer.MAX_VALUE, read.getIntValue(5));
			assertEquals(-1, read.getIntValue(6));
			assertEquals(Long.MAX_VALUE, read.getLongValue(7));
			assertEquals(-1, read.getLongValue(8));
			assertEquals(0, read.getLongValue(9));
			assertEquals(Long.MIN_VALUE, read.getLongValue(10));
			assertEquals(0, read.getIntValue(11));
			assertEquals(-1, read.getIntValue(12));

			read = javaComposites.getRecord(1);
			assertNull(read.getString(0));
			assertEquals("", read.getString(1));
			assertFalse(read.getBooleanValue(2));
			assertEquals(0, read.getLongValue(3));
			assertEquals(0, read.getIntValue(4));
			assertEquals(-1, read.getIntValue(5));
			assertEquals(Integer.MAX_VALUE, read.getIntValue(6));
			assertEquals(-1, read.getLongValue(7));
			assertEquals(0, read.getLongValue(8));
			assertEquals(Long.MAX_VALUE, read.getLongValue(9));
			assertEquals(-1, read.getLongValue(10));
			assertEquals(Integer.MIN_VALUE, read.getIntValue(11));
			assertEquals(0, read.getIntValue(12));

			DBRecord compRead = javaComponents.getRecord(0);
			assertEquals(Long.MAX_VALUE, compRead.getLongValue(0));
			assertEquals(Integer.MAX_VALUE, compRead.getIntValue(1));
			assertEquals(Long.MIN_VALUE, compRead.getLongValue(2));
			assertEquals("字段", compRead.getString(3));
			assertNull(compRead.getString(4));
			assertEquals(Integer.MIN_VALUE, compRead.getIntValue(5));
			assertEquals(-1, compRead.getIntValue(6));

			compRead = javaComponents.getRecord(1);
			assertEquals(-1, compRead.getLongValue(0));
			assertEquals(Integer.MIN_VALUE, compRead.getIntValue(1));
			assertEquals(0, compRead.getLongValue(2));
			assertNull(compRead.getString(3));
			assertEquals("注释\uD83D\uDE00", compRead.getString(4));
			assertEquals(-1, compRead.getIntValue(5));
			assertEquals(Integer.MAX_VALUE, compRead.getIntValue(6));

			assertTrue("Java-written rows were decoded by the kernel",
				NativeDataTypeRowCodec.decodes() > 0);
		}
		finally {
			db.close();
		}
	}

	private static void putComposite(Table table, long key, String name, String comment,
			boolean union, long category, int length, int alignment, int numComponents,
			long sourceArchive, long sourceDataType, long sourceSync, long lastChange,
			int pack, int minAlign) throws Exception {
		DBRecord r = COMPOSITE_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, name);
		setStringOrNull(r, 1, comment);
		r.setBooleanValue(2, union);
		r.setLongValue(3, category);
		r.setIntValue(4, length);
		r.setIntValue(5, alignment);
		r.setIntValue(6, numComponents);
		r.setLongValue(7, sourceArchive);
		r.setLongValue(8, sourceDataType);
		r.setLongValue(9, sourceSync);
		r.setLongValue(10, lastChange);
		r.setIntValue(11, pack);
		r.setIntValue(12, minAlign);
		table.putRecord(r);
	}

	private static void putComponent(Table table, long key, long parent, int offset,
			long dataType, String fieldName, String comment, int size, int ordinal)
			throws Exception {
		DBRecord r = COMPONENT_SCHEMA.createRecord(key);
		r.setLongValue(0, parent);
		r.setIntValue(1, offset);
		r.setLongValue(2, dataType);
		setStringOrNull(r, 3, fieldName);
		setStringOrNull(r, 4, comment);
		r.setIntValue(5, size);
		r.setIntValue(6, ordinal);
		table.putRecord(r);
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
