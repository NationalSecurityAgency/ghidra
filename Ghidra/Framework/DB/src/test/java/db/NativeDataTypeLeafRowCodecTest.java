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
 * LS-5b M2: {@code NativeDataTypeLeafRowCodec} gate (Typedefs / Pointers /
 * Arrays / Enumeration Data Types / Enumeration Data Type Values /
 * Built-in datatypes). Mirrors {@code NativeDataTypeRowCodecTest} with the
 * leaf switch family: the enable property is
 * {@code ghidra.db.nativeDataTypeLeafRowCodec.enabled} and the require-native
 * property {@code ghidra.db.nativeDataTypeLeafRowCodec.requireNative}.
 * <p>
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
 * backend; set {@code ghidra.db.nativeDataTypeLeafRowCodec.requireNative=true}
 * to turn a silent Java run into a failure.
 */
public class NativeDataTypeLeafRowCodecTest extends AbstractGenericTest {

	private static final String LEAF_CODEC_SWITCH = "ghidra.db.nativeDataTypeLeafRowCodec.enabled";
	private static final String REQUIRE_NATIVE_PROP =
		"ghidra.db.nativeDataTypeLeafRowCodec.requireNative";
	// The three-switch gate (NativeTableStorage.isRequested) must be open or
	// loadForTest()/tryOpen stay on the Java path. A plain :DB:test has no
	// init script, so this suite owns the gate itself.
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";

	// Verbatim copies of the production schemas (version numbers only label
	// the DBRecord; field shape is what the codec matches on):
	// TypedefDBAdapterV2 V2_SCHEMA :43-48, PointerDBAdapter :33-35,
	// ArrayDBAdapterV1 V1_SCHEMA :40-44, EnumDBAdapterV1 V1_ENUM_SCHEMA
	// :43-48, EnumValueDBAdapterV1 :32-34, BuiltinDBAdapterV0 V0_SCHEMA :35-37.
	private static final Schema TYPEDEF_SCHEMA = new Schema(2, "Typedef ID",
		new Field[] { LongField.INSTANCE, ShortField.INSTANCE, StringField.INSTANCE,
			LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE,
			LongField.INSTANCE },
		new String[] { "Data Type ID", "Flags", "Name", "Category ID", "Source Archive ID",
			"Universal Data Type ID", "Source Sync Time", "Last Change Time" });
	private static final Schema POINTER_SCHEMA = new Schema(2, "Pointer ID",
		new Field[] { LongField.INSTANCE, LongField.INSTANCE, ByteField.INSTANCE },
		new String[] { "Data Type ID", "Category ID", "Length" });
	private static final Schema ARRAY_SCHEMA = new Schema(1, "Array ID",
		new Field[] { LongField.INSTANCE, IntField.INSTANCE, IntField.INSTANCE,
			LongField.INSTANCE },
		new String[] { "Data Type ID", "Dimension", "Length", "Cat ID" });
	private static final Schema ENUM_SCHEMA = new Schema(1, "Enum ID",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, LongField.INSTANCE,
			ByteField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE,
			LongField.INSTANCE },
		new String[] { "Name", "Comment", "Category ID", "Size", "Source Archive ID",
			"Source Data Type ID", "Source Sync Time", "Last Change Time" });
	private static final Schema ENUM_VALUE_SCHEMA = new Schema(1, "Enum Value ID",
		new Field[] { StringField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE,
			StringField.INSTANCE },
		new String[] { "Name", "Value", "Enum ID", "Comment" });
	private static final Schema BUILTIN_SCHEMA = new Schema(0, "Data Type ID",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, LongField.INSTANCE },
		new String[] { "Name", "Class Name", "Category ID" });

	private String oldLeafCodec;
	private String oldTable;
	private String oldBufferMgr;
	private String oldManaged;

	@Before
	public void enableCodec() {
		oldLeafCodec = System.getProperty(LEAF_CODEC_SWITCH);
		oldTable = System.getProperty(TABLE_SWITCH);
		oldBufferMgr = System.getProperty(BUFFERMGR_SWITCH);
		oldManaged = System.getProperty(MANAGED_SWITCH);
		System.setProperty(LEAF_CODEC_SWITCH, "true");
		System.setProperty(TABLE_SWITCH, "true");
		System.setProperty(BUFFERMGR_SWITCH, "true");
		System.setProperty(MANAGED_SWITCH, "true");
	}

	@After
	public void restoreSwitches() {
		restore(LEAF_CODEC_SWITCH, oldLeafCodec);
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
		NativeDataTypeLeafRowCodec codec = NativeDataTypeLeafRowCodec.forSchema(schema);
		assertNotNull("schema must select the kernel codec", codec);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment out = arena.allocate(javaBody.length);
			int n = codec.encode(lib, record, out, javaBody.length);
			assertEquals(javaBody.length, n);
			assertArrayEquals(javaBody, out.toArray(ValueLayout.JAVA_BYTE));
		}
	}

	@Test
	public void switchOffSelectsNoCodecAndOnSelectsSixLeafTables() {
		System.setProperty(LEAF_CODEC_SWITCH, "false");
		assertNull("switch off keeps the Java codec (TYPEDEF)",
			NativeDataTypeLeafRowCodec.forSchema(TYPEDEF_SCHEMA));
		assertNull("switch off keeps the Java codec (POINTER)",
			NativeDataTypeLeafRowCodec.forSchema(POINTER_SCHEMA));
		assertNull("switch off keeps the Java codec (ARRAY)",
			NativeDataTypeLeafRowCodec.forSchema(ARRAY_SCHEMA));
		assertNull("switch off keeps the Java codec (ENUM)",
			NativeDataTypeLeafRowCodec.forSchema(ENUM_SCHEMA));
		assertNull("switch off keeps the Java codec (ENUM_VALUE)",
			NativeDataTypeLeafRowCodec.forSchema(ENUM_VALUE_SCHEMA));
		assertNull("switch off keeps the Java codec (BUILTIN)",
			NativeDataTypeLeafRowCodec.forSchema(BUILTIN_SCHEMA));

		System.setProperty(LEAF_CODEC_SWITCH, "true");
		assertNotNull("switch on selects TYPEDEF",
			NativeDataTypeLeafRowCodec.forSchema(TYPEDEF_SCHEMA));
		assertEquals(NativeDataTypeLeafRowCodec.Kind.TYPEDEF,
			NativeDataTypeLeafRowCodec.forSchema(TYPEDEF_SCHEMA).kind());
		assertNotNull("switch on selects POINTER",
			NativeDataTypeLeafRowCodec.forSchema(POINTER_SCHEMA));
		assertEquals(NativeDataTypeLeafRowCodec.Kind.POINTER,
			NativeDataTypeLeafRowCodec.forSchema(POINTER_SCHEMA).kind());
		assertNotNull("switch on selects ARRAY",
			NativeDataTypeLeafRowCodec.forSchema(ARRAY_SCHEMA));
		assertEquals(NativeDataTypeLeafRowCodec.Kind.ARRAY,
			NativeDataTypeLeafRowCodec.forSchema(ARRAY_SCHEMA).kind());
		assertNotNull("switch on selects ENUM",
			NativeDataTypeLeafRowCodec.forSchema(ENUM_SCHEMA));
		assertEquals(NativeDataTypeLeafRowCodec.Kind.ENUM,
			NativeDataTypeLeafRowCodec.forSchema(ENUM_SCHEMA).kind());
		assertNotNull("switch on selects ENUM_VALUE",
			NativeDataTypeLeafRowCodec.forSchema(ENUM_VALUE_SCHEMA));
		assertEquals(NativeDataTypeLeafRowCodec.Kind.ENUM_VALUE,
			NativeDataTypeLeafRowCodec.forSchema(ENUM_VALUE_SCHEMA).kind());
		assertNotNull("switch on selects BUILTIN",
			NativeDataTypeLeafRowCodec.forSchema(BUILTIN_SCHEMA));
		assertEquals(NativeDataTypeLeafRowCodec.Kind.BUILTIN,
			NativeDataTypeLeafRowCodec.forSchema(BUILTIN_SCHEMA).kind());
	}

	@Test
	public void leafKindsAreDisjointFromSpineKinds() {
		System.setProperty(LEAF_CODEC_SWITCH, "true");
		System.setProperty("ghidra.db.nativeDataTypeRowCodec.enabled", "true");
		Schema[] leafSchemas = { TYPEDEF_SCHEMA, POINTER_SCHEMA, ARRAY_SCHEMA, ENUM_SCHEMA,
			ENUM_VALUE_SCHEMA, BUILTIN_SCHEMA };
		for (Schema leaf : leafSchemas) {
			assertNull("spine codec must not claim a leaf schema",
				NativeDataTypeRowCodec.forSchema(leaf));
		}
		Schema[] spineSchemas = {
			new Schema(0, "KEY", new Field[] { LongField.INSTANCE, LongField.INSTANCE },
				new String[] { "Parent ID", "Child ID" }),
			new Schema(0, "Category ID",
				new Field[] { StringField.INSTANCE, LongField.INSTANCE },
				new String[] { "Name", "Parent ID" }),
			new Schema(0, "Archive ID",
				new Field[] { StringField.INSTANCE, StringField.INSTANCE, ByteField.INSTANCE,
					LongField.INSTANCE, BooleanField.INSTANCE },
				new String[] { "Domain File ID", "Name", "Type", "Last Sync Time",
					"Dirty Flag" }),
			new Schema(6, "Data Type ID",
				new Field[] { StringField.INSTANCE, StringField.INSTANCE, BooleanField.INSTANCE,
					LongField.INSTANCE, IntField.INSTANCE, IntField.INSTANCE, IntField.INSTANCE,
					LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE,
					LongField.INSTANCE, IntField.INSTANCE, IntField.INSTANCE },
				new String[] { "Name", "Comment", "Is Union", "Category ID", "Length",
					"Alignment", "Number Of Components", "Source Archive ID",
					"Source Data Type ID", "Source Sync Time", "Last Change Time", "Pack",
					"MinAlign" }),
			new Schema(0, "Data Type ID",
				new Field[] { LongField.INSTANCE, IntField.INSTANCE, LongField.INSTANCE,
					StringField.INSTANCE, StringField.INSTANCE, IntField.INSTANCE,
					IntField.INSTANCE },
				new String[] { "Parent", "Offset", "Data Type ID", "Field Name", "Comment",
					"Component Size", "Ordinal" }) };
		for (Schema spine : spineSchemas) {
			assertNull("leaf codec must not claim a spine schema",
				NativeDataTypeLeafRowCodec.forSchema(spine));
		}
		System.setProperty("ghidra.db.nativeDataTypeRowCodec.enabled", "false");
	}

	@Test
	public void typedefKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		// Flags is the only SHORT column in the whole LS-5 family: swing its
		// extremes so the big-endian i16 body is pinned byte-for-byte.
		// Name: null / empty / ASCII / non-ASCII (CJK + emoji) / 4000 chars.
		String[] names = { null, "", "hello", "分类", "\uD83D\uDE00", "a".repeat(4000) };
		short[] flagsValues = { Short.MIN_VALUE, (short) -1234, 0, Short.MAX_VALUE };
		long[] longVals = { Long.MIN_VALUE, Long.MAX_VALUE, 0, -1 };
		for (String name : names) {
			for (int i = 0; i < flagsValues.length; i++) {
				DBRecord r = TYPEDEF_SCHEMA.createRecord(0);
				r.setLongValue(0, longVals[i]);
				r.setShortValue(1, flagsValues[i]);
				setStringOrNull(r, 2, name);
				r.setLongValue(3, longVals[(i + 1) % 4]);
				r.setLongValue(4, longVals[(i + 2) % 4]);
				r.setLongValue(5, longVals[(i + 3) % 4]);
				r.setLongValue(6, longVals[i]);
				r.setLongValue(7, 0x0102_0304_0506_0708L);
				assertSameBody(TYPEDEF_SCHEMA, r);
			}
		}
	}

	@Test
	public void pointerKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		byte[] lengths = { -128, 0, 1, 127 };
		long[] longVals = { Long.MIN_VALUE, Long.MAX_VALUE, 0, -1 };
		for (byte len : lengths) {
			for (int i = 0; i < longVals.length; i++) {
				DBRecord r = POINTER_SCHEMA.createRecord(0);
				r.setLongValue(0, longVals[i]);
				r.setLongValue(1, longVals[(i + 1) % 4]);
				r.setByteValue(2, len);
				assertSameBody(POINTER_SCHEMA, r);
			}
		}
	}

	@Test
	public void arrayKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		int[] intVals = { Integer.MIN_VALUE, Integer.MAX_VALUE, 0, -1 };
		long[] longVals = { Long.MIN_VALUE, Long.MAX_VALUE, 0, -1 };
		for (int i = 0; i < intVals.length; i++) {
			DBRecord r = ARRAY_SCHEMA.createRecord(0);
			r.setLongValue(0, longVals[i]);
			r.setIntValue(1, intVals[i]);
			r.setIntValue(2, intVals[(i + 1) % 4]);
			r.setLongValue(3, longVals[(i + 2) % 4]);
			assertSameBody(ARRAY_SCHEMA, r);
		}
		// Rotation pass: every Int/Long column sees every extreme.
		for (int i = 0; i < intVals.length; i++) {
			DBRecord r = ARRAY_SCHEMA.createRecord(0);
			r.setLongValue(0, longVals[(i + 3) % 4]);
			r.setIntValue(1, intVals[(i + 2) % 4]);
			r.setIntValue(2, intVals[(i + 3) % 4]);
			r.setLongValue(3, longVals[i]);
			assertSameBody(ARRAY_SCHEMA, r);
		}
	}

	@Test
	public void enumKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		// null / empty / ASCII / non-ASCII (CJK + emoji) / 4000 chars on both
		// string columns, x Size extremes, x scalar extremes.
		String[] names = { null, "", "hello", "分类", "\uD83D\uDE00", "a".repeat(4000) };
		String[] comments = { null, "", "注释\uD83D\uDE00", "b".repeat(4000) };
		byte[] sizes = { -128, 0, 1, 127 };
		long[] longVals = { Long.MIN_VALUE, Long.MAX_VALUE, 0, -1 };
		int salt = 0;
		for (String name : names) {
			for (String comment : comments) {
				for (byte size : sizes) {
					DBRecord r = ENUM_SCHEMA.createRecord(0);
					setStringOrNull(r, 0, name);
					setStringOrNull(r, 1, comment);
					r.setLongValue(2, longVals[salt % 4]);
					r.setByteValue(3, size);
					r.setLongValue(4, longVals[(salt + 1) % 4]);
					r.setLongValue(5, longVals[(salt + 2) % 4]);
					r.setLongValue(6, longVals[(salt + 3) % 4]);
					r.setLongValue(7, 0x0102_0304_0506_0708L);
					assertSameBody(ENUM_SCHEMA, r);
					++salt;
				}
			}
		}
	}

	@Test
	public void enumValueKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		String[] names = { null, "", "hello", "分类", "\uD83D\uDE00", "a".repeat(4000) };
		String[] comments = { null, "", "注释", "\uD83D\uDE00", "c".repeat(4000) };
		long[] longVals = { Long.MIN_VALUE, Long.MAX_VALUE, 0, -1 };
		int salt = 0;
		for (String name : names) {
			for (String comment : comments) {
				DBRecord r = ENUM_VALUE_SCHEMA.createRecord(0);
				setStringOrNull(r, 0, name);
				r.setLongValue(1, longVals[salt % 4]);
				r.setLongValue(2, longVals[(salt + 1) % 4]);
				setStringOrNull(r, 3, comment);
				assertSameBody(ENUM_VALUE_SCHEMA, r);
				++salt;
			}
		}
	}

	@Test
	public void builtinKernelBodyEqualsJavaBody() throws Exception {
		requireLoader();
		String[] names = { null, "", "hello", "分类", "\uD83D\uDE00" };
		String[] classNames = { null, "", "java.lang.String", "类名\uD83D\uDE00", "c".repeat(4000) };
		long[] categories = { Long.MIN_VALUE, Long.MAX_VALUE, 0, -1 };
		int salt = 0;
		for (String name : names) {
			for (String className : classNames) {
				DBRecord r = BUILTIN_SCHEMA.createRecord(0);
				setStringOrNull(r, 0, name);
				setStringOrNull(r, 1, className);
				r.setLongValue(2, categories[salt % 4]);
				assertSameBody(BUILTIN_SCHEMA, r);
				++salt;
			}
		}
	}

	@Test
	public void leafRowsRoundTripThroughKernel() throws Exception {
		requireLoader();
		NativeDataTypeLeafRowCodec.resetCountersForTest();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			long tx = db.startTransaction();
			Table typedefs = db.createTable("Typedefs", TYPEDEF_SCHEMA);
			Table pointers = db.createTable("Pointers", POINTER_SCHEMA);
			Table arrays = db.createTable("Arrays", ARRAY_SCHEMA);
			Table enums = db.createTable("Enumeration Data Types", ENUM_SCHEMA);
			Table enumValues =
				db.createTable("Enumeration Data Type Values", ENUM_VALUE_SCHEMA);
			Table builtins = db.createTable("Built-in datatypes", BUILTIN_SCHEMA);
			putTypedef(typedefs, 0, -1L, (short) -1234, null, Long.MIN_VALUE, Long.MAX_VALUE, 0L,
				-1L, 0x0102_0304_0506_0708L);
			putTypedef(typedefs, 1, 42L, Short.MAX_VALUE, "我的类型\uD83D\uDE00", 7L, 0L, -9L, 11L, 12L);
			putTypedef(typedefs, 2, 0L, Short.MIN_VALUE, "", -1L, -1L, -1L, -1L, -1L);
			putTypedef(typedefs, 3, Long.MAX_VALUE, (short) 0, "a".repeat(4000), Long.MAX_VALUE,
				Long.MIN_VALUE, 13L, 14L, 15L);
			putPointer(pointers, 0, -1L, Long.MIN_VALUE, (byte) -128);
			putPointer(pointers, 1, 0L, 0L, (byte) 0);
			putPointer(pointers, 2, Long.MAX_VALUE, 99L, (byte) 127);
			putArray(arrays, 0, Long.MIN_VALUE, Integer.MIN_VALUE, Integer.MAX_VALUE, -1L);
			putArray(arrays, 1, 0L, 0, 0, 0L);
			putArray(arrays, 2, Long.MAX_VALUE, -1, 8, 123456789L);
			putEnum(enums, 0, null, null, -1L, (byte) -128, Long.MIN_VALUE, Long.MAX_VALUE, 0L, -1L);
			putEnum(enums, 1, "", "", 0L, (byte) 0, 0L, 0L, 0L, 0L);
			putEnum(enums, 2, "颜色\uD83D\uDE00", "注释文本", Long.MAX_VALUE, (byte) 127,
				0x0102_0304_0506_0708L, 42L, 123456789L, -123456789L);
			putEnum(enums, 3, "a".repeat(4000), "b".repeat(4000), 7L, (byte) 4, 9L, 10L, 11L, 12L);
			putEnumValue(enumValues, 0, null, Long.MIN_VALUE, -1L, null);
			putEnumValue(enumValues, 1, "", 0L, 0L, "");
			putEnumValue(enumValues, 2, "红色\uD83D\uDE00", Long.MAX_VALUE, 42L, "注释");
			putEnumValue(enumValues, 3, "f".repeat(4000), -1L, 99L, "c".repeat(4000));
			putBuiltin(builtins, 0, null, null, -1L);
			putBuiltin(builtins, 1, "", "", 0L);
			putBuiltin(builtins, 2, "int", "java.lang.Integer", Long.MAX_VALUE);
			putBuiltin(builtins, 3, "类名\uD83D\uDE00", "c".repeat(4000), Long.MIN_VALUE);
			db.endTransaction(tx, true);

			assertTrue("native storage must be active for Typedefs",
				typedefs.hasNativeStorageForTest());
			assertTrue("native storage must be active for Pointers",
				pointers.hasNativeStorageForTest());
			assertTrue("native storage must be active for Arrays",
				arrays.hasNativeStorageForTest());
			assertTrue("native storage must be active for Enumeration Data Types",
				enums.hasNativeStorageForTest());
			assertTrue("native storage must be active for Enumeration Data Type Values",
				enumValues.hasNativeStorageForTest());
			assertTrue("native storage must be active for Built-in datatypes",
				builtins.hasNativeStorageForTest());

			DBRecord read = typedefs.getRecord(0);
			assertEquals(-1, read.getLongValue(0));
			assertEquals(-1234, read.getShortValue(1));
			assertNull(read.getString(2));
			assertEquals(Long.MIN_VALUE, read.getLongValue(3));
			assertEquals(Long.MAX_VALUE, read.getLongValue(4));
			assertEquals(0, read.getLongValue(5));
			assertEquals(-1, read.getLongValue(6));
			assertEquals(0x0102_0304_0506_0708L, read.getLongValue(7));

			read = typedefs.getRecord(1);
			assertEquals(42, read.getLongValue(0));
			assertEquals(Short.MAX_VALUE, read.getShortValue(1));
			assertEquals("我的类型\uD83D\uDE00", read.getString(2));
			assertEquals(7, read.getLongValue(3));
			assertEquals(0, read.getLongValue(4));
			assertEquals(-9, read.getLongValue(5));
			assertEquals(11, read.getLongValue(6));
			assertEquals(12, read.getLongValue(7));

			read = typedefs.getRecord(2);
			assertEquals(0, read.getLongValue(0));
			assertEquals(Short.MIN_VALUE, read.getShortValue(1));
			assertEquals("", read.getString(2));
			assertEquals(-1, read.getLongValue(3));
			assertEquals(-1, read.getLongValue(4));
			assertEquals(-1, read.getLongValue(5));
			assertEquals(-1, read.getLongValue(6));
			assertEquals(-1, read.getLongValue(7));

			read = typedefs.getRecord(3);
			assertEquals(Long.MAX_VALUE, read.getLongValue(0));
			assertEquals(0, read.getShortValue(1));
			assertEquals("a".repeat(4000), read.getString(2));
			assertEquals(Long.MAX_VALUE, read.getLongValue(3));
			assertEquals(Long.MIN_VALUE, read.getLongValue(4));
			assertEquals(13, read.getLongValue(5));
			assertEquals(14, read.getLongValue(6));
			assertEquals(15, read.getLongValue(7));

			read = pointers.getRecord(0);
			assertEquals(-1, read.getLongValue(0));
			assertEquals(Long.MIN_VALUE, read.getLongValue(1));
			assertEquals(-128, read.getByteValue(2));
			read = pointers.getRecord(2);
			assertEquals(Long.MAX_VALUE, read.getLongValue(0));
			assertEquals(99, read.getLongValue(1));
			assertEquals(127, read.getByteValue(2));

			read = arrays.getRecord(0);
			assertEquals(Long.MIN_VALUE, read.getLongValue(0));
			assertEquals(Integer.MIN_VALUE, read.getIntValue(1));
			assertEquals(Integer.MAX_VALUE, read.getIntValue(2));
			assertEquals(-1, read.getLongValue(3));
			read = arrays.getRecord(2);
			assertEquals(Long.MAX_VALUE, read.getLongValue(0));
			assertEquals(-1, read.getIntValue(1));
			assertEquals(8, read.getIntValue(2));
			assertEquals(123456789L, read.getLongValue(3));

			read = enums.getRecord(0);
			assertNull(read.getString(0));
			assertNull(read.getString(1));
			assertEquals(-1, read.getLongValue(2));
			assertEquals(-128, read.getByteValue(3));
			assertEquals(Long.MIN_VALUE, read.getLongValue(4));
			assertEquals(Long.MAX_VALUE, read.getLongValue(5));
			assertEquals(0, read.getLongValue(6));
			assertEquals(-1, read.getLongValue(7));

			read = enums.getRecord(2);
			assertEquals("颜色\uD83D\uDE00", read.getString(0));
			assertEquals("注释文本", read.getString(1));
			assertEquals(Long.MAX_VALUE, read.getLongValue(2));
			assertEquals(127, read.getByteValue(3));
			assertEquals(0x0102_0304_0506_0708L, read.getLongValue(4));
			assertEquals(42, read.getLongValue(5));
			assertEquals(123456789L, read.getLongValue(6));
			assertEquals(-123456789L, read.getLongValue(7));

			read = enums.getRecord(3);
			assertEquals("a".repeat(4000), read.getString(0));
			assertEquals("b".repeat(4000), read.getString(1));
			assertEquals(7, read.getLongValue(2));
			assertEquals(4, read.getByteValue(3));
			assertEquals(9, read.getLongValue(4));
			assertEquals(10, read.getLongValue(5));
			assertEquals(11, read.getLongValue(6));
			assertEquals(12, read.getLongValue(7));

			DBRecord evRead = enumValues.getRecord(0);
			assertNull(evRead.getString(0));
			assertEquals(Long.MIN_VALUE, evRead.getLongValue(1));
			assertEquals(-1, evRead.getLongValue(2));
			assertNull(evRead.getString(3));
			evRead = enumValues.getRecord(2);
			assertEquals("红色\uD83D\uDE00", evRead.getString(0));
			assertEquals(Long.MAX_VALUE, evRead.getLongValue(1));
			assertEquals(42, evRead.getLongValue(2));
			assertEquals("注释", evRead.getString(3));
			evRead = enumValues.getRecord(3);
			assertEquals("f".repeat(4000), evRead.getString(0));
			assertEquals(-1, evRead.getLongValue(1));
			assertEquals(99, evRead.getLongValue(2));
			assertEquals("c".repeat(4000), evRead.getString(3));

			DBRecord bRead = builtins.getRecord(0);
			assertNull(bRead.getString(0));
			assertNull(bRead.getString(1));
			assertEquals(-1, bRead.getLongValue(2));
			bRead = builtins.getRecord(2);
			assertEquals("int", bRead.getString(0));
			assertEquals("java.lang.Integer", bRead.getString(1));
			assertEquals(Long.MAX_VALUE, bRead.getLongValue(2));
			bRead = builtins.getRecord(3);
			assertEquals("类名\uD83D\uDE00", bRead.getString(0));
			assertEquals("c".repeat(4000), bRead.getString(1));
			assertEquals(Long.MIN_VALUE, bRead.getLongValue(2));

			assertTrue("all rows were encoded by the kernel, encodes=" +
				NativeDataTypeLeafRowCodec.encodes(),
				NativeDataTypeLeafRowCodec.encodes() >= 22);
			assertTrue("rows were decoded by the kernel",
				NativeDataTypeLeafRowCodec.decodes() > 0);
		}
		finally {
			db.close();
		}
	}

	@Test
	public void javaWrittenRowsReadBackThroughKernel() throws Exception {
		requireLoader();
		NativeDataTypeLeafRowCodec.resetCountersForTest();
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
			System.setProperty(LEAF_CODEC_SWITCH, "false");
			long tx = db.startTransaction();
			Table javaTypedefs = db.createTable("Typedefs-java", TYPEDEF_SCHEMA);
			Table javaPointers = db.createTable("Pointers-java", POINTER_SCHEMA);
			Table javaArrays = db.createTable("Arrays-java", ARRAY_SCHEMA);
			Table javaEnums = db.createTable("Enumeration Data Types-java", ENUM_SCHEMA);
			Table javaEnumValues =
				db.createTable("Enumeration Data Type Values-java", ENUM_VALUE_SCHEMA);
			Table javaBuiltins = db.createTable("Built-in datatypes-java", BUILTIN_SCHEMA);
			putTypedef(javaTypedefs, 0, Long.MAX_VALUE, Short.MIN_VALUE, null, -1L, Long.MIN_VALUE,
				0L, Long.MAX_VALUE, -1L);
			putTypedef(javaTypedefs, 1, -1L, (short) -1234, "分类\uD83D\uDE00", Long.MAX_VALUE, 0L,
				-9L, 11L, 12L);
			putPointer(javaPointers, 0, 77L, Long.MAX_VALUE, (byte) 127);
			putPointer(javaPointers, 1, -1L, Long.MIN_VALUE, (byte) -128);
			putArray(javaArrays, 0, -1L, Integer.MAX_VALUE, Integer.MIN_VALUE, Long.MIN_VALUE);
			putArray(javaArrays, 1, 5L, -1, -1, -1L);
			putEnum(javaEnums, 0, "枚举\uD83D\uDE00", null, Long.MIN_VALUE, (byte) 127, -1L, 0L,
				Long.MAX_VALUE, Long.MIN_VALUE);
			putEnum(javaEnums, 1, null, "", 0L, (byte) -128, 0L, -1L, 0L, 123456789L);
			putEnumValue(javaEnumValues, 0, "值\uD83D\uDE00", Long.MAX_VALUE, Long.MIN_VALUE, null);
			putEnumValue(javaEnumValues, 1, null, -1L, 0L, "注释");
			putBuiltin(javaBuiltins, 0, "内置\uD83D\uDE00", null, Long.MIN_VALUE);
			putBuiltin(javaBuiltins, 1, null, "java.lang.Object", -1L);
			db.endTransaction(tx, true);

			System.setProperty(LEAF_CODEC_SWITCH, "true");
			javaTypedefs.resetNativeStorage();
			javaPointers.resetNativeStorage();
			javaArrays.resetNativeStorage();
			javaEnums.resetNativeStorage();
			javaEnumValues.resetNativeStorage();
			javaBuiltins.resetNativeStorage();

			assertNotEquals("native storage must reopen for Typedefs-java",
				0, javaTypedefs.nativeProjectionHandle());
			assertNotEquals("native storage must reopen for Pointers-java",
				0, javaPointers.nativeProjectionHandle());
			assertNotEquals("native storage must reopen for Arrays-java",
				0, javaArrays.nativeProjectionHandle());
			assertNotEquals("native storage must reopen for Enumeration Data Types-java",
				0, javaEnums.nativeProjectionHandle());
			assertNotEquals("native storage must reopen for Enumeration Data Type Values-java",
				0, javaEnumValues.nativeProjectionHandle());
			assertNotEquals("native storage must reopen for Built-in datatypes-java",
				0, javaBuiltins.nativeProjectionHandle());
			assertTrue("native storage must be active for Typedefs-java",
				javaTypedefs.hasNativeStorageForTest());
			assertTrue("native storage must be active for Pointers-java",
				javaPointers.hasNativeStorageForTest());
			assertTrue("native storage must be active for Arrays-java",
				javaArrays.hasNativeStorageForTest());
			assertTrue("native storage must be active for Enumeration Data Types-java",
				javaEnums.hasNativeStorageForTest());
			assertTrue("native storage must be active for Enumeration Data Type Values-java",
				javaEnumValues.hasNativeStorageForTest());
			assertTrue("native storage must be active for Built-in datatypes-java",
				javaBuiltins.hasNativeStorageForTest());

			DBRecord read = javaTypedefs.getRecord(0);
			assertEquals(Long.MAX_VALUE, read.getLongValue(0));
			assertEquals(Short.MIN_VALUE, read.getShortValue(1));
			assertNull(read.getString(2));
			assertEquals(-1, read.getLongValue(3));
			assertEquals(Long.MIN_VALUE, read.getLongValue(4));
			assertEquals(0, read.getLongValue(5));
			assertEquals(Long.MAX_VALUE, read.getLongValue(6));
			assertEquals(-1, read.getLongValue(7));

			read = javaTypedefs.getRecord(1);
			assertEquals(-1, read.getLongValue(0));
			assertEquals(-1234, read.getShortValue(1));
			assertEquals("分类\uD83D\uDE00", read.getString(2));
			assertEquals(Long.MAX_VALUE, read.getLongValue(3));
			assertEquals(0, read.getLongValue(4));
			assertEquals(-9, read.getLongValue(5));
			assertEquals(11, read.getLongValue(6));
			assertEquals(12, read.getLongValue(7));

			read = javaPointers.getRecord(0);
			assertEquals(77, read.getLongValue(0));
			assertEquals(Long.MAX_VALUE, read.getLongValue(1));
			assertEquals(127, read.getByteValue(0 + 2));

			read = javaArrays.getRecord(0);
			assertEquals(-1, read.getLongValue(0));
			assertEquals(Integer.MAX_VALUE, read.getIntValue(1));
			assertEquals(Integer.MIN_VALUE, read.getIntValue(2));
			assertEquals(Long.MIN_VALUE, read.getLongValue(3));

			read = javaEnums.getRecord(0);
			assertEquals("枚举\uD83D\uDE00", read.getString(0));
			assertNull(read.getString(1));
			assertEquals(Long.MIN_VALUE, read.getLongValue(2));
			assertEquals(127, read.getByteValue(3));
			assertEquals(-1, read.getLongValue(4));
			assertEquals(0, read.getLongValue(5));
			assertEquals(Long.MAX_VALUE, read.getLongValue(6));
			assertEquals(Long.MIN_VALUE, read.getLongValue(7));

			read = javaEnums.getRecord(1);
			assertNull(read.getString(0));
			assertEquals("", read.getString(1));
			assertEquals(0, read.getLongValue(2));
			assertEquals(-128, read.getByteValue(3));
			assertEquals(0, read.getLongValue(4));
			assertEquals(-1, read.getLongValue(5));
			assertEquals(0, read.getLongValue(6));
			assertEquals(123456789L, read.getLongValue(7));

			read = javaEnumValues.getRecord(0);
			assertEquals("值\uD83D\uDE00", read.getString(0));
			assertEquals(Long.MAX_VALUE, read.getLongValue(1));
			assertEquals(Long.MIN_VALUE, read.getLongValue(2));
			assertNull(read.getString(3));

			read = javaBuiltins.getRecord(0);
			assertEquals("内置\uD83D\uDE00", read.getString(0));
			assertNull(read.getString(1));
			assertEquals(Long.MIN_VALUE, read.getLongValue(2));

			assertTrue("Java-written rows were decoded by the kernel",
				NativeDataTypeLeafRowCodec.decodes() > 0);
		}
		finally {
			db.close();
		}
	}

	private static void putTypedef(Table table, long key, long dataTypeId, short flags,
			String name, long categoryId, long sourceArchiveId, long universalDataTypeId,
			long sourceSyncTime, long lastChangeTime) throws Exception {
		DBRecord r = TYPEDEF_SCHEMA.createRecord(key);
		r.setLongValue(0, dataTypeId);
		r.setShortValue(1, flags);
		setStringOrNull(r, 2, name);
		r.setLongValue(3, categoryId);
		r.setLongValue(4, sourceArchiveId);
		r.setLongValue(5, universalDataTypeId);
		r.setLongValue(6, sourceSyncTime);
		r.setLongValue(7, lastChangeTime);
		table.putRecord(r);
	}

	private static void putPointer(Table table, long key, long dataTypeId, long categoryId,
			byte length) throws Exception {
		DBRecord r = POINTER_SCHEMA.createRecord(key);
		r.setLongValue(0, dataTypeId);
		r.setLongValue(1, categoryId);
		r.setByteValue(2, length);
		table.putRecord(r);
	}

	private static void putArray(Table table, long key, long dataTypeId, int dimension,
			int length, long categoryId) throws Exception {
		DBRecord r = ARRAY_SCHEMA.createRecord(key);
		r.setLongValue(0, dataTypeId);
		r.setIntValue(1, dimension);
		r.setIntValue(2, length);
		r.setLongValue(3, categoryId);
		table.putRecord(r);
	}

	private static void putEnum(Table table, long key, String name, String comment,
			long categoryId, byte size, long sourceArchiveId, long sourceDataTypeId,
			long sourceSyncTime, long lastChangeTime) throws Exception {
		DBRecord r = ENUM_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, name);
		setStringOrNull(r, 1, comment);
		r.setLongValue(2, categoryId);
		r.setByteValue(3, size);
		r.setLongValue(4, sourceArchiveId);
		r.setLongValue(5, sourceDataTypeId);
		r.setLongValue(6, sourceSyncTime);
		r.setLongValue(7, lastChangeTime);
		table.putRecord(r);
	}

	private static void putEnumValue(Table table, long key, String name, long value,
			long enumId, String comment) throws Exception {
		DBRecord r = ENUM_VALUE_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, name);
		r.setLongValue(1, value);
		r.setLongValue(2, enumId);
		setStringOrNull(r, 3, comment);
		table.putRecord(r);
	}

	private static void putBuiltin(Table table, long key, String name, String className,
			long categoryId) throws Exception {
		DBRecord r = BUILTIN_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, name);
		setStringOrNull(r, 1, className);
		r.setLongValue(2, categoryId);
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