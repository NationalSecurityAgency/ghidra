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
import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;

/**
 * LS-5b M2: the kernel owns the wire body of the six DataType leaf tables
 * (Typedefs, Pointers, Arrays, Enumeration Data Types,
 * Enumeration Data Type Values, Built-in datatypes).
 * <p>
 * Shape mirrors the LS-5a spine codec ({@link NativeDataTypeRowCodec}): this
 * class is the only place where the Java shell turns a {@link DBRecord} into
 * the ABI field tuple and back, and holds no byte-layout knowledge (the
 * pair lives in the Rust leg behind {@code gn_dt_leaf_*_encode/decode}). The
 * public {@link Schema} and {@link DBRecord} stay in Java because they are
 * part of the DB API.
 * <p>
 * Selection is per table and all-or-nothing: a schema that is not one of the
 * six exact shapes keeps the Java {@link DBRecordCodec}. The switch is
 * independent of the spine switch and defaults OFF; bytes at rest are
 * unchanged while it is off.
 */
final class NativeDataTypeLeafRowCodec {

	enum Kind {
		TYPEDEF, POINTER, ARRAY, ENUM, ENUM_VALUE, BUILTIN
	}

	private static final String ENABLED_PROP = "ghidra.db.nativeDataTypeLeafRowCodec.enabled";

	/** Path evidence: kernel bodies produced / consumed. */
	private static long encodes;
	private static long decodes;

	private static final ThreadLocal<Scratch> SCRATCH = ThreadLocal.withInitial(Scratch::new);

	/**
	 * GnDtLeafTypedefFields (repr(C), 64 B), pinned by the Rust-side
	 * {@code dt_leaf_typedef_fields_layout_is_pinned} test: dataTypeId@0,
	 * flags@8 (i16), pad0@10..11, name pair@12/16, categoryId@24,
	 * sourceArchiveId@32, universalDataTypeId@40, sourceSyncTime@48,
	 * lastChangeTime@56.
	 */
	private static final StructLayout TYPEDEF_FIELDS_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_LONG.withName("dataTypeId"),
		ValueLayout.JAVA_SHORT.withName("flags"),
		MemoryLayout.paddingLayout(2),
		ValueLayout.JAVA_INT.withName("nameOff"),
		ValueLayout.JAVA_INT.withName("nameLen"),
		MemoryLayout.paddingLayout(4),
		ValueLayout.JAVA_LONG.withName("categoryId"),
		ValueLayout.JAVA_LONG.withName("sourceArchiveId"),
		ValueLayout.JAVA_LONG.withName("universalDataTypeId"),
		ValueLayout.JAVA_LONG.withName("sourceSyncTime"),
		ValueLayout.JAVA_LONG.withName("lastChangeTime"));

	private static final StructLayout TYPEDEF_FIELDS_INTERFACE = TYPEDEF_FIELDS_LAYOUT;

	/**
	 * GnDtLeafPointerFields (repr(C), 24 B): dataTypeId@0, categoryId@8,
	 * length@16 (u8), pad0@17..23.
	 */
	private static final StructLayout POINTER_FIELDS_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_LONG.withName("dataTypeId"),
		ValueLayout.JAVA_LONG.withName("categoryId"),
		ValueLayout.JAVA_BYTE.withName("length"),
		MemoryLayout.paddingLayout(7));

	private static final StructLayout POINTER_FIELDS_INTERFACE = POINTER_FIELDS_LAYOUT;

	/**
	 * GnDtLeafArrayFields (repr(C), 32 B): dataTypeId@0, dimension@8,
	 * length@12, pad0@16..23, categoryId@24.
	 */
	private static final StructLayout ARRAY_FIELDS_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_LONG.withName("dataTypeId"),
		ValueLayout.JAVA_INT.withName("dimension"),
		ValueLayout.JAVA_INT.withName("length"),
		MemoryLayout.paddingLayout(8),
		ValueLayout.JAVA_LONG.withName("categoryId"));

	private static final StructLayout ARRAY_FIELDS_INTERFACE = ARRAY_FIELDS_LAYOUT;

	/**
	 * GnDtLeafEnumFields (repr(C), 64 B): name pair@0/4, comment pair@8/12,
	 * categoryId@16, size@24 (u8), pad0@25..31, sourceArchiveId@32,
	 * sourceDataTypeId@40, sourceSyncTime@48, lastChangeTime@56.
	 */
	private static final StructLayout ENUM_FIELDS_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_INT.withName("nameOff"),
		ValueLayout.JAVA_INT.withName("nameLen"),
		ValueLayout.JAVA_INT.withName("commentOff"),
		ValueLayout.JAVA_INT.withName("commentLen"),
		ValueLayout.JAVA_LONG.withName("categoryId"),
		ValueLayout.JAVA_BYTE.withName("size"),
		MemoryLayout.paddingLayout(7),
		ValueLayout.JAVA_LONG.withName("sourceArchiveId"),
		ValueLayout.JAVA_LONG.withName("sourceDataTypeId"),
		ValueLayout.JAVA_LONG.withName("sourceSyncTime"),
		ValueLayout.JAVA_LONG.withName("lastChangeTime"));

	private static final StructLayout ENUM_FIELDS_INTERFACE = ENUM_FIELDS_LAYOUT;

	/**
	 * GnDtLeafEnumValueFields (repr(C), 40 B): name pair@0/4, value@8,
	 * enumId@16, comment pair@24/28, pad0@32..39.
	 */
	private static final StructLayout ENUM_VALUE_FIELDS_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_INT.withName("nameOff"),
		ValueLayout.JAVA_INT.withName("nameLen"),
		ValueLayout.JAVA_LONG.withName("value"),
		ValueLayout.JAVA_LONG.withName("enumId"),
		ValueLayout.JAVA_INT.withName("commentOff"),
		ValueLayout.JAVA_INT.withName("commentLen"),
		MemoryLayout.paddingLayout(8));

	private static final StructLayout ENUM_VALUE_FIELDS_INTERFACE = ENUM_VALUE_FIELDS_LAYOUT;

	/**
	 * GnDtLeafBuiltinFields (repr(C), 24 B): name pair@0/4, className
	 * pair@8/12, categoryId@16.
	 */
	private static final StructLayout BUILTIN_FIELDS_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_INT.withName("nameOff"),
		ValueLayout.JAVA_INT.withName("nameLen"),
		ValueLayout.JAVA_INT.withName("classNameOff"),
		ValueLayout.JAVA_INT.withName("classNameLen"),
		ValueLayout.JAVA_LONG.withName("categoryId"));

	private static final StructLayout BUILTIN_FIELDS_INTERFACE = BUILTIN_FIELDS_LAYOUT;

	private final Kind kind;
	private final Schema schema;

	private NativeDataTypeLeafRowCodec(Kind kind, Schema schema) {
		this.kind = kind;
		this.schema = schema;
	}

	static boolean isEnabled() {
		return Boolean.parseBoolean(System.getProperty(ENABLED_PROP, "false").trim());
	}

	/**
	 * Match one of the six exact DataType leaf schemas; null keeps the
	 * Java codec. Sparse or unknown schemas never select the kernel. The
	 * spine and leaf shape sets are disjoint, so dispatch order between
	 * the two codecs does not matter.
	 * @param schema table schema
	 * @return the codec, or null when the schema is not one of the six
	 */
	static NativeDataTypeLeafRowCodec forSchema(Schema schema) {
		if (!isEnabled() || schema == null || schema.hasSparseColumns()) {
			return null;
		}
		Field[] fields = schema.getFields();
		String[] names = schema.getFieldNames();
		// TypedefDBAdapterV2 V2_SCHEMA (8 columns), key "Typedef ID".
		if (fields.length == 8 && "Typedef ID".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.LONG_TYPE &&
			fields[1].getFieldType() == Field.SHORT_TYPE &&
			fields[2].getFieldType() == Field.STRING_TYPE &&
			fields[3].getFieldType() == Field.LONG_TYPE &&
			fields[4].getFieldType() == Field.LONG_TYPE &&
			fields[5].getFieldType() == Field.LONG_TYPE &&
			fields[6].getFieldType() == Field.LONG_TYPE &&
			fields[7].getFieldType() == Field.LONG_TYPE &&
			"Data Type ID".equals(names[0]) && "Flags".equals(names[1]) &&
			"Name".equals(names[2]) && "Category ID".equals(names[3]) &&
			"Source Archive ID".equals(names[4]) && "Universal Data Type ID".equals(names[5]) &&
			"Source Sync Time".equals(names[6]) && "Last Change Time".equals(names[7])) {
			return new NativeDataTypeLeafRowCodec(Kind.TYPEDEF, schema);
		}
		// PointerDBAdapter SCHEMA (3 columns), key "Pointer ID".
		if (fields.length == 3 && "Pointer ID".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.LONG_TYPE &&
			fields[1].getFieldType() == Field.LONG_TYPE &&
			fields[2].getFieldType() == Field.BYTE_TYPE &&
			"Data Type ID".equals(names[0]) && "Category ID".equals(names[1]) &&
			"Length".equals(names[2])) {
			return new NativeDataTypeLeafRowCodec(Kind.POINTER, schema);
		}
		// ArrayDBAdapterV1 V1_SCHEMA (4 columns), key "Array ID".
		if (fields.length == 4 && "Array ID".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.LONG_TYPE &&
			fields[1].getFieldType() == Field.INT_TYPE &&
			fields[2].getFieldType() == Field.INT_TYPE &&
			fields[3].getFieldType() == Field.LONG_TYPE &&
			"Data Type ID".equals(names[0]) && "Dimension".equals(names[1]) &&
			"Length".equals(names[2]) && "Cat ID".equals(names[3])) {
			return new NativeDataTypeLeafRowCodec(Kind.ARRAY, schema);
		}
		// EnumDBAdapterV1 V1_ENUM_SCHEMA (8 columns), key "Enum ID".
		if (fields.length == 8 && "Enum ID".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.STRING_TYPE &&
			fields[1].getFieldType() == Field.STRING_TYPE &&
			fields[2].getFieldType() == Field.LONG_TYPE &&
			fields[3].getFieldType() == Field.BYTE_TYPE &&
			fields[4].getFieldType() == Field.LONG_TYPE &&
			fields[5].getFieldType() == Field.LONG_TYPE &&
			fields[6].getFieldType() == Field.LONG_TYPE &&
			fields[7].getFieldType() == Field.LONG_TYPE &&
			"Name".equals(names[0]) && "Comment".equals(names[1]) &&
			"Category ID".equals(names[2]) && "Size".equals(names[3]) &&
			"Source Archive ID".equals(names[4]) && "Source Data Type ID".equals(names[5]) &&
			"Source Sync Time".equals(names[6]) && "Last Change Time".equals(names[7])) {
			return new NativeDataTypeLeafRowCodec(Kind.ENUM, schema);
		}
		// EnumValueDBAdapterV1 SCHEMA (4 columns), key "Enum Value ID".
		if (fields.length == 4 && "Enum Value ID".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.STRING_TYPE &&
			fields[1].getFieldType() == Field.LONG_TYPE &&
			fields[2].getFieldType() == Field.LONG_TYPE &&
			fields[3].getFieldType() == Field.STRING_TYPE &&
			"Name".equals(names[0]) && "Value".equals(names[1]) &&
			"Enum ID".equals(names[2]) && "Comment".equals(names[3])) {
			return new NativeDataTypeLeafRowCodec(Kind.ENUM_VALUE, schema);
		}
		// BuiltinDBAdapterV0 V0_SCHEMA (3 columns), key "Data Type ID".
		// The 13-column Composite shares the key name but is never matched
		// here (and vice versa): exact field-array match keeps them apart.
		if (fields.length == 3 && "Data Type ID".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.STRING_TYPE &&
			fields[1].getFieldType() == Field.STRING_TYPE &&
			fields[2].getFieldType() == Field.LONG_TYPE &&
			"Name".equals(names[0]) && "Class Name".equals(names[1]) &&
			"Category ID".equals(names[2])) {
			return new NativeDataTypeLeafRowCodec(Kind.BUILTIN, schema);
		}
		return null;
	}

	Kind kind() {
		return kind;
	}

	static long encodes() {
		return encodes;
	}

	static long decodes() {
		return decodes;
	}

	static void resetCountersForTest() {
		encodes = 0;
		decodes = 0;
	}

	/**
	 * Encode one record body through the kernel.
	 * @param lib loaded native library
	 * @param record record to encode
	 * @param out destination at least {@code length} bytes
	 * @param length exact body length ({@code record.length()})
	 * @return bytes written, always {@code length}
	 * @throws IOException if the record schema differs or the ABI rejects it
	 */
	int encode(NativeTableStorage.Loader lib, DBRecord record, MemorySegment out, int length)
			throws IOException {
		if (!record.hasSameSchema(schema)) {
			throw new IOException("native leaf row codec: record schema mismatch");
		}
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			rc = switch (kind) {
				case TYPEDEF -> encodeTypedef(lib, record, out, length, scratch);
				case POINTER -> (int) lib.dtLeafPointerEncodeH.invokeExact(
					record.getLongValue(0), record.getLongValue(1), record.getByteValue(2),
					out, length, scratch.used);
				case ARRAY -> (int) lib.dtLeafArrayEncodeH.invokeExact(record.getLongValue(0),
					record.getIntValue(1), record.getIntValue(2), record.getLongValue(3), out,
					length, scratch.used);
				case ENUM -> encodeEnum(lib, record, out, length, scratch);
				case ENUM_VALUE -> encodeEnumValue(lib, record, out, length, scratch);
				case BUILTIN -> encodeBuiltin(lib, record, out, length, scratch);
			};
		}
		catch (Throwable t) {
			throw NativeTableStorage.abiFailure("gn_dt_leaf_*_encode", t);
		}
		NativeTableStorage.check(lib, rc, "gn_dt_leaf_*_encode");
		int n = scratch.used.get(ValueLayout.JAVA_INT, 0);
		if (n != length) {
			throw new IOException("native leaf row codec wrote " + n + " bytes, expected " + length);
		}
		++encodes;
		return n;
	}

	/**
	 * Typedef body order: Data Type ID, Flags, Name, Category ID,
	 * Source Archive ID, Universal Data Type ID, Source Sync Time,
	 * Last Change Time. The name distinguishes null (-1) from empty (0).
	 */
	private int encodeTypedef(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, int length, Scratch scratch) throws Throwable {
		String nameText = record.getString(2);
		byte[] name = nameText == null ? null : nameText.getBytes(StandardCharsets.UTF_8);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment nameSeg = copyBlob(arena, name);
			return (int) lib.dtLeafTypedefEncodeH.invokeExact(record.getLongValue(0),
				record.getShortValue(1), nameSeg, (int) len(name), record.getLongValue(3),
				record.getLongValue(4), record.getLongValue(5), record.getLongValue(6),
				record.getLongValue(7), out, length, scratch.used);
		}
	}

	/**
	 * Enum body order: Name, Comment, Category ID, Size, Source Archive ID,
	 * Source Data Type ID, Source Sync Time, Last Change Time. Both strings
	 * distinguish null (-1) from empty (0).
	 */
	private int encodeEnum(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, int length, Scratch scratch) throws Throwable {
		String nameText = record.getString(0);
		String commentText = record.getString(1);
		byte[] name = nameText == null ? null : nameText.getBytes(StandardCharsets.UTF_8);
		byte[] comment = commentText == null ? null : commentText.getBytes(StandardCharsets.UTF_8);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment nameSeg = copyBlob(arena, name);
			MemorySegment commentSeg = copyBlob(arena, comment);
			return (int) lib.dtLeafEnumEncodeH.invokeExact(nameSeg, (int) len(name),
				commentSeg, (int) len(comment), record.getLongValue(2), record.getByteValue(3),
				record.getLongValue(4), record.getLongValue(5), record.getLongValue(6),
				record.getLongValue(7), out, length, scratch.used);
		}
	}

	/**
	 * Enum Value body order: Name, Value, Enum ID, Comment. Both strings
	 * distinguish null (-1) from empty (0).
	 */
	private int encodeEnumValue(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, int length, Scratch scratch) throws Throwable {
		String nameText = record.getString(0);
		String commentText = record.getString(3);
		byte[] name = nameText == null ? null : nameText.getBytes(StandardCharsets.UTF_8);
		byte[] comment = commentText == null ? null : commentText.getBytes(StandardCharsets.UTF_8);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment nameSeg = copyBlob(arena, name);
			MemorySegment commentSeg = copyBlob(arena, comment);
			return (int) lib.dtLeafEnumValueEncodeH.invokeExact(nameSeg, (int) len(name),
				record.getLongValue(1), record.getLongValue(2), commentSeg, (int) len(comment),
				out, length, scratch.used);
		}
	}

	/**
	 * Built-in body order: Name, Class Name, Category ID. Both strings
	 * distinguish null (-1) from empty (0).
	 */
	private int encodeBuiltin(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, int length, Scratch scratch) throws Throwable {
		String nameText = record.getString(0);
		String classNameText = record.getString(1);
		byte[] name = nameText == null ? null : nameText.getBytes(StandardCharsets.UTF_8);
		byte[] className =
			classNameText == null ? null : classNameText.getBytes(StandardCharsets.UTF_8);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment nameSeg = copyBlob(arena, name);
			MemorySegment classNameSeg = copyBlob(arena, className);
			return (int) lib.dtLeafBuiltinEncodeH.invokeExact(nameSeg, (int) len(name),
				classNameSeg, (int) len(className), record.getLongValue(2), out, length,
				scratch.used);
		}
	}

	private static MemorySegment copyBlob(Arena arena, byte[] bytes) {
		if (bytes == null || bytes.length == 0) {
			return MemorySegment.NULL;
		}
		MemorySegment data = arena.allocate(bytes.length);
		MemorySegment.copy(MemorySegment.ofArray(bytes), 0, data, 0, bytes.length);
		return data;
	}

	private static long len(byte[] value) {
		return value == null ? -1 : value.length;
	}

	/**
	 * Decode one body through the kernel. A malformed body is rejected with
	 * an {@link IOException}; there is no per-record fallback to the Java
	 * codec.
	 * @param lib loaded native library
	 * @param key primary key to attach to the decoded record
	 * @param body segment containing the body
	 * @param offset first body byte in {@code body}
	 * @param length exact body length
	 * @return decoded record
	 * @throws IOException if the body is malformed or the ABI rejects it
	 */
	DBRecord decode(NativeTableStorage.Loader lib, long key, MemorySegment body,
			int offset, int length) throws IOException {
		MemorySegment slice = body.asSlice(offset, length);
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			rc = switch (kind) {
				case TYPEDEF -> (int) lib.dtLeafTypedefDecodeH.invokeExact(slice, length,
					scratch.typedefFields);
				case POINTER -> (int) lib.dtLeafPointerDecodeH.invokeExact(slice, length,
					scratch.pointerFields);
				case ARRAY -> (int) lib.dtLeafArrayDecodeH.invokeExact(slice, length,
					scratch.arrayFields);
				case ENUM -> (int) lib.dtLeafEnumDecodeH.invokeExact(slice, length,
					scratch.enumFields);
				case ENUM_VALUE -> (int) lib.dtLeafEnumValueDecodeH.invokeExact(slice, length,
					scratch.enumValueFields);
				case BUILTIN -> (int) lib.dtLeafBuiltinDecodeH.invokeExact(slice, length,
					scratch.builtinFields);
			};
		}
		catch (Throwable t) {
			throw NativeTableStorage.abiFailure("gn_dt_leaf_*_decode", t);
		}
		NativeTableStorage.check(lib, rc, "gn_dt_leaf_*_decode");
		DBRecord record = schema.createRecord(key);
		switch (kind) {
			case TYPEDEF -> {
				MemorySegment f = scratch.typedefFields;
				// Offsets come from TYPEDEF_FIELDS_LAYOUT (64 B, repr(C)):
				// dataTypeId@0, flags@8, name pair@12/16, categoryId@24,
				// sourceArchiveId@32, universalDataTypeId@40,
				// sourceSyncTime@48, lastChangeTime@56.
				long dataTypeId = f.get(ValueLayout.JAVA_LONG, 0);
				short flags = f.get(ValueLayout.JAVA_SHORT,
					(int) TYPEDEF_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("flags")));
				int nameOff = f.get(ValueLayout.JAVA_INT,
					(int) TYPEDEF_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("nameOff")));
				int nameLen = f.get(ValueLayout.JAVA_INT,
					(int) TYPEDEF_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("nameLen")));
				long categoryId = f.get(ValueLayout.JAVA_LONG,
					(int) TYPEDEF_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("categoryId")));
				long sourceArchiveId = f.get(ValueLayout.JAVA_LONG,
					(int) TYPEDEF_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("sourceArchiveId")));
				long universalDataTypeId = f.get(ValueLayout.JAVA_LONG,
					(int) TYPEDEF_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("universalDataTypeId")));
				long sourceSyncTime = f.get(ValueLayout.JAVA_LONG,
					(int) TYPEDEF_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("sourceSyncTime")));
				long lastChangeTime = f.get(ValueLayout.JAVA_LONG,
					(int) TYPEDEF_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("lastChangeTime")));
				record.setLongValue(0, dataTypeId);
				record.setShortValue(1, flags);
				if (nameLen == -1) {
					record.setNull(2);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("TYPEDEF", nameOff, nameLen, length);
					record.setString(2, blobString(slice, nameOff, nameLen));
				}
				record.setLongValue(3, categoryId);
				record.setLongValue(4, sourceArchiveId);
				record.setLongValue(5, universalDataTypeId);
				record.setLongValue(6, sourceSyncTime);
				record.setLongValue(7, lastChangeTime);
			}
			case POINTER -> {
				MemorySegment f = scratch.pointerFields;
				// GnDtLeafPointerFields (24 B, repr(C)): dataTypeId@0,
				// categoryId@8, length@16.
				long dataTypeId = f.get(ValueLayout.JAVA_LONG, 0);
				long categoryId = f.get(ValueLayout.JAVA_LONG,
					(int) POINTER_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("categoryId")));
				byte ptrLength = f.get(ValueLayout.JAVA_BYTE,
					(int) POINTER_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("length")));
				record.setLongValue(0, dataTypeId);
				record.setLongValue(1, categoryId);
				record.setByteValue(2, ptrLength);
			}
			case ARRAY -> {
				MemorySegment f = scratch.arrayFields;
				// GnDtLeafArrayFields (32 B, repr(C)): dataTypeId@0,
				// dimension@8, length@12, categoryId@24.
				long dataTypeId = f.get(ValueLayout.JAVA_LONG, 0);
				int dimension = f.get(ValueLayout.JAVA_INT,
					(int) ARRAY_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("dimension")));
				int arrayLength = f.get(ValueLayout.JAVA_INT,
					(int) ARRAY_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("length")));
				long categoryId = f.get(ValueLayout.JAVA_LONG,
					(int) ARRAY_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("categoryId")));
				record.setLongValue(0, dataTypeId);
				record.setIntValue(1, dimension);
				record.setIntValue(2, arrayLength);
				record.setLongValue(3, categoryId);
			}
			case ENUM -> {
				MemorySegment f = scratch.enumFields;
				// GnDtLeafEnumFields (64 B, repr(C)): name pair@0/4,
				// comment pair@8/12, categoryId@16, size@24,
				// sourceArchiveId@32, sourceDataTypeId@40,
				// sourceSyncTime@48, lastChangeTime@56.
				int nameOff = f.get(ValueLayout.JAVA_INT, 0);
				int nameLen = f.get(ValueLayout.JAVA_INT, 4);
				int commentOff = f.get(ValueLayout.JAVA_INT, 8);
				int commentLen = f.get(ValueLayout.JAVA_INT, 12);
				long categoryId = f.get(ValueLayout.JAVA_LONG,
					(int) ENUM_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("categoryId")));
				byte size = f.get(ValueLayout.JAVA_BYTE,
					(int) ENUM_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("size")));
				long sourceArchiveId = f.get(ValueLayout.JAVA_LONG,
					(int) ENUM_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("sourceArchiveId")));
				long sourceDataTypeId = f.get(ValueLayout.JAVA_LONG,
					(int) ENUM_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("sourceDataTypeId")));
				long sourceSyncTime = f.get(ValueLayout.JAVA_LONG,
					(int) ENUM_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("sourceSyncTime")));
				long lastChangeTime = f.get(ValueLayout.JAVA_LONG,
					(int) ENUM_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("lastChangeTime")));
				if (nameLen == -1) {
					record.setNull(0);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("ENUM", nameOff, nameLen, length);
					record.setString(0, blobString(slice, nameOff, nameLen));
				}
				if (commentLen == -1) {
					record.setNull(1);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("ENUM", commentOff, commentLen, length);
					record.setString(1, blobString(slice, commentOff, commentLen));
				}
				record.setLongValue(2, categoryId);
				record.setByteValue(3, size);
				record.setLongValue(4, sourceArchiveId);
				record.setLongValue(5, sourceDataTypeId);
				record.setLongValue(6, sourceSyncTime);
				record.setLongValue(7, lastChangeTime);
			}
			case ENUM_VALUE -> {
				MemorySegment f = scratch.enumValueFields;
				// GnDtLeafEnumValueFields (40 B, repr(C)): name pair@0/4,
				// value@8, enumId@16, comment pair@24/28.
				int nameOff = f.get(ValueLayout.JAVA_INT, 0);
				int nameLen = f.get(ValueLayout.JAVA_INT, 4);
				long value = f.get(ValueLayout.JAVA_LONG,
					(int) ENUM_VALUE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("value")));
				long enumId = f.get(ValueLayout.JAVA_LONG,
					(int) ENUM_VALUE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("enumId")));
				int commentOff = f.get(ValueLayout.JAVA_INT,
					(int) ENUM_VALUE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("commentOff")));
				int commentLen = f.get(ValueLayout.JAVA_INT,
					(int) ENUM_VALUE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("commentLen")));
				if (nameLen == -1) {
					record.setNull(0);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("ENUM_VALUE", nameOff, nameLen, length);
					record.setString(0, blobString(slice, nameOff, nameLen));
				}
				record.setLongValue(1, value);
				record.setLongValue(2, enumId);
				if (commentLen == -1) {
					record.setNull(3);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("ENUM_VALUE", commentOff, commentLen, length);
					record.setString(3, blobString(slice, commentOff, commentLen));
				}
			}
			case BUILTIN -> {
				MemorySegment f = scratch.builtinFields;
				// GnDtLeafBuiltinFields (24 B, repr(C)): name pair@0/4,
				// className pair@8/12, categoryId@16.
				int nameOff = f.get(ValueLayout.JAVA_INT, 0);
				int nameLen = f.get(ValueLayout.JAVA_INT, 4);
				int classNameOff = f.get(ValueLayout.JAVA_INT, 8);
				int classNameLen = f.get(ValueLayout.JAVA_INT, 12);
				long categoryId = f.get(ValueLayout.JAVA_LONG,
					(int) BUILTIN_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("categoryId")));
				if (nameLen == -1) {
					record.setNull(0);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("BUILTIN", nameOff, nameLen, length);
					record.setString(0, blobString(slice, nameOff, nameLen));
				}
				if (classNameLen == -1) {
					record.setNull(1);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("BUILTIN", classNameOff, classNameLen, length);
					record.setString(1, blobString(slice, classNameOff, classNameLen));
				}
				record.setLongValue(2, categoryId);
			}
		}
		++decodes;
		return record;
	}

	private static String blobString(MemorySegment slice, int off, int len) {
		byte[] bytes = slice.asSlice(off, len).toArray(ValueLayout.JAVA_BYTE);
		return new String(bytes, StandardCharsets.UTF_8);
	}

	private static final class Scratch {
		final Arena arena = Arena.ofConfined();
		final MemorySegment used = arena.allocate(ValueLayout.JAVA_INT);
		// GnDtLeafTypedefFields (64 B, repr(C)): sized by TYPEDEF_FIELDS_LAYOUT.
		final MemorySegment typedefFields = arena.allocate(TYPEDEF_FIELDS_LAYOUT);
		// GnDtLeafPointerFields (24 B, repr(C)): sized by POINTER_FIELDS_LAYOUT.
		final MemorySegment pointerFields = arena.allocate(POINTER_FIELDS_LAYOUT);
		// GnDtLeafArrayFields (32 B, repr(C)): sized by ARRAY_FIELDS_LAYOUT.
		final MemorySegment arrayFields = arena.allocate(ARRAY_FIELDS_LAYOUT);
		// GnDtLeafEnumFields (64 B, repr(C)): sized by ENUM_FIELDS_LAYOUT.
		final MemorySegment enumFields = arena.allocate(ENUM_FIELDS_LAYOUT);
		// GnDtLeafEnumValueFields (40 B, repr(C)): sized by ENUM_VALUE_FIELDS_LAYOUT.
		final MemorySegment enumValueFields = arena.allocate(ENUM_VALUE_FIELDS_LAYOUT);
		// GnDtLeafBuiltinFields (24 B, repr(C)): sized by BUILTIN_FIELDS_LAYOUT.
		final MemorySegment builtinFields = arena.allocate(BUILTIN_FIELDS_LAYOUT);
	}
}
