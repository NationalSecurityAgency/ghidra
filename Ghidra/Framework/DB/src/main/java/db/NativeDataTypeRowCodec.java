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
 * LS-5a M2: the kernel owns the wire body of the five DataType spine tables
 * (ParentChild, Categories, Archive IDs, Composite, Component).
 * <p>
 * This class is the only place where the Java shell turns a {@link DBRecord}
 * into the ABI field tuple and back. It deliberately holds no byte-layout
 * knowledge: the encoder/decoder pair lives in the Rust leg and is reached
 * through {@code gn_dt_*_encode/decode}. The public {@link Schema} and
 * {@link DBRecord} stay in Java because they are part of the DB API.
 * <p>
 * Selection is per table and all-or-nothing: a schema that is not one of the
 * five exact shapes keeps the Java {@link DBRecordCodec}. Unlike the code-M3
 * codec the feature switch defaults OFF for M2; flipping the default needs a
 * separate order after the six-leg re-test.
 */
final class NativeDataTypeRowCodec {

	enum Kind {
		PARENT, CATEGORY, ARCHIVE, COMPOSITE, COMPONENT
	}

	private static final String ENABLED_PROP = "ghidra.db.nativeDataTypeRowCodec.enabled";

	/** Path evidence: kernel bodies produced / consumed. */
	private static long encodes;
	private static long decodes;

	private static final ThreadLocal<Scratch> SCRATCH = ThreadLocal.withInitial(Scratch::new);

	/**
	 * GnDtArchiveFields (repr(C), 40 B), pinned by the Rust-side
	 * {@code dt_fields_layout_is_pinned} test: domain_off@0, domain_len@4,
	 * name_off@8, name_len@12, type_b@16, pad0@17..23, last_sync@24,
	 * dirty@32, pad1@33..39. The M2 spec's "32B" was inconsistent with its
	 * own field sequence under repr(C) alignment; 40 B is the measured size.
	 */
	private static final StructLayout ARCHIVE_FIELDS_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_INT.withName("domainOff"),
		ValueLayout.JAVA_INT.withName("domainLen"),
		ValueLayout.JAVA_INT.withName("nameOff"),
		ValueLayout.JAVA_INT.withName("nameLen"),
		ValueLayout.JAVA_BYTE.withName("type"),
		MemoryLayout.paddingLayout(7),
		ValueLayout.JAVA_LONG.withName("lastSync"),
		ValueLayout.JAVA_BYTE.withName("dirty"),
		MemoryLayout.paddingLayout(7));

	private static final StructLayout ARCHIVE_FIELDS_INTERFACE = ARCHIVE_FIELDS_LAYOUT;

	/**
	 * GnDtCompositeFields (repr(C), 88 B), natural alignment: name pair@0/4,
	 * comment pair@8/12, isUnion@16 (u8), pad0@17..23, category@24,
	 * length@32, alignment@36, numComponents@40, pad1@44..47,
	 * sourceArchive@48, sourceDataType@56, sourceSync@64, lastChange@72,
	 * pack@80, minAlign@84. Column order mirrors the 13-column body.
	 */
	private static final StructLayout COMPOSITE_FIELDS_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_INT.withName("nameOff"),
		ValueLayout.JAVA_INT.withName("nameLen"),
		ValueLayout.JAVA_INT.withName("commentOff"),
		ValueLayout.JAVA_INT.withName("commentLen"),
		ValueLayout.JAVA_BYTE.withName("isUnion"),
		MemoryLayout.paddingLayout(7),
		ValueLayout.JAVA_LONG.withName("category"),
		ValueLayout.JAVA_INT.withName("length"),
		ValueLayout.JAVA_INT.withName("alignment"),
		ValueLayout.JAVA_INT.withName("numComponents"),
		MemoryLayout.paddingLayout(4),
		ValueLayout.JAVA_LONG.withName("sourceArchive"),
		ValueLayout.JAVA_LONG.withName("sourceDataType"),
		ValueLayout.JAVA_LONG.withName("sourceSync"),
		ValueLayout.JAVA_LONG.withName("lastChange"),
		ValueLayout.JAVA_INT.withName("pack"),
		ValueLayout.JAVA_INT.withName("minAlign"));

	private static final StructLayout COMPOSITE_FIELDS_INTERFACE = COMPOSITE_FIELDS_LAYOUT;

	/**
	 * GnDtComponentFields (repr(C), 48 B), natural alignment: parent@0,
	 * offset@8, dataType@16, fieldName pair@24/28, comment pair@32/36,
	 * size@40, ordinal@44. Column order mirrors the 7-column body.
	 */
	private static final StructLayout COMPONENT_FIELDS_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_LONG.withName("parent"),
		ValueLayout.JAVA_INT.withName("offset"),
		MemoryLayout.paddingLayout(4),
		ValueLayout.JAVA_LONG.withName("dataType"),
		ValueLayout.JAVA_INT.withName("fieldNameOff"),
		ValueLayout.JAVA_INT.withName("fieldNameLen"),
		ValueLayout.JAVA_INT.withName("commentOff"),
		ValueLayout.JAVA_INT.withName("commentLen"),
		ValueLayout.JAVA_INT.withName("size"),
		ValueLayout.JAVA_INT.withName("ordinal"));

	private static final StructLayout COMPONENT_FIELDS_INTERFACE = COMPONENT_FIELDS_LAYOUT;

	private final Kind kind;
	private final Schema schema;

	private NativeDataTypeRowCodec(Kind kind, Schema schema) {
		this.kind = kind;
		this.schema = schema;
	}

	static boolean isEnabled() {
		return Boolean.parseBoolean(System.getProperty(ENABLED_PROP, "false").trim());
	}

	/**
	 * Match one of the five exact DataType spine schemas; null keeps the
	 * Java codec. Sparse or unknown schemas never select the kernel.
	 * @param schema table schema
	 * @return the codec, or null when the schema is not one of the five
	 */
	static NativeDataTypeRowCodec forSchema(Schema schema) {
		if (!isEnabled() || schema == null || schema.hasSparseColumns()) {
			return null;
		}
		Field[] fields = schema.getFields();
		String[] names = schema.getFieldNames();
		if (fields.length == 2 && "KEY".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.LONG_TYPE &&
			fields[1].getFieldType() == Field.LONG_TYPE &&
			"Parent ID".equals(names[0]) && "Child ID".equals(names[1])) {
			return new NativeDataTypeRowCodec(Kind.PARENT, schema);
		}
		if (fields.length == 2 && "Category ID".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.STRING_TYPE &&
			fields[1].getFieldType() == Field.LONG_TYPE &&
			"Name".equals(names[0]) && "Parent ID".equals(names[1])) {
			return new NativeDataTypeRowCodec(Kind.CATEGORY, schema);
		}
		if (fields.length == 5 && "Archive ID".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.STRING_TYPE &&
			fields[1].getFieldType() == Field.STRING_TYPE &&
			fields[2].getFieldType() == Field.BYTE_TYPE &&
			fields[3].getFieldType() == Field.LONG_TYPE &&
			fields[4].getFieldType() == Field.BOOLEAN_TYPE &&
			"Domain File ID".equals(names[0]) && "Name".equals(names[1]) &&
			"Type".equals(names[2]) && "Last Sync Time".equals(names[3]) &&
			"Dirty Flag".equals(names[4])) {
			return new NativeDataTypeRowCodec(Kind.ARCHIVE, schema);
		}
		if (fields.length == 13 && "Data Type ID".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.STRING_TYPE &&
			fields[1].getFieldType() == Field.STRING_TYPE &&
			fields[2].getFieldType() == Field.BOOLEAN_TYPE &&
			fields[3].getFieldType() == Field.LONG_TYPE &&
			fields[4].getFieldType() == Field.INT_TYPE &&
			fields[5].getFieldType() == Field.INT_TYPE &&
			fields[6].getFieldType() == Field.INT_TYPE &&
			fields[7].getFieldType() == Field.LONG_TYPE &&
			fields[8].getFieldType() == Field.LONG_TYPE &&
			fields[9].getFieldType() == Field.LONG_TYPE &&
			fields[10].getFieldType() == Field.LONG_TYPE &&
			fields[11].getFieldType() == Field.INT_TYPE &&
			fields[12].getFieldType() == Field.INT_TYPE &&
			"Name".equals(names[0]) && "Comment".equals(names[1]) &&
			"Is Union".equals(names[2]) && "Category ID".equals(names[3]) &&
			"Length".equals(names[4]) && "Alignment".equals(names[5]) &&
			"Number Of Components".equals(names[6]) && "Source Archive ID".equals(names[7]) &&
			"Source Data Type ID".equals(names[8]) && "Source Sync Time".equals(names[9]) &&
			"Last Change Time".equals(names[10]) && "Pack".equals(names[11]) &&
			"MinAlign".equals(names[12])) {
			return new NativeDataTypeRowCodec(Kind.COMPOSITE, schema);
		}
		if (fields.length == 7 && "Data Type ID".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.LONG_TYPE &&
			fields[1].getFieldType() == Field.INT_TYPE &&
			fields[2].getFieldType() == Field.LONG_TYPE &&
			fields[3].getFieldType() == Field.STRING_TYPE &&
			fields[4].getFieldType() == Field.STRING_TYPE &&
			fields[5].getFieldType() == Field.INT_TYPE &&
			fields[6].getFieldType() == Field.INT_TYPE &&
			"Parent".equals(names[0]) && "Offset".equals(names[1]) &&
			"Data Type ID".equals(names[2]) && "Field Name".equals(names[3]) &&
			"Comment".equals(names[4]) && "Component Size".equals(names[5]) &&
			"Ordinal".equals(names[6])) {
			return new NativeDataTypeRowCodec(Kind.COMPONENT, schema);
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
			throw new IOException("native row codec: record schema mismatch");
		}
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			rc = switch (kind) {
				case PARENT -> (int) lib.dtParentEncodeH.invokeExact(
					record.getLongValue(0), record.getLongValue(1), out, length, scratch.used);
				case CATEGORY -> encodeCategory(lib, record, out, length, scratch);
				case ARCHIVE -> encodeArchive(lib, record, out, length, scratch);
				case COMPOSITE -> encodeComposite(lib, record, out, length, scratch);
				case COMPONENT -> encodeComponent(lib, record, out, length, scratch);
			};
		}
		catch (Throwable t) {
			throw NativeTableStorage.abiFailure("gn_dt_*_encode", t);
		}
		NativeTableStorage.check(lib, rc, "gn_dt_*_encode");
		int n = scratch.used.get(ValueLayout.JAVA_INT, 0);
		if (n != length) {
			throw new IOException("native row codec wrote " + n + " bytes, expected " + length);
		}
		++encodes;
		return n;
	}

	/**
	 * One STRING column plus the parent id. The name is UTF-8 encoded; a null
	 * column stays a null segment with length -1.
	 */
	private int encodeCategory(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, int length, Scratch scratch) throws Throwable {
		String nameText = record.getString(0);
		byte[] name = nameText == null ? null : nameText.getBytes(StandardCharsets.UTF_8);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment nameSeg = copyBlob(arena, name);
			return (int) lib.dtCategoryEncodeH.invokeExact(nameSeg, (int) len(name),
				record.getLongValue(1), out, length, scratch.used);
		}
	}

	/**
	 * Archive IDs body order: Domain File ID, Name, Type, Last Sync Time,
	 * Dirty Flag. Both strings distinguish null (-1) from empty (0), which
	 * {@code copyBlob}/{@code len} preserve.
	 */
	private int encodeArchive(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, int length, Scratch scratch) throws Throwable {
		String domainText = record.getString(0);
		String nameText = record.getString(1);
		byte[] domain = domainText == null ? null : domainText.getBytes(StandardCharsets.UTF_8);
		byte[] name = nameText == null ? null : nameText.getBytes(StandardCharsets.UTF_8);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment domainSeg = copyBlob(arena, domain);
			MemorySegment nameSeg = copyBlob(arena, name);
			return (int) lib.dtArchiveEncodeH.invokeExact(domainSeg, (int) len(domain),
				nameSeg, (int) len(name), record.getByteValue(2), record.getLongValue(3),
				(byte) (record.getBooleanValue(4) ? 1 : 0), out, length, scratch.used);
		}
	}

	/**
	 * Composite body order: Name, Comment, Is Union, Category ID, Length,
	 * Alignment, Number Of Components, Source Archive ID,
	 * Source Data Type ID, Source Sync Time, Last Change Time, Pack,
	 * MinAlign. The two strings distinguish null (-1) from empty (0).
	 */
	private int encodeComposite(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, int length, Scratch scratch) throws Throwable {
		String nameText = record.getString(0);
		String commentText = record.getString(1);
		byte[] name = nameText == null ? null : nameText.getBytes(StandardCharsets.UTF_8);
		byte[] comment = commentText == null ? null : commentText.getBytes(StandardCharsets.UTF_8);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment nameSeg = copyBlob(arena, name);
			MemorySegment commentSeg = copyBlob(arena, comment);
			return (int) lib.dtCompositeEncodeH.invokeExact(nameSeg, (int) len(name),
				commentSeg, (int) len(comment),
				(byte) (record.getBooleanValue(2) ? 1 : 0), record.getLongValue(3),
				record.getIntValue(4), record.getIntValue(5), record.getIntValue(6),
				record.getLongValue(7), record.getLongValue(8), record.getLongValue(9),
				record.getLongValue(10), record.getIntValue(11), record.getIntValue(12),
				out, length, scratch.used);
		}
	}

	/**
	 * Component body order: Parent, Offset, Data Type ID, Field Name,
	 * Comment, Component Size, Ordinal. Offset is read with
	 * {@code getIntValue} (the adapter's {@code setLongValue} write into the
	 * Int column is preserved byte-for-byte, never rewritten here).
	 */
	private int encodeComponent(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, int length, Scratch scratch) throws Throwable {
		String fieldNameText = record.getString(3);
		String commentText = record.getString(4);
		byte[] fieldName = fieldNameText == null ? null : fieldNameText.getBytes(StandardCharsets.UTF_8);
		byte[] comment = commentText == null ? null : commentText.getBytes(StandardCharsets.UTF_8);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment fieldNameSeg = copyBlob(arena, fieldName);
			MemorySegment commentSeg = copyBlob(arena, comment);
			return (int) lib.dtComponentEncodeH.invokeExact(record.getLongValue(0),
				record.getIntValue(1), record.getLongValue(2), fieldNameSeg,
				(int) len(fieldName), commentSeg, (int) len(comment), record.getIntValue(5),
				record.getIntValue(6), out, length, scratch.used);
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
				case PARENT -> (int) lib.dtParentDecodeH.invokeExact(slice, length,
					scratch.first, scratch.second);
				case CATEGORY -> (int) lib.dtCategoryDecodeH.invokeExact(slice, length,
					scratch.categoryFields);
				case ARCHIVE -> (int) lib.dtArchiveDecodeH.invokeExact(slice, length,
					scratch.archiveFields);
				case COMPOSITE -> (int) lib.dtCompositeDecodeH.invokeExact(slice, length,
					scratch.compositeFields);
				case COMPONENT -> (int) lib.dtComponentDecodeH.invokeExact(slice, length,
					scratch.componentFields);
			};
		}
		catch (Throwable t) {
			throw NativeTableStorage.abiFailure("gn_dt_*_decode", t);
		}
		NativeTableStorage.check(lib, rc, "gn_dt_*_decode");
		DBRecord record = schema.createRecord(key);
		switch (kind) {
			case PARENT -> {
				record.setLongValue(0, scratch.first.get(ValueLayout.JAVA_LONG, 0));
				record.setLongValue(1, scratch.second.get(ValueLayout.JAVA_LONG, 0));
			}
			case CATEGORY -> {
				MemorySegment f = scratch.categoryFields;
				// GnDtCategoryFields (16 B, repr(C)): name pair@0/4, parent@8.
				int off = f.get(ValueLayout.JAVA_INT_UNALIGNED, 0);
				int len = f.get(ValueLayout.JAVA_INT_UNALIGNED, 4);
				long parent = f.get(ValueLayout.JAVA_LONG_UNALIGNED, 8);
				if (len == -1) {
					record.setNull(0);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("CATEGORY", off, len, length);
					record.setString(0, blobString(slice, off, len));
				}
				record.setLongValue(1, parent);
			}
			case ARCHIVE -> {
				MemorySegment f = scratch.archiveFields;
				// Offsets come from ARCHIVE_FIELDS_LAYOUT (40 B, repr(C)):
				// domain pair@0/4, name pair@8/12, type@16, lastSync@24, dirty@32.
				int domainOff = f.get(ValueLayout.JAVA_INT, 0);
				int domainLen = f.get(ValueLayout.JAVA_INT, 4);
				int nameOff = f.get(ValueLayout.JAVA_INT, 8);
				int nameLen = f.get(ValueLayout.JAVA_INT, 12);
				byte type = f.get(ValueLayout.JAVA_BYTE,
					(int) ARCHIVE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("type")));
				long lastSync = f.get(ValueLayout.JAVA_LONG,
					(int) ARCHIVE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("lastSync")));
				byte dirty = f.get(ValueLayout.JAVA_BYTE,
					(int) ARCHIVE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("dirty")));
				if (domainLen == -1) {
					record.setNull(0);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("ARCHIVE", domainOff, domainLen, length);
					record.setString(0, blobString(slice, domainOff, domainLen));
				}
				if (nameLen == -1) {
					record.setNull(1);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("ARCHIVE", nameOff, nameLen, length);
					record.setString(1, blobString(slice, nameOff, nameLen));
				}
				record.setByteValue(2, type);
				record.setLongValue(3, lastSync);
				record.setBooleanValue(4, dirty != 0);
			}
			case COMPOSITE -> {
				MemorySegment f = scratch.compositeFields;
				// Offsets come from COMPOSITE_FIELDS_LAYOUT (88 B, repr(C)):
				// name pair@0/4, comment pair@8/12, isUnion@16, category@24,
				// length@32, alignment@36, numComponents@40,
				// sourceArchive@48, sourceDataType@56, sourceSync@64,
				// lastChange@72, pack@80, minAlign@84.
				int nameOff = f.get(ValueLayout.JAVA_INT, 0);
				int nameLen = f.get(ValueLayout.JAVA_INT, 4);
				int commentOff = f.get(ValueLayout.JAVA_INT, 8);
				int commentLen = f.get(ValueLayout.JAVA_INT, 12);
				byte isUnion = f.get(ValueLayout.JAVA_BYTE,
					(int) COMPOSITE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("isUnion")));
				long category = f.get(ValueLayout.JAVA_LONG,
					(int) COMPOSITE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("category")));
				int lenField = f.get(ValueLayout.JAVA_INT,
					(int) COMPOSITE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("length")));
				int alignment = f.get(ValueLayout.JAVA_INT,
					(int) COMPOSITE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("alignment")));
				int numComponents = f.get(ValueLayout.JAVA_INT,
					(int) COMPOSITE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("numComponents")));
				long sourceArchive = f.get(ValueLayout.JAVA_LONG,
					(int) COMPOSITE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("sourceArchive")));
				long sourceDataType = f.get(ValueLayout.JAVA_LONG,
					(int) COMPOSITE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("sourceDataType")));
				long sourceSync = f.get(ValueLayout.JAVA_LONG,
					(int) COMPOSITE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("sourceSync")));
				long lastChange = f.get(ValueLayout.JAVA_LONG,
					(int) COMPOSITE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("lastChange")));
				int pack = f.get(ValueLayout.JAVA_INT,
					(int) COMPOSITE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("pack")));
				int minAlign = f.get(ValueLayout.JAVA_INT,
					(int) COMPOSITE_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("minAlign")));
				if (nameLen == -1) {
					record.setNull(0);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("COMPOSITE", nameOff, nameLen, length);
					record.setString(0, blobString(slice, nameOff, nameLen));
				}
				if (commentLen == -1) {
					record.setNull(1);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("COMPOSITE", commentOff, commentLen, length);
					record.setString(1, blobString(slice, commentOff, commentLen));
				}
				record.setBooleanValue(2, isUnion != 0);
				record.setLongValue(3, category);
				record.setIntValue(4, lenField);
				record.setIntValue(5, alignment);
				record.setIntValue(6, numComponents);
				record.setLongValue(7, sourceArchive);
				record.setLongValue(8, sourceDataType);
				record.setLongValue(9, sourceSync);
				record.setLongValue(10, lastChange);
				record.setIntValue(11, pack);
				record.setIntValue(12, minAlign);
			}
			case COMPONENT -> {
				MemorySegment f = scratch.componentFields;
				// Offsets come from COMPONENT_FIELDS_LAYOUT (48 B, repr(C)):
				// parent@0, offset@8, dataType@16, fieldName pair@24/28,
				// comment pair@32/36, size@40, ordinal@44.
				long parent = f.get(ValueLayout.JAVA_LONG, 0);
				int offsetValue = f.get(ValueLayout.JAVA_INT, 8);
				long dataType = f.get(ValueLayout.JAVA_LONG,
					(int) COMPONENT_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("dataType")));
				int fieldNameOff = f.get(ValueLayout.JAVA_INT,
					(int) COMPONENT_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("fieldNameOff")));
				int fieldNameLen = f.get(ValueLayout.JAVA_INT,
					(int) COMPONENT_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("fieldNameLen")));
				int commentOff = f.get(ValueLayout.JAVA_INT,
					(int) COMPONENT_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("commentOff")));
				int commentLen = f.get(ValueLayout.JAVA_INT,
					(int) COMPONENT_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("commentLen")));
				int size = f.get(ValueLayout.JAVA_INT,
					(int) COMPONENT_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("size")));
				int ordinal = f.get(ValueLayout.JAVA_INT,
					(int) COMPONENT_FIELDS_INTERFACE.byteOffset(MemoryLayout.PathElement.groupElement("ordinal")));
				record.setLongValue(0, parent);
				record.setIntValue(1, offsetValue);
				record.setLongValue(2, dataType);
				if (fieldNameLen == -1) {
					record.setNull(3);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("COMPONENT", fieldNameOff, fieldNameLen, length);
					record.setString(3, blobString(slice, fieldNameOff, fieldNameLen));
				}
				if (commentLen == -1) {
					record.setNull(4);
				}
				else {
					NativeCodeRowCodec.checkBlobRange("COMPONENT", commentOff, commentLen, length);
					record.setString(4, blobString(slice, commentOff, commentLen));
				}
				record.setIntValue(5, size);
				record.setIntValue(6, ordinal);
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
		final MemorySegment first = arena.allocate(8);
		final MemorySegment second = arena.allocate(8);
		// GnDtCategoryFields (16 B, repr(C)): name pair@0/4, parent@8 i64.
		final MemorySegment categoryFields = arena.allocate(16);
		// GnDtArchiveFields (40 B, repr(C)): sized by ARCHIVE_FIELDS_LAYOUT
		// so the kernel write never overflows the pinned struct.
		final MemorySegment archiveFields = arena.allocate(ARCHIVE_FIELDS_LAYOUT);
		// GnDtCompositeFields (88 B, repr(C)): sized by COMPOSITE_FIELDS_LAYOUT.
		final MemorySegment compositeFields = arena.allocate(COMPOSITE_FIELDS_LAYOUT);
		// GnDtComponentFields (48 B, repr(C)): sized by COMPONENT_FIELDS_LAYOUT.
		final MemorySegment componentFields = arena.allocate(COMPONENT_FIELDS_LAYOUT);
	}
}
