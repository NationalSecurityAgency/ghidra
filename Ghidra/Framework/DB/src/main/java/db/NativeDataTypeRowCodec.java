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
 * LS-5a M2: the kernel owns the wire body of the three DataType spine tables
 * (ParentChild, Categories, Archive IDs).
 * <p>
 * This class is the only place where the Java shell turns a {@link DBRecord}
 * into the ABI field tuple and back. It deliberately holds no byte-layout
 * knowledge: the encoder/decoder pair lives in the Rust leg and is reached
 * through {@code gn_dt_*_encode/decode}. The public {@link Schema} and
 * {@link DBRecord} stay in Java because they are part of the DB API.
 * <p>
 * Selection is per table and all-or-nothing: a schema that is not one of the
 * three exact shapes keeps the Java {@link DBRecordCodec}. Unlike the code-M3
 * codec the feature switch defaults OFF for M2; flipping the default needs a
 * separate order after the six-leg re-test.
 */
final class NativeDataTypeRowCodec {

	enum Kind {
		PARENT, CATEGORY, ARCHIVE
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
	 * Match one of the three exact DataType spine schemas; null keeps the
	 * Java codec. Sparse or unknown schemas never select the kernel.
	 * @param schema table schema
	 * @return the codec, or null when the schema is not one of the three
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
	}
}
