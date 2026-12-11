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
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.charset.StandardCharsets;

/**
 * LS-2 code-M3: the kernel owns the wire body of the three main code tables.
 * <p>
 * This class is the only place where the Java shell turns a {@link DBRecord}
 * into the ABI field tuple and back. It deliberately holds no byte-layout
 * knowledge: the encoder/decoder pair lives in {@code db/code.rs} and is
 * reached through {@code gn_code_*_encode/decode}. The public {@link Schema}
 * and {@link DBRecord} stay in Java because they are part of the DB API.
 * <p>
 * Selection is per table and all-or-nothing: a schema that is not one of the
 * three exact shapes keeps the Java {@link DBRecordCodec}. The feature switch
 * defaults off, so the shell behaviour is unchanged unless enabled.
 */
final class NativeCodeRowCodec {

	enum Kind {
		INSTRUCTION, DATA, COMMENT, PROTOTYPE, CONTEXT
	}

	private static final String ENABLED_PROP = "ghidra.db.nativeCodeRowCodec.enabled";

	/** Path evidence: kernel bodies produced / consumed. */
	private static long encodes;
	private static long decodes;

	private static final ThreadLocal<Scratch> SCRATCH = ThreadLocal.withInitial(Scratch::new);

	private final Kind kind;
	private final Schema schema;

	private NativeCodeRowCodec(Kind kind, Schema schema) {
		this.kind = kind;
		this.schema = schema;
	}

	static boolean isEnabled() {
		return Boolean.parseBoolean(System.getProperty(ENABLED_PROP, "false"));
	}

	/**
	 * Match one of the three exact code schemas; null keeps the Java codec.
	 * Sparse or unknown schemas never select the kernel.
	 * @param schema table schema
	 * @return the codec, or null when the schema is not one of the three
	 */
	static NativeCodeRowCodec forSchema(Schema schema) {
		if (!isEnabled() || schema == null || schema.hasSparseColumns()) {
			return null;
		}
		Field[] fields = schema.getFields();
		String[] names = schema.getFieldNames();
		if (fields.length == 2 && "Address".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.INT_TYPE &&
			fields[1].getFieldType() == Field.BYTE_TYPE &&
			"Proto ID".equals(names[0]) && "Flags".equals(names[1])) {
			return new NativeCodeRowCodec(Kind.INSTRUCTION, schema);
		}
		if (fields.length == 1 && "Address".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.LONG_TYPE &&
			"Data Type ID".equals(names[0])) {
			return new NativeCodeRowCodec(Kind.DATA, schema);
		}
		if (fields.length == 5 && "Address".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.STRING_TYPE &&
			fields[1].getFieldType() == Field.STRING_TYPE &&
			fields[2].getFieldType() == Field.STRING_TYPE &&
			fields[3].getFieldType() == Field.STRING_TYPE &&
			fields[4].getFieldType() == Field.STRING_TYPE &&
			"EOL".equals(names[0]) && "Pre".equals(names[1]) && "Post".equals(names[2]) &&
			"Plate".equals(names[3]) && "Repeatable".equals(names[4])) {
			return new NativeCodeRowCodec(Kind.COMMENT, schema);
		}
		if (fields.length == 3 && "Keys".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.BINARY_OBJ_TYPE &&
			fields[1].getFieldType() == Field.LONG_TYPE &&
			fields[2].getFieldType() == Field.BOOLEAN_TYPE &&
			"Bytes".equals(names[0]) && "Address".equals(names[1]) &&
			"InDelaySlot".equals(names[2])) {
			return new NativeCodeRowCodec(Kind.PROTOTYPE, schema);
		}
		if (fields.length == 1 && "Keys".equals(schema.getKeyName()) &&
			fields[0].getFieldType() == Field.STRING_TYPE &&
			"Register Context".equals(names[0])) {
			return new NativeCodeRowCodec(Kind.CONTEXT, schema);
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
				case INSTRUCTION -> (int) lib.codeInstEncodeH.invokeExact(
					record.getIntValue(0), record.getByteValue(1), out, length, scratch.used);
				case DATA -> (int) lib.codeDataEncodeH.invokeExact(
					record.getLongValue(0), out, length, scratch.used);
				case COMMENT -> encodeComment(lib, record, out, length, scratch);
				case PROTOTYPE -> encodePrototype(lib, record, out, length, scratch);
				case CONTEXT -> encodeContext(lib, record, out, length, scratch);
			};
		}
		catch (Throwable t) {
			throw NativeTableStorage.abiFailure("gn_code_*_encode", t);
		}
		NativeTableStorage.check(lib, rc, "gn_code_*_encode");
		int n = scratch.used.get(ValueLayout.JAVA_INT, 0);
		if (n != length) {
			throw new IOException("native row codec wrote " + n + " bytes, expected " + length);
		}
		++encodes;
		return n;
	}

	/**
	 * Comment columns are UTF-8 byte strings. FFM rejects heap segments for a
	 * downcall, so the values are copied into a confined arena for this call.
	 */
	private int encodeComment(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, int length, Scratch scratch) throws Throwable {
		try (Arena arena = Arena.ofConfined()) {
			byte[][] blobs = new byte[5][];
			int total = 0;
			for (int i = 0; i < 5; i++) {
				String value = record.getString(i);
				blobs[i] = value == null ? null : value.getBytes(StandardCharsets.UTF_8);
				if (blobs[i] != null) {
					total += blobs[i].length;
				}
			}
			MemorySegment data = total == 0 ? MemorySegment.NULL : arena.allocate(total);
			int at = 0;
			MemorySegment[] slices = new MemorySegment[5];
			for (int i = 0; i < 5; i++) {
				if (blobs[i] == null) {
					slices[i] = MemorySegment.NULL;
				}
				else {
					slices[i] = data.asSlice(at, blobs[i].length);
					MemorySegment.copy(MemorySegment.ofArray(blobs[i]), 0, slices[i], 0,
						blobs[i].length);
					at += blobs[i].length;
				}
			}
			return (int) lib.codeCommentEncodeH.invokeExact(
				slices[0], (int) len(blobs[0]),
				slices[1], (int) len(blobs[1]),
				slices[2], (int) len(blobs[2]),
				slices[3], (int) len(blobs[3]),
				slices[4], (int) len(blobs[4]),
				out, length, scratch.used);
		}
	}

	/**
	 * One BINARY column plus the address and delay-slot columns. The bytes are
	 * copied into a confined arena because FFM rejects heap segments.
	 */
	private int encodePrototype(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, int length, Scratch scratch) throws Throwable {
		byte[] bytes = record.getBinaryData(0);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment data = copyBlob(arena, bytes);
			return (int) lib.codeProtoEncodeH.invokeExact(data, (int) len(bytes),
				record.getLongValue(1), (byte) (record.getBooleanValue(2) ? 1 : 0),
				out, length, scratch.used);
		}
	}

	/** One STRING column, UTF-8 encoded; {@code null} stays a null column. */
	private int encodeContext(NativeTableStorage.Loader lib, DBRecord record,
			MemorySegment out, int length, Scratch scratch) throws Throwable {
		String value = record.getString(0);
		byte[] text = value == null ? null : value.getBytes(StandardCharsets.UTF_8);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment data = copyBlob(arena, text);
			return (int) lib.codeContextEncodeH.invokeExact(data, (int) len(text), out, length,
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
	 * Decode one body through the kernel.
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
				case INSTRUCTION -> (int) lib.codeInstDecodeH.invokeExact(
					slice, length, scratch.first, scratch.second);
				case DATA -> (int) lib.codeDataDecodeH.invokeExact(slice, length, scratch.first);
				case COMMENT -> (int) lib.codeCommentDecodeH.invokeExact(slice, length,
					scratch.fields);
				case PROTOTYPE -> (int) lib.codeProtoDecodeH.invokeExact(slice, length,
					scratch.protoFields);
				case CONTEXT -> (int) lib.codeContextDecodeH.invokeExact(slice, length,
					scratch.contextFields);
			};
		}
		catch (Throwable t) {
			throw NativeTableStorage.abiFailure("gn_code_*_decode", t);
		}
		NativeTableStorage.check(lib, rc, "gn_code_*_decode");
		DBRecord record = schema.createRecord(key);
		switch (kind) {
			case INSTRUCTION -> {
				record.setIntValue(0, scratch.first.get(ValueLayout.JAVA_INT, 0));
				record.setByteValue(1, scratch.second.get(ValueLayout.JAVA_BYTE, 0));
			}
			case DATA -> record.setLongValue(0, scratch.first.get(ValueLayout.JAVA_LONG, 0));
			case COMMENT -> {
				for (int col = 0; col < 5; col++) {
					int off = scratch.fields.getAtIndex(ValueLayout.JAVA_INT, col * 2);
					int len = scratch.fields.getAtIndex(ValueLayout.JAVA_INT, col * 2 + 1);
					if (len < 0) {
						record.setNull(col);
					}
					else {
						byte[] bytes = slice.asSlice(off, len).toArray(ValueLayout.JAVA_BYTE);
						record.setString(col, new String(bytes, StandardCharsets.UTF_8));
					}
				}
			}
			case PROTOTYPE -> {
				int off = scratch.protoFields.get(ValueLayout.JAVA_INT_UNALIGNED, 0);
				int len = scratch.protoFields.get(ValueLayout.JAVA_INT_UNALIGNED, 4);
				long address = scratch.protoFields.get(ValueLayout.JAVA_LONG_UNALIGNED, 8);
				byte delay = scratch.protoFields.get(ValueLayout.JAVA_BYTE, 16);
				if (len < 0) {
					record.setNull(0);
				}
				else {
					record.setBinaryData(0,
						slice.asSlice(off, len).toArray(ValueLayout.JAVA_BYTE));
				}
				record.setLongValue(1, address);
				record.setBooleanValue(2, delay != 0);
			}
			case CONTEXT -> {
				int off = scratch.contextFields.get(ValueLayout.JAVA_INT_UNALIGNED, 0);
				int len = scratch.contextFields.get(ValueLayout.JAVA_INT_UNALIGNED, 4);
				if (len < 0) {
					record.setNull(0);
				}
				else {
					byte[] bytes = slice.asSlice(off, len).toArray(ValueLayout.JAVA_BYTE);
					record.setString(0, new String(bytes, StandardCharsets.UTF_8));
				}
			}
		}
		++decodes;
		return record;
	}

	private static final class Scratch {
		final Arena arena = Arena.ofConfined();
		final MemorySegment used = arena.allocate(ValueLayout.JAVA_INT);
		final MemorySegment first = arena.allocate(8);
		final MemorySegment second = arena.allocate(1);
		final MemorySegment fields = arena.allocate(40);
		final MemorySegment protoFields = arena.allocate(24);
		final MemorySegment contextFields = arena.allocate(12);
	}
}
