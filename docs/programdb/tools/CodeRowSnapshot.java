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
// LS-2 code-M1 Task 11: deterministic row snapshot for the five code tables.
//
// Usage (headless post script):
//   CodeRowSnapshot.java <output-dir>
//
// Writes <output-dir>/<program>.rows.txt with, in key order:
//   * every row of Instructions / Data / Comments / Prototypes / ContextTable,
//     every column, key first. Binary and string payloads are reduced to
//     length + SHA-256; strings are additionally escaped so a changed byte is
//     still visible. Null and empty are distinct (<null>, <empty>).
//   * one public Listing pass (instructions, defined data, code units and all
//     five comment types) so the projection counters cover the public reads.
//   * a COUNTERS line with the CodeManager probes.
//
// The same script runs with ghidra.db.nativeCode.enabled=false and =true; the
// two files must be byte-identical except for the COUNTERS line.
//
// Script bundles do not import the db package, so the table objects are reached
// with reflection through the program's own class loader (the same pattern as
// docs/programdb/tools/B1OpenCycleScript.java).

import java.io.BufferedWriter;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;

import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.code.CodeManager;
import ghidra.program.model.listing.*;

public class CodeRowSnapshot extends GhidraScript {

	private static final String[] TABLE_NAMES = {
		"Instructions", "Data", "Comments", "Prototypes", "ContextTable"
	};

	private MessageDigest digest;
	private ClassLoader dbLoader;
	private Class<?> dbHandleClass;
	private Class<?> recordIteratorClass;
	private Class<?> dbRecordClass;
	private Class<?> fieldClass;
	private Method getTable;
	private Method getSchema;
	private Method tableIterator;
	private Method iterHasNext;
	private Method iterNext;
	private Method recKey;
	private Method recFieldValue;
	private Method recGetString;
	private Method recGetBinary;
	private Method recGetBoolean;
	private Method recGetByte;
	private Method recGetShort;
	private Method recGetInt;
	private Method recGetLong;
	private Method fieldIsNull;
	private Method schemaFields;
	private Method schemaFieldNames;
	private Method schemaKeyField;

	@Override
	public void run() throws Exception {
		digest = MessageDigest.getInstance("SHA-256");

		String[] args = getScriptArgs();
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: CodeRowSnapshot.java <output-dir>");
		}
		Path outDir = Paths.get(args[0]).toAbsolutePath();
		Files.createDirectories(outDir);
		Path outFile = outDir.resolve(safeName(currentProgram.getName()) + ".rows.txt");

		ProgramDB program = (ProgramDB) currentProgram;
		CodeManager codeMgr = program.getCodeManager();

		long baseJavaPoints = codeMgr.getJavaPointReads();
		long baseJavaIterations = codeMgr.getJavaIterationReads();
		long baseNativePoints = codeMgr.getNativePointReads();
		long baseNativeBatches = codeMgr.getNativeIterationBatches();
		long baseNativeRows = codeMgr.getNativeIterationRows();

		long listingInstructions = 0;
		long listingData = 0;
		long listingCodeUnits = 0;

		try (BufferedWriter w = Files.newBufferedWriter(outFile, StandardCharsets.UTF_8)) {
			writeLine(w, "PROGRAM name=" + currentProgram.getName()
					+ " language=" + currentProgram.getLanguageID()
					+ " imageBase=" + currentProgram.getImageBase()
					+ " requested=" + Boolean.getBoolean("ghidra.db.nativeCode.enabled"));
			writeLine(w, "FILE " + outFile);

			Object handle = openDbHandle(program);
			for (String tableName : TABLE_NAMES) {
				writeTable(w, handle, tableName);
			}

			Listing listing = currentProgram.getListing();
			writeLine(w, "LISTING BEGIN");
			for (InstructionIterator it = listing.getInstructions(true); it.hasNext();) {
				Instruction inst = it.next();
				writeLine(w, "LINST " + inst.getMinAddress() + "/" + inst.getLength()
						+ "/" + inst.getMnemonicString()
						+ "/" + inst.getPrototype().getLength()
						+ "/" + inst.isInDelaySlot()
						+ comments(inst));
				listingInstructions++;
			}
			for (DataIterator it = listing.getDefinedData(true); it.hasNext();) {
				Data data = it.next();
				writeLine(w, "LDATA " + data.getMinAddress() + "/" + data.getLength()
						+ "/" + data.getDataType().getName()
						+ "/" + data.isDefined()
						+ comments(data));
				listingData++;
			}
			for (CodeUnitIterator it = listing.getCodeUnits(true); it.hasNext();) {
				CodeUnit cu = it.next();
				String kind = cu instanceof Instruction ? "I" : (cu instanceof Data ? "D" : "?");
				writeLine(w, "LCU " + kind + " " + cu.getMinAddress() + "/" + cu.getLength()
						+ comments(cu));
				listingCodeUnits++;
			}
			writeLine(w, "LISTING END instructions=" + listingInstructions
					+ " data=" + listingData + " codeUnits=" + listingCodeUnits);

			long nativePoints = codeMgr.getNativePointReads() - baseNativePoints;
			long nativeBatches = codeMgr.getNativeIterationBatches() - baseNativeBatches;
			long nativeRows = codeMgr.getNativeIterationRows() - baseNativeRows;
			writeLine(w, "COUNTERS"
					+ " active=" + (nativePoints + nativeRows > 0)
					+ " fallbackWarnings=" + codeMgr.getFallbackWarnings()
					+ " javaPointReads=" + (codeMgr.getJavaPointReads() - baseJavaPoints)
					+ " javaIterationReads=" + (codeMgr.getJavaIterationReads() - baseJavaIterations)
					+ " nativePointReads=" + nativePoints
					+ " nativeIterationBatches=" + nativeBatches
					+ " nativeIterationRows=" + nativeRows
					+ " unmigratedLengthsHits=" + probe(codeMgr, "getUnmigratedLengthsHits")
					+ " unmigratedMergeHits=" + probe(codeMgr, "getUnmigratedMergeHits")
					+ " unmigratedHistoryHits=" + probe(codeMgr, "getUnmigratedHistoryHits")
					+ " rowCodecDecodes=" + rowCodecCounter(program, "decodes")
					+ " rowCodecEncodes=" + rowCodecCounter(program, "encodes")
					+ " listingInstructions=" + listingInstructions
					+ " listingData=" + listingData
					+ " listingCodeUnits=" + listingCodeUnits);
		}

		println("CODE_ROW_SNAPSHOT " + outFile);
	}

	private Object openDbHandle(ProgramDB program) throws ReflectiveOperationException {
		dbLoader = program.getClass().getClassLoader();
		dbHandleClass = Class.forName("db.DBHandle", true, dbLoader);
		recordIteratorClass = Class.forName("db.RecordIterator", true, dbLoader);
		dbRecordClass = Class.forName("db.DBRecord", true, dbLoader);
		fieldClass = Class.forName("db.Field", true, dbLoader);
		Class<?> tableClass = Class.forName("db.Table", true, dbLoader);
		Class<?> schemaClass = Class.forName("db.Schema", true, dbLoader);

		getTable = dbHandleClass.getMethod("getTable", String.class);
		getSchema = tableClass.getMethod("getSchema");
		tableIterator = tableClass.getMethod("iterator");
		iterHasNext = recordIteratorClass.getMethod("hasNext");
		iterNext = recordIteratorClass.getMethod("next");
		recKey = dbRecordClass.getMethod("getKey");
		recFieldValue = dbRecordClass.getMethod("getFieldValue", int.class);
		recGetString = dbRecordClass.getMethod("getString", int.class);
		recGetBinary = dbRecordClass.getMethod("getBinaryData", int.class);
		recGetBoolean = dbRecordClass.getMethod("getBooleanValue", int.class);
		recGetByte = dbRecordClass.getMethod("getByteValue", int.class);
		recGetShort = dbRecordClass.getMethod("getShortValue", int.class);
		recGetInt = dbRecordClass.getMethod("getIntValue", int.class);
		recGetLong = dbRecordClass.getMethod("getLongValue", int.class);
		fieldIsNull = fieldClass.getMethod("isNull");
		schemaFields = schemaClass.getMethod("getFields");
		schemaFieldNames = schemaClass.getMethod("getFieldNames");
		schemaKeyField = schemaClass.getMethod("getKeyFieldType");

		return program.getClass().getMethod("getDBHandle").invoke(program);
	}

	private void writeTable(BufferedWriter w, Object handle, String tableName) throws Exception {
		writeLine(w, "TABLE BEGIN " + tableName);
		Object table = getTable.invoke(handle, tableName);
		if (table == null) {
			writeLine(w, "TABLE MISSING " + tableName);
			writeLine(w, "TABLE END " + tableName + " rows=0");
			return;
		}
		Object schema = getSchema.invoke(table);
		Object[] fields = (Object[]) schemaFields.invoke(schema);
		String[] names = (String[]) schemaFieldNames.invoke(schema);
		Object keyField = schemaKeyField.invoke(schema);
		StringBuilder header = new StringBuilder("TABLE COLUMNS ");
		header.append(tableName).append(" key=")
				.append(fieldClass.getMethod("getValueAsString").invoke(keyField));
		for (int i = 0; i < fields.length; i++) {
			header.append(' ').append(names[i]).append(':')
					.append(fieldClass.getMethod("getValueAsString").invoke(fields[i]));
		}
		writeLine(w, header.toString());

		long rows = 0;
		Object it = tableIterator.invoke(table);
		while (Boolean.TRUE.equals(iterHasNext.invoke(it))) {
			Object rec = iterNext.invoke(it);
			StringBuilder line = new StringBuilder();
			line.append("ROW ").append(tableName).append(' ').append(recKey.invoke(rec));
			for (int i = 0; i < fields.length; i++) {
				line.append(' ').append(names[i]).append('=').append(value(rec, fields[i], i));
			}
			writeLine(w, line.toString());
			rows++;
		}
		writeLine(w, "TABLE END " + tableName + " rows=" + rows);
	}

	private String value(Object rec, Object fieldType, int col) throws Exception {
		Object fieldValue = recFieldValue.invoke(rec, col);
		if (Boolean.TRUE.equals(fieldIsNull.invoke(fieldValue))) {
			return "<null>";
		}
		String type = fieldType.getClass().getName();
		switch (type) {
			case "db.StringField":
				return stringValue((String) recGetString.invoke(rec, col));
			case "db.BinaryField": {
				byte[] bytes = (byte[]) recGetBinary.invoke(rec, col);
				if (bytes == null) {
					return "<null>";
				}
				return "len=" + bytes.length + " sha256=" + sha256(bytes);
			}
			case "db.BooleanField":
				return Boolean.toString((Boolean) recGetBoolean.invoke(rec, col));
			case "db.ByteField":
				return Byte.toString((Byte) recGetByte.invoke(rec, col));
			case "db.ShortField":
				return Short.toString((Short) recGetShort.invoke(rec, col));
			case "db.IntField":
				return Integer.toString((Integer) recGetInt.invoke(rec, col));
			case "db.LongField":
				return Long.toString((Long) recGetLong.invoke(rec, col));
			default:
				return "<unsupported:" + type + ">";
		}
	}

	private String stringValue(String text) {
		if (text == null) {
			return "<null>";
		}
		byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
		if (bytes.length == 0) {
			return "<empty>";
		}
		return "len=" + bytes.length + " sha256=" + sha256(bytes) + " text=" + escape(text);
	}

	private String comments(CodeUnit cu) {
		StringBuilder text = new StringBuilder();
		for (CommentType type : CommentType.values()) {
			text.append(' ').append(type).append('=').append(escape(cu.getComment(type)));
		}
		return text.toString();
	}

	private String sha256(byte[] bytes) {
		digest.reset();
		byte[] hash = digest.digest(bytes);
		StringBuilder hex = new StringBuilder(hash.length * 2);
		for (byte b : hash) {
			hex.append(Character.forDigit((b >> 4) & 0xf, 16));
			hex.append(Character.forDigit(b & 0xf, 16));
		}
		return hex.toString();
	}

	private static String escape(String text) {
		if (text == null) {
			return "<null>";
		}
		if (text.isEmpty()) {
			return "<empty>";
		}
		StringBuilder out = new StringBuilder(text.length() + 2);
		out.append('"');
		for (int i = 0; i < text.length(); i++) {
			char c = text.charAt(i);
			switch (c) {
				case '\\' -> out.append("\\\\");
				case '"' -> out.append("\\\"");
				case '\n' -> out.append("\\n");
				case '\r' -> out.append("\\r");
				case '\t' -> out.append("\\t");
				default -> {
					if (c < 0x20 || c == 0x7f) {
						out.append(String.format("\\u%04x", (int) c));
					}
					else {
						out.append(c);
					}
				}
			}
		}
		out.append('"');
		return out.toString();
	}

	private static long probe(CodeManager codeMgr, String method) {
		try {
			Method m = CodeManager.class.getDeclaredMethod(method);
			m.setAccessible(true);
			return ((Number) m.invoke(codeMgr)).longValue();
		}
		catch (ReflectiveOperationException | RuntimeException e) {
			return -1;
		}
	}

	/**
	 * Kernel row-codec counter, or -1 when the class is absent (an older build
	 * that predates LS-2 code-M3). The class is package-private, so reflection is
	 * the only way in from a script bundle.
	 */
	private static long rowCodecCounter(ProgramDB program, String method) {
		try {
			Class<?> codec = Class.forName("db.NativeCodeRowCodec", false,
				program.getClass().getClassLoader());
			Method m = codec.getDeclaredMethod(method);
			m.setAccessible(true);
			return ((Number) m.invoke(null)).longValue();
		}
		catch (ReflectiveOperationException | RuntimeException e) {
			return -1;
		}
	}

	private static String safeName(String name) {
		return name.replaceAll("[^A-Za-z0-9._-]", "_");
	}

	private static void writeLine(BufferedWriter w, String line) throws IOException {
		w.write(line);
		w.newLine();
	}
}
