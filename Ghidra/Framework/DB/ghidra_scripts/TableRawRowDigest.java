// Digests the primary rows of named tables using the record's own key bytes, so a table
// whose key is not a LongField gets the same count/keyfnv/bodyfnv shape that
// TableDigest.java emits for long keys.
//
// Args: table names, comma separated (spaces are allowed inside a name).
// Output: DIGEST <name> count=<n> keyfnv=<hex16> bodyfnv=<hex16>
//
// keyfnv is FNV-1a 64 over every key field's bytes, in table order:
//   * LongField -> the same 8 big-endian bytes TableDigest.java hashes, so this script is a
//     superset oracle for long-key tables;
//   * ByteField / StringField -> Field.getBinaryData() verbatim, which is what the Rust
//     reader feeds to its hash for a raw-key table (native_reader.rs digest()).
// bodyfnv is FNV-1a 64 over every record's column values: per column a 4-byte big-endian
// length (-1 for "no value") followed by the value bytes, in schema order -- identical to
// TableDigest.java, so both sides of the pair describe the same shape.
//
// Why a second oracle instead of extending TableDigest.java: that script hashes
// DBRecord.getKey(), which is only defined for a long key. Calling it on `Calling
// Conventions` (ByteField key) would hash zero for every row and silently claim a match.
//
// Empty tables print count=0; the caller must drop them, because a zero-row table proves
// nothing about a reader.
//@category Storage
import java.util.ArrayList;
import java.util.List;

import db.DBHandle;
import db.DBRecord;
import db.RecordIterator;
import db.Table;
import ghidra.app.script.GhidraScript;

public class TableRawRowDigest extends GhidraScript {

	private static final long FNV_OFFSET = 0xcbf29ce484222325L;
	private static final long FNV_PRIME = 0x100000001b3L;

	private static long fnv(long state, byte[] bytes, int length) {
		for (int i = 0; i < length; i++) {
			state ^= bytes[i] & 0xffL;
			state *= FNV_PRIME;
		}
		return state;
	}

	private static long fnvInt(long state, int value) {
		return fnv(state, new byte[] {
			(byte) (value >>> 24), (byte) (value >>> 16), (byte) (value >>> 8), (byte) value }, 4);
	}

	@Override
	public void run() throws Exception {
		List<String> names = new ArrayList<>();
		for (String arg : getScriptArgs()) {
			for (String name : arg.split(",")) {
				if (!name.isBlank()) {
					names.add(name.trim());
				}
			}
		}
		if (names.isEmpty()) {
			printerr("usage: TableRawRowDigest.java <table[,table...]>");
			return;
		}
		Object dbh = currentProgram.getClass().getMethod("getDBHandle").invoke(currentProgram);
		for (String name : names) {
			Table table = ((DBHandle) dbh).getTable(name);
			if (table == null) {
				println("DIGEST " + name + " missing=1");
				continue;
			}
			long keyFnv = FNV_OFFSET;
			long bodyFnv = FNV_OFFSET;
			int columns = table.getSchema().getFieldCount();
			int count = 0;
			RecordIterator it = table.iterator();
			while (it.hasNext()) {
				DBRecord rec = it.next();
				byte[] key = rec.getKeyField().getBinaryData();
				keyFnv = fnv(keyFnv, key, key.length);
				for (int i = 0; i < columns; i++) {
					byte[] value = rec.getBinaryData(i);
					if (value == null) {
						bodyFnv = fnvInt(bodyFnv, -1);
					}
					else {
						bodyFnv = fnvInt(bodyFnv, value.length);
						bodyFnv = fnv(bodyFnv, value, value.length);
					}
				}
				count++;
			}
			println("DIGEST " + name + " count=" + count + " keyfnv=" + Long.toHexString(keyFnv)
					+ " bodyfnv=" + Long.toHexString(bodyFnv));
		}
	}
}
