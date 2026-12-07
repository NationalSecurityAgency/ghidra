// Digests table rows so a reader without a JVM can claim more than a row count.
// Args: table names. Output: DIGEST <name> count=<n> keyfnv=<hex16> bodyfnv=<hex16>
// keyfnv is FNV-1a 64 over every key as 8 big-endian bytes.
// bodyfnv is FNV-1a 64 over every record's column values: per column a 4-byte big-endian
// length (-1 for "no value") followed by the value bytes, in schema order.  This is the
// same shape ghidra_native::db::native_reader emits from the stored bodies.
//@category Storage
import java.util.ArrayList;
import java.util.List;

import db.DBHandle;
import db.DBRecord;
import db.RecordIterator;
import db.Table;
import ghidra.app.script.GhidraScript;

public class TableDigest extends GhidraScript {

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

	private static long fnvLong(long state, long value) {
		return fnv(state, new byte[] {
			(byte) (value >>> 56), (byte) (value >>> 48), (byte) (value >>> 40), (byte) (value >>> 32),
			(byte) (value >>> 24), (byte) (value >>> 16), (byte) (value >>> 8), (byte) value }, 8);
	}

	@Override
	public void run() throws Exception {
		// Table names contain spaces, so they arrive comma separated in one argument.
		List<String> names = new ArrayList<>();
		for (String arg : getScriptArgs()) {
			for (String name : arg.split(",")) {
				if (!name.isBlank()) {
					names.add(name.trim());
				}
			}
		}
		if (names.isEmpty()) {
			printerr("usage: TableDigest.java <table[,table...]>");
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
				keyFnv = fnvLong(keyFnv, rec.getKey());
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
