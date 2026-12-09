// Digests the index keys of named tables, so the Rust reader can be compared against the
// Java B+ tree on real databases.
//
// Args: table names (comma separated, spaces allowed inside a name), plus an optional
// `keys<n>` token that prints the first n index keys in hex.
// Output: DIGEST <name>#<indexedColumn> count=<n> keyfnv=<hex16> bodyfnv=<hex16>
//
// keyfnv is FNV-1a 64 over every index key as bytes, in index order: the bytes of the
// indexed column value followed by the bytes of the primary key, which is what
// db.IndexField stores as the backing table key. bodyfnv is the FNV offset basis because an
// index backing table has no columns and therefore an empty body.
//
// The keys come from the public Table API:
//   getIndexedColumns()            which schema columns have a secondary index
//   indexIterator(column)          records in index order
//   DBRecord.getFieldValue(col)    the indexed value
//   DBRecord.getKeyField()         the primary key
// Index backing tables are never routed to the native backend (Table.selectNativeStorage
// returns early for tableRecord.getIndexedColumn() >= 0), so this is the Java tree reading
// the pages the Rust reader claims to read.
//
// Empty tables are printed with count=0; the caller must drop them because a zero-row table
// proves nothing about a reader.

import java.util.ArrayList;
import java.util.List;

import db.DBHandle;
import db.DBRecord;
import db.RecordIterator;
import db.Table;
import ghidra.app.script.GhidraScript;

public class TableRawDigest extends GhidraScript {

	private static final long FNV_OFFSET = 0xcbf29ce484222325L;
	private static final long FNV_PRIME = 0x100000001b3L;

	private static long fnv(long state, byte[] bytes, int length) {
		for (int i = 0; i < length; i++) {
			state ^= bytes[i] & 0xffL;
			state *= FNV_PRIME;
		}
		return state;
	}

	/**
	 * One composite index key: the indexed column's bytes followed by the primary key's
	 * bytes, which is what {@code db.IndexField} stores as the backing table key (and what
	 * its {@code getBinaryData()} returns).
	 * <p>
	 * The records come from {@code Table.indexIterator(column)}, so they arrive in index
	 * order. Neither {@code indexKeyIterator} nor {@code IndexTable.indexIterator} can be
	 * used here: the first yields primary keys only, the second only the indexed column
	 * value.
	 */
	private static byte[] indexKey(DBRecord rec, int column) {
		byte[] indexed = rec.getFieldValue(column).getBinaryData();
		byte[] primaryKey = rec.getKeyField().getBinaryData();
		byte[] bytes = new byte[indexed.length + primaryKey.length];
		System.arraycopy(indexed, 0, bytes, 0, indexed.length);
		System.arraycopy(primaryKey, 0, bytes, indexed.length, primaryKey.length);
		return bytes;
	}

	private static String hex(byte[] bytes) {
		StringBuilder text = new StringBuilder(bytes.length * 2);
		for (byte b : bytes) {
			text.append(Character.forDigit((b >> 4) & 0xf, 16));
			text.append(Character.forDigit(b & 0xf, 16));
		}
		return text.toString();
	}

	@Override
	public void run() throws Exception {
		List<String> names = new ArrayList<>();
		int keys = 0;
		for (String arg : getScriptArgs()) {
			// `keys<n>` prints the first n index keys in hex, for comparing bytes with a
			// reader that reports raw page keys, not just a hash of them. No '=' in the
			// token: headless splits script arguments on '=' and ','.
			if (arg.matches("keys\\d+")) {
				keys = Integer.parseInt(arg.substring(4));
				continue;
			}
			for (String name : arg.split(",")) {
				if (!name.isBlank()) {
					names.add(name.trim());
				}
			}
		}
		if (names.isEmpty()) {
			printerr("usage: TableRawDigest.java <table[,table...]>");
			return;
		}
		Object dbh = currentProgram.getClass().getMethod("getDBHandle").invoke(currentProgram);
		for (String name : names) {
			Table table = ((DBHandle) dbh).getTable(name);
			if (table == null) {
				println("DIGEST " + name + " missing=1");
				continue;
			}
			int[] indexed = table.getIndexedColumns();
			if (indexed.length == 0) {
				println("INDEXES " + name + " none=1");
				continue;
			}
			for (int column : indexed) {
				long keyFnv = FNV_OFFSET;
				int count = 0;
				int shown = 0;
				RecordIterator it = table.indexIterator(column);
				while (it.hasNext()) {
					DBRecord rec = it.next();
					byte[] bytes = indexKey(rec, column);
					keyFnv = fnv(keyFnv, bytes, bytes.length);
					if (shown < keys) {
						println("KEY " + name + "#" + column + " " + hex(bytes));
						shown++;
					}
					count++;
				}
				println("DIGEST " + name + "#" + column + " count=" + count + " keyfnv="
						+ Long.toHexString(keyFnv) + " bodyfnv=" + Long.toHexString(FNV_OFFSET));
			}
		}
	}
}
