// Dumps the first rows of one table the way Java *decodes* them, so a reader without a JVM
// can be aligned column by column (especially sparse columns, where the stored body only
// carries the entries that have values).
// Arg 1: table name. Arg 2: row limit (default 5). Output one line per row:
//   ROW <name> key=<k> c0=<hex|null> c1=...
//   SCHEMA <name> cols=<n> sparse=5,6,...
//@category Storage
import db.DBHandle;
import db.DBRecord;
import db.RecordIterator;
import db.Schema;
import db.Table;
import ghidra.app.script.GhidraScript;

public class SymbolRowDump extends GhidraScript {

	private static final char[] HEX = "0123456789abcdef".toCharArray();

	private static String hex(byte[] bytes) {
		if (bytes == null) {
			return "null";
		}
		char[] out = new char[bytes.length * 2];
		for (int i = 0; i < bytes.length; i++) {
			out[i * 2] = HEX[(bytes[i] >> 4) & 0xf];
			out[i * 2 + 1] = HEX[bytes[i] & 0xf];
		}
		return new String(out);
	}

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length == 0) {
			printerr("usage: SymbolRowDump.java <table> [limit]");
			return;
		}
		String name = args[0].trim();
		int limit = args.length > 1 ? Integer.parseInt(args[1].trim()) : 5;
		Object dbh = currentProgram.getClass().getMethod("getDBHandle").invoke(currentProgram);
		Table table = ((DBHandle) dbh).getTable(name);
		if (table == null) {
			println("ROW " + name + " missing=1");
			return;
		}
		Schema schema = table.getSchema();
		StringBuilder sparse = new StringBuilder();
		for (int i = 0; i < schema.getFieldCount(); i++) {
			if (schema.isSparseColumn(i)) {
				if (sparse.length() > 0) {
					sparse.append(',');
				}
				sparse.append(i);
			}
		}
		println("SCHEMA " + name + " cols=" + schema.getFieldCount() + " sparse=" + sparse);
		RecordIterator it = table.iterator();
		int shown = 0;
		while (it.hasNext() && shown < limit) {
			DBRecord record = it.next();
			StringBuilder line = new StringBuilder();
			line.append("ROW ").append(name).append(" key=").append(record.getKey());
			for (int i = 0; i < schema.getFieldCount(); i++) {
				line.append(" c").append(i).append('=').append(hex(record.getBinaryData(i)));
			}
			println(line.toString());
			shown++;
		}
	}
}