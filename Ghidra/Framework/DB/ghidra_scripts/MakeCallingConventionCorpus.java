// Writes `Calling Conventions` rows so the raw-key reader has rows to be compared on.
//
// Both slice corpora carry zero rows for this table under -noanalysis
// (docs/programdb/evidence/l2-mem/20261209-n8/npp-n9/tables.txt:39), and a zero-row table
// can not prove a reader: count=0 matches for any implementation, including a broken one.
// This script is the constructed corpus for that table (LS-5c prerequisite, see
// docs/programdb/design/l2-slice-datatype-signature-design.md).
//
// Args: `name:id` pairs, comma or space separated, e.g. `ls5c_alpha:2,ls5c_beta:3,ls5c_high:255`
//
// Why ids 2 and 255:
//   * The adapter itself only ever allocates 2..127 (`CallingConventionDBAdapterV0
//     .removeFirstAvailableKey` stops at `Byte.MAX_VALUE`), 0 and 1 being the reserved
//     unknown/default pair, so 2 and 3 are the rows the product would really produce.
//   * `ByteField.compareTo` is a *signed* byte compare, so 255 sorts before 0 -- the high
//     row is what makes a byte-order disagreement visible instead of invisible. No adapter
//     call can write it, which is why the row is put into the table directly.
//
// Rows go in with `Table.putRecord`, not through the adapter: the point is the bytes the
// reader sees, not the adapter's allocation policy. Run this WITHOUT -readOnly, so the
// rows land in the saved database and `dbdump` reads the same bytes.
//@category Storage
import db.ByteField;
import db.DBHandle;
import db.DBRecord;
import db.Table;
import ghidra.app.script.GhidraScript;

public class MakeCallingConventionCorpus extends GhidraScript {

	@Override
	public void run() throws Exception {
		String[] tokens = String.join(" ", getScriptArgs()).split("[,;\\s]+");
		if (tokens.length == 0 || tokens[0].isBlank()) {
			printerr("usage: MakeCallingConventionCorpus.java <name:id>[,<name:id>...]");
			return;
		}
		Object dbh = currentProgram.getClass().getMethod("getDBHandle").invoke(currentProgram);
		Table table = ((DBHandle) dbh).getTable("Calling Conventions");
		if (table == null) {
			printerr("this program has no Calling Conventions table");
			return;
		}
		int tx = currentProgram.startTransaction("LS-5c calling convention corpus");
		try {
			for (String token : tokens) {
				if (token.isBlank()) {
					continue;
				}
				int sep = token.lastIndexOf(':');
				if (sep <= 0) {
					printerr("not a name:id token: " + token);
					continue;
				}
				String name = token.substring(0, sep);
				int id = Integer.parseInt(token.substring(sep + 1).trim());
				DBRecord record = table.getSchema().createRecord(new ByteField((byte) id));
				record.setString(0, name);
				table.putRecord(record);
				long keyBytes = record.getKeyField().getBinaryData().length;
				println("CORPUS Calling Conventions id=" + (id & 0xff) + " name=" + name
						+ " keybytes=" + keyBytes);
			}
			println("CORPUS rows=" + table.getRecordCount());
		}
		finally {
			currentProgram.endTransaction(tx, true);
		}
		// The caller saves the program (no -readOnly); a save here would write a database
		// version the caller's digest pass is not looking at.
	}
}
