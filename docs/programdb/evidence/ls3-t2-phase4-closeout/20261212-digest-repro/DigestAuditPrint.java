// AuditPrint proxy: one line per Symbols/Label History table row, key + column bytes
// in hex, plus row counts and a FNV-1a64 over the emitted lines. Temporary LS-3 T2
// closeout aid; not a repo script.
//@category Storage
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Program;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import db.DBHandle;
import db.DBRecord;
import db.RecordIterator;
import db.Table;

public class DigestAuditPrint extends GhidraScript {

	@Override
	public void run() throws Exception {
		Program program = currentProgram;
		Object handle = program.getClass().getMethod("getDBHandle").invoke(program);
		DBHandle dbh = (DBHandle) handle;
		List<String> lines = new ArrayList<>();
		dumpTable(dbh, "Symbols", lines, Integer.MAX_VALUE);
		dumpTable(dbh, "Label History", lines, 3);
		lines.sort(null);
		for (String line : lines) {
			println(line);
		}
		println("AUDITPRINT rows=" + lines.size() + " fnv=" + fnv1a64(lines));
	}

	private void dumpTable(DBHandle dbh, String name, List<String> out, int columnLimit)
			throws Exception {
		Table table = dbh.getTable(name);
		if (table == null) {
			out.add("AUDITPRINT " + name + " ERROR table missing");
			return;
		}
		int n = Math.min(table.getSchema().getFieldCount(), columnLimit);
		long count = 0;
		RecordIterator it = table.iterator();
		while (it.hasNext()) {
			DBRecord rec = it.next();
			StringBuilder sb = new StringBuilder();
			sb.append("AUDITPRINT ").append(name).append('\t').append(rec.getKey());
			for (int i = 0; i < n; i++) {
				byte[] bytes = rec.getBinaryData(i);
				sb.append('\t');
				if (bytes == null) {
					sb.append("NULL");
				}
				else {
					for (byte b : bytes) {
						sb.append(String.format("%02x", b & 0xff));
					}
				}
			}
			out.add(sb.toString());
			count++;
		}
		println("AUDITPRINT TABLE " + name + " rows=" + count);
	}

	private static String fnv1a64(List<String> lines) {
		long hash = 0xcbf29ce484222325L;
		for (String line : lines) {
			for (byte b : line.getBytes(StandardCharsets.UTF_8)) {
				hash ^= (b & 0xffL);
				hash *= 0x100000001b3L;
			}
			hash ^= '\n';
			hash *= 0x100000001b3L;
		}
		return String.format("%016x", hash);
	}
}
